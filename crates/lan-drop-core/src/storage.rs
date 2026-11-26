use crate::config::ConflictPolicy;
use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone)]
pub struct SendFileItem {
    pub file_id: u32,
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
    pub modified_unix: u64,
}

/// Sanitizes a relative path received from a peer to prevent path traversal.
pub fn sanitize_rel_path(rel: &str) -> Result<PathBuf> {
    let normalized = rel.replace('\\', "/");
    let path = Path::new(&normalized);
    let mut clean = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::Protocol(format!(
                    "Unsafe relative path rejected: {rel}"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(CoreError::Protocol("Empty relative path".into()));
    }
    Ok(clean)
}

fn walk_dir_recursive(dir: &Path, base_parent: &Path, items: &mut Vec<SendFileItem>, next_id: &mut u32) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_dir_recursive(&path, base_parent, items, next_id)?;
        } else if ft.is_file() {
            let meta = entry.metadata()?;
            let rel = path
                .strip_prefix(base_parent)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            items.push(SendFileItem {
                file_id: *next_id,
                abs_path: path,
                rel_path: rel,
                size: meta.len(),
                modified_unix,
            });
            *next_id += 1;
        }
    }
    Ok(())
}

/// Recursively collects files and directories from user-selected/dropped paths,
/// preserving directory hierarchy relative to each root item.
pub fn collect_send_items(paths: &[PathBuf]) -> Result<Vec<SendFileItem>> {
    let mut items = Vec::new();
    let mut next_id: u32 = 0;

    for root in paths {
        if !root.exists() {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Path not found: {}", root.display()),
            )));
        }

        if root.is_file() {
            let meta = std::fs::metadata(root)?;
            let name = root
                .file_name()
                .ok_or_else(|| CoreError::Protocol("File has no name".into()))?
                .to_string_lossy()
                .to_string();
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            items.push(SendFileItem {
                file_id: next_id,
                abs_path: root.clone(),
                rel_path: name,
                size: meta.len(),
                modified_unix,
            });
            next_id += 1;
        } else if root.is_dir() {
            let parent = root.parent().unwrap_or_else(|| Path::new(""));
            walk_dir_recursive(root, parent, &mut items, &mut next_id)?;
        }
    }

    Ok(items)
}

/// Resolves destination path according to the configured conflict policy.
/// Returns `None` if `ConflictPolicy::Skip` and the file already exists.
pub fn resolve_destination(dest: &Path, policy: ConflictPolicy) -> Result<Option<PathBuf>> {
    if !dest.exists() {
        return Ok(Some(dest.to_path_buf()));
    }

    match policy {
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Overwrite => Ok(Some(dest.to_path_buf())),
        ConflictPolicy::AutoRename => {
            let parent = dest.parent().unwrap_or_else(|| Path::new("."));
            let stem = dest
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("file");
            let ext = dest.extension().and_then(|e| e.to_str());

            for idx in 1..10_000u32 {
                let candidate_name = match ext {
                    Some(e) => format!("{stem} ({idx}).{e}"),
                    None => format!("{stem} ({idx})"),
                };
                let candidate = parent.join(candidate_name);
                if !candidate.exists() {
                    return Ok(Some(candidate));
                }
            }
            Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "Could not find free auto-rename slot",
            )))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeState {
    pub file_size: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub completed_bitset: Vec<u8>,
}

impl ResumeState {
    pub fn new(file_size: u64, chunk_size: u32, total_chunks: u32) -> Self {
        let bitset_len = ((total_chunks as usize) + 7) / 8;
        Self {
            file_size,
            chunk_size,
            total_chunks,
            completed_bitset: vec![0u8; bitset_len],
        }
    }

    pub fn load_or_create(
        state_path: &Path,
        file_size: u64,
        chunk_size: u32,
        total_chunks: u32,
    ) -> Self {
        if let Ok(bytes) = std::fs::read(state_path) {
            if let Ok(state) = serde_json::from_slice::<Self>(&bytes) {
                if state.file_size == file_size
                    && state.chunk_size == chunk_size
                    && state.total_chunks == total_chunks
                {
                    return state;
                }
            }
        }
        Self::new(file_size, chunk_size, total_chunks)
    }

    pub fn mark_chunk_done(&mut self, chunk_index: u32) {
        let byte_idx = (chunk_index / 8) as usize;
        let bit_idx = (chunk_index % 8) as u8;
        if let Some(b) = self.completed_bitset.get_mut(byte_idx) {
            *b |= 1 << bit_idx;
        }
    }

    pub fn is_chunk_done(&self, chunk_index: u32) -> bool {
        let byte_idx = (chunk_index / 8) as usize;
        let bit_idx = (chunk_index % 8) as u8;
        self.completed_bitset
            .get(byte_idx)
            .map(|b| (b & (1 << bit_idx)) != 0)
            .unwrap_or(false)
    }

    pub fn completed_count(&self) -> u32 {
        (0..self.total_chunks)
            .filter(|&i| self.is_chunk_done(i))
            .count() as u32
    }

    pub fn all_done(&self) -> bool {
        self.completed_count() == self.total_chunks
    }

    pub fn save(&self, state_path: &Path) -> Result<()> {
        if let Ok(encoded) = serde_json::to_vec(self) {
            std::fs::write(state_path, encoded)?;
        }
        Ok(())
    }
}

pub fn part_and_state_paths(final_dest: &Path) -> (PathBuf, PathBuf) {
    let part = PathBuf::from(format!("{}.landrop.part", final_dest.display()));
    let state = PathBuf::from(format!("{}.landrop.state", final_dest.display()));
    (part, state)
}

/// Thread-safe positional writer for `.landrop.part` files with resume tracking.
#[derive(Clone)]
pub struct PartFileWriter {
    file: Arc<File>,
    final_dest: PathBuf,
    part_path: PathBuf,
    state_path: PathBuf,
    state: Arc<Mutex<ResumeState>>,
}

impl PartFileWriter {
    pub fn open(
        final_dest: PathBuf,
        file_size: u64,
        chunk_size: u32,
        total_chunks: u32,
    ) -> Result<Self> {
        if let Some(parent) = final_dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let (part_path, state_path) = part_and_state_paths(&final_dest);
        let state = ResumeState::load_or_create(&state_path, file_size, chunk_size, total_chunks);

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&part_path)?;
        file.set_len(file_size)?;

        Ok(Self {
            file: Arc::new(file),
            final_dest,
            part_path,
            state_path,
            state: Arc::new(Mutex::new(state)),
        })
    }

    pub fn resume_bitset(&self) -> Vec<u8> {
        self.state.lock().unwrap().completed_bitset.clone()
    }

    pub fn completed_bytes(&self) -> u64 {
        let s = self.state.lock().unwrap();
        let done = s.completed_count() as u64;
        (done * s.chunk_size as u64).min(s.file_size)
    }

    pub fn write_chunk(&self, chunk_index: u32, offset: u64, data: &[u8]) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.write_all_at(data, offset)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)?;
        }

        let mut s = self.state.lock().unwrap();
        s.mark_chunk_done(chunk_index);
        if chunk_index % 16 == 0 || s.all_done() {
            let _ = s.save(&self.state_path);
        }
        Ok(())
    }

    pub fn persist_state(&self) -> Result<()> {
        let s = self.state.lock().unwrap();
        s.save(&self.state_path)
    }

    pub fn is_complete(&self) -> bool {
        self.state.lock().unwrap().all_done()
    }

    pub fn finalize(self) -> Result<PathBuf> {
        self.file.sync_all()?;
        drop(self.file);
        std::fs::rename(&self.part_path, &self.final_dest)?;
        let _ = std::fs::remove_file(&self.state_path);
        Ok(self.final_dest)
    }
}
