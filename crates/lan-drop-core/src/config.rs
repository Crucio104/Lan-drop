use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 48231;
pub const MDNS_SERVICE_TYPE: &str = "_lan-drop._tcp.local.";
pub const UDP_DISCOVERY_PORT: u16 = 48232;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Overwrite,
    AutoRename,
    Skip,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        Self::AutoRename
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionMode {
    Disabled,
    FastAdaptive,
}

impl Default for CompressionMode {
    fn default() -> Self {
        Self::Disabled
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportMode {
    /// ChaCha20-Poly1305 AEAD + SHA-256 per-chunk verification (recommended on Wi-Fi)
    EncryptedAead,
    /// Kernel-space Zero-Copy `sendfile` fast-path (Linux) for maximum 10GbE+ throughput
    ZeroCopyFastPath,
}

impl Default for TransportMode {
    fn default() -> Self {
        Self::EncryptedAead
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferConfig {
    pub listen_port: u16,
    pub min_chunk_size: usize,
    pub max_chunk_size: usize,
    pub max_concurrent_streams: usize,
    pub max_concurrent_files: usize,
    pub compression: CompressionMode,
    pub transport_mode: TransportMode,
    pub conflict_policy: ConflictPolicy,
    pub trusted_only: bool,
    pub download_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl Default for TransferConfig {
    fn default() -> Self {
        let download_dir = dirs::download_dir()
            .unwrap_or_else(|| std::env::temp_dir().join("lan-drop-downloads"));
        let data_dir = dirs::data_local_dir()
            .map(|d| d.join("lan-drop"))
            .unwrap_or_else(|| std::env::temp_dir().join("lan-drop-data"));

        Self {
            listen_port: DEFAULT_PORT,
            min_chunk_size: 256 * 1024,      // 256 KB
            max_chunk_size: 4 * 1024 * 1024, // 4 MB
            max_concurrent_streams: 8,
            max_concurrent_files: 4,
            compression: CompressionMode::Disabled,
            transport_mode: TransportMode::EncryptedAead,
            conflict_policy: ConflictPolicy::AutoRename,
            trusted_only: true,
            download_dir,
            data_dir,
        }
    }
}

impl TransferConfig {
    /// Picks an adaptive chunk size between `min_chunk_size` and `max_chunk_size`
    /// based on total file size so small files don't waste overhead and multi-GB
    /// files saturate high-bandwidth links.
    pub fn adaptive_chunk_size(&self, file_size: u64) -> usize {
        let raw = if file_size <= 16 * 1024 * 1024 {
            256 * 1024
        } else if file_size <= 256 * 1024 * 1024 {
            1024 * 1024
        } else if file_size <= 2 * 1024 * 1024 * 1024 {
            2 * 1024 * 1024
        } else {
            4 * 1024 * 1024
        };
        raw.clamp(self.min_chunk_size, self.max_chunk_size)
    }

    pub fn should_compress_extension(path: &str) -> bool {
        let ext = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        !matches!(
            ext.as_str(),
            "zip" | "gz" | "zst" | "xz" | "bz2" | "7z" | "rar"
                | "jpg" | "jpeg" | "png" | "webp" | "avif" | "heic"
                | "mp4" | "mkv" | "mov" | "webm" | "avi"
                | "mp3" | "aac" | "flac" | "opus" | "ogg"
                | "pdf" | "woff2"
        )
    }
}
