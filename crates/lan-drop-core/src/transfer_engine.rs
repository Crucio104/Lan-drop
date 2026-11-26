use crate::config::{CompressionMode, TransferConfig, TransportMode};
use crate::pairing_auth::{
    compute_pin_hmac, compute_sas, derive_session_key, generate_ephemeral_x25519,
    verify_ed25519_sig, verify_pin_hmac, ActivePairing, SharedIdentity, TrustStore, TrustedDevice,
};
use crate::protocol::{
    decrypt_chunk_in_place, encrypt_chunk_in_place, make_aead_key, read_chunk_header,
    read_control_msg, write_chunk_frame, write_control_msg, ChunkHeader, ControlAction,
    ControlMessage, FileManifest, FileResumeInfo, CHUNK_HEADER_LEN, FLAG_COMPRESSED_ZSTD,
    FLAG_ENCRYPTED_AEAD, FLAG_LAST_CHUNK, PROTOCOL_VERSION,
};
use crate::storage::{
    collect_send_items, resolve_destination, sanitize_rel_path, PartFileWriter, SendFileItem,
};
use crate::{CoreError, Result};
use rand::RngCore;
use ring::digest::{digest, SHA256};
use ring::hmac;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use uuid::Uuid;

const STREAM_TYPE_CONTROL: u8 = 0x01;
const STREAM_TYPE_DATA: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    Queued,
    Transferring,
    Paused,
    Completed,
    Failed(String),
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Sending,
    Receiving,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: Uuid,
    pub peer_id: String,
    pub peer_name: String,
    pub direction: TransferDirection,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub total_files: usize,
    pub completed_files: usize,
    pub status: TransferStatus,
    pub speed_bps: f64,
    pub avg_speed_bps: f64,
    pub eta_secs: Option<u64>,
    pub dest_dir: Option<PathBuf>,
}

struct TransferRuntime {
    progress: Mutex<TransferProgress>,
    bytes_done: AtomicU64,
    files_done: AtomicU64,
    paused: AtomicBool,
    cancelled: AtomicBool,
    notify: Notify,
    chunk_notify: Notify,
    started_at: Instant,
    last_sample_time: Mutex<(Instant, u64)>,
}

impl TransferRuntime {
    fn new(progress: TransferProgress) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            bytes_done: AtomicU64::new(progress.transferred_bytes),
            files_done: AtomicU64::new(progress.completed_files as u64),
            progress: Mutex::new(progress),
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
            chunk_notify: Notify::new(),
            started_at: now,
            last_sample_time: Mutex::new((now, 0)),
        })
    }

    fn snapshot(&self) -> TransferProgress {
        let mut p = self.progress.lock().unwrap().clone();
        let done = self.bytes_done.load(Ordering::Relaxed);
        let f_done = self.files_done.load(Ordering::Relaxed) as usize;
        p.transferred_bytes = done.min(p.total_bytes);
        p.completed_files = f_done.min(p.total_files);

        if p.status == TransferStatus::Transferring {
            let now = Instant::now();
            let mut sample = self.last_sample_time.lock().unwrap();
            let dt = now.duration_since(sample.0).as_secs_f64();
            if dt >= 0.25 {
                let delta = done.saturating_sub(sample.1) as f64;
                let inst = delta / dt;
                p.speed_bps = if p.speed_bps == 0.0 {
                    inst
                } else {
                    p.speed_bps * 0.6 + inst * 0.4
                };
                *sample = (now, done);
            }
            let elapsed = self.started_at.elapsed().as_secs_f64().max(0.001);
            p.avg_speed_bps = done as f64 / elapsed;
            if p.speed_bps > 1.0 && p.total_bytes > done {
                p.eta_secs = Some(((p.total_bytes - done) as f64 / p.speed_bps) as u64);
            } else {
                p.eta_secs = Some(0);
            }
            *self.progress.lock().unwrap() = p.clone();
        }
        p
    }

    async fn wait_if_paused(&self) -> Result<()> {
        while self.paused.load(Ordering::Relaxed) {
            if self.cancelled.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            self.notify.notified().await;
        }
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        Ok(())
    }
}

struct ChunkTask {
    file_id: u32,
    abs_path: PathBuf,
    chunk_index: u32,
    offset: u64,
    len: usize,
    last_chunk: bool,
    compress: bool,
}

#[derive(Clone)]
pub struct TransferEngine {
    pub identity: SharedIdentity,
    pub config: Arc<RwLock<TransferConfig>>,
    pub trust_store: TrustStore,
    local_addr: SocketAddr,
    active_pairing: Arc<Mutex<Option<ActivePairing>>>,
    transfers: Arc<RwLock<HashMap<Uuid, Arc<TransferRuntime>>>>,
    active_recv_writers: Arc<RwLock<HashMap<(Uuid, u32), PartFileWriter>>>,
    active_recv_sessions: Arc<RwLock<HashMap<Uuid, ([u8; 32], Arc<TransferRuntime>)>>>,
}

impl TransferEngine {
    pub async fn start(config: TransferConfig) -> Result<Arc<Self>> {
        let identity = SharedIdentity::load_or_generate(&config.data_dir)?;
        let trust_store = TrustStore::load(&config.data_dir)?;

        let bind_addr: SocketAddr = format!("0.0.0.0:{}", config.listen_port)
            .parse()
            .map_err(|e| CoreError::Network(format!("Invalid bind addr: {e}")))?;
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let engine = Arc::new(Self {
            identity,
            config: Arc::new(RwLock::new(config)),
            trust_store,
            local_addr,
            active_pairing: Arc::new(Mutex::new(None)),
            transfers: Arc::new(RwLock::new(HashMap::new())),
            active_recv_writers: Arc::new(RwLock::new(HashMap::new())),
            active_recv_sessions: Arc::new(RwLock::new(HashMap::new())),
        });

        let accept_engine = engine.clone();
        tokio::spawn(async move {
            accept_engine.accept_loop(listener).await;
        });

        Ok(engine)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn tune_tcp_stream(stream: &TcpStream) {
        let _ = stream.set_nodelay(true);
        let sock = socket2::SockRef::from(stream);
        let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
        let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    }

    fn sign_hello_payload(ephemeral_x25519: &[u8; 32], nonce: &[u8; 16]) -> Vec<u8> {
        let mut data = Vec::with_capacity(48);
        data.extend_from_slice(ephemeral_x25519);
        data.extend_from_slice(nonce);
        data
    }

    fn make_hello(&self) -> Result<(ControlMessage, ring::agreement::EphemeralPrivateKey, [u8; 16])> {
        let (eph_priv, eph_pub) = generate_ephemeral_x25519()?;
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let sig_payload = Self::sign_hello_payload(&eph_pub, &nonce);
        let signature = self.identity.sign(&sig_payload);

        Ok((
            ControlMessage::Hello {
                device_id: self.identity.device_id.clone(),
                hostname: self.identity.hostname.clone(),
                device_type: self.identity.device_type.clone(),
                public_key: self.identity.public_key,
                ephemeral_x25519: eph_pub,
                nonce,
                signature,
                version: PROTOCOL_VERSION,
            },
            eph_priv,
            nonce,
        ))
    }

    /// Starts a 120-second pairing session and returns `(pin, qr_payload)`.
    pub fn start_pairing(&self, advertised_ip: Option<SocketAddr>) -> (String, String) {
        let pairing = ActivePairing::new(Duration::from_secs(120));
        let pin = pairing.pin.clone();
        let addr = advertised_ip.unwrap_or(self.local_addr);
        let qr = pairing.qr_payload(&self.identity, addr);
        *self.active_pairing.lock().unwrap() = Some(pairing);
        (pin, qr)
    }

    pub fn cancel_pairing(&self) {
        *self.active_pairing.lock().unwrap() = None;
    }

    /// Pairs with a remote peer using its address and 6-digit PIN.
    pub async fn pair_with_peer(&self, addr: SocketAddr, pin: &str) -> Result<TrustedDevice> {
        let mut stream = TcpStream::connect(addr).await?;
        Self::tune_tcp_stream(&stream);
        stream.write_all(&[STREAM_TYPE_CONTROL]).await?;

        let (hello, eph_priv, my_nonce) = self.make_hello()?;
        write_control_msg(&mut stream, &hello).await?;

        let peer_hello = read_control_msg(&mut stream).await?;
        let (peer_id, peer_hostname, peer_dtype, peer_pk, peer_eph, peer_nonce) = match peer_hello {
            ControlMessage::Hello {
                device_id,
                hostname,
                device_type,
                public_key,
                ephemeral_x25519,
                nonce,
                signature,
                ..
            } => {
                let sig_payload = Self::sign_hello_payload(&ephemeral_x25519, &nonce);
                if !verify_ed25519_sig(&public_key, &sig_payload, &signature) {
                    return Err(CoreError::Auth("Invalid peer Ed25519 signature".into()));
                }
                (device_id, hostname, device_type, public_key, ephemeral_x25519, nonce)
            }
            other => {
                return Err(CoreError::Protocol(format!("Expected Hello, got {other:?}")));
            }
        };

        let _session_key = derive_session_key(eph_priv, &peer_eph, &my_nonce, &peer_nonce)?;

        let mut client_nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut client_nonce);

        write_control_msg(
            &mut stream,
            &ControlMessage::PairRequest {
                device_id: self.identity.device_id.clone(),
                hostname: self.identity.hostname.clone(),
                device_type: self.identity.device_type.clone(),
                public_key: self.identity.public_key,
                client_nonce,
            },
        )
        .await?;

        let (server_nonce, sas) = match read_control_msg(&mut stream).await? {
            ControlMessage::PairChallenge { server_nonce, sas } => (server_nonce, sas),
            ControlMessage::PairResult {
                accepted: false,
                reason,
            } => {
                return Err(CoreError::Auth(
                    reason.unwrap_or_else(|| "Pairing rejected".into()),
                ));
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "Unexpected pairing response: {other:?}"
                )));
            }
        };

        let expected_sas =
            compute_sas(&self.identity.public_key, &peer_pk, &client_nonce, &server_nonce);
        if expected_sas != sas {
            return Err(CoreError::Auth("SAS mismatch: possible MITM attack".into()));
        }

        let pin_hmac = compute_pin_hmac(pin.trim(), &sas, &client_nonce, &server_nonce);
        write_control_msg(&mut stream, &ControlMessage::PairResponse { pin_hmac }).await?;

        match read_control_msg(&mut stream).await? {
            ControlMessage::PairResult { accepted: true, .. } => {
                let dev = TrustedDevice {
                    device_id: peer_id,
                    hostname: peer_hostname,
                    device_type: peer_dtype,
                    public_key_hex: hex::encode(peer_pk),
                    last_addr: Some(addr),
                    paired_at_unix: 0,
                };
                self.trust_store.add_or_update(dev.clone())?;
                Ok(dev)
            }
            ControlMessage::PairResult {
                accepted: false,
                reason,
            } => Err(CoreError::Auth(
                reason.unwrap_or_else(|| "Invalid PIN".into()),
            )),
            other => Err(CoreError::Protocol(format!(
                "Expected PairResult, got {other:?}"
            ))),
        }
    }

    /// Sends files/folders to a trusted peer using parallel TCP streams, AEAD encryption, and adaptive chunking.
    pub async fn send_paths(
        &self,
        peer_id: &str,
        addr: SocketAddr,
        paths: &[PathBuf],
    ) -> Result<Uuid> {
        self.send_paths_multipath(peer_id, &[addr], paths).await
    }

    /// Sends files/folders across one or more peer IP addresses simultaneously (Multipath Wi-Fi + Ethernet).
    pub async fn send_paths_multipath(
        &self,
        peer_id: &str,
        addrs: &[SocketAddr],
        paths: &[PathBuf],
    ) -> Result<Uuid> {
        let primary_addr = *addrs
            .first()
            .ok_or_else(|| CoreError::Network("No peer address provided".into()))?;
        let items = tokio::task::spawn_blocking({
            let paths = paths.to_vec();
            move || collect_send_items(&paths)
        })
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))??;

        if items.is_empty() {
            return Err(CoreError::Protocol("No files found to send".into()));
        }

        let total_bytes: u64 = items.iter().map(|i| i.size).sum();
        let transfer_id = Uuid::new_v4();
        let cfg = self.config.read().unwrap().clone();

        if cfg.trusted_only && !self.trust_store.is_trusted(peer_id) {
            return Err(CoreError::Unauthorized("Peer is not in trust store".into()));
        }

        let peer_name = self
            .trust_store
            .get(peer_id)
            .map(|d| d.hostname)
            .unwrap_or_else(|| peer_id.to_string());

        let runtime = TransferRuntime::new(TransferProgress {
            transfer_id,
            peer_id: peer_id.to_string(),
            peer_name,
            direction: TransferDirection::Sending,
            total_bytes,
            transferred_bytes: 0,
            total_files: items.len(),
            completed_files: 0,
            status: TransferStatus::Queued,
            speed_bps: 0.0,
            avg_speed_bps: 0.0,
            eta_secs: None,
            dest_dir: None,
        });
        self.transfers
            .write()
            .unwrap()
            .insert(transfer_id, runtime.clone());

        let mut ctrl = TcpStream::connect(primary_addr).await?;
        Self::tune_tcp_stream(&ctrl);
        ctrl.write_all(&[STREAM_TYPE_CONTROL]).await?;

        let (hello, eph_priv, my_nonce) = self.make_hello()?;
        write_control_msg(&mut ctrl, &hello).await?;

        let (peer_pk, peer_eph, peer_nonce) = match read_control_msg(&mut ctrl).await? {
            ControlMessage::Hello {
                device_id,
                public_key,
                ephemeral_x25519,
                nonce,
                signature,
                ..
            } => {
                let sig_payload = Self::sign_hello_payload(&ephemeral_x25519, &nonce);
                if !verify_ed25519_sig(&public_key, &sig_payload, &signature) {
                    return Err(CoreError::Auth("Invalid peer Ed25519 signature".into()));
                }
                if cfg.trusted_only {
                    let expected = self
                        .trust_store
                        .get(&device_id)
                        .and_then(|d| d.public_key_bytes());
                    if expected.as_deref() != Some(&public_key[..]) {
                        return Err(CoreError::Unauthorized("Peer public key mismatch".into()));
                    }
                }
                (public_key, ephemeral_x25519, nonce)
            }
            ControlMessage::Unauthorized { reason } => {
                return Err(CoreError::Unauthorized(reason));
            }
            other => {
                return Err(CoreError::Protocol(format!("Expected Hello, got {other:?}")));
            }
        };
        let _ = peer_pk;
        let session_key = derive_session_key(eph_priv, &peer_eph, &my_nonce, &peer_nonce)?;

        let manifests: Vec<FileManifest> = items
            .iter()
            .map(|item| {
                let csize = cfg.adaptive_chunk_size(item.size) as u32;
                let total_chunks = if item.size == 0 {
                    1
                } else {
                    ((item.size + csize as u64 - 1) / csize as u64) as u32
                };
                FileManifest {
                    file_id: item.file_id,
                    rel_path: item.rel_path.clone(),
                    size: item.size,
                    chunk_size: csize,
                    total_chunks,
                    modified_unix: item.modified_unix,
                }
            })
            .collect();

        write_control_msg(
            &mut ctrl,
            &ControlMessage::TransferOffer {
                transfer_id,
                total_bytes,
                files: manifests.clone(),
            },
        )
        .await?;

        let resume_map: HashMap<u32, FileResumeInfo> = match read_control_msg(&mut ctrl).await? {
            ControlMessage::TransferDecision {
                accepted: true,
                resume_files,
                ..
            } => resume_files.into_iter().map(|r| (r.file_id, r)).collect(),
            ControlMessage::TransferDecision {
                accepted: false,
                reason,
                ..
            } => {
                let msg = reason.unwrap_or_else(|| "Transfer rejected".into());
                runtime.progress.lock().unwrap().status = TransferStatus::Failed(msg.clone());
                return Err(CoreError::Protocol(msg));
            }
            ControlMessage::Unauthorized { reason } => {
                runtime.progress.lock().unwrap().status =
                    TransferStatus::Failed(format!("Unauthorized: {reason}"));
                return Err(CoreError::Unauthorized(reason));
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "Unexpected decision: {other:?}"
                )));
            }
        };

        runtime.progress.lock().unwrap().status = TransferStatus::Transferring;

        let (task_tx, task_rx) = mpsc::channel::<ChunkTask>(64);
        let shared_rx = Arc::new(tokio::sync::Mutex::new(task_rx));
        let items_map: HashMap<u32, SendFileItem> =
            items.iter().cloned().map(|i| (i.file_id, i)).collect();
        let compression_mode = cfg.compression;

        let producer = tokio::spawn({
            let manifests = manifests.clone();
            let items_map = items_map.clone();
            let runtime = runtime.clone();
            async move {
                for m in manifests {
                    let Some(item) = items_map.get(&m.file_id) else {
                        continue;
                    };
                    let resume = resume_map.get(&m.file_id);
                    if resume.map(|r| r.skip).unwrap_or(false) {
                        runtime.bytes_done.fetch_add(m.size, Ordering::Relaxed);
                        runtime.files_done.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    let compress = compression_mode == CompressionMode::FastAdaptive
                        && TransferConfig::should_compress_extension(&m.rel_path);

                    if m.size == 0 {
                        let task = ChunkTask {
                            file_id: m.file_id,
                            abs_path: item.abs_path.clone(),
                            chunk_index: 0,
                            offset: 0,
                            len: 0,
                            last_chunk: true,
                            compress: false,
                        };
                        if task_tx.send(task).await.is_err() {
                            break;
                        }
                        continue;
                    }

                    for idx in 0..m.total_chunks {
                        if resume.map(|r| r.is_chunk_done(idx)).unwrap_or(false) {
                            let offset = idx as u64 * m.chunk_size as u64;
                            let len = ((m.size - offset).min(m.chunk_size as u64)) as usize;
                            runtime.bytes_done.fetch_add(len as u64, Ordering::Relaxed);
                            continue;
                        }
                        let offset = idx as u64 * m.chunk_size as u64;
                        let len = ((m.size - offset).min(m.chunk_size as u64)) as usize;
                        let task = ChunkTask {
                            file_id: m.file_id,
                            abs_path: item.abs_path.clone(),
                            chunk_index: idx,
                            offset,
                            len,
                            last_chunk: idx + 1 == m.total_chunks,
                            compress,
                        };
                        if task_tx.send(task).await.is_err() {
                            break;
                        }
                    }
                    runtime.files_done.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        let num_workers = cfg.max_concurrent_streams.max(1);
        let transport_mode = cfg.transport_mode;
        let mut workers = Vec::with_capacity(num_workers);
        for worker_idx in 0..num_workers {
            let rx_c = shared_rx.clone();
            let rt_c = runtime.clone();
            let worker_addr = addrs[worker_idx % addrs.len()];
            workers.push(tokio::spawn(async move {
                Self::sender_worker(
                    transfer_id,
                    worker_addr,
                    session_key,
                    transport_mode,
                    rx_c,
                    rt_c,
                )
                .await
            }));
        }

        let _ = producer.await;
        for w in workers {
            if let Err(e) = w.await.map_err(|e| CoreError::Network(e.to_string()))? {
                runtime.progress.lock().unwrap().status = TransferStatus::Failed(e.to_string());
                return Err(e);
            }
        }

        write_control_msg(
            &mut ctrl,
            &ControlMessage::TransferComplete {
                transfer_id,
                ok: true,
            },
        )
        .await?;

        match read_control_msg(&mut ctrl).await? {
            ControlMessage::TransferComplete { ok: true, .. } => {
                runtime.progress.lock().unwrap().status = TransferStatus::Completed;
                Ok(transfer_id)
            }
            ControlMessage::TransferComplete { ok: false, .. } => {
                let err = "Receiver reported incomplete transfer".to_string();
                runtime.progress.lock().unwrap().status = TransferStatus::Failed(err.clone());
                Err(CoreError::Protocol(err))
            }
            other => Err(CoreError::Protocol(format!(
                "Unexpected completion msg: {other:?}"
            ))),
        }
    }

    fn compute_stream_auth(session_key: &[u8; 32], transfer_id: &Uuid) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, session_key);
        let tag = hmac::sign(&key, transfer_id.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    async fn sender_worker(
        transfer_id: Uuid,
        addr: SocketAddr,
        session_key: [u8; 32],
        transport_mode: TransportMode,
        rx: Arc<tokio::sync::Mutex<mpsc::Receiver<ChunkTask>>>,
        runtime: Arc<TransferRuntime>,
    ) -> Result<()> {
        let mut stream: Option<TcpStream> = None;
        let aead_key = make_aead_key(&session_key)?;

        loop {
            runtime.wait_if_paused().await?;

            let task = {
                let mut guard = rx.lock().await;
                guard.recv().await
            };
            let Some(task) = task else {
                break;
            };

            if stream.is_none() {
                let mut s = TcpStream::connect(addr).await?;
                Self::tune_tcp_stream(&s);
                s.write_all(&[STREAM_TYPE_DATA]).await?;
                s.write_all(transfer_id.as_bytes()).await?;
                let auth = Self::compute_stream_auth(&session_key, &transfer_id);
                s.write_all(&auth).await?;
                stream = Some(s);
            }

            #[cfg(target_os = "linux")]
            if transport_mode == TransportMode::ZeroCopyFastPath && !task.compress && task.len > 0 {
                use std::os::unix::io::AsRawFd;
                let s = stream.as_mut().unwrap();
                let header = ChunkHeader {
                    flags: if task.last_chunk { FLAG_LAST_CHUNK } else { 0 },
                    transfer_id,
                    file_id: task.file_id,
                    chunk_index: task.chunk_index,
                    offset: task.offset,
                    payload_len: task.len as u32,
                    sha256_hash: [0u8; 32],
                };
                let mut hdr_buf = bytes::BytesMut::with_capacity(CHUNK_HEADER_LEN);
                header.encode(&mut hdr_buf);
                s.write_all(&hdr_buf).await?;

                let file = std::fs::File::open(&task.abs_path)?;
                let file_fd = file.as_raw_fd();
                let sock_fd = s.as_raw_fd();
                let mut off = task.offset as libc::off_t;
                let mut remaining = task.len;

                while remaining > 0 {
                    s.writable().await?;
                    match s.try_io(tokio::io::Interest::WRITABLE, || {
                        let sent = unsafe { libc::sendfile(sock_fd, file_fd, &mut off, remaining) };
                        if sent >= 0 {
                            Ok(sent as usize)
                        } else {
                            Err(std::io::Error::last_os_error())
                        }
                    }) {
                        Ok(0) => {
                            return Err(CoreError::Network("Unexpected EOF during sendfile".into()));
                        }
                        Ok(n) => remaining -= n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(CoreError::Io(e)),
                    }
                }
                runtime
                    .bytes_done
                    .fetch_add(task.len as u64, Ordering::Relaxed);
                continue;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = transport_mode;

            let raw_data = if task.len == 0 {
                Vec::new()
            } else {
                let path = task.abs_path.clone();
                let offset = task.offset;
                let len = task.len;
                tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                    let mut buf = vec![0u8; len];
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileExt;
                        let f = std::fs::File::open(&path)?;
                        f.read_exact_at(&mut buf, offset)?;
                    }
                    #[cfg(not(unix))]
                    {
                        use std::io::{Read, Seek, SeekFrom};
                        let mut f = std::fs::File::open(&path)?;
                        f.seek(SeekFrom::Start(offset))?;
                        f.read_exact(&mut buf)?;
                    }
                    Ok(buf)
                })
                .await
                .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))??
            };

            let hash = digest(&SHA256, &raw_data);
            let mut sha256_hash = [0u8; 32];
            sha256_hash.copy_from_slice(hash.as_ref());

            let mut flags = FLAG_ENCRYPTED_AEAD;
            if task.last_chunk {
                flags |= FLAG_LAST_CHUNK;
            }

            let mut payload = if task.compress && raw_data.len() > 4096 {
                match zstd::bulk::compress(&raw_data, 1) {
                    Ok(comp) if comp.len() < raw_data.len() => {
                        flags |= FLAG_COMPRESSED_ZSTD;
                        comp
                    }
                    _ => raw_data,
                }
            } else {
                raw_data
            };

            let mut header = ChunkHeader {
                flags,
                transfer_id,
                file_id: task.file_id,
                chunk_index: task.chunk_index,
                offset: task.offset,
                payload_len: 0,
                sha256_hash,
            };
            encrypt_chunk_in_place(&aead_key, &header, &mut payload)?;
            header.payload_len = payload.len() as u32;

            let s = stream.as_mut().unwrap();
            write_chunk_frame(s, &header, &payload).await?;
            runtime
                .bytes_done
                .fetch_add(task.len as u64, Ordering::Relaxed);
        }

        if let Some(mut s) = stream {
            let _ = s.shutdown().await;
        }
        Ok(())
    }

    pub fn list_transfers(&self) -> Vec<TransferProgress> {
        self.transfers
            .read()
            .unwrap()
            .values()
            .map(|rt| rt.snapshot())
            .collect()
    }

    pub fn pause_transfer(&self, id: Uuid) {
        if let Some(rt) = self.transfers.read().unwrap().get(&id) {
            rt.paused.store(true, Ordering::Relaxed);
            rt.progress.lock().unwrap().status = TransferStatus::Paused;
        }
    }

    pub fn resume_transfer(&self, id: Uuid) {
        if let Some(rt) = self.transfers.read().unwrap().get(&id) {
            rt.paused.store(false, Ordering::Relaxed);
            rt.progress.lock().unwrap().status = TransferStatus::Transferring;
            rt.notify.notify_waiters();
        }
    }

    pub fn cancel_transfer(&self, id: Uuid) {
        if let Some(rt) = self.transfers.read().unwrap().get(&id) {
            rt.cancelled.store(true, Ordering::Relaxed);
            rt.paused.store(false, Ordering::Relaxed);
            rt.progress.lock().unwrap().status = TransferStatus::Cancelled;
            rt.notify.notify_waiters();
        }
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        while let Ok((mut stream, remote_addr)) = listener.accept().await {
            Self::tune_tcp_stream(&stream);
            let engine = self.clone();
            tokio::spawn(async move {
                let mut kind = [0u8; 1];
                if stream.read_exact(&mut kind).await.is_err() {
                    return;
                }
                match kind[0] {
                    STREAM_TYPE_CONTROL => {
                        if let Err(e) = engine.handle_control_stream(stream, remote_addr).await {
                            tracing::debug!("Control stream closed: {e}");
                        }
                    }
                    STREAM_TYPE_DATA => {
                        if let Err(e) = engine.handle_data_stream(stream).await {
                            tracing::warn!("Data stream error: {e}");
                        }
                    }
                    _ => {}
                }
            });
        }
    }

    async fn handle_control_stream(
        self: Arc<Self>,
        mut stream: TcpStream,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        let (peer_id, peer_hostname, peer_pk, peer_eph, peer_nonce) =
            match read_control_msg(&mut stream).await? {
                ControlMessage::Hello {
                    device_id,
                    hostname,
                    public_key,
                    ephemeral_x25519,
                    nonce,
                    signature,
                    ..
                } => {
                    let sig_payload = Self::sign_hello_payload(&ephemeral_x25519, &nonce);
                    if !verify_ed25519_sig(&public_key, &sig_payload, &signature) {
                        return Err(CoreError::Auth("Invalid peer Ed25519 signature".into()));
                    }
                    (device_id, hostname, public_key, ephemeral_x25519, nonce)
                }
                other => {
                    return Err(CoreError::Protocol(format!("Expected Hello, got {other:?}")));
                }
            };

        let (my_hello, eph_priv, my_nonce) = self.make_hello()?;
        write_control_msg(&mut stream, &my_hello).await?;
        let session_key = derive_session_key(eph_priv, &peer_eph, &my_nonce, &peer_nonce)?;

        match read_control_msg(&mut stream).await? {
            ControlMessage::PairRequest {
                device_id,
                hostname,
                device_type,
                public_key,
                client_nonce,
            } => {
                if public_key != peer_pk {
                    write_control_msg(
                        &mut stream,
                        &ControlMessage::PairResult {
                            accepted: false,
                            reason: Some("Key mismatch".into()),
                        },
                    )
                    .await?;
                    return Err(CoreError::Auth("Key mismatch".into()));
                }

                let active_pin = {
                    let guard = self.active_pairing.lock().unwrap();
                    guard.as_ref().filter(|p| p.is_valid()).map(|p| p.pin.clone())
                };

                let Some(pin) = active_pin else {
                    write_control_msg(
                        &mut stream,
                        &ControlMessage::PairResult {
                            accepted: false,
                            reason: Some("Pairing mode is not active on target device".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                };

                let mut server_nonce = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut server_nonce);
                let sas = compute_sas(
                    &self.identity.public_key,
                    &public_key,
                    &client_nonce,
                    &server_nonce,
                );

                write_control_msg(
                    &mut stream,
                    &ControlMessage::PairChallenge {
                        server_nonce,
                        sas: sas.clone(),
                    },
                )
                .await?;

                if let ControlMessage::PairResponse { pin_hmac } =
                    read_control_msg(&mut stream).await?
                {
                    if verify_pin_hmac(&pin, &sas, &client_nonce, &server_nonce, &pin_hmac) {
                        self.trust_store.add_or_update(TrustedDevice {
                            device_id,
                            hostname,
                            device_type,
                            public_key_hex: hex::encode(public_key),
                            last_addr: Some(remote_addr),
                            paired_at_unix: 0,
                        })?;
                        *self.active_pairing.lock().unwrap() = None;
                        write_control_msg(
                            &mut stream,
                            &ControlMessage::PairResult {
                                accepted: true,
                                reason: None,
                            },
                        )
                        .await?;
                    } else {
                        write_control_msg(
                            &mut stream,
                            &ControlMessage::PairResult {
                                accepted: false,
                                reason: Some("Invalid PIN".into()),
                            },
                        )
                        .await?;
                    }
                }
                Ok(())
            }
            ControlMessage::TransferOffer {
                transfer_id,
                total_bytes,
                files,
            } => {
                let cfg = self.config.read().unwrap().clone();
                if cfg.trusted_only {
                    let trusted = self
                        .trust_store
                        .get(&peer_id)
                        .and_then(|d| d.public_key_bytes())
                        .map(|pk| pk.as_slice() == &peer_pk[..])
                        .unwrap_or(false);
                    if !trusted {
                        write_control_msg(
                            &mut stream,
                            &ControlMessage::Unauthorized {
                                reason: "Device is not paired/trusted".into(),
                            },
                        )
                        .await?;
                        return Err(CoreError::Unauthorized(peer_id));
                    }
                }

                let mut resume_files = Vec::with_capacity(files.len());
                let mut pre_completed_bytes = 0u64;
                let mut writers_to_insert = Vec::new();

                for f in &files {
                    let clean_rel = sanitize_rel_path(&f.rel_path)?;
                    let target = cfg.download_dir.join(&clean_rel);
                    match resolve_destination(&target, cfg.conflict_policy)? {
                        None => {
                            resume_files.push(FileResumeInfo {
                                file_id: f.file_id,
                                skip: true,
                                completed_bitset: Vec::new(),
                            });
                            pre_completed_bytes += f.size;
                        }
                        Some(final_dest) => {
                            let writer = PartFileWriter::open(
                                final_dest,
                                f.size,
                                f.chunk_size,
                                f.total_chunks,
                            )?;
                            pre_completed_bytes += writer.completed_bytes();
                            resume_files.push(FileResumeInfo {
                                file_id: f.file_id,
                                skip: false,
                                completed_bitset: writer.resume_bitset(),
                            });
                            writers_to_insert.push((f.file_id, writer));
                        }
                    }
                }

                let runtime = TransferRuntime::new(TransferProgress {
                    transfer_id,
                    peer_id,
                    peer_name: peer_hostname,
                    direction: TransferDirection::Receiving,
                    total_bytes,
                    transferred_bytes: pre_completed_bytes,
                    total_files: files.len(),
                    completed_files: 0,
                    status: TransferStatus::Transferring,
                    speed_bps: 0.0,
                    avg_speed_bps: 0.0,
                    eta_secs: None,
                    dest_dir: Some(cfg.download_dir.clone()),
                });

                {
                    let mut writers = self.active_recv_writers.write().unwrap();
                    for (fid, w) in writers_to_insert {
                        writers.insert((transfer_id, fid), w);
                    }
                }
                self.active_recv_sessions
                    .write()
                    .unwrap()
                    .insert(transfer_id, (session_key, runtime.clone()));
                self.transfers
                    .write()
                    .unwrap()
                    .insert(transfer_id, runtime.clone());

                write_control_msg(
                    &mut stream,
                    &ControlMessage::TransferDecision {
                        transfer_id,
                        accepted: true,
                        reason: None,
                        conflict_policy: cfg.conflict_policy,
                        resume_files,
                    },
                )
                .await?;

                loop {
                    match read_control_msg(&mut stream).await {
                        Ok(ControlMessage::TransferComplete { .. }) => {
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                            loop {
                                let all_ready = {
                                    let writers = self.active_recv_writers.read().unwrap();
                                    files.iter().all(|f| {
                                        writers
                                            .get(&(transfer_id, f.file_id))
                                            .map(|w| w.is_complete())
                                            .unwrap_or(true)
                                    })
                                };
                                if all_ready || tokio::time::Instant::now() >= deadline {
                                    break;
                                }
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(200),
                                    runtime.chunk_notify.notified(),
                                )
                                .await;
                            }

                            let mut all_ok = true;
                            let mut to_finalize = Vec::new();
                            {
                                let mut writers = self.active_recv_writers.write().unwrap();
                                for f in &files {
                                    if let Some(w) = writers.remove(&(transfer_id, f.file_id)) {
                                        if w.is_complete() {
                                            to_finalize.push(w);
                                        } else {
                                            let _ = w.persist_state();
                                            all_ok = false;
                                        }
                                    }
                                }
                            }

                            for w in to_finalize {
                                if w.finalize().is_ok() {
                                    runtime.files_done.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    all_ok = false;
                                }
                            }

                            runtime.progress.lock().unwrap().status = if all_ok {
                                TransferStatus::Completed
                            } else {
                                TransferStatus::Failed("Missing chunks on completion".into())
                            };

                            write_control_msg(
                                &mut stream,
                                &ControlMessage::TransferComplete {
                                    transfer_id,
                                    ok: all_ok,
                                },
                            )
                            .await?;
                            break;
                        }
                        Ok(ControlMessage::TransferControl { action, .. }) => match action {
                            ControlAction::Pause => self.pause_transfer(transfer_id),
                            ControlAction::Resume => self.resume_transfer(transfer_id),
                            ControlAction::Cancel => {
                                self.cancel_transfer(transfer_id);
                                break;
                            }
                        },
                        Ok(_) => {}
                        Err(_) => {
                            let writers = self.active_recv_writers.read().unwrap();
                            for f in &files {
                                if let Some(w) = writers.get(&(transfer_id, f.file_id)) {
                                    let _ = w.persist_state();
                                }
                            }
                            runtime.progress.lock().unwrap().status =
                                TransferStatus::Failed("Connection interrupted (resumable)".into());
                            break;
                        }
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_data_stream(self: Arc<Self>, mut stream: TcpStream) -> Result<()> {
        let mut tid_bytes = [0u8; 16];
        stream.read_exact(&mut tid_bytes).await?;
        let transfer_id = Uuid::from_bytes(tid_bytes);

        let mut auth_hmac = [0u8; 32];
        stream.read_exact(&mut auth_hmac).await?;

        let (session_key, runtime) = {
            let guard = self.active_recv_sessions.read().unwrap();
            guard
                .get(&transfer_id)
                .cloned()
                .ok_or_else(|| CoreError::Unauthorized("Unknown transfer session".into()))?
        };

        let expected_auth = Self::compute_stream_auth(&session_key, &transfer_id);
        let auth_ok = expected_auth.len() == auth_hmac.len()
            && expected_auth
                .iter()
                .zip(auth_hmac.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if !auth_ok {
            return Err(CoreError::Unauthorized("Invalid data stream HMAC".into()));
        }

        let aead_key = make_aead_key(&session_key)?;

        while let Some(hdr) = read_chunk_header(&mut stream).await? {
            let mut payload = vec![0u8; hdr.payload_len as usize];
            if !payload.is_empty() {
                stream.read_exact(&mut payload).await?;
            }

            let decrypted = if (hdr.flags & FLAG_ENCRYPTED_AEAD) != 0 {
                decrypt_chunk_in_place(&aead_key, &hdr, &mut payload)?.to_vec()
            } else {
                payload
            };

            let raw = if (hdr.flags & FLAG_COMPRESSED_ZSTD) != 0 {
                zstd::bulk::decompress(&decrypted, 16 * 1024 * 1024)
                    .map_err(|e| CoreError::Protocol(format!("Decompression failed: {e}")))?
            } else {
                decrypted
            };

            if (hdr.flags & FLAG_ENCRYPTED_AEAD) != 0 || hdr.sha256_hash != [0u8; 32] {
                let actual_hash = digest(&SHA256, &raw);
                if actual_hash.as_ref() != &hdr.sha256_hash {
                    return Err(CoreError::Protocol(format!(
                        "SHA-256 mismatch on file {} chunk {}",
                        hdr.file_id, hdr.chunk_index
                    )));
                }
            }

            let writer = {
                let guard = self.active_recv_writers.read().unwrap();
                guard.get(&(hdr.transfer_id, hdr.file_id)).cloned()
            };
            if let Some(w) = writer {
                let raw_len = raw.len() as u64;
                let chunk_idx = hdr.chunk_index;
                let offset = hdr.offset;
                tokio::task::spawn_blocking(move || w.write_chunk(chunk_idx, offset, &raw))
                    .await
                    .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))??;
                runtime.bytes_done.fetch_add(raw_len, Ordering::Relaxed);
                runtime.chunk_notify.notify_waiters();
            }
        }
        Ok(())
    }
}
