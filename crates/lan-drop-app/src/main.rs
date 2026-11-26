use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Json},
    routing::{get, post},
    Router,
};
use futures_util::StreamExt;
use lan_drop_core::config::{CompressionMode, ConflictPolicy, TransferConfig, TransportMode};
use lan_drop_core::discovery::{DiscoveredPeer, DiscoveryService};
use lan_drop_core::pairing_auth::parse_pair_uri;
use lan_drop_core::qr::encode_qr_svg;
use lan_drop_core::storage::{resolve_destination, sanitize_rel_path};
use lan_drop_core::transfer_engine::{TransferDirection, TransferEngine, TransferStatus};
use lan_drop_core::wifi_direct::{
    list_local_ips, start_wifi_hotspot, stop_wifi_hotspot, LocalInterfaceIp, WifiHotspotInfo,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
#[cfg(not(target_os = "linux"))]
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use tokio::io::AsyncWriteExt;
use tokio::runtime::Runtime;
use uuid::Uuid;
use wry::WebViewBuilder;
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;

#[derive(Clone, Serialize)]
struct WebShareUiInfo {
    active: bool,
    url: String,
    token: String,
    qr_svg: Option<String>,
    shared_files: Vec<String>,
}

struct WebShareRuntime {
    active: bool,
    token: String,
    url: String,
    qr_svg: Option<String>,
    shared_files: Vec<PathBuf>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Clone)]
struct AppState {
    engine: Arc<TransferEngine>,
    discovery_rx: tokio::sync::watch::Receiver<Vec<DiscoveredPeer>>,
    banner: Arc<Mutex<Option<String>>>,
    dropped_paths: Arc<Mutex<Vec<PathBuf>>>,
    hotspot: Arc<Mutex<Option<WifiHotspotInfo>>>,
    web_share: Arc<Mutex<WebShareRuntime>>,
}

#[derive(Serialize)]
struct UiTrusted {
    device_id: String,
    hostname: String,
    device_type: String,
    last_addr: Option<String>,
    online_addr: Option<String>,
    online: bool,
}

#[derive(Serialize)]
struct UiDiscovered {
    device_id: String,
    hostname: String,
    device_type: String,
    addr: String,
}

#[derive(Serialize)]
struct UiTransfer {
    transfer_id: Uuid,
    peer_name: String,
    direction: String,
    total_bytes: u64,
    transferred_bytes: u64,
    total_files: usize,
    status: String,
    speed_bps: f64,
    avg_speed_bps: f64,
    eta_secs: Option<u64>,
    dest_dir: Option<String>,
}

#[derive(Serialize)]
struct UiState {
    hostname: String,
    port: u16,
    fingerprint: String,
    trusted_only: bool,
    conflict_policy: String,
    compression: String,
    transport_mode: String,
    max_concurrent_streams: usize,
    download_dir: String,
    banner: Option<String>,
    dropped_paths: Vec<String>,
    local_ips: Vec<LocalInterfaceIp>,
    hotspot: Option<WifiHotspotInfo>,
    web_share: WebShareUiInfo,
    trusted: Vec<UiTrusted>,
    discovered: Vec<UiDiscovered>,
    transfers: Vec<UiTransfer>,
}

#[derive(Deserialize)]
struct SettingsReq {
    trusted_only: bool,
    conflict_policy: String,
    compression: String,
    transport_mode: String,
    max_concurrent_streams: usize,
}

#[derive(Deserialize)]
struct PairConnectReq {
    addr: String,
    pin: String,
}

#[derive(Deserialize)]
struct PairUriReq {
    uri: String,
}

#[derive(Deserialize)]
struct SendReq {
    peer_id: String,
    addr: String,
    extra_addr: Option<String>,
}

#[derive(Deserialize)]
struct RevokeReq {
    device_id: String,
}

#[derive(Deserialize)]
struct ControlReq {
    id: Uuid,
    action: String,
}

#[derive(Deserialize)]
struct OpenFolderReq {
    path: String,
}

fn collect_addrs(primary: &str, extra: Option<&str>) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    if let Ok(a) = primary.trim().parse::<SocketAddr>() {
        addrs.push(a);
    }
    if let Some(ex) = extra {
        let trimmed = ex.trim();
        if !trimmed.is_empty() {
            if let Ok(a) = trimmed.parse::<SocketAddr>() {
                addrs.push(a);
            }
        }
    }
    addrs
}

async fn get_state(State(st): State<AppState>) -> Json<UiState> {
    let cfg = st.engine.config.read().unwrap().clone();
    let discovered = st.discovery_rx.borrow().clone();
    let trusted_raw = st.engine.trust_store.list();

    let trusted = trusted_raw
        .into_iter()
        .map(|d| {
            let online_peer = discovered.iter().find(|p| p.device_id == d.device_id);
            UiTrusted {
                device_id: d.device_id,
                hostname: d.hostname,
                device_type: d.device_type,
                last_addr: d.last_addr.map(|a| a.to_string()),
                online_addr: online_peer.map(|p| p.addr.to_string()),
                online: online_peer.is_some(),
            }
        })
        .collect();

    let disc_list = discovered
        .into_iter()
        .filter(|p| !st.engine.trust_store.is_trusted(&p.device_id))
        .map(|p| UiDiscovered {
            device_id: p.device_id,
            hostname: p.hostname,
            device_type: p.device_type,
            addr: p.addr.to_string(),
        })
        .collect();

    let transfers = st
        .engine
        .list_transfers()
        .into_iter()
        .map(|t| UiTransfer {
            transfer_id: t.transfer_id,
            peer_name: t.peer_name,
            direction: match t.direction {
                TransferDirection::Sending => "Sending".into(),
                TransferDirection::Receiving => "Receiving".into(),
            },
            total_bytes: t.total_bytes,
            transferred_bytes: t.transferred_bytes,
            total_files: t.total_files,
            status: match t.status {
                TransferStatus::Queued => "Queued".into(),
                TransferStatus::Transferring => "Transferring".into(),
                TransferStatus::Paused => "Paused".into(),
                TransferStatus::Completed => "Completed".into(),
                TransferStatus::Cancelled => "Cancelled".into(),
                TransferStatus::Failed(e) => format!("Failed: {e}"),
            },
            speed_bps: t.speed_bps,
            avg_speed_bps: t.avg_speed_bps,
            eta_secs: t.eta_secs,
            dest_dir: t.dest_dir.map(|p| p.display().to_string()),
        })
        .collect();

    Json(UiState {
        hostname: st.engine.identity.hostname.clone(),
        port: st.engine.local_addr().port(),
        fingerprint: st.engine.identity.fingerprint_short(),
        trusted_only: cfg.trusted_only,
        conflict_policy: format!("{:?}", cfg.conflict_policy),
        compression: format!("{:?}", cfg.compression),
        transport_mode: format!("{:?}", cfg.transport_mode),
        max_concurrent_streams: cfg.max_concurrent_streams,
        download_dir: cfg.download_dir.display().to_string(),
        banner: st.banner.lock().unwrap().clone(),
        dropped_paths: st
            .dropped_paths
            .lock()
            .unwrap()
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        local_ips: list_local_ips(),
        hotspot: st.hotspot.lock().unwrap().clone(),
        web_share: {
            let ws = st.web_share.lock().unwrap();
            WebShareUiInfo {
                active: ws.active,
                url: ws.url.clone(),
                token: ws.token.clone(),
                qr_svg: ws.qr_svg.clone(),
                shared_files: ws
                    .shared_files
                    .iter()
                    .map(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| p.display().to_string())
                    })
                    .collect(),
            }
        },
        trusted,
        discovered: disc_list,
        transfers,
    })
}

async fn post_settings(State(st): State<AppState>, Json(req): Json<SettingsReq>) -> Json<serde_json::Value> {
    let mut cfg = st.engine.config.write().unwrap();
    cfg.trusted_only = req.trusted_only;
    cfg.conflict_policy = match req.conflict_policy.as_str() {
        "Overwrite" => ConflictPolicy::Overwrite,
        "Skip" => ConflictPolicy::Skip,
        _ => ConflictPolicy::AutoRename,
    };
    cfg.compression = if req.compression == "FastAdaptive" {
        CompressionMode::FastAdaptive
    } else {
        CompressionMode::Disabled
    };
    cfg.transport_mode = if req.transport_mode == "ZeroCopyFastPath" {
        TransportMode::ZeroCopyFastPath
    } else {
        TransportMode::EncryptedAead
    };
    cfg.max_concurrent_streams = req.max_concurrent_streams.clamp(1, 32);
    Json(serde_json::json!({ "ok": true }))
}

async fn post_pair_start(State(st): State<AppState>) -> Json<serde_json::Value> {
    let adv_ip = list_local_ips()
        .into_iter()
        .next()
        .map(|i| SocketAddr::new(i.ip, st.engine.local_addr().port()));
    let (pin, qr) = st.engine.start_pairing(adv_ip);
    let qr_svg = encode_qr_svg(&qr);
    Json(serde_json::json!({ "pin": pin, "qr": qr, "qr_svg": qr_svg }))
}

async fn post_pair_connect(State(st): State<AppState>, Json(req): Json<PairConnectReq>) -> Json<serde_json::Value> {
    match req.addr.trim().parse::<SocketAddr>() {
        Ok(addr) => {
            let eng = st.engine.clone();
            let banner = st.banner.clone();
            let pin = req.pin;
            tokio::spawn(async move {
                match eng.pair_with_peer(addr, &pin).await {
                    Ok(dev) => *banner.lock().unwrap() = Some(format!("Paired with {}", dev.hostname)),
                    Err(e) => *banner.lock().unwrap() = Some(format!("Pairing failed: {e}")),
                }
            });
        }
        Err(_) => *st.banner.lock().unwrap() = Some("Invalid IP:Port address".into()),
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_pair_uri(State(st): State<AppState>, Json(req): Json<PairUriReq>) -> Json<serde_json::Value> {
    if let Some((_id, addr, pin)) = parse_pair_uri(req.uri.trim()) {
        let eng = st.engine.clone();
        let banner = st.banner.clone();
        tokio::spawn(async move {
            match eng.pair_with_peer(addr, &pin).await {
                Ok(dev) => *banner.lock().unwrap() = Some(format!("Paired with {}", dev.hostname)),
                Err(e) => *banner.lock().unwrap() = Some(format!("Pairing failed: {e}")),
            }
        });
    } else {
        *st.banner.lock().unwrap() = Some("Invalid QR URI".into());
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_wifi_start(State(st): State<AppState>) -> Json<serde_json::Value> {
    let hotspot_slot = st.hotspot.clone();
    let banner = st.banner.clone();
    tokio::task::spawn_blocking(move || match start_wifi_hotspot() {
        Ok(info) => {
            *hotspot_slot.lock().unwrap() = Some(info);
            *banner.lock().unwrap() = Some("Wi-Fi Direct P2P Hotspot active".into());
        }
        Err(e) => {
            *banner.lock().unwrap() = Some(format!("{e}"));
        }
    })
    .await
    .ok();
    Json(serde_json::json!({ "ok": true }))
}

async fn post_wifi_stop(State(st): State<AppState>) -> Json<serde_json::Value> {
    let _ = tokio::task::spawn_blocking(stop_wifi_hotspot).await;
    *st.hotspot.lock().unwrap() = None;
    *st.banner.lock().unwrap() = Some("Wi-Fi Direct Hotspot stopped".into());
    Json(serde_json::json!({ "ok": true }))
}

async fn post_send_files(State(st): State<AppState>, Json(req): Json<SendReq>) -> Json<serde_json::Value> {
    let addrs = collect_addrs(&req.addr, req.extra_addr.as_deref());
    if !addrs.is_empty() {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            let eng = st.engine.clone();
            let banner = st.banner.clone();
            tokio::spawn(async move {
                if let Err(e) = eng.send_paths_multipath(&req.peer_id, &addrs, &files).await {
                    *banner.lock().unwrap() = Some(format!("Send error: {e}"));
                }
            });
        }
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_send_folder(State(st): State<AppState>, Json(req): Json<SendReq>) -> Json<serde_json::Value> {
    let addrs = collect_addrs(&req.addr, req.extra_addr.as_deref());
    if !addrs.is_empty() {
        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
            let eng = st.engine.clone();
            let banner = st.banner.clone();
            tokio::spawn(async move {
                if let Err(e) = eng.send_paths_multipath(&req.peer_id, &addrs, &[folder]).await {
                    *banner.lock().unwrap() = Some(format!("Send error: {e}"));
                }
            });
        }
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_revoke(State(st): State<AppState>, Json(req): Json<RevokeReq>) -> Json<serde_json::Value> {
    let _ = st.engine.trust_store.remove(&req.device_id);
    Json(serde_json::json!({ "ok": true }))
}

async fn post_pick_dest(State(st): State<AppState>) -> Json<serde_json::Value> {
    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
        st.engine.config.write().unwrap().download_dir = folder;
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_transfer_ctrl(State(st): State<AppState>, Json(req): Json<ControlReq>) -> Json<serde_json::Value> {
    match req.action.as_str() {
        "pause" => st.engine.pause_transfer(req.id),
        "resume" => st.engine.resume_transfer(req.id),
        "cancel" => st.engine.cancel_transfer(req.id),
        _ => {}
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_open_folder(Json(req): Json<OpenFolderReq>) -> Json<serde_json::Value> {
    let p = PathBuf::from(req.path);
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(&p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(&p).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(&p).spawn();
    Json(serde_json::json!({ "ok": true }))
}

async fn post_dropped_send(State(st): State<AppState>, Json(req): Json<SendReq>) -> Json<serde_json::Value> {
    let paths = {
        let mut guard = st.dropped_paths.lock().unwrap();
        std::mem::take(&mut *guard)
    };
    let addrs = collect_addrs(&req.addr, req.extra_addr.as_deref());
    if !paths.is_empty() && !addrs.is_empty() {
        let eng = st.engine.clone();
        let banner = st.banner.clone();
        tokio::spawn(async move {
            if let Err(e) = eng.send_paths_multipath(&req.peer_id, &addrs, &paths).await {
                *banner.lock().unwrap() = Some(format!("Send error: {e}"));
            }
        });
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_dropped_clear(State(st): State<AppState>) -> Json<serde_json::Value> {
    st.dropped_paths.lock().unwrap().clear();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct WebTokenQuery {
    token: Option<String>,
    name: Option<String>,
}

fn check_web_token(st: &AppState, q: &WebTokenQuery) -> bool {
    let ws = st.web_share.lock().unwrap();
    ws.active && q.token.as_deref() == Some(ws.token.as_str())
}

async fn web_portal_info(
    State(st): State<AppState>,
    Query(q): Query<WebTokenQuery>,
) -> impl IntoResponse {
    if !check_web_token(&st, &q) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "Unauthorized" }))).into_response();
    }
    let files: Vec<serde_json::Value> = {
        let ws = st.web_share.lock().unwrap();
        ws.shared_files
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| {
                let meta = std::fs::metadata(p).ok()?;
                let name = p.file_name()?.to_string_lossy().to_string();
                Some(serde_json::json!({ "index": idx, "name": name, "size": meta.len() }))
            })
            .collect()
    };
    Json(serde_json::json!({
        "hostname": st.engine.identity.hostname,
        "files": files
    }))
    .into_response()
}

async fn web_portal_upload(
    State(st): State<AppState>,
    Query(q): Query<WebTokenQuery>,
    body: Body,
) -> impl IntoResponse {
    if !check_web_token(&st, &q) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let raw_name = q.name.unwrap_or_else(|| "upload.bin".to_string());
    let Ok(clean_rel) = sanitize_rel_path(&raw_name) else {
        return (StatusCode::BAD_REQUEST, "Invalid file name").into_response();
    };
    let (dl_dir, policy) = {
        let cfg = st.engine.config.read().unwrap();
        (cfg.download_dir.clone(), cfg.conflict_policy)
    };
    let target = dl_dir.join(&clean_rel);
    let Ok(dest_opt) = resolve_destination(&target, policy) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Resolve destination failed").into_response();
    };
    let Some(dest) = dest_opt else {
        return (StatusCode::OK, "Skipped").into_response();
    };
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(mut file) = tokio::fs::File::create(&dest).await else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Create file failed").into_response();
    };

    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                if file.write_all(&chunk).await.is_err() {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Write failed").into_response();
                }
            }
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "Stream interrupted").into_response();
            }
        }
    }
    let _ = file.flush().await;
    *st.banner.lock().unwrap() = Some(format!(
        "Received via Browser: {}",
        dest.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
    ));
    (StatusCode::OK, "OK").into_response()
}

async fn web_portal_download(
    State(st): State<AppState>,
    AxumPath(idx): AxumPath<usize>,
    Query(q): Query<WebTokenQuery>,
) -> impl IntoResponse {
    if !check_web_token(&st, &q) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let path_opt = {
        let ws = st.web_share.lock().unwrap();
        ws.shared_files.get(idx).cloned()
    };
    let Some(path) = path_opt else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file.bin".into());

    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, "Cannot open file").into_response();
    };

    let stream = futures_util::stream::unfold(file, |mut f| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 256 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });

    let disp = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, disp),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

async fn post_web_share_start(State(st): State<AppState>) -> Json<serde_json::Value> {
    {
        let mut ws = st.web_share.lock().unwrap();
        if let Some(tx) = ws.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    let listener = match tokio::net::TcpListener::bind("0.0.0.0:48233").await {
        Ok(l) => l,
        Err(_) => match tokio::net::TcpListener::bind("0.0.0.0:0").await {
            Ok(l) => l,
            Err(e) => {
                *st.banner.lock().unwrap() = Some(format!("Failed to start Web Share: {e}"));
                return Json(serde_json::json!({ "ok": false }));
            }
        },
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(48233);
    let ip = list_local_ips()
        .into_iter()
        .next()
        .map(|i| i.ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let pin: u32 = rand::thread_rng().gen_range(100_000..1_000_000);
    let token = format!("{pin:06}");
    let url = format!("http://{ip}:{port}/?token={token}");
    let qr_svg = encode_qr_svg(&url);

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    {
        let mut ws = st.web_share.lock().unwrap();
        ws.active = true;
        ws.token = token;
        ws.url = url;
        ws.qr_svg = qr_svg;
        ws.shutdown_tx = Some(tx);
    }

    let portal_state = st.clone();
    tokio::spawn(async move {
        let app = Router::new()
            .route("/", get(|| async { Html(include_str!("web_portal.html")) }))
            .route("/api/info", get(web_portal_info))
            .route("/api/upload", post(web_portal_upload))
            .route("/api/download/{idx}", get(web_portal_download))
            .layer(DefaultBodyLimit::disable())
            .with_state(portal_state);

        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });

    Json(serde_json::json!({ "ok": true }))
}

async fn post_web_share_stop(State(st): State<AppState>) -> Json<serde_json::Value> {
    let mut ws = st.web_share.lock().unwrap();
    if let Some(tx) = ws.shutdown_tx.take() {
        let _ = tx.send(());
    }
    ws.active = false;
    ws.url.clear();
    ws.qr_svg = None;
    Json(serde_json::json!({ "ok": true }))
}

async fn post_web_share_add_files(State(st): State<AppState>) -> Json<serde_json::Value> {
    if let Some(files) = rfd::FileDialog::new().pick_files() {
        let mut ws = st.web_share.lock().unwrap();
        ws.shared_files.extend(files);
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_web_share_clear_files(State(st): State<AppState>) -> Json<serde_json::Value> {
    st.web_share.lock().unwrap().shared_files.clear();
    Json(serde_json::json!({ "ok": true }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let rt = Arc::new(Runtime::new()?);

    if args.get(1).map(|s| s.as_str()) == Some("benchmark") {
        let mut size_mb = 256usize;
        let mut streams = 8usize;
        let mut zero_copy = false;
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--size-mb" if i + 1 < args.len() => {
                    size_mb = args[i + 1].parse().unwrap_or(256);
                    i += 2;
                }
                "--streams" if i + 1 < args.len() => {
                    streams = args[i + 1].parse().unwrap_or(8);
                    i += 2;
                }
                "--zero-copy" => {
                    zero_copy = true;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        rt.block_on(run_benchmark(size_mb, streams, zero_copy))?;
        return Ok(());
    }

    if args.get(1).map(|s| s.as_str()) == Some("headless") {
        let port = args
            .windows(2)
            .find(|w| w[0] == "--port")
            .and_then(|w| w[1].parse().ok())
            .unwrap_or(48231);
        rt.block_on(async move {
            let mut cfg = TransferConfig::default();
            cfg.listen_port = port;
            let engine = TransferEngine::start(cfg).await?;
            let _discovery = DiscoveryService::start(&engine.identity, engine.local_addr().port())?;
            println!(
                "LAN Drop headless listening on {} | ID: {} | FP: {}",
                engine.local_addr(),
                engine.identity.device_id,
                engine.identity.fingerprint_short()
            );
            let (pin, qr) = engine.start_pairing(None);
            println!("Pairing active (120s) -> PIN: {pin}\nQR URI: {qr}");
            tokio::signal::ctrl_c().await?;
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
        return Ok(());
    }

    let cfg = TransferConfig::default();
    let engine = rt.block_on(TransferEngine::start(cfg))?;
    let discovery = DiscoveryService::start(&engine.identity, engine.local_addr().port())?;
    let dropped_paths = Arc::new(Mutex::new(Vec::new()));
    let state = AppState {
        engine: engine.clone(),
        discovery_rx: discovery.subscribe(),
        banner: Arc::new(Mutex::new(None)),
        dropped_paths: dropped_paths.clone(),
        hotspot: Arc::new(Mutex::new(None)),
        web_share: Arc::new(Mutex::new(WebShareRuntime {
            active: false,
            token: String::new(),
            url: String::new(),
            qr_svg: None,
            shared_files: Vec::new(),
            shutdown_tx: None,
        })),
    };

    let ui_addr: SocketAddr = rt.block_on(async move {
        let app = Router::new()
            .route("/", get(|| async { Html(include_str!("ui.html")) }))
            .route("/api/state", get(get_state))
            .route("/api/settings", post(post_settings))
            .route("/api/pair/start", post(post_pair_start))
            .route("/api/pair/connect", post(post_pair_connect))
            .route("/api/pair/uri", post(post_pair_uri))
            .route("/api/wifi-direct/start", post(post_wifi_start))
            .route("/api/wifi-direct/stop", post(post_wifi_stop))
            .route("/api/web-share/start", post(post_web_share_start))
            .route("/api/web-share/stop", post(post_web_share_stop))
            .route("/api/web-share/add-files", post(post_web_share_add_files))
            .route("/api/web-share/clear-files", post(post_web_share_clear_files))
            .route("/api/send-files", post(post_send_files))
            .route("/api/send-folder", post(post_send_folder))
            .route("/api/revoke", post(post_revoke))
            .route("/api/pick-dest", post(post_pick_dest))
            .route("/api/transfer/control", post(post_transfer_ctrl))
            .route("/api/open-folder", post(post_open_folder))
            .route("/api/dropped/send", post(post_dropped_send))
            .route("/api/dropped/clear", post(post_dropped_clear))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok::<SocketAddr, std::io::Error>(addr)
    })?;

    let drop_store = dropped_paths.clone();

    #[cfg(target_os = "linux")]
    {
        use gtk::prelude::*;
        gtk::init()?;
        let window = gtk::Window::new(gtk::WindowType::Toplevel);
        window.set_title("LAN Drop — High-Speed P2P Transfer");
        window.set_default_size(1140, 740);
        let vbox = gtk::Box::new(gtk::Orientation::Vertical, 0);
        window.add(&vbox);

        let _webview = WebViewBuilder::new()
            .with_url(format!("http://{ui_addr}"))
            .with_drag_drop_handler(move |event| {
                if let wry::DragDropEvent::Drop { paths, .. } = event {
                    let mut guard = drop_store.lock().unwrap();
                    guard.extend(paths);
                }
                true
            })
            .build_gtk(&vbox)?;

        window.connect_delete_event(|_, _| {
            gtk::main_quit();
            gtk::glib::Propagation::Proceed
        });
        window.show_all();
        gtk::main();
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let event_loop = EventLoop::new();
        let window = WindowBuilder::new()
            .with_title("LAN Drop — High-Speed P2P Transfer")
            .build(&event_loop)?;
        let _webview = WebViewBuilder::new()
            .with_url(format!("http://{ui_addr}"))
            .with_drag_drop_handler(move |event| {
                if let wry::DragDropEvent::Drop { paths, .. } = event {
                    let mut guard = drop_store.lock().unwrap();
                    guard.extend(paths);
                }
                true
            })
            .build(&window)?;

        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            if let Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } = event
            {
                *control_flow = ControlFlow::Exit;
            }
        });
    }
}

async fn run_benchmark(
    size_mb: usize,
    streams: usize,
    zero_copy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("landrop_bench_{}", Uuid::new_v4()));
    let tmp_sender = base.join("sender");
    let tmp_recv = base.join("recv");
    let tmp_src = base.join("src");
    std::fs::create_dir_all(&tmp_src)?;

    let mut cfg_sender = TransferConfig::default();
    cfg_sender.listen_port = 0;
    cfg_sender.data_dir = tmp_sender.join("data");
    cfg_sender.download_dir = tmp_sender.join("dl");
    cfg_sender.max_concurrent_streams = streams;
    cfg_sender.transport_mode = if zero_copy {
        TransportMode::ZeroCopyFastPath
    } else {
        TransportMode::EncryptedAead
    };

    let mut cfg_recv = TransferConfig::default();
    cfg_recv.listen_port = 0;
    cfg_recv.data_dir = tmp_recv.join("data");
    cfg_recv.download_dir = tmp_recv.join("dl");
    cfg_recv.conflict_policy = ConflictPolicy::Overwrite;
    cfg_recv.max_concurrent_streams = streams;

    let sender = TransferEngine::start(cfg_sender).await?;
    let receiver = TransferEngine::start(cfg_recv).await?;

    let recv_addr: SocketAddr = format!("127.0.0.1:{}", receiver.local_addr().port()).parse()?;
    let (pin, _qr) = receiver.start_pairing(Some(recv_addr));
    let paired = sender.pair_with_peer(recv_addr, &pin).await?;

    let payload_path = tmp_src.join("bench_payload.bin");
    {
        let mut f = std::fs::File::create(&payload_path)?;
        let block = vec![0xA5u8; 1024 * 1024];
        for _ in 0..size_mb {
            f.write_all(&block)?;
        }
        f.sync_all()?;
    }

    let mode_label = if zero_copy { "ZeroCopyFastPath" } else { "EncryptedAead" };
    println!("Starting benchmark ({mode_label}): {size_mb} MB, {streams} parallel streams...");
    let t0 = Instant::now();
    sender
        .send_paths(&paired.device_id, recv_addr, &[payload_path])
        .await?;
    let elapsed = t0.elapsed().as_secs_f64();
    let mb_per_sec = size_mb as f64 / elapsed;
    let gbps = (mb_per_sec * 8.0) / 1000.0;

    println!("Benchmark complete in {elapsed:.3}s -> Throughput: {mb_per_sec:.2} MB/s ({gbps:.2} Gbps)");
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_web_portal_upload_and_download() {
        let base = std::env::temp_dir().join(format!("landrop_web_test_{}", Uuid::new_v4()));
        let dl_dir = base.join("downloads");
        let src_dir = base.join("src");
        std::fs::create_dir_all(&dl_dir).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();

        let shared_file = src_dir.join("shared_doc.txt");
        std::fs::write(&shared_file, b"hello from pc host!").unwrap();

        let mut cfg = TransferConfig::default();
        cfg.listen_port = 0;
        cfg.data_dir = base.join("data");
        cfg.download_dir = dl_dir.clone();
        let engine = TransferEngine::start(cfg).await.unwrap();
        let discovery = DiscoveryService::start(&engine.identity, engine.local_addr().port()).unwrap();

        let state = AppState {
            engine,
            discovery_rx: discovery.subscribe(),
            banner: Arc::new(Mutex::new(None)),
            dropped_paths: Arc::new(Mutex::new(Vec::new())),
            hotspot: Arc::new(Mutex::new(None)),
            web_share: Arc::new(Mutex::new(WebShareRuntime {
                active: true,
                token: "123456".to_string(),
                url: String::new(),
                qr_svg: None,
                shared_files: vec![shared_file],
                shutdown_tx: None,
            })),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", get(|| async { Html(include_str!("web_portal.html")) }))
            .route("/api/info", get(web_portal_info))
            .route("/api/upload", post(web_portal_upload))
            .route("/api/download/{idx}", get(web_portal_download))
            .layer(DefaultBodyLimit::disable())
            .with_state(state);

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Test unauthorized request is rejected (401)
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /api/info?token=000000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"));

        // 2. Test upload via HTTP POST
        let payload = b"uploaded-from-browser-without-app";
        let req = format!(
            "POST /api/upload?token=123456&name=phone_photo.bin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(req.as_bytes()).await.unwrap();
        s2.write_all(payload).await.unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200"));
        assert_eq!(std::fs::read(dl_dir.join("phone_photo.bin")).unwrap(), payload);

        // 3. Test download via HTTP GET
        let mut s3 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s3.write_all(b"GET /api/download/0?token=123456 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).await.unwrap();
        assert!(resp3.starts_with("HTTP/1.1 200"));
        assert!(resp3.contains("hello from pc host!"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
