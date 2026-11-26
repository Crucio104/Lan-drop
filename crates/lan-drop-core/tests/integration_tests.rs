use lan_drop_core::config::{ConflictPolicy, TransferConfig, TransportMode};
use lan_drop_core::pairing_auth::{parse_pair_uri, TrustStore};
use lan_drop_core::qr::encode_qr_svg;
use lan_drop_core::storage::{part_and_state_paths, sanitize_rel_path, PartFileWriter};
use lan_drop_core::transfer_engine::TransferEngine;
use ring::digest::{digest, SHA256};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("landrop_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_config(dir: &Path) -> TransferConfig {
    let mut cfg = TransferConfig::default();
    cfg.listen_port = 0;
    cfg.data_dir = dir.join("data");
    cfg.download_dir = dir.join("downloads");
    cfg.max_concurrent_streams = 4;
    cfg
}

#[test]
fn test_sanitize_rel_path_blocks_traversal() {
    assert!(sanitize_rel_path("../etc/passwd").is_err());
    assert!(sanitize_rel_path("/abs/path").is_err());
    assert!(sanitize_rel_path("a/../../b").is_err());
    assert_eq!(
        sanitize_rel_path("folder/sub/file.txt").unwrap(),
        PathBuf::from("folder/sub/file.txt")
    );
}

#[tokio::test]
async fn test_pairing_and_unauthorized_rejection() {
    let tmp_a = TestDir::new();
    let tmp_b = TestDir::new();
    let tmp_src = TestDir::new();

    let eng_a = TransferEngine::start(test_config(tmp_a.path())).await.unwrap();
    let eng_b = TransferEngine::start(test_config(tmp_b.path())).await.unwrap();

    let addr_b: SocketAddr = format!("127.0.0.1:{}", eng_b.local_addr().port())
        .parse()
        .unwrap();

    let fpath = tmp_src.path().join("secret.txt");
    std::fs::write(&fpath, b"hello").unwrap();

    let unauth_res = eng_a
        .send_paths(&eng_b.identity.device_id, addr_b, &[fpath.clone()])
        .await;
    assert!(unauth_res.is_err());

    let (pin, qr) = eng_b.start_pairing(Some(addr_b));
    let (parsed_id, parsed_addr, parsed_pin) = parse_pair_uri(&qr).unwrap();
    assert_eq!(parsed_id, eng_b.identity.device_id);
    assert_eq!(parsed_addr, addr_b);
    assert_eq!(parsed_pin, pin);

    if pin != "000000" {
        assert!(eng_a.pair_with_peer(addr_b, "000000").await.is_err());
    }

    let dev = eng_a.pair_with_peer(addr_b, &pin).await.unwrap();
    assert_eq!(dev.device_id, eng_b.identity.device_id);
    assert!(eng_a.trust_store.is_trusted(&eng_b.identity.device_id));
    assert!(eng_b.trust_store.is_trusted(&eng_a.identity.device_id));

    let reloaded = TrustStore::load(&tmp_a.path().join("data")).unwrap();
    assert!(reloaded.is_trusted(&eng_b.identity.device_id));

    assert!(eng_a.trust_store.remove(&eng_b.identity.device_id).unwrap());
    assert!(!eng_a.trust_store.is_trusted(&eng_b.identity.device_id));
}

#[tokio::test]
async fn test_large_file_and_nested_folders_transfer() {
    let tmp_a = TestDir::new();
    let tmp_b = TestDir::new();
    let tmp_src = TestDir::new();

    let eng_a = TransferEngine::start(test_config(tmp_a.path())).await.unwrap();
    let eng_b = TransferEngine::start(test_config(tmp_b.path())).await.unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{}", eng_b.local_addr().port())
        .parse()
        .unwrap();

    let (pin, _) = eng_b.start_pairing(Some(addr_b));
    eng_a.pair_with_peer(addr_b, &pin).await.unwrap();

    let root_folder = tmp_src.path().join("project_bundle");
    let sub_folder = root_folder.join("assets/nested");
    std::fs::create_dir_all(&sub_folder).unwrap();

    let big_file = root_folder.join("big_video.bin");
    let mut expected_bytes = Vec::with_capacity(20 * 1024 * 1024);
    for i in 0..(20 * 1024 * 1024) {
        expected_bytes.push((i % 251) as u8);
    }
    std::fs::write(&big_file, &expected_bytes).unwrap();
    let expected_hash = digest(&SHA256, &expected_bytes);

    let nested_file = sub_folder.join("notes.txt");
    std::fs::write(&nested_file, b"nested content 123").unwrap();
    let empty_file = sub_folder.join("empty.dat");
    std::fs::write(&empty_file, b"").unwrap();

    eng_a
        .send_paths(&eng_b.identity.device_id, addr_b, &[root_folder])
        .await
        .unwrap();

    let dl = tmp_b.path().join("downloads").join("project_bundle");
    let recv_big = std::fs::read(dl.join("big_video.bin")).unwrap();
    assert_eq!(digest(&SHA256, &recv_big).as_ref(), expected_hash.as_ref());
    assert_eq!(
        std::fs::read(dl.join("assets/nested/notes.txt")).unwrap(),
        b"nested content 123"
    );
    assert_eq!(
        std::fs::read(dl.join("assets/nested/empty.dat")).unwrap(),
        b""
    );
}

#[tokio::test]
async fn test_resume_from_partial_chunks() {
    let tmp_a = TestDir::new();
    let tmp_b = TestDir::new();
    let tmp_src = TestDir::new();

    let mut cfg_b = test_config(tmp_b.path());
    cfg_b.conflict_policy = ConflictPolicy::Overwrite;

    let eng_a = TransferEngine::start(test_config(tmp_a.path())).await.unwrap();
    let eng_b = TransferEngine::start(cfg_b).await.unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{}", eng_b.local_addr().port())
        .parse()
        .unwrap();

    let (pin, _) = eng_b.start_pairing(Some(addr_b));
    eng_a.pair_with_peer(addr_b, &pin).await.unwrap();

    let size = 2 * 1024 * 1024usize;
    let mut data = vec![0u8; size];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i * 7 + 13) % 256) as u8;
    }
    let src_file = tmp_src.path().join("resumable.bin");
    {
        let mut f = std::fs::File::create(&src_file).unwrap();
        f.write_all(&data).unwrap();
    }

    let dest_file = tmp_b.path().join("downloads").join("resumable.bin");
    let chunk_size = 256 * 1024u32;
    let total_chunks = 8u32;
    {
        let writer = PartFileWriter::open(dest_file.clone(), size as u64, chunk_size, total_chunks)
            .unwrap();
        for idx in 0..4u32 {
            let off = idx as usize * chunk_size as usize;
            writer
                .write_chunk(idx, off as u64, &data[off..off + chunk_size as usize])
                .unwrap();
        }
        writer.persist_state().unwrap();
    }

    let (part_path, state_path) = part_and_state_paths(&dest_file);
    assert!(part_path.exists());
    assert!(state_path.exists());

    eng_a
        .send_paths(&eng_b.identity.device_id, addr_b, &[src_file])
        .await
        .unwrap();

    assert!(dest_file.exists());
    assert!(!part_path.exists());
    assert!(!state_path.exists());
    assert_eq!(
        digest(&SHA256, &std::fs::read(&dest_file).unwrap()).as_ref(),
        digest(&SHA256, &data).as_ref()
    );
}

#[test]
fn test_qr_svg_generation() {
    let uri = "landrop://pair?id=0123456789abcdef0123456789abcdef&addr=192.168.1.42:48231&fp=ABCD-1234-EF56&pin=482910";
    let svg = encode_qr_svg(uri).expect("QR SVG should encode pairing URI");
    assert!(svg.starts_with("<svg "));
    assert!(svg.contains("</svg>"));
}

#[tokio::test]
async fn test_zerocopy_and_multipath_transfer() {
    let tmp_a = TestDir::new();
    let tmp_b = TestDir::new();
    let tmp_src = TestDir::new();

    let mut cfg_a = test_config(tmp_a.path());
    cfg_a.transport_mode = TransportMode::ZeroCopyFastPath;
    cfg_a.max_concurrent_streams = 4;

    let mut cfg_b = test_config(tmp_b.path());
    cfg_b.conflict_policy = ConflictPolicy::Overwrite;

    let eng_a = TransferEngine::start(cfg_a).await.unwrap();
    let eng_b = TransferEngine::start(cfg_b).await.unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{}", eng_b.local_addr().port())
        .parse()
        .unwrap();

    let (pin, _) = eng_b.start_pairing(Some(addr_b));
    eng_a.pair_with_peer(addr_b, &pin).await.unwrap();

    let size = 4 * 1024 * 1024usize;
    let data = vec![0x5Au8; size];
    let src_file = tmp_src.path().join("zerocopy.bin");
    std::fs::write(&src_file, &data).unwrap();

    // Test multipath with two addresses (simulating dual-NIC)
    eng_a
        .send_paths_multipath(&eng_b.identity.device_id, &[addr_b, addr_b], &[src_file])
        .await
        .unwrap();

    let dest_file = tmp_b.path().join("downloads").join("zerocopy.bin");
    assert_eq!(std::fs::read(&dest_file).unwrap(), data);
}
