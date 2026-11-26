use crate::{CoreError, Result};
use rand::Rng;
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::digest::{digest, SHA256};
use ring::hkdf;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub device_id: String,
    pub hostname: String,
    pub device_type: String,
    pub public_key_hex: String,
    pub last_addr: Option<SocketAddr>,
    pub paired_at_unix: u64,
}

impl TrustedDevice {
    pub fn public_key_bytes(&self) -> Option<Vec<u8>> {
        hex::decode(&self.public_key_hex).ok()
    }
}

#[derive(Clone)]
pub struct SharedIdentity {
    pub device_id: String,
    pub hostname: String,
    pub device_type: String,
    pub public_key: [u8; 32],
    key_pair: Arc<Ed25519KeyPair>,
}

impl SharedIdentity {
    pub fn load_or_generate(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let key_path = data_dir.join("identity.pk8");
        let rng = SystemRandom::new();

        let pkcs8_bytes = if key_path.exists() {
            std::fs::read(&key_path)?
        } else {
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| CoreError::Auth("Ed25519 keygen failed".into()))?;
            let bytes = doc.as_ref().to_vec();
            std::fs::write(&key_path, &bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            bytes
        };

        let key_pair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|_| CoreError::Auth("Invalid Ed25519 PKCS8 key".into()))?;

        let pub_raw = key_pair.public_key().as_ref();
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(pub_raw);

        let fp = digest(&SHA256, &public_key);
        let device_id = hex::encode(&fp.as_ref()[..16]);

        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
            .unwrap_or_else(|_| "lan-drop-host".into());
        let device_type = std::env::consts::OS.to_string();

        Ok(Self {
            device_id,
            hostname,
            device_type,
            public_key,
            key_pair: Arc::new(key_pair),
        })
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key_pair.sign(msg).as_ref().to_vec()
    }

    pub fn fingerprint_short(&self) -> String {
        let fp = digest(&SHA256, &self.public_key);
        let h = hex::encode(&fp.as_ref()[..6]).to_ascii_uppercase();
        format!("{}-{}-{}", &h[0..4], &h[4..8], &h[8..12])
    }
}

pub fn verify_ed25519_sig(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let pk = signature::UnparsedPublicKey::new(&ED25519, pubkey);
    pk.verify(msg, sig).is_ok()
}

pub fn generate_ephemeral_x25519() -> Result<(EphemeralPrivateKey, [u8; 32])> {
    let rng = SystemRandom::new();
    let priv_key = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| CoreError::Auth("X25519 keygen failed".into()))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| CoreError::Auth("X25519 pubkey failed".into()))?;
    let mut pub_arr = [0u8; 32];
    pub_arr.copy_from_slice(pub_key.as_ref());
    Ok((priv_key, pub_arr))
}

pub fn derive_session_key(
    my_priv: EphemeralPrivateKey,
    peer_pub: &[u8; 32],
    nonce_a: &[u8; 16],
    nonce_b: &[u8; 16],
) -> Result<[u8; 32]> {
    let peer_pk = UnparsedPublicKey::new(&X25519, peer_pub);
    agreement::agree_ephemeral(my_priv, &peer_pk, |shared_secret| {
        let mut salt_bytes = [0u8; 32];
        if nonce_a <= nonce_b {
            salt_bytes[0..16].copy_from_slice(nonce_a);
            salt_bytes[16..32].copy_from_slice(nonce_b);
        } else {
            salt_bytes[0..16].copy_from_slice(nonce_b);
            salt_bytes[16..32].copy_from_slice(nonce_a);
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_bytes);
        let prk = salt.extract(shared_secret);
        let okm = prk
            .expand(&[b"lan-drop-session-v1"], hkdf::HKDF_SHA256)
            .expect("HKDF expand");
        let mut out = [0u8; 32];
        okm.fill(&mut out).expect("HKDF fill");
        out
    })
    .map_err(|_| CoreError::Auth("X25519 agreement failed".into()))
}

#[derive(Debug, Clone)]
pub struct ActivePairing {
    pub pin: String,
    pub expires_at: Instant,
}

impl ActivePairing {
    pub fn new(ttl: Duration) -> Self {
        let pin_num: u32 = rand::thread_rng().gen_range(0..1_000_000);
        Self {
            pin: format!("{pin_num:06}"),
            expires_at: Instant::now() + ttl,
        }
    }

    pub fn is_valid(&self) -> bool {
        Instant::now() <= self.expires_at
    }

    pub fn qr_payload(&self, identity: &SharedIdentity, addr: SocketAddr) -> String {
        format!(
            "landrop://pair?id={}&addr={}&fp={}&pin={}",
            identity.device_id,
            addr,
            identity.fingerprint_short(),
            self.pin
        )
    }
}

/// Parses a `landrop://pair?id=...&addr=...&fp=...&pin=...` URI.
pub fn parse_pair_uri(uri: &str) -> Option<(String, SocketAddr, String)> {
    let rest = uri.strip_prefix("landrop://pair?")?;
    let mut id = None;
    let mut addr = None;
    let mut pin = None;
    for part in rest.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "id" => id = Some(v.to_string()),
                "addr" => addr = v.parse::<SocketAddr>().ok(),
                "pin" => pin = Some(v.to_string()),
                _ => {}
            }
        }
    }
    Some((id?, addr?, pin?))
}

/// Computes a Short Authentication String (SAS) bound to both public keys and nonces.
pub fn compute_sas(
    pk_a: &[u8; 32],
    pk_b: &[u8; 32],
    nonce_a: &[u8; 16],
    nonce_b: &[u8; 16],
) -> String {
    let mut ctx = ring::digest::Context::new(&SHA256);
    if pk_a <= pk_b {
        ctx.update(pk_a);
        ctx.update(pk_b);
    } else {
        ctx.update(pk_b);
        ctx.update(pk_a);
    }
    if nonce_a <= nonce_b {
        ctx.update(nonce_a);
        ctx.update(nonce_b);
    } else {
        ctx.update(nonce_b);
        ctx.update(nonce_a);
    }
    let d = ctx.finish();
    let hex_str = hex::encode(&d.as_ref()[..4]).to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

pub fn compute_pin_hmac(
    pin: &str,
    sas: &str,
    nonce_a: &[u8; 16],
    nonce_b: &[u8; 16],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, pin.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(sas.as_bytes());
    ctx.update(nonce_a);
    ctx.update(nonce_b);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

pub fn verify_pin_hmac(
    pin: &str,
    sas: &str,
    nonce_a: &[u8; 16],
    nonce_b: &[u8; 16],
    expected: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, pin.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(sas.as_bytes());
    ctx.update(nonce_a);
    ctx.update(nonce_b);
    let tag = ctx.sign();
    let actual = tag.as_ref();
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[derive(Clone)]
pub struct TrustStore {
    path: PathBuf,
    devices: Arc<RwLock<HashMap<String, TrustedDevice>>>,
}

impl TrustStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let path = data_dir.join("trusted_devices.json");
        let mut map = HashMap::new();
        if path.exists() {
            let content = std::fs::read_to_string(&path)?;
            if let Ok(list) = serde_json::from_str::<Vec<TrustedDevice>>(&content) {
                for dev in list {
                    map.insert(dev.device_id.clone(), dev);
                }
            }
        }
        Ok(Self {
            path,
            devices: Arc::new(RwLock::new(map)),
        })
    }

    pub fn save(&self) -> Result<()> {
        let list: Vec<TrustedDevice> = self.devices.read().unwrap().values().cloned().collect();
        let json = serde_json::to_string_pretty(&list)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        std::fs::write(&self.path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn add_or_update(&self, mut dev: TrustedDevice) -> Result<()> {
        if dev.paired_at_unix == 0 {
            dev.paired_at_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
        }
        self.devices
            .write()
            .unwrap()
            .insert(dev.device_id.clone(), dev);
        self.save()
    }

    pub fn remove(&self, device_id: &str) -> Result<bool> {
        let removed = self.devices.write().unwrap().remove(device_id).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn is_trusted(&self, device_id: &str) -> bool {
        self.devices.read().unwrap().contains_key(device_id)
    }

    pub fn get(&self, device_id: &str) -> Option<TrustedDevice> {
        self.devices.read().unwrap().get(device_id).cloned()
    }

    pub fn list(&self) -> Vec<TrustedDevice> {
        self.devices.read().unwrap().values().cloned().collect()
    }
}
