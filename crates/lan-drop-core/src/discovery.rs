use crate::config::UDP_DISCOVERY_PORT;
use crate::pairing_auth::SharedIdentity;
use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub hostname: String,
    pub device_type: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiscoveryBeacon {
    service: String,
    device_id: String,
    hostname: String,
    device_type: String,
    port: u16,
}

pub struct DiscoveryService {
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    rx: watch::Receiver<Vec<DiscoveredPeer>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
}

impl DiscoveryService {
    pub fn start(identity: &SharedIdentity, listen_port: u16) -> Result<Self> {
        let peers = Arc::new(RwLock::new(HashMap::new()));
        let (tx, rx) = watch::channel(Vec::new());
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

        Self::spawn_lan_discovery(
            identity.clone(),
            listen_port,
            peers.clone(),
            tx,
            shutdown.clone(),
        );

        Ok(Self {
            peers,
            rx,
            shutdown,
        })
    }

    fn upsert_peer(
        peers: &Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
        tx: &watch::Sender<Vec<DiscoveredPeer>>,
        peer: DiscoveredPeer,
    ) {
        let mut guard = peers.write().unwrap();
        guard.insert(peer.device_id.clone(), peer);
        let now = Instant::now();
        guard.retain(|_, p| now.duration_since(p.last_seen) < Duration::from_secs(20));
        let list: Vec<DiscoveredPeer> = guard.values().cloned().collect();
        let _ = tx.send(list);
    }

    fn spawn_lan_discovery(
        identity: SharedIdentity,
        listen_port: u16,
        peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
        tx: watch::Sender<Vec<DiscoveredPeer>>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    ) {
        std::thread::spawn(move || {
            let Ok(sock) = Self::bind_udp(UDP_DISCOVERY_PORT) else {
                return;
            };
            let _ = sock.set_broadcast(true);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
            // Join mDNS-like multicast group 224.0.0.251 for zero-config LAN discovery alongside broadcast
            let _ = sock.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &Ipv4Addr::UNSPECIFIED);

            let beacon = DiscoveryBeacon {
                service: "_lan-drop._tcp.local.".to_string(),
                device_id: identity.device_id.clone(),
                hostname: identity.hostname.clone(),
                device_type: identity.device_type.clone(),
                port: listen_port,
            };
            let payload = serde_json::to_vec(&beacon).unwrap_or_default();
            let bcast_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), UDP_DISCOVERY_PORT);
            let mcast_addr =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), UDP_DISCOVERY_PORT);

            let mut last_sent = Instant::now() - Duration::from_secs(10);
            let mut buf = [0u8; 2048];

            while !shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                if last_sent.elapsed() >= Duration::from_secs(3) {
                    let _ = sock.send_to(&payload, bcast_addr);
                    let _ = sock.send_to(&payload, mcast_addr);
                    last_sent = Instant::now();
                }

                if let Ok((n, src_addr)) = sock.recv_from(&mut buf) {
                    if let Ok(msg) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..n]) {
                        if msg.service == "_lan-drop._tcp.local."
                            && msg.device_id != identity.device_id
                        {
                            let addr = SocketAddr::new(src_addr.ip(), msg.port);
                            Self::upsert_peer(
                                &peers,
                                &tx,
                                DiscoveredPeer {
                                    device_id: msg.device_id,
                                    hostname: msg.hostname,
                                    device_type: msg.device_type,
                                    addr,
                                    last_seen: Instant::now(),
                                },
                            );
                        }
                    }
                }
            }
        });
    }

    fn bind_udp(port: u16) -> Result<UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .map_err(|e| CoreError::Discovery(e.to_string()))?;
        let _ = socket.set_reuse_address(true);
        #[cfg(unix)]
        let _ = socket.set_reuse_port(true);
        let addr: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
        socket
            .bind(&addr.into())
            .map_err(|e| CoreError::Discovery(e.to_string()))?;
        Ok(socket.into())
    }

    pub fn subscribe(&self) -> watch::Receiver<Vec<DiscoveredPeer>> {
        self.rx.clone()
    }

    pub fn current_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers.read().unwrap().values().cloned().collect()
    }
}

impl Drop for DiscoveryService {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
