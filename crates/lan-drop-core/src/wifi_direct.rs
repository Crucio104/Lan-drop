use crate::qr::encode_qr_svg;
use crate::{CoreError, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, UdpSocket};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalInterfaceIp {
    pub interface: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiHotspotInfo {
    pub ssid: String,
    pub password: String,
    pub gateway_ip: String,
    pub wifi_qr_uri: String,
    pub wifi_qr_svg: Option<String>,
}

/// Lists active non-loopback IPv4 addresses on local interfaces (Ethernet, Wi-Fi, Hotspot)
/// so the user can leverage Multipath across multiple NICs simultaneously.
pub fn list_local_ips() -> Vec<LocalInterfaceIp> {
    let mut out = Vec::new();
    // Primary route IP via UDP connect trick (no packets sent)
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if !addr.ip().is_loopback() {
                    out.push(LocalInterfaceIp {
                        interface: "primary".into(),
                        ip: addr.ip(),
                    });
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ip").args(["-4", "-o", "addr", "show"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let iface = parts[1];
                    if iface == "lo"
                        || iface.starts_with("tailscale")
                        || iface.starts_with("tun")
                        || iface.starts_with("wg")
                        || iface.starts_with("docker")
                        || iface.starts_with("veth")
                    {
                        continue;
                    }
                    if let Some(ip_str) = parts[3].split('/').next() {
                        if let Ok(ip) = ip_str.parse::<IpAddr>() {
                            if !out.iter().any(|x| x.ip == ip) {
                                out.push(LocalInterfaceIp {
                                    interface: iface.to_string(),
                                    ip,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

/// Starts a router-less Wi-Fi P2P Hotspot using `nmcli` on Linux.
pub fn start_wifi_hotspot() -> Result<WifiHotspotInfo> {
    let suffix: u32 = rand::thread_rng().gen_range(1000..9999);
    let pass_num: u64 = rand::thread_rng().gen_range(1000_0000..9999_9999);
    let ssid = format!("LANDrop-{suffix}");
    let password = format!("ld{pass_num}");

    #[cfg(target_os = "linux")]
    {
        // Clean up any leftover profile from previous runs
        let _ = Command::new("nmcli")
            .args(["connection", "delete", "LANDrop-P2P"])
            .output();

        let output = Command::new("nmcli")
            .args([
                "device",
                "wifi",
                "hotspot",
                "con-name",
                "LANDrop-P2P",
                "ssid",
                &ssid,
                "password",
                &password,
            ])
            .output()
            .map_err(|e| {
                CoreError::Network(format!(
                    "nmcli unavailable for Wi-Fi Direct Hotspot: {e}"
                ))
            })?;

        let mut manual_mode = false;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // On systems without `dnsmasq` (e.g. minimal Arch/Omarchy), `ipv4.method shared` fails
            // with "IP configuration could not be reserved". Fall back to manual IP 10.42.99.1/24.
            if err.contains("IP configuration could not be reserved") {
                let _ = Command::new("nmcli")
                    .args([
                        "connection",
                        "modify",
                        "LANDrop-P2P",
                        "ipv4.method",
                        "manual",
                        "ipv4.addresses",
                        "10.42.99.1/24",
                    ])
                    .output();
                let up = Command::new("nmcli")
                    .args(["connection", "up", "LANDrop-P2P"])
                    .output();
                match up {
                    Ok(u) if u.status.success() => {
                        manual_mode = true;
                    }
                    Ok(u) => {
                        let err2 = String::from_utf8_lossy(&u.stderr).trim().to_string();
                        return Err(CoreError::Network(format!(
                            "Hotspot failed (install 'dnsmasq' for automatic DHCP): {err2}"
                        )));
                    }
                    Err(e) => {
                        return Err(CoreError::Network(format!(
                            "Failed to activate Wi-Fi P2P Hotspot: {e}"
                        )));
                    }
                }
            } else {
                return Err(CoreError::Network(format!(
                    "Failed to start Wi-Fi P2P Hotspot: {err}"
                )));
            }
        }

        let gateway_ip = if manual_mode {
            "10.42.99.1 (static IP: dnsmasq not installed)".to_string()
        } else {
            list_local_ips()
                .into_iter()
                .find(|i| i.ip.to_string().starts_with("10.42."))
                .map(|i| i.ip.to_string())
                .unwrap_or_else(|| "10.42.0.1".to_string())
        };

        let wifi_qr_uri = format!("WIFI:T:WPA;S:{ssid};P:{password};;");
        let wifi_qr_svg = encode_qr_svg(&wifi_qr_uri);
        Ok(WifiHotspotInfo {
            ssid,
            password,
            gateway_ip,
            wifi_qr_uri,
            wifi_qr_svg,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(CoreError::Network(
            "Built-in Wi-Fi Direct Hotspot is currently supported on Linux (nmcli)".into(),
        ))
    }
}

pub fn stop_wifi_hotspot() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("nmcli")
            .args(["connection", "down", "LANDrop-P2P"])
            .output();
        let _ = Command::new("nmcli")
            .args(["connection", "delete", "LANDrop-P2P"])
            .output();
    }
    Ok(())
}
