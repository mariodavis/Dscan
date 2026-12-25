use crate::models::HostRecord;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Debug, Clone, Default)]
pub struct LocalContext {
    pub default_gateway: Option<String>,
    pub subnet: Option<String>,
    pub neighbors: Vec<HostRecord>,
}

pub async fn discover_local_context(target_hint: Option<&str>) -> LocalContext {
    let (default_gateway, subnet) = detect_route(target_hint).await;
    let neighbors = detect_neighbors(default_gateway.as_deref()).await;
    LocalContext {
        default_gateway,
        subnet,
        neighbors,
    }
}

async fn detect_route(_target_hint: Option<&str>) -> (Option<String>, Option<String>) {
    let out = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    let mut gw = None;
    if let Ok(out) = out {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            // default via 192.168.1.1 dev wlan0 ...
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = parts.iter().position(|p| *p == "via") {
                if let Some(ip) = parts.get(pos + 1) {
                    if ip.parse::<IpAddr>().is_ok() {
                        gw = Some((*ip).to_string());
                        break;
                    }
                }
            }
        }
    }

    // infer /24 subnet from local ip (simple, good enough for context)
    let subnet = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "up", "scope", "global"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            for line in s.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = parts.iter().position(|p| *p == "inet") {
                    if let Some(cidr) = parts.get(pos + 1) {
                        if let Some((ip, pref)) = cidr.split_once('/') {
                            if pref == "24" {
                                let mut oct = ip.split('.').collect::<Vec<_>>();
                                if oct.len() == 4 {
                                    oct[3] = "0";
                                    return Some(format!("{}.{}.{}.{}/24", oct[0], oct[1], oct[2], oct[3]));
                                }
                            }
                            // fallback: return the actual cidr
                            if ip.parse::<IpAddr>().is_ok() {
                                return Some((*cidr).to_string());
                            }
                        }
                    }
                }
            }
            None
        });
    (gw, subnet)
}

async fn detect_neighbors(default_gateway: Option<&str>) -> Vec<HostRecord> {
    // `ip neigh show` reads kernel neighbor/ARP cache (fast, local).
    let out = Command::new("ip")
        .args(["neigh", "show"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    let mut map: BTreeMap<String, HostRecord> = BTreeMap::new();
    if let Ok(out) = out {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            // 192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() { continue; }
            let ip = parts[0].to_string();
            if ip.parse::<IpAddr>().is_err() { continue; }
            let mac = parts.iter().position(|p| *p == "lladdr").and_then(|i| parts.get(i + 1)).map(|s| s.to_string());
            let status = parts.last().unwrap_or(&"UNKNOWN").to_string();
            let is_gateway = default_gateway.map(|g| g == ip).unwrap_or(false);
            map.insert(ip.clone(), HostRecord {
                ip: ip.clone(),
                hostname: None,
                mac,
                vendor: None,
                os: None,
                status: if status == "FAILED" { "down".into() } else { "up".into() },
                source: if is_gateway { "gateway/arp".into() } else { "arp".into() },
                ports: vec![],
                traceroute_hops: vec![],
                risk_score: 0,
                vulns: vec![],
            });
        }
    }
    // ensure gateway present
    if let Some(gw) = default_gateway {
        map.entry(gw.to_string()).or_insert(HostRecord {
            ip: gw.to_string(),
            hostname: Some("gateway".into()),
            mac: None,
            vendor: None,
            os: None,
            status: "up".into(),
            source: "gateway".into(),
            ports: vec![],
            traceroute_hops: vec![],
            risk_score: 0,
            vulns: vec![],
        });
    }
    map.into_values().collect()
}
