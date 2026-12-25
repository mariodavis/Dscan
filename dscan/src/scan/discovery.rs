use crate::models::HostRecord;
use crate::util::validate::TargetKind;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const FAST_PORTS: &[u16] = &[22, 80, 443, 445, 3389, 53, 139, 8080, 8443, 25, 110, 143, 3306, 5432, 6379, 27017];

pub fn expand_targets(target: &TargetKind, limit: usize) -> Vec<IpAddr> {
    match target {
        TargetKind::Ip(ip) => vec![*ip],
        TargetKind::Cidr(net) => expand_cidr(*net, limit),
        TargetKind::Hostname(_) => vec![], // resolved later by nmap / system resolver
    }
}

fn expand_cidr(net: IpNet, limit: usize) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for ip in net.hosts() {
        out.push(ip);
        if out.len() >= limit { break; }
    }
    if out.is_empty() {
        out.push(net.addr());
    }
    out
}

pub async fn tcp_sweep(ips: &[IpAddr], ports: &[u16], concurrency: usize, timeout_ms: u64) -> Vec<(IpAddr, Vec<u16>)> {
    let sem = std::sync::Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();
    for ip in ips.iter().copied() {
        let sem = sem.clone();
        let ports = ports.to_vec();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let mut open = Vec::new();
            // probe ports with small inner concurrency per host
            let mut pset = JoinSet::new();
            for port in ports {
                pset.spawn(async move {
                    let addr = SocketAddr::new(ip, port);
                    let ok = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await;
                    matches!(ok, Ok(Ok(_stream))).then_some(port)
                });
            }
            while let Some(r) = pset.join_next().await {
                if let Ok(Some(port)) = r { open.push(port); }
            }
            open.sort_unstable();
            (!open.is_empty()).then_some((ip, open))
        });
    }
    let mut found = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(Some(v)) = r { found.push(v); }
    }
    found.sort_by_key(|(ip, _)| *ip);
    found
}

pub fn default_fast_ports() -> &'static [u16] { FAST_PORTS }

pub fn merge_discovered_hosts(mut base: Vec<HostRecord>, discovered: Vec<(IpAddr, Vec<u16>)>) -> Vec<HostRecord> {
    let mut seen: BTreeSet<String> = base.iter().map(|h| h.ip.clone()).collect();
    for (ip, ports) in discovered {
        let ip_s = ip.to_string();
        if seen.insert(ip_s.clone()) {
            base.push(HostRecord {
                ip: ip_s,
                hostname: None,
                mac: None,
                vendor: None,
                os: None,
                status: "up".into(),
                source: "tcp-sweep".into(),
                ports: ports.into_iter().map(|p| crate::models::ServiceInfo {
                    port: p, protocol: "tcp".into(), state: "open".into(), ..Default::default()
                }).collect(),
                traceroute_hops: vec![],
                risk_score: 0,
                vulns: vec![],
            });
        } else if let Some(h) = base.iter_mut().find(|h| h.ip == ip_s) {
            // merge ports
            for p in ports {
                if !h.ports.iter().any(|x| x.port == p && x.protocol == "tcp") {
                    h.ports.push(crate::models::ServiceInfo { port: p, protocol: "tcp".into(), state: "open".into(), ..Default::default() });
                }
            }
            if h.status != "up" { h.status = "up".into(); }
        }
    }
    base
}
