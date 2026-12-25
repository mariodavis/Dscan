use crate::context::discover_local_context;
use crate::models::{HostRecord, ScanEvent, ScanProfile, ScanRequest, ScanStage, ServiceInfo};
use crate::scan::discovery::{default_fast_ports, expand_targets, merge_discovered_hosts, tcp_sweep};
use crate::scan::fingerprint::{deep_vuln_scan, fingerprint_host};
use crate::scan::xml::compute_risk;
use crate::store::Store;
use crate::util::validate::{parse_target, TargetKind};
use crate::vuln::CveIndex;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, Semaphore};
// cancellation via token stored in handle; manual check

#[derive(Clone)]
pub struct AppState {
    pub scans: Arc<Mutex<HashMap<String, ScanHandle>>>,
    pub store: Store,
    pub cve_index: Arc<CveIndex>,
}

#[derive(Clone)]
pub struct ScanHandle {
    pub scan_id: String,
    pub target: String,
    pub tx: broadcast::Sender<(u64, ScanEvent)>,
    pub history: Arc<Mutex<Vec<ScanEvent>>>,
    pub cancel: Arc<std::sync::atomic::AtomicBool>,
    pub hosts: Arc<Mutex<HashMap<String, HostRecord>>>,
}

impl AppState {
    pub fn new(store: Store, cve_index: Arc<CveIndex>) -> Self {
        Self { scans: Arc::new(Mutex::new(HashMap::new())), store, cve_index }
    }
}

pub async fn start_scan(state: AppState, req: ScanRequest) -> Result<ScanHandle, String> {
    let target_kind = parse_target(&req.target)?;
    let scan_id = uuid::Uuid::new_v4().to_string();
    let (tx, _rx) = broadcast::channel(1024);
    let handle = ScanHandle {
        scan_id: scan_id.clone(),
        target: req.target.trim().to_string(),
        tx: tx.clone(),
        history: Arc::new(Mutex::new(Vec::new())),
        cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        hosts: Arc::new(Mutex::new(HashMap::new())),
    };
    state.scans.lock().await.insert(scan_id.clone(), handle.clone());
    let state_clone = state.clone();
    let handle_clone = handle.clone();
    tokio::spawn(async move {
        run_pipeline(state_clone, handle_clone, target_kind, req.profile, req.deep).await;
    });
    Ok(handle)
}

async fn emit(handle: &ScanHandle, event: ScanEvent) {
    let seq = {
        let mut history = handle.history.lock().await;
        history.push(event.clone());
        history.len() as u64
    };
    let _ = handle.tx.send((seq, event));
}

async fn upsert_host(handle: &ScanHandle, host: HostRecord) {
    handle.hosts.lock().await.insert(host.ip.clone(), host);
}

async fn get_hosts(handle: &ScanHandle) -> Vec<HostRecord> {
    let mut v: Vec<HostRecord> = handle.hosts.lock().await.values().cloned().collect();
    v.sort_by(|a,b| a.ip.cmp(&b.ip));
    v
}

async fn run_pipeline(state: AppState, handle: ScanHandle, target: TargetKind, profile: ScanProfile, deep: bool) {
    emit(&handle, ScanEvent::ScanStarted { scan_id: handle.scan_id.clone(), target: handle.target.clone(), profile: profile.clone() }).await;
    emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage0Context, message: "Reading local ARP/route context".into(), completed: 0, total: 1 }).await;

    // Stage 0
    let hint = handle.target.clone();
    let ctx = discover_local_context(Some(&hint)).await;
    for mut h in ctx.neighbors.clone() {
        if handle.cancel.load(std::sync::atomic::Ordering::Relaxed) { finish_cancelled(&handle).await; return; }
        // mark gateway-ish hostnames
        if ctx.default_gateway.as_deref() == Some(&h.ip) && h.hostname.is_none() { h.hostname = Some("gateway".into()); }
        upsert_host(&handle, h.clone()).await;
        emit(&handle, ScanEvent::HostDiscovered { scan_id: handle.scan_id.clone(), host: h }).await;
    }
    emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage0Context, message: format!("Local context loaded (gateway: {}, subnet: {})", ctx.default_gateway.clone().unwrap_or_else(|| "unknown".into()), ctx.subnet.clone().unwrap_or_else(|| "unknown".into())), completed: 1, total: 1 }).await;

    // Stage 1
    emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage1Discovery, message: "Fast discovery / TCP sweep".into(), completed: 0, total: 1 }).await;
    let mut ips: Vec<std::net::IpAddr> = expand_targets(&target, 1024);
    if let TargetKind::Hostname(name) = &target {
        // resolve hostname
        if let Ok(addrs) = tokio::net::lookup_host(format!("{}:0", name)).await {
            ips.extend(addrs.map(|s| s.ip()));
        }
    }
    // include context neighbors in fingerprint set when target is cidr/local scan
    for n in &ctx.neighbors { if let Ok(ip) = n.ip.parse() { if !ips.contains(&ip) { ips.push(ip); } } }
    ips.sort();
    ips.dedup();

    let discovered = if ips.is_empty() {
        vec![]
    } else {
        let ports = default_fast_ports();
        tcp_sweep(&ips, ports, 128, 350).await
    };
    let merged = merge_discovered_hosts(get_hosts(&handle).await, discovered.clone());
    for h in &merged { upsert_host(&handle, h.clone()).await; }
    for (ip, ports) in &discovered {
        let host = merged.iter().find(|h| h.ip == ip.to_string()).cloned();
        if let Some(host) = host {
            emit(&handle, ScanEvent::HostDiscovered { scan_id: handle.scan_id.clone(), host }).await;
        } else {
            emit(&handle, ScanEvent::PortUpdated { scan_id: handle.scan_id.clone(), ip: ip.to_string(), ports: ports.iter().map(|p| ServiceInfo{port:*p,protocol:"tcp".into(),state:"open".into(),..Default::default()}).collect() }).await;
        }
    }
    emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage1Discovery, message: format!("Discovery found {} live host(s)", discovered.len()), completed: 1, total: 1 }).await;

    // Stage 2
    let mut targets: Vec<HostRecord> = get_hosts(&handle).await.into_iter().filter(|h| h.status == "up" || !h.ports.is_empty() || h.source.contains("gateway") || h.source == "arp").collect();
    if targets.is_empty() {
        // if hostname target, still try fingerprint directly
        if let TargetKind::Hostname(name) = &target {
            targets.push(HostRecord { ip: name.clone(), hostname: Some(name.clone()), status:"unknown".into(), source:"target".into(), ..Default::default() });
        } else if let TargetKind::Ip(ip) = &target {
            targets.push(HostRecord { ip: ip.to_string(), status:"unknown".into(), source:"target".into(), ..Default::default() });
        }
    }
    let total = targets.len();
    emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage2Fingerprint, message: format!("Fingerprinting {} host(s)", total), completed: 0, total }).await;
    let sem = Arc::new(Semaphore::new(match profile { ScanProfile::Fast => 4, ScanProfile::Detailed => 3 }));
    let mut set = tokio::task::JoinSet::new();
    for host in targets.clone() {
        let sem = sem.clone();
        let handle = handle.clone();
        let state = state.clone();
        let profile = profile.clone();
        let deep = deep;
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            if handle.cancel.load(std::sync::atomic::Ordering::Relaxed) { return; }
            let ports: Vec<u16> = if host.ports.is_empty() { default_fast_ports().to_vec() } else { host.ports.iter().map(|p| p.port).collect() };
            let target_ip = host.ip.clone();
            let fp = fingerprint_host(&target_ip, &ports, matches!(profile, ScanProfile::Detailed)).await;
            match fp {
                Ok(mut fp_host) => {
                    if fp_host.ip.is_empty() { fp_host.ip = target_ip.clone(); }
                    // merge base info
                    if fp_host.hostname.is_none() { fp_host.hostname = host.hostname.clone(); }
                    if fp_host.mac.is_none() { fp_host.mac = host.mac.clone(); }
                    if fp_host.vendor.is_none() { fp_host.vendor = host.vendor.clone(); }
                    // local CVE match (Stage 3 immediate)
                    let mut vulns = state.cve_index.match_host(&fp_host);
                    // keep any nmap script vulns too
                    for v in &fp_host.vulns { if !vulns.iter().any(|x| x.cve==v.cve && x.port==v.port) { vulns.push(v.clone()); } }
                    fp_host.vulns = vulns.clone();
                    fp_host.risk_score = compute_risk(&fp_host);
                    upsert_host(&handle, fp_host.clone()).await;
                    emit(&handle, ScanEvent::FingerprintReady { scan_id: handle.scan_id.clone(), host: fp_host.clone() }).await;
                    if !vulns.is_empty() {
                        emit(&handle, ScanEvent::VulnMatched { scan_id: handle.scan_id.clone(), ip: fp_host.ip.clone(), vulns, risk_score: fp_host.risk_score }).await;
                    }
                    // optional deep vuln scripts for high-risk ports in detailed mode
                    if deep {
                        let risky: Vec<u16> = fp_host.ports.iter().filter(|p| p.state=="open" && is_high_risk_port(p.port)).map(|p| p.port).collect();
                        if !risky.is_empty() {
                            if let Ok(deep_host) = deep_vuln_scan(&fp_host.ip, &risky).await {
                                let mut merged = fp_host.clone();
                                crate::scan::nmap::merge_host(&mut merged, deep_host.clone());
                                let mut all_vulns = state.cve_index.match_host(&merged);
                                for v in &merged.vulns { if !all_vulns.iter().any(|x| x.cve==v.cve && x.port==v.port) { all_vulns.push(v.clone()); } }
                                merged.vulns = all_vulns.clone();
                                merged.risk_score = compute_risk(&merged);
                                upsert_host(&handle, merged.clone()).await;
                                emit(&handle, ScanEvent::VulnMatched { scan_id: handle.scan_id.clone(), ip: merged.ip.clone(), vulns: all_vulns, risk_score: merged.risk_score }).await;
                                emit(&handle, ScanEvent::FingerprintReady { scan_id: handle.scan_id.clone(), host: merged }).await;
                            }
                        }
                    }
                }
                Err(e) => {
                    emit(&handle, ScanEvent::ScanError { scan_id: handle.scan_id.clone(), message: format!("{}: {}", target_ip, e), fatal: false }).await;
                }
            }
        });
    }
    let mut done = 0usize;
    while let Some(res) = set.join_next().await {
        if handle.cancel.load(std::sync::atomic::Ordering::Relaxed) { finish_cancelled(&handle).await; return; }
        done += 1;
        if let Err(e) = res {
            emit(&handle, ScanEvent::ScanError { scan_id: handle.scan_id.clone(), message: format!("task join error: {e}"), fatal: false }).await;
        }
        emit(&handle, ScanEvent::ScanProgress { scan_id: handle.scan_id.clone(), stage: ScanStage::Stage2Fingerprint, message: "Fingerprinting hosts".into(), completed: done, total }).await;
    }

    // finalize
    let hosts = get_hosts(&handle).await;
    let _ = state.store.save_scan(&handle.scan_id, &handle.target, &hosts);
    let diff = state.store.diff_target(&handle.target, &hosts).unwrap_or_else(|_| serde_json::json!({}));
    emit(&handle, ScanEvent::ScanComplete { scan_id: handle.scan_id.clone(), message: format!("Scan complete: {} host(s). Delta: {}", hosts.len(), diff), total_hosts: hosts.len() }).await;
}

async fn finish_cancelled(handle: &ScanHandle) {
    emit(handle, ScanEvent::ScanError { scan_id: handle.scan_id.clone(), message: "Scan cancelled".into(), fatal: true }).await;
}

pub async fn run_deep_scan(state: AppState, handle: ScanHandle, ip: String, ports: Vec<u16>) -> Result<HostRecord, String> {
    let mut deep = deep_vuln_scan(&ip, &ports).await?;
    let mut vulns = state.cve_index.match_host(&deep);
    for v in &deep.vulns { if !vulns.iter().any(|x| x.cve==v.cve && x.port==v.port) { vulns.push(v.clone()); } }
    deep.vulns = vulns;
    deep.risk_score = compute_risk(&deep);
    // merge into stored host
    let mut hosts = handle.hosts.lock().await;
    if let Some(existing) = hosts.get_mut(&ip) {
        crate::scan::nmap::merge_host(existing, deep.clone());
        existing.vulns = deep.vulns.clone();
        existing.risk_score = compute_risk(existing);
        let merged = existing.clone();
        drop(hosts);
        let _ = emit(&handle, ScanEvent::VulnMatched { scan_id: handle.scan_id.clone(), ip: merged.ip.clone(), vulns: merged.vulns.clone(), risk_score: merged.risk_score }).await;
        let _ = emit(&handle, ScanEvent::FingerprintReady { scan_id: handle.scan_id.clone(), host: merged.clone() }).await;
        return Ok(merged);
    }
    drop(hosts);
    upsert_host(&handle, deep.clone()).await;
    Ok(deep)
}

fn is_high_risk_port(port: u16) -> bool { matches!(port, 21|22|23|25|80|110|139|143|443|445|3306|3389|5432|5900|6379|8080|8443|27017) }
