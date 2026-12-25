use crate::models::{HostRecord, ServiceInfo};
use crate::util::validate::ports_to_nmap_arg;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct NmapOptions {
    pub ports: Vec<u16>,
    pub service_version: bool,
    pub os_detect: bool,
    pub traceroute: bool,
    pub vuln_scripts: bool,
    pub timing: String,
    pub timeout: Duration,
}

impl NmapOptions {
    pub fn fast(ports: Vec<u16>) -> Self {
        Self { ports, service_version: true, os_detect: false, traceroute: false, vuln_scripts: false, timing: "-T4".into(), timeout: Duration::from_secs(90) }
    }
    pub fn detailed(ports: Vec<u16>) -> Self {
        Self { ports, service_version: true, os_detect: true, traceroute: false, vuln_scripts: false, timing: "-T4".into(), timeout: Duration::from_secs(180) }
    }
    pub fn deep_vuln(ports: Vec<u16>) -> Self {
        Self { ports, service_version: true, os_detect: false, traceroute: false, vuln_scripts: true, timing: "-T4".into(), timeout: Duration::from_secs(180) }
    }
}

pub async fn run_nmap_xml(target: &str, opts: &NmapOptions) -> Result<String, String> {
    let mut cmd = Command::new("nmap");
    cmd.arg("-Pn").arg(&opts.timing).arg("-oX").arg("-");
    if !opts.ports.is_empty() {
        cmd.arg("-p").arg(ports_to_nmap_arg(&opts.ports));
    }
    if opts.service_version { cmd.arg("-sV"); }
    if opts.os_detect { cmd.arg("-O"); }
    if opts.traceroute { cmd.arg("--traceroute"); }
    if opts.vuln_scripts { cmd.args(["--script", "vuln"]); }
    if target.trim().is_empty() || target.starts_with('-') { return Err("invalid nmap target".into()); }
    // safe: argument vector, no shell; `--` ends option parsing
    cmd.arg("--").arg(target);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = cmd.spawn().map_err(|e| format!("failed to spawn nmap: {e}"))?;
    let out = match tokio::time::timeout(opts.timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(format!("nmap execution failed: {e}")),
        Err(_) => return Err(format!("nmap timed out after {}s", opts.timeout.as_secs())),
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        // nmap sometimes returns nonzero for partial failures but still emits XML
        if stdout.contains("<nmaprun") {
            return Ok(stdout);
        }
        return Err(if stderr.is_empty() { format!("nmap exited with {}", out.status) } else { stderr });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn merge_service(existing: &mut ServiceInfo, incoming: ServiceInfo) {
    if existing.state.is_empty() || existing.state == "unknown" { existing.state = incoming.state; }
    if existing.service.is_none() { existing.service = incoming.service; }
    if existing.product.is_none() { existing.product = incoming.product; }
    if existing.version.is_none() { existing.version = incoming.version; }
    if existing.extrainfo.is_none() { existing.extrainfo = incoming.extrainfo; }
    if existing.banner.is_none() { existing.banner = incoming.banner; }
    for c in incoming.cpe { if !existing.cpe.contains(&c) { existing.cpe.push(c); } }
}

pub fn merge_host(existing: &mut HostRecord, incoming: HostRecord) {
    if existing.hostname.is_none() { existing.hostname = incoming.hostname; }
    if existing.mac.is_none() { existing.mac = incoming.mac; }
    if existing.vendor.is_none() { existing.vendor = incoming.vendor; }
    if existing.os.is_none() { existing.os = incoming.os; }
    if !incoming.status.is_empty() { existing.status = incoming.status; }
    if existing.source.is_empty() { existing.source = incoming.source; }
    for port in incoming.ports {
        if let Some(p) = existing.ports.iter_mut().find(|p| p.port == port.port && p.protocol == port.protocol) {
            merge_service(p, port);
        } else {
            existing.ports.push(port);
        }
    }
    for hop in incoming.traceroute_hops { if !existing.traceroute_hops.contains(&hop) { existing.traceroute_hops.push(hop); } }
    for v in incoming.vulns { if !existing.vulns.iter().any(|x| x.cve == v.cve && x.port == v.port) { existing.vulns.push(v); } }
}
