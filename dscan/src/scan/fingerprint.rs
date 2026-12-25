use crate::models::HostRecord;
use crate::scan::nmap::{self, NmapOptions};
use crate::scan::xml::parse_nmap_xml;

pub async fn fingerprint_host(ip: &str, ports: &[u16], detailed: bool) -> Result<HostRecord, String> {
    let opts = if detailed { NmapOptions::detailed(ports.to_vec()) } else { NmapOptions::fast(ports.to_vec()) };
    let xml = nmap::run_nmap_xml(ip, &opts).await?;
    let mut hosts = parse_nmap_xml(&xml)?;
    let mut host = hosts.drain(..).next().unwrap_or_else(|| HostRecord { ip: ip.to_string(), status: "up".into(), source: "nmap".into(), ..Default::default() });
    if host.ip.is_empty() { host.ip = ip.to_string(); }
    Ok(host)
}

pub async fn deep_vuln_scan(ip: &str, ports: &[u16]) -> Result<HostRecord, String> {
    let opts = NmapOptions::deep_vuln(ports.to_vec());
    let xml = nmap::run_nmap_xml(ip, &opts).await?;
    let mut hosts = parse_nmap_xml(&xml)?;
    let host = hosts.drain(..).next().ok_or_else(|| "no host result from nmap".to_string())?;
    Ok(host)
}
