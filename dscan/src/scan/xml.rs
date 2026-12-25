use crate::models::{HostRecord, ServiceInfo, Severity, VulnMatch};
use quick_xml::events::Event;
use quick_xml::Reader;

pub fn parse_nmap_xml(xml: &str) -> Result<Vec<HostRecord>, String> {
    let mut reader = Reader::from_str(xml);
    reader.trim_text(true);
    let mut buf = Vec::new();
    let mut hosts: Vec<HostRecord> = Vec::new();

    let mut cur_host: Option<HostRecord> = None;
    let mut cur_port: Option<ServiceInfo> = None;
    let mut in_hostname = false;
    let mut in_cpe = false;
    let mut _in_trace = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let name = e.name().as_ref().to_vec();
                match name.as_slice() {
                    b"host" => {
                        cur_host = Some(HostRecord { status: "unknown".into(), source: "nmap".into(), ..Default::default() });
                    }
                    b"status" => {
                        if let Some(h) = cur_host.as_mut() {
                            if let Some(state) = attr(e, "state") { h.status = state; }
                        }
                    }
                    b"address" => {
                        if let Some(h) = cur_host.as_mut() {
                            let addr = attr(e, "addr").unwrap_or_default();
                            let kind = attr(e, "addrtype").unwrap_or_default();
                            match kind.as_str() {
                                "ipv4" | "ipv6" => if h.ip.is_empty() { h.ip = addr; },
                                "mac" => { h.mac = Some(addr); h.vendor = attr(e, "vendor"); }
                                _ => {}
                            }
                        }
                    }
                    b"hostname" => {
                        if let Some(h) = cur_host.as_mut() {
                            if h.hostname.is_none() { h.hostname = attr(e, "name"); }
                            in_hostname = true;
                        }
                    }
                    b"port" => {
                        let mut p = ServiceInfo::default();
                        p.protocol = attr(e, "protocol").unwrap_or_else(|| "tcp".into());
                        p.port = attr(e, "portid").and_then(|v| v.parse().ok()).unwrap_or(0);
                        p.state = "unknown".into();
                        cur_port = Some(p);
                    }
                    b"state" => {
                        if let Some(p) = cur_port.as_mut() {
                            if let Some(s) = attr(e, "state") { p.state = s; }
                        } else if let Some(h) = cur_host.as_mut() {
                            // host status handled above; ignore
                            let _ = h;
                        }
                    }
                    b"service" => {
                        if let Some(p) = cur_port.as_mut() {
                            p.service = attr(e, "name");
                            p.product = attr(e, "product");
                            p.version = attr(e, "version");
                            p.extrainfo = attr(e, "extrainfo");
                            p.banner = build_banner(p.product.as_deref(), p.version.as_deref(), p.extrainfo.as_deref());
                        }
                    }
                    b"cpe" => {
                        in_cpe = true;
                    }
                    b"osmatch" => {
                        if let Some(h) = cur_host.as_mut() {
                            if h.os.is_none() { h.os = attr(e, "name"); }
                        }
                    }
                    b"hop" => {
                        if let Some(h) = cur_host.as_mut() {
                            if let Some(ip) = attr(e, "ipaddr") {
                                if !h.traceroute_hops.contains(&ip) { h.traceroute_hops.push(ip); }
                            }
                        }
                    }
                    b"script" => {
                        let id = attr(e, "id").unwrap_or_default();
                        let output = attr(e, "output").unwrap_or_default();
                        let port = cur_port.as_ref().map(|p| p.port).unwrap_or(0);
                        let service = cur_port.as_ref().and_then(|p| p.service.clone());
                        if let Some(h) = cur_host.as_mut() {
                            if is_vuln_script(&id) {
                                let (cves, severity) = extract_cves_and_severity(&output);
                                if cves.is_empty() {
                                    h.vulns.push(VulnMatch { port, service: service.clone(), cpe: None, cve: id.clone(), severity, score: None, summary: truncate(&output, 240), reference: None });
                                } else {
                                    for cve in cves {
                                        h.vulns.push(VulnMatch { port, service: service.clone(), cpe: None, cve, severity: severity.clone(), score: None, summary: truncate(&output, 240), reference: None });
                                    }
                                }
                            }
                        }
                    }
                    b"trace" => { _in_trace = true; }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                match e.name().as_ref() {
                    b"host" => {
                        if let Some(mut h) = cur_host.take() {
                            if !h.ip.is_empty() {
                                h.risk_score = compute_risk(&h);
                                hosts.push(h);
                            }
                        }
                    }
                    b"port" => {
                        if let (Some(h), Some(p)) = (cur_host.as_mut(), cur_port.take()) {
                            if p.port != 0 { h.ports.push(p); }
                        }
                    }
                    b"hostname" => { in_hostname = false; }
                    b"trace" => { _in_trace = false; }
                    b"cpe" => { in_cpe = false; }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.unescape().unwrap_or_default().trim().to_string();
                if text.is_empty() { buf.clear(); continue; }
                if in_cpe {
                    if let Some(p) = cur_port.as_mut() {
                        if !p.cpe.contains(&text) { p.cpe.push(text.clone()); }
                    }
                } else if in_hostname {
                    if let Some(h) = cur_host.as_mut() { if h.hostname.is_none() { h.hostname = Some(text); } }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(hosts)
}

fn attr(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.as_ref() == key.as_bytes() {
            return a.unescape_value().ok().map(|s| s.to_string());
        }
    }
    None
}

fn build_banner(product: Option<&str>, version: Option<&str>, extra: Option<&str>) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    if let Some(p) = product { if !p.is_empty() { parts.push(p); } }
    if let Some(v) = version { if !v.is_empty() { parts.push(v); } }
    if let Some(x) = extra { if !x.is_empty() { parts.push(x); } }
    if parts.is_empty() { None } else { Some(parts.join(" ")) }
}

fn is_vuln_script(id: &str) -> bool {
    let id = id.to_lowercase();
    id.contains("vuln") || id.starts_with("cve") || id.contains("exploit")
}

fn extract_cves_and_severity(output: &str) -> (Vec<String>, Severity) {
    let mut cves = Vec::new();
    let mut token = String::new();
    let bytes = output.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if output[i..].to_uppercase().starts_with("CVE-") {
            token.clear();
            for ch in output[i..].chars() {
                if ch.is_ascii_alphanumeric() || ch == '-' { token.push(ch); } else { break; }
                if token.len() > 20 { break; }
            }
            if token.len() >= 10 && !cves.contains(&token.to_uppercase()) { cves.push(token.to_uppercase()); }
            i += token.len().max(1);
        } else {
            i += 1;
        }
    }
    let lower = output.to_lowercase();
    let severity = if lower.contains("critical") || lower.contains("cvss: 9") || lower.contains("cvss:10") {
        Severity::Critical
    } else if lower.contains("high") || lower.contains("cvss: 8") || lower.contains("cvss: 7") {
        Severity::High
    } else if lower.contains("medium") || lower.contains("cvss: 6") || lower.contains("cvss: 5") || lower.contains("cvss: 4") {
        Severity::Medium
    } else if lower.contains("low") {
        Severity::Low
    } else if !cves.is_empty() || lower.contains("vulnerable") {
        Severity::High
    } else {
        Severity::Info
    };
    (cves, severity)
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n { s.to_string() } else { format!("{}...", &s[..n]) }
}

pub fn compute_risk(host: &HostRecord) -> u32 {
    let mut score: u32 = 0;
    for p in &host.ports {
        if p.state != "open" { continue; }
        score += match p.port {
            21|23|445|3389|5900 => 20,
            22|25|110|143|3306|5432|6379|27017 => 10,
            80|8080 => 5,
            443|8443 => 3,
            _ => 2,
        };
    }
    for v in &host.vulns {
        score += match v.severity {
            Severity::Critical => 40,
            Severity::High => 25,
            Severity::Medium => 12,
            Severity::Low => 5,
            Severity::Info | Severity::Unknown => 1,
        };
    }
    score.min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" ?>
<nmaprun scanner="nmap" args="nmap">
  <host starttime="1"><status state="up" reason="echo-reply"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="TestVendor"/>
    <hostnames><hostname name="ubuntu.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" extrainfo="Ubuntu Linux"/>
        <script id="ssh-hostkey" output="1024 aa:bb"/>
      </port>
      <port protocol="tcp" portid="80"><state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
        <cpe>cpe:/a:nginx:nginx:1.18.0</cpe>
      </port>
    </ports>
    <os><osmatch name="Linux 5.4" accuracy="98"/></os>
    <trace><hop ttl="1" ipaddr="192.168.1.1"/></trace>
  </host>
</nmaprun>"#;

    #[test]
    fn parses_host_ports_cpe_os_and_trace() {
        let hosts = parse_nmap_xml(SAMPLE).unwrap();
        assert_eq!(hosts.len(), 1);
        let h = &hosts[0];
        assert_eq!(h.ip, "192.168.1.50");
        assert_eq!(h.hostname.as_deref(), Some("ubuntu.local"));
        assert_eq!(h.mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(h.os.as_deref(), Some("Linux 5.4"));
        assert_eq!(h.ports.len(), 2);
        assert_eq!(h.ports[0].product.as_deref(), Some("OpenSSH"));
        assert_eq!(h.ports[1].cpe, vec!["cpe:/a:nginx:nginx:1.18.0"]);
        assert_eq!(h.traceroute_hops, vec!["192.168.1.1"]);
        assert!(h.risk_score > 0);
    }
}
