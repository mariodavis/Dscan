use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum TargetKind {
    Ip(IpAddr),
    Cidr(IpNet),
    Hostname(String),
}

pub fn parse_target(input: &str) -> Result<TargetKind, String> {
    let t = input.trim();
    if t.is_empty() {
        return Err("target is required".into());
    }
    if t.len() > 255 {
        return Err("target is too long".into());
    }
    if t.chars().any(|c| c.is_control() || ";&|`$><\n\r\t\\\"'(){}".contains(c)) {
        return Err("target contains invalid characters".into());
    }

    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(TargetKind::Ip(ip));
    }
    if let Ok(net) = t.parse::<IpNet>() {
        // guard against accidental huge scans by default
        let max_prefix = match net {
            IpNet::V4(n) => n.prefix_len() >= 20,
            IpNet::V6(n) => n.prefix_len() >= 112,
        };
        if !max_prefix {
            return Err("CIDR too large (max /20 for IPv4, /112 for IPv6)".into());
        }
        return Ok(TargetKind::Cidr(net));
    }

    // strict-ish hostname label validation
    let labels: Vec<&str> = t.trim_end_matches('.').split('.').collect();
    if labels.is_empty() || labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return Err("invalid hostname".into());
    }
    let ok = labels.iter().all(|l| {
        let bytes = l.as_bytes();
        bytes.first().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
            && bytes.last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if !ok {
        return Err("invalid hostname".into());
    }
    Ok(TargetKind::Hostname(t.to_lowercase()))
}

pub fn ports_to_nmap_arg(ports: &[u16]) -> String {
    ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_command_injection() {
        assert!(parse_target("127.0.0.1; rm -rf /").is_err());
        assert!(parse_target("$(whoami)").is_err());
        assert!(parse_target("10.0.0.1 && id").is_err());
        assert!(parse_target("").is_err());
    }

    #[test]
    fn accepts_valid_targets() {
        assert!(matches!(parse_target("127.0.0.1").unwrap(), TargetKind::Ip(_)));
        assert!(matches!(parse_target("192.168.1.0/24").unwrap(), TargetKind::Cidr(_)));
        assert!(matches!(parse_target("example.local").unwrap(), TargetKind::Hostname(_)));
    }

    #[test]
    fn rejects_huge_cidr() {
        assert!(parse_target("10.0.0.0/8").is_err());
        assert!(parse_target("192.168.0.0/16").is_err());
    }
}
