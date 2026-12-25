use crate::models::{HostRecord, Severity, VulnMatch};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CveEntry {
    pub cve: String,
    #[serde(default)]
    pub cpe_prefix: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub version_prefix: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub score: Option<f32>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CveIndex {
    entries: Vec<CveEntry>,
}

impl CveIndex {
    pub fn load_from_dir(dir: &Path) -> Arc<Self> {
        let mut entries = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let path = e.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") { continue; }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(v) = serde_json::from_str::<Vec<CveEntry>>(&text) {
                        entries.extend(v);
                    } else if let Ok(v) = serde_json::from_str::<HashMap<String, Vec<CveEntry>>>(&text) {
                        for (_, mut items) in v { entries.append(&mut items); }
                    }
                }
            }
        }
        Arc::new(Self { entries })
    }

    pub fn match_host(&self, host: &HostRecord) -> Vec<VulnMatch> {
        let mut out = Vec::new();
        for port in &host.ports {
            if port.state != "open" { continue; }
            for cpe in &port.cpe {
                let cpe_l = cpe.to_lowercase();
                for e in &self.entries {
                    let pref = e.cpe_prefix.to_lowercase();
                    if !pref.is_empty() && cpe_l.starts_with(&pref) {
                        out.push(entry_to_match(e, port.port, port.service.clone(), Some(cpe.clone())));
                    }
                }
            }
            // banner/product fallback
            let product = port.product.clone().unwrap_or_default().to_lowercase();
            let version = port.version.clone().unwrap_or_default().to_lowercase();
            let banner = port.banner.clone().unwrap_or_default().to_lowercase();
            for e in &self.entries {
                let ep = e.product.to_lowercase();
                if ep.is_empty() { continue; }
                let product_hit = (!product.is_empty() && product.contains(&ep)) || (!banner.is_empty() && banner.contains(&ep));
                if !product_hit { continue; }
                let ver_ok = e.version_prefix.is_empty() || version.starts_with(&e.version_prefix.to_lowercase()) || banner.contains(&e.version_prefix.to_lowercase());
                if ver_ok {
                    out.push(entry_to_match(e, port.port, port.service.clone(), port.cpe.first().cloned()));
                }
            }
        }
        // dedupe
        let mut deduped: Vec<VulnMatch> = Vec::new();
        for m in out {
            if !deduped.iter().any(|x| x.cve == m.cve && x.port == m.port) {
                deduped.push(m);
            }
        }
        deduped
    }
}

fn entry_to_match(e: &CveEntry, port: u16, service: Option<String>, cpe: Option<String>) -> VulnMatch {
    VulnMatch {
        port,
        service,
        cpe,
        cve: e.cve.clone(),
        severity: parse_severity(&e.severity, e.score),
        score: e.score,
        summary: e.summary.clone(),
        reference: e.reference.clone(),
    }
}

fn parse_severity(s: &str, score: Option<f32>) -> Severity {
    match s.to_lowercase().as_str() {
        "critical" => return Severity::Critical,
        "high" => return Severity::High,
        "medium" => return Severity::Medium,
        "low" => return Severity::Low,
        "info" => return Severity::Info,
        _ => {}
    }
    match score.unwrap_or(0.0) {
        x if x >= 9.0 => Severity::Critical,
        x if x >= 7.0 => Severity::High,
        x if x >= 4.0 => Severity::Medium,
        x if x > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}
