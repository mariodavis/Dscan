use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStage {
    Stage0Context,
    Stage1Discovery,
    Stage2Fingerprint,
    Stage3Vuln,
    Complete,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    Fast,
    Detailed,
}

impl Default for ScanProfile {
    fn default() -> Self {
        Self::Fast
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceInfo {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extrainfo: Option<String>,
    pub banner: Option<String>,
    pub cpe: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostRecord {
    pub ip: String,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    pub status: String,
    pub source: String,
    pub ports: Vec<ServiceInfo>,
    pub traceroute_hops: Vec<String>,
    pub risk_score: u32,
    pub vulns: Vec<VulnMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VulnMatch {
    pub port: u16,
    pub service: Option<String>,
    pub cpe: Option<String>,
    pub cve: String,
    pub severity: Severity,
    pub score: Option<f32>,
    pub summary: String,
    pub reference: Option<String>,
}

impl Default for Severity {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum ScanEvent {
    ScanStarted {
        scan_id: String,
        target: String,
        profile: ScanProfile,
    },
    HostDiscovered {
        scan_id: String,
        host: HostRecord,
    },
    PortUpdated {
        scan_id: String,
        ip: String,
        ports: Vec<ServiceInfo>,
    },
    FingerprintReady {
        scan_id: String,
        host: HostRecord,
    },
    VulnMatched {
        scan_id: String,
        ip: String,
        vulns: Vec<VulnMatch>,
        risk_score: u32,
    },
    ScanProgress {
        scan_id: String,
        stage: ScanStage,
        message: String,
        completed: usize,
        total: usize,
    },
    ScanError {
        scan_id: String,
        message: String,
        fatal: bool,
    },
    ScanComplete {
        scan_id: String,
        message: String,
        total_hosts: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub target: String,
    #[serde(default)]
    pub profile: ScanProfile,
    #[serde(default)]
    pub deep: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepScanRequest {
    pub scan_id: String,
    pub ip: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub scan_id: String,
    pub target: String,
    pub created_at: String,
    pub hosts: Vec<HostRecord>,
}
