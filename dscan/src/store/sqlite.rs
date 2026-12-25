use crate::models::{HostRecord, ScanSnapshot};
use chrono::Utc;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open_default() -> Result<Self, String> {
        let path = std::env::var("DSCAN_DB").unwrap_or_else(|_| "dscan.db".into());
        Self::open(PathBuf::from(path))
    }

    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() { if !parent.as_os_str().is_empty() { let _ = std::fs::create_dir_all(parent); } }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS host_snapshots (
                scan_id TEXT NOT NULL,
                target TEXT NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                os TEXT,
                status TEXT,
                risk_score INTEGER NOT NULL,
                data_json TEXT NOT NULL,
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS port_observations (
                target TEXT NOT NULL,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                banner_hash TEXT NOT NULL,
                service TEXT,
                banner TEXT,
                last_seen TEXT NOT NULL,
                PRIMARY KEY(target, ip, port, protocol)
             );"
        ).map_err(|e| e.to_string())?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    pub fn save_scan(&self, scan_id: &str, target: &str, hosts: &[HostRecord]) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let now = Utc::now().to_rfc3339();
        conn.execute("INSERT OR REPLACE INTO scans(scan_id,target,created_at) VALUES (?1,?2,?3)", params![scan_id, target, now]).map_err(|e| e.to_string())?;
        for h in hosts {
            let data = serde_json::to_string(h).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO host_snapshots(scan_id,target,ip,hostname,os,status,risk_score,data_json,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![scan_id, target, h.ip, h.hostname, h.os, h.status, h.risk_score as i64, data, now]
            ).map_err(|e| e.to_string())?;
            for p in &h.ports {
                let hash = banner_hash(p.banner.as_deref().or(p.product.as_deref()).unwrap_or(""));
                conn.execute(
                    "INSERT INTO port_observations(target,ip,port,protocol,banner_hash,service,banner,last_seen)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                     ON CONFLICT(target,ip,port,protocol) DO UPDATE SET banner_hash=excluded.banner_hash, service=excluded.service, banner=excluded.banner, last_seen=excluded.last_seen",
                    params![target, h.ip, p.port as i64, p.protocol, hash, p.service, p.banner, now]
                ).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn list_scans(&self) -> Result<Vec<ScanSnapshot>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT scan_id,target,created_at FROM scans ORDER BY created_at DESC LIMIT 50").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |row| {
            Ok(ScanSnapshot { scan_id: row.get(0)?, target: row.get(1)?, created_at: row.get(2)?, hosts: vec![] })
        }).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows { out.push(r.map_err(|e| e.to_string())?); }
        Ok(out)
    }

    pub fn get_scan(&self, scan_id: &str) -> Result<Option<ScanSnapshot>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT target,created_at FROM scans WHERE scan_id=?1").map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![scan_id]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else { return Ok(None); };
        let target: String = row.get(0).map_err(|e| e.to_string())?;
        let created_at: String = row.get(1).map_err(|e| e.to_string())?;
        drop(rows);
        let mut hstmt = conn.prepare("SELECT data_json FROM host_snapshots WHERE scan_id=?1 ORDER BY ip").map_err(|e| e.to_string())?;
        let hrows = hstmt.query_map(params![scan_id], |row| row.get::<_, String>(0)).map_err(|e| e.to_string())?;
        let mut hosts = Vec::new();
        for r in hrows {
            let json = r.map_err(|e| e.to_string())?;
            if let Ok(h) = serde_json::from_str::<HostRecord>(&json) { hosts.push(h); }
        }
        Ok(Some(ScanSnapshot { scan_id: scan_id.to_string(), target, created_at, hosts }))
    }

    pub fn diff_target(&self, target: &str, current: &[HostRecord]) -> Result<serde_json::Value, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT ip,port,protocol,banner_hash FROM port_observations WHERE target=?1").map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![target], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u16, row.get::<_, String>(2)?, row.get::<_, String>(3)?))
        }).map_err(|e| e.to_string())?;
        let mut prev: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for r in rows { let (ip,port,proto,hash)=r.map_err(|e| e.to_string())?; prev.insert(format!("{ip}|{port}|{proto}"), hash); }
        let mut added = Vec::new();
        let mut changed = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for h in current {
            for p in &h.ports {
                let k = format!("{}|{}|{}", h.ip, p.port, p.protocol);
                seen.insert(k.clone());
                let hash = banner_hash(p.banner.as_deref().or(p.product.as_deref()).unwrap_or(""));
                match prev.get(&k) {
                    None => added.push(serde_json::json!({"ip":h.ip,"port":p.port,"protocol":p.protocol,"banner":p.banner})),
                    Some(old) if old != &hash => changed.push(serde_json::json!({"ip":h.ip,"port":p.port,"protocol":p.protocol,"banner":p.banner})),
                    _ => {}
                }
            }
        }
        let mut removed = Vec::new();
        for k in prev.keys() { if !seen.contains(k) {
            let parts: Vec<&str> = k.split('|').collect();
            if parts.len()==3 { removed.push(serde_json::json!({"ip":parts[0],"port":parts[1].parse::<u16>().unwrap_or(0),"protocol":parts[2]})); }
        }}
        Ok(serde_json::json!({"added":added,"changed":changed,"removed":removed}))
    }
}

fn banner_hash(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.trim().as_bytes());
    hex::encode(hasher.finalize())
}
