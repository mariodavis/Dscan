use crate::models::{DeepScanRequest, ScanEvent, ScanRequest, ScanSnapshot};
use crate::scan::pipeline::{run_deep_scan, start_scan, AppState};
use crate::util::validate::parse_target;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use std::convert::Infallible;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/scans", post(create_scan).get(list_scans))
        .route("/api/scans/:id", get(get_scan).delete(cancel_scan))
        .route("/api/scans/:id/events", get(scan_events))
        .route("/api/scans/:id/deep", post(deep_scan))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"ok": true, "name":"dscan","mode":"streaming"}))
}

async fn create_scan(State(state): State<AppState>, Json(req): Json<ScanRequest>) -> impl IntoResponse {
    match start_scan(state, req).await {
        Ok(handle) => (StatusCode::ACCEPTED, Json(serde_json::json!({"scan_id": handle.scan_id, "target": handle.target}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

async fn list_scans(State(state): State<AppState>) -> impl IntoResponse {
    match state.store.list_scans() {
        Ok(scans) => Json(serde_json::json!({"scans": scans})).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

async fn get_scan(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    // prefer live state
    if let Some(handle) = state.scans.lock().await.get(&id).cloned() {
        let hosts = handle.hosts.lock().await.values().cloned().collect::<Vec<_>>();
        let snap = ScanSnapshot { scan_id: id.clone(), target: handle.target.clone(), created_at: chrono::Utc::now().to_rfc3339(), hosts };
        return Json(snap).into_response();
    }
    match state.store.get_scan(&id) {
        Ok(Some(scan)) => Json(scan).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"scan not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

async fn cancel_scan(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    if let Some(handle) = state.scans.lock().await.get(&id).cloned() {
        handle.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        return Json(serde_json::json!({"ok":true,"scan_id":id,"status":"cancelling"})).into_response();
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"scan not found"}))).into_response()
}

async fn scan_events(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let handle = { state.scans.lock().await.get(&id).cloned() };
    let Some(handle) = handle else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"scan not found"}))).into_response();
    };
    let rx = handle.tx.subscribe();
    let history = handle.history.lock().await.clone();
    let last_seq = history.len() as u64;
    let replay = futures_util::stream::iter(history.into_iter().map(to_sse));
    let live = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok((seq, ev)) if seq > last_seq => Some(to_sse(ev)),
        _ => None,
    });
    let stream = futures_util::stream::StreamExt::chain(replay, live);
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping")).into_response()
}

async fn deep_scan(State(state): State<AppState>, Path(id): Path<String>, Json(req): Json<DeepScanRequest>) -> impl IntoResponse {
    let handle = { state.scans.lock().await.get(&id).cloned() };
    let Some(handle) = handle else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"scan not found"}))).into_response();
    };
    let ip = req.ip.trim().to_string();
    if ip.is_empty() || ip.len() > 255 || ip.chars().any(|c| c.is_control() || ";&|`$><\n\r\t\\\"'(){}".contains(c)) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid ip"}))).into_response();
    }
    let mut ports = req.ports.clone();
    ports.sort_unstable(); ports.dedup();
    if ports.is_empty() || ports.len() > 64 || ports.iter().any(|p| *p == 0) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid ports"}))).into_response();
    }
    match run_deep_scan(state, handle, ip, ports).await {
        Ok(host) => Json(serde_json::json!({"ok":true,"host":host})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

fn to_sse(ev: ScanEvent) -> Result<Event, Infallible> {
    let name = event_name(&ev);
    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
    Ok(Event::default().event(name).data(data))
}

fn event_name(ev: &ScanEvent) -> &'static str {
    match ev {
        ScanEvent::ScanStarted { .. } => "scan_started",
        ScanEvent::HostDiscovered { .. } => "host_discovered",
        ScanEvent::PortUpdated { .. } => "port_updated",
        ScanEvent::FingerprintReady { .. } => "fingerprint_ready",
        ScanEvent::VulnMatched { .. } => "vuln_matched",
        ScanEvent::ScanProgress { .. } => "scan_progress",
        ScanEvent::ScanError { .. } => "scan_error",
        ScanEvent::ScanComplete { .. } => "scan_complete",
    }
}
