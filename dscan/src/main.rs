mod api;
mod context;
mod models;
mod scan;
mod store;
mod util;
mod vuln;

use crate::api::router;
use crate::scan::pipeline::AppState;
use crate::store::Store;
use crate::vuln::CveIndex;
use tower_http::cors::{Any, CorsLayer};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let store = Store::open_default().expect("failed to open sqlite store");
    let cve_dir = std::env::var("DSCAN_CVE_DIR").unwrap_or_else(|_| "./cve_data".into());
    let cve_index = CveIndex::load_from_dir(std::path::Path::new(&cve_dir));
    let state = AppState::new(store, cve_index);

    let cors = CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any);
    let app = router(state).layer(cors);

    let addr = std::env::var("DSCAN_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind failed");
    tracing::info!("DScan backend listening on http://{addr}");
    axum::serve(listener, app).await.expect("server failed");
}
