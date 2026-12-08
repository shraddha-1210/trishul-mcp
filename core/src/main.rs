//! Trishul Layer 0: the reference monitor (implementation.md §3.0).
//!
//!     trishul-core [/etc/trishul/config.toml]
//!
//! Start-up refuses to run unauthenticated: the mTLS material must load, and the worker must
//! answer over mTLS (retried while the backend warms up its models) before the port opens.

mod config;
mod enforce;
mod frames;
mod interceptor;
mod metrics;
mod mtls;
mod worker_client;

use axum::{routing::get, Router};
use std::{collections::HashMap, path::Path, sync::{Arc, Mutex}, time::Duration};

use interceptor::AppState;

const WORKER_WAIT_S: u64 = 900;

#[tokio::main]
async fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/etc/trishul/config.toml".into());
    let cfg = config::Config::load(Path::new(&path)).unwrap_or_else(|e| die(2, &format!("config: {e}")));
    let worker_client = mtls::worker_client(&cfg).unwrap_or_else(|e| die(3, &format!("mTLS: {e}")));
    let upstream = mtls::upstream_client(&cfg).unwrap_or_else(|e| die(3, &e));
    let worker = worker_client::Worker { client: worker_client, base: cfg.worker_endpoint.trim_end_matches('/').into() };

    let mut waited = 0;
    while !worker.healthy().await {
        if waited >= WORKER_WAIT_S {
            die(4, &format!("worker {} did not answer over mTLS within {WORKER_WAIT_S} s", cfg.worker_endpoint));
        }
        if waited % 30 == 0 {
            eprintln!("trishul-core: waiting for worker {} over mTLS ({waited} s)", cfg.worker_endpoint);
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        waited += 3;
    }
    let listen = cfg.listen.clone();
    eprintln!("trishul-core: worker reachable over mTLS; enforcing {} on {listen} (inspect deadline {} ms, max response {} bytes)",
              cfg.upstream_mcp_url, cfg.inspect_deadline_ms, cfg.max_response_bytes);
    let st = Arc::new(AppState { cfg, upstream, worker, metrics: Default::default(), manifests: Mutex::new(HashMap::new()) });
    let app = Router::new()
        .route("/mcp", get(interceptor::get_mcp).post(interceptor::post_mcp).delete(interceptor::delete_mcp))
        .route("/core/health", get(interceptor::health))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| die(5, &format!("bind {listen}: {e}")));
    axum::serve(listener, app)
        .with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; })
        .await
        .unwrap_or_else(|e| die(6, &format!("server: {e}")));
}

fn die(code: i32, msg: &str) -> ! {
    eprintln!("trishul-core: refusing to run: {msg}");
    std::process::exit(code)
}
