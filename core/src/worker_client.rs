//! Calls to the Python worker API (backend/core_api.py) with hard deadlines.
//! Stands in for the spec's grpc_client.rs: JSON over HTTPS with mTLS instead of gRPC.

use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct Verdict {
    pub decision: String,
    pub reason: String,
    pub blocked_at_layer: Option<String>,
    pub precheck_id: Option<String>,
    pub audit_id: Option<i64>,
    pub run_id: String,
    /// Capability token the worker minted for a caller that presented an agent key.
    #[serde(default)]
    pub upstream_token: Option<String>,
}

/// Why the core could not get a verdict. Every variant is enforced as BLOCK (fail closed).
#[derive(Debug)]
pub enum WorkerError {
    Timeout,
    Unavailable(String),
    Status(u16, String),
    BadReply(String),
}

impl WorkerError {
    pub fn reason(&self, stage: &str) -> String {
        match self {
            WorkerError::Timeout => format!("{stage}_timeout"),
            WorkerError::Unavailable(_) => "worker_unavailable".into(),
            WorkerError::Status(..) | WorkerError::BadReply(_) => "worker_error".into(),
        }
    }
    pub fn detail(&self) -> String {
        match self {
            WorkerError::Timeout => "deadline exceeded".into(),
            WorkerError::Unavailable(e) | WorkerError::BadReply(e) => e.clone(),
            WorkerError::Status(s, b) => format!("HTTP {s}: {b}"),
        }
    }
}

pub struct Worker {
    pub client: reqwest::Client,
    pub base: String,
}

impl Worker {
    async fn post(&self, path: &str, body: &Value, deadline_ms: u64) -> Result<Verdict, WorkerError> {
        let fut = async {
            let resp = self
                .client
                .post(format!("{}{}", self.base, path))
                .json(body)
                .send()
                .await
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| WorkerError::Unavailable(e.to_string()))?;
            if !status.is_success() {
                return Err(WorkerError::Status(status.as_u16(), text.chars().take(300).collect()));
            }
            serde_json::from_str::<Verdict>(&text).map_err(|e| WorkerError::BadReply(e.to_string()))
        };
        match tokio::time::timeout(Duration::from_millis(deadline_ms), fut).await {
            Ok(r) => r,
            Err(_) => Err(WorkerError::Timeout),
        }
    }

    pub async fn precheck(&self, session: &str, tool: &str, manifest: Option<&Value>, token: Option<&str>,
                          arguments: &Value, deadline_ms: u64) -> Result<Verdict, WorkerError> {
        let body = json!({"mcp_session_id": session, "tool_name": tool, "manifest": manifest,
                          "token": token, "arguments": arguments});
        self.post("/v1/precheck", &body, deadline_ms).await
    }

    pub async fn inspect(&self, precheck_id: &str, content: &Value, is_error: bool, upstream_ms: f64,
                         deadline_ms: u64) -> Result<Verdict, WorkerError> {
        let body = json!({"precheck_id": precheck_id, "content": content, "is_error": is_error,
                          "upstream_ms": upstream_ms});
        self.post("/v1/inspect", &body, deadline_ms).await
    }

    /// Audit a block the core made itself after a precheck passed. Best effort with a short
    /// deadline: the agent is blocked either way; the audit id is returned when the worker answers.
    pub async fn record_block(&self, precheck_id: &str, tool: &str, session: &str, reason: &str, stage: &str,
                              detail: &str) -> Option<i64> {
        let body = json!({"precheck_id": precheck_id, "tool_name": tool, "mcp_session_id": session,
                          "reason": reason, "stage": stage, "detail": detail.chars().take(900).collect::<String>()});
        match self.post("/v1/record-block", &body, 3000).await {
            Ok(v) => v.audit_id,
            Err(e) => {
                eprintln!("trishul-core: could not audit block {reason} for {precheck_id}: {}", e.detail());
                None
            }
        }
    }

    pub async fn healthy(&self) -> bool {
        matches!(tokio::time::timeout(Duration::from_secs(2),
                                      self.client.get(format!("{}/v1/health", self.base)).send()).await,
                 Ok(Ok(r)) if r.status().is_success())
    }
}
