//! Verdict application (§3.0 step 7): forward on ALLOW, redacted result + reason on BLOCK.

use axum::{body::Body, http::StatusCode, response::Response};
use serde_json::Value;

use crate::frames;

pub fn respond(status: StatusCode, content_type: &str, body: Vec<u8>, session: Option<&str>) -> Response {
    let mut b = Response::builder().status(status).header("content-type", content_type);
    if let Some(s) = session {
        b = b.header("mcp-session-id", s);
    }
    b.body(Body::from(body)).unwrap_or_else(|_| {
        Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR).body(Body::empty()).expect("static response")
    })
}

pub fn json(status: StatusCode, v: &Value) -> Response {
    respond(status, "application/json", v.to_string().into_bytes(), None)
}

/// A tools/call the core refuses or redacts. Always application/json, which every MCP client accepts.
pub fn block(id: &Value, reason: &str, stage: &str, meta: Value, session: Option<&str>) -> Response {
    let v = frames::blocked_result(id, reason, stage, meta);
    respond(StatusCode::OK, "application/json", v.to_string().into_bytes(), session)
}
