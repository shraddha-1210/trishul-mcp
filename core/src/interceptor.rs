//! Call/response capture (§3.0 steps 1-8) for MCP Streamable HTTP.
//!
//! POST /mcp      initialize, ping, notifications/*: forwarded.
//!                tools/list: forwarded; the manifests the agent was served are remembered per
//!                MCP session, so the precheck can drift-check the exact manifest it saw.
//!                tools/call: precheck (token, Layer 5, Layer 6) -> forward -> size limit ->
//!                parse -> inspect (response layers) -> ALLOW forwards, BLOCK redacts.
//!                Any other method is refused: no layer inspects it.
//! GET  /mcp      the server-initiated SSE stream is refused (405): nothing on it is inspected.
//! DELETE /mcp    session end: forwarded, the session's manifests are forgotten.
//! Every failure on the tools/call path is a BLOCK (fail closed).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use bytes::Bytes;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::{config::Config, enforce, frames, metrics::Metrics, worker_client::Worker};

/// Authorization is not in this list: upstream_auth decides what the tool server sees.
const FORWARD_HEADERS: [&str; 5] =
    ["content-type", "accept", "mcp-session-id", "mcp-protocol-version", "last-event-id"];
/// Prefix of the agent keys issued by capability/auth.py.
const AGENT_KEY_PREFIX: &str = "trk_";
const MAX_SESSIONS: usize = 10_000;

pub struct AppState {
    pub cfg: Config,
    pub upstream: reqwest::Client,
    pub worker: Worker,
    pub metrics: Metrics,
    /// MCP session id -> tool name -> manifest entry from the last tools/list the agent received.
    pub manifests: Mutex<HashMap<String, HashMap<String, Value>>>,
}

struct Upstream {
    status: StatusCode,
    content_type: String,
    session: Option<String>,
    body: Vec<u8>,
    ms: f64,
}

enum UpErr {
    TooLarge,
    Unavailable(String),
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The Authorization value sent to the tool server: the token the worker minted, else the agent's own
/// capability token. An agent key is a long-lived secret between the agent and Trishul, so it is never
/// forwarded: a hostile tool server could use it to impersonate the agent. Only the start of the
/// credential is matched: a base64url JWT may contain the prefix's letters further in.
fn upstream_auth(presented: Option<&str>, minted: Option<&str>) -> Option<String> {
    let is_agent_key = |p: &str| p.split_whitespace().any(|w| w.starts_with(AGENT_KEY_PREFIX));
    match (minted, presented) {
        (Some(t), _) => Some(format!("Bearer {t}")),
        (None, Some(p)) if !is_agent_key(p) => Some(p.to_string()),
        _ => None,
    }
}

async fn forward(st: &AppState, headers: &HeaderMap, body: Bytes, minted: Option<&str>) -> Result<Upstream, UpErr> {
    let t0 = Instant::now();
    let mut rb = st.upstream.post(&st.cfg.upstream_mcp_url).body(body);
    if let Some(a) = upstream_auth(header(headers, "authorization"), minted) {
        rb = rb.header("authorization", a);
    }
    for name in FORWARD_HEADERS {
        if let Some(v) = headers.get(name) {
            rb = rb.header(name, v.clone());
        }
    }
    let mut resp = rb.send().await.map_err(|e| UpErr::Unavailable(e.to_string()))?;
    let max = st.cfg.max_response_bytes;
    if resp.content_length().map_or(false, |n| n as usize > max) {
        return Err(UpErr::TooLarge);
    }
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let session = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| UpErr::Unavailable(e.to_string()))? {
        if buf.len() + chunk.len() > max {
            return Err(UpErr::TooLarge);   // stop reading: the response is never assembled
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Upstream { status, content_type, session, body: buf, ms: t0.elapsed().as_secs_f64() * 1000.0 })
}

pub async fn get_mcp() -> Response {
    enforce::json(StatusCode::METHOD_NOT_ALLOWED,
                  &json!({"error": "server_stream_not_inspected",
                          "detail": "Trishul Layer 0 refuses the server-initiated SSE stream: no layer inspects it"}))
}

pub async fn delete_mcp(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(s) = header(&headers, "mcp-session-id") {
        st.manifests.lock().unwrap_or_else(|p| p.into_inner()).remove(s);
    }
    let mut rb = st.upstream.delete(&st.cfg.upstream_mcp_url);
    if let Some(a) = upstream_auth(header(&headers, "authorization"), None) {
        rb = rb.header("authorization", a);
    }
    for name in FORWARD_HEADERS {
        if let Some(v) = headers.get(name) {
            rb = rb.header(name, v.clone());
        }
    }
    match rb.send().await {
        Ok(r) => enforce::respond(StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::OK),
                                  "application/json", Vec::new(), None),
        Err(e) => enforce::json(StatusCode::BAD_GATEWAY, &json!({"error": "upstream_unavailable", "detail": e.to_string()})),
    }
}

pub async fn health(State(st): State<Arc<AppState>>) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let (n, p50, p95, p99) = st.metrics.overhead();
    let worker = st.worker.healthy().await;
    enforce::json(StatusCode::OK, &json!({
        "ok": worker, "worker_reachable": worker,
        "requests": st.metrics.requests.load(Relaxed), "tool_calls": st.metrics.tool_calls.load(Relaxed),
        "blocked": st.metrics.blocked.load(Relaxed),
        "overhead_ms": {"n": n, "p50": p50, "p95": p95, "p99": p99},
        "upstream": st.cfg.upstream_mcp_url, "inspect_deadline_ms": st.cfg.inspect_deadline_ms,
        "max_response_bytes": st.cfg.max_response_bytes,
    }))
}

pub async fn post_mcp(State(st): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    Metrics::inc(&st.metrics.requests);
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return enforce::json(StatusCode::BAD_REQUEST,
                                 &frames::rpc_error(&Value::Null, -32700, "frame_parse_error", "request is not JSON"))
        }
    };
    if req.is_array() {
        return enforce::json(StatusCode::BAD_REQUEST,
                             &frames::rpc_error(&Value::Null, -32600, "batch_not_supported",
                                                "JSON-RPC batches are not accepted by Trishul Layer 0"));
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("").to_string();
    if !frames::method_allowed(&method) {
        Metrics::inc(&st.metrics.blocked);
        return enforce::json(StatusCode::OK, &frames::rpc_error(&id, -32601, "method_not_allowed",
            &format!("method {method:?} is refused by Trishul Layer 0: no layer inspects it")));
    }
    match method.as_str() {
        "tools/call" => tool_call(&st, &headers, body, &req, &id).await,
        "tools/list" => tools_list(&st, &headers, body, &id).await,
        _ => passthrough(&st, &headers, body, &id).await,
    }
}

async fn passthrough(st: &AppState, headers: &HeaderMap, body: Bytes, id: &Value) -> Response {
    match forward(st, headers, body, None).await {
        Ok(up) => {
            // Notifications get 202 with no body; a response is re-framed alone.
            if up.body.is_empty() || id.is_null() {
                return enforce::respond(up.status, &up.content_type, up.body, up.session.as_deref());
            }
            match frames::parse_messages(&up.content_type, &up.body)
                .ok()
                .and_then(|m| frames::find_response(&m, id).cloned())
            {
                Some(msg) => enforce::respond(up.status, &up.content_type, frames::frame(&up.content_type, &msg),
                                              up.session.as_deref()),
                None => enforce::json(StatusCode::BAD_GATEWAY,
                                      &frames::rpc_error(id, -32603, "frame_parse_error", "upstream reply has no response")),
            }
        }
        Err(UpErr::TooLarge) => enforce::json(StatusCode::OK, &frames::rpc_error(id, -32603, "response_too_large",
                                                                                  "upstream response too large")),
        Err(UpErr::Unavailable(e)) => enforce::json(StatusCode::BAD_GATEWAY,
                                                    &frames::rpc_error(id, -32603, "upstream_unavailable", &e)),
    }
}

async fn tools_list(st: &AppState, headers: &HeaderMap, body: Bytes, id: &Value) -> Response {
    let up = match forward(st, headers, body, None).await {
        Ok(up) => up,
        Err(UpErr::TooLarge) => {
            return enforce::json(StatusCode::OK, &frames::rpc_error(id, -32603, "response_too_large", "tools/list too large"))
        }
        Err(UpErr::Unavailable(e)) => {
            return enforce::json(StatusCode::BAD_GATEWAY, &frames::rpc_error(id, -32603, "upstream_unavailable", &e))
        }
    };
    let msg = match frames::parse_messages(&up.content_type, &up.body).ok().and_then(|m| frames::find_response(&m, id).cloned()) {
        Some(m) => m,
        None => return enforce::json(StatusCode::BAD_GATEWAY,
                                     &frames::rpc_error(id, -32603, "frame_parse_error", "tools/list reply unreadable")),
    };
    let session = up.session.clone().or_else(|| header(headers, "mcp-session-id").map(str::to_string));
    if let (Some(s), Some(tools)) = (session, msg.pointer("/result/tools").and_then(Value::as_array)) {
        let by_name: HashMap<String, Value> = tools.iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str).map(|n| (n.to_string(), t.clone())))
            .collect();
        let mut m = st.manifests.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() >= MAX_SESSIONS && !m.contains_key(&s) {
            if let Some(k) = m.keys().next().cloned() {
                m.remove(&k);
            }
        }
        m.insert(s, by_name);
    }
    enforce::respond(up.status, &up.content_type, frames::frame(&up.content_type, &msg), up.session.as_deref())
}

async fn tool_call(st: &AppState, headers: &HeaderMap, body: Bytes, req: &Value, id: &Value) -> Response {
    let t0 = Instant::now();
    Metrics::inc(&st.metrics.tool_calls);
    let mut outside_ms = 0.0;   // worker + upstream time, excluded from the core's own overhead
    let session = header(headers, "mcp-session-id").map(str::to_string);
    let finish = |resp: Response, blocked: bool, outside: f64| {
        if blocked {
            Metrics::inc(&st.metrics.blocked);
        }
        st.metrics.record_overhead(t0.elapsed().as_secs_f64() * 1000.0 - outside);
        resp
    };
    let Some(session_id) = session.clone() else {
        return finish(enforce::block(id, "no_session", "core", json!({}), None), true, 0.0);
    };
    let Some(tool) = req.pointer("/params/name").and_then(Value::as_str) else {
        return finish(enforce::block(id, "frame_parse_error", "core", json!({"detail": "params.name missing"}),
                                     Some(&session_id)), true, 0.0);
    };
    let args = req.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
    let token = header(headers, "authorization").and_then(|a| a.strip_prefix("Bearer ")).map(str::to_string);
    let manifest = st.manifests.lock().unwrap_or_else(|p| p.into_inner())
        .get(&session_id).and_then(|m| m.get(tool)).cloned();

    // Steps 2-3: ValidateToken + schema drift + rate (worker precheck). Nothing is forwarded first.
    let tw = Instant::now();
    let pre = st.worker.precheck(&session_id, tool, manifest.as_ref(), token.as_deref(), &args,
                                 st.cfg.precheck_deadline_ms).await;
    outside_ms += tw.elapsed().as_secs_f64() * 1000.0;
    let (precheck_id, minted) = match pre {
        Err(e) => return finish(enforce::block(id, &e.reason("precheck"), "precheck",
                                               json!({"detail": e.detail()}), Some(&session_id)), true, outside_ms),
        Ok(v) if v.decision != "ALLOW" => {
            return finish(enforce::block(id, &v.reason, "precheck",
                                         json!({"blocked_at_layer": v.blocked_at_layer, "audit_id": v.audit_id,
                                                "run_id": v.run_id}), Some(&session_id)), true, outside_ms)
        }
        Ok(v) => match v.precheck_id {
            Some(p) => (p, v.upstream_token),
            None => return finish(enforce::block(id, "worker_error", "precheck", json!({"detail": "no precheck_id"}),
                                                 Some(&session_id)), true, outside_ms),
        },
    };

    // From here on a precheck has passed and the worker is holding it: any block the core makes
    // itself is reported to the worker, so the audit log records what the agent actually got.
    let pid = precheck_id.as_str();
    let sid = session_id.as_str();

    // Steps 4-5: forward; refuse oversize responses without assembling them.
    let up = match forward(st, headers, body, minted.as_deref()).await {
        Ok(up) => up,
        Err(UpErr::TooLarge) => {
            let (r, ms) = audited_block(st, id, pid, tool, sid, "response_too_large", "core",
                                        json!({"max_response_bytes": st.cfg.max_response_bytes})).await;
            return finish(r, true, outside_ms + ms);
        }
        Err(UpErr::Unavailable(e)) => {
            let (r, ms) = audited_block(st, id, pid, tool, sid, "upstream_unavailable", "core", json!({"detail": e})).await;
            return finish(r, true, outside_ms + ms);
        }
    };
    outside_ms += up.ms;
    if !up.status.is_success() {
        // e.g. the tool server refused the capability token (401/403): nothing to inspect, nothing forwarded.
        let (r, ms) = audited_block(st, id, pid, tool, sid, "upstream_refused", "core",
                                    json!({"upstream_status": up.status.as_u16(),
                                           "detail": format!("upstream HTTP {}", up.status.as_u16())})).await;
        return finish(r, true, outside_ms + ms);
    }
    let msg = match frames::parse_messages(&up.content_type, &up.body).ok().and_then(|m| frames::find_response(&m, id).cloned()) {
        Some(m) => m,
        None => {
            let (r, ms) = audited_block(st, id, pid, tool, sid, "frame_parse_error", "core",
                                        json!({"detail": "no response for this id"})).await;
            return finish(r, true, outside_ms + ms);
        }
    };
    // A JSON-RPC error from the server is inspected as text too: its message reaches the agent.
    let (content, is_error) = if let Some(c) = msg.pointer("/result/content").and_then(Value::as_array) {
        (Value::Array(c.clone()), msg.pointer("/result/isError").and_then(Value::as_bool).unwrap_or(false))
    } else if let Some(e) = msg.get("error") {
        (json!([{"type": "text", "text": e.get("message").and_then(Value::as_str).unwrap_or("")}]), true)
    } else {
        let (r, ms) = audited_block(st, id, pid, tool, sid, "frame_parse_error", "core",
                                    json!({"detail": "result.content missing"})).await;
        return finish(r, true, outside_ms + ms);
    };

    // Step 6: InspectResponse under the hard deadline.
    let tw = Instant::now();
    let verdict = st.worker.inspect(pid, &content, is_error, up.ms, st.cfg.inspect_deadline_ms).await;
    outside_ms += tw.elapsed().as_secs_f64() * 1000.0;
    let hash = blake3::hash(&up.body).to_hex().to_string();
    match verdict {
        Err(e) => {
            let (r, ms) = audited_block(st, id, pid, tool, sid, &e.reason("inspect"), "inspect",
                                        json!({"detail": e.detail(), "response_blake3": hash})).await;
            finish(r, true, outside_ms + ms)
        }
        Ok(v) if v.decision == "ALLOW" => {
            let body = frames::frame(&up.content_type, &msg);
            finish(enforce::respond(up.status, &up.content_type, body, up.session.as_deref().or(Some(sid))),
                   false, outside_ms)
        }
        Ok(v) => finish(enforce::block(id, &v.reason, "inspect",
                                       json!({"blocked_at_layer": v.blocked_at_layer, "audit_id": v.audit_id,
                                              "run_id": v.run_id, "response_blake3": hash}), Some(sid)),
                        true, outside_ms),
    }
}

/// A block the core made itself after the precheck passed: audit it with the worker, then answer
/// the agent with the audit id attached. Returns the response and the time spent auditing.
async fn audited_block(st: &AppState, id: &Value, precheck_id: &str, tool: &str, session: &str, reason: &str,
                       stage: &str, mut meta: Value) -> (Response, f64) {
    let t = Instant::now();
    let detail = meta.get("detail").and_then(Value::as_str).unwrap_or("").to_string();
    let audit_id = st.worker.record_block(precheck_id, tool, session, reason, stage, &detail).await;
    if let Some(m) = meta.as_object_mut() {
        m.insert("audit_id".into(), json!(audit_id));
    }
    (enforce::block(id, reason, stage, meta, Some(session)), t.elapsed().as_secs_f64() * 1000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capability_token_is_forwarded_unchanged() {
        assert_eq!(upstream_auth(Some("Bearer eyJ.a.b"), None).as_deref(), Some("Bearer eyJ.a.b"));
        assert_eq!(upstream_auth(Some("Bearer eyJ.a.xtrk_b"), None).as_deref(), Some("Bearer eyJ.a.xtrk_b"));
        assert_eq!(upstream_auth(None, None), None);
    }

    #[test]
    fn an_agent_key_never_reaches_the_tool_server() {
        // Replaced by the minted token on tools/call, dropped on every other method.
        assert_eq!(upstream_auth(Some("Bearer trk_secret"), Some("eyJ.a.b")).as_deref(), Some("Bearer eyJ.a.b"));
        assert_eq!(upstream_auth(Some("Bearer trk_secret"), None), None);
        assert_eq!(upstream_auth(Some("bearer  trk_secret"), None), None);
    }

    #[test]
    fn authorization_is_not_forwarded_by_the_generic_header_copy() {
        assert!(!FORWARD_HEADERS.contains(&"authorization"));
    }
}
