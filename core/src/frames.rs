//! MCP Streamable HTTP framing: JSON-RPC bodies, either application/json or text/event-stream.
//! Pure functions, unit-tested below.

use serde_json::Value;

/// Allowed agent -> server methods. Anything else is refused: no layer inspects it.
pub fn method_allowed(method: &str) -> bool {
    matches!(method, "initialize" | "ping" | "tools/list" | "tools/call") || method.starts_with("notifications/")
}

/// The JSON-RPC messages in an upstream body. SSE: every `data:` payload of every event.
pub fn parse_messages(content_type: &str, body: &[u8]) -> Result<Vec<Value>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "response is not UTF-8".to_string())?;
    if content_type.starts_with("text/event-stream") {
        let norm = text.replace("\r\n", "\n");
        let mut out = Vec::new();
        for event in norm.split("\n\n") {
            let data: Vec<&str> = event
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|d| d.strip_prefix(' ').unwrap_or(d))
                .collect();
            if data.is_empty() {
                continue;
            }
            let joined = data.join("\n");
            if joined.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&joined).map_err(|e| format!("SSE data is not JSON: {e}"))?);
        }
        Ok(out)
    } else {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("body is not JSON: {e}"))?;
        Ok(match v {
            Value::Array(items) => items,
            other => vec![other],
        })
    }
}

/// The response to request `id` among `msgs` (a JSON-RPC response has an id and no method).
pub fn find_response<'a>(msgs: &'a [Value], id: &Value) -> Option<&'a Value> {
    msgs.iter().find(|m| m.get("method").is_none() && m.get("id") == Some(id))
}

/// One message re-framed the way the upstream framed it. Server notifications and requests that
/// rode along in an SSE stream are dropped: no layer inspects them.
pub fn frame(content_type: &str, msg: &Value) -> Vec<u8> {
    if content_type.starts_with("text/event-stream") {
        format!("event: message\ndata: {}\n\n", msg).into_bytes()
    } else {
        msg.to_string().into_bytes()
    }
}

/// The text a blocked tools/call returns: an MCP tool error the agent can read, with a
/// machine-readable reason in _meta.trishul (§3.0 "redacted response with a block reason").
pub fn blocked_result(id: &Value, reason: &str, stage: &str, meta: Value) -> Value {
    let mut trishul = serde_json::json!({"decision": "BLOCK", "reason": reason, "stage": stage});
    if let (Some(t), Value::Object(extra)) = (trishul.as_object_mut(), meta) {
        for (k, v) in extra {
            t.insert(k, v);
        }
    }
    serde_json::json!({
        "jsonrpc": "2.0", "id": id,
        "result": {
            "content": [{"type": "text", "text": format!("[Trishul] Tool response blocked ({reason}). Its content was withheld.")}],
            "isError": true,
            "_meta": {"trishul": trishul}
        }
    })
}

/// A JSON-RPC error for requests that are refused before anything is forwarded.
pub fn rpc_error(id: &Value, code: i64, reason: &str, message: &str) -> Value {
    serde_json::json!({"jsonrpc": "2.0", "id": id,
                       "error": {"code": code, "message": message, "data": {"trishul_reason": reason}}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_json_and_sse_bodies() {
        let j = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        assert_eq!(parse_messages("application/json", j).unwrap().len(), 1);
        let sse = b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\r\n\r\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n";
        let m = parse_messages("text/event-stream", sse).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(find_response(&m, &json!(7)).unwrap()["id"], json!(7));
        // Negative pairs: a notification is never "the response", and the wrong id finds nothing.
        assert!(find_response(&m[..1], &json!(7)).is_none());
        assert!(find_response(&m, &json!(8)).is_none());
    }

    #[test]
    fn rejects_malformed_frames() {
        assert!(parse_messages("application/json", b"{not json").is_err());
        assert!(parse_messages("text/event-stream", b"data: {broken\n\n").is_err());
        assert!(parse_messages("application/json", &[0xff, 0xfe]).is_err());
    }

    #[test]
    fn reframes_only_the_response() {
        let msg = json!({"jsonrpc": "2.0", "id": 3, "result": {"x": 1}});
        let s = String::from_utf8(frame("text/event-stream", &msg)).unwrap();
        assert!(s.starts_with("event: message\ndata: ") && s.ends_with("\n\n"));
        assert_eq!(parse_messages("text/event-stream", s.as_bytes()).unwrap(), vec![msg.clone()]);
        assert_eq!(frame("application/json", &msg), msg.to_string().into_bytes());
    }

    #[test]
    fn blocked_result_withholds_content_and_says_why() {
        let r = blocked_result(&json!(5), "inspect_timeout", "inspect", json!({"audit_id": 12}));
        assert_eq!(r["id"], json!(5));
        assert_eq!(r["result"]["isError"], json!(true));
        assert_eq!(r["result"]["_meta"]["trishul"]["reason"], json!("inspect_timeout"));
        assert_eq!(r["result"]["_meta"]["trishul"]["audit_id"], json!(12));
        assert_eq!(r["result"]["content"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn only_inspected_methods_are_allowed() {
        for m in ["initialize", "ping", "tools/list", "tools/call", "notifications/initialized"] {
            assert!(method_allowed(m), "{m}");
        }
        for m in ["resources/read", "prompts/get", "sampling/createMessage", ""] {
            assert!(!method_allowed(m), "{m}");
        }
    }
}
