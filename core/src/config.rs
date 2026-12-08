//! core/config.toml (implementation.md §3.0 "Configuration").

use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub listen: String,
    pub upstream_mcp_url: String,
    pub worker_endpoint: String,
    pub inspect_deadline_ms: u64,
    pub precheck_deadline_ms: u64,
    pub upstream_timeout_ms: u64,
    pub max_response_bytes: usize,
    pub fail_mode: String,
    pub mtls_ca_path: String,
    pub mtls_cert_path: String,
    pub mtls_key_path: String,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let c: Config = toml::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        if c.fail_mode != "closed" {
            return Err(format!("fail_mode {:?} is not supported: only \"closed\" is implemented", c.fail_mode));
        }
        if c.max_response_bytes == 0 || c.inspect_deadline_ms == 0 || c.precheck_deadline_ms == 0 {
            return Err("max_response_bytes and the deadlines must be positive".into());
        }
        Ok(c)
    }
}
