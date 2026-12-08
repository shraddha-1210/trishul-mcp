//! mTLS client to the Python worker API (§3.0: "mTLS handshake failure -> refuse to start").
//! Trusts only the Trishul Layer 0 CA (no system roots) and presents the core's client certificate.

use crate::config::Config;
use std::{fs, time::Duration};

pub fn worker_client(c: &Config) -> Result<reqwest::Client, String> {
    let ca = fs::read(&c.mtls_ca_path).map_err(|e| format!("{}: {e}", c.mtls_ca_path))?;
    let mut ident = fs::read(&c.mtls_cert_path).map_err(|e| format!("{}: {e}", c.mtls_cert_path))?;
    ident.extend(fs::read(&c.mtls_key_path).map_err(|e| format!("{}: {e}", c.mtls_key_path))?);
    let ca = reqwest::Certificate::from_pem(&ca).map_err(|e| format!("CA certificate: {e}"))?;
    let identity = reqwest::Identity::from_pem(&ident).map_err(|e| format!("client identity: {e}"))?;
    reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .identity(identity)
        .https_only(true)
        .connect_timeout(Duration::from_secs(3))
        .pool_idle_timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("TLS client: {e}"))
}

pub fn upstream_client(c: &Config) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_millis(c.upstream_timeout_ms))
        .build()
        .map_err(|e| format!("upstream client: {e}"))
}
