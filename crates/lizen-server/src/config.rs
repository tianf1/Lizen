//! Runtime configuration and master-key parsing helpers.

use std::path::PathBuf;

use clap::ValueEnum;
use lizen_proto::{encode_base64url, MasterKey, MasterKeyRing};
use serde::{Deserialize, Serialize};

/// Deployment mode selected through `--mode` / `LIZEN_MODE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum ServerMode {
    /// Single-tenant self-hosted deployment.
    #[default]
    SelfHosted,
    /// Multi-tenant platform deployment.
    Platform,
}

impl ServerMode {
    /// Stable lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfHosted => "self_hosted",
            Self::Platform => "platform",
        }
    }
}

/// Non-secret runtime server settings.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Database connection URL.
    pub database_url: String,
    /// TCP listen address.
    pub bind: String,
    /// Self-hosted or platform deployment mode.
    pub mode: ServerMode,
    /// Whether `X-Forwarded-For` / `X-Real-IP` headers are trusted.
    pub trust_proxy: bool,
    /// Whether the admin session cookie carries the `Secure` attribute.
    pub cookie_secure: bool,
    /// Allowed CORS origins (never `*`).
    pub cors_origins: Vec<String>,
    /// Optional runtime static UI directory overriding embedded assets.
    pub ui_dir: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            database_url: "sqlite://./lizen.db?mode=rwc".to_owned(),
            bind: "127.0.0.1:8080".to_owned(),
            mode: ServerMode::SelfHosted,
            trust_proxy: false,
            cookie_secure: true,
            cors_origins: Vec::new(),
            ui_dir: None,
        }
    }
}

/// Parses a `<key_id>:<base64url_32B>` master key string.
pub fn parse_master_key(raw: &str) -> Result<MasterKey, String> {
    let trimmed = raw.trim();
    let (key_id, encoded) = trimmed
        .split_once(':')
        .ok_or_else(|| "master key must use the format <key_id>:<base64url_32B>".to_owned())?;
    if key_id.is_empty() || encoded.is_empty() || encoded.contains(':') {
        return Err("master key must use the format <key_id>:<base64url_32B>".to_owned());
    }
    MasterKey::from_base64url(key_id, encoded).map_err(|error| error.to_string())
}

/// Formats a [`MasterKey`] back into `<key_id>:<base64url_32B>`.
#[must_use]
pub fn format_master_key(key: &MasterKey) -> String {
    let secret = key.to_secret_bytes();
    format!("{}:{}", key.key_id(), encode_base64url(&secret[..]))
}

/// Parses a comma-separated previous master key list.
pub fn parse_previous_master_keys(raw: &str) -> Result<Vec<MasterKey>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(parse_master_key)
        .collect()
}

/// Builds the active + historical master-key ring from CLI/environment input.
pub fn build_key_ring(
    active_raw: Option<&str>,
    previous_raw: &str,
) -> Result<MasterKeyRing, String> {
    let active_raw = active_raw.ok_or_else(|| {
        "missing MASTER_KEY: set --master-key / LIZEN_MASTER_KEY, or run `lizen init` or `lizen keygen`"
            .to_owned()
    })?;
    let active = parse_master_key(active_raw)?;
    let mut ring = MasterKeyRing::new(active);
    for previous in parse_previous_master_keys(previous_raw)? {
        ring.add_key(previous).map_err(|error| error.to_string())?;
    }
    Ok(ring)
}

/// Parses a comma-separated CORS origin allowlist and rejects wildcards.
pub fn parse_cors_origins(raw: &str) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    for origin in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let normalized = normalize_origin(origin)?;
        if !origins.contains(&normalized) {
            origins.push(normalized);
        }
    }
    Ok(origins)
}

/// Validates and normalizes one explicit HTTP(S) origin.
pub(crate) fn normalize_origin(raw: &str) -> Result<String, String> {
    let origin = raw.trim().trim_end_matches('/');
    if origin.is_empty() {
        return Err("CORS origin must not be empty".to_owned());
    }
    if origin.contains('*') {
        return Err("CORS origins must be explicit; wildcard '*' is forbidden".to_owned());
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return Err(format!(
            "CORS origin must include http:// or https://: {origin}"
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(format!("CORS origin must use http or https: {origin}"));
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(format!(
            "CORS origin must contain only scheme and authority: {origin}"
        ));
    }
    Ok(origin.to_owned())
}
