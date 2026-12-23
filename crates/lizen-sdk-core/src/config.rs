#![forbid(unsafe_code)]

//! JSON client configuration, validation, and SPKI pin parsing.

use std::collections::BTreeMap;
use std::fmt;

use lizen_proto::{decode_base64url, AppKexPublicKey, AppSignPublicKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::Url;
use uuid::Uuid;

use crate::error::SdkError;

/// Default value for `SdkConfig::client_version`.
pub const DEFAULT_CLIENT_VERSION: &str = "lizen-sdk-core/0.1.0";
/// Default network timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;

fn default_client_version() -> String {
    DEFAULT_CLIENT_VERSION.to_owned()
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

/// JSON-serializable client configuration accepted by the Rust and C APIs.
#[derive(Clone, Deserialize)]
pub struct SdkConfig {
    /// `http://` or `https://` server base URL (trailing slashes are removed).
    pub base_url: String,
    /// Application UUID.
    pub app_id: Uuid,
    /// `Base64URL` Ed25519 application signing public key.
    pub sign_pub_key: String,
    /// `Base64URL` X25519 application key-exchange public key.
    pub kex_pub_key: String,
    /// SDK/client version sent inside encrypted RPC payloads.
    #[serde(default = "default_client_version")]
    pub client_version: String,
    /// Optional SPKI SHA-256 pins (`sha256/<base64>` or 64 lowercase hex chars).
    #[serde(default)]
    pub spki_pins: Vec<String>,
    /// Network timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Optional human-readable device label.
    #[serde(default)]
    pub device_label: Option<String>,
    /// Optional author business factors, merged under a `custom:` prefix.
    #[serde(default)]
    pub custom_hwid_factors: BTreeMap<String, String>,
}

impl fmt::Debug for SdkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdkConfig")
            .field("base_url", &self.base_url)
            .field("app_id", &self.app_id)
            .field("sign_pub_key", &self.sign_pub_key)
            .field("kex_pub_key", &self.kex_pub_key)
            .field("client_version", &self.client_version)
            .field("spki_pins", &self.spki_pins)
            .field("timeout_ms", &self.timeout_ms)
            .field("device_label", &self.device_label)
            .field(
                "custom_hwid_factors",
                &format!("[REDACTED; {} keys]", self.custom_hwid_factors.len()),
            )
            .finish()
    }
}

impl SdkConfig {
    /// Parses and validates a JSON configuration.
    pub fn from_json(config_json: &str) -> Result<Self, SdkError> {
        if config_json.len() > 1024 * 1024 {
            return Err(SdkError::Config("config JSON too large".to_owned()));
        }
        let config: Self = serde_json::from_str(config_json)
            .map_err(|error| SdkError::InvalidArgument(format!("invalid config JSON: {error}")))?;
        config.validate()
    }

    /// Validates every security-relevant field and returns a normalized config.
    pub fn validate(&self) -> Result<Self, SdkError> {
        if self.timeout_ms == 0 || self.timeout_ms > 600_000 {
            return Err(SdkError::Config(
                "timeout_ms must be within 1..=600000".to_owned(),
            ));
        }
        if self.client_version.is_empty() || self.client_version.len() > 256 {
            return Err(SdkError::Config(
                "client_version must be 1..=256 bytes".to_owned(),
            ));
        }
        if !self
            .client_version
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(SdkError::Config(
                "client_version must contain only visible ASCII without whitespace".to_owned(),
            ));
        }
        if self
            .device_label
            .as_ref()
            .is_some_and(|label| label.len() > 256)
        {
            return Err(SdkError::Config(
                "device_label must not exceed 256 bytes".to_owned(),
            ));
        }
        if self.custom_hwid_factors.len() > 128 {
            return Err(SdkError::Config(
                "custom_hwid_factors exceeds 128 entries".to_owned(),
            ));
        }
        for (name, value) in &self.custom_hwid_factors {
            if name.trim().is_empty() || value.trim().is_empty() {
                return Err(SdkError::Config(
                    "custom_hwid_factors names and values must be non-empty".to_owned(),
                ));
            }
            if name.len() > 128 || value.len() > 1024 {
                return Err(SdkError::Config(
                    "custom_hwid_factors entry too large".to_owned(),
                ));
            }
        }
        for pin in &self.spki_pins {
            let _ = parse_spki_pin(pin)?;
        }
        if self.spki_pins.len() > 16 {
            return Err(SdkError::Config("spki_pins exceeds 16 entries".to_owned()));
        }
        let normalized_url = normalize_base_url(&self.base_url)?;
        if !self.spki_pins.is_empty() && !normalized_url.starts_with("https://") {
            return Err(SdkError::Config(
                "spki_pins requires an https:// base_url".to_owned(),
            ));
        }
        let mut normalized = self.clone();
        normalized.base_url = normalized_url;
        normalized.spki_pins = self
            .spki_pins
            .iter()
            .map(|pin| pin.trim().to_owned())
            .collect();
        Ok(normalized)
    }

    pub(crate) fn parse_pins(&self) -> Result<Vec<[u8; 32]>, SdkError> {
        self.spki_pins
            .iter()
            .map(|pin| parse_spki_pin(pin))
            .collect()
    }
}

/// Internal validated configuration with pre-parsed cryptographic keys.
pub(crate) struct ValidatedConfig {
    pub(crate) base_url: Url,
    pub(crate) app_id: Uuid,
    pub(crate) sign_pub: AppSignPublicKey,
    pub(crate) kex_pub: AppKexPublicKey,
    pub(crate) client_version: String,
    pub(crate) pins: Vec<[u8; 32]>,
    pub(crate) timeout_ms: u64,
    pub(crate) device_label: Option<String>,
    pub(crate) custom_hwid_factors: BTreeMap<String, String>,
}

impl fmt::Debug for ValidatedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedConfig")
            .field("base_url", &self.base_url.as_str())
            .field("app_id", &self.app_id)
            .field("client_version", &self.client_version)
            .field("pin_count", &self.pins.len())
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl ValidatedConfig {
    pub(crate) fn from_sdk_config(config: &SdkConfig) -> Result<Self, SdkError> {
        let normalized = config.validate()?;
        let base_url = normalize_base_url(&normalized.base_url)?;
        let parsed = Url::parse(&base_url)
            .map_err(|error| SdkError::Config(format!("invalid base_url: {error}")))?;
        let sign_pub = AppSignPublicKey::from_base64url(&normalized.sign_pub_key)
            .map_err(|error| SdkError::Config(format!("invalid sign_pub_key: {error}")))?;
        let kex_pub = AppKexPublicKey::from_base64url(&normalized.kex_pub_key)
            .map_err(|error| SdkError::Config(format!("invalid kex_pub_key: {error}")))?;
        let pins = normalized.parse_pins()?;
        Ok(Self {
            base_url: parsed,
            app_id: normalized.app_id,
            sign_pub,
            kex_pub,
            client_version: normalized.client_version,
            pins,
            timeout_ms: normalized.timeout_ms,
            device_label: normalized.device_label,
            custom_hwid_factors: normalized.custom_hwid_factors,
        })
    }
}

fn normalize_base_url(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(SdkError::Config(
            "base_url must be 1..=2048 bytes".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|error| SdkError::Config(format!("invalid base_url: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SdkError::Config(
            "base_url scheme must be http or https".to_owned(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(SdkError::Config("base_url must include a host".to_owned()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::Config(
            "base_url must not include userinfo".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SdkError::Config(
            "base_url must not include query or fragment".to_owned(),
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(SdkError::Config(
            "base_url path must not contain dot segments".to_owned(),
        ));
    }
    let normalized = trimmed.trim_end_matches('/').to_owned();
    if normalized.is_empty() {
        return Err(SdkError::Config("base_url is empty".to_owned()));
    }
    Ok(normalized)
}

/// Parses either `sha256/<base64url>` or a 64-character lowercase hex SHA-256 pin.
pub fn parse_spki_pin(pin: &str) -> Result<[u8; 32], SdkError> {
    let trimmed = pin.trim();
    let bytes = if let Some(encoded) = trimmed.strip_prefix("sha256/") {
        // Accept both RFC 4648 standard Base64 and unpadded Base64URL.
        let normalized = encoded
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        let decoded = decode_base64url(&normalized)
            .map_err(|_| SdkError::Config("invalid sha256/<base64> SPKI pin".to_owned()))?;
        decoded
            .try_into()
            .map_err(|_| SdkError::Config("SPKI pin must decode to 32 bytes".to_owned()))?
    } else {
        parse_lower_hex_32(trimmed).ok_or_else(|| {
            SdkError::Config(
                "SPKI pin must be sha256/<base64> or 64 lowercase hex chars".to_owned(),
            )
        })?
    };
    Ok(bytes)
}

fn parse_lower_hex_32(input: &str) -> Option<[u8; 32]> {
    if input.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = input.as_bytes();
    for (index, byte) in out.iter_mut().enumerate() {
        let hi = lower_hex_value(*bytes.get(index * 2)?)?;
        let lo = lower_hex_value(*bytes.get(index * 2 + 1)?)?;
        *byte = (hi << 4) | lo;
    }
    Some(out)
}

fn lower_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn spki_sha256(spki_der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(spki_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lizen_proto::{encode_base64url, AppKexKeypair, AppSignKeypair};
    use serde_json::json;

    #[test]
    fn pin_parsing_supports_base64url_and_lowercase_hex() {
        let raw = [0xab_u8; 32];
        let b64 = format!("sha256/{}", encode_base64url(&raw));
        let standard = format!(
            "sha256/{}=",
            encode_base64url(&raw).replace('-', "+").replace('_', "/")
        );
        let hex = "ab".repeat(32);
        assert_eq!(parse_spki_pin(&b64).expect("base64 pin"), raw);
        assert_eq!(parse_spki_pin(&standard).expect("standard base64 pin"), raw);
        assert_eq!(parse_spki_pin(&hex).expect("hex pin"), raw);
    }

    #[test]
    fn invalid_pin_formats_are_rejected() {
        for pin in [
            "sha256/not-base64!".to_owned(),
            "AB".repeat(32),
            "ab".repeat(31),
            "MD5/abcd".to_owned(),
            String::new(),
        ] {
            assert!(matches!(parse_spki_pin(&pin), Err(SdkError::Config(_))));
        }
    }

    #[test]
    fn base_url_requires_http_or_https_without_query() {
        assert!(normalize_base_url("ftp://example.com").is_err());
        assert!(normalize_base_url("https://example.com/?a=1").is_err());
        assert_eq!(
            normalize_base_url("https://example.com/api///").expect("normalize"),
            "https://example.com/api"
        );
    }

    #[test]
    fn from_json_returns_normalized_defaults_and_rejects_unsafe_configs() {
        let sign = AppSignKeypair::generate();
        let kex = AppKexKeypair::generate();
        let valid = json!({
            "base_url": "https://example.com/api///",
            "app_id": Uuid::now_v7(),
            "sign_pub_key": sign.public_key().to_base64url(),
            "kex_pub_key": encode_base64url(kex.public_key().as_bytes()),
        });
        let parsed = SdkConfig::from_json(&valid.to_string()).expect("valid config");
        assert_eq!(parsed.base_url, "https://example.com/api");
        assert_eq!(parsed.client_version, DEFAULT_CLIENT_VERSION);
        assert_eq!(parsed.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert!(parsed.spki_pins.is_empty());
        assert!(parsed.device_label.is_none());
        assert!(parsed.custom_hwid_factors.is_empty());

        let mut bad_version = valid.clone();
        bad_version["client_version"] = json!("bad\r\nInjected: yes");
        assert!(matches!(
            SdkConfig::from_json(&bad_version.to_string()),
            Err(SdkError::Config(_))
        ));

        let pin = "ab".repeat(32);
        let mut http_pin = valid.clone();
        http_pin["base_url"] = json!("http://example.com");
        http_pin["spki_pins"] = json!([pin]);
        assert!(matches!(
            SdkConfig::from_json(&http_pin.to_string()),
            Err(SdkError::Config(_))
        ));

        let mut too_many_pins = valid;
        too_many_pins["spki_pins"] = json!(vec![pin; 17]);
        assert!(matches!(
            SdkConfig::from_json(&too_many_pins.to_string()),
            Err(SdkError::Config(_))
        ));
    }
}
