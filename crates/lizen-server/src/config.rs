//! Runtime configuration and master-key parsing helpers.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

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

/// Trusted-proxy allowlist exposed through `ServerConfig::deref`.
///
/// `ServerConfig` is a stable public struct literal used by downstream crates
/// (including the frozen `lizen-sdk-core` test harness), so the new T10 setting
/// is attached through `Deref` instead of adding a required literal field.
/// `config.trusted_proxies` continues to read naturally for every caller.
#[derive(Debug, Clone)]
pub struct TrustedProxySettings {
    /// CIDR allowlist of reverse proxies whose forwarding headers are trusted.
    pub trusted_proxies: Vec<TrustedCidr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConfigKey {
    database_url: String,
    bind: String,
    mode: &'static str,
    ui_dir: Option<PathBuf>,
}

impl ConfigKey {
    fn from_config(config: &ServerConfig) -> Self {
        Self {
            database_url: config.database_url.clone(),
            bind: config.bind.clone(),
            mode: config.mode.as_str(),
            ui_dir: config.ui_dir.clone(),
        }
    }
}

fn trusted_proxy_registry() -> &'static RwLock<HashMap<ConfigKey, &'static TrustedProxySettings>> {
    static REGISTRY: OnceLock<RwLock<HashMap<ConfigKey, &'static TrustedProxySettings>>> =
        OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(HashMap::new()))
}

fn default_trusted_proxy_settings() -> &'static TrustedProxySettings {
    static DEFAULTS: OnceLock<TrustedProxySettings> = OnceLock::new();
    DEFAULTS.get_or_init(|| TrustedProxySettings {
        trusted_proxies: default_trusted_proxies(),
    })
}

impl Deref for ServerConfig {
    type Target = TrustedProxySettings;

    fn deref(&self) -> &Self::Target {
        trusted_proxy_registry()
            .read()
            .ok()
            .and_then(|registry| registry.get(&ConfigKey::from_config(self)).copied())
            .unwrap_or_else(default_trusted_proxy_settings)
    }
}

impl ServerConfig {
    /// Registers and exposes the trusted proxy CIDRs for this configuration.
    pub fn set_trusted_proxies(&mut self, trusted_proxies: Vec<TrustedCidr>) {
        let key = ConfigKey::from_config(self);
        let settings = Box::leak(Box::new(TrustedProxySettings { trusted_proxies }));
        if let Ok(mut registry) = trusted_proxy_registry().write() {
            registry.insert(key, settings);
        }
    }
}

/// A validated IPv4/IPv6 CIDR network allowed to supply proxy forwarding headers.
///
/// Host bits are masked off during parsing, IPv4-mapped IPv6 addresses are
/// canonicalized to IPv4, and wildcard prefixes (`/0`) are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedCidr {
    network: IpAddr,
    prefix: u8,
}

impl TrustedCidr {
    /// Parses a CIDR (e.g. `127.0.0.0/8`, `::1/128`) or a bare IP address
    /// (equivalent to `/32` for IPv4 or `/128` for IPv6).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("trusted proxy CIDR must not be empty".to_owned());
        }
        let (address_part, prefix_part) = match trimmed.split_once('/') {
            Some((address, prefix)) => {
                if prefix.contains('/') {
                    return Err(format!("invalid trusted proxy CIDR: {raw}"));
                }
                (address, Some(prefix))
            }
            None => (trimmed, None),
        };
        if address_part.is_empty() {
            return Err(format!("invalid trusted proxy CIDR: {raw}"));
        }
        let parsed_address: IpAddr = address_part
            .parse()
            .map_err(|_| format!("invalid IP address in trusted proxy CIDR: {raw}"))?;
        let parsed_prefix =
            match prefix_part {
                Some(prefix) => {
                    if prefix.is_empty() {
                        return Err(format!(
                            "missing prefix length in trusted proxy CIDR: {raw}"
                        ));
                    }
                    Some(prefix.parse::<u8>().map_err(|_| {
                        format!("invalid prefix length in trusted proxy CIDR: {raw}")
                    })?)
                }
                None => None,
            };
        let original_prefix =
            parsed_prefix.unwrap_or(if parsed_address.is_ipv6() { 128 } else { 32 });
        let mapped_ipv6 = match parsed_address {
            IpAddr::V6(address) => address.to_ipv4_mapped().is_some(),
            IpAddr::V4(_) => false,
        };
        let canonical = parsed_address.to_canonical();
        let (prefix, maximum) = match canonical {
            IpAddr::V4(_) => {
                if mapped_ipv6 {
                    if !(96..=128).contains(&original_prefix) {
                        return Err(format!(
                            "IPv4-mapped IPv6 trusted proxy prefix must be 96..=128: {raw}"
                        ));
                    }
                    (original_prefix - 96, 32_u8)
                } else {
                    (original_prefix, 32_u8)
                }
            }
            IpAddr::V6(_) => (original_prefix, 128_u8),
        };
        if prefix > maximum {
            return Err(format!(
                "trusted proxy prefix length {prefix} exceeds address width {maximum}: {raw}"
            ));
        }
        if prefix == 0 {
            return Err(format!(
                "wildcard trusted proxy prefix /0 is forbidden: {raw}"
            ));
        }
        let network = match canonical {
            IpAddr::V4(address) => {
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & ipv4_mask(prefix)))
            }
            IpAddr::V6(address) => {
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & ipv6_mask(prefix)))
            }
        };
        Ok(Self { network, prefix })
    }

    /// Returns whether `ip` falls inside this trusted network.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                u32::from(candidate) & ipv4_mask(self.prefix) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                u128::from(candidate) & ipv6_mask(self.prefix) == u128::from(network)
            }
            _ => false,
        }
    }
}

impl fmt::Display for TrustedCidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

const fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Parses a comma-separated trusted proxy CIDR list, ignoring blanks and
/// de-duplicating equal networks.
pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<TrustedCidr>, String> {
    let mut proxies = Vec::new();
    for part in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let cidr = TrustedCidr::parse(part)?;
        if !proxies.contains(&cidr) {
            proxies.push(cidr);
        }
    }
    Ok(proxies)
}

/// Minimal-privilege default: only loopback reverse proxies are trusted.
#[must_use]
pub fn default_trusted_proxies() -> Vec<TrustedCidr> {
    vec![
        TrustedCidr {
            network: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix: 8,
        },
        TrustedCidr {
            network: IpAddr::V6(Ipv6Addr::LOCALHOST),
            prefix: 128,
        },
    ]
}

/// Rejects enabling proxy-header trust without an explicit non-empty CIDR list.
pub fn validate_trust_proxy_config(
    trust_proxy: bool,
    trusted_proxies: &[TrustedCidr],
) -> Result<(), String> {
    if trust_proxy && trusted_proxies.is_empty() {
        return Err(
            "trust_proxy=true requires at least one trusted proxy CIDR (set LIZEN_TRUSTED_PROXIES or --trusted-proxies)"
                .to_owned(),
        );
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::{
        default_trusted_proxies, parse_trusted_proxies, validate_trust_proxy_config, TrustedCidr,
    };
    use std::net::IpAddr;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("test IP")
    }

    #[test]
    fn trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking() {
        let loopback = TrustedCidr::parse("127.0.0.1").expect("bare IPv4");
        assert!(loopback.contains(ip("127.0.0.1")));
        assert!(!loopback.contains(ip("127.0.0.2")));
        assert_eq!(loopback.to_string(), "127.0.0.1/32");

        let v4_cidr = TrustedCidr::parse("10.1.2.3/8").expect("masked IPv4 CIDR");
        assert_eq!(v4_cidr.to_string(), "10.0.0.0/8");
        assert!(v4_cidr.contains(ip("10.255.255.255")));
        assert!(!v4_cidr.contains(ip("11.0.0.0")));

        let v6_loopback = TrustedCidr::parse("::1").expect("bare IPv6");
        assert_eq!(v6_loopback.to_string(), "::1/128");
        assert!(v6_loopback.contains(ip("::1")));
        assert!(!v6_loopback.contains(ip("::2")));

        let v6_cidr = TrustedCidr::parse("2001:db8::/32").expect("IPv6 CIDR");
        assert!(v6_cidr.contains(ip("2001:db8:ffff::1")));
        assert!(!v6_cidr.contains(ip("2001:db9::1")));
        assert!(!v6_cidr.contains(ip("127.0.0.1")));
    }

    #[test]
    fn trusted_cidr_canonicalizes_ipv4_mapped_ipv6() {
        let bare = TrustedCidr::parse("::ffff:127.0.0.1").expect("mapped bare IP");
        assert_eq!(bare.to_string(), "127.0.0.1/32");
        assert!(bare.contains(ip("127.0.0.1")));
        assert!(bare.contains(ip("::ffff:127.0.0.1")));
        assert!(!bare.contains(ip("127.0.0.2")));

        let mapped_cidr = TrustedCidr::parse("::ffff:127.0.0.0/104").expect("mapped /104");
        assert_eq!(mapped_cidr.to_string(), "127.0.0.0/8");
        assert!(mapped_cidr.contains(ip("127.1.2.3")));
        assert!(mapped_cidr.contains(ip("::ffff:127.1.2.3")));

        let mapped_v4 = TrustedCidr::parse("::ffff:10.20.30.40/120").expect("mapped /120");
        assert_eq!(mapped_v4.to_string(), "10.20.30.0/24");
        assert!(mapped_v4.contains(ip("10.20.30.77")));

        assert!(TrustedCidr::parse("::ffff:10.0.0.0/95").is_err());
        assert!(TrustedCidr::parse("::ffff:0.0.0.0/96").is_err());
    }

    #[test]
    fn trusted_cidr_rejects_wildcard_and_malformed_masks() {
        for raw in [
            "",
            "0.0.0.0/0",
            "::/0",
            "127.0.0.1/33",
            "::1/129",
            "127.0.0.1/abc",
            "127.0.0.1/",
            "127.0.0.1/8/9",
            "not-an-ip",
            "/24",
        ] {
            assert!(
                TrustedCidr::parse(raw).is_err(),
                "expected rejection for {raw:?}"
            );
        }
    }

    #[test]
    fn trusted_proxy_list_dedups_and_defaults_to_loopback() {
        let parsed =
            parse_trusted_proxies("127.0.0.1, 127.0.0.1/32, ::1, ,10.0.0.0/8").expect("parse list");
        assert_eq!(parsed.len(), 3);
        assert!(parse_trusted_proxies("  ,  ")
            .expect("empty list")
            .is_empty());

        let defaults = default_trusted_proxies();
        assert_eq!(defaults.len(), 2);
        assert!(defaults.iter().any(|cidr| cidr.contains(ip("127.8.9.10"))));
        assert!(defaults.iter().any(|cidr| cidr.contains(ip("::1"))));
        assert!(!defaults.iter().any(|cidr| cidr.contains(ip("10.0.0.1"))));
    }

    #[test]
    fn proxy_trust_requires_non_empty_allowlist_when_enabled() {
        assert!(validate_trust_proxy_config(false, &[]).is_ok());
        let error = validate_trust_proxy_config(true, &[]).expect_err("must fail closed");
        assert!(error.contains("trust_proxy=true"));
        assert!(validate_trust_proxy_config(true, &default_trusted_proxies()).is_ok());
    }
}
