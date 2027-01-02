//! Risk engine domain contracts: offline `GeoIP` port, rule types, strongly
//! typed thresholds, risk rules and append-only risk events.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::error::{DomainError, DomainResult};

/// Hard upper bound of rules that may be configured for one application.
pub const RISK_RULES_MAX_PER_APP: u64 = 64;

/// Default page size for risk event queries.
pub const DEFAULT_RISK_EVENT_LIMIT: u64 = 50;

/// Normalized offline geographic location of an IP address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoLocation {
    /// ISO 3166-1 alpha-2 country code (uppercase, e.g. `"US"`).
    pub country_code: Option<String>,
    /// English city name (e.g. `"Tokyo"`).
    pub city: Option<String>,
    /// Latitude in degrees (`-90.0..=90.0`).
    pub latitude: Option<f64>,
    /// Longitude in degrees (`-180.0..=180.0`).
    pub longitude: Option<f64>,
}

impl GeoLocation {
    /// Returns the normalized country code, safely truncated to `<= 32` UTF-8
    /// bytes so it always fits `active_sessions.region_code VARCHAR(32)`.
    #[must_use]
    pub fn region_code(&self) -> Option<String> {
        let normalized: String = self
            .country_code
            .as_deref()?
            .trim()
            .chars()
            .map(|ch| ch.to_ascii_uppercase())
            .collect();
        if normalized.is_empty() {
            return None;
        }
        Some(truncate_utf8_bytes(&normalized, 32))
    }

    /// Returns a human-readable region label: `"CC/City"` when both country
    /// and city are present, otherwise `"CC"` or `"City"`, safely truncated to
    /// `<= 64` UTF-8 bytes (`audit_logs.region` / `risk_events.region`).
    #[must_use]
    pub fn region_label(&self) -> Option<String> {
        let country = self.region_code();
        let city = self
            .city
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let label = match (country, city) {
            (Some(country), Some(city)) => format!("{country}/{city}"),
            (Some(country), None) => country,
            (None, Some(city)) => city,
            (None, None) => return None,
        };
        Some(truncate_utf8_bytes(&label, 64))
    }

    /// Returns `(latitude, longitude)` only when both values exist, are
    /// finite, and fall inside the valid geographic ranges.
    #[must_use]
    pub fn coordinates(&self) -> Option<(f64, f64)> {
        let latitude = self.latitude?;
        let longitude = self.longitude?;
        if latitude.is_finite()
            && longitude.is_finite()
            && (-90.0..=90.0).contains(&latitude)
            && (-180.0..=180.0).contains(&longitude)
        {
            Some((latitude, longitude))
        } else {
            None
        }
    }
}

/// UTF-8 safe byte-bounded truncation (never splits a multi-byte character).
pub(crate) fn truncate_utf8_bytes(value: &str, max_bytes: usize) -> String {
    let trimmed = value.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_owned()
}

/// Synchronous offline `GeoIP` lookup port (never performs network IO).
pub trait GeoIpPort: Send + Sync {
    /// Resolves an IP address to a normalized geographic location.
    fn lookup(&self, ip: IpAddr) -> Option<GeoLocation>;

    /// Reports whether a real geographic database is loaded.
    fn is_loaded(&self) -> bool {
        false
    }

    /// Parses, trims, and canonicalizes a textual IP address before lookup
    /// (IPv4-mapped IPv6 like `::ffff:1.2.3.4` is normalized to IPv4).
    fn lookup_str(&self, ip: &str) -> Option<GeoLocation> {
        let address = ip.trim().parse::<IpAddr>().ok()?;
        self.lookup(address.to_canonical())
    }
}

/// Zero-configuration no-op `GeoIP` implementation (graceful degradation).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopGeoIp;

impl GeoIpPort for NoopGeoIp {
    fn lookup(&self, _ip: IpAddr) -> Option<GeoLocation> {
        None
    }

    fn is_loaded(&self) -> bool {
        false
    }
}

/// In-memory static `GeoIP` table for tests and embedded deployments.
#[derive(Debug, Clone, Default)]
pub struct StaticGeoIp {
    locations: HashMap<IpAddr, GeoLocation>,
}

impl StaticGeoIp {
    /// Creates a static table from an address-to-location map.
    #[must_use]
    pub fn new(locations: HashMap<IpAddr, GeoLocation>) -> Self {
        Self { locations }
    }

    /// Inserts or replaces one location entry.
    pub fn insert(&mut self, ip: IpAddr, location: GeoLocation) {
        self.locations.insert(ip.to_canonical(), location);
    }
}

impl GeoIpPort for StaticGeoIp {
    fn lookup(&self, ip: IpAddr) -> Option<GeoLocation> {
        self.locations.get(&ip.to_canonical()).cloned()
    }

    fn is_loaded(&self) -> bool {
        true
    }
}

/// The four supported risk rule kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskRuleType {
    /// High-frequency successful device rebinds per entitlement.
    RapidUnbind,
    /// Physically impossible travel between consecutive authenticated activity.
    GeoImpossibleTravel,
    /// Too many distinct IPs or devices observed for one subject.
    SharedAccount,
    /// Repeated failed credential attempts from one IP.
    BruteForce,
}

impl RiskRuleType {
    /// Every variant in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::RapidUnbind,
        Self::GeoImpossibleTravel,
        Self::SharedAccount,
        Self::BruteForce,
    ];

    /// Stable `snake_case` database/API string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RapidUnbind => "rapid_unbind",
            Self::GeoImpossibleTravel => "geo_impossible_travel",
            Self::SharedAccount => "shared_account",
            Self::BruteForce => "brute_force",
        }
    }

    /// Parses the stable database/API string.
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "rapid_unbind" => Some(Self::RapidUnbind),
            "geo_impossible_travel" => Some(Self::GeoImpossibleTravel),
            "shared_account" => Some(Self::SharedAccount),
            "brute_force" => Some(Self::BruteForce),
            _ => None,
        }
    }
}

impl fmt::Display for RiskRuleType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RiskRuleType {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_db(value)
            .ok_or_else(|| DomainError::InvalidInput(format!("unknown risk rule_type: {value}")))
    }
}

/// Enforcement action attached to a risk rule. Severity order is
/// `Ban > Freeze > Alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskAction {
    /// Record the event and audit, then allow the request.
    Alert,
    /// Freeze the subject (or temporarily blacklist the attacking IP).
    Freeze,
    /// Ban the subject (or blacklist the attacking IP).
    Ban,
}

impl RiskAction {
    /// Every variant in ascending severity order.
    pub const ALL: &'static [Self] = &[Self::Alert, Self::Freeze, Self::Ban];

    /// Stable `snake_case` database/API string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Freeze => "freeze",
            Self::Ban => "ban",
        }
    }

    /// Parses the stable database/API string.
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "alert" => Some(Self::Alert),
            "freeze" => Some(Self::Freeze),
            "ban" => Some(Self::Ban),
            _ => None,
        }
    }
}

impl fmt::Display for RiskAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RiskAction {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_db(value)
            .ok_or_else(|| DomainError::InvalidInput(format!("unknown risk action: {value}")))
    }
}

/// Strongly-typed rule thresholds. Each variant is serialized as a flat JSON
/// object; deserialization is strict and rejects unknown or cross-type fields.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum RiskThreshold {
    /// `rapid_unbind` threshold.
    RapidUnbind {
        /// Sliding window in seconds (`60..=604_800`).
        window_sec: u64,
        /// Maximum allowed successful rebinds (`1..=1_000`).
        max_unbinds: u32,
        /// Optional ban blacklist TTL in seconds (`60..=31_536_000`).
        ban_ttl_sec: Option<u64>,
    },
    /// `geo_impossible_travel` threshold.
    GeoImpossibleTravel {
        /// Sliding window in seconds (`60..=604_800`).
        window_sec: u64,
        /// Maximum physically plausible speed (`100.0..=20_000.0` km/h).
        max_speed_kmh: f64,
        /// Minimum great-circle distance to consider (`50.0..=20_000.0` km).
        min_distance_km: f64,
        /// Optional ban blacklist TTL in seconds (`60..=31_536_000`).
        ban_ttl_sec: Option<u64>,
    },
    /// `shared_account` threshold.
    SharedAccount {
        /// Sliding window in seconds (`60..=604_800`).
        window_sec: u64,
        /// Maximum allowed distinct client IPs in the window.
        max_distinct_ips: Option<u32>,
        /// Maximum allowed distinct device ids in the window.
        max_distinct_devices: Option<u32>,
        /// Optional ban blacklist TTL in seconds (`60..=31_536_000`).
        ban_ttl_sec: Option<u64>,
    },
    /// `brute_force` threshold.
    BruteForce {
        /// Sliding window in seconds (`10..=86_400`).
        window_sec: u64,
        /// Maximum allowed failures (`1..=10_000`).
        max_failures: u32,
        /// Optional ban blacklist TTL in seconds (`60..=31_536_000`).
        ban_ttl_sec: Option<u64>,
    },
}

const WINDOW_SEC_MIN: u64 = 60;
const WINDOW_SEC_MAX: u64 = 604_800;
const BRUTE_WINDOW_SEC_MIN: u64 = 10;
const BRUTE_WINDOW_SEC_MAX: u64 = 86_400;
const BAN_TTL_SEC_MIN: u64 = 60;
const BAN_TTL_SEC_MAX: u64 = 31_536_000;

fn validate_ban_ttl(ban_ttl_sec: Option<u64>) -> DomainResult<()> {
    if let Some(ttl) = ban_ttl_sec {
        if !(BAN_TTL_SEC_MIN..=BAN_TTL_SEC_MAX).contains(&ttl) {
            return Err(DomainError::InvalidInput(format!(
                "ban_ttl_sec must be within {BAN_TTL_SEC_MIN}..={BAN_TTL_SEC_MAX}"
            )));
        }
    }
    Ok(())
}

impl RiskThreshold {
    /// Returns the rule type this threshold belongs to.
    #[must_use]
    pub const fn rule_type(&self) -> RiskRuleType {
        match self {
            Self::RapidUnbind { .. } => RiskRuleType::RapidUnbind,
            Self::GeoImpossibleTravel { .. } => RiskRuleType::GeoImpossibleTravel,
            Self::SharedAccount { .. } => RiskRuleType::SharedAccount,
            Self::BruteForce { .. } => RiskRuleType::BruteForce,
        }
    }

    /// Returns the rule's sliding window in seconds.
    #[must_use]
    pub const fn window_sec(&self) -> u64 {
        match self {
            Self::RapidUnbind { window_sec, .. }
            | Self::GeoImpossibleTravel { window_sec, .. }
            | Self::SharedAccount { window_sec, .. }
            | Self::BruteForce { window_sec, .. } => *window_sec,
        }
    }

    /// Returns the optional auto-ban blacklist TTL in seconds.
    #[must_use]
    pub const fn ban_ttl_sec(&self) -> Option<u64> {
        match self {
            Self::RapidUnbind { ban_ttl_sec, .. }
            | Self::GeoImpossibleTravel { ban_ttl_sec, .. }
            | Self::SharedAccount { ban_ttl_sec, .. }
            | Self::BruteForce { ban_ttl_sec, .. } => *ban_ttl_sec,
        }
    }

    /// Validates every field range and finiteness invariant.
    pub fn validate(&self) -> DomainResult<()> {
        match self {
            Self::RapidUnbind {
                window_sec,
                max_unbinds,
                ban_ttl_sec,
            } => {
                if !(WINDOW_SEC_MIN..=WINDOW_SEC_MAX).contains(window_sec) {
                    return Err(DomainError::InvalidInput(format!(
                        "window_sec must be within {WINDOW_SEC_MIN}..={WINDOW_SEC_MAX}"
                    )));
                }
                if !(1..=1_000).contains(max_unbinds) {
                    return Err(DomainError::InvalidInput(
                        "max_unbinds must be within 1..=1000".to_owned(),
                    ));
                }
                validate_ban_ttl(*ban_ttl_sec)
            }
            Self::GeoImpossibleTravel {
                window_sec,
                max_speed_kmh,
                min_distance_km,
                ban_ttl_sec,
            } => {
                if !(WINDOW_SEC_MIN..=WINDOW_SEC_MAX).contains(window_sec) {
                    return Err(DomainError::InvalidInput(format!(
                        "window_sec must be within {WINDOW_SEC_MIN}..={WINDOW_SEC_MAX}"
                    )));
                }
                if !max_speed_kmh.is_finite() || !(100.0..=20_000.0).contains(max_speed_kmh) {
                    return Err(DomainError::InvalidInput(
                        "max_speed_kmh must be finite and within 100..=20000".to_owned(),
                    ));
                }
                if !min_distance_km.is_finite() || !(50.0..=20_000.0).contains(min_distance_km) {
                    return Err(DomainError::InvalidInput(
                        "min_distance_km must be finite and within 50..=20000".to_owned(),
                    ));
                }
                validate_ban_ttl(*ban_ttl_sec)
            }
            Self::SharedAccount {
                window_sec,
                max_distinct_ips,
                max_distinct_devices,
                ban_ttl_sec,
            } => {
                if !(WINDOW_SEC_MIN..=WINDOW_SEC_MAX).contains(window_sec) {
                    return Err(DomainError::InvalidInput(format!(
                        "window_sec must be within {WINDOW_SEC_MIN}..={WINDOW_SEC_MAX}"
                    )));
                }
                if max_distinct_ips.is_none() && max_distinct_devices.is_none() {
                    return Err(DomainError::InvalidInput(
                        "shared_account requires max_distinct_ips or max_distinct_devices"
                            .to_owned(),
                    ));
                }
                for (field, value) in [
                    ("max_distinct_ips", *max_distinct_ips),
                    ("max_distinct_devices", *max_distinct_devices),
                ] {
                    if let Some(limit) = value {
                        if !(1..=1_000).contains(&limit) {
                            return Err(DomainError::InvalidInput(format!(
                                "{field} must be within 1..=1000"
                            )));
                        }
                    }
                }
                validate_ban_ttl(*ban_ttl_sec)
            }
            Self::BruteForce {
                window_sec,
                max_failures,
                ban_ttl_sec,
            } => {
                if !(BRUTE_WINDOW_SEC_MIN..=BRUTE_WINDOW_SEC_MAX).contains(window_sec) {
                    return Err(DomainError::InvalidInput(format!(
                        "window_sec must be within {BRUTE_WINDOW_SEC_MIN}..={BRUTE_WINDOW_SEC_MAX}"
                    )));
                }
                if !(1..=10_000).contains(max_failures) {
                    return Err(DomainError::InvalidInput(
                        "max_failures must be within 1..=10000".to_owned(),
                    ));
                }
                validate_ban_ttl(*ban_ttl_sec)
            }
        }
    }

    /// Strictly parses a threshold JSON object for a known `rule_type`,
    /// rejecting unknown fields and cross-type thresholds, then validates it.
    pub fn from_json_for(rule_type: RiskRuleType, value: &serde_json::Value) -> DomainResult<Self> {
        let invalid = |error: serde_json::Error| {
            DomainError::InvalidInput(format!(
                "invalid threshold for {}: {error}",
                rule_type.as_str()
            ))
        };
        let threshold = match rule_type {
            RiskRuleType::RapidUnbind => {
                let fields: RapidUnbindFields =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                Self::RapidUnbind {
                    window_sec: fields.window_sec,
                    max_unbinds: fields.max_unbinds,
                    ban_ttl_sec: fields.ban_ttl_sec,
                }
            }
            RiskRuleType::GeoImpossibleTravel => {
                let fields: GeoFields = serde_json::from_value(value.clone()).map_err(invalid)?;
                Self::GeoImpossibleTravel {
                    window_sec: fields.window_sec,
                    max_speed_kmh: fields.max_speed_kmh,
                    min_distance_km: fields.min_distance_km,
                    ban_ttl_sec: fields.ban_ttl_sec,
                }
            }
            RiskRuleType::SharedAccount => {
                let fields: SharedFields =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                Self::SharedAccount {
                    window_sec: fields.window_sec,
                    max_distinct_ips: fields.max_distinct_ips,
                    max_distinct_devices: fields.max_distinct_devices,
                    ban_ttl_sec: fields.ban_ttl_sec,
                }
            }
            RiskRuleType::BruteForce => {
                let fields: BruteForceFields =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                Self::BruteForce {
                    window_sec: fields.window_sec,
                    max_failures: fields.max_failures,
                    ban_ttl_sec: fields.ban_ttl_sec,
                }
            }
        };
        threshold.validate()?;
        Ok(threshold)
    }

    /// Parses a persisted threshold JSON string for its `rule_type`.
    pub fn from_json_str_for(rule_type: RiskRuleType, raw: &str) -> DomainResult<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).map_err(|error| {
            DomainError::Storage(format!(
                "invalid risk_rules.threshold_json for {}: {error}",
                rule_type.as_str()
            ))
        })?;
        Self::from_json_for(rule_type, &value)
            .map_err(|error| DomainError::Storage(error.to_string()))
    }

    /// Serializes this threshold to its compact JSON string form.
    pub fn to_json_string(&self) -> DomainResult<String> {
        serde_json::to_string(self).map_err(|error| DomainError::Storage(error.to_string()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RapidUnbindFields {
    window_sec: u64,
    max_unbinds: u32,
    #[serde(default)]
    ban_ttl_sec: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoFields {
    window_sec: u64,
    max_speed_kmh: f64,
    min_distance_km: f64,
    #[serde(default)]
    ban_ttl_sec: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedFields {
    window_sec: u64,
    #[serde(default)]
    max_distinct_ips: Option<u32>,
    #[serde(default)]
    max_distinct_devices: Option<u32>,
    #[serde(default)]
    ban_ttl_sec: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BruteForceFields {
    window_sec: u64,
    max_failures: u32,
    #[serde(default)]
    ban_ttl_sec: Option<u64>,
}

impl<'de> Deserialize<'de> for RiskThreshold {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| D::Error::custom("risk threshold must be a JSON object"))?;
        let rule_type = if object.contains_key("max_unbinds") {
            RiskRuleType::RapidUnbind
        } else if object.contains_key("max_failures") {
            RiskRuleType::BruteForce
        } else if object.contains_key("max_speed_kmh") || object.contains_key("min_distance_km") {
            RiskRuleType::GeoImpossibleTravel
        } else {
            RiskRuleType::SharedAccount
        };
        Self::from_json_for(rule_type, &value).map_err(D::Error::custom)
    }
}

/// Persisted risk rule scoped to `(workspace_id, app_id)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiskRule {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Human-readable rule name.
    pub name: String,
    /// Rule discriminator (immutable after creation).
    pub rule_type: RiskRuleType,
    /// Validated strongly-typed threshold.
    pub threshold: RiskThreshold,
    /// Action taken when the rule triggers.
    pub action: RiskAction,
    /// Whether the rule is evaluated.
    pub enabled: bool,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

/// Input for creating a risk rule.
#[derive(Debug, Clone, PartialEq)]
pub struct CreateRiskRule {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Rule name (`1..=128` characters after trim).
    pub name: String,
    /// Rule discriminator.
    pub rule_type: RiskRuleType,
    /// Threshold matching `rule_type`.
    pub threshold: RiskThreshold,
    /// Action to enforce.
    pub action: RiskAction,
    /// Initial enabled state.
    pub enabled: bool,
}

/// Partial update of a risk rule (`rule_type` is never mutable).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpdateRiskRule {
    /// Replacement name.
    pub name: Option<String>,
    /// Replacement threshold (must match the existing rule type).
    pub threshold: Option<RiskThreshold>,
    /// Replacement action.
    pub action: Option<RiskAction>,
    /// Replacement enabled flag.
    pub enabled: Option<bool>,
}

/// Append-only risk trigger event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskEvent {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Rule that triggered; `None` after the rule is deleted.
    pub rule_id: Option<Uuid>,
    /// Rule type captured at trigger time.
    pub rule_type: RiskRuleType,
    /// Action recorded for the hit rule.
    pub action_taken: RiskAction,
    /// Subject involved (always `None` for `brute_force`).
    pub subject_id: Option<Uuid>,
    /// Entitlement involved, when applicable.
    pub entitlement_id: Option<Uuid>,
    /// Observed client IP.
    pub client_ip: Option<String>,
    /// Normalized region label captured at trigger time.
    pub region: Option<String>,
    /// Short human-readable summary (`<= 256` characters).
    pub summary: String,
    /// Structured evidence JSON (never contains passwords/keys/tokens).
    pub evidence_json: String,
    /// Trigger timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Input for appending a risk event (there are no update/delete methods).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewRiskEvent {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Rule that triggered.
    pub rule_id: Option<Uuid>,
    /// Rule type captured at trigger time.
    pub rule_type: RiskRuleType,
    /// Action recorded for the hit rule.
    pub action_taken: RiskAction,
    /// Subject involved (always `None` for `brute_force`).
    pub subject_id: Option<Uuid>,
    /// Entitlement involved, when applicable.
    pub entitlement_id: Option<Uuid>,
    /// Observed client IP.
    pub client_ip: Option<String>,
    /// Normalized region label.
    pub region: Option<String>,
    /// Short human-readable summary.
    pub summary: String,
    /// Structured evidence JSON.
    pub evidence_json: String,
    /// Trigger timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Filter and pagination options for descending risk event queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskEventQuery {
    /// Restrict to one rule type.
    pub rule_type: Option<RiskRuleType>,
    /// Restrict to one recorded action.
    pub action: Option<RiskAction>,
    /// Restrict to one subject.
    pub subject_id: Option<Uuid>,
    /// Page size.
    pub limit: u64,
    /// Row offset.
    pub offset: u64,
}

impl Default for RiskEventQuery {
    fn default() -> Self {
        Self {
            rule_type: None,
            action: None,
            subject_id: None,
            limit: DEFAULT_RISK_EVENT_LIMIT,
            offset: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::too_many_lines)]

    use super::*;

    #[test]
    fn geo_location_region_code_uppercases_and_truncates_utf8_safely() {
        let location = GeoLocation {
            country_code: Some(" us ".to_owned()),
            city: Some("San Francisco".to_owned()),
            latitude: Some(37.77),
            longitude: Some(-122.41),
        };
        assert_eq!(location.region_code().as_deref(), Some("US"));
        assert_eq!(location.region_label().as_deref(), Some("US/San Francisco"));

        let long_country = "日".repeat(20);
        let location = GeoLocation {
            country_code: Some(long_country),
            city: None,
            latitude: None,
            longitude: None,
        };
        let code = location.region_code().expect("region code");
        assert!(code.len() <= 32);
        assert!(code.is_char_boundary(code.len()));

        let long_city = "东".repeat(40);
        let location = GeoLocation {
            country_code: Some("CN".to_owned()),
            city: Some(long_city),
            latitude: None,
            longitude: None,
        };
        let label = location.region_label().expect("region label");
        assert!(label.len() <= 64);
        assert!(label.starts_with("CN/"));
        assert!(std::str::from_utf8(label.as_bytes()).is_ok());

        let empty = GeoLocation {
            country_code: Some("  ".to_owned()),
            city: Some(String::new()),
            latitude: None,
            longitude: None,
        };
        assert_eq!(empty.region_code(), None);
        assert_eq!(empty.region_label(), None);
    }

    #[test]
    fn geo_location_coordinates_require_finite_in_range_values() {
        let mut location = GeoLocation {
            country_code: Some("US".to_owned()),
            city: None,
            latitude: Some(90.0),
            longitude: Some(-180.0),
        };
        assert_eq!(location.coordinates(), Some((90.0, -180.0)));

        for (lat, lon) in [
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
            (90.1, 0.0),
            (0.0, 180.1),
            (-90.1, 0.0),
            (0.0, -180.1),
        ] {
            location.latitude = Some(lat);
            location.longitude = Some(lon);
            assert_eq!(location.coordinates(), None, "lat={lat} lon={lon}");
        }
        location.latitude = Some(0.0);
        location.longitude = None;
        assert_eq!(location.coordinates(), None);
    }

    #[test]
    fn static_geoip_canonicalizes_ipv4_mapped_ipv6() {
        let mut table = StaticGeoIp::default();
        let location = GeoLocation {
            country_code: Some("JP".to_owned()),
            city: Some("Tokyo".to_owned()),
            latitude: Some(35.6762),
            longitude: Some(139.6503),
        };
        table.insert("1.2.3.4".parse().expect("ip"), location.clone());
        assert!(table.is_loaded());
        assert_eq!(table.lookup_str(" 1.2.3.4 "), Some(location.clone()));
        assert_eq!(table.lookup_str("::ffff:1.2.3.4"), Some(location.clone()));
        assert_eq!(table.lookup_str("not-an-ip"), None);
        assert_eq!(NoopGeoIp.lookup_str("1.2.3.4"), None);
        assert!(!NoopGeoIp.is_loaded());
    }

    #[test]
    fn thresholds_validate_all_rule_types_and_reject_out_of_range_values() {
        let valid = [
            RiskThreshold::RapidUnbind {
                window_sec: 60,
                max_unbinds: 1,
                ban_ttl_sec: Some(60),
            },
            RiskThreshold::GeoImpossibleTravel {
                window_sec: 604_800,
                max_speed_kmh: 100.0,
                min_distance_km: 50.0,
                ban_ttl_sec: Some(31_536_000),
            },
            RiskThreshold::SharedAccount {
                window_sec: 3600,
                max_distinct_ips: Some(1),
                max_distinct_devices: None,
                ban_ttl_sec: None,
            },
            RiskThreshold::BruteForce {
                window_sec: 10,
                max_failures: 10_000,
                ban_ttl_sec: Some(60),
            },
        ];
        for threshold in &valid {
            assert!(threshold.validate().is_ok(), "should pass: {threshold:?}");
        }

        let invalid = [
            RiskThreshold::RapidUnbind {
                window_sec: 59,
                max_unbinds: 1,
                ban_ttl_sec: None,
            },
            RiskThreshold::RapidUnbind {
                window_sec: 60,
                max_unbinds: 0,
                ban_ttl_sec: None,
            },
            RiskThreshold::RapidUnbind {
                window_sec: 60,
                max_unbinds: 1,
                ban_ttl_sec: Some(59),
            },
            RiskThreshold::GeoImpossibleTravel {
                window_sec: 60,
                max_speed_kmh: f64::NAN,
                min_distance_km: 50.0,
                ban_ttl_sec: None,
            },
            RiskThreshold::GeoImpossibleTravel {
                window_sec: 60,
                max_speed_kmh: f64::INFINITY,
                min_distance_km: 50.0,
                ban_ttl_sec: None,
            },
            RiskThreshold::GeoImpossibleTravel {
                window_sec: 60,
                max_speed_kmh: 99.9,
                min_distance_km: 50.0,
                ban_ttl_sec: None,
            },
            RiskThreshold::GeoImpossibleTravel {
                window_sec: 60,
                max_speed_kmh: 100.0,
                min_distance_km: 49.9,
                ban_ttl_sec: None,
            },
            RiskThreshold::SharedAccount {
                window_sec: 60,
                max_distinct_ips: None,
                max_distinct_devices: None,
                ban_ttl_sec: None,
            },
            RiskThreshold::SharedAccount {
                window_sec: 60,
                max_distinct_ips: Some(0),
                max_distinct_devices: Some(1),
                ban_ttl_sec: None,
            },
            RiskThreshold::BruteForce {
                window_sec: 9,
                max_failures: 1,
                ban_ttl_sec: None,
            },
            RiskThreshold::BruteForce {
                window_sec: 10,
                max_failures: 0,
                ban_ttl_sec: None,
            },
            RiskThreshold::BruteForce {
                window_sec: 10,
                max_failures: 1,
                ban_ttl_sec: Some(31_536_001),
            },
        ];
        for threshold in &invalid {
            assert!(
                threshold.validate().is_err(),
                "should reject: {threshold:?}"
            );
        }
    }

    #[test]
    fn threshold_json_parsing_is_strict_per_rule_type() {
        let rapid = RiskThreshold::from_json_for(
            RiskRuleType::RapidUnbind,
            &serde_json::json!({"window_sec": 300, "max_unbinds": 2}),
        )
        .expect("valid rapid threshold");
        assert_eq!(rapid.rule_type(), RiskRuleType::RapidUnbind);
        assert_eq!(rapid.window_sec(), 300);
        assert_eq!(rapid.ban_ttl_sec(), None);

        // Cross-type field is rejected by deny_unknown_fields.
        let cross = RiskThreshold::from_json_for(
            RiskRuleType::RapidUnbind,
            &serde_json::json!({"window_sec": 300, "max_unbinds": 2, "max_failures": 5}),
        );
        assert!(cross.is_err());

        let shared = RiskThreshold::from_json_for(
            RiskRuleType::SharedAccount,
            &serde_json::json!({"window_sec": 600, "max_distinct_devices": 3}),
        )
        .expect("valid shared threshold");
        assert_eq!(
            shared,
            RiskThreshold::SharedAccount {
                window_sec: 600,
                max_distinct_ips: None,
                max_distinct_devices: Some(3),
                ban_ttl_sec: None,
            }
        );

        let roundtrip = serde_json::to_value(&shared).expect("serialize");
        let parsed: RiskThreshold = serde_json::from_value(roundtrip).expect("deserialize");
        assert_eq!(parsed, shared);

        let invalid_geo = RiskThreshold::from_json_for(
            RiskRuleType::GeoImpossibleTravel,
            &serde_json::json!({"window_sec": 600, "max_speed_kmh": 900.0}),
        );
        assert!(invalid_geo.is_err());
    }

    #[test]
    fn risk_action_severity_is_alert_freeze_ban() {
        assert!(RiskAction::Ban > RiskAction::Freeze);
        assert!(RiskAction::Freeze > RiskAction::Alert);
        for rule_type in RiskRuleType::ALL {
            assert_eq!(RiskRuleType::from_db(rule_type.as_str()), Some(*rule_type));
        }
        for action in RiskAction::ALL {
            assert_eq!(RiskAction::from_db(action.as_str()), Some(*action));
        }
    }
}
