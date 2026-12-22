//! Stable string codecs for protocol enums persisted in database columns.
//!
//! The protocol enums are reused verbatim from `lizen-proto`; these helpers map
//! them to/from canonical `snake_case` column values without redefining them.

use lizen_proto::{AuthMode, EntitlementKind, HwidMatchMode, TransportMode};

/// Maps an [`AuthMode`] to its database string.
#[must_use]
pub const fn auth_mode_to_db(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::LicenseKey => "license_key",
        AuthMode::Account => "account",
        AuthMode::Hybrid => "hybrid",
        AuthMode::OfflineLease => "offline_lease",
    }
}

/// Parses an [`AuthMode`] from its database string.
#[must_use]
pub fn auth_mode_from_db(value: &str) -> Option<AuthMode> {
    match value {
        "license_key" | "key_only" => Some(AuthMode::LicenseKey),
        "account" => Some(AuthMode::Account),
        "hybrid" => Some(AuthMode::Hybrid),
        "offline_lease" => Some(AuthMode::OfflineLease),
        _ => None,
    }
}

/// Maps a [`TransportMode`] to its database string.
#[must_use]
pub const fn transport_mode_to_db(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::HttpHeartbeat => "http_heartbeat",
        TransportMode::WebSocket => "websocket",
        TransportMode::Hybrid => "hybrid",
    }
}

/// Parses a [`TransportMode`] from its database string.
#[must_use]
pub fn transport_mode_from_db(value: &str) -> Option<TransportMode> {
    match value {
        "http_heartbeat" | "http" => Some(TransportMode::HttpHeartbeat),
        "websocket" => Some(TransportMode::WebSocket),
        "hybrid" => Some(TransportMode::Hybrid),
        _ => None,
    }
}

/// Maps an [`EntitlementKind`] to its database string.
#[must_use]
pub const fn entitlement_kind_to_db(kind: EntitlementKind) -> &'static str {
    match kind {
        EntitlementKind::Duration => "duration",
        EntitlementKind::Permanent => "permanent",
        EntitlementKind::UsageCount => "usage_count",
        EntitlementKind::Subscription => "subscription",
    }
}

/// Parses an [`EntitlementKind`] from its database string.
#[must_use]
pub fn entitlement_kind_from_db(value: &str) -> Option<EntitlementKind> {
    match value {
        "duration" => Some(EntitlementKind::Duration),
        "permanent" | "lifetime" => Some(EntitlementKind::Permanent),
        "usage_count" | "quota_count" => Some(EntitlementKind::UsageCount),
        "subscription" => Some(EntitlementKind::Subscription),
        _ => None,
    }
}

/// Maps an [`HwidMatchMode`] variant to its database string.
///
/// The fuzzy threshold percentage is persisted separately in
/// `applications.hwid_fuzzy_threshold`.
#[must_use]
pub const fn hwid_match_mode_to_db(mode: HwidMatchMode) -> &'static str {
    match mode {
        HwidMatchMode::Strict => "strict",
        HwidMatchMode::Fuzzy { .. } => "fuzzy",
    }
}

/// Rebuilds an [`HwidMatchMode`] from its database string and threshold column.
#[must_use]
pub fn hwid_match_mode_from_db(value: &str, fuzzy_threshold: i16) -> Option<HwidMatchMode> {
    match value {
        "strict" => Some(HwidMatchMode::Strict),
        "fuzzy" => {
            let clamped = fuzzy_threshold.clamp(1, 100);
            let threshold_pct =
                u8::try_from(clamped).unwrap_or(lizen_proto::DEFAULT_FUZZY_THRESHOLD_PCT);
            Some(HwidMatchMode::Fuzzy { threshold_pct })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use lizen_proto::{AuthMode, EntitlementKind, HwidMatchMode, TransportMode};

    use super::{
        auth_mode_from_db, auth_mode_to_db, entitlement_kind_from_db, entitlement_kind_to_db,
        hwid_match_mode_from_db, hwid_match_mode_to_db, transport_mode_from_db,
        transport_mode_to_db,
    };

    #[test]
    fn protocol_enum_codecs_round_trip() {
        for mode in [
            AuthMode::LicenseKey,
            AuthMode::Account,
            AuthMode::Hybrid,
            AuthMode::OfflineLease,
        ] {
            assert_eq!(auth_mode_from_db(auth_mode_to_db(mode)), Some(mode));
        }
        for mode in [
            TransportMode::HttpHeartbeat,
            TransportMode::WebSocket,
            TransportMode::Hybrid,
        ] {
            assert_eq!(
                transport_mode_from_db(transport_mode_to_db(mode)),
                Some(mode)
            );
        }
        for kind in [
            EntitlementKind::Duration,
            EntitlementKind::Permanent,
            EntitlementKind::UsageCount,
            EntitlementKind::Subscription,
        ] {
            assert_eq!(
                entitlement_kind_from_db(entitlement_kind_to_db(kind)),
                Some(kind)
            );
        }
        assert_eq!(
            hwid_match_mode_from_db(hwid_match_mode_to_db(HwidMatchMode::Strict), 70),
            Some(HwidMatchMode::Strict)
        );
        assert_eq!(
            hwid_match_mode_from_db(
                hwid_match_mode_to_db(HwidMatchMode::Fuzzy { threshold_pct: 80 }),
                80
            ),
            Some(HwidMatchMode::Fuzzy { threshold_pct: 80 })
        );
    }
}
