//! Ed25519-signed offline leases (`LIZEN-LEASE-V1.<payload_b64>.<sig_b64>`).
//!
//! Signatures cover the domain-separated `Base64URL` payload string
//! `b"lizen-lease-v1:" || payload_b64.as_bytes()`, guaranteeing that clients
//! complete strict Ed25519 signature verification **before** base64 decoding
//! or parsing untrusted JSON.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ProtoError, ProtoResult};
use crate::hwid::{match_hwid, HwidFactors, HwidMatchMode, HwidMatchResult, HwidWeights};
use crate::keys::{
    ct_eq_bytes, decode_base64url, decode_base64url_array, encode_base64url, AppSignKeypair,
    AppSignPublicKey, ED25519_SIG_LEN,
};
use crate::wire::EntitlementKind;

/// Wire prefix for offline lease tokens.
pub const OFFLINE_LEASE_PREFIX: &str = "LIZEN-LEASE-V1";

/// Supported offline lease schema version (`lease_v`).
pub const OFFLINE_LEASE_VERSION: u8 = 1;

/// Domain separation prefix prepended to `payload_b64` when signing/verifying
/// offline leases.
pub const OFFLINE_LEASE_SIG_DOMAIN: &[u8] = b"lizen-lease-v1:";

/// Structured payload embedded inside an Ed25519-signed offline lease.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineLeasePayload {
    /// Offline lease schema version (must be [`OFFLINE_LEASE_VERSION`]).
    pub lease_v: u8,
    /// Target application UUID.
    pub app_id: Uuid,
    /// Unique entitlement UUID granted by the server.
    pub entitlement_id: Uuid,
    /// Human-readable subject identifier (e.g. account email or license label).
    pub subject_label: String,
    /// Bound multi-factor HWID digests (`{ factor_name => base64url(HMAC-SHA256) }`).
    pub hwid_factors: HwidFactors,
    /// HWID matching policy enforced on offline validation.
    pub hwid_mode: HwidMatchMode,
    /// Entitlement lifecycle kind (`duration`, `permanent`, `usage_count`, `subscription`).
    pub entitlement_kind: EntitlementKind,
    /// Lease issuance UTC Unix timestamp in seconds.
    pub issued_at: i64,
    /// Earliest valid UTC Unix timestamp in seconds (inclusive).
    pub not_before: i64,
    /// Latest valid UTC Unix timestamp in seconds (inclusive), or `None` for perpetual leases.
    pub expires_at: Option<i64>,
    /// Enabled feature flags granted by this entitlement.
    #[serde(default)]
    pub features: Vec<String>,
    /// Arbitrary author-defined custom metadata (sorted deterministically).
    #[serde(default)]
    pub custom_meta: BTreeMap<String, serde_json::Value>,
}

/// Verified offline lease payload paired with its local HWID matching details.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedOfflineLease {
    /// Authenticated and validated lease payload.
    pub payload: OfflineLeasePayload,
    /// Detailed hardware fingerprint match report (useful for drift auditing).
    pub hwid_match: HwidMatchResult,
}

/// Signs and encodes an [`OfflineLeasePayload`] into the canonical format:
///
/// `LIZEN-LEASE-V1.<base64url(payload_json)>.<base64url(ed25519_sig)>`
///
/// The Ed25519 signature is computed over `b"lizen-lease-v1:" || payload_b64.as_bytes()`.
pub fn issue_offline_lease(
    payload: &OfflineLeasePayload,
    app_sign_keypair: &AppSignKeypair,
) -> ProtoResult<String> {
    if payload.lease_v != OFFLINE_LEASE_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            expected: OFFLINE_LEASE_VERSION,
            actual: payload.lease_v,
        });
    }
    if let Some(expires_at) = payload.expires_at {
        if expires_at < payload.not_before {
            return Err(ProtoError::LeaseInvalidTimeWindow {
                not_before: payload.not_before,
                expires_at,
            });
        }
    }

    let payload_json = serde_json::to_vec(payload)?;
    let payload_b64 = encode_base64url(&payload_json);
    let sig_input = build_lease_sig_input(&payload_b64);
    let sig_bytes = app_sign_keypair.sign(&sig_input);
    let sig_b64 = encode_base64url(&sig_bytes);

    Ok(format!("{OFFLINE_LEASE_PREFIX}.{payload_b64}.{sig_b64}"))
}

/// Verifies an offline lease string using default [`HwidWeights`].
///
/// Enforces the strict validation sequence:
/// 1. Prefix and three-part framing (`LIZEN-LEASE-V1.<payload_b64>.<sig_b64>`).
/// 2. Strict Ed25519 signature verification (`verify_strict`) over
///    `b"lizen-lease-v1:" || payload_b64.as_bytes()` **before** JSON parsing.
/// 3. `Base64URL` decode, JSON deserialization, and `lease_v == 1` check.
/// 4. Constant-time `app_id` match against `expected_app_id`.
/// 5. Clock rollback detection against `high_water_unix_secs` with
///    `max_rollback_jitter_secs` tolerance.
/// 6. Validity window check (`not_before <= now <= expires_at`).
/// 7. Multi-factor HWID matching against `local_hwid_factors`.
pub fn verify_offline_lease(
    lease_str: &str,
    expected_app_id: Uuid,
    app_sign_pub: &AppSignPublicKey,
    local_hwid_factors: &HwidFactors,
    now_unix_secs: i64,
    high_water_unix_secs: Option<i64>,
    max_rollback_jitter_secs: i64,
) -> ProtoResult<VerifiedOfflineLease> {
    verify_offline_lease_with_weights(
        lease_str,
        expected_app_id,
        app_sign_pub,
        local_hwid_factors,
        now_unix_secs,
        high_water_unix_secs,
        max_rollback_jitter_secs,
        &HwidWeights::default(),
    )
}

/// Verifies an offline lease string using custom [`HwidWeights`].
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_lease_with_weights(
    lease_str: &str,
    expected_app_id: Uuid,
    app_sign_pub: &AppSignPublicKey,
    local_hwid_factors: &HwidFactors,
    now_unix_secs: i64,
    high_water_unix_secs: Option<i64>,
    max_rollback_jitter_secs: i64,
    weights: &HwidWeights,
) -> ProtoResult<VerifiedOfflineLease> {
    // Step 1: Validate framing (`LIZEN-LEASE-V1.<payload_b64>.<sig_b64>`).
    let (payload_b64, sig_b64) = split_lease_segments(lease_str)?;

    // Step 2: Strict Ed25519 verification BEFORE decoding or parsing JSON.
    let sig_bytes = decode_base64url_array::<ED25519_SIG_LEN>(sig_b64, "lease.sig")?;
    let sig_input = build_lease_sig_input(payload_b64);
    app_sign_pub.verify_strict(&sig_input, &sig_bytes)?;

    // Step 3: Decode payload JSON and check schema version.
    let payload_bytes = decode_base64url(payload_b64)?;
    let payload: OfflineLeasePayload = serde_json::from_slice(&payload_bytes)?;
    if payload.lease_v != OFFLINE_LEASE_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            expected: OFFLINE_LEASE_VERSION,
            actual: payload.lease_v,
        });
    }

    // Step 4: Verify `app_id` matches expected application in constant time.
    if !ct_eq_bytes(payload.app_id.as_bytes(), expected_app_id.as_bytes()) {
        return Err(ProtoError::AppIdMismatch {
            expected: expected_app_id,
            actual: payload.app_id,
        });
    }

    // Step 5: Clock rollback check against persisted high-water timestamp.
    if let Some(high_water) = high_water_unix_secs {
        let jitter = max_rollback_jitter_secs.max(0);
        if i128::from(now_unix_secs) + i128::from(jitter) < i128::from(high_water) {
            return Err(ProtoError::ClockRollback {
                now: now_unix_secs,
                high_water,
                max_jitter_secs: max_rollback_jitter_secs,
            });
        }
    }

    // Step 6: Validity window `[not_before, expires_at]`.
    if let Some(expires_at) = payload.expires_at {
        if expires_at < payload.not_before {
            return Err(ProtoError::LeaseInvalidTimeWindow {
                not_before: payload.not_before,
                expires_at,
            });
        }
    }
    if now_unix_secs < payload.not_before {
        return Err(ProtoError::LeaseNotYetValid {
            now: now_unix_secs,
            not_before: payload.not_before,
        });
    }
    if let Some(expires_at) = payload.expires_at {
        if now_unix_secs > expires_at {
            return Err(ProtoError::LeaseExpired {
                now: now_unix_secs,
                expires_at,
            });
        }
    }

    // Step 7: Multi-factor HWID matching.
    if payload.hwid_factors.is_empty() {
        return Err(ProtoError::EmptyHwidFactors);
    }
    if let HwidMatchMode::Fuzzy { threshold_pct } = payload.hwid_mode {
        if threshold_pct == 0 || threshold_pct > 100 {
            return Err(ProtoError::InvalidHwidThreshold(threshold_pct));
        }
    }
    let hwid_match = match_hwid(
        &payload.hwid_factors,
        local_hwid_factors,
        payload.hwid_mode,
        weights,
    );
    if !hwid_match.matched {
        return Err(ProtoError::HwidMismatch {
            score_pct: hwid_match.score_pct,
            required_pct: payload.hwid_mode.required_pct(),
        });
    }

    Ok(VerifiedOfflineLease {
        payload,
        hwid_match,
    })
}

fn split_lease_segments(lease_str: &str) -> ProtoResult<(&str, &str)> {
    let trimmed = lease_str.trim();
    let mut parts = trimmed.split('.');
    let Some(prefix) = parts.next() else {
        return Err(ProtoError::InvalidFormat("empty offline lease"));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(ProtoError::InvalidFormat(
            "offline lease missing payload segment",
        ));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(ProtoError::InvalidFormat(
            "offline lease missing signature segment",
        ));
    };
    if parts.next().is_some() {
        return Err(ProtoError::InvalidFormat(
            "offline lease contains unexpected extra segments",
        ));
    }
    if prefix != OFFLINE_LEASE_PREFIX {
        return Err(ProtoError::InvalidFormat(
            "offline lease prefix must be LIZEN-LEASE-V1",
        ));
    }
    if payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(ProtoError::InvalidFormat(
            "offline lease segment must not be empty",
        ));
    }
    Ok((payload_b64, sig_b64))
}

fn build_lease_sig_input(payload_b64: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(OFFLINE_LEASE_SIG_DOMAIN.len() + payload_b64.len());
    buf.extend_from_slice(OFFLINE_LEASE_SIG_DOMAIN);
    buf.extend_from_slice(payload_b64.as_bytes());
    buf
}
