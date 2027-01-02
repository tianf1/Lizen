//! Unified domain error type shared by ports and storage implementations.

use lizen_proto::{AuthMode, ProtoError};
use thiserror::Error;

use crate::enums::{BlacklistTargetType, EntitlementStatus, LicenseKeyStatus, SubjectStatus};
use crate::risk::{RiskAction, RiskRuleType};

/// Result alias for domain operations.
pub type DomainResult<T> = Result<T, DomainError>;

/// Unified error returned by domain services and persistence adapters.
#[derive(Debug, Error)]
pub enum DomainError {
    /// The requested entity does not exist inside the caller's workspace.
    #[error("not found: {entity}")]
    NotFound {
        /// Logical entity name, e.g. `application`.
        entity: &'static str,
    },

    /// A uniqueness constraint was violated.
    #[error("already exists: {entity}.{field}")]
    AlreadyExists {
        /// Logical entity name.
        entity: &'static str,
        /// Conflicting field or index.
        field: &'static str,
    },

    /// The license key has already been consumed.
    #[error("license key already redeemed")]
    LicenseKeyAlreadyRedeemed,

    /// The license key exists but its current status forbids redemption.
    #[error("license key not redeemable: {status}")]
    LicenseKeyNotRedeemable {
        /// Current status of the key.
        status: LicenseKeyStatus,
    },

    /// A cross-workspace access attempt was detected.
    #[error("workspace isolation violation")]
    WorkspaceIsolationViolation,

    /// A cryptographic primitive from `lizen-proto` failed.
    #[error("cryptography error: {0}")]
    Crypto(#[from] ProtoError),

    /// The persistence backend returned an error.
    #[error("storage error: {0}")]
    Storage(String),

    /// Caller-supplied input failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Session token rotation was attempted with a stale token, stale sequence
    /// number, or a session that is no longer online.
    #[error("session token rotation conflict")]
    SessionRotationConflict,

    /// A conditional/locked update found the target row changed or missing.
    #[error("concurrent modification of {entity}")]
    ConcurrentModification {
        /// Logical entity name.
        entity: &'static str,
    },

    /// The application's configured authentication mode does not allow this flow.
    #[error("authentication mode not allowed: {mode:?}")]
    AuthModeNotAllowed {
        /// Configured authentication mode of the application.
        mode: AuthMode,
    },

    /// Credentials (email/username, password, license key, or token) are invalid.
    #[error("invalid credentials")]
    InvalidCredentials,

    /// The subject is frozen or banned.
    #[error("subject suspended: {status}")]
    SubjectSuspended {
        /// Current subject status.
        status: SubjectStatus,
    },

    /// The entitlement is not active (frozen, revoked, or expired state).
    #[error("entitlement inactive: {status}")]
    EntitlementInactive {
        /// Current entitlement status.
        status: EntitlementStatus,
    },

    /// The entitlement's validity window has passed.
    #[error("entitlement expired")]
    EntitlementExpired,

    /// A usage-count entitlement does not have enough remaining uses.
    #[error("insufficient usage quota: remaining={remaining}, requested={requested}")]
    InsufficientUsageQuota {
        /// Remaining uses before the operation.
        remaining: i64,
        /// Requested deduction.
        requested: i64,
    },

    /// The entitlement has reached its maximum number of bound devices.
    #[error("device limit reached: max_devices={max_devices}")]
    DeviceLimitReached {
        /// Configured maximum bound devices.
        max_devices: i32,
    },

    /// The entitlement has exhausted its allowed rebind count.
    #[error("rebind limit exceeded: max_unbinds={max_unbinds}")]
    RebindLimitExceeded {
        /// Configured maximum rebind count.
        max_unbinds: i32,
    },

    /// The entitlement has reached its maximum concurrent online sessions.
    #[error("concurrency limit reached: max_concurrent={max_concurrent}")]
    ConcurrencyLimitReached {
        /// Configured maximum concurrent sessions.
        max_concurrent: i32,
    },

    /// The request matched a blacklist entry.
    #[error("blacklisted: {target_type}")]
    Blacklisted {
        /// Kind of blacklist target that matched.
        target_type: BlacklistTargetType,
    },

    /// The rate limit for this bucket has been exceeded.
    #[error("rate limited; retry after {reset_after_ms} ms")]
    RateLimited {
        /// Milliseconds until the rate-limit window resets.
        reset_after_ms: u64,
    },

    /// A replay (nonce or TOTP time-step reuse) was detected.
    #[error("replay detected")]
    ReplayDetected,

    /// Offline lease issuance is disabled for this application.
    #[error("offline lease disabled")]
    OfflineLeaseDisabled,

    /// A second authentication factor is required to continue.
    #[error("two-factor authentication required")]
    TwoFactorRequired,

    /// The administrator must enroll a second factor before continuing.
    #[error("two-factor enrollment required")]
    TwoFactorEnrollmentRequired,

    /// The supplied TOTP code is invalid (or was already used).
    #[error("invalid two-factor code")]
    InvalidTwoFactorCode,

    /// An administrative status transition is not allowed.
    #[error("invalid status transition for {entity}: {from} -> {to}")]
    InvalidStatusTransition {
        /// Logical entity name.
        entity: &'static str,
        /// Current status string.
        from: &'static str,
        /// Requested status string.
        to: &'static str,
    },

    /// The cloud function is administratively disabled.
    #[error("cloud function is disabled")]
    CloudFnDisabled,

    /// The cloud function exceeded its CPU execution deadline.
    #[error("cloud function timed out after {timeout_ms} ms")]
    CloudFnTimeout {
        /// Effective timeout in milliseconds.
        timeout_ms: u32,
    },

    /// The cloud function exceeded its byte-level `QuickJS` memory hard limit.
    #[error("cloud function exceeded its memory limit")]
    CloudFnMemoryLimitExceeded,

    /// The cloud function threw or failed with a sandbox runtime error.
    #[error("cloud function runtime error: {0}")]
    CloudFnRuntimeError(String),

    /// Every bounded cloud function worker slot is currently occupied.
    #[error("cloud function worker pool is busy")]
    CloudFnPoolBusy,

    /// Setting a `KV` entry would exceed the per-application key quota.
    #[error("cloud key-value quota exceeded: max_keys={max_keys}")]
    CloudKvQuotaExceeded {
        /// Configured maximum active keys per application.
        max_keys: u64,
    },

    /// A risk rule blocked the request with `Freeze` or `Ban`.
    #[error("request blocked by risk rule: rule_type={rule_type}, action={action}")]
    RiskBlocked {
        /// Rule type that produced the strongest action.
        rule_type: RiskRuleType,
        /// Strongest action enforced (`Freeze` or `Ban`).
        action: RiskAction,
    },

    /// Creating a risk rule would exceed the per-application rule quota.
    #[error("risk rule limit exceeded: max_rules={max_rules}")]
    RiskRuleLimitExceeded {
        /// Configured maximum rules per application.
        max_rules: u64,
    },
}
