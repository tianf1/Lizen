//! Unified domain error type shared by ports and storage implementations.

use lizen_proto::ProtoError;
use thiserror::Error;

use crate::enums::LicenseKeyStatus;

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
}
