#![forbid(unsafe_code)]

//! Stable SDK error taxonomy shared by the Rust API and the C ABI mapping.

use lizen_proto::ProtoError;
use thiserror::Error;

/// Errors returned by `lizen-sdk-core`.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Caller supplied an invalid argument or malformed input.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// SDK configuration failed validation.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Transport, DNS, HTTP, or WebSocket failure.
    #[error("network error: {0}")]
    Network(String),

    /// The server certificate chain was valid but matched none of the configured SPKI pins.
    #[error("TLS SPKI pin mismatch")]
    TlsPinMismatch,

    /// Signature, nonce, AEAD, or response-envelope verification failed.
    #[error("cryptographic verification failed: {0}")]
    CryptoVerify(String),

    /// The server returned a signed business error response.
    #[error("server error {code}: {message}")]
    Server {
        /// Machine-readable server error code.
        code: String,
        /// Human-readable server message.
        message: String,
    },

    /// The active session was kicked or entered token-rotation conflict.
    #[error("session kicked: {0}")]
    SessionKicked(String),

    /// Offline lease formatting, signature, app binding, or validity window is invalid.
    #[error("offline lease invalid: {0}")]
    LeaseInvalid(String),

    /// Offline lease has expired.
    #[error("offline lease expired: {0}")]
    LeaseExpired(String),

    /// Local hardware fingerprint did not satisfy the lease policy.
    #[error("hardware fingerprint mismatch: {0}")]
    HwidMismatch(String),

    /// Local clock rollback exceeded the configured jitter tolerance.
    #[error("clock rollback detected: {0}")]
    ClockRollback(String),

    /// An operation requiring an active local session was called without one.
    #[error("no active session")]
    NoSession,

    /// Internal SDK failure.
    #[error("internal error: {0}")]
    Internal(String),
}

impl SdkError {
    /// Stable machine-readable error code used by the JSON error channel.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) | Self::Config(_) => "INVALID_ARG",
            Self::Network(_) => "NETWORK",
            Self::TlsPinMismatch => "TLS_PIN_MISMATCH",
            Self::CryptoVerify(_) => "CRYPTO_VERIFY",
            Self::Server { .. } => "SERVER",
            Self::SessionKicked(_) => "SESSION_KICKED",
            Self::LeaseInvalid(_) => "LEASE_INVALID",
            Self::LeaseExpired(_) => "LEASE_EXPIRED",
            Self::HwidMismatch(_) => "HWID_MISMATCH",
            Self::ClockRollback(_) => "CLOCK_ROLLBACK",
            Self::NoSession => "NO_SESSION",
            Self::Internal(_) => "INTERNAL",
        }
    }

    /// Maps a response-envelope protocol failure to the public SDK taxonomy.
    pub(crate) fn from_response_proto(error: &ProtoError) -> Self {
        Self::CryptoVerify(error.to_string())
    }

    /// Maps offline lease verification failures to the precise public taxonomy.
    pub(crate) fn from_lease_proto(error: &ProtoError) -> Self {
        match error {
            ProtoError::LeaseExpired { .. } => Self::LeaseExpired(error.to_string()),
            ProtoError::HwidMismatch { .. }
            | ProtoError::EmptyHwidFactors
            | ProtoError::InvalidHwidThreshold(_) => Self::HwidMismatch(error.to_string()),
            ProtoError::ClockRollback { .. } => Self::ClockRollback(error.to_string()),
            _ => Self::LeaseInvalid(error.to_string()),
        }
    }
}
