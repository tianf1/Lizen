//! Error types for Lizen Wire Protocol v1 and cryptographic primitives.

use thiserror::Error;
use uuid::Uuid;

/// Result alias for `lizen-proto` operations.
pub type ProtoResult<T> = Result<T, ProtoError>;

/// Errors returned by Lizen Wire Protocol v1, HWID matching, offline leases,
/// and static vault encryption.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Wire envelope or offline lease version does not match the supported v1 format.
    #[error("unsupported protocol version: expected {expected}, got {actual}")]
    UnsupportedVersion {
        /// Expected version number.
        expected: u8,
        /// Version number present in the input.
        actual: u8,
    },

    /// `Base64URL` (unpadded) decoding failed.
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    /// A decoded fixed-length binary field had an unexpected byte length.
    #[error("invalid length for {field}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Name of the field whose length check failed.
        field: &'static str,
        /// Required byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },

    /// Key material failed cryptographic validation (e.g. invalid curve point,
    /// weak low-order Ed25519 key, non-contributory X25519 shared secret,
    /// or malformed key identifier).
    #[error("invalid cryptographic key: {0}")]
    InvalidKey(&'static str),

    /// Requested master key identifier is not present in the key ring.
    #[error("master key not found in key ring: {0}")]
    KeyNotFound(String),

    /// Attempted to insert a duplicate master key identifier into a key ring.
    #[error("duplicate master key identifier: {0}")]
    DuplicateKeyId(String),

    /// Master key ring contains no keys.
    #[error("master key ring is empty")]
    EmptyKeyRing,

    /// Client timestamp exceeded the allowed server clock skew window.
    #[error(
        "clock skew exceeded: client_ts={client_ts}, server_ts={server_ts}, max_skew_secs={max_skew_secs}"
    )]
    ClockSkew {
        /// Client-reported Unix timestamp in seconds.
        client_ts: i64,
        /// Server Unix timestamp in seconds.
        server_ts: i64,
        /// Maximum allowed absolute skew in seconds.
        max_skew_secs: i64,
    },

    /// Local wall clock moved backward beyond the allowed jitter relative to
    /// the persisted high-water timestamp.
    #[error(
        "clock rollback detected: now={now}, high_water={high_water}, max_jitter_secs={max_jitter_secs}"
    )]
    ClockRollback {
        /// Current local Unix timestamp in seconds.
        now: i64,
        /// Previously observed high-water Unix timestamp in seconds.
        high_water: i64,
        /// Maximum permitted backward jitter in seconds.
        max_jitter_secs: i64,
    },

    /// Response envelope nonce did not match the request session nonce.
    #[error("response nonce mismatch")]
    NonceMismatch,

    /// Ed25519 strict signature verification failed.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,

    /// AEAD authenticated encryption failed.
    #[error("authenticated encryption failed")]
    EncryptionFailed,

    /// AEAD authenticated decryption or tag verification failed.
    #[error("authenticated decryption failed")]
    DecryptionFailed,

    /// HKDF key expansion failed.
    #[error("key derivation failed")]
    KeyDerivationFailed,

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Input string did not conform to the expected wire/lease/vault framing.
    #[error("invalid format: {0}")]
    InvalidFormat(&'static str),

    /// Offline lease `app_id` did not match the expected application identifier.
    #[error("application id mismatch: expected {expected}, got {actual}")]
    AppIdMismatch {
        /// Expected application UUID.
        expected: Uuid,
        /// Application UUID encoded in the lease.
        actual: Uuid,
    },

    /// Offline lease `not_before` timestamp is still in the future.
    #[error("offline lease is not yet valid: now={now}, not_before={not_before}")]
    LeaseNotYetValid {
        /// Current Unix timestamp in seconds.
        now: i64,
        /// Lease activation Unix timestamp in seconds.
        not_before: i64,
    },

    /// Offline lease `expires_at` timestamp has passed.
    #[error("offline lease has expired: now={now}, expires_at={expires_at}")]
    LeaseExpired {
        /// Current Unix timestamp in seconds.
        now: i64,
        /// Lease expiration Unix timestamp in seconds.
        expires_at: i64,
    },

    /// Offline lease contains an invalid validity window (`expires_at < not_before`).
    #[error("invalid offline lease time window: not_before={not_before}, expires_at={expires_at}")]
    LeaseInvalidTimeWindow {
        /// Lease activation Unix timestamp in seconds.
        not_before: i64,
        /// Lease expiration Unix timestamp in seconds.
        expires_at: i64,
    },

    /// Hardware fingerprint matching score did not satisfy the configured policy.
    #[error("hardware fingerprint mismatch: score={score_pct}%, required={required_pct}%")]
    HwidMismatch {
        /// Achieved weighted match percentage (`0..=100`).
        score_pct: u8,
        /// Minimum required percentage (`1..=100`).
        required_pct: u8,
    },

    /// Hardware fingerprint factor set was empty.
    #[error("hardware fingerprint factor set must not be empty")]
    EmptyHwidFactors,

    /// Invalid fuzzy HWID match threshold (must be in `1..=100`).
    #[error("invalid HWID fuzzy threshold percentage: {0} (must be 1..=100)")]
    InvalidHwidThreshold(u8),

    /// Vault AAD context (`table`, `record_id`, `field`) failed validation.
    #[error("invalid vault context: {0}")]
    InvalidVaultContext(&'static str),
}
