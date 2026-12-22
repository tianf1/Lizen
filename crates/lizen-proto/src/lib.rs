#![forbid(unsafe_code)]

//! Lizen Wire Protocol v1, modern AEAD cryptography, multi-factor HWID
//! matching, Ed25519 offline leases, and static vault envelope encryption.
//!
//! This crate is strictly zero-IO and free of any async runtime so that both
//! `lizen-server` and `lizen-sdk-core` share byte-identical protocol
//! implementations.

pub mod error;
pub mod hwid;
pub mod keys;
pub mod lease;
pub mod vault;
pub mod wire;

pub use error::{ProtoError, ProtoResult};
pub use hwid::{
    build_hwid_factors, compute_factor_digest, match_hwid, normalize_factor_value, HwidFactors,
    HwidMatchMode, HwidMatchResult, HwidWeights, DEFAULT_FUZZY_THRESHOLD_PCT,
    DEFAULT_WEIGHT_BOARD_UUID, DEFAULT_WEIGHT_CPU_SIG, DEFAULT_WEIGHT_CUSTOM,
    DEFAULT_WEIGHT_DISK_SERIAL, DEFAULT_WEIGHT_OS_MACHINE_ID, FACTOR_BOARD_UUID, FACTOR_CPU_SIG,
    FACTOR_DISK_SERIAL, FACTOR_OS_MACHINE_ID,
};
pub use keys::{
    ct_eq_bytes, ct_eq_str, decode_base64url, decode_base64url_array,
    decode_base64url_secret_array, encode_base64url, hash_license_key, hash_token, AppKexKeypair,
    AppKexPublicKey, AppSignKeypair, AppSignPublicKey, MasterKey, MasterKeyRing, ED25519_KEY_LEN,
    ED25519_SIG_LEN, MASTER_KEY_LEN, X25519_KEY_LEN,
};
pub use lease::{
    issue_offline_lease, verify_offline_lease, verify_offline_lease_with_weights,
    OfflineLeasePayload, VerifiedOfflineLease, OFFLINE_LEASE_PREFIX, OFFLINE_LEASE_SIG_DOMAIN,
    OFFLINE_LEASE_VERSION,
};
pub use vault::{
    inspect_key_id, open as vault_open, open_with_key as vault_open_with_key,
    reencrypt as vault_reencrypt, reencrypt_with_rng as vault_reencrypt_with_rng,
    seal as vault_seal, seal_with_key as vault_seal_with_key,
    seal_with_key_and_rng as vault_seal_with_key_and_rng, seal_with_rng as vault_seal_with_rng,
    VaultContext, VAULT_NONCE_LEN, VAULT_VERSION_PREFIX,
};
pub use wire::{
    open_request, open_request_with_skew, seal_json_request, seal_json_response, seal_request,
    seal_request_with_rng, seal_response, seal_response_parts, seal_response_parts_with_rng,
    seal_response_with_rng, validate_timestamp, AuthMode, ClientRequestSession, EntitlementKind,
    HeartbeatCommand, OpenedRequest, RequestEnvelope, ResponseEnvelope, RpcRequest, RpcResponse,
    TransportMode, MAX_CLOCK_SKEW_SECS, NONCE_LEN, PROTOCOL_VERSION,
};
