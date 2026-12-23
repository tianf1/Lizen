//! Cross-platform client SDK core for Lizen.
//!
//! Built as `rlib`, `staticlib`, and `cdylib` so thin C/C++, C#/.NET, Python,
//! and EPL wrappers can consume the same audited cryptographic implementation.
//!
//! The crate denies unsafe code globally; every implementation module except
//! `ffi.rs` additionally forbids it at module level. Only the documented C ABI
//! boundary may use `unsafe`.

#![deny(unsafe_code)]

pub mod client;
pub mod config;
pub mod error;
pub mod ffi;
mod hwid;
mod push;
mod transport;

pub use client::{LizenClient, OfflineLeaseVerification};
pub use config::{parse_spki_pin, SdkConfig, DEFAULT_CLIENT_VERSION, DEFAULT_TIMEOUT_MS};
pub use error::SdkError;
pub use hwid::{collect_hwid_factors, CUSTOM_FACTOR_PREFIX, FACTOR_FALLBACK_HOST};
pub use push::{verify_push_frame, PushFrame};

/// Returns the Lizen wire protocol version supported by this SDK core.
pub const fn protocol_version() -> u8 {
    lizen_proto::PROTOCOL_VERSION
}

#[cfg(test)]
mod tests {
    use super::protocol_version;

    #[test]
    fn sdk_uses_proto_v1() {
        assert_eq!(protocol_version(), 1);
    }
}
