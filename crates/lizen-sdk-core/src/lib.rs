//! Cross-platform client SDK core for Lizen.
//!
//! Built as `rlib`, `staticlib`, and `cdylib` so thin C/C++, C#/.NET, Python,
//! and EPL wrappers can consume the same audited cryptographic implementation.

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
