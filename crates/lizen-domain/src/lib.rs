//! Core business rules, models, and repository/state abstractions for Lizen.

/// Wire protocol version supported by the domain layer.
pub const SUPPORTED_PROTOCOL_VERSION: u8 = lizen_proto::PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::SUPPORTED_PROTOCOL_VERSION;

    #[test]
    fn supports_proto_v1() {
        assert_eq!(SUPPORTED_PROTOCOL_VERSION, 1);
    }
}
