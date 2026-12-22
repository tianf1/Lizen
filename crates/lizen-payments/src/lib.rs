//! Unified payment provider abstractions and gateway implementations.

/// Protocol version inherited from the domain boundary.
pub const PAYMENTS_PROTOCOL_VERSION: u8 = lizen_domain::SUPPORTED_PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::PAYMENTS_PROTOCOL_VERSION;

    #[test]
    fn links_against_domain() {
        assert_eq!(PAYMENTS_PROTOCOL_VERSION, 1);
    }
}
