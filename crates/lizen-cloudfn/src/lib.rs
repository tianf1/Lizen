//! Isolated `QuickJS` cloud function execution engine with memory and CPU limits.

/// Protocol version inherited from the domain boundary.
pub const CLOUDFN_PROTOCOL_VERSION: u8 = lizen_domain::SUPPORTED_PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::CLOUDFN_PROTOCOL_VERSION;

    #[test]
    fn links_against_domain() {
        assert_eq!(CLOUDFN_PROTOCOL_VERSION, 1);
    }
}
