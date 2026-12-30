//! Isolated `QuickJS` cloud function execution engine with byte-level memory,
//! stack, CPU timeout, and bounded worker-pool limits.

mod allocator;
pub mod config;
mod engine;
mod sandbox;

pub use config::CloudFnEngineConfig;
pub use engine::QuickJsCloudFnEngine;

pub(crate) use engine::HostContext;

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
