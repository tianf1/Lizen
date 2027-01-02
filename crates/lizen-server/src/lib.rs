//! Lizen single-binary server library: configuration, Axum router assembly,
//! Admin REST API, Wire v1 HTTP/WS gateway, and CLI.

pub mod admin;
pub mod admin_cloudfn;
pub mod admin_risk;
pub mod auth;
pub mod cli;
pub mod config;
pub mod error;
pub mod extract;
pub mod geoip;
pub mod state;
pub mod static_ui;
pub mod wire;

pub use config::{ServerConfig, ServerMode};
pub use state::{build_router, AppState};

/// Returns the current UTC Unix timestamp in seconds.
#[must_use]
pub fn unix_secs() -> i64 {
    lizen_domain::now_ms().div_euclid(1_000)
}
