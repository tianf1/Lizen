//! Ephemeral state-layer value objects exchanged through the `StateStore` port.

use lizen_proto::{HeartbeatCommand, TransportMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Decision returned by a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitDecision {
    /// Whether the request is allowed to proceed.
    pub allowed: bool,
    /// Remaining quota in the current window after this request.
    pub remaining: u64,
    /// Milliseconds until the current window resets.
    pub reset_after_ms: u64,
}

impl RateLimitDecision {
    /// Builds an allow decision.
    #[must_use]
    pub const fn allow(remaining: u64, reset_after_ms: u64) -> Self {
        Self {
            allowed: true,
            remaining,
            reset_after_ms,
        }
    }

    /// Builds a deny decision (no quota remains).
    #[must_use]
    pub const fn deny(reset_after_ms: u64) -> Self {
        Self {
            allowed: false,
            remaining: 0,
            reset_after_ms,
        }
    }
}

/// Snapshot of an online session cached in the `StateStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineSessionSnapshot {
    /// Owning application.
    pub app_id: Uuid,
    /// Session identifier.
    pub session_id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning entitlement.
    pub entitlement_id: Uuid,
    /// Bound device.
    pub device_id: Uuid,
    /// Transport carrying this session.
    pub transport: TransportMode,
    /// Observed client `IP`.
    pub client_ip: Option<String>,
    /// Reported client version.
    pub client_version: Option<String>,
    /// Last heartbeat timestamp (UTC milliseconds).
    pub last_heartbeat_at_ms: i64,
    /// Session expiry timestamp (UTC milliseconds).
    pub expires_at_ms: i64,
}

impl OnlineSessionSnapshot {
    /// Creates a snapshot for an HTTP-heartbeat session with no client metadata.
    #[must_use]
    pub fn new(
        app_id: Uuid,
        session_id: Uuid,
        workspace_id: Uuid,
        entitlement_id: Uuid,
        device_id: Uuid,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            app_id,
            session_id,
            workspace_id,
            entitlement_id,
            device_id,
            transport: TransportMode::HttpHeartbeat,
            client_ip: None,
            client_version: None,
            last_heartbeat_at_ms: 0,
            expires_at_ms,
        }
    }
}

/// Real-time control event pushed to clients connected to one application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPushEvent {
    /// Application channel this event belongs to.
    pub app_id: Uuid,
    /// Target session, if the event addresses a specific one.
    pub session_id: Option<Uuid>,
    /// Control command (`kick`, `announcement`, ...).
    pub command: HeartbeatCommand,
    /// Optional human-readable message (announcements, kick reason).
    pub message: Option<String>,
    /// Event timestamp (UTC milliseconds).
    pub issued_at_ms: i64,
}

impl SessionPushEvent {
    /// Builds a `Kick` event for one session.
    #[must_use]
    pub fn kick(app_id: Uuid, session_id: Uuid, issued_at_ms: i64) -> Self {
        Self {
            app_id,
            session_id: Some(session_id),
            command: HeartbeatCommand::Kick,
            message: None,
            issued_at_ms,
        }
    }

    /// Builds an `Announcement` event for every session of an application.
    #[must_use]
    pub fn announcement(app_id: Uuid, message: impl Into<String>, issued_at_ms: i64) -> Self {
        Self {
            app_id,
            session_id: None,
            command: HeartbeatCommand::Announcement,
            message: Some(message.into()),
            issued_at_ms,
        }
    }
}
