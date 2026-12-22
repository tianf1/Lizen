//! Framework-agnostic core business services and the Wire v1 gateway.
//!
//! Every service depends exclusively on the repository / `StateStore` port
//! traits from [`crate::ports`], so the domain layer stays free of `SeaORM`,
//! `sqlx`, `axum`, or any concrete database/runtime coupling.

pub mod auth;
pub mod licensing;
pub mod session;
pub mod wire_gateway;

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::enums::{AuditActorType, BlacklistTargetType};
use crate::error::DomainResult;
use crate::models::AuditLog;
use crate::ports::SecurityRepo;
use crate::HwidFactors;

pub use auth::{
    AdminAuthService, AdminLoginStep, BootstrapAdminInput, PasswordHasher, TotpService,
};
pub use licensing::{
    ActivateKeyInput, LicensingService, LoginAccountInput, MintKeyBatchInput, MintKeyBatchOutput,
    RechargeKeyInput, RegisterAccountInput,
};
pub use session::{
    compare_semver, ClientAuthOutput, ConsumeUsageInput, HeartbeatInput, HeartbeatOutput,
    IssueOfflineLeaseInput, SessionService,
};
pub use wire_gateway::{error_code, WireGateway};

/// Appends an audit entry (no-op detail becomes `null` JSON).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_audit(
    security: &Arc<dyn SecurityRepo>,
    workspace_id: Uuid,
    app_id: Option<Uuid>,
    actor_type: AuditActorType,
    actor_id: Option<String>,
    event_type: &str,
    ip: Option<&str>,
    detail: Option<Value>,
) -> DomainResult<()> {
    let mut entry = AuditLog::new(workspace_id, app_id, actor_type, actor_id, event_type);
    entry.ip = ip.map(str::to_owned);
    entry.detail_json = detail.map(|value| value.to_string());
    security.append_audit_log(&entry).await?;
    Ok(())
}

/// Rejects the request when the IP or any submitted HWID factor digest matches
/// a non-expired blacklist entry scoped to the application or workspace-global.
pub(crate) async fn check_ip_and_hwid_blacklist(
    security: &Arc<dyn SecurityRepo>,
    workspace_id: Uuid,
    app_id: Uuid,
    client_ip: &str,
    hwid_factors: Option<&HwidFactors>,
    now_ms: i64,
) -> DomainResult<()> {
    if let Some(entry) = security
        .find_blacklist_match(
            workspace_id,
            Some(app_id),
            BlacklistTargetType::Ip,
            client_ip,
            now_ms,
        )
        .await?
    {
        return Err(crate::error::DomainError::Blacklisted {
            target_type: entry.target_type,
        });
    }
    if let Some(factors) = hwid_factors {
        for digest in factors.values() {
            if let Some(entry) = security
                .find_blacklist_match(
                    workspace_id,
                    Some(app_id),
                    BlacklistTargetType::HwidFactor,
                    digest,
                    now_ms,
                )
                .await?
            {
                return Err(crate::error::DomainError::Blacklisted {
                    target_type: entry.target_type,
                });
            }
        }
    }
    Ok(())
}

/// Generates `num_bytes` of CSPRNG output encoded as unpadded `Base64URL`.
pub(crate) fn random_base64url(num_bytes: usize) -> String {
    use rand::Rng as _;

    let mut bytes = vec![0_u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    lizen_proto::encode_base64url(&bytes)
}
