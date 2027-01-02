//! Framework-agnostic core business services and the Wire v1 gateway.
//!
//! Every service depends exclusively on the repository / `StateStore` port
//! traits from [`crate::ports`], so the domain layer stays free of `SeaORM`,
//! `sqlx`, `axum`, or any concrete database/runtime coupling.

pub mod auth;
pub mod licensing;
pub mod risk;
pub mod session;
pub mod wire_gateway;

use std::net::IpAddr;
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
pub use risk::{haversine_km, RiskService, EARTH_RADIUS_KM};
pub use session::{
    compare_semver, ClientAuthOutput, ConsumeUsageInput, HeartbeatInput, HeartbeatOutput,
    IssueOfflineLeaseInput, SessionService, VerifiedSessionContext,
};
pub use wire_gateway::{
    error_code, EvalFnOutput, GetVarsOutput, WireGateway, WsTicketOutput, WsTicketPort,
    WsTicketRequest,
};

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
    // CIDR entries are evaluated in-process for IPv4/IPv6 ranges.
    let cidr_entries = security
        .list_blacklist_entries(workspace_id, Some(app_id), true)
        .await?;
    for entry in cidr_entries {
        if entry.target_type == BlacklistTargetType::Cidr
            && entry
                .expires_at_ms
                .is_none_or(|expires_at_ms| expires_at_ms > now_ms)
            && ip_in_cidr(client_ip, &entry.target_value)
        {
            return Err(crate::error::DomainError::Blacklisted {
                target_type: entry.target_type,
            });
        }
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

fn ip_in_cidr(ip: &str, cidr: &str) -> bool {
    let Ok(address) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let Some((network, prefix)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (address, network.parse::<IpAddr>()) {
        (IpAddr::V4(address), Ok(IpAddr::V4(network))) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0_u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(address) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(address), Ok(IpAddr::V6(network))) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0_u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(address) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

/// Generates `num_bytes` of CSPRNG output encoded as unpadded `Base64URL`.
pub(crate) fn random_base64url(num_bytes: usize) -> String {
    use rand::Rng as _;

    let mut bytes = vec![0_u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    lizen_proto::encode_base64url(&bytes)
}
