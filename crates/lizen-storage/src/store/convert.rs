//! Conversions between `SeaORM` entity models and domain value objects.

use lizen_domain::{
    ActiveSession, AdminRole, AdminUser, Application, AuditActorType, AuditLog, BlacklistEntry,
    BlacklistTargetType, ConcurrencyPolicy, DeviceBinding, DeviceStatus, DomainError, DomainResult,
    Entitlement, EntitlementStatus, LicenseKey, LicenseKeyStatus, PlanTier, RecordStatus,
    RiskAction, RiskEvent, RiskRule, RiskRuleType, RiskThreshold, SessionState, Subject,
    SubjectStatus, SubjectType, Workspace,
};
use uuid::Uuid;

use crate::entities;

use super::decode_enum;

pub(crate) fn workspace_from_model(m: entities::workspaces::Model) -> DomainResult<Workspace> {
    Ok(Workspace {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid workspaces.id: {}", m.id)))?,
        slug: m.slug,
        name: m.name,
        plan_tier: decode_enum(&m.plan_tier, PlanTier::from_db_str, "workspaces.plan_tier")?,
        quota_json: m.quota_json,
        status: decode_enum(&m.status, RecordStatus::from_db_str, "workspaces.status")?,
        created_at_ms: m.created_at_ms,
    })
}

pub(crate) fn admin_from_model(m: entities::admin_users::Model) -> DomainResult<AdminUser> {
    Ok(AdminUser {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid admin_users.id: {}", m.id)))?,
        workspace_id: m
            .workspace_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid admin_users.workspace_id".to_owned()))?,
        email: m.email,
        password_hash: m.password_hash,
        role: decode_enum(&m.role, AdminRole::from_db_str, "admin_users.role")?,
        totp_secret_enc: m.totp_secret_enc,
        passkey_creds_json: m.passkey_creds_json,
        status: decode_enum(&m.status, RecordStatus::from_db_str, "admin_users.status")?,
        created_at_ms: m.created_at_ms,
    })
}

pub(crate) fn application_from_model(
    m: entities::applications::Model,
) -> DomainResult<Application> {
    let hwid_match_mode =
        lizen_domain::hwid_match_mode_from_db(&m.hwid_match_mode, m.hwid_fuzzy_threshold)
            .ok_or_else(|| {
                DomainError::Storage(format!(
                    "invalid applications.hwid_match_mode: {}",
                    m.hwid_match_mode
                ))
            })?;
    Ok(Application {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid applications.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid applications.workspace_id".to_owned()))?,
        name: m.name,
        slug: m.slug,
        status: decode_enum(&m.status, RecordStatus::from_db_str, "applications.status")?,
        auth_mode: lizen_domain::auth_mode_from_db(&m.auth_mode).ok_or_else(|| {
            DomainError::Storage(format!("invalid applications.auth_mode: {}", m.auth_mode))
        })?,
        heartbeat_mode: lizen_domain::transport_mode_from_db(&m.heartbeat_mode).ok_or_else(
            || {
                DomainError::Storage(format!(
                    "invalid applications.heartbeat_mode: {}",
                    m.heartbeat_mode
                ))
            },
        )?,
        heartbeat_interval_sec: m.heartbeat_interval_sec,
        hwid_match_mode,
        hwid_fuzzy_threshold: m.hwid_fuzzy_threshold,
        concurrency_policy: decode_enum(
            &m.concurrency_policy,
            ConcurrencyPolicy::from_db_str,
            "applications.concurrency_policy",
        )?,
        unbind_max_count: m.unbind_max_count,
        unbind_deduct_sec: m.unbind_deduct_sec,
        offline_lease_max_sec: m.offline_lease_max_sec,
        sign_pub_key: m.sign_pub_key,
        kex_pub_key: m.kex_pub_key,
        latest_version: m.latest_version,
        min_supported_version: m.min_supported_version,
        download_url: m.download_url,
        announcement_md: m.announcement_md,
        created_at_ms: m.created_at_ms,
        updated_at_ms: m.updated_at_ms,
    })
}

pub(crate) fn subject_from_model(m: entities::subjects::Model) -> DomainResult<Subject> {
    Ok(Subject {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid subjects.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid subjects.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid subjects.app_id".to_owned()))?,
        subject_type: decode_enum(
            &m.subject_type,
            SubjectType::from_db_str,
            "subjects.subject_type",
        )?,
        username: m.username,
        email: m.email,
        password_hash: m.password_hash,
        status: decode_enum(&m.status, SubjectStatus::from_db_str, "subjects.status")?,
        ban_reason: m.ban_reason,
        created_at_ms: m.created_at_ms,
        last_login_at_ms: m.last_login_at_ms,
    })
}

pub(crate) fn entitlement_from_model(
    m: entities::entitlements::Model,
) -> DomainResult<Entitlement> {
    Ok(Entitlement {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid entitlements.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid entitlements.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid entitlements.app_id".to_owned()))?,
        subject_id: Uuid::parse_str(&m.subject_id)
            .map_err(|_| DomainError::Storage("invalid entitlements.subject_id".to_owned()))?,
        plan_code: m.plan_code,
        kind: lizen_domain::entitlement_kind_from_db(&m.kind).ok_or_else(|| {
            DomainError::Storage(format!("invalid entitlements.kind: {}", m.kind))
        })?,
        expires_at_ms: m.expires_at_ms,
        remaining_uses: m.remaining_uses,
        max_devices: m.max_devices,
        max_concurrent: m.max_concurrent,
        unbind_used_count: m.unbind_used_count,
        status: decode_enum(
            &m.status,
            EntitlementStatus::from_db_str,
            "entitlements.status",
        )?,
        custom_meta_json: m.custom_meta_json,
        created_at_ms: m.created_at_ms,
        updated_at_ms: m.updated_at_ms,
    })
}

pub(crate) fn license_key_from_model(m: entities::license_keys::Model) -> DomainResult<LicenseKey> {
    Ok(LicenseKey {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid license_keys.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid license_keys.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid license_keys.app_id".to_owned()))?,
        key_hash: m.key_hash,
        key_prefix: m.key_prefix,
        batch_id: Uuid::parse_str(&m.batch_id)
            .map_err(|_| DomainError::Storage("invalid license_keys.batch_id".to_owned()))?,
        kind: lizen_domain::entitlement_kind_from_db(&m.kind).ok_or_else(|| {
            DomainError::Storage(format!("invalid license_keys.kind: {}", m.kind))
        })?,
        grant_duration_sec: m.grant_duration_sec,
        grant_uses: m.grant_uses,
        plan_code: m.plan_code,
        max_devices: m.max_devices,
        max_concurrent: m.max_concurrent,
        agent_id: m
            .agent_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid license_keys.agent_id".to_owned()))?,
        status: decode_enum(
            &m.status,
            LicenseKeyStatus::from_db_str,
            "license_keys.status",
        )?,
        redeemed_by_subject_id: m
            .redeemed_by_subject_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| {
                DomainError::Storage("invalid license_keys.redeemed_by_subject_id".to_owned())
            })?,
        redeemed_at_ms: m.redeemed_at_ms,
        created_at_ms: m.created_at_ms,
    })
}

pub(crate) fn device_binding_from_model(
    m: entities::device_bindings::Model,
) -> DomainResult<DeviceBinding> {
    let factor_hashes = serde_json::from_str(&m.factor_hashes_json)
        .map_err(|e| DomainError::Storage(format!("invalid device factor hashes JSON: {e}")))?;
    Ok(DeviceBinding {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid device_bindings.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid device_bindings.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid device_bindings.app_id".to_owned()))?,
        entitlement_id: Uuid::parse_str(&m.entitlement_id).map_err(|_| {
            DomainError::Storage("invalid device_bindings.entitlement_id".to_owned())
        })?,
        factor_hashes,
        device_label: m.device_label,
        status: decode_enum(
            &m.status,
            DeviceStatus::from_db_str,
            "device_bindings.status",
        )?,
        first_seen_at_ms: m.first_seen_at_ms,
        last_seen_at_ms: m.last_seen_at_ms,
        last_ip: m.last_ip,
    })
}

pub(crate) fn active_session_from_model(
    m: entities::active_sessions::Model,
) -> DomainResult<ActiveSession> {
    Ok(ActiveSession {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid active_sessions.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid active_sessions.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid active_sessions.app_id".to_owned()))?,
        entitlement_id: Uuid::parse_str(&m.entitlement_id).map_err(|_| {
            DomainError::Storage("invalid active_sessions.entitlement_id".to_owned())
        })?,
        device_id: Uuid::parse_str(&m.device_id)
            .map_err(|_| DomainError::Storage("invalid active_sessions.device_id".to_owned()))?,
        transport: lizen_domain::transport_mode_from_db(&m.transport).ok_or_else(|| {
            DomainError::Storage(format!(
                "invalid active_sessions.transport: {}",
                m.transport
            ))
        })?,
        token_hash: m.token_hash,
        rotation_seq: m.rotation_seq,
        client_ip: m.client_ip,
        client_version: m.client_version,
        region_code: m.region_code,
        state: decode_enum(&m.state, SessionState::from_db_str, "active_sessions.state")?,
        last_heartbeat_at_ms: m.last_heartbeat_at_ms,
        expires_at_ms: m.expires_at_ms,
    })
}

pub(crate) fn blacklist_from_model(
    m: entities::blacklist_entries::Model,
) -> DomainResult<BlacklistEntry> {
    Ok(BlacklistEntry {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid blacklist_entries.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id).map_err(|_| {
            DomainError::Storage("invalid blacklist_entries.workspace_id".to_owned())
        })?,
        app_id: m
            .app_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid blacklist_entries.app_id".to_owned()))?,
        target_type: decode_enum(
            &m.target_type,
            BlacklistTargetType::from_db_str,
            "blacklist_entries.target_type",
        )?,
        target_value: m.target_value,
        reason: m.reason,
        expires_at_ms: m.expires_at_ms,
        created_at_ms: m.created_at_ms,
    })
}

pub(crate) fn audit_log_from_model(m: entities::audit_logs::Model) -> DomainResult<AuditLog> {
    Ok(AuditLog {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid audit_logs.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid audit_logs.workspace_id".to_owned()))?,
        app_id: m
            .app_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid audit_logs.app_id".to_owned()))?,
        actor_type: decode_enum(
            &m.actor_type,
            AuditActorType::from_db_str,
            "audit_logs.actor_type",
        )?,
        actor_id: m.actor_id,
        event_type: m.event_type,
        ip: m.ip,
        region: m.region,
        detail_json: m.detail_json,
        created_at_ms: m.created_at_ms,
    })
}

pub(crate) fn risk_rule_from_model(m: entities::risk_rules::Model) -> DomainResult<RiskRule> {
    let rule_type = decode_enum(&m.rule_type, RiskRuleType::from_db, "risk_rules.rule_type")?;
    let threshold = RiskThreshold::from_json_str_for(rule_type, &m.threshold_json)?;
    Ok(RiskRule {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid risk_rules.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid risk_rules.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid risk_rules.app_id".to_owned()))?,
        name: m.name,
        rule_type,
        threshold,
        action: decode_enum(&m.action, RiskAction::from_db, "risk_rules.action")?,
        enabled: m.enabled,
        created_at_ms: m.created_at_ms,
        updated_at_ms: m.updated_at_ms,
    })
}

pub(crate) fn risk_event_from_model(m: entities::risk_events::Model) -> DomainResult<RiskEvent> {
    Ok(RiskEvent {
        id: Uuid::parse_str(&m.id)
            .map_err(|_| DomainError::Storage(format!("invalid risk_events.id: {}", m.id)))?,
        workspace_id: Uuid::parse_str(&m.workspace_id)
            .map_err(|_| DomainError::Storage("invalid risk_events.workspace_id".to_owned()))?,
        app_id: Uuid::parse_str(&m.app_id)
            .map_err(|_| DomainError::Storage("invalid risk_events.app_id".to_owned()))?,
        rule_id: m
            .rule_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid risk_events.rule_id".to_owned()))?,
        rule_type: decode_enum(&m.rule_type, RiskRuleType::from_db, "risk_events.rule_type")?,
        action_taken: decode_enum(
            &m.action_taken,
            RiskAction::from_db,
            "risk_events.action_taken",
        )?,
        subject_id: m
            .subject_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid risk_events.subject_id".to_owned()))?,
        entitlement_id: m
            .entitlement_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| DomainError::Storage("invalid risk_events.entitlement_id".to_owned()))?,
        client_ip: m.client_ip,
        region: m.region,
        summary: m.summary,
        evidence_json: m.evidence_json,
        created_at_ms: m.created_at_ms,
    })
}
