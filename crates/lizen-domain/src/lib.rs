//! Core business rules, models, and repository/state abstractions for Lizen.
//!
//! This crate is deliberately free of database drivers and runtime IO: it owns
//! the domain value objects, enums, error type, and dyn-safe async port traits
//! that `lizen-storage` implements.

pub mod cloudfn;
pub mod codec;
pub mod enums;
pub mod error;
pub mod models;
pub mod ports;
pub mod risk;
pub mod services;
pub mod state;

pub use cloudfn::{
    valid_cloud_function_name, valid_cloud_kv_key, valid_remote_var_key,
    validate_cloud_function_code, validate_cloud_function_limits, CloudFnAuthContext,
    CloudFnExecOutput, CloudFnExecRequest, CloudFunction, CloudFunctionRevision, CloudKvEntry,
    CreateCloudFunction, RemoteVar, UpdateCloudFunction, UpsertRemoteVar, CLOUD_FN_MAX_LOG_LINES,
    CLOUD_FN_MAX_LOG_LINE_BYTES, CLOUD_FN_MAX_RESULT_BYTES, CLOUD_FUNCTION_CODE_MAX_BYTES,
    CLOUD_FUNCTION_MEMORY_DEFAULT_MB, CLOUD_FUNCTION_MEMORY_MAX_MB, CLOUD_FUNCTION_MEMORY_MIN_MB,
    CLOUD_FUNCTION_TIMEOUT_DEFAULT_MS, CLOUD_FUNCTION_TIMEOUT_MAX_MS,
    CLOUD_FUNCTION_TIMEOUT_MIN_MS, CLOUD_KV_MAX_KEYS, CLOUD_KV_MAX_KEY_CHARS,
    CLOUD_KV_MAX_OPS_PER_CALL, CLOUD_KV_MAX_TTL_SECS, CLOUD_KV_MAX_VALUE_BYTES,
    REMOTE_VAR_VALUE_MAX_BYTES,
};
pub use codec::{
    auth_mode_from_db, auth_mode_to_db, entitlement_kind_from_db, entitlement_kind_to_db,
    hwid_match_mode_from_db, hwid_match_mode_to_db, transport_mode_from_db, transport_mode_to_db,
};
pub use enums::{
    AdminRole, AuditActorType, BlacklistTargetType, ConcurrencyPolicy, DeviceStatus,
    EntitlementStatus, LicenseKeyStatus, PlanTier, RecordStatus, SessionState, SubjectStatus,
    SubjectType,
};
pub use error::{DomainError, DomainResult};
pub use models::{
    ActiveSession, AdminUser, Application, ApplicationPolicyUpdate, ApplyRebindRequest,
    ApplyRebindResult, AuditLog, AuditLogQuery, BlacklistEntry, DeviceBinding, Entitlement,
    LicenseKey, LicenseKeyQuery, NewActiveSession, NewAdminUser, NewApplication, NewBlacklistEntry,
    NewDeviceBinding, NewEntitlement, NewLicenseKey, NewSubject, RedeemLicenseKeyRequest,
    RedeemLicenseKeyResult, SessionTokenRotation, Subject, Workspace,
};
pub use ports::{
    AdminRepo, ApplicationRepo, CloudFnPort, CloudFnRepo, LicensingRepo, RiskRepo, SecurityRepo,
    SessionRepo, StateStore, WorkspaceRepo,
};
pub use risk::{
    CreateRiskRule, GeoIpPort, GeoLocation, NewRiskEvent, NoopGeoIp, RiskAction, RiskEvent,
    RiskEventQuery, RiskRule, RiskRuleType, RiskThreshold, StaticGeoIp, UpdateRiskRule,
    DEFAULT_RISK_EVENT_LIMIT, RISK_RULES_MAX_PER_APP,
};
pub use services::{
    compare_semver, error_code, haversine_km, ActivateKeyInput, AdminAuthService, AdminLoginStep,
    BootstrapAdminInput, ClientAuthOutput, ConsumeUsageInput, HeartbeatInput, HeartbeatOutput,
    IssueOfflineLeaseInput, LicensingService, LoginAccountInput, MintKeyBatchInput,
    MintKeyBatchOutput, PasswordHasher, RechargeKeyInput, RegisterAccountInput, RiskService,
    SessionService, TotpService, VerifiedSessionContext, WireGateway, WsTicketOutput, WsTicketPort,
    WsTicketRequest, EARTH_RADIUS_KM,
};
pub use state::{OnlineSessionSnapshot, RateLimitDecision, SessionPushEvent};

// Protocol enums & hardware-factor types are reused verbatim from `lizen-proto`.
pub use lizen_proto::{
    AuthMode, EntitlementKind, HeartbeatCommand, HwidFactors, HwidMatchMode, TransportMode,
};

/// Wire protocol version supported by the domain layer.
pub const SUPPORTED_PROTOCOL_VERSION: u8 = lizen_proto::PROTOCOL_VERSION;

/// Returns the current UTC Unix timestamp in milliseconds.
///
/// All persisted timestamps in Lizen use UTC milliseconds (`BIGINT`) so that
/// `SQLite`, `PostgreSQL`, and `MySQL` behave identically and the `MySQL`
/// `TIMESTAMP` 2038 limit is avoided.
#[must_use]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::SUPPORTED_PROTOCOL_VERSION;

    #[test]
    fn supports_proto_v1() {
        assert_eq!(SUPPORTED_PROTOCOL_VERSION, 1);
    }
}
