//! Multi-factor HWID binding/rebind, concurrency control, heartbeat rotation,
//! usage consumption, and offline lease services.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use lizen_proto::{
    ct_eq_str, hash_token, issue_offline_lease, match_hwid, verify_offline_lease, HwidWeights,
    OfflineLeasePayload, OFFLINE_LEASE_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::enums::{
    AuditActorType, BlacklistTargetType, ConcurrencyPolicy, RecordStatus, SessionState,
    SubjectStatus,
};
use crate::error::{DomainError, DomainResult};
use crate::models::{
    ActiveSession, Application, ApplyRebindRequest, DeviceBinding, Entitlement, NewActiveSession,
    NewDeviceBinding, Subject,
};
use crate::ports::{ApplicationRepo, LicensingRepo, SecurityRepo, SessionRepo, StateStore};
use crate::risk::{GeoIpPort, NoopGeoIp};
use crate::services::risk::RiskService;
use crate::services::{check_ip_and_hwid_blacklist, random_base64url, record_audit};
use crate::state::OnlineSessionSnapshot as StateSnapshot;
use crate::state::{OnlineSessionSnapshot, SessionPushEvent};
use crate::HwidFactors;

/// Result of a successful client authentication (key activation, account
/// login, or relogin). The plaintext `session_token` is returned exactly once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAuthOutput {
    /// Newly created session id.
    pub session_id: Uuid,
    /// Plaintext rotating session token (never persisted in plaintext).
    pub session_token: String,
    /// Initial rotation sequence (`0`).
    pub rotation_seq: i32,
    /// Owning subject.
    pub subject_id: Uuid,
    /// Owning entitlement.
    pub entitlement_id: Uuid,
    /// Entitlement snapshot after any rebind deduction.
    pub entitlement: Entitlement,
    /// Device binding used by this session.
    pub device_id: Uuid,
    /// Heartbeat interval advertised to the client (seconds).
    pub heartbeat_interval_sec: i32,
    /// Optional short-lived offline grace lease (`LIZEN-LEASE-V1...`).
    pub offline_lease: Option<String>,
    /// Initial control commands.
    pub commands: Vec<lizen_proto::HeartbeatCommand>,
}

impl std::fmt::Debug for ClientAuthOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuthOutput")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("rotation_seq", &self.rotation_seq)
            .field("subject_id", &self.subject_id)
            .field("entitlement_id", &self.entitlement_id)
            .field("entitlement", &self.entitlement)
            .field("device_id", &self.device_id)
            .field("heartbeat_interval_sec", &self.heartbeat_interval_sec)
            .field(
                "offline_lease",
                &self.offline_lease.as_ref().map(|_| "[ISSUED]"),
            )
            .field("commands", &self.commands)
            .finish()
    }
}

/// Result of verifying an active session together with its entitlement and
/// subject. Shared by `WireGateway`'s `get_vars` and `eval_fn` operations so
/// both enforce identical authentication semantics.
#[derive(Debug, Clone)]
pub struct VerifiedSessionContext {
    /// Online, unexpired session with a constant-time-matched token hash.
    pub session: ActiveSession,
    /// Active, unexpired entitlement with remaining usage quota (if metered).
    pub entitlement: Entitlement,
    /// Active subject owning the entitlement.
    pub subject: Subject,
}

/// Parameters shared by the key-activation and account-login pipelines.
#[derive(Debug, Clone)]
pub(crate) struct SessionIssueParams {
    pub hwid_factors: HwidFactors,
    pub client_ip: String,
    pub client_version: String,
    pub allow_rebind: bool,
    pub request_offline_lease: bool,
    pub device_label: Option<String>,
    pub now_ms: i64,
}

/// Input for heartbeat token rotation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatInput {
    /// Workspace id (resolved by the gateway from the envelope `app_id`).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Session id.
    pub session_id: Uuid,
    /// Current plaintext session token.
    pub session_token: String,
    /// Expected rotation sequence.
    pub rotation_seq: i32,
    /// Observed client IP.
    #[serde(default)]
    pub client_ip: String,
    /// Reported client version.
    #[serde(default)]
    pub client_version: String,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for HeartbeatInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeartbeatInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("rotation_seq", &self.rotation_seq)
            .field("client_ip", &self.client_ip)
            .field("client_version", &self.client_version)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Output of a successful heartbeat.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatOutput {
    /// Session id.
    pub session_id: Uuid,
    /// Rotated plaintext session token.
    pub session_token: String,
    /// New rotation sequence (`old + 1`).
    pub rotation_seq: i32,
    /// Control commands for the client.
    pub commands: Vec<lizen_proto::HeartbeatCommand>,
    /// Minimum supported client version configured on the application.
    pub min_supported_version: Option<String>,
    /// Latest published version.
    pub latest_version: Option<String>,
    /// Operator announcement markdown, if configured.
    pub announcement_md: Option<String>,
    /// New session expiry timestamp (UTC milliseconds).
    pub expires_at_ms: i64,
    /// Authoritative server timestamp (Unix seconds).
    pub server_ts_secs: i64,
}

impl std::fmt::Debug for HeartbeatOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeartbeatOutput")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("rotation_seq", &self.rotation_seq)
            .field("commands", &self.commands)
            .field("min_supported_version", &self.min_supported_version)
            .field("latest_version", &self.latest_version)
            .field("announcement_md", &self.announcement_md)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("server_ts_secs", &self.server_ts_secs)
            .finish()
    }
}

/// Input for atomic usage-quota consumption.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumeUsageInput {
    /// Workspace id (resolved by the gateway).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Active session id.
    pub session_id: Uuid,
    /// Current plaintext session token.
    pub session_token: String,
    /// Number of uses to consume (must be positive).
    pub amount: i64,
    /// Optional client idempotency key; retries with the same key return the
    /// first successful result without deducting again.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for ConsumeUsageInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumeUsageInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("amount", &self.amount)
            .field("request_id", &self.request_id)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Input for administrative offline lease issuance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IssueOfflineLeaseInput {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Target application.
    pub app_id: Uuid,
    /// Entitlement to encode into the signed lease.
    pub entitlement_id: Uuid,
    /// Bound hardware factor hashes for offline verification.
    pub hwid_factors: HwidFactors,
    /// Optional requested validity in seconds (capped by application and
    /// entitlement limits).
    pub duration_sec: Option<i64>,
    /// Explicitly allow a perpetual lease (requires a `Permanent` entitlement).
    #[serde(default)]
    pub allow_perpetual: bool,
    /// Optional feature flags embedded in the lease.
    #[serde(default)]
    pub features: Vec<String>,
    /// Optional custom metadata embedded in the lease.
    #[serde(default)]
    pub custom_meta: BTreeMap<String, serde_json::Value>,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

/// Compares two semantic version strings (e.g. `v1.2.3`, `1.2`, `2.0.0-beta`).
///
/// Numeric `major.minor.patch` components are compared; missing components are
/// treated as `0`; pre-release/build suffixes are ignored. A leading `v`/`V`
/// and any `prefix/` (e.g. `lizen-sdk-rust/0.1.0`) are tolerated. Unparseable
/// malformed client-side versions compare as [`Ordering::Less`].
#[must_use]
pub fn compare_semver(left: &str, right: &str) -> Ordering {
    match (parse_semver(left), parse_semver(right)) {
        (Some(a), Some(b)) => a.cmp(&b),
        // Fail closed: an empty or malformed client version is treated as
        // older than any valid minimum so UpdateRequired is still issued.
        (None, Some(_)) => Ordering::Less,
        _ => Ordering::Equal,
    }
}

fn parse_semver(raw: &str) -> Option<[u64; 3]> {
    let trimmed = raw.trim();
    let after_slash = trimmed
        .rsplit_once('/')
        .map_or(trimmed, |(_, version)| version);
    let without_prefix = after_slash
        .strip_prefix('v')
        .or_else(|| after_slash.strip_prefix('V'))
        .unwrap_or(after_slash);
    let core = without_prefix
        .split(['-', '+'])
        .next()
        .unwrap_or(without_prefix);
    if core.is_empty() {
        return None;
    }
    let mut parts = [0_u64; 3];
    let mut count = 0_usize;
    for segment in core.split('.') {
        if count >= parts.len() {
            break;
        }
        if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        parts[count] = segment.parse().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some(parts)
}

fn subject_label(subject: &Subject) -> String {
    if let Some(username) = subject.username.as_deref() {
        return username.to_owned();
    }
    if let Some(email) = subject.email.as_deref() {
        return email.to_owned();
    }
    format!("anonymous:{}", subject.id)
}

#[derive(Debug, Default)]
struct EntitlementLockRegistry {
    locks: std::sync::Mutex<HashMap<Uuid, std::sync::Weak<tokio::sync::Mutex<()>>>>,
}

impl EntitlementLockRegistry {
    fn lock_for(&self, entitlement_id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = locks
            .get(&entitlement_id)
            .and_then(std::sync::Weak::upgrade)
        {
            return existing;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(entitlement_id, Arc::downgrade(&lock));
        lock
    }
}

#[derive(Debug, Clone)]
struct CachedConsumption {
    entitlement: Entitlement,
    stored_at_ms: i64,
}

/// Session / device lifecycle service.
#[derive(Clone)]
pub struct SessionService {
    applications: Arc<dyn ApplicationRepo>,
    licensing: Arc<dyn LicensingRepo>,
    sessions: Arc<dyn SessionRepo>,
    security: Arc<dyn SecurityRepo>,
    state: Arc<dyn StateStore>,
    geoip: Arc<dyn GeoIpPort>,
    risk: Option<Arc<RiskService>>,
    entitlement_locks: Arc<EntitlementLockRegistry>,
    consumed_requests: Arc<std::sync::Mutex<HashMap<String, CachedConsumption>>>,
}

impl std::fmt::Debug for SessionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionService").finish_non_exhaustive()
    }
}

impl SessionService {
    /// Creates a session service from port-trait objects.
    #[must_use]
    pub fn new(
        applications: Arc<dyn ApplicationRepo>,
        licensing: Arc<dyn LicensingRepo>,
        sessions: Arc<dyn SessionRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
    ) -> Self {
        Self {
            applications,
            licensing,
            sessions,
            security,
            state,
            geoip: Arc::new(NoopGeoIp),
            risk: None,
            entitlement_locks: Arc::new(EntitlementLockRegistry::default()),
            consumed_requests: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Injects the offline `GeoIP` resolver used to populate
    /// `active_sessions.region_code`.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<dyn GeoIpPort>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Injects the shared rule risk engine evaluated after authenticated
    /// session issuance and successful heartbeat rotation.
    #[must_use]
    pub fn with_risk(mut self, risk: Arc<RiskService>) -> Self {
        self.risk = Some(risk);
        self
    }

    /// Verifies an active session credential and returns the session,
    /// entitlement, and subject snapshots.
    ///
    /// Enforces: active application, IP blacklist, online/unexpired session,
    /// constant-time `token_hash` match, active/unexpired entitlement with
    /// remaining usage quota for metered cards, and active subject.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_active_session_context(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        session_token: &str,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<VerifiedSessionContext> {
        let app = self
            .applications
            .find_application(workspace_id, app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        if app.status != RecordStatus::Active {
            return Err(DomainError::InvalidInput(
                "application is not active".to_owned(),
            ));
        }
        check_ip_and_hwid_blacklist(
            &self.security,
            workspace_id,
            app.id,
            client_ip,
            None,
            now_ms,
        )
        .await?;
        let session = self
            .sessions
            .get_active_session(workspace_id, app.id, session_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        if session.state != SessionState::Online || session.expires_at_ms <= now_ms {
            return Err(DomainError::SessionRotationConflict);
        }
        let presented_hash = hash_token(session_token);
        if !ct_eq_str(&presented_hash, &session.token_hash) {
            return Err(DomainError::SessionRotationConflict);
        }
        let entitlement = self
            .licensing
            .get_entitlement(workspace_id, app.id, session.entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        if entitlement.status != crate::EntitlementStatus::Active {
            return Err(DomainError::EntitlementInactive {
                status: entitlement.status,
            });
        }
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            if expires_at_ms <= now_ms {
                return Err(DomainError::EntitlementExpired);
            }
        }
        if entitlement.kind == crate::EntitlementKind::UsageCount && entitlement.remaining_uses <= 0
        {
            return Err(DomainError::InsufficientUsageQuota {
                remaining: entitlement.remaining_uses,
                requested: 1,
            });
        }
        // Defense in depth: a session whose device was unbound must never keep
        // invoking privileged cloud-function APIs, even if state drifted.
        let active_devices = self
            .sessions
            .list_active_devices(workspace_id, app.id, entitlement.id)
            .await?;
        if !active_devices
            .iter()
            .any(|device| device.id == session.device_id)
        {
            return Err(DomainError::SessionRotationConflict);
        }
        let subject = self
            .licensing
            .get_subject(workspace_id, app.id, entitlement.subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }
        Ok(VerifiedSessionContext {
            session,
            entitlement,
            subject,
        })
    }

    /// Unified HWID bind/rebind + concurrency control + session issuance
    /// pipeline shared by license-key activation and account login.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn issue_session(
        &self,
        app: &Application,
        subject: &Subject,
        entitlement: &Entitlement,
        params: SessionIssueParams,
    ) -> DomainResult<ClientAuthOutput> {
        let workspace_id = app.workspace_id;
        let now_ms = params.now_ms;
        // Serialize issuance per entitlement inside this process so device-limit
        // and concurrency checks are atomic with respect to each other.
        let entitlement_id = entitlement.id;
        let entitlement_lock = self.entitlement_locks.lock_for(entitlement_id);
        let _entitlement_guard = entitlement_lock.lock().await;
        // Re-read the entitlement after acquiring the per-entitlement lock so
        // concurrent rebind deductions or status changes are never evaluated
        // against a stale pre-lock snapshot.
        let mut entitlement = self
            .licensing
            .get_entitlement(workspace_id, app.id, entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;

        check_ip_and_hwid_blacklist(
            &self.security,
            workspace_id,
            app.id,
            &params.client_ip,
            Some(&params.hwid_factors),
            now_ms,
        )
        .await?;
        if let Some(entry) = self
            .security
            .find_blacklist_match(
                workspace_id,
                Some(app.id),
                BlacklistTargetType::Subject,
                &subject.id.to_string(),
                now_ms,
            )
            .await?
        {
            return Err(DomainError::Blacklisted {
                target_type: entry.target_type,
            });
        }
        if params.hwid_factors.is_empty() {
            return Err(DomainError::InvalidInput(
                "hwid_factors must not be empty".to_owned(),
            ));
        }
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }
        if entitlement.status != crate::EntitlementStatus::Active {
            return Err(DomainError::EntitlementInactive {
                status: entitlement.status,
            });
        }
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            if expires_at_ms <= now_ms {
                return Err(DomainError::EntitlementExpired);
            }
        }
        if entitlement.kind == crate::EntitlementKind::UsageCount && entitlement.remaining_uses <= 0
        {
            return Err(DomainError::InsufficientUsageQuota {
                remaining: entitlement.remaining_uses,
                requested: 1,
            });
        }

        // ---- Device matching / binding / rebind ----
        let active_devices = self
            .sessions
            .list_active_devices(workspace_id, app.id, entitlement.id)
            .await?;
        let weights = HwidWeights::default();
        let mut best_match: Option<(DeviceBinding, lizen_proto::HwidMatchResult)> = None;
        for device in &active_devices {
            let result = match_hwid(
                &device.factor_hashes,
                &params.hwid_factors,
                app.hwid_match_mode,
                &weights,
            );
            if result.matched {
                let replace = best_match
                    .as_ref()
                    .is_none_or(|(_, previous)| result.score_pct > previous.score_pct);
                if replace {
                    best_match = Some((device.clone(), result));
                }
            }
        }

        // Read-only device-eligibility rejects first (no writes happened yet),
        // so DeviceLimitReached / RebindLimitExceeded / EntitlementExpired are
        // reported before a concurrency rejection.
        let at_device_limit =
            i32::try_from(active_devices.len()).unwrap_or(i32::MAX) >= entitlement.max_devices;
        if best_match.is_none() && at_device_limit {
            if !params.allow_rebind {
                return Err(DomainError::DeviceLimitReached {
                    max_devices: entitlement.max_devices,
                });
            }
            if active_devices.is_empty() {
                return Err(DomainError::DeviceLimitReached {
                    max_devices: entitlement.max_devices,
                });
            }
            if entitlement.unbind_used_count >= app.unbind_max_count {
                return Err(DomainError::RebindLimitExceeded {
                    max_unbinds: app.unbind_max_count,
                });
            }
            if matches!(
                entitlement.kind,
                crate::EntitlementKind::Duration | crate::EntitlementKind::Subscription
            ) {
                if let Some(expires_at_ms) = entitlement.expires_at_ms {
                    let deduct_ms =
                        app.unbind_deduct_sec
                            .max(0)
                            .checked_mul(1_000)
                            .ok_or_else(|| {
                                DomainError::InvalidInput(
                                    "unbind_deduct_sec overflows milliseconds".to_owned(),
                                )
                            })?;
                    if app.unbind_deduct_sec < 0
                        || expires_at_ms.saturating_sub(deduct_ms) <= now_ms
                    {
                        return Err(if app.unbind_deduct_sec < 0 {
                            DomainError::InvalidInput(
                                "unbind_deduct_sec must not be negative".to_owned(),
                            )
                        } else {
                            DomainError::EntitlementExpired
                        });
                    }
                }
            }
        }

        // Read-only concurrency pre-check BEFORE any device write so a
        // RejectNew rejection (or a zero limit) never consumes rebind quota,
        // deducts time, or unbinds an existing device.
        let max_concurrent = entitlement.max_concurrent.max(0);
        let max_concurrent_usize = usize::try_from(max_concurrent).unwrap_or(usize::MAX);
        let online_snapshot = self
            .sessions
            .list_active_sessions_by_entitlement(workspace_id, app.id, entitlement.id)
            .await?;
        // A rebind will kick sessions bound to the device being unbound, so
        // those sessions do not count against the concurrency limit.
        let unbound_device_id = if best_match.is_none() && at_device_limit {
            active_devices.first().map(|device| device.id)
        } else {
            None
        };
        let live: Vec<ActiveSession> = online_snapshot
            .into_iter()
            .filter(|session| session.expires_at_ms > now_ms)
            .filter(|session| Some(session.device_id) != unbound_device_id)
            .collect();
        if max_concurrent <= 0
            || (matches!(app.concurrency_policy, ConcurrencyPolicy::RejectNew)
                && live.len() >= max_concurrent_usize)
        {
            return Err(DomainError::ConcurrencyLimitReached { max_concurrent });
        }

        let device_id = if let Some((device, result)) = best_match {
            self.sessions
                .update_device_last_seen(
                    workspace_id,
                    app.id,
                    device.id,
                    Some(&params.client_ip),
                    now_ms,
                )
                .await?;
            if !result.changed_factors.is_empty() || !result.missing_factors.is_empty() {
                record_audit(
                    &self.security,
                    workspace_id,
                    Some(app.id),
                    AuditActorType::Client,
                    Some(subject.id.to_string()),
                    "hwid.fuzzy_drift",
                    Some(&params.client_ip),
                    Some(serde_json::json!({
                        "device_id": device.id,
                        "score_pct": result.score_pct,
                        "changed_factors": result.changed_factors,
                        "missing_factors": result.missing_factors,
                    })),
                )
                .await?;
            }
            device.id
        } else if i32::try_from(active_devices.len()).unwrap_or(i32::MAX) < entitlement.max_devices
        {
            let binding = self
                .sessions
                .create_device_binding(&NewDeviceBinding {
                    workspace_id,
                    app_id: app.id,
                    entitlement_id: entitlement.id,
                    factor_hashes: params.hwid_factors.clone(),
                    device_label: params.device_label.clone(),
                    last_ip: Some(params.client_ip.clone()),
                })
                .await?;
            binding.id
        } else {
            if !params.allow_rebind {
                return Err(DomainError::DeviceLimitReached {
                    max_devices: entitlement.max_devices,
                });
            }
            let Some(oldest_device) = active_devices.first() else {
                return Err(DomainError::DeviceLimitReached {
                    max_devices: entitlement.max_devices,
                });
            };
            // Reject before mutating if the time deduction would leave the
            // entitlement expired anyway.
            if matches!(
                entitlement.kind,
                crate::EntitlementKind::Duration | crate::EntitlementKind::Subscription
            ) {
                if let Some(expires_at_ms) = entitlement.expires_at_ms {
                    let deduct_ms =
                        app.unbind_deduct_sec
                            .max(0)
                            .checked_mul(1_000)
                            .ok_or_else(|| {
                                DomainError::InvalidInput(
                                    "unbind_deduct_sec overflows milliseconds".to_owned(),
                                )
                            })?;
                    if expires_at_ms.saturating_sub(deduct_ms) <= now_ms {
                        return Err(DomainError::EntitlementExpired);
                    }
                }
            }
            let rebind = self
                .licensing
                .apply_rebind_atomic(&ApplyRebindRequest {
                    workspace_id,
                    app_id: app.id,
                    entitlement_id: entitlement.id,
                    old_device_id: oldest_device.id,
                    new_factor_hashes: params.hwid_factors.clone(),
                    new_device_label: params.device_label.clone(),
                    new_last_ip: Some(params.client_ip.clone()),
                    max_unbind_count: app.unbind_max_count,
                    deduct_sec: app.unbind_deduct_sec,
                    now_ms,
                })
                .await?;
            entitlement = rebind.entitlement.clone();
            if let Some(expires_at_ms) = entitlement.expires_at_ms {
                if expires_at_ms <= now_ms {
                    return Err(DomainError::EntitlementExpired);
                }
            }
            for kicked_session_id in &rebind.kicked_session_ids {
                let _ = self
                    .state
                    .remove_online_session(app.id, *kicked_session_id)
                    .await;
                let _ = self
                    .state
                    .publish_session_command(SessionPushEvent::kick(
                        app.id,
                        *kicked_session_id,
                        now_ms,
                    ))
                    .await;
            }
            record_audit(
                &self.security,
                workspace_id,
                Some(app.id),
                AuditActorType::Client,
                Some(subject.id.to_string()),
                "device.rebound",
                Some(&params.client_ip),
                Some(serde_json::json!({
                    "old_device_id": rebind.unbound_device_id,
                    "new_device_id": rebind.new_device.id,
                    "unbind_used_count": rebind.unbind_used_count,
                    "kicked_session_ids": rebind.kicked_session_ids,
                })),
            )
            .await?;
            if let Some(risk) = &self.risk {
                risk.on_rebind(
                    workspace_id,
                    app.id,
                    entitlement.id,
                    subject.id,
                    &params.client_ip,
                    now_ms,
                )
                .await?;
            }
            rebind.new_device.id
        };

        // ---- Concurrency control (EvictOldest; RejectNew was pre-checked) ----
        if matches!(app.concurrency_policy, ConcurrencyPolicy::EvictOldest)
            && live.len() >= max_concurrent_usize
        {
            let needed = live
                .len()
                .saturating_add(1)
                .saturating_sub(max_concurrent_usize);
            for session in live.iter().take(needed) {
                let Some(current) = self
                    .sessions
                    .get_active_session(workspace_id, app.id, session.id)
                    .await?
                else {
                    continue;
                };
                if current.state != SessionState::Online {
                    continue;
                }
                self.sessions
                    .update_session_state(workspace_id, app.id, session.id, SessionState::Kicked)
                    .await?;
                self.state.remove_online_session(app.id, session.id).await?;
                self.state
                    .publish_session_command(SessionPushEvent::kick(app.id, session.id, now_ms))
                    .await?;
                record_audit(
                    &self.security,
                    workspace_id,
                    Some(app.id),
                    AuditActorType::System,
                    Some(subject.id.to_string()),
                    "session.evicted",
                    Some(&params.client_ip),
                    Some(serde_json::json!({"session_id": session.id})),
                )
                .await?;
            }
        }

        // ---- Risk rules evaluated only after authentication succeeded ----
        if let Some(risk) = &self.risk {
            let device_id_text = device_id.to_string();
            risk.on_authenticated_activity(
                workspace_id,
                app.id,
                subject.id,
                entitlement.id,
                Some(device_id_text.as_str()),
                &params.client_ip,
                now_ms,
            )
            .await?;
        }

        // ---- Issue the new session ----
        let session_token = random_base64url(32);
        let token_hash = hash_token(&session_token);
        let heartbeat_interval_sec = app.heartbeat_interval_sec.max(1);
        let ttl_secs = i64::from(heartbeat_interval_sec).saturating_mul(3).max(90);
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        let transport = app.heartbeat_mode;
        let region_code = self
            .geoip
            .lookup_str(&params.client_ip)
            .and_then(|location| location.region_code());
        let session = self
            .sessions
            .create_active_session(&NewActiveSession {
                workspace_id,
                app_id: app.id,
                entitlement_id: entitlement.id,
                device_id,
                transport,
                token_hash,
                client_ip: Some(params.client_ip.clone()),
                client_version: Some(params.client_version.clone()),
                region_code,
                expires_at_ms,
            })
            .await?;
        let snapshot = StateSnapshot {
            app_id: app.id,
            session_id: session.id,
            workspace_id,
            entitlement_id: entitlement.id,
            device_id,
            transport: session.transport,
            client_ip: Some(params.client_ip.clone()),
            client_version: Some(params.client_version.clone()),
            last_heartbeat_at_ms: now_ms,
            expires_at_ms,
        };
        self.state
            .upsert_online_session(
                snapshot,
                Duration::from_secs(u64::try_from(ttl_secs).unwrap_or(90)),
            )
            .await?;

        // Optional short-lived offline grace lease.
        let mut offline_lease = None;
        if params.request_offline_lease && app.offline_lease_max_sec > 0 {
            let now_secs = now_ms.div_euclid(1_000);
            let remaining_secs = entitlement
                .expires_at_ms
                .map_or(app.offline_lease_max_sec, |expires| {
                    expires.saturating_sub(now_ms) / 1_000
                });
            let lease_secs = app.offline_lease_max_sec.min(remaining_secs.max(0));
            if lease_secs > 0 {
                let (sign_keypair, _) = self.applications.load_app_keypairs(app.id).await?;
                let payload = OfflineLeasePayload {
                    lease_v: OFFLINE_LEASE_VERSION,
                    app_id: app.id,
                    entitlement_id: entitlement.id,
                    subject_label: subject_label(subject),
                    hwid_factors: params.hwid_factors.clone(),
                    hwid_mode: app.hwid_match_mode,
                    entitlement_kind: entitlement.kind,
                    issued_at: now_secs,
                    not_before: now_secs,
                    expires_at: Some(now_secs.saturating_add(lease_secs)),
                    features: Vec::new(),
                    custom_meta: BTreeMap::new(),
                };
                offline_lease = Some(issue_offline_lease(&payload, &sign_keypair)?);
            }
        }

        Ok(ClientAuthOutput {
            session_id: session.id,
            session_token,
            rotation_seq: session.rotation_seq,
            subject_id: subject.id,
            entitlement_id: entitlement.id,
            entitlement,
            device_id,
            heartbeat_interval_sec,
            offline_lease,
            commands: vec![lizen_proto::HeartbeatCommand::Ok],
        })
    }

    /// Rotates a session token, returning control commands. A stale token or
    /// sequence against an online session is treated as token cloning: the
    /// session is kicked immediately and `session.token_clone_detected` is
    /// audited.
    #[allow(clippy::too_many_lines)]
    pub async fn heartbeat(&self, input: &HeartbeatInput) -> DomainResult<HeartbeatOutput> {
        let workspace_id = input.workspace_id;
        let app = self
            .applications
            .find_application(workspace_id, input.app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        if app.status != RecordStatus::Active {
            return Err(DomainError::InvalidInput(
                "application is not active".to_owned(),
            ));
        }
        check_ip_and_hwid_blacklist(
            &self.security,
            workspace_id,
            app.id,
            &input.client_ip,
            None,
            input.now_ms,
        )
        .await?;

        let session = self
            .sessions
            .get_active_session(workspace_id, app.id, input.session_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        if session.state != SessionState::Online || session.expires_at_ms <= input.now_ms {
            return Err(DomainError::SessionRotationConflict);
        }

        let entitlement = self
            .licensing
            .get_entitlement(workspace_id, app.id, session.entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        let subject = self
            .licensing
            .get_subject(workspace_id, app.id, entitlement.subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }
        if entitlement.status != crate::EntitlementStatus::Active {
            return Err(DomainError::EntitlementInactive {
                status: entitlement.status,
            });
        }
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            if expires_at_ms <= input.now_ms {
                return Err(DomainError::EntitlementExpired);
            }
        }
        if entitlement.kind == crate::EntitlementKind::UsageCount && entitlement.remaining_uses <= 0
        {
            return Err(DomainError::InsufficientUsageQuota {
                remaining: entitlement.remaining_uses,
                requested: 1,
            });
        }
        let active_devices = self
            .sessions
            .list_active_devices(workspace_id, app.id, entitlement.id)
            .await?;
        if !active_devices
            .iter()
            .any(|device| device.id == session.device_id)
        {
            return Err(DomainError::SessionRotationConflict);
        }

        let expected_token_hash = hash_token(&input.session_token);
        let new_token = random_base64url(32);
        let new_token_hash = hash_token(&new_token);
        let heartbeat_interval_sec = app.heartbeat_interval_sec.max(1);
        let ttl_secs = i64::from(heartbeat_interval_sec).saturating_mul(3).max(90);
        let new_expires_at_ms = input.now_ms.saturating_add(ttl_secs.saturating_mul(1_000));

        let rotation = crate::SessionTokenRotation::new(
            workspace_id,
            app.id,
            input.session_id,
            expected_token_hash,
            input.rotation_seq,
            new_token_hash,
            new_expires_at_ms,
            input.now_ms,
        );

        match self.sessions.rotate_session_token(&rotation).await {
            Ok(rotated) => {
                // Only a successful rotation may trigger risk evaluation: forged
                // or stale heartbeat tokens never reach this branch, so they can
                // never be abused as an unauthenticated DoS vector.
                if let Some(risk) = &self.risk {
                    let device_id_text = rotated.device_id.to_string();
                    risk.on_authenticated_activity(
                        workspace_id,
                        app.id,
                        subject.id,
                        entitlement.id,
                        Some(device_id_text.as_str()),
                        &input.client_ip,
                        input.now_ms,
                    )
                    .await?;
                }
                let snapshot = OnlineSessionSnapshot {
                    app_id: app.id,
                    session_id: rotated.id,
                    workspace_id,
                    entitlement_id: rotated.entitlement_id,
                    device_id: rotated.device_id,
                    transport: rotated.transport,
                    client_ip: Some(input.client_ip.clone()),
                    client_version: Some(input.client_version.clone()),
                    last_heartbeat_at_ms: input.now_ms,
                    expires_at_ms: rotated.expires_at_ms,
                };
                self.state
                    .upsert_online_session(
                        snapshot,
                        Duration::from_secs(u64::try_from(ttl_secs).unwrap_or(90)),
                    )
                    .await?;

                let mut commands = vec![lizen_proto::HeartbeatCommand::Ok];
                if let Some(min_supported) = app.min_supported_version.as_deref() {
                    if compare_semver(&input.client_version, min_supported) == Ordering::Less {
                        commands.push(lizen_proto::HeartbeatCommand::UpdateRequired);
                    }
                }
                let announcement = app
                    .announcement_md
                    .clone()
                    .filter(|markdown| !markdown.is_empty());
                if announcement.is_some() {
                    commands.push(lizen_proto::HeartbeatCommand::Announcement);
                }

                Ok(HeartbeatOutput {
                    session_id: rotated.id,
                    session_token: new_token,
                    rotation_seq: rotated.rotation_seq,
                    commands,
                    min_supported_version: app.min_supported_version,
                    latest_version: app.latest_version,
                    announcement_md: announcement,
                    expires_at_ms: rotated.expires_at_ms,
                    server_ts_secs: input.now_ms.div_euclid(1_000),
                })
            }
            Err(error) => {
                if matches!(error, DomainError::SessionRotationConflict) {
                    if let Some(current) = self
                        .sessions
                        .get_active_session(workspace_id, app.id, input.session_id)
                        .await?
                    {
                        // Only a stale generation (lower rotation sequence)
                        // against a live online session indicates a cloned or
                        // replayed token. Random tokens at the current sequence
                        // or naturally expired sessions are plain conflicts.
                        if current.state == SessionState::Online
                            && current.expires_at_ms > input.now_ms
                            && input.rotation_seq < current.rotation_seq
                        {
                            self.sessions
                                .update_session_state(
                                    workspace_id,
                                    app.id,
                                    input.session_id,
                                    SessionState::Kicked,
                                )
                                .await?;
                            self.state
                                .remove_online_session(app.id, input.session_id)
                                .await?;
                            self.state
                                .publish_session_command(SessionPushEvent::kick(
                                    app.id,
                                    input.session_id,
                                    input.now_ms,
                                ))
                                .await?;
                            record_audit(
                                &self.security,
                                workspace_id,
                                Some(app.id),
                                AuditActorType::Client,
                                Some(subject.id.to_string()),
                                "session.token_clone_detected",
                                Some(&input.client_ip),
                                Some(serde_json::json!({
                                    "session_id": input.session_id,
                                    "rotation_seq": input.rotation_seq,
                                })),
                            )
                            .await?;
                        }
                    }
                }
                Err(error)
            }
        }
    }

    /// Validates the active session and atomically deducts usage quota.
    #[allow(clippy::too_many_lines)]
    pub async fn consume_usage(&self, input: &ConsumeUsageInput) -> DomainResult<Entitlement> {
        let workspace_id = input.workspace_id;
        let app = self
            .applications
            .find_application(workspace_id, input.app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        if app.status != RecordStatus::Active {
            return Err(DomainError::InvalidInput(
                "application is not active".to_owned(),
            ));
        }
        let session = self
            .sessions
            .get_active_session(workspace_id, input.app_id, input.session_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        if session.state != SessionState::Online || session.expires_at_ms <= input.now_ms {
            return Err(DomainError::SessionRotationConflict);
        }
        let presented_hash = hash_token(&input.session_token);
        if !ct_eq_str(&presented_hash, &session.token_hash) {
            return Err(DomainError::SessionRotationConflict);
        }
        let idempotency_key = input
            .request_id
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|request_id| format!("{}:{request_id}", input.session_id));
        if let Some(key) = idempotency_key.as_deref() {
            let cache = self.consumed_requests.lock().map_err(|_| {
                DomainError::Storage("consumption idempotency cache lock poisoned".to_owned())
            })?;
            if let Some(cached) = cache.get(key) {
                return Ok(cached.entitlement.clone());
            }
        }
        let entitlement = self
            .licensing
            .get_entitlement(workspace_id, input.app_id, session.entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        let subject = self
            .licensing
            .get_subject(workspace_id, input.app_id, entitlement.subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }
        if entitlement.status != crate::EntitlementStatus::Active {
            return Err(DomainError::EntitlementInactive {
                status: entitlement.status,
            });
        }
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            if expires_at_ms <= input.now_ms {
                return Err(DomainError::EntitlementExpired);
            }
        }
        let updated = self
            .licensing
            .consume_entitlement_usage(
                workspace_id,
                input.app_id,
                entitlement.id,
                input.amount,
                input.now_ms,
            )
            .await?;
        if let Some(key) = idempotency_key {
            let mut cache = self.consumed_requests.lock().map_err(|_| {
                DomainError::Storage("consumption idempotency cache lock poisoned".to_owned())
            })?;
            cache.retain(|_, entry| input.now_ms.saturating_sub(entry.stored_at_ms) < 600_000);
            cache.insert(
                key,
                CachedConsumption {
                    entitlement: updated.clone(),
                    stored_at_ms: input.now_ms,
                },
            );
        }
        record_audit(
            &self.security,
            workspace_id,
            Some(input.app_id),
            AuditActorType::Client,
            Some(subject.id.to_string()),
            "entitlement.usage_consumed",
            Some(&session.client_ip.unwrap_or_default()),
            Some(serde_json::json!({
                "entitlement_id": updated.id,
                "amount": input.amount,
                "remaining_uses": updated.remaining_uses,
            })),
        )
        .await?;
        Ok(updated)
    }

    /// Logs out an active session (validates the presented token).
    pub async fn logout_session(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        session_token: &str,
        client_ip: &str,
    ) -> DomainResult<()> {
        let session = self
            .sessions
            .get_active_session(workspace_id, app_id, session_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        let presented_hash = hash_token(session_token);
        if !ct_eq_str(&presented_hash, &session.token_hash) {
            return Err(DomainError::SessionRotationConflict);
        }
        if session.state == SessionState::Online {
            self.sessions
                .update_session_state(workspace_id, app_id, session_id, SessionState::Expired)
                .await?;
        }
        self.state.remove_online_session(app_id, session_id).await?;
        let actor_id = match self
            .licensing
            .get_entitlement(workspace_id, app_id, session.entitlement_id)
            .await?
        {
            Some(entitlement) => entitlement.subject_id.to_string(),
            None => session.entitlement_id.to_string(),
        };
        record_audit(
            &self.security,
            workspace_id,
            Some(app_id),
            AuditActorType::Client,
            Some(actor_id),
            "session.logout",
            Some(client_ip),
            Some(serde_json::json!({"session_id": session_id})),
        )
        .await?;
        Ok(())
    }

    /// Administrative forced kick of one session.
    pub async fn kick_session(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        actor_id: Option<&str>,
        client_ip: &str,
    ) -> DomainResult<()> {
        let session = self
            .sessions
            .get_active_session(workspace_id, app_id, session_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        let now = crate::now_ms();
        if session.state == SessionState::Online {
            self.sessions
                .update_session_state(workspace_id, app_id, session_id, SessionState::Kicked)
                .await?;
            self.state
                .publish_session_command(SessionPushEvent::kick(app_id, session_id, now))
                .await?;
        }
        self.state.remove_online_session(app_id, session_id).await?;
        record_audit(
            &self.security,
            workspace_id,
            Some(app_id),
            if actor_id.is_some() {
                AuditActorType::Admin
            } else {
                AuditActorType::System
            },
            actor_id.map(str::to_owned),
            "session.kicked",
            Some(client_ip),
            Some(serde_json::json!({"session_id": session_id})),
        )
        .await?;
        Ok(())
    }

    /// Signs and returns an Ed25519 offline lease for an entitlement.
    #[allow(clippy::too_many_lines)]
    pub async fn issue_offline_lease(
        &self,
        input: &IssueOfflineLeaseInput,
    ) -> DomainResult<String> {
        let workspace_id = input.workspace_id;
        let app = self
            .applications
            .find_application(workspace_id, input.app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        if app.status != RecordStatus::Active {
            return Err(DomainError::InvalidInput(
                "application is not active".to_owned(),
            ));
        }
        if app.offline_lease_max_sec <= 0 {
            return Err(DomainError::OfflineLeaseDisabled);
        }
        let entitlement = self
            .licensing
            .get_entitlement(workspace_id, app.id, input.entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        if entitlement.status != crate::EntitlementStatus::Active {
            return Err(DomainError::EntitlementInactive {
                status: entitlement.status,
            });
        }
        if entitlement.kind == crate::EntitlementKind::UsageCount && entitlement.remaining_uses <= 0
        {
            return Err(DomainError::InsufficientUsageQuota {
                remaining: entitlement.remaining_uses,
                requested: 1,
            });
        }
        let subject = self
            .licensing
            .get_subject(workspace_id, app.id, entitlement.subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }
        if input.hwid_factors.is_empty() {
            return Err(DomainError::InvalidInput(
                "hwid_factors must not be empty".to_owned(),
            ));
        }

        let now_secs = input.now_ms.div_euclid(1_000);
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            if expires_at_ms <= input.now_ms {
                return Err(DomainError::EntitlementExpired);
            }
        }

        let expires_at = if input.allow_perpetual {
            if entitlement.kind != crate::EntitlementKind::Permanent
                || entitlement.expires_at_ms.is_some()
            {
                return Err(DomainError::InvalidInput(
                    "perpetual offline lease requires a permanent, non-expiring entitlement"
                        .to_owned(),
                ));
            }
            None
        } else {
            let entitlement_remaining_secs = entitlement
                .expires_at_ms
                .map_or(app.offline_lease_max_sec, |expires| {
                    expires.saturating_sub(input.now_ms) / 1_000
                });
            let max_lease_secs = app
                .offline_lease_max_sec
                .min(entitlement_remaining_secs)
                .max(0);
            if max_lease_secs <= 0 {
                return Err(DomainError::EntitlementExpired);
            }
            let requested = input.duration_sec.unwrap_or(max_lease_secs);
            if requested <= 0 {
                return Err(DomainError::InvalidInput(
                    "offline lease duration must be positive".to_owned(),
                ));
            }
            if requested > app.offline_lease_max_sec {
                return Err(DomainError::InvalidInput(
                    "offline lease duration exceeds application maximum".to_owned(),
                ));
            }
            let lease_secs = requested.min(max_lease_secs);
            Some(now_secs.saturating_add(lease_secs))
        };

        let (sign_keypair, _) = self.applications.load_app_keypairs(app.id).await?;
        let payload = OfflineLeasePayload {
            lease_v: OFFLINE_LEASE_VERSION,
            app_id: app.id,
            entitlement_id: entitlement.id,
            subject_label: subject_label(&subject),
            hwid_factors: input.hwid_factors.clone(),
            hwid_mode: app.hwid_match_mode,
            entitlement_kind: entitlement.kind,
            issued_at: now_secs,
            not_before: now_secs,
            expires_at,
            features: input.features.clone(),
            custom_meta: input.custom_meta.clone(),
        };
        let lease = issue_offline_lease(&payload, &sign_keypair)?;

        // Sanity self-check: the issued lease must verify locally against the
        // public key and the supplied HWID factors.
        let _ = verify_offline_lease(
            &lease,
            app.id,
            &sign_keypair.public_key(),
            &input.hwid_factors,
            now_secs,
            None,
            0,
        )?;

        record_audit(
            &self.security,
            workspace_id,
            Some(app.id),
            AuditActorType::Admin,
            input
                .custom_meta
                .get("actor_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            "lease.issued",
            None,
            Some(serde_json::json!({
                "entitlement_id": entitlement.id,
                "expires_at": expires_at,
            })),
        )
        .await?;
        Ok(lease)
    }
}

#[cfg(test)]
mod tests {
    use super::compare_semver;
    use std::cmp::Ordering;

    #[test]
    fn semver_comparator_handles_prefixes_and_missing_components() {
        assert_eq!(compare_semver("2.4.1", "2.4.0"), Ordering::Greater);
        assert_eq!(compare_semver("v1.9.0", "1.10.0"), Ordering::Less);
        assert_eq!(compare_semver("2.0", "2.0.0"), Ordering::Equal);
        assert_eq!(
            compare_semver("lizen-sdk-rust/0.1.0", "0.1.0"),
            Ordering::Equal
        );
        assert_eq!(compare_semver("v2.0.0-beta", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_semver("not-a-version", "1.0.0"), Ordering::Less);
        assert_eq!(compare_semver("", "1.0.0"), Ordering::Less);
    }
}
