//! License-key minting, account registration, unified activation, and
//! account recharge services.

use std::sync::Arc;
use std::time::Duration;

use lizen_proto::{ct_eq_str, hash_license_key, hash_token};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::enums::{
    AuditActorType, EntitlementStatus, LicenseKeyStatus, RecordStatus, SubjectStatus, SubjectType,
};
use crate::error::{DomainError, DomainResult};
use crate::models::{
    Application, Entitlement, LicenseKey, NewLicenseKey, NewSubject, RedeemLicenseKeyRequest,
    RedeemLicenseKeyResult, Subject,
};
use crate::ports::{ApplicationRepo, LicensingRepo, SecurityRepo, SessionRepo, StateStore};
use crate::risk::GeoIpPort;
use crate::services::auth::PasswordHasher;
use crate::services::risk::RiskService;
use crate::services::session::{ClientAuthOutput, SessionIssueParams, SessionService};
use crate::services::{check_ip_and_hwid_blacklist, record_audit};
use crate::{AuthMode, HwidFactors};

/// Ambiguity-free license alphabet: removes `0/O/1/I`.
const LICENSE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const LICENSE_RANDOM_CHARS: usize = 16;
const MINT_MIN_QUANTITY: u32 = 1;
const MINT_MAX_QUANTITY: u32 = 10_000;
const MAX_PREFIX_LEN: usize = 12;
const KEY_PREFIX_COLUMN_LEN: usize = 16;
const REGISTER_RATE_MAX: u64 = 20;
const REGISTER_RATE_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_RATE_MAX: u64 = 20;
const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_ACCOUNT_RATE_MAX: u64 = 10;
const LOGIN_ACCOUNT_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_IP_RATE_MAX: u64 = 100;

fn display_prefix(prefix: &str, first_group: &str) -> String {
    // Keep the "-XXXX-****" mask intact within the 16-char column: at most 6
    // prefix characters remain visible.
    let visible_prefix: String = prefix
        .chars()
        .take(KEY_PREFIX_COLUMN_LEN.saturating_sub(10))
        .collect();
    format!("{visible_prefix}-{first_group}-****")
}

fn random_license_chars(rng: &mut impl rand::Rng) -> String {
    let mut random_bytes = [0_u8; LICENSE_RANDOM_CHARS];
    rng.fill_bytes(&mut random_bytes);
    let mut chars = String::with_capacity(LICENSE_RANDOM_CHARS);
    for byte in random_bytes {
        // 256 is an exact multiple of 32, so masking is unbiased.
        let index = usize::from(byte & 0x1f);
        chars.push(char::from(LICENSE_ALPHABET[index]));
    }
    chars
}

fn format_license_key(prefix: &str, chars: &str) -> String {
    let g = |range: std::ops::Range<usize>| chars.get(range).unwrap_or_default();
    format!(
        "{prefix}-{}-{}-{}-{}",
        g(0..4),
        g(4..8),
        g(8..12),
        g(12..16)
    )
}

/// Input for minting a batch of license keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintKeyBatchInput {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Uppercase key prefix (A-Z, 0-9, `-`, max 12 chars).
    pub prefix: String,
    /// Number of keys to mint (`1..=10_000`).
    pub quantity: u32,
    /// Entitlement billing model granted by each key.
    pub kind: crate::EntitlementKind,
    /// Granted duration in seconds (`> 0` for Duration/Subscription).
    pub grant_duration_sec: i64,
    /// Granted uses (`> 0` for `UsageCount`).
    pub grant_uses: i64,
    /// Plan / package code stored on each key.
    pub plan_code: String,
    /// Maximum devices granted.
    pub max_devices: i32,
    /// Maximum concurrent sessions granted.
    pub max_concurrent: i32,
    /// Optional owning agent id.
    pub agent_id: Option<Uuid>,
    /// Optional acting operator id for the audit log.
    pub actor_id: Option<String>,
}

impl MintKeyBatchInput {
    /// Creates a batch input with single-device limits and zero grants.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        prefix: impl Into<String>,
        quantity: u32,
        kind: crate::EntitlementKind,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            prefix: prefix.into(),
            quantity,
            kind,
            grant_duration_sec: 0,
            grant_uses: 0,
            plan_code: "default".to_owned(),
            max_devices: 1,
            max_concurrent: 1,
            agent_id: None,
            actor_id: None,
        }
    }
}

/// Output of a mint operation. `plaintext_keys` is returned exactly once and
/// wrapped in [`Zeroizing`] so it is wiped when dropped.
pub struct MintKeyBatchOutput {
    /// Issuing batch identifier.
    pub batch_id: Uuid,
    /// Persisted key rows (hashes and display prefixes only).
    pub keys: Vec<LicenseKey>,
    /// One-time plaintext keys in the same order as [`Self::keys`].
    pub plaintext_keys: Zeroizing<Vec<String>>,
}

impl std::fmt::Debug for MintKeyBatchOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintKeyBatchOutput")
            .field("batch_id", &self.batch_id)
            .field("keys", &self.keys)
            .field(
                "plaintext_keys",
                &format!("[REDACTED; len={}]", self.plaintext_keys.len()),
            )
            .finish()
    }
}

/// Input for registering an end-user account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAccountInput {
    /// Workspace id (resolved by the gateway).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Login username.
    pub username: String,
    /// Optional email address.
    #[serde(default)]
    pub email: Option<String>,
    /// Plaintext password (hashed with Argon2id).
    pub password: String,
    /// Observed client IP.
    #[serde(default)]
    pub client_ip: String,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for RegisterAccountInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterAccountInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("client_ip", &self.client_ip)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Input for license-key activation or single-key relogin.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateKeyInput {
    /// Workspace id (resolved by the gateway).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Plaintext license key.
    pub license_key: String,
    /// Structured hardware-factor hashes.
    #[serde(default)]
    pub hwid_factors: HwidFactors,
    /// Observed client IP.
    #[serde(default)]
    pub client_ip: String,
    /// Reported client version.
    #[serde(default)]
    pub client_version: String,
    /// Whether a new device may replace the oldest bound device at the limit.
    #[serde(default)]
    pub allow_rebind: bool,
    /// Whether to also issue a short-lived offline grace lease.
    #[serde(default)]
    pub request_offline_lease: bool,
    /// Optional device label.
    #[serde(default)]
    pub device_label: Option<String>,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for ActivateKeyInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivateKeyInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("license_key", &"[REDACTED]")
            .field("hwid_factors", &self.hwid_factors)
            .field("client_ip", &self.client_ip)
            .field("client_version", &self.client_version)
            .field("allow_rebind", &self.allow_rebind)
            .field("request_offline_lease", &self.request_offline_lease)
            .field("device_label", &self.device_label)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Input for account login.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAccountInput {
    /// Workspace id (resolved by the gateway).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Account username.
    pub username: String,
    /// Plaintext password.
    pub password: String,
    /// Optional plan code filter when selecting an entitlement.
    #[serde(default)]
    pub plan_code: Option<String>,
    /// Structured hardware-factor hashes.
    #[serde(default)]
    pub hwid_factors: HwidFactors,
    /// Observed client IP.
    #[serde(default)]
    pub client_ip: String,
    /// Reported client version.
    #[serde(default)]
    pub client_version: String,
    /// Whether rebinding is allowed at the device limit.
    #[serde(default)]
    pub allow_rebind: bool,
    /// Whether to issue a short-lived offline grace lease.
    #[serde(default)]
    pub request_offline_lease: bool,
    /// Optional device label.
    #[serde(default)]
    pub device_label: Option<String>,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for LoginAccountInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginAccountInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("plan_code", &self.plan_code)
            .field("hwid_factors", &self.hwid_factors)
            .field("client_ip", &self.client_ip)
            .field("client_version", &self.client_version)
            .field("allow_rebind", &self.allow_rebind)
            .field("request_offline_lease", &self.request_offline_lease)
            .field("device_label", &self.device_label)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Input for recharging a registered account with a license key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RechargeKeyInput {
    /// Workspace id (resolved by the gateway).
    #[serde(default)]
    pub workspace_id: Uuid,
    /// Application id.
    #[serde(default)]
    pub app_id: Uuid,
    /// Authenticated registered subject id.
    pub subject_id: Uuid,
    /// Plaintext license key.
    pub license_key: String,
    /// Existing session id used to authenticate ownership of `subject_id`.
    #[serde(default)]
    pub session_id: Option<Uuid>,
    /// Existing session token used to authenticate ownership of `subject_id`.
    #[serde(default)]
    pub session_token: Option<String>,
    /// Account password used as an alternative ownership proof (bootstrap
    /// recharge before the account holds a session/entitlement).
    #[serde(default)]
    pub password: Option<String>,
    /// Observed client IP.
    #[serde(default)]
    pub client_ip: String,
    /// Server timestamp (UTC milliseconds).
    #[serde(default = "crate::now_ms")]
    pub now_ms: i64,
}

impl std::fmt::Debug for RechargeKeyInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RechargeKeyInput")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("subject_id", &self.subject_id)
            .field("license_key", &"[REDACTED]")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("client_ip", &self.client_ip)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Licensing and client authentication service.
#[derive(Clone)]
pub struct LicensingService {
    applications: Arc<dyn ApplicationRepo>,
    licensing: Arc<dyn LicensingRepo>,
    sessions: Arc<dyn SessionRepo>,
    security: Arc<dyn SecurityRepo>,
    state: Arc<dyn StateStore>,
    session_service: SessionService,
    risk: Option<Arc<RiskService>>,
    hasher: PasswordHasher,
}

impl std::fmt::Debug for LicensingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicensingService").finish_non_exhaustive()
    }
}

impl LicensingService {
    /// Creates a licensing service with production Argon2id parameters.
    #[must_use]
    pub fn new(
        applications: Arc<dyn ApplicationRepo>,
        licensing: Arc<dyn LicensingRepo>,
        sessions: Arc<dyn SessionRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
    ) -> Self {
        Self::with_hasher(
            applications,
            licensing,
            sessions,
            security,
            state,
            PasswordHasher::production(),
        )
    }

    /// Creates a licensing service with an injected [`PasswordHasher`].
    #[must_use]
    pub fn with_hasher(
        applications: Arc<dyn ApplicationRepo>,
        licensing: Arc<dyn LicensingRepo>,
        sessions: Arc<dyn SessionRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
        hasher: PasswordHasher,
    ) -> Self {
        let session_service = SessionService::new(
            Arc::clone(&applications),
            Arc::clone(&licensing),
            Arc::clone(&sessions),
            Arc::clone(&security),
            Arc::clone(&state),
        );
        Self {
            applications,
            licensing,
            sessions,
            security,
            state,
            session_service,
            risk: None,
            hasher,
        }
    }

    /// Injects the offline `GeoIP` resolver (forwarded to the embedded session
    /// service so issued sessions carry `region_code`).
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<dyn GeoIpPort>) -> Self {
        self.session_service = self.session_service.with_geoip(geoip);
        self
    }

    /// Injects the shared rule risk engine (forwarded to the embedded session
    /// service and used for credential-failure brute-force evaluation).
    #[must_use]
    pub fn with_risk(mut self, risk: Arc<RiskService>) -> Self {
        self.session_service = self.session_service.with_risk(Arc::clone(&risk));
        self.risk = Some(risk);
        self
    }

    async fn record_auth_failure(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        client_ip: &str,
        reason: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        if let Some(risk) = &self.risk {
            risk.on_auth_failure(workspace_id, app_id, client_ip, reason, now_ms)
                .await?;
        }
        Ok(())
    }

    async fn active_application(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Application> {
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
        Ok(app)
    }

    fn ensure_auth_mode(
        app: &Application,
        allow_key: bool,
        allow_account: bool,
    ) -> DomainResult<()> {
        let ok = match app.auth_mode {
            AuthMode::LicenseKey => allow_key,
            AuthMode::Account => allow_account,
            AuthMode::Hybrid => allow_key || allow_account,
            AuthMode::OfflineLease => false,
        };
        if ok {
            Ok(())
        } else {
            Err(DomainError::AuthModeNotAllowed {
                mode: app.auth_mode,
            })
        }
    }

    async fn find_usable_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        plan_code: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<Entitlement> {
        let all = self
            .licensing
            .list_entitlements_by_subject(workspace_id, app_id, subject_id)
            .await?;
        let mut inactive_status = None;
        let mut expired = false;
        let mut exhausted = None;
        for entitlement in &all {
            if let Some(plan) = plan_code {
                if entitlement.plan_code != plan {
                    continue;
                }
            }
            if entitlement.status != EntitlementStatus::Active {
                if inactive_status.is_none() {
                    inactive_status = Some(entitlement.status);
                }
                continue;
            }
            if let Some(expires_at_ms) = entitlement.expires_at_ms {
                if expires_at_ms <= now_ms {
                    expired = true;
                    continue;
                }
            }
            if entitlement.kind == crate::EntitlementKind::UsageCount
                && entitlement.remaining_uses <= 0
            {
                exhausted = Some(entitlement.remaining_uses);
                continue;
            }
            return Ok(entitlement.clone());
        }
        if let Some(remaining) = exhausted {
            return Err(DomainError::InsufficientUsageQuota {
                remaining,
                requested: 1,
            });
        }
        if expired {
            return Err(DomainError::EntitlementExpired);
        }
        if let Some(status) = inactive_status {
            return Err(DomainError::EntitlementInactive { status });
        }
        Err(DomainError::NotFound {
            entity: "entitlement",
        })
    }

    /// Mints a batch of ambiguity-free license keys (`<PREFIX>-XXXX-XXXX-XXXX-XXXX`),
    /// stores only salted hashes and display prefixes, returns plaintext once
    /// inside [`Zeroizing`], and writes a `keys.batch_created` audit entry.
    #[allow(clippy::too_many_lines)]
    pub async fn mint_license_key_batch(
        &self,
        input: &MintKeyBatchInput,
    ) -> DomainResult<MintKeyBatchOutput> {
        if !(MINT_MIN_QUANTITY..=MINT_MAX_QUANTITY).contains(&input.quantity) {
            return Err(DomainError::InvalidInput(
                "quantity must be within 1..=10000".to_owned(),
            ));
        }
        if input.prefix.is_empty() || input.prefix.len() > MAX_PREFIX_LEN {
            return Err(DomainError::InvalidInput(
                "prefix must be 1..=12 characters".to_owned(),
            ));
        }
        if !input
            .prefix
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '-')
        {
            return Err(DomainError::InvalidInput(
                "prefix may only contain uppercase letters, digits, and '-'".to_owned(),
            ));
        }
        if input.grant_duration_sec < 0
            || input.grant_uses < 0
            || input.max_devices < 0
            || input.max_concurrent < 0
        {
            return Err(DomainError::InvalidInput(
                "grant parameters must not be negative".to_owned(),
            ));
        }
        match input.kind {
            crate::EntitlementKind::Duration | crate::EntitlementKind::Subscription => {
                if input.grant_duration_sec <= 0 {
                    return Err(DomainError::InvalidInput(
                        "duration/subscription keys require grant_duration_sec > 0".to_owned(),
                    ));
                }
            }
            crate::EntitlementKind::UsageCount => {
                if input.grant_uses <= 0 {
                    return Err(DomainError::InvalidInput(
                        "usage-count keys require grant_uses > 0".to_owned(),
                    ));
                }
            }
            crate::EntitlementKind::Permanent => {}
        }
        if input.plan_code.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "plan_code must not be empty".to_owned(),
            ));
        }
        let _app = self
            .applications
            .find_application(input.workspace_id, input.app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;

        let batch_id = Uuid::now_v7();
        let mut rng = rand::rng();
        let mut plaintext_keys: Vec<String> =
            Vec::with_capacity(usize::try_from(input.quantity).unwrap_or(usize::MAX));
        let mut new_keys = Vec::with_capacity(plaintext_keys.capacity());
        for _ in 0..input.quantity {
            let chars = random_license_chars(&mut rng);
            let first_group = chars.get(0..4).unwrap_or_default();
            let plaintext = format_license_key(&input.prefix, &chars);
            let key_hash = hash_license_key(input.app_id, &plaintext);
            let key_prefix = display_prefix(&input.prefix, first_group);
            plaintext_keys.push(plaintext);
            new_keys.push(NewLicenseKey {
                workspace_id: input.workspace_id,
                app_id: input.app_id,
                key_hash,
                key_prefix,
                batch_id,
                kind: input.kind,
                grant_duration_sec: input.grant_duration_sec,
                grant_uses: input.grant_uses,
                plan_code: input.plan_code.clone(),
                max_devices: input.max_devices,
                max_concurrent: input.max_concurrent,
                agent_id: input.agent_id,
            });
        }

        let keys = self.licensing.create_license_keys_batch(&new_keys).await?;
        record_audit(
            &self.security,
            input.workspace_id,
            Some(input.app_id),
            if input.actor_id.is_some() {
                AuditActorType::Admin
            } else {
                AuditActorType::System
            },
            input.actor_id.clone(),
            "keys.batch_created",
            None,
            Some(serde_json::json!({
                "batch_id": batch_id,
                "quantity": input.quantity,
                "prefix": input.prefix,
                "kind": crate::entitlement_kind_to_db(input.kind),
            })),
        )
        .await?;

        Ok(MintKeyBatchOutput {
            batch_id,
            keys,
            plaintext_keys: Zeroizing::new(plaintext_keys),
        })
    }

    /// Updates a license key's status (freeze/unfreeze/revoke). When revoking
    /// an already-redeemed key with `revoke_entitlement = true`, all
    /// entitlements of the redeeming subject are revoked and every online
    /// session is kicked (DB + `StateStore` + broadcast + audit).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub async fn update_license_key_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        license_key_id: Uuid,
        new_status: LicenseKeyStatus,
        revoke_entitlement: bool,
        actor_id: Option<&str>,
        client_ip: Option<&str>,
    ) -> DomainResult<LicenseKey> {
        let _app = self.active_application(workspace_id, app_id).await?;
        let current = self
            .licensing
            .get_license_key(workspace_id, app_id, license_key_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "license_key",
            })?;
        let updated = self
            .licensing
            .update_license_key_status(workspace_id, app_id, license_key_id, new_status)
            .await?;

        if new_status == LicenseKeyStatus::Revoked && revoke_entitlement {
            if let Some(subject_id) = current.redeemed_by_subject_id {
                let subject = self
                    .licensing
                    .get_subject(workspace_id, app_id, subject_id)
                    .await?;
                let is_anonymous = subject
                    .as_ref()
                    .is_some_and(|value| value.subject_type == SubjectType::AnonymousKey);
                let entitlements = self
                    .licensing
                    .list_entitlements_by_subject(workspace_id, app_id, subject_id)
                    .await?;
                // Anonymous single-key subjects own exactly the entitlement
                // created by their key. Registered accounts may hold several
                // plans; only revoke entitlements matching this key's plan and
                // compatible kind so unrelated purchases stay active.
                for entitlement in entitlements {
                    let linked = is_anonymous
                        || (entitlement.plan_code == current.plan_code
                            && matches!(
                                (entitlement.kind, current.kind),
                                (
                                    crate::EntitlementKind::Duration
                                        | crate::EntitlementKind::Subscription,
                                    crate::EntitlementKind::Duration
                                        | crate::EntitlementKind::Subscription,
                                ) | (
                                    crate::EntitlementKind::Permanent,
                                    crate::EntitlementKind::Permanent
                                ) | (
                                    crate::EntitlementKind::UsageCount,
                                    crate::EntitlementKind::UsageCount
                                )
                            ));
                    if !linked || entitlement.status == EntitlementStatus::Revoked {
                        continue;
                    }
                    self.licensing
                        .update_entitlement_status(
                            workspace_id,
                            app_id,
                            entitlement.id,
                            EntitlementStatus::Revoked,
                        )
                        .await?;
                    let kicked = self
                        .sessions
                        .kick_sessions_by_entitlement(workspace_id, app_id, entitlement.id)
                        .await?;
                    let now = crate::now_ms();
                    for session_id in &kicked {
                        self.state
                            .remove_online_session(app_id, *session_id)
                            .await?;
                        self.state
                            .publish_session_command(crate::SessionPushEvent::kick(
                                app_id,
                                *session_id,
                                now,
                            ))
                            .await?;
                        record_audit(
                            &self.security,
                            workspace_id,
                            Some(app_id),
                            AuditActorType::Admin,
                            actor_id.map(str::to_owned),
                            "session.kicked",
                            client_ip,
                            Some(serde_json::json!({"session_id": session_id})),
                        )
                        .await?;
                    }
                    record_audit(
                        &self.security,
                        workspace_id,
                        Some(app_id),
                        AuditActorType::Admin,
                        actor_id.map(str::to_owned),
                        "entitlement.revoked",
                        client_ip,
                        Some(serde_json::json!({"entitlement_id": entitlement.id})),
                    )
                    .await?;
                }
            }
        }

        record_audit(
            &self.security,
            workspace_id,
            Some(app_id),
            AuditActorType::Admin,
            actor_id.map(str::to_owned),
            "key.status_changed",
            client_ip,
            Some(serde_json::json!({
                "license_key_id": license_key_id,
                "from": current.status.as_str(),
                "to": new_status.as_str(),
            })),
        )
        .await?;
        Ok(updated)
    }

    /// Registers a new end-user account for an application in `Account` or
    /// `Hybrid` mode.
    pub async fn register_account(&self, input: &RegisterAccountInput) -> DomainResult<Subject> {
        let app = self
            .active_application(input.workspace_id, input.app_id)
            .await?;
        Self::ensure_auth_mode(&app, false, true)?;

        check_ip_and_hwid_blacklist(
            &self.security,
            input.workspace_id,
            app.id,
            &input.client_ip,
            None,
            input.now_ms,
        )
        .await?;
        let bucket = format!("register:{}:{}", app.id, input.client_ip);
        let decision = self
            .state
            .check_rate_limit(&bucket, REGISTER_RATE_MAX, REGISTER_RATE_WINDOW)
            .await?;
        if !decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: decision.reset_after_ms,
            });
        }

        let username = input.username.trim();
        if !(3..=64).contains(&username.chars().count())
            || username.chars().any(char::is_whitespace)
        {
            return Err(DomainError::InvalidInput(
                "username must be 3..=64 non-whitespace characters".to_owned(),
            ));
        }
        let password_len = input.password.chars().count();
        if !(8..=256).contains(&password_len) {
            return Err(DomainError::InvalidInput(
                "password must be 8..=256 characters".to_owned(),
            ));
        }
        if let Some(email) = input.email.as_deref() {
            if !email.contains('@') || email.trim().is_empty() {
                return Err(DomainError::InvalidInput("email is malformed".to_owned()));
            }
        }
        let password_hash = self.hasher.hash_password_async(&input.password).await?;
        let subject = self
            .licensing
            .create_subject(&NewSubject {
                workspace_id: input.workspace_id,
                app_id: app.id,
                subject_type: SubjectType::RegisteredUser,
                username: Some(username.to_owned()),
                email: input.email.clone(),
                password_hash: Some(password_hash),
                status: SubjectStatus::Active,
                ban_reason: None,
            })
            .await?;
        record_audit(
            &self.security,
            input.workspace_id,
            Some(app.id),
            AuditActorType::Client,
            Some(subject.id.to_string()),
            "subject.registered",
            Some(&input.client_ip),
            Some(serde_json::json!({"subject_id": subject.id, "username": username})),
        )
        .await?;
        Ok(subject)
    }

    /// Activates a license key (or logs in again with an already-redeemed
    /// anonymous key) and issues a session through the unified HWID /
    /// concurrency / session pipeline.
    #[allow(clippy::too_many_lines)]
    pub async fn activate_with_license_key(
        &self,
        input: &ActivateKeyInput,
    ) -> DomainResult<ClientAuthOutput> {
        let app = self
            .active_application(input.workspace_id, input.app_id)
            .await?;
        Self::ensure_auth_mode(&app, true, false)?;
        if input.hwid_factors.is_empty() {
            return Err(DomainError::InvalidInput(
                "hwid_factors must not be empty".to_owned(),
            ));
        }
        check_ip_and_hwid_blacklist(
            &self.security,
            input.workspace_id,
            app.id,
            &input.client_ip,
            Some(&input.hwid_factors),
            input.now_ms,
        )
        .await?;

        let key_hash = hash_license_key(app.id, &input.license_key);
        let Some(key) = self
            .licensing
            .find_license_key_by_hash(input.workspace_id, app.id, &key_hash)
            .await?
        else {
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "invalid_license_key",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        };

        let (subject, entitlement) = match key.status {
            LicenseKeyStatus::Unused => {
                let redeemed = self
                    .licensing
                    .redeem_license_key_atomic(&RedeemLicenseKeyRequest {
                        workspace_id: input.workspace_id,
                        app_id: app.id,
                        license_key_id: key.id,
                        existing_subject_id: None,
                        existing_entitlement_id: None,
                        now_ms: input.now_ms,
                    })
                    .await?;
                record_audit(
                    &self.security,
                    input.workspace_id,
                    Some(app.id),
                    AuditActorType::Client,
                    Some(redeemed.subject.id.to_string()),
                    "key.redeemed",
                    Some(&input.client_ip),
                    Some(serde_json::json!({
                        "license_key_id": key.id,
                        "entitlement_id": redeemed.entitlement.id,
                    })),
                )
                .await?;
                (redeemed.subject, redeemed.entitlement)
            }
            LicenseKeyStatus::Redeemed => {
                let Some(subject_id) = key.redeemed_by_subject_id else {
                    self.record_auth_failure(
                        input.workspace_id,
                        app.id,
                        &input.client_ip,
                        "invalid_license_key_owner",
                        input.now_ms,
                    )
                    .await?;
                    return Err(DomainError::InvalidCredentials);
                };
                let Some(subject) = self
                    .licensing
                    .get_subject(input.workspace_id, app.id, subject_id)
                    .await?
                else {
                    self.record_auth_failure(
                        input.workspace_id,
                        app.id,
                        &input.client_ip,
                        "invalid_license_key_owner",
                        input.now_ms,
                    )
                    .await?;
                    return Err(DomainError::InvalidCredentials);
                };
                if subject.subject_type != SubjectType::AnonymousKey {
                    // The key was consumed to recharge a registered account and
                    // cannot be used for direct single-key login.
                    return Err(DomainError::LicenseKeyAlreadyRedeemed);
                }
                if subject.status != SubjectStatus::Active {
                    return Err(DomainError::SubjectSuspended {
                        status: subject.status,
                    });
                }
                let entitlement = self
                    .find_usable_entitlement(
                        input.workspace_id,
                        app.id,
                        subject.id,
                        None,
                        input.now_ms,
                    )
                    .await?;
                (subject, entitlement)
            }
            LicenseKeyStatus::Frozen | LicenseKeyStatus::Revoked => {
                return Err(DomainError::LicenseKeyNotRedeemable { status: key.status });
            }
        };

        self.session_service
            .issue_session(
                &app,
                &subject,
                &entitlement,
                SessionIssueParams {
                    hwid_factors: input.hwid_factors.clone(),
                    client_ip: input.client_ip.clone(),
                    client_version: input.client_version.clone(),
                    allow_rebind: input.allow_rebind,
                    request_offline_lease: input.request_offline_lease,
                    device_label: input.device_label.clone(),
                    now_ms: input.now_ms,
                },
            )
            .await
    }

    /// Logs in a registered account with username/password and issues a
    /// session through the unified pipeline.
    #[allow(clippy::too_many_lines)]
    pub async fn login_with_account(
        &self,
        input: &LoginAccountInput,
    ) -> DomainResult<ClientAuthOutput> {
        let app = self
            .active_application(input.workspace_id, input.app_id)
            .await?;
        Self::ensure_auth_mode(&app, false, true)?;
        check_ip_and_hwid_blacklist(
            &self.security,
            input.workspace_id,
            app.id,
            &input.client_ip,
            Some(&input.hwid_factors),
            input.now_ms,
        )
        .await?;
        let username = input.username.trim();
        let lowered_username = username.to_ascii_lowercase();
        let ip_bucket = format!("login:ip:{}:{}", app.id, input.client_ip);
        let account_bucket = format!("login:account:{}:{}", app.id, lowered_username);
        let combined_bucket = format!("login:{}:{}:{}", app.id, input.client_ip, lowered_username);
        for (bucket, max_requests, window) in [
            (ip_bucket.as_str(), LOGIN_IP_RATE_MAX, LOGIN_RATE_WINDOW),
            (
                account_bucket.as_str(),
                LOGIN_ACCOUNT_RATE_MAX,
                LOGIN_ACCOUNT_WINDOW,
            ),
            (combined_bucket.as_str(), LOGIN_RATE_MAX, LOGIN_RATE_WINDOW),
        ] {
            let decision = self
                .state
                .check_rate_limit(bucket, max_requests, window)
                .await?;
            if !decision.allowed {
                return Err(DomainError::RateLimited {
                    reset_after_ms: decision.reset_after_ms,
                });
            }
        }

        let Some(subject) = self
            .licensing
            .find_subject_by_username(input.workspace_id, app.id, username)
            .await?
        else {
            let _ = self.hasher.verify_dummy_async(&input.password).await?;
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "unknown_account",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        };
        let Some(password_hash) = subject.password_hash.as_deref() else {
            let _ = self.hasher.verify_dummy_async(&input.password).await?;
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "missing_password_hash",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        };
        if subject.subject_type != SubjectType::RegisteredUser
            || !self
                .hasher
                .verify_password_async(&input.password, password_hash)
                .await?
        {
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "wrong_password",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        }
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }

        let entitlement = self
            .find_usable_entitlement(
                input.workspace_id,
                app.id,
                subject.id,
                input.plan_code.as_deref(),
                input.now_ms,
            )
            .await?;
        self.licensing
            .update_subject_last_login(input.workspace_id, app.id, subject.id, input.now_ms)
            .await?;

        self.session_service
            .issue_session(
                &app,
                &subject,
                &entitlement,
                SessionIssueParams {
                    hwid_factors: input.hwid_factors.clone(),
                    client_ip: input.client_ip.clone(),
                    client_version: input.client_version.clone(),
                    allow_rebind: input.allow_rebind,
                    request_offline_lease: input.request_offline_lease,
                    device_label: input.device_label.clone(),
                    now_ms: input.now_ms,
                },
            )
            .await
    }

    /// Recharges an authenticated registered account with a license key.
    #[allow(clippy::too_many_lines)]
    pub async fn recharge_account_with_key(
        &self,
        input: &RechargeKeyInput,
    ) -> DomainResult<RedeemLicenseKeyResult> {
        let app = self
            .active_application(input.workspace_id, input.app_id)
            .await?;
        Self::ensure_auth_mode(&app, false, true)?;
        check_ip_and_hwid_blacklist(
            &self.security,
            input.workspace_id,
            app.id,
            &input.client_ip,
            None,
            input.now_ms,
        )
        .await?;

        // Ownership proof is mandatory: either an active session token bound
        // to the subject, or the subject's account password. A bare
        // client-supplied `subject_id` is never sufficient.
        let subject = if let (Some(session_id), Some(session_token)) =
            (input.session_id, input.session_token.as_deref())
        {
            let Some(session) = self
                .sessions
                .get_active_session(input.workspace_id, app.id, session_id)
                .await?
            else {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            };
            if session.state != crate::SessionState::Online || session.expires_at_ms <= input.now_ms
            {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            }
            if !ct_eq_str(&hash_token(session_token), &session.token_hash) {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session_token",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            }
            let Some(session_entitlement) = self
                .licensing
                .get_entitlement(input.workspace_id, app.id, session.entitlement_id)
                .await?
            else {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            };
            let Some(session_subject) = self
                .licensing
                .get_subject(input.workspace_id, app.id, session_entitlement.subject_id)
                .await?
            else {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            };
            if input.subject_id != Uuid::nil() && input.subject_id != session_subject.id {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_session",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            }
            session_subject
        } else if let Some(password) = input.password.as_deref() {
            // Password-mode recharge performs the same tier of IP + account
            // rate limiting as account login before touching Argon2id, so an
            // attacker cannot bypass login throttles to amplify password
            // verification through the wire recharge operation.
            let ip_bucket = format!("recharge:ip:{}:{}", app.id, input.client_ip);
            let account_bucket = format!("recharge:account:{}:{}", app.id, input.subject_id);
            let combined_bucket = format!(
                "recharge:{}:{}:{}",
                app.id, input.client_ip, input.subject_id
            );
            for (bucket, max_requests, window) in [
                (ip_bucket.as_str(), LOGIN_IP_RATE_MAX, LOGIN_RATE_WINDOW),
                (
                    account_bucket.as_str(),
                    LOGIN_ACCOUNT_RATE_MAX,
                    LOGIN_ACCOUNT_WINDOW,
                ),
                (combined_bucket.as_str(), LOGIN_RATE_MAX, LOGIN_RATE_WINDOW),
            ] {
                let decision = self
                    .state
                    .check_rate_limit(bucket, max_requests, window)
                    .await?;
                if !decision.allowed {
                    return Err(DomainError::RateLimited {
                        reset_after_ms: decision.reset_after_ms,
                    });
                }
            }
            let Some(subject) = self
                .licensing
                .get_subject(input.workspace_id, app.id, input.subject_id)
                .await?
            else {
                let _ = self.hasher.verify_dummy_async(password).await?;
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_recharge_subject",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            };
            if subject.subject_type != SubjectType::RegisteredUser {
                let _ = self.hasher.verify_dummy_async(password).await?;
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "invalid_recharge_subject",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            }
            let Some(password_hash) = subject.password_hash.as_deref() else {
                let _ = self.hasher.verify_dummy_async(password).await?;
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "missing_password_hash",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            };
            if !self
                .hasher
                .verify_password_async(password, password_hash)
                .await?
            {
                self.record_auth_failure(
                    input.workspace_id,
                    app.id,
                    &input.client_ip,
                    "wrong_password",
                    input.now_ms,
                )
                .await?;
                return Err(DomainError::InvalidCredentials);
            }
            subject
        } else {
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "missing_ownership_proof",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        };
        if subject.subject_type != SubjectType::RegisteredUser {
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "invalid_recharge_subject",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        }
        if subject.status != SubjectStatus::Active {
            return Err(DomainError::SubjectSuspended {
                status: subject.status,
            });
        }

        let key_hash = hash_license_key(app.id, &input.license_key);
        let Some(key) = self
            .licensing
            .find_license_key_by_hash(input.workspace_id, app.id, &key_hash)
            .await?
        else {
            self.record_auth_failure(
                input.workspace_id,
                app.id,
                &input.client_ip,
                "invalid_recharge_key",
                input.now_ms,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        };
        match key.status {
            LicenseKeyStatus::Unused => {}
            LicenseKeyStatus::Redeemed => return Err(DomainError::LicenseKeyAlreadyRedeemed),
            LicenseKeyStatus::Frozen | LicenseKeyStatus::Revoked => {
                return Err(DomainError::LicenseKeyNotRedeemable { status: key.status });
            }
        }

        // Prefer stacking onto an existing active/expired entitlement of the
        // same plan/kind; otherwise create a new entitlement for the subject.
        let entitlements = self
            .licensing
            .list_entitlements_by_subject(input.workspace_id, app.id, subject.id)
            .await?;
        let existing_entitlement_id = entitlements
            .into_iter()
            .find(|entitlement| {
                entitlement.plan_code == key.plan_code
                    && entitlement.status != EntitlementStatus::Revoked
                    && entitlement.status != EntitlementStatus::Frozen
                    && matches!(
                        (entitlement.kind, key.kind),
                        (
                            crate::EntitlementKind::Duration | crate::EntitlementKind::Subscription,
                            crate::EntitlementKind::Duration | crate::EntitlementKind::Subscription,
                        ) | (
                            crate::EntitlementKind::Permanent,
                            crate::EntitlementKind::Permanent
                        ) | (
                            crate::EntitlementKind::UsageCount,
                            crate::EntitlementKind::UsageCount
                        )
                    )
            })
            .map(|entitlement| entitlement.id);

        let redeemed = self
            .licensing
            .redeem_license_key_atomic(&RedeemLicenseKeyRequest {
                workspace_id: input.workspace_id,
                app_id: app.id,
                license_key_id: key.id,
                existing_subject_id: Some(subject.id),
                existing_entitlement_id,
                now_ms: input.now_ms,
            })
            .await?;
        record_audit(
            &self.security,
            input.workspace_id,
            Some(app.id),
            AuditActorType::Client,
            Some(subject.id.to_string()),
            "key.recharged",
            Some(&input.client_ip),
            Some(serde_json::json!({
                "license_key_id": key.id,
                "entitlement_id": redeemed.entitlement.id,
                "stacked": existing_entitlement_id.is_some(),
            })),
        )
        .await?;
        Ok(redeemed)
    }
}

#[cfg(test)]
mod tests {
    use super::{format_license_key, random_license_chars, LICENSE_ALPHABET};
    use std::collections::HashSet;

    #[test]
    fn license_generator_format_charset_and_uniqueness() {
        assert_eq!(LICENSE_ALPHABET.len(), 32);
        for forbidden in [b'0', b'O', b'1', b'I'] {
            assert!(!LICENSE_ALPHABET.contains(&forbidden));
        }
        let mut rng = rand::rng();
        let mut seen = HashSet::new();
        for _ in 0..1_000 {
            let chars = random_license_chars(&mut rng);
            assert_eq!(chars.len(), 16);
            assert!(chars.bytes().all(|byte| LICENSE_ALPHABET.contains(&byte)));
            assert!(!chars.contains(['0', 'O', '1', 'I']));
            let key = format_license_key("LZN", &chars);
            let groups: Vec<&str> = key.split('-').collect();
            assert_eq!(groups.len(), 5);
            assert_eq!(groups[0], "LZN");
            assert!(groups[1..].iter().all(|group| group.len() == 4));
            // 80 bits of entropy across 16 chars of a 32-symbol alphabet.
            assert!(seen.insert(chars), "duplicate random key body generated");
        }
        assert_eq!(seen.len(), 1_000);
        // Long prefixes keep the mask intact and fit the 16-char column.
        let fixed_chars = "2345678923456789";
        let long = format_license_key("ABCDEFGHIJKL", fixed_chars);
        assert!(long.starts_with("ABCDEFGHIJKL-"));
        let prefix = super::display_prefix("ABCDEFGHIJKL", "2345");
        assert_eq!(prefix, "ABCDEF-2345-****");
        assert!(prefix.len() <= 16);
        assert!(prefix.ends_with("-****"));
    }
}
