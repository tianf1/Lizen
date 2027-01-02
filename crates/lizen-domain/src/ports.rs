//! Dyn-safe async port traits implemented by `lizen-storage`.
//!
//! Every repository query is scoped by `workspace_id` to prevent cross-tenant
//! access. The sole exception is `ApplicationRepo::load_app_keypairs`, whose
//! signature is fixed by the T03 contract: it is an internal key-loading
//! primitive called only after the caller has already authorized `app_id`.

use std::time::Duration;

use async_trait::async_trait;
use lizen_proto::{AppKexKeypair, AppSignKeypair};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::cloudfn::{
    CloudFnExecOutput, CloudFnExecRequest, CloudFunction, CloudFunctionRevision, CloudKvEntry,
    CreateCloudFunction, RemoteVar, UpdateCloudFunction, UpsertRemoteVar,
};
use crate::enums::{
    BlacklistTargetType, DeviceStatus, EntitlementStatus, LicenseKeyStatus, SessionState,
    SubjectStatus,
};
use crate::error::DomainResult;
use crate::models::{
    ActiveSession, AdminUser, Application, ApplicationPolicyUpdate, ApplyRebindRequest,
    ApplyRebindResult, AuditLog, AuditLogQuery, BlacklistEntry, DeviceBinding, Entitlement,
    LicenseKey, LicenseKeyQuery, NewActiveSession, NewAdminUser, NewApplication, NewBlacklistEntry,
    NewDeviceBinding, NewEntitlement, NewLicenseKey, NewSubject, RedeemLicenseKeyRequest,
    RedeemLicenseKeyResult, SessionTokenRotation, Subject, Workspace,
};
use crate::risk::{
    CreateRiskRule, NewRiskEvent, RiskEvent, RiskEventQuery, RiskRule, RiskRuleType, UpdateRiskRule,
};
use crate::state::{OnlineSessionSnapshot, RateLimitDecision, SessionPushEvent};

/// Ephemeral state port (nonce replay protection, rate limits, online session
/// index, and real-time session command pub/sub).
#[async_trait]
pub trait StateStore: Send + Sync {
    /// Atomically records `(app_id, nonce)` if absent and returns `true`.
    /// Returns `false` when the nonce already exists (replay).
    async fn check_and_record_nonce(
        &self,
        app_id: Uuid,
        nonce: &[u8; 16],
        ttl: Duration,
    ) -> DomainResult<bool>;

    /// Atomically consumes one unit of quota from `bucket_key` within a fixed
    /// window of `window`.
    async fn check_rate_limit(
        &self,
        bucket_key: &str,
        max_requests: u64,
        window: Duration,
    ) -> DomainResult<RateLimitDecision>;

    /// Inspects the current fixed-window state without consuming quota.
    async fn peek_rate_limit(
        &self,
        bucket_key: &str,
        max_requests: u64,
        window: Duration,
    ) -> DomainResult<RateLimitDecision>;

    /// Clears a rate-limit bucket (a missing bucket is a successful no-op).
    async fn reset_rate_limit(&self, bucket_key: &str) -> DomainResult<()>;

    /// Atomically releases one previously reserved unit from `bucket_key`
    /// (saturating at zero; missing or expired buckets are a no-op).
    async fn release_rate_limit(&self, bucket_key: &str) -> DomainResult<()>;

    /// Inserts or refreshes an online session snapshot with a `TTL`.
    async fn upsert_online_session(
        &self,
        session: OnlineSessionSnapshot,
        ttl: Duration,
    ) -> DomainResult<()>;

    /// Returns a live online session snapshot, or `None` if absent/expired.
    async fn get_online_session(
        &self,
        app_id: Uuid,
        session_id: Uuid,
    ) -> DomainResult<Option<OnlineSessionSnapshot>>;

    /// Removes an online session snapshot if present.
    async fn remove_online_session(&self, app_id: Uuid, session_id: Uuid) -> DomainResult<()>;

    /// Lists all non-expired online sessions of an application.
    async fn list_online_sessions(&self, app_id: Uuid) -> DomainResult<Vec<OnlineSessionSnapshot>>;

    /// Publishes a real-time control event to every subscriber of `event.app_id`.
    async fn publish_session_command(&self, event: SessionPushEvent) -> DomainResult<()>;

    /// Subscribes to real-time control events of one application.
    fn subscribe_session_commands(&self, app_id: Uuid) -> broadcast::Receiver<SessionPushEvent>;
}

/// Workspace repository.
#[async_trait]
pub trait WorkspaceRepo: Send + Sync {
    /// Creates a workspace; fails with `AlreadyExists` on duplicate slug.
    async fn create_workspace(&self, workspace: &Workspace) -> DomainResult<Workspace>;

    /// Looks up a workspace by id.
    async fn get_workspace(&self, workspace_id: Uuid) -> DomainResult<Option<Workspace>>;

    /// Looks up a workspace by slug.
    async fn get_workspace_by_slug(&self, slug: &str) -> DomainResult<Option<Workspace>>;
}

/// Administrator repository.
#[async_trait]
pub trait AdminRepo: Send + Sync {
    /// Creates an administrator, sealing `totp_secret` with the vault if present.
    async fn create_admin(&self, new: &NewAdminUser) -> DomainResult<AdminUser>;

    /// Looks up an administrator by unique email.
    async fn find_admin_by_email(&self, email: &str) -> DomainResult<Option<AdminUser>>;

    /// Seals and stores (or clears) an administrator's `TOTP` secret.
    async fn update_admin_totp_secret(
        &self,
        admin_id: Uuid,
        totp_secret: Option<&str>,
    ) -> DomainResult<()>;

    /// Loads and decrypts an administrator's `TOTP` secret, if enrolled.
    async fn load_admin_totp_secret(&self, admin_id: Uuid) -> DomainResult<Option<String>>;

    /// Looks up an administrator by id.
    async fn find_admin_by_id(&self, admin_id: Uuid) -> DomainResult<Option<AdminUser>>;

    /// Replaces (or clears) an administrator's passkey credential JSON.
    async fn update_admin_passkeys(
        &self,
        admin_id: Uuid,
        passkey_creds_json: Option<&str>,
    ) -> DomainResult<()>;

    /// Counts all administrators (used by one-time bootstrap guards).
    async fn count_admins(&self) -> DomainResult<u64>;
}

/// Application repository (key generation, envelope-encrypted private keys and
/// policy configuration).
#[async_trait]
pub trait ApplicationRepo: Send + Sync {
    /// Creates an application, generating `Ed25519` + `X25519` keypairs and storing
    /// the private keys envelope-encrypted.
    async fn create_application(&self, new: &NewApplication) -> DomainResult<Application>;

    /// Looks up an application scoped to `workspace_id`.
    async fn find_application(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Option<Application>>;

    /// Looks up an application by `(workspace_id, slug)`.
    async fn find_application_by_slug(
        &self,
        workspace_id: Uuid,
        slug: &str,
    ) -> DomainResult<Option<Application>>;

    /// Loads and decrypts the signing and key-exchange keypairs of an application.
    async fn load_app_keypairs(
        &self,
        app_id: Uuid,
    ) -> DomainResult<(AppSignKeypair, AppKexKeypair)>;

    /// Applies a partial policy update scoped to `workspace_id`.
    async fn update_application_policy(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        update: &ApplicationPolicyUpdate,
    ) -> DomainResult<Application>;

    /// Resolves an application solely by its public `app_id`.
    ///
    /// Intended only for the Wire v1 public client entry, where `app_id` comes
    /// from the authenticated envelope and the owning `workspace_id` must be
    /// derived before any tenant-scoped operation.
    async fn find_application_by_id(&self, app_id: Uuid) -> DomainResult<Option<Application>>;

    /// Lists all applications of a workspace (for the future Admin API).
    async fn list_applications(&self, workspace_id: Uuid) -> DomainResult<Vec<Application>>;
}

/// Licensing repository: license keys, subjects, and entitlements.
#[async_trait]
pub trait LicensingRepo: Send + Sync {
    /// Transactionally inserts a batch of pre-hashed license keys.
    async fn create_license_keys_batch(
        &self,
        keys: &[NewLicenseKey],
    ) -> DomainResult<Vec<LicenseKey>>;

    /// Lists license keys of an application with optional batch/status filters
    /// and pagination.
    async fn list_license_keys(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        query: &LicenseKeyQuery,
    ) -> DomainResult<Vec<LicenseKey>>;

    /// Looks up one license key scoped to `(workspace_id, app_id)`.
    async fn get_license_key(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        license_key_id: Uuid,
    ) -> DomainResult<Option<LicenseKey>>;

    /// Freezes, unfreezes, or revokes a license key scoped to the workspace.
    async fn update_license_key_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        license_key_id: Uuid,
        new_status: LicenseKeyStatus,
    ) -> DomainResult<LicenseKey>;

    /// Atomically redeems a license key and creates/extends its entitlement in
    /// a single database transaction (anti-double-spend red line).
    async fn redeem_license_key_atomic(
        &self,
        request: &RedeemLicenseKeyRequest,
    ) -> DomainResult<RedeemLicenseKeyResult>;

    /// Creates a subject scoped to `(workspace_id, app_id)`.
    async fn create_subject(&self, new: &NewSubject) -> DomainResult<Subject>;

    /// Looks up a subject by id scoped to `(workspace_id, app_id)`.
    async fn get_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<Option<Subject>>;

    /// Looks up a subject by username scoped to `(workspace_id, app_id)`.
    async fn find_subject_by_username(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        username: &str,
    ) -> DomainResult<Option<Subject>>;

    /// Updates a subject's status and optional ban reason.
    async fn update_subject_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        status: SubjectStatus,
        ban_reason: Option<&str>,
    ) -> DomainResult<Subject>;

    /// Deletes a subject scoped to `(workspace_id, app_id)`; cascades to its
    /// entitlements.
    async fn delete_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<bool>;

    /// Creates an entitlement directly (administrative grant).
    async fn create_entitlement(&self, new: &NewEntitlement) -> DomainResult<Entitlement>;

    /// Looks up an entitlement by id scoped to `(workspace_id, app_id)`.
    async fn get_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Option<Entitlement>>;

    /// Lists all entitlements held by a subject.
    async fn list_entitlements_by_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<Vec<Entitlement>>;

    /// Updates an entitlement's lifecycle status.
    async fn update_entitlement_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        status: EntitlementStatus,
    ) -> DomainResult<Entitlement>;

    /// Deletes an entitlement scoped to `(workspace_id, app_id)`.
    async fn delete_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<bool>;
    /// Finds a license key by its salted hash inside `(workspace_id, app_id)`.
    async fn find_license_key_by_hash(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        key_hash: &str,
    ) -> DomainResult<Option<LicenseKey>>;

    /// Lists subjects of an application with limit/offset pagination.
    async fn list_subjects(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        limit: u64,
        offset: u64,
    ) -> DomainResult<Vec<Subject>>;

    /// Updates a subject's `last_login_at_ms`.
    async fn update_subject_last_login(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<()>;

    /// Atomically deducts `amount` uses from a usage-count entitlement.
    ///
    /// Performed as a single conditional `UPDATE` guarded by
    /// `remaining_uses >= amount AND status = 'active'`, so concurrent
    /// consumers can never overdraw the quota below zero.
    async fn consume_entitlement_usage(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        amount: i64,
        now_ms: i64,
    ) -> DomainResult<Entitlement>;

    /// Atomically performs a device rebind in one database transaction:
    /// enforces `unbind_used_count < max_unbind_count`, increments the counter,
    /// deducts `deduct_sec` from duration entitlements, marks the old device
    /// `Unbound`, inserts the new binding, and kicks the old device's online
    /// sessions.
    async fn apply_rebind_atomic(
        &self,
        req: &ApplyRebindRequest,
    ) -> DomainResult<ApplyRebindResult>;
}

/// Device binding and active session repository.
#[async_trait]
pub trait SessionRepo: Send + Sync {
    /// Creates an active device binding.
    async fn create_device_binding(&self, new: &NewDeviceBinding) -> DomainResult<DeviceBinding>;

    /// Lists active device bindings of an entitlement.
    async fn list_active_devices(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<DeviceBinding>>;

    /// Updates a device binding's status.
    async fn update_device_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        device_id: Uuid,
        status: DeviceStatus,
    ) -> DomainResult<DeviceBinding>;

    /// Atomically increments `entitlements.unbind_used_count` and returns the
    /// new count.
    async fn increment_unbind_count(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<i32>;

    /// Creates an online session at rotation sequence `0`.
    async fn create_active_session(&self, new: &NewActiveSession) -> DomainResult<ActiveSession>;

    /// Looks up a session scoped to `(workspace_id, app_id)`.
    async fn get_active_session(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
    ) -> DomainResult<Option<ActiveSession>>;

    /// Atomically rotates a session token: succeeds only when the stored
    /// `token_hash` and `rotation_seq` still equal the expected values and the
    /// session is still `online`.
    async fn rotate_session_token(
        &self,
        rotation: &SessionTokenRotation,
    ) -> DomainResult<ActiveSession>;

    /// Marks an online session `kicked` or `expired` (kicked/expired sessions
    /// can never be resurrected back to `online`).
    async fn update_session_state(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        state: SessionState,
    ) -> DomainResult<ActiveSession>;

    /// Lists all online sessions of an application.
    async fn list_active_sessions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<ActiveSession>>;

    /// Lists online sessions of one entitlement ordered oldest-first
    /// (`id` ascending, which for `UUIDv7` is creation order).
    async fn list_active_sessions_by_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<ActiveSession>>;

    /// Updates a device binding's `last_seen_at_ms` and optional `last_ip`.
    async fn update_device_last_seen(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        device_id: Uuid,
        last_ip: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<()>;

    /// Marks every online session of an entitlement as `kicked` and returns
    /// their session ids (for `StateStore` cleanup and `Kick` broadcasts).
    async fn kick_sessions_by_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<Uuid>>;
}

/// Blacklist and append-only audit log repository.
#[async_trait]
pub trait SecurityRepo: Send + Sync {
    /// Adds a blacklist entry.
    async fn add_blacklist_entry(&self, new: &NewBlacklistEntry) -> DomainResult<BlacklistEntry>;

    /// Removes a blacklist entry scoped to the caller's workspace.
    async fn remove_blacklist_entry(
        &self,
        workspace_id: Uuid,
        entry_id: Uuid,
    ) -> DomainResult<bool>;

    /// Finds the first non-expired blacklist entry matching the target for the
    /// application or workspace-global scope.
    async fn find_blacklist_match(
        &self,
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        target_type: BlacklistTargetType,
        target_value: &str,
        now_ms: i64,
    ) -> DomainResult<Option<BlacklistEntry>>;

    /// Lists blacklist entries of a workspace, optionally filtered by app
    /// (`None` returns workspace-global entries plus all application entries
    /// only when `include_global` is true).
    async fn list_blacklist_entries(
        &self,
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        include_global: bool,
    ) -> DomainResult<Vec<BlacklistEntry>>;

    /// Appends an audit log entry (there are no update or delete methods, by
    /// design, preserving append-only semantics).
    async fn append_audit_log(&self, entry: &AuditLog) -> DomainResult<AuditLog>;

    /// Lists audit logs newest-first with offset/limit pagination.
    async fn list_audit_logs(
        &self,
        workspace_id: Uuid,
        query: &AuditLogQuery,
    ) -> DomainResult<Vec<AuditLog>>;
}

/// Cloud function persistence: encrypted remote variables, versioned cloud
/// functions with immutable revision history, and application-scoped `KV`.
///
/// Every method is mandatory tenant-scoped by `(workspace_id, app_id)`.
#[async_trait]
pub trait CloudFnRepo: Send + Sync {
    /// Creates or updates a remote variable, sealing the value when `is_secret`.
    async fn upsert_remote_var(&self, input: &UpsertRemoteVar) -> DomainResult<RemoteVar>;

    /// Lists all remote variables of an application with decrypted values.
    async fn list_remote_vars(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<RemoteVar>>;

    /// Looks up one remote variable with a decrypted value.
    async fn get_remote_var(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        var_key: &str,
    ) -> DomainResult<Option<RemoteVar>>;

    /// Deletes a remote variable; returns whether a row was removed.
    async fn delete_remote_var(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        var_key: &str,
    ) -> DomainResult<bool>;

    /// Creates a cloud function at version `1` and records revision `1` in one
    /// transaction.
    async fn create_cloud_function(
        &self,
        input: &CreateCloudFunction,
    ) -> DomainResult<CloudFunction>;

    /// Looks up a cloud function scoped to `(workspace_id, app_id)`.
    async fn get_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<Option<CloudFunction>>;

    /// Looks up a cloud function by unique `(app_id, name)`.
    async fn find_cloud_function_by_name(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        name: &str,
    ) -> DomainResult<Option<CloudFunction>>;

    /// Lists cloud functions of an application ordered by name.
    async fn list_cloud_functions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<CloudFunction>>;

    /// Partially updates a cloud function. Code or limit changes increment
    /// `version` and append a revision in the same transaction.
    async fn update_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
        update: &UpdateCloudFunction,
    ) -> DomainResult<CloudFunction>;

    /// Deletes a cloud function and its revision history; returns whether a
    /// row was removed.
    async fn delete_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<bool>;

    /// Lists immutable revisions newest-version-first.
    async fn list_cloud_function_revisions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<Vec<CloudFunctionRevision>>;

    /// Restores a historical revision as a new monotonically increasing
    /// version while preserving the complete immutable history.
    async fn rollback_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
        version: i32,
        admin_id: Option<Uuid>,
    ) -> DomainResult<CloudFunction>;

    /// Reads one non-expired `KV` entry (`expires_at_ms <= now_ms` is `None`).
    async fn get_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
        now_ms: i64,
    ) -> DomainResult<Option<CloudKvEntry>>;

    /// Writes or overwrites a `KV` entry after purging expired rows and
    /// enforcing `max_keys` for the application.
    async fn set_cloud_kv(
        &self,
        entry: &CloudKvEntry,
        max_keys: u64,
        now_ms: i64,
    ) -> DomainResult<CloudKvEntry>;

    /// Deletes one `KV` entry; returns whether a row was removed.
    async fn delete_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
    ) -> DomainResult<bool>;

    /// Lists non-expired `KV` entries ordered by `kv_key` ascending with
    /// limit/offset pagination.
    async fn list_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
        limit: u64,
        offset: u64,
    ) -> DomainResult<Vec<CloudKvEntry>>;

    /// Counts non-expired `KV` entries of an application.
    async fn count_active_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<u64>;
}

/// Risk rule and append-only risk event persistence.
///
/// Every method is tenant-scoped by `(workspace_id, app_id)`.
#[async_trait]
pub trait RiskRepo: Send + Sync {
    /// Creates a risk rule after atomically enforcing `max_rules` for the
    /// application. Fails with `NotFound { entity: "application" }` when the
    /// parent application does not exist in `input.workspace_id`, and with
    /// `RiskRuleLimitExceeded { max_rules }` when the quota is exhausted.
    async fn create_risk_rule(
        &self,
        input: &CreateRiskRule,
        max_rules: u64,
    ) -> DomainResult<RiskRule>;

    /// Looks up one risk rule scoped to `(workspace_id, app_id)`.
    async fn get_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<Option<RiskRule>>;

    /// Lists all risk rules of an application ordered by creation time.
    async fn list_risk_rules(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<RiskRule>>;

    /// Lists enabled risk rules of one type ordered by creation time.
    async fn list_enabled_risk_rules_by_type(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_type: RiskRuleType,
    ) -> DomainResult<Vec<RiskRule>>;

    /// Partially updates a risk rule (`rule_type` is immutable; a threshold
    /// update is validated against the existing rule type).
    async fn update_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
        update: &UpdateRiskRule,
    ) -> DomainResult<RiskRule>;

    /// Deletes a risk rule scoped to `(workspace_id, app_id)`; returns whether
    /// a row was removed. Existing risk events keep their history with
    /// `rule_id` set to `NULL`.
    async fn delete_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<bool>;

    /// Appends one risk event (append-only, no update/delete methods).
    async fn append_risk_event(&self, event: &NewRiskEvent) -> DomainResult<RiskEvent>;

    /// Lists risk events newest-first (`created_at_ms DESC, id DESC`) with
    /// optional rule type / action / subject filters and pagination.
    async fn list_risk_events(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        query: &RiskEventQuery,
    ) -> DomainResult<Vec<RiskEvent>>;
}

/// Isolated cloud function execution port implemented by `lizen-cloudfn`.
#[async_trait]
pub trait CloudFnPort: Send + Sync {
    /// Executes a cloud function inside a bounded, isolated sandbox.
    async fn execute(&self, request: CloudFnExecRequest) -> DomainResult<CloudFnExecOutput>;
}
