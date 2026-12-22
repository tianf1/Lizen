//! Core domain value objects mirroring `docs/data-model.md` §3.
//!
//! None of these structs ever carries a plaintext private key or plaintext
//! license key. Encrypted columns are surfaced only as opaque `*_enc` strings
//! (or kept inside the storage layer), and keys/tokens only as hashes.

use lizen_proto::{AuthMode, EntitlementKind, HwidFactors, HwidMatchMode, TransportMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::enums::{
    AdminRole, AuditActorType, BlacklistTargetType, ConcurrencyPolicy, DeviceStatus,
    EntitlementStatus, LicenseKeyStatus, PlanTier, RecordStatus, SessionState, SubjectStatus,
    SubjectType,
};
use crate::now_ms;

/// Default page size for paginated queries.
pub const DEFAULT_PAGE_LIMIT: u64 = 50;

// ---------------------------------------------------------------------------
// 3.1 Workspace & Admin
// ---------------------------------------------------------------------------

/// Tenant / deployment workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Globally unique URL slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Plan tier.
    pub plan_tier: PlanTier,
    /// Opaque `JSON` quota configuration.
    pub quota_json: String,
    /// Lifecycle status.
    pub status: RecordStatus,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

impl Workspace {
    /// Creates a new active workspace with a fresh `UUIDv7`.
    #[must_use]
    pub fn new(slug: impl Into<String>, name: impl Into<String>, plan_tier: PlanTier) -> Self {
        Self {
            id: Uuid::now_v7(),
            slug: slug.into(),
            name: name.into(),
            plan_tier,
            quota_json: "{}".to_owned(),
            status: RecordStatus::Active,
            created_at_ms: now_ms(),
        }
    }
}

/// Administrator account. `totp_secret_enc` is always vault ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUser {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace; `None` for platform super-admins.
    pub workspace_id: Option<Uuid>,
    /// Unique login email.
    pub email: String,
    /// `Argon2id` password hash.
    pub password_hash: String,
    /// Administrative role.
    pub role: AdminRole,
    /// Envelope-encrypted `TOTP` secret (`v1:<key_id>:<payload>`), never plaintext.
    pub totp_secret_enc: Option<String>,
    /// Opaque `JSON` list of passkey credentials.
    pub passkey_creds_json: Option<String>,
    /// Lifecycle status.
    pub status: RecordStatus,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Input for creating an administrator; the plaintext `TOTP` secret is sealed by
/// the repository before it reaches the database.
///
/// `Debug` is implemented manually so the plaintext `totp_secret` is never
/// rendered in logs or error messages.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAdminUser {
    /// Owning workspace; `None` for platform super-admins.
    pub workspace_id: Option<Uuid>,
    /// Unique login email.
    pub email: String,
    /// `Argon2id` password hash.
    pub password_hash: String,
    /// Administrative role.
    pub role: AdminRole,
    /// Optional plaintext `TOTP` secret (base32); sealed on write.
    pub totp_secret: Option<String>,
    /// Opaque `JSON` list of passkey credentials.
    pub passkey_creds_json: Option<String>,
    /// Lifecycle status.
    pub status: RecordStatus,
}

impl std::fmt::Debug for NewAdminUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAdminUser")
            .field("workspace_id", &self.workspace_id)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("passkey_creds_json", &self.passkey_creds_json)
            .field("status", &self.status)
            .finish()
    }
}

impl NewAdminUser {
    /// Creates a new active administrator without `2FA` enrolled yet.
    #[must_use]
    pub fn new(
        email: impl Into<String>,
        password_hash: impl Into<String>,
        role: AdminRole,
    ) -> Self {
        Self {
            workspace_id: None,
            email: email.into(),
            password_hash: password_hash.into(),
            role,
            totp_secret: None,
            passkey_creds_json: None,
            status: RecordStatus::Active,
        }
    }
}

// ---------------------------------------------------------------------------
// 3.2 Application
// ---------------------------------------------------------------------------

/// Per-application configuration and public keys.
///
/// Private keys live only in envelope-encrypted form inside the storage layer;
/// loaded key material is returned as `lizen_proto::AppSignKeypair` /
/// `AppKexKeypair` (`[REDACTED]` + `ZeroizeOnDrop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Application {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Display name.
    pub name: String,
    /// Unique slug within the workspace.
    pub slug: String,
    /// Lifecycle status.
    pub status: RecordStatus,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Heartbeat transport mode.
    pub heartbeat_mode: TransportMode,
    /// Heartbeat interval in seconds.
    pub heartbeat_interval_sec: i32,
    /// Hardware fingerprint match mode.
    pub hwid_match_mode: HwidMatchMode,
    /// Fuzzy match threshold percentage (1-100).
    pub hwid_fuzzy_threshold: i16,
    /// Concurrency overflow policy.
    pub concurrency_policy: ConcurrencyPolicy,
    /// Maximum device rebinding count.
    pub unbind_max_count: i32,
    /// Seconds deducted from the entitlement on each rebind.
    pub unbind_deduct_sec: i64,
    /// Maximum offline lease duration in seconds (`0` disables offline leases).
    pub offline_lease_max_sec: i64,
    /// `Ed25519` public key (base64url, 32 bytes).
    pub sign_pub_key: String,
    /// `X25519` public key (base64url, 32 bytes).
    pub kex_pub_key: String,
    /// Latest published version string.
    pub latest_version: Option<String>,
    /// Minimum supported version string.
    pub min_supported_version: Option<String>,
    /// Download URL for updates.
    pub download_url: Option<String>,
    /// Operator announcement markdown.
    pub announcement_md: Option<String>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

/// Input for creating an application; the repository generates and seals the
/// `Ed25519` and `X25519` keypairs automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewApplication {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Display name.
    pub name: String,
    /// Unique slug within the workspace.
    pub slug: String,
    /// Lifecycle status.
    pub status: RecordStatus,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Heartbeat transport mode.
    pub heartbeat_mode: TransportMode,
    /// Heartbeat interval in seconds.
    pub heartbeat_interval_sec: i32,
    /// Hardware fingerprint match mode.
    pub hwid_match_mode: HwidMatchMode,
    /// Fuzzy match threshold percentage (1-100).
    pub hwid_fuzzy_threshold: i16,
    /// Concurrency overflow policy.
    pub concurrency_policy: ConcurrencyPolicy,
    /// Maximum device rebinding count.
    pub unbind_max_count: i32,
    /// Seconds deducted from the entitlement on each rebind.
    pub unbind_deduct_sec: i64,
    /// Maximum offline lease duration in seconds (`0` disables offline leases).
    pub offline_lease_max_sec: i64,
    /// Latest published version string.
    pub latest_version: Option<String>,
    /// Minimum supported version string.
    pub min_supported_version: Option<String>,
    /// Download URL for updates.
    pub download_url: Option<String>,
    /// Operator announcement markdown.
    pub announcement_md: Option<String>,
}

impl NewApplication {
    /// Creates an application with the documented v0.1 defaults.
    #[must_use]
    pub fn new(workspace_id: Uuid, name: impl Into<String>, slug: impl Into<String>) -> Self {
        Self {
            workspace_id,
            name: name.into(),
            slug: slug.into(),
            status: RecordStatus::Active,
            auth_mode: AuthMode::LicenseKey,
            heartbeat_mode: TransportMode::HttpHeartbeat,
            heartbeat_interval_sec: 45,
            hwid_match_mode: HwidMatchMode::Strict,
            hwid_fuzzy_threshold: 70,
            concurrency_policy: ConcurrencyPolicy::RejectNew,
            unbind_max_count: 3,
            unbind_deduct_sec: 0,
            offline_lease_max_sec: 0,
            latest_version: None,
            min_supported_version: None,
            download_url: None,
            announcement_md: None,
        }
    }
}

/// Partial update of an application's policy configuration. `None` leaves a
/// field unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationPolicyUpdate {
    /// New authentication mode.
    pub auth_mode: Option<AuthMode>,
    /// New heartbeat transport mode.
    pub heartbeat_mode: Option<TransportMode>,
    /// New heartbeat interval in seconds.
    pub heartbeat_interval_sec: Option<i32>,
    /// New hardware fingerprint match mode.
    pub hwid_match_mode: Option<HwidMatchMode>,
    /// New fuzzy match threshold percentage.
    pub hwid_fuzzy_threshold: Option<i16>,
    /// New concurrency overflow policy.
    pub concurrency_policy: Option<ConcurrencyPolicy>,
    /// New maximum rebinding count.
    pub unbind_max_count: Option<i32>,
    /// New rebind time deduction in seconds.
    pub unbind_deduct_sec: Option<i64>,
    /// New maximum offline lease duration in seconds.
    pub offline_lease_max_sec: Option<i64>,
    /// New latest version string.
    pub latest_version: Option<String>,
    /// New minimum supported version string.
    pub min_supported_version: Option<String>,
    /// New download URL.
    pub download_url: Option<String>,
    /// New announcement markdown.
    pub announcement_md: Option<String>,
}

// ---------------------------------------------------------------------------
// 3.3 Subject, Entitlement, LicenseKey
// ---------------------------------------------------------------------------

/// Unified subject: either an anonymous single-key holder or a registered user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Subject type.
    pub subject_type: SubjectType,
    /// Unique username for registered users.
    pub username: Option<String>,
    /// Optional email address.
    pub email: Option<String>,
    /// Optional `Argon2id` password hash.
    pub password_hash: Option<String>,
    /// Lifecycle status.
    pub status: SubjectStatus,
    /// Reason for a ban or freeze.
    pub ban_reason: Option<String>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last successful login timestamp (UTC milliseconds).
    pub last_login_at_ms: Option<i64>,
}

/// Input for creating a subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSubject {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Subject type.
    pub subject_type: SubjectType,
    /// Unique username for registered users.
    pub username: Option<String>,
    /// Optional email address.
    pub email: Option<String>,
    /// Optional `Argon2id` password hash.
    pub password_hash: Option<String>,
    /// Lifecycle status.
    pub status: SubjectStatus,
    /// Reason for a ban or freeze.
    pub ban_reason: Option<String>,
}

impl NewSubject {
    /// Creates an active anonymous single-key subject.
    #[must_use]
    pub fn anonymous(workspace_id: Uuid, app_id: Uuid) -> Self {
        Self {
            workspace_id,
            app_id,
            subject_type: SubjectType::AnonymousKey,
            username: None,
            email: None,
            password_hash: None,
            status: SubjectStatus::Active,
            ban_reason: None,
        }
    }

    /// Creates an active registered-user subject.
    #[must_use]
    pub fn registered(
        workspace_id: Uuid,
        app_id: Uuid,
        username: impl Into<String>,
        email: Option<String>,
        password_hash: Option<String>,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            subject_type: SubjectType::RegisteredUser,
            username: Some(username.into()),
            email,
            password_hash,
            status: SubjectStatus::Active,
            ban_reason: None,
        }
    }
}

/// Core authorization entitlement to which devices and sessions attach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlement {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning subject.
    pub subject_id: Uuid,
    /// Plan / package code.
    pub plan_code: String,
    /// Entitlement billing model.
    pub kind: EntitlementKind,
    /// Expiration timestamp (UTC milliseconds); `None` for permanent plans.
    pub expires_at_ms: Option<i64>,
    /// Remaining metered uses (for usage-count plans).
    pub remaining_uses: i64,
    /// Maximum bound devices.
    pub max_devices: i32,
    /// Maximum concurrent sessions.
    pub max_concurrent: i32,
    /// Number of rebinds already consumed.
    pub unbind_used_count: i32,
    /// Lifecycle status.
    pub status: EntitlementStatus,
    /// Opaque `JSON` custom metadata.
    pub custom_meta_json: Option<String>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

/// Input for creating an entitlement directly (administrative grant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewEntitlement {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning subject.
    pub subject_id: Uuid,
    /// Plan / package code.
    pub plan_code: String,
    /// Entitlement billing model.
    pub kind: EntitlementKind,
    /// Expiration timestamp (UTC milliseconds).
    pub expires_at_ms: Option<i64>,
    /// Remaining metered uses.
    pub remaining_uses: i64,
    /// Maximum bound devices.
    pub max_devices: i32,
    /// Maximum concurrent sessions.
    pub max_concurrent: i32,
    /// Lifecycle status.
    pub status: EntitlementStatus,
    /// Opaque `JSON` custom metadata.
    pub custom_meta_json: Option<String>,
}

impl NewEntitlement {
    /// Creates an active entitlement with single-device / single-session limits.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        plan_code: impl Into<String>,
        kind: EntitlementKind,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            subject_id,
            plan_code: plan_code.into(),
            kind,
            expires_at_ms: None,
            remaining_uses: 0,
            max_devices: 1,
            max_concurrent: 1,
            status: EntitlementStatus::Active,
            custom_meta_json: None,
        }
    }
}

/// License key asset row. Only the salted hash and display prefix are stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseKey {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Domain-separated salted SHA-256 digest (`hash_license_key`).
    pub key_hash: String,
    /// Short display prefix, e.g. `LZN-A9F2-...`.
    pub key_prefix: String,
    /// Issuing batch identifier.
    pub batch_id: Uuid,
    /// Entitlement billing model granted by this key.
    pub kind: EntitlementKind,
    /// Granted duration in seconds (for duration plans).
    pub grant_duration_sec: i64,
    /// Granted uses (for usage-count plans).
    pub grant_uses: i64,
    /// Plan / package code.
    pub plan_code: String,
    /// Maximum bound devices granted.
    pub max_devices: i32,
    /// Maximum concurrent sessions granted.
    pub max_concurrent: i32,
    /// Owning agent, if issued through an agent.
    pub agent_id: Option<Uuid>,
    /// Lifecycle status.
    pub status: LicenseKeyStatus,
    /// Subject that redeemed this key.
    pub redeemed_by_subject_id: Option<Uuid>,
    /// Redemption timestamp (UTC milliseconds).
    pub redeemed_at_ms: Option<i64>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Pre-hashed license key input for transactional batch issuance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLicenseKey {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Domain-separated salted SHA-256 digest; plaintext keys never reach storage.
    pub key_hash: String,
    /// Short display prefix.
    pub key_prefix: String,
    /// Issuing batch identifier.
    pub batch_id: Uuid,
    /// Entitlement billing model granted by this key.
    pub kind: EntitlementKind,
    /// Granted duration in seconds (for duration plans).
    pub grant_duration_sec: i64,
    /// Granted uses (for usage-count plans).
    pub grant_uses: i64,
    /// Plan / package code.
    pub plan_code: String,
    /// Maximum bound devices granted.
    pub max_devices: i32,
    /// Maximum concurrent sessions granted.
    pub max_concurrent: i32,
    /// Owning agent, if issued through an agent.
    pub agent_id: Option<Uuid>,
}

impl NewLicenseKey {
    /// Creates an issuance entry with single-device limits and zero grants.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        key_hash: impl Into<String>,
        key_prefix: impl Into<String>,
        batch_id: Uuid,
        kind: EntitlementKind,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            key_hash: key_hash.into(),
            key_prefix: key_prefix.into(),
            batch_id,
            kind,
            grant_duration_sec: 0,
            grant_uses: 0,
            plan_code: "default".to_owned(),
            max_devices: 1,
            max_concurrent: 1,
            agent_id: None,
        }
    }
}

/// Filter and pagination options for listing license keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseKeyQuery {
    /// Restrict to one issuance batch.
    pub batch_id: Option<Uuid>,
    /// Restrict to one lifecycle status.
    pub status: Option<LicenseKeyStatus>,
    /// Page size.
    pub limit: u64,
    /// Row offset.
    pub offset: u64,
}

impl Default for LicenseKeyQuery {
    fn default() -> Self {
        Self {
            batch_id: None,
            status: None,
            limit: DEFAULT_PAGE_LIMIT,
            offset: 0,
        }
    }
}

/// Input for the atomic anti-double-spend redemption transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemLicenseKeyRequest {
    /// Caller's workspace (hard isolation boundary).
    pub workspace_id: Uuid,
    /// Target application inside the workspace.
    pub app_id: Uuid,
    /// License key row to redeem.
    pub license_key_id: Uuid,
    /// Account-recharge mode: existing subject to attach to. `None` creates a
    /// fresh anonymous single-key subject.
    pub existing_subject_id: Option<Uuid>,
    /// Account-recharge mode: existing entitlement to extend. `None` creates a
    /// new entitlement for the subject.
    pub existing_entitlement_id: Option<Uuid>,
    /// Transaction timestamp (UTC milliseconds).
    pub now_ms: i64,
}

impl RedeemLicenseKeyRequest {
    /// Creates an anonymous single-key redemption request stamped with now.
    #[must_use]
    pub fn new(workspace_id: Uuid, app_id: Uuid, license_key_id: Uuid) -> Self {
        Self {
            workspace_id,
            app_id,
            license_key_id,
            existing_subject_id: None,
            existing_entitlement_id: None,
            now_ms: now_ms(),
        }
    }
}

/// Result of a successful atomic redemption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemLicenseKeyResult {
    /// The license key now marked `redeemed`.
    pub license_key: LicenseKey,
    /// The subject that owns the entitlement.
    pub subject: Subject,
    /// The newly created or extended entitlement.
    pub entitlement: Entitlement,
}

// ---------------------------------------------------------------------------
// 3.4 Device bindings & active sessions
// ---------------------------------------------------------------------------

/// Device bound to an entitlement using salted hardware-factor hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBinding {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Entitlement this device is bound to.
    pub entitlement_id: Uuid,
    /// Structured multi-factor hardware hashes (never raw hardware identifiers).
    pub factor_hashes: HwidFactors,
    /// Human-readable device label.
    pub device_label: Option<String>,
    /// Lifecycle status.
    pub status: DeviceStatus,
    /// First-seen timestamp (UTC milliseconds).
    pub first_seen_at_ms: i64,
    /// Last-seen timestamp (UTC milliseconds).
    pub last_seen_at_ms: i64,
    /// Last observed `IP` address.
    pub last_ip: Option<String>,
}

/// Input for binding a new device to an entitlement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDeviceBinding {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Entitlement this device is bound to.
    pub entitlement_id: Uuid,
    /// Structured multi-factor hardware hashes.
    pub factor_hashes: HwidFactors,
    /// Human-readable device label.
    pub device_label: Option<String>,
    /// Last observed `IP` address.
    pub last_ip: Option<String>,
}

impl NewDeviceBinding {
    /// Creates an active binding input.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        factor_hashes: HwidFactors,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            entitlement_id,
            factor_hashes,
            device_label: None,
            last_ip: None,
        }
    }
}

/// Persistent truth row for an active client session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSession {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning entitlement.
    pub entitlement_id: Uuid,
    /// Bound device.
    pub device_id: Uuid,
    /// Transport carrying this session.
    pub transport: TransportMode,
    /// SHA-256 digest of the rotating session token (never the token itself).
    pub token_hash: String,
    /// Monotonic rotation sequence number.
    pub rotation_seq: i32,
    /// Observed client `IP`.
    pub client_ip: Option<String>,
    /// Reported client version.
    pub client_version: Option<String>,
    /// Optional region code.
    pub region_code: Option<String>,
    /// Session state.
    pub state: SessionState,
    /// Last heartbeat timestamp (UTC milliseconds).
    pub last_heartbeat_at_ms: i64,
    /// Session expiry timestamp (UTC milliseconds).
    pub expires_at_ms: i64,
}

/// Input for creating an active session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewActiveSession {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning entitlement.
    pub entitlement_id: Uuid,
    /// Bound device.
    pub device_id: Uuid,
    /// Transport carrying this session.
    pub transport: TransportMode,
    /// SHA-256 digest of the initial session token.
    pub token_hash: String,
    /// Observed client `IP`.
    pub client_ip: Option<String>,
    /// Reported client version.
    pub client_version: Option<String>,
    /// Optional region code.
    pub region_code: Option<String>,
    /// Session expiry timestamp (UTC milliseconds).
    pub expires_at_ms: i64,
}

impl NewActiveSession {
    /// Creates an online session at rotation sequence `0`.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        device_id: Uuid,
        transport: TransportMode,
        token_hash: impl Into<String>,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            entitlement_id,
            device_id,
            transport,
            token_hash: token_hash.into(),
            client_ip: None,
            client_version: None,
            region_code: None,
            expires_at_ms,
        }
    }
}

/// Input for atomic session-token rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenRotation {
    /// Caller's workspace (hard isolation boundary).
    pub workspace_id: Uuid,
    /// Target application inside the workspace.
    pub app_id: Uuid,
    /// Session to rotate.
    pub session_id: Uuid,
    /// Token hash currently persisted; must still match.
    pub expected_token_hash: String,
    /// Rotation sequence currently persisted; must still match.
    pub expected_rotation_seq: i32,
    /// Replacement token hash (must differ from the previous hash).
    pub new_token_hash: String,
    /// New session expiry timestamp (UTC milliseconds).
    pub new_expires_at_ms: i64,
    /// Heartbeat timestamp to record (UTC milliseconds).
    pub now_ms: i64,
}

impl SessionTokenRotation {
    /// Builds a rotation request with an explicit heartbeat timestamp.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        expected_token_hash: impl Into<String>,
        expected_rotation_seq: i32,
        new_token_hash: impl Into<String>,
        new_expires_at_ms: i64,
        now_ms: i64,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            session_id,
            expected_token_hash: expected_token_hash.into(),
            expected_rotation_seq,
            new_token_hash: new_token_hash.into(),
            new_expires_at_ms,
            now_ms,
        }
    }
}

/// Input for the atomic device-rebind transaction (`apply_rebind_atomic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRebindRequest {
    /// Caller's workspace (hard isolation boundary).
    pub workspace_id: Uuid,
    /// Target application inside the workspace.
    pub app_id: Uuid,
    /// Entitlement whose device is being rebound.
    pub entitlement_id: Uuid,
    /// Active device to unbind (typically the oldest binding).
    pub old_device_id: Uuid,
    /// Hardware-factor hashes of the replacement device.
    pub new_factor_hashes: HwidFactors,
    /// Optional human-readable label for the replacement device.
    pub new_device_label: Option<String>,
    /// Optional last IP for the replacement device.
    pub new_last_ip: Option<String>,
    /// Application's `unbind_max_count`; the transaction requires
    /// `unbind_used_count < max_unbind_count` before incrementing.
    pub max_unbind_count: i32,
    /// Seconds to deduct from duration-based entitlements.
    pub deduct_sec: i64,
    /// Transaction timestamp (UTC milliseconds).
    pub now_ms: i64,
}

/// Result of a successful atomic rebind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRebindResult {
    /// `unbind_used_count` after incrementing.
    pub unbind_used_count: i32,
    /// Entitlement after the optional time deduction.
    pub entitlement: Entitlement,
    /// The device that was marked `unbound`.
    pub unbound_device_id: Uuid,
    /// The newly inserted active device binding.
    pub new_device: DeviceBinding,
    /// Sessions of the old device that were marked `kicked`.
    pub kicked_session_ids: Vec<Uuid>,
}

// ---------------------------------------------------------------------------
// 3.6 Blacklist & Audit
// ---------------------------------------------------------------------------

/// Blacklist entry targeting an `IP`, `CIDR`, `HWID` factor hash, or subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlacklistEntry {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application; `None` means workspace-global.
    pub app_id: Option<Uuid>,
    /// Kind of target value.
    pub target_type: BlacklistTargetType,
    /// Target value (`IP`, `CIDR`, factor digest, or subject id).
    pub target_value: String,
    /// Reason recorded by the operator.
    pub reason: Option<String>,
    /// Optional expiry timestamp (UTC milliseconds).
    pub expires_at_ms: Option<i64>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Input for adding a blacklist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewBlacklistEntry {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application; `None` means workspace-global.
    pub app_id: Option<Uuid>,
    /// Kind of target value.
    pub target_type: BlacklistTargetType,
    /// Target value.
    pub target_value: String,
    /// Reason recorded by the operator.
    pub reason: Option<String>,
    /// Optional expiry timestamp (UTC milliseconds).
    pub expires_at_ms: Option<i64>,
}

impl NewBlacklistEntry {
    /// Creates a non-expiring blacklist entry.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        target_type: BlacklistTargetType,
        target_value: impl Into<String>,
    ) -> Self {
        Self {
            workspace_id,
            app_id,
            target_type,
            target_value: target_value.into(),
            reason: None,
            expires_at_ms: None,
        }
    }
}

/// Append-only audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Related application, if any.
    pub app_id: Option<Uuid>,
    /// Kind of actor.
    pub actor_type: AuditActorType,
    /// Actor identifier (admin id, agent id, subject id, or system component).
    pub actor_id: Option<String>,
    /// Event type discriminator.
    pub event_type: String,
    /// Source `IP` address.
    pub ip: Option<String>,
    /// Source region.
    pub region: Option<String>,
    /// Opaque `JSON` detail payload.
    pub detail_json: Option<String>,
    /// Event timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

impl AuditLog {
    /// Creates a new audit entry stamped with a fresh `UUIDv7` and current time.
    #[must_use]
    pub fn new(
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        actor_type: AuditActorType,
        actor_id: Option<String>,
        event_type: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            workspace_id,
            app_id,
            actor_type,
            actor_id,
            event_type: event_type.into(),
            ip: None,
            region: None,
            detail_json: None,
            created_at_ms: now_ms(),
        }
    }
}

/// Filter and pagination options for descending audit log queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogQuery {
    /// Restrict to one application; `None` returns workspace-wide logs.
    pub app_id: Option<Uuid>,
    /// Page size.
    pub limit: u64,
    /// Row offset.
    pub offset: u64,
}

impl Default for AuditLogQuery {
    fn default() -> Self {
        Self {
            app_id: None,
            limit: DEFAULT_PAGE_LIMIT,
            offset: 0,
        }
    }
}
