//! Authenticated Admin REST API implementing the T05 hard contract.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use lizen_domain::{
    ActiveSession, Application, ApplicationPolicyUpdate, AuditLogQuery, AuthMode, BlacklistEntry,
    BlacklistTargetType, ConcurrencyPolicy, DeviceBinding, DeviceStatus, Entitlement,
    EntitlementKind, HwidFactors, HwidMatchMode, IssueOfflineLeaseInput, LicenseKey,
    LicenseKeyQuery, LicenseKeyStatus, MintKeyBatchInput, NewApplication, NewBlacklistEntry,
    Subject, SubjectStatus, TransportMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AdminContext;
use crate::error::ApiError;
use crate::extract::{client_ip, ApiJson, ApiPath, ApiQuery};
use crate::state::AppState;

const MAX_PAGE_LIMIT: u64 = 200;
const DEFAULT_PAGE_LIMIT: u64 = 50;

fn page(limit: Option<u64>, offset: Option<u64>) -> (u64, u64) {
    (
        limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, MAX_PAGE_LIMIT),
        offset.unwrap_or(0),
    )
}

fn default_plan_code() -> String {
    "default".to_owned()
}

const fn default_one() -> i32 {
    1
}

fn invalid_input(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("INVALID_INPUT", message)
}

fn validate_len(field: &str, value: &str, max_chars: usize) -> Result<(), ApiError> {
    if value.chars().count() > max_chars {
        return Err(invalid_input(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    Ok(())
}

fn validate_application_name_slug(name: &str, slug: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() || name.chars().count() > 128 {
        return Err(invalid_input("name must be 1..=128 non-empty characters"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid_input("name must not contain control characters"));
    }
    if slug.trim().is_empty()
        || slug.chars().count() > 64
        || slug.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid_input(
            "slug must be 1..=64 characters without whitespace",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_app_policy(
    heartbeat_interval_sec: Option<i32>,
    hwid_fuzzy_threshold: Option<i16>,
    unbind_max_count: Option<i32>,
    unbind_deduct_sec: Option<i64>,
    offline_lease_max_sec: Option<i64>,
    latest_version: Option<&str>,
    min_supported_version: Option<&str>,
    download_url: Option<&str>,
    announcement_md: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(interval) = heartbeat_interval_sec {
        if !(15..=300).contains(&interval) {
            return Err(invalid_input(
                "heartbeat_interval_sec must be within 15..=300",
            ));
        }
    }
    if let Some(threshold) = hwid_fuzzy_threshold {
        if !(1..=100).contains(&threshold) {
            return Err(invalid_input("hwid_fuzzy_threshold must be within 1..=100"));
        }
    }
    if unbind_max_count.is_some_and(|value| value < 0) {
        return Err(invalid_input("unbind_max_count must not be negative"));
    }
    if unbind_deduct_sec.is_some_and(|value| value < 0) {
        return Err(invalid_input("unbind_deduct_sec must not be negative"));
    }
    if offline_lease_max_sec.is_some_and(|value| value < 0) {
        return Err(invalid_input("offline_lease_max_sec must not be negative"));
    }
    if let Some(value) = latest_version {
        validate_len("latest_version", value, 64)?;
    }
    if let Some(value) = min_supported_version {
        validate_len("min_supported_version", value, 64)?;
    }
    if let Some(value) = download_url {
        validate_len("download_url", value, 512)?;
    }
    if let Some(value) = announcement_md {
        validate_len("announcement_md", value, 64 * 1024)?;
    }
    Ok(())
}

fn validate_cidr(value: &str) -> Result<(), ApiError> {
    let Some((network, prefix)) = value.trim().split_once('/') else {
        return Err(invalid_input(
            "cidr target_value must use <ip>/<prefix> format",
        ));
    };
    let address = network
        .parse::<IpAddr>()
        .map_err(|_| invalid_input("cidr contains an invalid network address"))?;
    let prefix = prefix
        .parse::<u32>()
        .map_err(|_| invalid_input("cidr contains an invalid prefix length"))?;
    let maximum = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > maximum {
        return Err(invalid_input("cidr prefix length exceeds address family"));
    }
    Ok(())
}

fn validate_blacklist_target(
    target_type: BlacklistTargetType,
    value: &str,
) -> Result<(), ApiError> {
    if value.trim().is_empty() {
        return Err(invalid_input("blacklist target_value must not be empty"));
    }
    validate_len("target_value", value, 255)?;
    match target_type {
        BlacklistTargetType::Ip => {
            value
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| invalid_input("target_value is not a valid IP address"))?;
        }
        BlacklistTargetType::Cidr => validate_cidr(value)?,
        BlacklistTargetType::Subject => {
            Uuid::parse_str(value.trim())
                .map_err(|_| invalid_input("target_value is not a valid subject UUID"))?;
        }
        BlacklistTargetType::HwidFactor => {}
    }
    Ok(())
}

pub(crate) async fn ensure_app(
    state: &Arc<AppState>,
    workspace_id: Uuid,
    app_id: Uuid,
) -> Result<Application, ApiError> {
    state
        .applications
        .find_application(workspace_id, app_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?
        .ok_or_else(|| ApiError::not_found("application not found"))
}

/// Sanitized license key DTO: removes `key_hash` and never includes plaintext.
#[derive(Debug, Clone, Serialize)]
pub struct LicenseKeyDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Display prefix.
    pub key_prefix: String,
    /// Issuance batch id.
    pub batch_id: Uuid,
    /// Grant kind.
    pub kind: EntitlementKind,
    /// Granted duration seconds.
    pub grant_duration_sec: i64,
    /// Granted uses.
    pub grant_uses: i64,
    /// Plan code.
    pub plan_code: String,
    /// Maximum devices.
    pub max_devices: i32,
    /// Maximum concurrent sessions.
    pub max_concurrent: i32,
    /// Optional agent id.
    pub agent_id: Option<Uuid>,
    /// Lifecycle status.
    pub status: LicenseKeyStatus,
    /// Redeeming subject id.
    pub redeemed_by_subject_id: Option<Uuid>,
    /// Redemption timestamp.
    pub redeemed_at_ms: Option<i64>,
    /// Creation timestamp.
    pub created_at_ms: i64,
}

impl From<&LicenseKey> for LicenseKeyDto {
    fn from(key: &LicenseKey) -> Self {
        Self {
            id: key.id,
            workspace_id: key.workspace_id,
            app_id: key.app_id,
            key_prefix: key.key_prefix.clone(),
            batch_id: key.batch_id,
            kind: key.kind,
            grant_duration_sec: key.grant_duration_sec,
            grant_uses: key.grant_uses,
            plan_code: key.plan_code.clone(),
            max_devices: key.max_devices,
            max_concurrent: key.max_concurrent,
            agent_id: key.agent_id,
            status: key.status,
            redeemed_by_subject_id: key.redeemed_by_subject_id,
            redeemed_at_ms: key.redeemed_at_ms,
            created_at_ms: key.created_at_ms,
        }
    }
}

/// Sanitized subject DTO: removes `password_hash`.
#[derive(Debug, Clone, Serialize)]
pub struct SubjectDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Subject type.
    pub subject_type: lizen_domain::SubjectType,
    /// Username, if registered.
    pub username: Option<String>,
    /// Email, if present.
    pub email: Option<String>,
    /// Lifecycle status.
    pub status: SubjectStatus,
    /// Ban/freeze reason.
    pub ban_reason: Option<String>,
    /// Creation timestamp.
    pub created_at_ms: i64,
    /// Last login timestamp.
    pub last_login_at_ms: Option<i64>,
}

impl From<&Subject> for SubjectDto {
    fn from(subject: &Subject) -> Self {
        Self {
            id: subject.id,
            workspace_id: subject.workspace_id,
            app_id: subject.app_id,
            subject_type: subject.subject_type,
            username: subject.username.clone(),
            email: subject.email.clone(),
            status: subject.status,
            ban_reason: subject.ban_reason.clone(),
            created_at_ms: subject.created_at_ms,
            last_login_at_ms: subject.last_login_at_ms,
        }
    }
}

/// Subject DTO with its associated entitlements.
#[derive(Debug, Clone, Serialize)]
pub struct SubjectWithEntitlements {
    /// Sanitized subject fields.
    #[serde(flatten)]
    pub subject: SubjectDto,
    /// Entitlements held by the subject.
    pub entitlements: Vec<Entitlement>,
}

/// Sanitized active session DTO: removes `token_hash`.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveSessionDto {
    /// Session id.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning entitlement.
    pub entitlement_id: Uuid,
    /// Bound device.
    pub device_id: Uuid,
    /// Transport mode.
    pub transport: TransportMode,
    /// Rotation sequence.
    pub rotation_seq: i32,
    /// Observed client IP.
    pub client_ip: Option<String>,
    /// Reported client version.
    pub client_version: Option<String>,
    /// Optional region code.
    pub region_code: Option<String>,
    /// Session state.
    pub state: lizen_domain::SessionState,
    /// Last heartbeat timestamp.
    pub last_heartbeat_at_ms: i64,
    /// Expiry timestamp.
    pub expires_at_ms: i64,
}

impl From<&ActiveSession> for ActiveSessionDto {
    fn from(session: &ActiveSession) -> Self {
        Self {
            id: session.id,
            workspace_id: session.workspace_id,
            app_id: session.app_id,
            entitlement_id: session.entitlement_id,
            device_id: session.device_id,
            transport: session.transport,
            rotation_seq: session.rotation_seq,
            client_ip: session.client_ip.clone(),
            client_version: session.client_version.clone(),
            region_code: session.region_code.clone(),
            state: session.state,
            last_heartbeat_at_ms: session.last_heartbeat_at_ms,
            expires_at_ms: session.expires_at_ms,
        }
    }
}

/// `GET /api/v1/admin/overview`.
pub async fn overview(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let counts = state
        .store
        .workspace_overview_counts(workspace_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let recent = state
        .security
        .list_audit_logs(
            workspace_id,
            &AuditLogQuery {
                app_id: None,
                limit: 10,
                offset: 0,
            },
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({
        "counts": counts,
        "recent_audit_logs": recent,
    })))
}

/// `GET /api/v1/admin/apps`.
pub async fn list_apps(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let apps = state
        .applications
        .list_applications(workspace_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({"apps": apps})))
}

/// Request body for `POST /api/v1/admin/apps`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateAppRequest {
    /// Display name.
    pub name: String,
    /// Workspace-unique slug.
    pub slug: String,
    /// Optional authentication mode.
    #[serde(default)]
    pub auth_mode: Option<AuthMode>,
    /// Optional heartbeat transport mode.
    #[serde(default)]
    pub heartbeat_mode: Option<TransportMode>,
    /// Optional heartbeat interval seconds.
    #[serde(default)]
    pub heartbeat_interval_sec: Option<i32>,
    /// Optional HWID matching mode.
    #[serde(default)]
    pub hwid_match_mode: Option<HwidMatchMode>,
    /// Optional fuzzy threshold percentage.
    #[serde(default)]
    pub hwid_fuzzy_threshold: Option<i16>,
    /// Optional overflow policy.
    #[serde(default)]
    pub concurrency_policy: Option<ConcurrencyPolicy>,
    /// Optional maximum rebind count.
    #[serde(default)]
    pub unbind_max_count: Option<i32>,
    /// Optional rebind time deduction seconds.
    #[serde(default)]
    pub unbind_deduct_sec: Option<i64>,
    /// Optional offline lease maximum seconds.
    #[serde(default)]
    pub offline_lease_max_sec: Option<i64>,
    /// Optional latest client version.
    #[serde(default)]
    pub latest_version: Option<String>,
    /// Optional minimum supported version.
    #[serde(default)]
    pub min_supported_version: Option<String>,
    /// Optional update download URL.
    #[serde(default)]
    pub download_url: Option<String>,
    /// Optional announcement markdown.
    #[serde(default)]
    pub announcement_md: Option<String>,
}

/// `POST /api/v1/admin/apps`.
pub async fn create_app(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<CreateAppRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    let mut new_app = NewApplication::new(workspace_id, request.name, request.slug);
    if let Some(value) = request.auth_mode {
        new_app.auth_mode = value;
    }
    if let Some(value) = request.heartbeat_mode {
        new_app.heartbeat_mode = value;
    }
    if let Some(value) = request.heartbeat_interval_sec {
        new_app.heartbeat_interval_sec = value;
    }
    if let Some(value) = request.hwid_match_mode {
        new_app.hwid_match_mode = value;
    }
    if let Some(value) = request.hwid_fuzzy_threshold {
        new_app.hwid_fuzzy_threshold = value;
    }
    if let Some(value) = request.concurrency_policy {
        new_app.concurrency_policy = value;
    }
    if let Some(value) = request.unbind_max_count {
        new_app.unbind_max_count = value;
    }
    if let Some(value) = request.unbind_deduct_sec {
        new_app.unbind_deduct_sec = value;
    }
    if let Some(value) = request.offline_lease_max_sec {
        new_app.offline_lease_max_sec = value;
    }
    new_app.latest_version = request.latest_version;
    new_app.min_supported_version = request.min_supported_version;
    new_app.download_url = request.download_url;
    new_app.announcement_md = request.announcement_md;
    validate_application_name_slug(&new_app.name, &new_app.slug)?;
    validate_app_policy(
        Some(new_app.heartbeat_interval_sec),
        Some(new_app.hwid_fuzzy_threshold),
        Some(new_app.unbind_max_count),
        Some(new_app.unbind_deduct_sec),
        Some(new_app.offline_lease_max_sec),
        new_app.latest_version.as_deref(),
        new_app.min_supported_version.as_deref(),
        new_app.download_url.as_deref(),
        new_app.announcement_md.as_deref(),
    )?;
    let app = state
        .applications
        .create_application(&new_app)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app.id),
            admin.admin.id,
            "app.created",
            &ip,
            Some(json!({"name": app.name, "slug": app.slug})),
        )
        .await?;
    Ok(Json(json!({"app": app})))
}

/// `GET /api/v1/admin/apps/{app_id}`.
pub async fn get_app(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let app = ensure_app(&state, workspace_id, app_id).await?;
    let sessions = state
        .sessions_repo
        .list_active_sessions(workspace_id, app_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({
        "app": app,
        "online_sessions": sessions.len(),
    })))
}

/// `PATCH /api/v1/admin/apps/{app_id}/policy`.
pub async fn update_app_policy(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiJson(update): ApiJson<ApplicationPolicyUpdate>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    validate_app_policy(
        update.heartbeat_interval_sec,
        update.hwid_fuzzy_threshold,
        update.unbind_max_count,
        update.unbind_deduct_sec,
        update.offline_lease_max_sec,
        update.latest_version.as_deref(),
        update.min_supported_version.as_deref(),
        update.download_url.as_deref(),
        update.announcement_md.as_deref(),
    )?;
    let app = state
        .applications
        .update_application_policy(workspace_id, app_id, &update)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let detail = serde_json::to_value(&update).map_err(|_| ApiError::internal())?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "app.policy_updated",
            &ip,
            Some(detail),
        )
        .await?;
    Ok(Json(json!({"app": app})))
}

/// Query parameters for `GET /api/v1/admin/apps/{app_id}/keys`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct KeysQuery {
    /// Restrict to one batch.
    #[serde(default)]
    pub batch_id: Option<Uuid>,
    /// Restrict to one status.
    #[serde(default)]
    pub status: Option<LicenseKeyStatus>,
    /// Page size (clamped to 200).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Row offset.
    #[serde(default)]
    pub offset: Option<u64>,
}

/// `GET /api/v1/admin/apps/{app_id}/keys`.
pub async fn list_keys(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiQuery(query): ApiQuery<KeysQuery>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let (limit, offset) = page(query.limit, query.offset);
    let keys = state
        .licensing_repo
        .list_license_keys(
            workspace_id,
            app_id,
            &LicenseKeyQuery {
                batch_id: query.batch_id,
                status: query.status,
                limit,
                offset,
            },
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let keys: Vec<LicenseKeyDto> = keys.iter().map(LicenseKeyDto::from).collect();
    Ok(Json(json!({
        "keys": keys,
        "limit": limit,
        "offset": offset,
    })))
}

/// Request body for `POST /api/v1/admin/apps/{app_id}/keys/batch`.
#[derive(Debug, Clone, Deserialize)]
pub struct MintBatchRequest {
    /// Key prefix.
    pub prefix: String,
    /// Quantity (`1..=10000`).
    pub quantity: u32,
    /// Grant kind.
    pub kind: EntitlementKind,
    /// Granted duration seconds.
    #[serde(default)]
    pub grant_duration_sec: i64,
    /// Granted uses.
    #[serde(default)]
    pub grant_uses: i64,
    /// Plan code.
    #[serde(default = "default_plan_code")]
    pub plan_code: String,
    /// Maximum devices.
    #[serde(default = "default_one")]
    pub max_devices: i32,
    /// Maximum concurrent sessions.
    #[serde(default = "default_one")]
    pub max_concurrent: i32,
    /// Optional agent id.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

/// `POST /api/v1/admin/apps/{app_id}/keys/batch`.
pub async fn mint_keys_batch(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiJson(request): ApiJson<MintBatchRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    if request.plan_code.trim().is_empty() {
        return Err(invalid_input("plan_code must not be empty"));
    }
    validate_len("plan_code", &request.plan_code, 64)?;
    let input = MintKeyBatchInput {
        workspace_id,
        app_id,
        prefix: request.prefix,
        quantity: request.quantity,
        kind: request.kind,
        grant_duration_sec: request.grant_duration_sec,
        grant_uses: request.grant_uses,
        plan_code: request.plan_code,
        max_devices: request.max_devices,
        max_concurrent: request.max_concurrent,
        agent_id: request.agent_id,
        actor_id: Some(admin.admin.id.to_string()),
    };
    let licensing = Arc::clone(&state.licensing);
    let permit = state
        .mint_slots
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal())?;
    // `mint_license_key_batch` keeps a non-Send thread-local RNG alive across
    // its database await, so isolate the call in a blocking worker with its
    // own current-thread runtime instead of making the Axum handler !Send.
    let output = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ApiError::internal())?;
        runtime
            .block_on(licensing.mint_license_key_batch(&input))
            .map_err(|error| ApiError::from_domain(&error))
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let keys: Vec<LicenseKeyDto> = output.keys.iter().map(LicenseKeyDto::from).collect();
    let plaintext_keys: Vec<String> = output.plaintext_keys.to_vec();
    Ok(Json(json!({
        "batch_id": output.batch_id,
        "keys": keys,
        "plaintext_keys": plaintext_keys,
    })))
}

/// Request body for `PATCH /api/v1/admin/apps/{app_id}/keys/{key_id}/status`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateKeyStatusRequest {
    /// Target status.
    pub status: LicenseKeyStatus,
    /// Whether revoking a redeemed key also revokes linked entitlements.
    #[serde(default)]
    pub revoke_entitlement: bool,
}

/// `PATCH /api/v1/admin/apps/{app_id}/keys/{key_id}/status`.
pub async fn update_key_status(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, key_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateKeyStatusRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    let actor = admin.admin.id.to_string();
    let key = state
        .licensing
        .update_license_key_status(
            workspace_id,
            app_id,
            key_id,
            request.status,
            request.revoke_entitlement,
            Some(&actor),
            Some(&ip),
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({"key": LicenseKeyDto::from(&key)})))
}

/// Query parameters for `GET /api/v1/admin/apps/{app_id}/subjects`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SubjectsQuery {
    /// Page size (clamped to 200).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Row offset.
    #[serde(default)]
    pub offset: Option<u64>,
}

/// `GET /api/v1/admin/apps/{app_id}/subjects`.
pub async fn list_subjects(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiQuery(query): ApiQuery<SubjectsQuery>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let (limit, offset) = page(query.limit, query.offset);
    let subjects = state
        .licensing_repo
        .list_subjects(workspace_id, app_id, limit, offset)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let mut output = Vec::with_capacity(subjects.len());
    for subject in &subjects {
        let entitlements = state
            .licensing_repo
            .list_entitlements_by_subject(workspace_id, app_id, subject.id)
            .await
            .map_err(|error| ApiError::from_domain(&error))?;
        output.push(SubjectWithEntitlements {
            subject: SubjectDto::from(subject),
            entitlements,
        });
    }
    Ok(Json(json!({
        "subjects": output,
        "limit": limit,
        "offset": offset,
    })))
}

/// Request body for `PATCH /api/v1/admin/apps/{app_id}/subjects/{subject_id}/status`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateSubjectStatusRequest {
    /// Target subject status.
    pub status: SubjectStatus,
    /// Optional ban/freeze reason.
    #[serde(default)]
    pub ban_reason: Option<String>,
    /// Whether to kick every online session of the subject when non-active.
    #[serde(default)]
    pub kick_sessions: bool,
}

/// `PATCH /api/v1/admin/apps/{app_id}/subjects/{subject_id}/status`.
pub async fn update_subject_status(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, subject_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateSubjectStatusRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    if let Some(reason) = request.ban_reason.as_deref() {
        validate_len("ban_reason", reason, 512)?;
    }
    let previous = state
        .licensing_repo
        .get_subject(workspace_id, app_id, subject_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?
        .ok_or_else(|| ApiError::not_found("subject not found"))?;
    let updated = state
        .licensing_repo
        .update_subject_status(
            workspace_id,
            app_id,
            subject_id,
            request.status,
            request.ban_reason.as_deref(),
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let actor = admin.admin.id.to_string();
    if request.status != SubjectStatus::Active && request.kick_sessions {
        let entitlements = state
            .licensing_repo
            .list_entitlements_by_subject(workspace_id, app_id, subject_id)
            .await
            .map_err(|error| ApiError::from_domain(&error))?;
        for entitlement in entitlements {
            let sessions = state
                .sessions_repo
                .list_active_sessions_by_entitlement(workspace_id, app_id, entitlement.id)
                .await
                .map_err(|error| ApiError::from_domain(&error))?;
            for session in sessions {
                state
                    .sessions
                    .kick_session(workspace_id, app_id, session.id, Some(&actor), &ip)
                    .await
                    .map_err(|error| ApiError::from_domain(&error))?;
            }
        }
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "subject.status_updated",
            &ip,
            Some(json!({
                "subject_id": subject_id,
                "from": previous.status,
                "to": request.status,
                "ban_reason": request.ban_reason,
                "kick_sessions": request.kick_sessions,
            })),
        )
        .await?;
    Ok(Json(json!({"subject": SubjectDto::from(&updated)})))
}

/// Request body for `POST /api/v1/admin/apps/{app_id}/entitlements/{id}/offline-lease`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct OfflineLeaseRequest {
    /// Hardware factor digests to bind into the lease.
    #[serde(default)]
    pub hwid_factors: HwidFactors,
    /// Optional requested validity in seconds.
    #[serde(default)]
    pub duration_sec: Option<i64>,
    /// Allow a perpetual lease (permanent entitlements only).
    #[serde(default)]
    pub allow_perpetual: bool,
    /// Optional feature flags.
    #[serde(default)]
    pub features: Vec<String>,
    /// Optional custom metadata.
    #[serde(default)]
    pub custom_meta: BTreeMap<String, Value>,
}

/// `POST /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/offline-lease`.
pub async fn issue_offline_lease(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id, entitlement_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<OfflineLeaseRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let mut custom_meta = request.custom_meta;
    custom_meta.insert(
        "actor_id".to_owned(),
        Value::String(admin.admin.id.to_string()),
    );
    let lease = state
        .sessions
        .issue_offline_lease(&IssueOfflineLeaseInput {
            workspace_id,
            app_id,
            entitlement_id,
            hwid_factors: request.hwid_factors,
            duration_sec: request.duration_sec,
            allow_perpetual: request.allow_perpetual,
            features: request.features,
            custom_meta,
            now_ms: lizen_domain::now_ms(),
        })
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({"lease": lease})))
}

/// `GET /api/v1/admin/apps/{app_id}/sessions`.
pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let sessions = state
        .sessions_repo
        .list_active_sessions(workspace_id, app_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let sessions: Vec<ActiveSessionDto> = sessions.iter().map(ActiveSessionDto::from).collect();
    Ok(Json(json!({"sessions": sessions})))
}

/// `POST /api/v1/admin/apps/{app_id}/sessions/{session_id}/kick`.
pub async fn kick_session(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, session_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let actor = admin.admin.id.to_string();
    state
        .sessions
        .kick_session(workspace_id, app_id, session_id, Some(&actor), &ip)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({
        "kicked": true,
        "session_id": session_id,
    })))
}

/// `GET /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices`.
pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id, entitlement_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let entitlement = state
        .licensing_repo
        .get_entitlement(workspace_id, app_id, entitlement_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?
        .ok_or_else(|| ApiError::not_found("entitlement not found"))?;
    let devices = state
        .sessions_repo
        .list_active_devices(workspace_id, app_id, entitlement.id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({"devices": devices})))
}

/// `POST /api/v1/admin/apps/{app_id}/devices/{device_id}/unbind`.
pub async fn unbind_device(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, device_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let device = state
        .sessions_repo
        .update_device_status(workspace_id, app_id, device_id, DeviceStatus::Unbound)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let actor = admin.admin.id.to_string();
    let sessions = state
        .sessions_repo
        .list_active_sessions(workspace_id, app_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    for session in sessions
        .into_iter()
        .filter(|session| session.device_id == device_id)
    {
        state
            .sessions
            .kick_session(workspace_id, app_id, session.id, Some(&actor), &ip)
            .await
            .map_err(|error| ApiError::from_domain(&error))?;
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "device.unbound_by_admin",
            &ip,
            Some(json!({
                "device_id": device_id,
                "entitlement_id": device.entitlement_id,
            })),
        )
        .await?;
    Ok(Json(json!({"device": device})))
}

/// Query parameters for `GET /api/v1/admin/blacklist`.
#[derive(Debug, Clone, Deserialize)]
pub struct BlacklistQuery {
    /// Optional application filter.
    #[serde(default)]
    pub app_id: Option<Uuid>,
    /// Include workspace-global entries (default true).
    #[serde(default = "default_true")]
    pub include_global: bool,
}

const fn default_true() -> bool {
    true
}

/// `GET /api/v1/admin/blacklist`.
pub async fn list_blacklist(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiQuery(query): ApiQuery<BlacklistQuery>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    if let Some(app_id) = query.app_id {
        ensure_app(&state, workspace_id, app_id).await?;
    }
    let entries = state
        .security
        .list_blacklist_entries(workspace_id, query.app_id, query.include_global)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({"entries": entries})))
}

/// Request body for `POST /api/v1/admin/blacklist`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateBlacklistRequest {
    /// Optional application scope; null/omitted means workspace-global.
    #[serde(default)]
    pub app_id: Option<Uuid>,
    /// Target kind.
    pub target_type: BlacklistTargetType,
    /// Target value.
    pub target_value: String,
    /// Optional reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional expiry timestamp in UTC milliseconds.
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

/// `POST /api/v1/admin/blacklist`.
pub async fn add_blacklist(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<CreateBlacklistRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    if let Some(app_id) = request.app_id {
        ensure_app(&state, workspace_id, app_id).await?;
    }
    let target_value = request.target_value.trim().to_owned();
    validate_blacklist_target(request.target_type, &target_value)?;
    if let Some(reason) = request.reason.as_deref() {
        validate_len("reason", reason, 512)?;
    }
    let entry = state
        .security
        .add_blacklist_entry(&NewBlacklistEntry {
            workspace_id,
            app_id: request.app_id,
            target_type: request.target_type,
            target_value,
            reason: request.reason.clone(),
            expires_at_ms: request.expires_at_ms,
        })
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            entry.app_id,
            admin.admin.id,
            "blacklist.added",
            &ip,
            Some(json!({
                "entry_id": entry.id,
                "target_type": entry.target_type,
                "target_value": entry.target_value,
                "reason": entry.reason,
                "expires_at_ms": entry.expires_at_ms,
            })),
        )
        .await?;
    Ok(Json(json!({"entry": entry})))
}

/// `DELETE /api/v1/admin/blacklist/{entry_id}`.
pub async fn remove_blacklist(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((entry_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    let existing: Option<BlacklistEntry> = state
        .security
        .list_blacklist_entries(workspace_id, None, true)
        .await
        .map_err(|error| ApiError::from_domain(&error))?
        .into_iter()
        .find(|entry| entry.id == entry_id);
    let removed = state
        .security
        .remove_blacklist_entry(workspace_id, entry_id)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    if !removed {
        return Err(ApiError::not_found("blacklist entry not found"));
    }
    let app_id = existing.as_ref().and_then(|entry| entry.app_id);
    state
        .append_admin_audit(
            workspace_id,
            app_id,
            admin.admin.id,
            "blacklist.removed",
            &ip,
            Some(json!({"entry_id": entry_id})),
        )
        .await?;
    Ok(Json(json!({"removed": true, "entry_id": entry_id})))
}

/// Query parameters for `GET /api/v1/admin/audit-logs`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AuditLogsQuery {
    /// Optional application filter.
    #[serde(default)]
    pub app_id: Option<Uuid>,
    /// Page size (clamped to 200).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Row offset.
    #[serde(default)]
    pub offset: Option<u64>,
}

/// `GET /api/v1/admin/audit-logs`.
pub async fn list_audit_logs(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiQuery(query): ApiQuery<AuditLogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    if let Some(app_id) = query.app_id {
        ensure_app(&state, workspace_id, app_id).await?;
    }
    let (limit, offset) = page(query.limit, query.offset);
    let logs = state
        .security
        .list_audit_logs(
            workspace_id,
            &AuditLogQuery {
                app_id: query.app_id,
                limit,
                offset,
            },
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    Ok(Json(json!({
        "audit_logs": logs,
        "limit": limit,
        "offset": offset,
    })))
}

/// Exposes `DeviceBinding` for integration-test assertions without coupling
/// callers to the storage entity layer.
pub type AdminDeviceBinding = DeviceBinding;
