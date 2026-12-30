//! Authenticated Admin REST handlers for v0.2 cloud functions, remote
//! variables, immutable revisions, dry-run testing, and application `KV`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use lizen_domain::{
    validate_cloud_function_code, CloudFnAuthContext, CloudFnExecRequest, CloudFunction,
    CloudFunctionRevision, CloudKvEntry, CreateCloudFunction, DomainError, EntitlementKind,
    RemoteVar, SubjectType, UpdateCloudFunction, UpsertRemoteVar, CLOUD_FUNCTION_MEMORY_MAX_MB,
    CLOUD_FUNCTION_MEMORY_MIN_MB, CLOUD_FUNCTION_TIMEOUT_MAX_MS, CLOUD_FUNCTION_TIMEOUT_MIN_MS,
    CLOUD_KV_MAX_KEYS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::admin::ensure_app;
use crate::auth::AdminContext;
use crate::error::ApiError;
use crate::extract::{client_ip, ApiJson, ApiPath};
use crate::state::AppState;

const fn default_true() -> bool {
    true
}

const fn default_memory_limit_mb() -> i32 {
    8
}

const fn default_timeout_ms() -> i32 {
    100
}

fn invalid_input(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("INVALID_INPUT", message)
}

fn domain_error(error: &DomainError) -> ApiError {
    ApiError::from_domain(error)
}

/// Sanitized remote variable DTO. Secret values are always `null` with
/// `has_value: true`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
pub struct RemoteVarDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Variable key.
    pub var_key: String,
    /// Whether the value is envelope-encrypted at rest.
    pub is_secret: bool,
    /// Plaintext value only for non-secret variables; `null` for secrets.
    pub value: Option<String>,
    /// Whether a value is present.
    pub has_value: bool,
    /// Whether client access requires an active session.
    pub require_auth: bool,
    /// Whether the variable is server-only.
    pub server_only: bool,
    /// Optional description.
    pub description: Option<String>,
    /// Creation timestamp.
    pub created_at_ms: i64,
    /// Update timestamp.
    pub updated_at_ms: i64,
}

impl RemoteVarDto {
    fn from_var(var: &RemoteVar) -> Self {
        let has_value = if var.is_secret {
            true
        } else {
            !var.value.is_empty()
        };
        let value = if var.is_secret {
            None
        } else {
            Some(var.value.clone())
        };
        Self {
            id: var.id,
            workspace_id: var.workspace_id,
            app_id: var.app_id,
            var_key: var.var_key.clone(),
            is_secret: var.is_secret,
            value,
            has_value,
            require_auth: var.require_auth,
            server_only: var.server_only,
            description: var.description.clone(),
            created_at_ms: var.created_at_ms,
            updated_at_ms: var.updated_at_ms,
        }
    }
}

/// Metadata-only cloud function listing DTO (never carries `code_js`).
#[derive(Debug, Clone, Serialize)]
pub struct CloudFunctionSummaryDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Function name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Memory limit in `MiB`.
    pub memory_limit_mb: i32,
    /// Timeout in milliseconds.
    pub timeout_ms: i32,
    /// Whether client invocation is enabled.
    pub enabled: bool,
    /// Current version.
    pub version: i32,
    /// Update timestamp.
    pub updated_at_ms: i64,
}

impl CloudFunctionSummaryDto {
    fn from_function(function: &CloudFunction) -> Self {
        Self {
            id: function.id,
            app_id: function.app_id,
            name: function.name.clone(),
            description: function.description.clone(),
            memory_limit_mb: function.memory_limit_mb,
            timeout_ms: function.timeout_ms,
            enabled: function.enabled,
            version: function.version,
            updated_at_ms: function.updated_at_ms,
        }
    }
}

/// Full cloud function DTO including source code.
#[derive(Debug, Clone, Serialize)]
pub struct CloudFunctionDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Function name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// JavaScript source code.
    pub code_js: String,
    /// Memory limit in `MiB`.
    pub memory_limit_mb: i32,
    /// Timeout in milliseconds.
    pub timeout_ms: i32,
    /// Whether client invocation is enabled.
    pub enabled: bool,
    /// Current version.
    pub version: i32,
    /// Creation timestamp.
    pub created_at_ms: i64,
    /// Update timestamp.
    pub updated_at_ms: i64,
}

impl CloudFunctionDto {
    fn from_function(function: &CloudFunction) -> Self {
        Self {
            id: function.id,
            workspace_id: function.workspace_id,
            app_id: function.app_id,
            name: function.name.clone(),
            description: function.description.clone(),
            code_js: function.code_js.clone(),
            memory_limit_mb: function.memory_limit_mb,
            timeout_ms: function.timeout_ms,
            enabled: function.enabled,
            version: function.version,
            created_at_ms: function.created_at_ms,
            updated_at_ms: function.updated_at_ms,
        }
    }
}

/// Request body for `PUT /api/v1/admin/apps/{app_id}/vars/{var_key}`.
#[derive(Clone, Deserialize)]
pub struct UpsertVarRequest {
    /// Plaintext value.
    pub value: String,
    /// Whether to seal the value at rest.
    #[serde(default)]
    pub is_secret: bool,
    /// Whether client access requires an active session.
    #[serde(default = "default_true")]
    pub require_auth: bool,
    /// Whether the variable is server-only.
    #[serde(default)]
    pub server_only: bool,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
}

impl std::fmt::Debug for UpsertVarRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertVarRequest")
            .field("value", &"[REDACTED]")
            .field("is_secret", &self.is_secret)
            .field("require_auth", &self.require_auth)
            .field("server_only", &self.server_only)
            .field("description", &self.description)
            .finish()
    }
}

/// Request body for `POST /api/v1/admin/apps/{app_id}/functions`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateFunctionRequest {
    /// Function name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// JavaScript source code.
    pub code_js: String,
    /// Memory limit in `MiB`.
    #[serde(default = "default_memory_limit_mb")]
    pub memory_limit_mb: i32,
    /// Timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: i32,
    /// Whether client invocation is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Request body for `PATCH /api/v1/admin/apps/{app_id}/functions/{function_id}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateFunctionRequest {
    /// Replacement source code.
    #[serde(default)]
    pub code_js: Option<String>,
    /// Replacement description.
    #[serde(default)]
    pub description: Option<String>,
    /// Replacement memory limit in `MiB`.
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    /// Replacement timeout in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    /// Enable or disable client invocation.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request body for `POST .../functions/{function_id}/rollback`.
#[derive(Debug, Clone, Deserialize)]
pub struct RollbackRequest {
    /// Target historical version.
    pub version: i32,
}

/// Request body for `POST .../functions/{function_id}/test`.
#[derive(Debug, Clone, Deserialize)]
pub struct TestFunctionRequest {
    /// Arguments passed to `main(args)`.
    #[serde(default)]
    pub args: Option<Value>,
    /// Optional source override for this test only.
    #[serde(default)]
    pub code_override: Option<String>,
    /// Defaults to `true`: `KV` mutations stay in a per-call overlay.
    #[serde(default = "default_true")]
    pub dry_run_kv: bool,
}

/// `GET /api/v1/admin/apps/{app_id}/vars`.
pub async fn list_vars(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let vars = state
        .cloud_repo
        .list_remote_vars(workspace_id, app_id)
        .await
        .map_err(|error| domain_error(&error))?;
    let items: Vec<RemoteVarDto> = vars.iter().map(RemoteVarDto::from_var).collect();
    Ok(Json(json!({"vars": items})))
}

/// `PUT /api/v1/admin/apps/{app_id}/vars/{var_key}`.
pub async fn upsert_var(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, var_key)): ApiPath<(Uuid, String)>,
    ApiJson(request): ApiJson<UpsertVarRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let input = UpsertRemoteVar {
        workspace_id,
        app_id,
        var_key: var_key.clone(),
        value: request.value,
        is_secret: request.is_secret,
        require_auth: request.require_auth,
        server_only: request.server_only,
        description: request.description,
    };
    input.validate().map_err(|error| domain_error(&error))?;
    let saved = state
        .cloud_repo
        .upsert_remote_var(&input)
        .await
        .map_err(|error| domain_error(&error))?;
    let dto = RemoteVarDto::from_var(&saved);
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "remote_var.upserted",
            &ip,
            Some(json!({
                "var_key": dto.var_key,
                "is_secret": dto.is_secret,
                "require_auth": dto.require_auth,
                "server_only": dto.server_only,
                "has_value": dto.has_value,
            })),
        )
        .await?;
    Ok(Json(json!({"var": dto})))
}

/// `DELETE /api/v1/admin/apps/{app_id}/vars/{var_key}`.
pub async fn delete_var(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, var_key)): ApiPath<(Uuid, String)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let deleted = state
        .cloud_repo
        .delete_remote_var(workspace_id, app_id, &var_key)
        .await
        .map_err(|error| domain_error(&error))?;
    if !deleted {
        return Err(ApiError::not_found("remote variable not found"));
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "remote_var.deleted",
            &ip,
            Some(json!({"var_key": var_key})),
        )
        .await?;
    Ok(Json(json!({"deleted": true})))
}

/// `GET /api/v1/admin/apps/{app_id}/functions`.
pub async fn list_functions(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let functions = state
        .cloud_repo
        .list_cloud_functions(workspace_id, app_id)
        .await
        .map_err(|error| domain_error(&error))?;
    let items: Vec<CloudFunctionSummaryDto> = functions
        .iter()
        .map(CloudFunctionSummaryDto::from_function)
        .collect();
    Ok(Json(json!({"functions": items})))
}

/// `POST /api/v1/admin/apps/{app_id}/functions`.
pub async fn create_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiJson(request): ApiJson<CreateFunctionRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let input = CreateCloudFunction {
        workspace_id,
        app_id,
        name: request.name,
        description: request.description,
        code_js: request.code_js,
        memory_limit_mb: request.memory_limit_mb,
        timeout_ms: request.timeout_ms,
        enabled: request.enabled,
        created_by_admin_id: Some(admin.admin.id),
    };
    input.validate().map_err(|error| domain_error(&error))?;
    let function = state
        .cloud_repo
        .create_cloud_function(&input)
        .await
        .map_err(|error| domain_error(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_function.created",
            &ip,
            Some(json!({
                "function_id": function.id,
                "name": function.name,
                "version": function.version,
                "memory_limit_mb": function.memory_limit_mb,
                "timeout_ms": function.timeout_ms,
            })),
        )
        .await?;
    Ok(Json(
        json!({"function": CloudFunctionDto::from_function(&function)}),
    ))
}

/// `GET /api/v1/admin/apps/{app_id}/functions/{function_id}`.
pub async fn get_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let function = state
        .cloud_repo
        .get_cloud_function(workspace_id, app_id, function_id)
        .await
        .map_err(|error| domain_error(&error))?
        .ok_or_else(|| ApiError::not_found("cloud function not found"))?;
    Ok(Json(
        json!({"function": CloudFunctionDto::from_function(&function)}),
    ))
}

/// `PATCH /api/v1/admin/apps/{app_id}/functions/{function_id}`.
pub async fn update_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateFunctionRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    if let Some(code) = &request.code_js {
        validate_cloud_function_code(code).map_err(|error| domain_error(&error))?;
    }
    if let Some(memory) = request.memory_limit_mb {
        if !(CLOUD_FUNCTION_MEMORY_MIN_MB..=CLOUD_FUNCTION_MEMORY_MAX_MB).contains(&memory) {
            return Err(invalid_input("memory_limit_mb must be within 1..=32"));
        }
    }
    if let Some(timeout) = request.timeout_ms {
        if !(CLOUD_FUNCTION_TIMEOUT_MIN_MS..=CLOUD_FUNCTION_TIMEOUT_MAX_MS).contains(&timeout) {
            return Err(invalid_input("timeout_ms must be within 10..=2000"));
        }
    }
    if let Some(description) = &request.description {
        if description.chars().count() > 256 {
            return Err(invalid_input("description must be at most 256 characters"));
        }
    }
    let update = UpdateCloudFunction {
        code_js: request.code_js,
        description: request.description,
        memory_limit_mb: request.memory_limit_mb,
        timeout_ms: request.timeout_ms,
        enabled: request.enabled,
        updated_by_admin_id: Some(admin.admin.id),
    };
    let function = state
        .cloud_repo
        .update_cloud_function(workspace_id, app_id, function_id, &update)
        .await
        .map_err(|error| domain_error(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_function.updated",
            &ip,
            Some(json!({
                "function_id": function.id,
                "version": function.version,
                "enabled": function.enabled,
                "memory_limit_mb": function.memory_limit_mb,
                "timeout_ms": function.timeout_ms,
            })),
        )
        .await?;
    Ok(Json(
        json!({"function": CloudFunctionDto::from_function(&function)}),
    ))
}

/// `DELETE /api/v1/admin/apps/{app_id}/functions/{function_id}`.
pub async fn delete_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let deleted = state
        .cloud_repo
        .delete_cloud_function(workspace_id, app_id, function_id)
        .await
        .map_err(|error| domain_error(&error))?;
    if !deleted {
        return Err(ApiError::not_found("cloud function not found"));
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_function.deleted",
            &ip,
            Some(json!({"function_id": function_id})),
        )
        .await?;
    Ok(Json(json!({"deleted": true})))
}

/// `GET /api/v1/admin/apps/{app_id}/functions/{function_id}/revisions`.
pub async fn list_revisions(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let revisions: Vec<CloudFunctionRevision> = state
        .cloud_repo
        .list_cloud_function_revisions(workspace_id, app_id, function_id)
        .await
        .map_err(|error| domain_error(&error))?;
    Ok(Json(json!({"revisions": revisions})))
}

/// `POST /api/v1/admin/apps/{app_id}/functions/{function_id}/rollback`.
pub async fn rollback_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<RollbackRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let function = state
        .cloud_repo
        .rollback_cloud_function(
            workspace_id,
            app_id,
            function_id,
            request.version,
            Some(admin.admin.id),
        )
        .await
        .map_err(|error| domain_error(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_function.rolled_back",
            &ip,
            Some(json!({
                "function_id": function_id,
                "restored_version": request.version,
                "version": function.version,
            })),
        )
        .await?;
    Ok(Json(
        json!({"function": CloudFunctionDto::from_function(&function)}),
    ))
}

/// `POST /api/v1/admin/apps/{app_id}/functions/{function_id}/test`.
#[allow(clippy::too_many_lines)]
pub async fn test_function(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, function_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<TestFunctionRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let function = state
        .cloud_repo
        .get_cloud_function(workspace_id, app_id, function_id)
        .await
        .map_err(|error| domain_error(&error))?
        .ok_or_else(|| ApiError::not_found("cloud function not found"))?;

    let code_overridden = request.code_override.is_some();
    let code_js = match request.code_override {
        Some(code) => {
            validate_cloud_function_code(&code).map_err(|error| domain_error(&error))?;
            code
        }
        None => function.code_js.clone(),
    };
    let vars = state
        .cloud_repo
        .list_remote_vars(workspace_id, app_id)
        .await
        .map_err(|error| domain_error(&error))?;
    let env: BTreeMap<String, String> = vars
        .into_iter()
        .map(|var| (var.var_key, var.value))
        .collect();
    let now_ms = lizen_domain::now_ms();
    let ctx = CloudFnAuthContext {
        workspace_id,
        app_id,
        subject_id: admin.admin.id,
        subject_type: SubjectType::RegisteredUser,
        username: Some(admin.admin.email.clone()),
        entitlement_id: admin.admin.id,
        plan_code: "admin_test".to_owned(),
        entitlement_kind: EntitlementKind::Permanent,
        expires_at_ms: None,
        remaining_uses: 0,
        device_id: Uuid::nil(),
        session_id: Uuid::nil(),
        client_ip: ip.clone(),
        client_version: "admin-test".to_owned(),
        server_ts_ms: now_ms,
        is_admin_test: true,
    };
    let output = state
        .cloudfn
        .execute(CloudFnExecRequest {
            workspace_id,
            app_id,
            function_name: function.name.clone(),
            code_js,
            memory_limit_mb: function.memory_limit_mb,
            timeout_ms: function.timeout_ms,
            args: request.args.unwrap_or(Value::Null),
            env,
            ctx,
            dry_run_kv: request.dry_run_kv,
        })
        .await
        .map_err(|error| domain_error(&error))?;

    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_function.tested",
            &ip,
            Some(json!({
                "function_id": function_id,
                "function_name": function.name,
                "dry_run_kv": request.dry_run_kv,
                "code_overridden": code_overridden,
                "kv_ops": output.kv_ops,
                "duration_ms": output.duration_ms,
            })),
        )
        .await?;
    Ok(Json(json!({
        "result": output.result,
        "logs": output.logs,
        "duration_ms": output.duration_ms,
        "kv_ops": output.kv_ops,
    })))
}

/// `GET /api/v1/admin/apps/{app_id}/kv`.
pub async fn list_kv(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let now_ms = lizen_domain::now_ms();
    let entries: Vec<CloudKvEntry> = state
        .cloud_repo
        .list_cloud_kv(workspace_id, app_id, now_ms, CLOUD_KV_MAX_KEYS, 0)
        .await
        .map_err(|error| domain_error(&error))?;
    let count = state
        .cloud_repo
        .count_active_cloud_kv(workspace_id, app_id, now_ms)
        .await
        .map_err(|error| domain_error(&error))?;
    Ok(Json(json!({
        "entries": entries,
        "count": count,
        "max_keys": CLOUD_KV_MAX_KEYS,
    })))
}

/// `DELETE /api/v1/admin/apps/{app_id}/kv/{kv_key}`.
pub async fn delete_kv(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, kv_key)): ApiPath<(Uuid, String)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let deleted = state
        .cloud_repo
        .delete_cloud_kv(workspace_id, app_id, &kv_key)
        .await
        .map_err(|error| domain_error(&error))?;
    if !deleted {
        return Err(ApiError::not_found("kv entry not found"));
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "cloud_kv.deleted",
            &ip,
            Some(json!({"kv_key": kv_key})),
        )
        .await?;
    Ok(Json(json!({"deleted": true})))
}
