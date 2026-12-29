//! v0.2 cloud function domain models: encrypted remote variables, isolated
//! `QuickJS` functions with immutable revisions, application-scoped `KV`, and
//! the authenticated execution context / request / output value objects.

use std::collections::BTreeMap;

use lizen_proto::EntitlementKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::enums::SubjectType;
use crate::error::{DomainError, DomainResult};

/// Maximum byte length of a remote variable value (`16 KiB`).
pub const REMOTE_VAR_VALUE_MAX_BYTES: usize = 16 * 1024;
/// Maximum byte length of cloud function source code (`64 KiB`).
pub const CLOUD_FUNCTION_CODE_MAX_BYTES: usize = 64 * 1024;
/// Maximum character length of a cloud function name.
pub const CLOUD_FUNCTION_NAME_MAX_CHARS: usize = 64;
/// Minimum cloud function memory limit in `MiB`.
pub const CLOUD_FUNCTION_MEMORY_MIN_MB: i32 = 1;
/// Maximum cloud function memory limit in `MiB`.
pub const CLOUD_FUNCTION_MEMORY_MAX_MB: i32 = 32;
/// Default cloud function memory limit in `MiB`.
pub const CLOUD_FUNCTION_MEMORY_DEFAULT_MB: i32 = 8;
/// Minimum cloud function timeout in milliseconds.
pub const CLOUD_FUNCTION_TIMEOUT_MIN_MS: i32 = 10;
/// Maximum cloud function timeout in milliseconds.
pub const CLOUD_FUNCTION_TIMEOUT_MAX_MS: i32 = 2_000;
/// Default cloud function timeout in milliseconds.
pub const CLOUD_FUNCTION_TIMEOUT_DEFAULT_MS: i32 = 100;
/// Maximum number of active `KV` keys per application.
pub const CLOUD_KV_MAX_KEYS: u64 = 500;
/// Maximum byte length of one serialized `KV` value (`16 KiB`).
pub const CLOUD_KV_MAX_VALUE_BYTES: usize = 16 * 1024;
/// Maximum `KV` operations allowed inside one cloud function invocation.
pub const CLOUD_KV_MAX_OPS_PER_CALL: u32 = 20;
/// Maximum character length of a `KV` key.
pub const CLOUD_KV_MAX_KEY_CHARS: usize = 128;
/// Maximum `ttlSec` accepted by `lizen.kv.set` (365 days).
pub const CLOUD_KV_MAX_TTL_SECS: u64 = 31_536_000;
/// Maximum captured log lines per invocation.
pub const CLOUD_FN_MAX_LOG_LINES: usize = 32;
/// Maximum captured bytes per log line.
pub const CLOUD_FN_MAX_LOG_LINE_BYTES: usize = 512;
/// Maximum serialized result size per invocation (`64 KiB`).
pub const CLOUD_FN_MAX_RESULT_BYTES: usize = 64 * 1024;

/// Validates a remote variable key (`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`).
#[must_use]
pub fn valid_remote_var_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if key.chars().count() > 128 {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

/// Validates a cloud function name (`^[A-Za-z][A-Za-z0-9_-]{0,63}$`).
#[must_use]
pub fn valid_cloud_function_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    if name.chars().count() > CLOUD_FUNCTION_NAME_MAX_CHARS {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

/// Validates a `KV` key: `1..=128` characters and no control characters.
#[must_use]
pub fn valid_cloud_kv_key(key: &str) -> bool {
    let count = key.chars().count();
    (1..=CLOUD_KV_MAX_KEY_CHARS).contains(&count) && !key.chars().any(char::is_control)
}

/// Application-scoped remote variable. Decrypted `value` is only held in
/// memory; `Debug` redacts it whenever `is_secret` is set.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteVar {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace (hard tenant isolation boundary).
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Variable key.
    pub var_key: String,
    /// Whether the stored value is envelope-encrypted at rest.
    pub is_secret: bool,
    /// Decrypted value (never logged when `is_secret` is set).
    pub value: String,
    /// Whether client access requires an authenticated active session.
    pub require_auth: bool,
    /// Whether the variable is visible only to server-side `QuickJS` `lizen.env`.
    pub server_only: bool,
    /// Optional human description.
    pub description: Option<String>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

impl std::fmt::Debug for RemoteVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteVar")
            .field("id", &self.id)
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("var_key", &self.var_key)
            .field("is_secret", &self.is_secret)
            .field(
                "value",
                &if self.is_secret {
                    "[REDACTED]"
                } else {
                    self.value.as_str()
                },
            )
            .field("require_auth", &self.require_auth)
            .field("server_only", &self.server_only)
            .field("description", &self.description)
            .field("created_at_ms", &self.created_at_ms)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Input for creating or updating a remote variable.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRemoteVar {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Variable key.
    pub var_key: String,
    /// Plaintext value to persist (sealed automatically when `is_secret`).
    pub value: String,
    /// Whether the value is envelope-encrypted at rest.
    pub is_secret: bool,
    /// Whether client access requires an authenticated active session.
    pub require_auth: bool,
    /// Whether the variable is visible only to server-side `QuickJS`.
    pub server_only: bool,
    /// Optional human description.
    pub description: Option<String>,
}

impl std::fmt::Debug for UpsertRemoteVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertRemoteVar")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("var_key", &self.var_key)
            .field("value", &"[REDACTED]")
            .field("is_secret", &self.is_secret)
            .field("require_auth", &self.require_auth)
            .field("server_only", &self.server_only)
            .field("description", &self.description)
            .finish()
    }
}

impl UpsertRemoteVar {
    /// Enforces all remote variable invariants, including the security red line
    /// that a secret variable can never be readable without authentication.
    pub fn validate(&self) -> DomainResult<()> {
        if !valid_remote_var_key(&self.var_key) {
            return Err(DomainError::InvalidInput(
                "var_key must match ^[A-Za-z_][A-Za-z0-9_.-]{0,127}$".to_owned(),
            ));
        }
        if self.value.len() > REMOTE_VAR_VALUE_MAX_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "value must be at most {REMOTE_VAR_VALUE_MAX_BYTES} bytes"
            )));
        }
        if self.is_secret && !self.require_auth {
            return Err(DomainError::InvalidInput(
                "secret remote variables must set require_auth = true".to_owned(),
            ));
        }
        if let Some(description) = &self.description {
            if description.chars().count() > 256 {
                return Err(DomainError::InvalidInput(
                    "description must be at most 256 characters".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// A deployed cloud function (current version).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFunction {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Function name unique per application.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// JavaScript source code defining `function main(args)`.
    pub code_js: String,
    /// Memory hard limit in `MiB` (`1..=32`).
    pub memory_limit_mb: i32,
    /// CPU timeout in milliseconds (`10..=2000`).
    pub timeout_ms: i32,
    /// Whether clients may invoke this function.
    pub enabled: bool,
    /// Monotonically increasing version number.
    pub version: i32,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

/// Input for creating a cloud function. Creation atomically writes version `1`
/// and the first immutable revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCloudFunction {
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
    /// Memory hard limit in `MiB`.
    pub memory_limit_mb: i32,
    /// CPU timeout in milliseconds.
    pub timeout_ms: i32,
    /// Whether clients may invoke the function.
    pub enabled: bool,
    /// Administrator performing the change (recorded on the revision).
    pub created_by_admin_id: Option<Uuid>,
}

impl CreateCloudFunction {
    /// Validates name, code size, and resource limits.
    pub fn validate(&self) -> DomainResult<()> {
        if !valid_cloud_function_name(&self.name) {
            return Err(DomainError::InvalidInput(
                "name must match ^[A-Za-z][A-Za-z0-9_-]{0,63}$".to_owned(),
            ));
        }
        validate_cloud_function_code(&self.code_js)?;
        validate_cloud_function_limits(self.memory_limit_mb, self.timeout_ms)?;
        if let Some(description) = &self.description {
            if description.chars().count() > 256 {
                return Err(DomainError::InvalidInput(
                    "description must be at most 256 characters".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Validates cloud function source size (`1..=65536` bytes).
pub fn validate_cloud_function_code(code_js: &str) -> DomainResult<()> {
    let len = code_js.len();
    if len == 0 || len > CLOUD_FUNCTION_CODE_MAX_BYTES {
        return Err(DomainError::InvalidInput(format!(
            "code_js must be 1..={CLOUD_FUNCTION_CODE_MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Validates cloud function resource limits.
pub fn validate_cloud_function_limits(memory_limit_mb: i32, timeout_ms: i32) -> DomainResult<()> {
    if !(CLOUD_FUNCTION_MEMORY_MIN_MB..=CLOUD_FUNCTION_MEMORY_MAX_MB).contains(&memory_limit_mb) {
        return Err(DomainError::InvalidInput(
            "memory_limit_mb must be within 1..=32".to_owned(),
        ));
    }
    if !(CLOUD_FUNCTION_TIMEOUT_MIN_MS..=CLOUD_FUNCTION_TIMEOUT_MAX_MS).contains(&timeout_ms) {
        return Err(DomainError::InvalidInput(
            "timeout_ms must be within 10..=2000".to_owned(),
        ));
    }
    Ok(())
}

/// Partial update for a cloud function. Code or limit changes increment the
/// version and append an immutable revision; metadata-only changes do not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCloudFunction {
    /// Replacement JavaScript source code.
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
    /// Administrator performing the update (recorded on new revisions).
    #[serde(default)]
    pub updated_by_admin_id: Option<Uuid>,
}

/// Immutable historical revision of a cloud function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFunctionRevision {
    /// Primary key (`UUIDv7`).
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Owning cloud function.
    pub function_id: Uuid,
    /// Version number represented by this revision.
    pub version: i32,
    /// JavaScript source code at this version.
    pub code_js: String,
    /// Memory limit at this version.
    pub memory_limit_mb: i32,
    /// Timeout at this version.
    pub timeout_ms: i32,
    /// Administrator who created this revision, if known.
    pub created_by_admin_id: Option<Uuid>,
    /// Creation timestamp (UTC milliseconds).
    pub created_at_ms: i64,
}

/// Application-scoped `KV` entry with native `JSON` value and optional expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKvEntry {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Key unique per application.
    pub kv_key: String,
    /// Serialized `JSON` value.
    pub kv_value_json: String,
    /// Optional expiry timestamp (UTC milliseconds); `<= now_ms` is expired.
    pub expires_at_ms: Option<i64>,
    /// Last update timestamp (UTC milliseconds).
    pub updated_at_ms: i64,
}

/// Read-only authenticated snapshot exposed to `QuickJS` as `lizen.ctx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFnAuthContext {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Authenticated subject.
    pub subject_id: Uuid,
    /// Subject kind (`anonymous_key` / `registered_user`).
    pub subject_type: SubjectType,
    /// Subject username, when account-based.
    pub username: Option<String>,
    /// Active entitlement.
    pub entitlement_id: Uuid,
    /// Entitlement plan code.
    pub plan_code: String,
    /// Entitlement kind.
    pub entitlement_kind: EntitlementKind,
    /// Entitlement expiry timestamp, if any.
    pub expires_at_ms: Option<i64>,
    /// Remaining metered uses.
    pub remaining_uses: i64,
    /// Bound device.
    pub device_id: Uuid,
    /// Active session.
    pub session_id: Uuid,
    /// Transport-observed client IP.
    pub client_ip: String,
    /// Client version reported by the caller.
    pub client_version: String,
    /// Server timestamp (UTC milliseconds).
    pub server_ts_ms: i64,
    /// Whether this invocation is an administrator dry-run test.
    pub is_admin_test: bool,
}

/// Input passed to a [`CloudFnPort`](crate::ports::CloudFnPort) execution.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFnExecRequest {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Function name (for diagnostics).
    pub function_name: String,
    /// JavaScript source code to execute.
    pub code_js: String,
    /// Memory hard limit in `MiB`.
    pub memory_limit_mb: i32,
    /// CPU timeout in milliseconds.
    pub timeout_ms: i32,
    /// Arguments passed to `main(args)`.
    pub args: serde_json::Value,
    /// Server-side environment exposed as frozen `lizen.env`.
    pub env: BTreeMap<String, String>,
    /// Authenticated context exposed as frozen `lizen.ctx`.
    pub ctx: CloudFnAuthContext,
    /// When `true`, `lizen.kv` writes/deletes stay in a per-call overlay and
    /// never touch the real database.
    pub dry_run_kv: bool,
}

impl std::fmt::Debug for CloudFnExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudFnExecRequest")
            .field("workspace_id", &self.workspace_id)
            .field("app_id", &self.app_id)
            .field("function_name", &self.function_name)
            .field("code_js_bytes", &self.code_js.len())
            .field("memory_limit_mb", &self.memory_limit_mb)
            .field("timeout_ms", &self.timeout_ms)
            .field("args", &self.args)
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("ctx", &self.ctx)
            .field("dry_run_kv", &self.dry_run_kv)
            .finish()
    }
}

/// Output of one cloud function invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFnExecOutput {
    /// Serialized return value of `main(args)` (or [`serde_json::Value::Null`]).
    pub result: serde_json::Value,
    /// Captured `console.log` lines (never returned to terminal clients).
    pub logs: Vec<String>,
    /// Wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Number of `KV` operations attempted in this call.
    pub kv_ops: u32,
}
