//! Pure Wire Protocol v1 encrypted RPC dispatcher (no HTTP coupling).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lizen_proto::{
    decode_base64url_array, open_request, seal_json_response, seal_response_parts,
    validate_timestamp, AppKexPublicKey, RequestEnvelope, ResponseEnvelope, RpcRequest,
    RpcResponse, MAX_CLOCK_SKEW_SECS, NONCE_LEN,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::cloudfn::{CloudFnAuthContext, CloudFnExecRequest};
use crate::enums::{AuditActorType, RecordStatus};
use crate::error::{DomainError, DomainResult};
use crate::models::Entitlement;
use crate::ports::{ApplicationRepo, CloudFnPort, CloudFnRepo, SecurityRepo, StateStore};
use crate::services::licensing::{
    ActivateKeyInput, LicensingService, LoginAccountInput, RechargeKeyInput, RegisterAccountInput,
};
use crate::services::record_audit;
use crate::services::session::{ConsumeUsageInput, HeartbeatInput, SessionService};
use crate::HwidFactors;

const WIRE_RATE_LIMIT_MAX: u64 = 600;
const WIRE_RATE_LIMIT_WINDOW_SECS: u64 = 60;
const NONCE_TTL: Duration = Duration::from_secs(180);
const GET_VARS_MAX_KEYS: usize = 64;
const CLOUDFN_SESSION_RATE_MAX: u64 = 60;
const CLOUDFN_IP_RATE_MAX: u64 = 120;
const CLOUDFN_RATE_WINDOW_SECS: u64 = 60;

/// Payload for the Wire `ws_ticket` operation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsTicketRequest {
    /// Active session identifier.
    pub session_id: Uuid,
    /// Current plaintext session token proving ownership of the session.
    pub session_token: String,
}

impl std::fmt::Debug for WsTicketRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTicketRequest")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

/// Response payload for the Wire `ws_ticket` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsTicketOutput {
    /// Single-use 256-bit `Base64URL` ticket.
    pub ticket: String,
    /// Ticket lifetime in seconds (`15`).
    pub expires_in_sec: u32,
    /// WebSocket upgrade path (`/v1/ws`).
    pub ws_path: String,
}

/// Port through which the Wire gateway delegates session-bound one-time
/// WebSocket ticket issuance to the server/runtime layer.
#[async_trait]
pub trait WsTicketPort: Send + Sync {
    /// Validates the session credentials and issues a one-time ticket.
    async fn issue_ws_ticket(
        &self,
        app: &crate::models::Application,
        request: WsTicketRequest,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<WsTicketOutput>;
}

struct DisabledWsTicketPort;

#[async_trait]
impl WsTicketPort for DisabledWsTicketPort {
    async fn issue_ws_ticket(
        &self,
        _app: &crate::models::Application,
        _request: WsTicketRequest,
        _client_ip: &str,
        _now_ms: i64,
    ) -> DomainResult<WsTicketOutput> {
        Err(DomainError::InvalidInput(
            "ws_ticket is not enabled on this gateway".to_owned(),
        ))
    }
}

#[derive(Debug, Deserialize)]
struct LogoutPayload {
    session_id: Uuid,
    session_token: String,
}

#[derive(Debug, Deserialize)]
struct GetVarsPayload {
    #[serde(default)]
    session_id: Option<Uuid>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    keys: Option<Vec<String>>,
}

/// Response payload for the Wire `get_vars` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetVarsOutput {
    /// Visible remote variables keyed by `var_key`.
    pub vars: BTreeMap<String, String>,
    /// Whether the caller presented a valid active session.
    pub authenticated: bool,
}

#[derive(Debug, Deserialize)]
struct EvalFnPayload {
    session_id: Uuid,
    session_token: String,
    name: String,
    #[serde(default)]
    args: Option<Value>,
    #[serde(default)]
    client_version: Option<String>,
}

/// Response payload for the Wire `eval_fn` operation. Deliberately excludes
/// `logs` and environment details.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalFnOutput {
    /// Synchronous JSON return value of `main(args)`.
    pub result: Value,
    /// Sandbox wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
}

fn sanitized_subject(subject: &crate::Subject) -> Value {
    serde_json::json!({
        "id": subject.id,
        "workspace_id": subject.workspace_id,
        "app_id": subject.app_id,
        "subject_type": subject.subject_type,
        "username": subject.username,
        "email": subject.email,
        "status": subject.status,
        "ban_reason": subject.ban_reason,
        "created_at_ms": subject.created_at_ms,
        "last_login_at_ms": subject.last_login_at_ms,
    })
}

fn to_json_value<T: Serialize>(value: T) -> DomainResult<Value> {
    serde_json::to_value(value).map_err(|error| DomainError::Storage(error.to_string()))
}

/// Maps a [`DomainError`] to a stable machine-readable RPC error code.
#[must_use]
pub fn error_code(error: &DomainError) -> &'static str {
    match error {
        DomainError::InvalidCredentials => "INVALID_CREDENTIALS",
        DomainError::LicenseKeyAlreadyRedeemed => "KEY_ALREADY_REDEEMED",
        DomainError::LicenseKeyNotRedeemable { .. } => "KEY_NOT_REDEEMABLE",
        DomainError::DeviceLimitReached { .. } => "DEVICE_LIMIT_REACHED",
        DomainError::RebindLimitExceeded { .. } => "REBIND_LIMIT_EXCEEDED",
        DomainError::ConcurrencyLimitReached { .. } => "CONCURRENCY_LIMIT_REACHED",
        DomainError::SessionRotationConflict => "TOKEN_ROTATION_CONFLICT",
        DomainError::Blacklisted { .. } => "BLACKLISTED",
        DomainError::RateLimited { .. } => "RATE_LIMITED",
        DomainError::ReplayDetected => "REPLAY_DETECTED",
        DomainError::AuthModeNotAllowed { .. } => "AUTH_MODE_NOT_ALLOWED",
        DomainError::SubjectSuspended { .. } => "SUBJECT_SUSPENDED",
        DomainError::EntitlementInactive { .. } => "ENTITLEMENT_INACTIVE",
        DomainError::EntitlementExpired => "ENTITLEMENT_EXPIRED",
        DomainError::InsufficientUsageQuota { .. } => "INSUFFICIENT_USAGE_QUOTA",
        DomainError::OfflineLeaseDisabled => "OFFLINE_LEASE_DISABLED",
        DomainError::TwoFactorRequired => "TWO_FACTOR_REQUIRED",
        DomainError::TwoFactorEnrollmentRequired => "TWO_FACTOR_ENROLLMENT_REQUIRED",
        DomainError::InvalidTwoFactorCode => "INVALID_TWO_FACTOR_CODE",
        DomainError::ConcurrentModification { .. } => "CONCURRENT_MODIFICATION",
        DomainError::InvalidStatusTransition { .. } => "INVALID_STATUS_TRANSITION",
        DomainError::NotFound { .. } => "NOT_FOUND",
        DomainError::AlreadyExists { .. } => "ALREADY_EXISTS",
        DomainError::CloudFnDisabled => "CLOUDFN_DISABLED",
        DomainError::CloudFnTimeout { .. } => "CLOUDFN_TIMEOUT",
        DomainError::CloudFnMemoryLimitExceeded => "CLOUDFN_MEMORY_LIMIT",
        DomainError::CloudFnRuntimeError(_) => "CLOUDFN_RUNTIME_ERROR",
        DomainError::CloudFnPoolBusy => "CLOUDFN_POOL_BUSY",
        DomainError::CloudKvQuotaExceeded { .. } => "CLOUD_KV_QUOTA_EXCEEDED",
        DomainError::RiskBlocked { .. } => "RISK_BLOCKED",
        DomainError::RiskRuleLimitExceeded { .. } => "RISK_RULE_LIMIT_EXCEEDED",
        DomainError::InvalidInput(_) => "INVALID_INPUT",
        DomainError::WorkspaceIsolationViolation => "FORBIDDEN",
        DomainError::Crypto(_) | DomainError::Storage(_) => "INTERNAL_ERROR",
    }
}

/// Wire Protocol v1 gateway: rate-limit, app resolution, clock-skew signed
/// errors, atomic nonce replay protection, decryption, op dispatch, and
/// forward-secret signed responses.
#[derive(Clone)]
pub struct WireGateway {
    applications: Arc<dyn ApplicationRepo>,
    security: Arc<dyn SecurityRepo>,
    state: Arc<dyn StateStore>,
    licensing: Arc<LicensingService>,
    sessions: Arc<SessionService>,
    ws_ticket_port: Arc<dyn WsTicketPort>,
    cloud_repo: Option<Arc<dyn CloudFnRepo>>,
    cloudfn: Option<Arc<dyn CloudFnPort>>,
}

impl std::fmt::Debug for WireGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGateway")
            .field("rate_limit_max", &WIRE_RATE_LIMIT_MAX)
            .field("rate_limit_window_secs", &WIRE_RATE_LIMIT_WINDOW_SECS)
            .finish_non_exhaustive()
    }
}

impl WireGateway {
    /// Creates a gateway from port objects and the two core services.
    #[must_use]
    pub fn new(
        applications: Arc<dyn ApplicationRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
        licensing: Arc<LicensingService>,
        sessions: Arc<SessionService>,
    ) -> Self {
        Self {
            applications,
            security,
            state,
            licensing,
            sessions,
            ws_ticket_port: Arc::new(DisabledWsTicketPort),
            cloud_repo: None,
            cloudfn: None,
        }
    }

    /// Replaces the default disabled `ws_ticket` port with a runtime-provided
    /// ticket issuer/store implementation.
    #[must_use]
    pub fn with_ws_ticket_port(mut self, port: Arc<dyn WsTicketPort>) -> Self {
        self.ws_ticket_port = port;
        self
    }

    /// Enables the `get_vars` and `eval_fn` operations using the supplied cloud
    /// repository and sandbox execution port.
    #[must_use]
    pub fn with_cloudfn(
        mut self,
        cloud_repo: Arc<dyn CloudFnRepo>,
        cloudfn: Arc<dyn CloudFnPort>,
    ) -> Self {
        self.cloud_repo = Some(cloud_repo);
        self.cloudfn = Some(cloudfn);
        self
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_get_vars(
        &self,
        payload: Value,
        app: &crate::models::Application,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<Value> {
        let repo = self.cloud_repo.as_ref().ok_or_else(|| {
            DomainError::InvalidInput("cloud functions are not enabled on this gateway".to_owned())
        })?;
        let payload: GetVarsPayload = serde_json::from_value(payload)
            .map_err(|error| DomainError::InvalidInput(format!("invalid payload: {error}")))?;
        if let Some(keys) = &payload.keys {
            if keys.len() > GET_VARS_MAX_KEYS {
                return Err(DomainError::InvalidInput(format!(
                    "keys must contain at most {GET_VARS_MAX_KEYS} entries"
                )));
            }
        }
        // IP blacklist is always enforced before any visibility decision.
        crate::services::check_ip_and_hwid_blacklist(
            &self.security,
            app.workspace_id,
            app.id,
            client_ip,
            None,
            now_ms,
        )
        .await?;

        let authenticated = match (&payload.session_id, &payload.session_token) {
            (None, None) => false,
            (Some(session_id), Some(session_token)) => {
                self.sessions
                    .verify_active_session_context(
                        app.workspace_id,
                        app.id,
                        *session_id,
                        session_token,
                        client_ip,
                        now_ms,
                    )
                    .await?;
                true
            }
            _ => {
                return Err(DomainError::InvalidInput(
                    "session_id and session_token must be provided together".to_owned(),
                ));
            }
        };

        let vars = repo.list_remote_vars(app.workspace_id, app.id).await?;
        let mut visible = BTreeMap::new();
        for var in vars {
            if var.server_only {
                continue;
            }
            if !authenticated && var.require_auth {
                continue;
            }
            if let Some(keys) = &payload.keys {
                if !keys.iter().any(|key| key == &var.var_key) {
                    continue;
                }
            }
            visible.insert(var.var_key, var.value);
        }
        to_json_value(GetVarsOutput {
            vars: visible,
            authenticated,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_eval_fn(
        &self,
        payload: Value,
        app: &crate::models::Application,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<Value> {
        let repo = self.cloud_repo.as_ref().ok_or_else(|| {
            DomainError::InvalidInput("cloud functions are not enabled on this gateway".to_owned())
        })?;
        let engine = self.cloudfn.as_ref().ok_or_else(|| {
            DomainError::InvalidInput("cloud functions are not enabled on this gateway".to_owned())
        })?;
        let payload: EvalFnPayload = serde_json::from_value(payload)
            .map_err(|error| DomainError::InvalidInput(format!("invalid payload: {error}")))?;

        // Mandatory active-session authentication (never degrades silently).
        let verified = self
            .sessions
            .verify_active_session_context(
                app.workspace_id,
                app.id,
                payload.session_id,
                &payload.session_token,
                client_ip,
                now_ms,
            )
            .await?;

        // Dual CPU-abuse rate limits: per session (60/min) and per IP (120/min).
        let window = Duration::from_secs(CLOUDFN_RATE_WINDOW_SECS);
        let session_bucket = format!("cloudfn:session:{}:{}", app.id, payload.session_id);
        let session_decision = self
            .state
            .check_rate_limit(&session_bucket, CLOUDFN_SESSION_RATE_MAX, window)
            .await?;
        if !session_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: session_decision.reset_after_ms,
            });
        }
        let ip_bucket = format!("cloudfn:ip:{}:{client_ip}", app.id);
        let ip_decision = self
            .state
            .check_rate_limit(&ip_bucket, CLOUDFN_IP_RATE_MAX, window)
            .await?;
        if !ip_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: ip_decision.reset_after_ms,
            });
        }

        let function = repo
            .find_cloud_function_by_name(app.workspace_id, app.id, &payload.name)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "cloud_function",
            })?;
        if !function.enabled {
            return Err(DomainError::CloudFnDisabled);
        }

        // Server-side env includes `server_only` confidential variables.
        let vars = repo.list_remote_vars(app.workspace_id, app.id).await?;
        let env: BTreeMap<String, String> = vars
            .into_iter()
            .map(|var| (var.var_key, var.value))
            .collect();
        let ctx = CloudFnAuthContext {
            workspace_id: app.workspace_id,
            app_id: app.id,
            subject_id: verified.subject.id,
            subject_type: verified.subject.subject_type,
            username: verified.subject.username.clone(),
            entitlement_id: verified.entitlement.id,
            plan_code: verified.entitlement.plan_code.clone(),
            entitlement_kind: verified.entitlement.kind,
            expires_at_ms: verified.entitlement.expires_at_ms,
            remaining_uses: verified.entitlement.remaining_uses,
            device_id: verified.session.device_id,
            session_id: verified.session.id,
            client_ip: client_ip.to_owned(),
            client_version: payload
                .client_version
                .clone()
                .or_else(|| verified.session.client_version.clone())
                .unwrap_or_default(),
            server_ts_ms: now_ms,
            is_admin_test: false,
        };
        let output = engine
            .execute(CloudFnExecRequest {
                workspace_id: app.workspace_id,
                app_id: app.id,
                function_name: function.name,
                code_js: function.code_js,
                memory_limit_mb: function.memory_limit_mb,
                timeout_ms: function.timeout_ms,
                args: payload.args.unwrap_or(Value::Null),
                env,
                ctx,
                dry_run_kv: false,
            })
            .await?;
        to_json_value(EvalFnOutput {
            result: output.result,
            duration_ms: output.duration_ms,
        })
    }

    #[allow(clippy::unused_self, clippy::too_many_arguments)]
    fn seal_parts_error(
        &self,
        app_id: Uuid,
        client_pub: &AppKexPublicKey,
        client_nonce: &[u8; NONCE_LEN],
        sign_keypair: &lizen_proto::AppSignKeypair,
        code: &str,
        message: &str,
        now_secs: i64,
    ) -> DomainResult<ResponseEnvelope> {
        let response: RpcResponse<Value> = RpcResponse::error(code, message, now_secs);
        let plaintext = serde_json::to_vec(&response)
            .map_err(|error| DomainError::Storage(error.to_string()))?;
        Ok(seal_response_parts(
            app_id,
            client_pub,
            client_nonce,
            sign_keypair,
            now_secs,
            &plaintext,
        )?)
    }

    #[allow(clippy::unused_self)]
    fn seal_opened_response<T: Serialize + std::fmt::Debug>(
        &self,
        opened: &lizen_proto::OpenedRequest,
        sign_keypair: &lizen_proto::AppSignKeypair,
        now_secs: i64,
        response: &RpcResponse<T>,
    ) -> DomainResult<ResponseEnvelope> {
        Ok(seal_json_response(
            opened,
            sign_keypair,
            now_secs,
            response,
        )?)
    }

    #[allow(clippy::too_many_lines)]
    async fn dispatch_operation(
        &self,
        op: &str,
        payload: Value,
        app: &crate::models::Application,
        client_ip: &str,
        now_secs: i64,
    ) -> DomainResult<Value> {
        let now_ms = now_secs.saturating_mul(1_000);
        match op {
            "activate_key" => {
                let mut input: ActivateKeyInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                client_ip.clone_into(&mut input.client_ip);
                input.now_ms = now_ms;
                let output = self.licensing.activate_with_license_key(&input).await?;
                Ok(to_json_value(output)?)
            }
            "register" => {
                let mut input: RegisterAccountInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                client_ip.clone_into(&mut input.client_ip);
                input.now_ms = now_ms;
                let output = self.licensing.register_account(&input).await?;
                Ok(sanitized_subject(&output))
            }
            "login" => {
                let mut input: LoginAccountInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                client_ip.clone_into(&mut input.client_ip);
                input.now_ms = now_ms;
                let output = self.licensing.login_with_account(&input).await?;
                Ok(to_json_value(output)?)
            }
            "recharge_key" => {
                let mut input: RechargeKeyInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                client_ip.clone_into(&mut input.client_ip);
                input.now_ms = now_ms;
                let output = self.licensing.recharge_account_with_key(&input).await?;
                Ok(serde_json::json!({
                    "license_key": {
                        "id": output.license_key.id,
                        "key_prefix": output.license_key.key_prefix,
                        "kind": output.license_key.kind,
                        "plan_code": output.license_key.plan_code,
                        "status": output.license_key.status,
                        "redeemed_by_subject_id": output.license_key.redeemed_by_subject_id,
                        "redeemed_at_ms": output.license_key.redeemed_at_ms,
                    },
                    "subject": sanitized_subject(&output.subject),
                    "entitlement": output.entitlement,
                }))
            }
            "heartbeat" => {
                let mut input: HeartbeatInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                // Always trust the transport-observed peer IP, never a payload field.
                client_ip.clone_into(&mut input.client_ip);
                input.now_ms = now_ms;
                let output = self.sessions.heartbeat(&input).await?;
                Ok(to_json_value(output)?)
            }
            "consume_usage" => {
                let mut input: ConsumeUsageInput =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                input.workspace_id = app.workspace_id;
                input.app_id = app.id;
                input.now_ms = now_ms;
                let output: Entitlement = self.sessions.consume_usage(&input).await?;
                Ok(to_json_value(output)?)
            }
            "logout" => {
                let input: LogoutPayload = serde_json::from_value(payload).map_err(|error| {
                    DomainError::InvalidInput(format!("invalid payload: {error}"))
                })?;
                self.sessions
                    .logout_session(
                        app.workspace_id,
                        app.id,
                        input.session_id,
                        &input.session_token,
                        client_ip,
                    )
                    .await?;
                Ok(serde_json::json!({"logged_out": true}))
            }
            "ws_ticket" => {
                let request: WsTicketRequest =
                    serde_json::from_value(payload).map_err(|error| {
                        DomainError::InvalidInput(format!("invalid payload: {error}"))
                    })?;
                let output = self
                    .ws_ticket_port
                    .issue_ws_ticket(app, request, client_ip, now_ms)
                    .await?;
                Ok(to_json_value(output)?)
            }
            "get_vars" => self.handle_get_vars(payload, app, client_ip, now_ms).await,
            "eval_fn" => self.handle_eval_fn(payload, app, client_ip, now_ms).await,
            _ => Err(DomainError::InvalidInput(format!("unknown op: {op}"))),
        }
    }

    /// Handles one encrypted request envelope and returns a signed,
    /// forward-secret response envelope. Protocol-level rejections (clock skew,
    /// replay, rate limit) are returned as signed `RpcResponse` errors carrying
    /// the authoritative `server_ts`.
    #[allow(clippy::too_many_lines)]
    pub async fn handle_request_envelope(
        &self,
        envelope: &RequestEnvelope,
        client_ip: &str,
        now_secs: i64,
    ) -> DomainResult<ResponseEnvelope> {
        let client_pub = AppKexPublicKey::from_base64url(&envelope.c_pub)?;
        let client_nonce = decode_base64url_array::<NONCE_LEN>(&envelope.nonce, "req.nonce")?;

        // 1) Per-(app, IP) rate limit.
        let bucket = format!("wire:{}:{}", envelope.app_id, client_ip);
        let decision = self
            .state
            .check_rate_limit(
                &bucket,
                WIRE_RATE_LIMIT_MAX,
                Duration::from_secs(WIRE_RATE_LIMIT_WINDOW_SECS),
            )
            .await?;
        if !decision.allowed {
            if let Ok(Some(app)) = self
                .applications
                .find_application_by_id(envelope.app_id)
                .await
            {
                if let Ok((sign_keypair, _)) = self.applications.load_app_keypairs(app.id).await {
                    return self.seal_parts_error(
                        envelope.app_id,
                        &client_pub,
                        &client_nonce,
                        &sign_keypair,
                        "RATE_LIMITED",
                        &format!("rate limited; retry after {} ms", decision.reset_after_ms),
                        now_secs,
                    );
                }
            }
            return Err(DomainError::RateLimited {
                reset_after_ms: decision.reset_after_ms,
            });
        }

        // 2) Resolve application and keypairs.
        let app = self
            .applications
            .find_application_by_id(envelope.app_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        let (sign_keypair, kex_keypair) = self.applications.load_app_keypairs(app.id).await?;
        if app.status != RecordStatus::Active {
            return self.seal_parts_error(
                app.id,
                &client_pub,
                &client_nonce,
                &sign_keypair,
                "APP_INACTIVE",
                "application is not active",
                now_secs,
            );
        }

        // 3) Clock-skew validation with signed CLOCK_SKEW error response.
        if let Err(error) = validate_timestamp(envelope.ts, now_secs, MAX_CLOCK_SKEW_SECS) {
            return match error {
                lizen_proto::ProtoError::ClockSkew { .. } => self.seal_parts_error(
                    app.id,
                    &client_pub,
                    &client_nonce,
                    &sign_keypair,
                    "CLOCK_SKEW",
                    &format!("clock skew exceeded; server_ts={now_secs}"),
                    now_secs,
                ),
                other => Err(DomainError::Crypto(other)),
            };
        }

        // 4) Atomic nonce recording (180s TTL). Replays are audited and
        //    answered with a signed REPLAY_DETECTED error envelope.
        let recorded = self
            .state
            .check_and_record_nonce(app.id, &client_nonce, NONCE_TTL)
            .await?;
        if !recorded {
            record_audit(
                &self.security,
                app.workspace_id,
                Some(app.id),
                AuditActorType::Client,
                None,
                "proto.replay_blocked",
                Some(client_ip),
                Some(serde_json::json!({"app_id": app.id})),
            )
            .await?;
            return self.seal_parts_error(
                app.id,
                &client_pub,
                &client_nonce,
                &sign_keypair,
                "REPLAY_DETECTED",
                "replay detected",
                now_secs,
            );
        }

        // 5) Decrypt the request envelope.
        let opened = match open_request(envelope, &kex_keypair, now_secs) {
            Ok(opened) => opened,
            Err(error) => {
                return self.seal_parts_error(
                    app.id,
                    &client_pub,
                    &client_nonce,
                    &sign_keypair,
                    "INVALID_REQUEST",
                    &format!("request decryption failed: {error}"),
                    now_secs,
                );
            }
        };

        let rpc_request: RpcRequest<Value> = match serde_json::from_slice(&opened.payload) {
            Ok(request) => request,
            Err(error) => {
                let response: RpcResponse<Value> = RpcResponse::error(
                    "BAD_REQUEST",
                    format!("malformed request payload: {error}"),
                    now_secs,
                );
                return self.seal_opened_response(&opened, &sign_keypair, now_secs, &response);
            }
        };

        // 6) Dispatch and wrap success/business errors into RpcResponse.
        let result = self
            .dispatch_operation(
                &rpc_request.op,
                rpc_request.payload,
                &app,
                client_ip,
                now_secs,
            )
            .await;

        let response: RpcResponse<Value> = match result {
            Ok(data) => RpcResponse::success(now_secs, data),
            Err(error) => {
                let message = match &error {
                    // Never leak storage/crypto internals to remote clients.
                    DomainError::Crypto(_) | DomainError::Storage(_) => "internal error".to_owned(),
                    other => other.to_string(),
                };
                RpcResponse::error(error_code(&error), message, now_secs)
            }
        };
        self.seal_opened_response(&opened, &sign_keypair, now_secs, &response)
    }
}

/// Exposes the HWID factor type for downstream gateway consumers without
/// forcing them to depend on models directly.
pub type GatewayHwidFactors = HwidFactors;
