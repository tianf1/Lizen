//! Administrator session cryptography, mandatory two-step 2FA challenge tokens,
//! revocable sessions, and auth REST handlers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::header::SET_COOKIE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use lizen_domain::{AdminRole, AdminUser, DomainError, DomainResult, RecordStatus};
use lizen_proto::{
    ct_eq_bytes, decode_base64url, decode_base64url_array, hash_token, MasterKeyRing, ProtoError,
};
use moka::future::Cache;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::ApiError;
use crate::extract::{client_ip, is_mutating_method, origin_allowed, presented_session_token};
use crate::state::AppState;
use crate::unix_secs;

/// Name of the `HttpOnly` administrator session cookie.
pub const SESSION_COOKIE_NAME: &str = "lizen_admin_session";
/// Administrator session lifetime in seconds (12 hours).
pub const ADMIN_SESSION_TTL_SECS: u64 = 12 * 60 * 60;
/// Two-factor challenge lifetime in seconds (5 minutes).
pub const CHALLENGE_TTL_SECS: i64 = 300;

const SESSION_KEY_SALT: &[u8] = b"lizen-server-v1";
const SESSION_HMAC_INFO: &[u8] = b"lizen-admin-session-hmac-v1";
const CHALLENGE_HMAC_INFO: &[u8] = b"lizen-admin-challenge-hmac-v1";
const CHALLENGE_SIGN_DOMAIN: &[u8] = b"lizen-admin-challenge-v1:";
const SESSION_CACHE_CAPACITY: u64 = 10_000;
const CHALLENGE_CACHE_CAPACITY: u64 = 4_096;
const MAX_CHALLENGE_TOKEN_LEN: usize = 4_096;
const TWOFA_CHALLENGE_IP_RATE_MAX: u64 = 60;
const TWOFA_CHALLENGE_IP_RATE_WINDOW: Duration = Duration::from_secs(60);

type HmacSha256 = Hmac<Sha256>;

/// Domain-separated HMAC keys for admin sessions and two-factor challenges.
#[derive(Clone)]
pub struct ServerCrypto {
    challenge_key: [u8; 32],
}

impl std::fmt::Debug for ServerCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerCrypto([REDACTED])")
    }
}

impl Drop for ServerCrypto {
    fn drop(&mut self) {
        self.challenge_key.zeroize();
    }
}

impl ServerCrypto {
    /// Derives the admin session HMAC key from `MASTER_KEY` via
    /// `HKDF-SHA256(salt="lizen-server-v1", info="lizen-admin-session-hmac-v1")`
    /// unless an explicit `LIZEN_COOKIE_SECRET` is configured.
    pub fn derive(key_ring: &MasterKeyRing, cookie_secret: Option<&str>) -> DomainResult<Self> {
        let active = key_ring.active_key().map_err(DomainError::Crypto)?;
        let master_secret = active.to_secret_bytes();
        let configured = cookie_secret
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let ikm: &[u8] = configured.map_or(&master_secret[..], |secret| secret.as_bytes());
        let hkdf = Hkdf::<Sha256>::new(Some(SESSION_KEY_SALT), ikm);
        let mut session_key = Zeroizing::new([0_u8; 32]);
        hkdf.expand(SESSION_HMAC_INFO, &mut session_key[..])
            .map_err(|_| DomainError::Crypto(ProtoError::KeyDerivationFailed))?;
        let challenge_hkdf = Hkdf::<Sha256>::new(Some(SESSION_KEY_SALT), &session_key[..]);
        let mut challenge_key = [0_u8; 32];
        challenge_hkdf
            .expand(CHALLENGE_HMAC_INFO, &mut challenge_key)
            .map_err(|_| DomainError::Crypto(ProtoError::KeyDerivationFailed))?;
        Ok(Self { challenge_key })
    }

    /// Signs a challenge claim set as `payload_b64.mac_b64`.
    pub fn sign_challenge(&self, claims: &ChallengeClaims) -> DomainResult<String> {
        let payload =
            serde_json::to_vec(claims).map_err(|error| DomainError::Storage(error.to_string()))?;
        let payload_b64 = lizen_proto::encode_base64url(&payload);
        let mac = hmac_sha256(
            &self.challenge_key,
            &[CHALLENGE_SIGN_DOMAIN, payload_b64.as_bytes()],
        )?;
        Ok(format!(
            "{payload_b64}.{}",
            lizen_proto::encode_base64url(&mac)
        ))
    }

    /// Verifies a challenge token signature and expiry claim.
    pub fn verify_challenge(&self, token: &str) -> Result<ChallengeClaims, ApiError> {
        if token.is_empty() || token.len() > MAX_CHALLENGE_TOKEN_LEN {
            return Err(invalid_challenge());
        }
        let (payload_b64, mac_b64) = token.split_once('.').ok_or_else(invalid_challenge)?;
        if mac_b64.contains('.') || payload_b64.is_empty() || mac_b64.is_empty() {
            return Err(invalid_challenge());
        }
        let provided_mac = decode_base64url_array::<32>(mac_b64, "challenge.mac")
            .map_err(|_| invalid_challenge())?;
        let expected_mac = hmac_sha256(
            &self.challenge_key,
            &[CHALLENGE_SIGN_DOMAIN, payload_b64.as_bytes()],
        )
        .map_err(|_| ApiError::internal())?;
        if !ct_eq_bytes(&expected_mac, &provided_mac) {
            return Err(invalid_challenge());
        }
        let payload = decode_base64url(payload_b64).map_err(|_| invalid_challenge())?;
        let claims: ChallengeClaims =
            serde_json::from_slice(&payload).map_err(|_| invalid_challenge())?;
        if claims.jti.is_empty() || claims.exp <= unix_secs() {
            return Err(invalid_challenge());
        }
        Ok(claims)
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> DomainResult<[u8; 32]> {
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key)
        .map_err(|_| DomainError::Storage("invalid HMAC key length".to_owned()))?;
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut output = [0_u8; 32];
    output.copy_from_slice(&bytes);
    Ok(output)
}

fn invalid_challenge() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::UNAUTHORIZED,
        "INVALID_CHALLENGE",
        "challenge token is invalid, expired, or already used",
    )
}

async fn enforce_twofa_challenge_rate_limit(
    state: &AppState,
    client_ip: &str,
) -> Result<(), ApiError> {
    let bucket = format!("admin:2fa:challenge:ip:{client_ip}");
    let decision = state
        .state_store
        .check_rate_limit(
            &bucket,
            TWOFA_CHALLENGE_IP_RATE_MAX,
            TWOFA_CHALLENGE_IP_RATE_WINDOW,
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    if !decision.allowed {
        return Err(ApiError::rate_limited(
            "too many two-factor challenge attempts",
        ));
    }
    Ok(())
}

/// Stage bound into a two-factor challenge token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeStage {
    /// First-login TOTP enrollment confirmation.
    Enroll,
    /// Subsequent-login TOTP verification.
    Verify,
}

/// HMAC-signed claims of a two-factor challenge token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeClaims {
    /// Administrator the challenge was issued to.
    pub admin_id: Uuid,
    /// Required two-factor stage.
    pub stage: ChallengeStage,
    /// Expiry Unix timestamp in seconds.
    pub exp: i64,
    /// One-time identifier consumed from the server cache.
    pub jti: String,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    admin_id: Uuid,
    stage: ChallengeStage,
    exp: i64,
}

/// Bounded single-use cache of live two-factor challenge identifiers.
#[derive(Clone)]
pub struct ChallengeStore {
    challenges: Cache<String, PendingChallenge>,
}

impl std::fmt::Debug for ChallengeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChallengeStore([BOUNDED])")
    }
}

impl ChallengeStore {
    /// Creates a bounded challenge cache with a five-minute TTL.
    #[must_use]
    pub fn new() -> Self {
        Self {
            challenges: Cache::builder()
                .max_capacity(CHALLENGE_CACHE_CAPACITY)
                .time_to_live(Duration::from_secs(
                    u64::try_from(CHALLENGE_TTL_SECS).unwrap_or(300),
                ))
                .build(),
        }
    }

    /// Issues a signed, server-tracked one-time challenge token.
    pub async fn issue(
        &self,
        crypto: &ServerCrypto,
        admin_id: Uuid,
        stage: ChallengeStage,
    ) -> Result<String, ApiError> {
        let exp = unix_secs().saturating_add(CHALLENGE_TTL_SECS);
        let jti = random_token(16);
        let claims = ChallengeClaims {
            admin_id,
            stage,
            exp,
            jti: jti.clone(),
        };
        let token = crypto
            .sign_challenge(&claims)
            .map_err(|_| ApiError::internal())?;
        self.challenges
            .insert(
                jti,
                PendingChallenge {
                    admin_id,
                    stage,
                    exp,
                },
            )
            .await;
        Ok(token)
    }

    /// Verifies and atomically consumes a one-time challenge token.
    pub async fn consume(
        &self,
        crypto: &ServerCrypto,
        token: &str,
        expected_stage: ChallengeStage,
    ) -> Result<ChallengeClaims, ApiError> {
        let claims = crypto.verify_challenge(token)?;
        if claims.stage != expected_stage {
            return Err(ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                "INVALID_CHALLENGE_STAGE",
                "challenge token was issued for a different authentication stage",
            ));
        }
        let Some(entry) = self.challenges.remove(&claims.jti).await else {
            return Err(invalid_challenge());
        };
        let now = unix_secs();
        if entry.admin_id != claims.admin_id
            || entry.stage != claims.stage
            || entry.exp != claims.exp
            || entry.exp <= now
        {
            return Err(invalid_challenge());
        }
        Ok(claims)
    }
}

impl Default for ChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Server-side revocable administrator session record (stored keyed by token
/// hash, never by plaintext token).
#[derive(Debug, Clone)]
pub struct AdminSessionRecord {
    /// Administrator id.
    pub admin_id: Uuid,
    /// Workspace scoped to this session (if any).
    pub workspace_id: Option<Uuid>,
    /// Role snapshot at login.
    pub role: AdminRole,
    /// Session creation timestamp in UTC milliseconds.
    pub created_at_ms: i64,
}

/// Bounded 12-hour administrator session table keyed by `hash_token(token)`.
#[derive(Clone)]
pub struct AdminSessionStore {
    sessions: Cache<String, AdminSessionRecord>,
}

impl std::fmt::Debug for AdminSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminSessionStore([REDACTED])")
    }
}

impl AdminSessionStore {
    /// Creates a bounded session cache with a 12-hour TTL.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Cache::builder()
                .max_capacity(SESSION_CACHE_CAPACITY)
                .time_to_live(Duration::from_secs(ADMIN_SESSION_TTL_SECS))
                .build(),
        }
    }

    /// Stores a session record under its token hash.
    pub async fn insert(&self, token_hash: String, record: AdminSessionRecord) {
        self.sessions.insert(token_hash, record).await;
    }

    /// Looks up a live session record by token hash.
    pub async fn get(&self, token_hash: &str) -> Option<AdminSessionRecord> {
        self.sessions.get(token_hash).await
    }

    /// Revokes a session by token hash.
    pub async fn remove(&self, token_hash: &str) {
        self.sessions.remove(token_hash).await;
    }
}

impl Default for AdminSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Generates `num_bytes` CSPRNG bytes as unpadded `Base64URL`.
#[must_use]
pub(crate) fn random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0_u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    lizen_proto::encode_base64url(&bytes)
}

/// Sanitized administrator DTO; never contains `password_hash` or
/// `totp_secret_enc`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminDto {
    /// Administrator id.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Option<Uuid>,
    /// Login email.
    pub email: String,
    /// Administrative role.
    pub role: AdminRole,
    /// Account status.
    pub status: RecordStatus,
    /// Whether TOTP is enrolled.
    pub has_totp: bool,
    /// Whether at least one passkey credential is stored.
    pub has_passkey: bool,
    /// Creation timestamp in UTC milliseconds.
    pub created_at_ms: i64,
}

impl AdminDto {
    /// Builds a sanitized DTO from a domain administrator.
    #[must_use]
    pub fn from_admin(admin: &AdminUser) -> Self {
        Self {
            id: admin.id,
            workspace_id: admin.workspace_id,
            email: admin.email.clone(),
            role: admin.role,
            status: admin.status,
            has_totp: admin.totp_secret_enc.is_some(),
            has_passkey: admin
                .passkey_creds_json
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty() && value.trim() != "[]"),
            created_at_ms: admin.created_at_ms,
        }
    }
}

/// Authenticated full administrator session extracted from Bearer or Cookie.
#[derive(Debug, Clone)]
pub struct AdminContext {
    /// Freshly loaded active administrator row.
    pub admin: AdminUser,
    /// Workspace bound into the session.
    pub workspace_id: Option<Uuid>,
    /// Whether authentication was presented through the cookie.
    pub via_cookie: bool,
    /// Token hash used for revocation.
    pub token_hash: String,
}

impl AdminContext {
    /// Resolves the session workspace or rejects workspace-less admins.
    pub fn require_workspace(&self) -> Result<Uuid, ApiError> {
        self.workspace_id.ok_or_else(|| {
            ApiError::forbidden(
                "WORKSPACE_REQUIRED",
                "administrator session is not bound to a workspace",
            )
        })
    }
}

impl FromRequestParts<Arc<AppState>> for AdminContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let presented = presented_session_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("authentication required"))?;
        let token_hash = hash_token(&presented.token);
        let record = state
            .admin_sessions
            .get(&token_hash)
            .await
            .ok_or_else(|| ApiError::unauthorized("invalid or expired session"))?;
        let admin = state
            .admins
            .find_admin_by_id(record.admin_id)
            .await
            .map_err(|error| ApiError::from_domain(&error))?
            .ok_or_else(|| ApiError::unauthorized("invalid or expired session"))?;
        if admin.status != RecordStatus::Active || admin.workspace_id != record.workspace_id {
            state.admin_sessions.remove(&token_hash).await;
            return Err(ApiError::unauthorized("invalid or expired session"));
        }
        if presented.from_cookie
            && is_mutating_method(&parts.method)
            && !origin_allowed(&parts.headers, &state.config)
        {
            return Err(ApiError::forbidden(
                "CSRF_ORIGIN_MISMATCH",
                "request origin is not allowed",
            ));
        }
        Ok(Self {
            admin,
            workspace_id: record.workspace_id,
            via_cookie: presented.from_cookie,
            token_hash,
        })
    }
}

fn session_cookie(token: &str, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={ADMIN_SESSION_TTL_SECS}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_session_cookie(secure: bool) -> String {
    let mut cookie = format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

async fn establish_session(state: &Arc<AppState>, admin: AdminUser) -> Result<Response, ApiError> {
    let session_token = random_token(32);
    let token_hash = hash_token(&session_token);
    let record = AdminSessionRecord {
        admin_id: admin.id,
        workspace_id: admin.workspace_id,
        role: admin.role,
        created_at_ms: lizen_domain::now_ms(),
    };
    state.admin_sessions.insert(token_hash, record).await;
    let body = serde_json::json!({
        "admin": AdminDto::from_admin(&admin),
        "session_token": session_token,
    });
    let mut response = Json(body).into_response();
    let cookie = session_cookie(&session_token, state.config.cookie_secure);
    let value = HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?;
    response.headers_mut().insert(SET_COOKIE, value);
    Ok(response)
}

/// Request body for `POST /api/v1/admin/auth/login`.
#[derive(Debug, Clone, Deserialize)]
pub struct LoginRequest {
    /// Administrator email.
    pub email: String,
    /// Plaintext password.
    pub password: String,
}

/// `POST /api/v1/admin/auth/login`.
pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    crate::extract::ApiJson(request): crate::extract::ApiJson<LoginRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let client_ip = client_ip(&state.config, &headers, peer);
    let step = state
        .admin_auth
        .start_admin_login(&request.email, &request.password, &client_ip)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    let value = match step {
        lizen_domain::AdminLoginStep::RequiresTwoFactorEnrollment {
            admin_id,
            totp_secret,
            otpauth_uri,
        } => {
            let challenge_token = state
                .challenges
                .issue(&state.crypto, admin_id, ChallengeStage::Enroll)
                .await?;
            serde_json::json!({
                "status": "requires_2fa_enrollment",
                "challenge_token": challenge_token,
                "totp_secret": totp_secret,
                "otpauth_uri": otpauth_uri,
            })
        }
        lizen_domain::AdminLoginStep::RequiresTwoFactorVerification {
            admin_id,
            has_totp,
            has_passkey,
        } => {
            let challenge_token = state
                .challenges
                .issue(&state.crypto, admin_id, ChallengeStage::Verify)
                .await?;
            serde_json::json!({
                "status": "requires_2fa_verification",
                "challenge_token": challenge_token,
                "has_totp": has_totp,
                "has_passkey": has_passkey,
            })
        }
    };
    Ok(Json(value))
}

/// Request body for `POST /api/v1/admin/auth/2fa/enroll`.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollRequest {
    /// Challenge token returned by the password step.
    pub challenge_token: String,
    /// Pending Base32 TOTP secret returned by the password step.
    pub totp_secret: String,
    /// Six-digit authenticator code.
    pub code: String,
}

/// `POST /api/v1/admin/auth/2fa/enroll`.
pub async fn enroll(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    crate::extract::ApiJson(request): crate::extract::ApiJson<EnrollRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip(&state.config, &headers, peer);
    enforce_twofa_challenge_rate_limit(&state, &client_ip).await?;
    let claims = state
        .challenges
        .consume(
            &state.crypto,
            &request.challenge_token,
            ChallengeStage::Enroll,
        )
        .await?;
    let admin = state
        .admin_auth
        .confirm_totp_enrollment(
            claims.admin_id,
            &request.totp_secret,
            &request.code,
            unix_secs(),
            &client_ip,
        )
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    establish_session(&state, admin).await
}

/// Request body for `POST /api/v1/admin/auth/2fa/verify`.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyRequest {
    /// Challenge token returned by the password step.
    pub challenge_token: String,
    /// Six-digit authenticator code.
    pub code: String,
}

/// `POST /api/v1/admin/auth/2fa/verify`.
pub async fn verify(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    crate::extract::ApiJson(request): crate::extract::ApiJson<VerifyRequest>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip(&state.config, &headers, peer);
    enforce_twofa_challenge_rate_limit(&state, &client_ip).await?;
    let claims = state
        .challenges
        .consume(
            &state.crypto,
            &request.challenge_token,
            ChallengeStage::Verify,
        )
        .await?;
    let admin = state
        .admin_auth
        .verify_admin_totp(claims.admin_id, &request.code, unix_secs(), &client_ip)
        .await
        .map_err(|error| ApiError::from_domain(&error))?;
    establish_session(&state, admin).await
}

/// `POST /api/v1/admin/auth/logout`.
pub async fn logout(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
) -> Result<Response, ApiError> {
    state.admin_sessions.remove(&admin.token_hash).await;
    let mut response = Json(serde_json::json!({"logged_out": true})).into_response();
    let cookie = clear_session_cookie(state.config.cookie_secure);
    let value = HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?;
    response.headers_mut().insert(SET_COOKIE, value);
    Ok(response)
}

/// `GET /api/v1/admin/auth/me`.
pub async fn me(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
) -> Result<Json<serde_json::Value>, ApiError> {
    let workspace = match admin.workspace_id {
        Some(workspace_id) => state
            .workspaces
            .get_workspace(workspace_id)
            .await
            .map_err(|error| ApiError::from_domain(&error))?,
        None => None,
    };
    Ok(Json(serde_json::json!({
        "admin": AdminDto::from_admin(&admin.admin),
        "workspace": workspace,
        "server_mode": state.config.mode.as_str(),
    })))
}
