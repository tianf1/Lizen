//! Cryptographic authentication helpers and the mandatory-2FA admin service.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use lizen_proto::ct_eq_str;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use uuid::Uuid;

use crate::enums::{AdminRole, AuditActorType, PlanTier, RecordStatus};
use crate::error::{DomainError, DomainResult};
use crate::models::{NewAdminUser, Workspace};
use crate::ports::{AdminRepo, SecurityRepo, StateStore, WorkspaceRepo};
use crate::services::record_audit;
use crate::state::RateLimitDecision;

/// Name of the auto-created self-hosted workspace when `bootstrap_admin` runs
/// without an explicit slug.
pub const DEFAULT_WORKSPACE_SLUG: &str = "default";

const TOTP_PERIOD_SECS: i64 = 30;
const TOTP_DIGITS: u32 = 6;
const TOTP_SECRET_LEN_BYTES: usize = 20;
const TOTP_ISSUER: &str = "Lizen";
const TOTP_REPLAY_TTL: Duration = Duration::from_secs(90);
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `Argon2id` password hasher producing standard PHC strings.
///
/// Production parameters match `docs/protocol.md` §1 (`m = 65536 KiB`,
/// `t = 3`, `p = 1`). Tests may inject lighter parameters via
/// [`PasswordHasher::testing`] or [`PasswordHasher::new`].
#[derive(Debug, Clone)]
pub struct PasswordHasher {
    params: Params,
    dummy_hash: String,
    async_limits: Arc<tokio::sync::Semaphore>,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self::production()
    }
}

impl PasswordHasher {
    /// Production parameters: `Argon2id`, `m = 65536 KiB`, `t = 3`, `p = 1`.
    #[must_use]
    pub fn production() -> Self {
        let params = Params::new(65_536, 3, 1, None).unwrap_or(Params::DEFAULT);
        Self::from_params(params)
    }

    /// Lightweight parameters for unit/integration tests
    /// (`m = 4096 KiB`, `t = 1`, `p = 1`).
    #[must_use]
    pub fn testing() -> Self {
        let params = Params::new(4_096, 1, 1, None).unwrap_or(Params::DEFAULT);
        Self::from_params(params)
    }

    /// Custom Argon2 parameters (`m_cost` KiB, `t_cost` iterations, `p_cost` lanes).
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> DomainResult<Self> {
        let params = Params::new(m_cost_kib, t_cost, p_cost, None).map_err(|error| {
            DomainError::InvalidInput(format!("invalid Argon2 params: {error}"))
        })?;
        let hasher = Self {
            params,
            dummy_hash: String::new(),
            async_limits: Self::new_async_limiter(),
        };
        let dummy_hash = hasher.hash_password("lizen-dummy-password-for-timing")?;
        Ok(Self {
            params: hasher.params,
            dummy_hash,
            async_limits: hasher.async_limits,
        })
    }

    fn from_params(params: Params) -> Self {
        let mut hasher = Self {
            params,
            dummy_hash: String::new(),
            async_limits: Self::new_async_limiter(),
        };
        if let Ok(hash) = hasher.hash_password("lizen-dummy-password-for-timing") {
            hasher.dummy_hash = hash;
        }
        hasher
    }

    fn new_async_limiter() -> Arc<tokio::sync::Semaphore> {
        let permits = std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .clamp(1, 8);
        Arc::new(tokio::sync::Semaphore::new(permits))
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// Hashes `plaintext` into a PHC string (`$argon2id$v=19$...`).
    pub fn hash_password(&self, plaintext: &str) -> DomainResult<String> {
        let hash = self
            .argon2()
            .hash_password(plaintext.as_bytes())
            .map_err(|error| DomainError::Storage(format!("password hashing failed: {error}")))?;
        Ok(hash.to_string())
    }

    /// Verifies `plaintext` against a stored PHC string. Malformed hashes
    /// return `Ok(false)` rather than leaking parser details.
    pub fn verify_password(&self, plaintext: &str, phc_hash: &str) -> DomainResult<bool> {
        Ok(self
            .argon2()
            .verify_password(plaintext.as_bytes(), phc_hash)
            .is_ok())
    }

    /// Pre-computed dummy PHC hash used to equalize response timing when an
    /// account does not exist.
    #[must_use]
    pub fn dummy_hash(&self) -> &str {
        &self.dummy_hash
    }

    /// Runs a full Argon2 verification against the dummy hash, discarding the
    /// result. Call this before returning `InvalidCredentials` for unknown
    /// accounts to mitigate timing-based account enumeration.
    pub fn verify_dummy(&self, plaintext: &str) -> bool {
        self.verify_password(plaintext, &self.dummy_hash)
            .unwrap_or(false)
    }

    async fn acquire_async_permit(&self) -> DomainResult<tokio::sync::OwnedSemaphorePermit> {
        self.async_limits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| DomainError::Storage("password hashing limiter closed".to_owned()))
    }

    fn map_join_error(error: &tokio::task::JoinError) -> DomainError {
        DomainError::Storage(format!("password hashing worker failed: {error}"))
    }

    /// Asynchronously hashes `plaintext` on a bounded blocking worker pool so
    /// `Argon2id` never stalls Tokio network or WebSocket worker threads.
    pub async fn hash_password_async(&self, plaintext: &str) -> DomainResult<String> {
        let permit = self.acquire_async_permit().await?;
        let service = self.clone();
        let plaintext = zeroize::Zeroizing::new(plaintext.to_owned());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            service.hash_password(&plaintext)
        })
        .await
        .map_err(|error| Self::map_join_error(&error))?
    }

    /// Asynchronously verifies `plaintext` against a stored PHC hash on the
    /// same bounded blocking worker pool.
    pub async fn verify_password_async(
        &self,
        plaintext: &str,
        phc_hash: &str,
    ) -> DomainResult<bool> {
        let permit = self.acquire_async_permit().await?;
        let service = self.clone();
        let plaintext = zeroize::Zeroizing::new(plaintext.to_owned());
        let phc_hash = phc_hash.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            service.verify_password(&plaintext, &phc_hash)
        })
        .await
        .map_err(|error| Self::map_join_error(&error))?
    }

    /// Asynchronously performs a dummy `Argon2id` verification for timing
    /// equalization without blocking Tokio worker threads.
    pub async fn verify_dummy_async(&self, plaintext: &str) -> DomainResult<bool> {
        let permit = self.acquire_async_permit().await?;
        let service = self.clone();
        let plaintext = zeroize::Zeroizing::new(plaintext.to_owned());
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            service.verify_dummy(&plaintext)
        })
        .await
        .map_err(|error| Self::map_join_error(&error))?;
        Ok(ok)
    }
}

/// RFC 6238 TOTP service: 6 digits, 30-second period, HMAC-SHA1, Base32 secret.
#[derive(Debug, Clone, Copy, Default)]
pub struct TotpService;

impl TotpService {
    /// Creates a TOTP service.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Generates a fresh 160-bit secret encoded as unpadded uppercase Base32.
    pub fn generate_secret(&self) -> DomainResult<String> {
        let mut bytes = [0_u8; TOTP_SECRET_LEN_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        Ok(base32_encode(&bytes))
    }

    /// Builds the Key URI used by authenticator apps:
    /// `otpauth://totp/Lizen:<email>?secret=<BASE32>&issuer=Lizen&digits=6&period=30`.
    #[must_use]
    pub fn otpauth_uri(&self, account_email: &str, secret_base32: &str) -> String {
        let label = format!("{TOTP_ISSUER}:{}", url_encode_component(account_email));
        format!(
            "otpauth://totp/{label}?secret={secret_base32}&issuer={TOTP_ISSUER}&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
        )
    }

    /// Computes the current 6-digit code for `now_secs`.
    pub fn generate_code(&self, secret_base32: &str, now_secs: i64) -> DomainResult<String> {
        let step = u64::try_from(now_secs.div_euclid(TOTP_PERIOD_SECS)).unwrap_or(0);
        self.code_for_step(secret_base32, step)
    }

    /// Computes the 6-digit code for a specific TOTP time step.
    pub fn code_for_step(&self, secret_base32: &str, step: u64) -> DomainResult<String> {
        let key = base32_decode(secret_base32)?;
        let mut mac = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&key)
            .map_err(|_| DomainError::InvalidInput("invalid TOTP secret key".to_owned()))?;
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let last = digest.last().copied().unwrap_or(0);
        let offset = usize::from(last & 0x0f);
        let slice = digest
            .get(offset..offset.saturating_add(4))
            .ok_or_else(|| DomainError::InvalidInput("invalid TOTP digest".to_owned()))?;
        let binary = (u32::from(slice[0] & 0x7f) << 24)
            | (u32::from(slice[1]) << 16)
            | (u32::from(slice[2]) << 8)
            | u32::from(slice[3]);
        let code = binary % 1_000_000;
        Ok(format!("{code:06}"))
    }

    /// Verifies a 6-digit code with ±1 time-step tolerance using constant-time
    /// comparison, returning the matched `time_step` on success.
    pub fn verify_code(
        &self,
        secret_base32: &str,
        code: &str,
        now_secs: i64,
    ) -> DomainResult<Option<u64>> {
        if code.len() != usize::try_from(TOTP_DIGITS).unwrap_or(6)
            || !code.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Ok(None);
        }
        let step_signed = now_secs.div_euclid(TOTP_PERIOD_SECS);
        if step_signed < 0 {
            return Ok(None);
        }
        let step = u64::try_from(step_signed).unwrap_or(0);
        let candidates = [step.saturating_sub(1), step, step.saturating_add(1)];
        for candidate in candidates {
            let expected = self.code_for_step(secret_base32, candidate)?;
            if ct_eq_str(&expected, code) {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Verifies `code` and atomically consumes `(admin_id, time_step)` in the
    /// `StateStore` so the same TOTP code cannot be replayed within its window.
    pub async fn verify_and_consume(
        &self,
        state: &Arc<dyn StateStore>,
        admin_id: Uuid,
        secret_base32: &str,
        code: &str,
        now_secs: i64,
    ) -> DomainResult<u64> {
        let Some(step) = self.verify_code(secret_base32, code, now_secs)? else {
            return Err(DomainError::InvalidTwoFactorCode);
        };
        // Injective 16-byte encoding of `time_step`; `admin_id` is the app key
        // component of the nonce tuple `(admin_id, time_step)`.
        let mut nonce = [0_u8; 16];
        nonce[8..].copy_from_slice(&step.to_be_bytes());
        let accepted = state
            .check_and_record_nonce(admin_id, &nonce, TOTP_REPLAY_TTL)
            .await?;
        if !accepted {
            return Err(DomainError::ReplayDetected);
        }
        Ok(step)
    }
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 0x1f) as usize;
            out.push(char::from(BASE32_ALPHABET[index]));
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(char::from(BASE32_ALPHABET[index]));
    }
    out
}

fn base32_decode(input: &str) -> DomainResult<Vec<u8>> {
    let trimmed = input.trim().trim_end_matches('=').to_ascii_uppercase();
    let mut out = Vec::with_capacity(trimmed.len().saturating_mul(5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in trimmed.chars() {
        let value = match ch {
            'A'..='Z' => u32::from(ch as u8 - b'A'),
            '2'..='7' => u32::from(ch as u8 - b'2') + 26,
            _ => {
                return Err(DomainError::InvalidInput(
                    "invalid Base32 character in TOTP secret".to_owned(),
                ));
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap_or(0));
        }
    }
    Ok(out)
}

fn url_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Input for `lizen init`-style administrator bootstrap.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapAdminInput {
    /// Optional workspace slug (defaults to [`DEFAULT_WORKSPACE_SLUG`]).
    pub workspace_slug: Option<String>,
    /// Optional workspace display name.
    pub workspace_name: Option<String>,
    /// Administrator login email.
    pub email: String,
    /// Initial plaintext password (hashed with Argon2id, never persisted).
    pub password: String,
}

impl std::fmt::Debug for BootstrapAdminInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapAdminInput")
            .field("workspace_slug", &self.workspace_slug)
            .field("workspace_name", &self.workspace_name)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl BootstrapAdminInput {
    /// Creates bootstrap input for the default self-hosted workspace.
    #[must_use]
    pub fn new(email: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            workspace_slug: None,
            workspace_name: None,
            email: email.into(),
            password: password.into(),
        }
    }
}

/// Outcome of the password step of administrator login.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum AdminLoginStep {
    /// No second factor is enrolled yet; the administrator must confirm the
    /// returned pending TOTP secret before any console access is granted.
    RequiresTwoFactorEnrollment {
        /// Administrator id.
        admin_id: Uuid,
        /// Pending Base32 TOTP secret (not yet persisted).
        totp_secret: String,
        /// `otpauth://` provisioning URI for the pending secret.
        otpauth_uri: String,
    },
    /// A second factor is enrolled; the caller must now submit a TOTP code.
    RequiresTwoFactorVerification {
        /// Administrator id.
        admin_id: Uuid,
        /// Whether a TOTP secret is enrolled.
        has_totp: bool,
        /// Whether at least one passkey credential is enrolled.
        has_passkey: bool,
    },
}

impl std::fmt::Debug for AdminLoginStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RequiresTwoFactorEnrollment {
                admin_id,
                totp_secret: _,
                otpauth_uri: _,
            } => f
                .debug_struct("RequiresTwoFactorEnrollment")
                .field("admin_id", admin_id)
                .field("totp_secret", &"[REDACTED]")
                .field("otpauth_uri", &"[REDACTED]")
                .finish(),
            Self::RequiresTwoFactorVerification {
                admin_id,
                has_totp,
                has_passkey,
            } => f
                .debug_struct("RequiresTwoFactorVerification")
                .field("admin_id", admin_id)
                .field("has_totp", has_totp)
                .field("has_passkey", has_passkey)
                .finish(),
        }
    }
}

const ADMIN_LOGIN_IP_MAX: u64 = 30;
const ADMIN_LOGIN_WINDOW: Duration = Duration::from_secs(60);
const ADMIN_LOGIN_PAIR_FAIL_MAX: u64 = 5;
const ADMIN_LOGIN_PAIR_FAIL_WINDOW: Duration = Duration::from_secs(60);
const ADMIN_LOGIN_ACCOUNT_FAIL_MAX: u64 = 30;
const ADMIN_LOGIN_ACCOUNT_FAIL_WINDOW: Duration = Duration::from_secs(300);
const ADMIN_LOGIN_ALERT_MAX: u64 = 1;
const ADMIN_LOGIN_ALERT_WINDOW: Duration = Duration::from_secs(300);
const TRUSTED_LOGIN_IP_CAPACITY: usize = 4_096;
const TRUSTED_LOGIN_IP_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;
const ADMIN_TOTP_IP_MAX: u64 = 20;
const ADMIN_TOTP_ACCOUNT_MAX: u64 = 10;
const ADMIN_TOTP_WINDOW: Duration = Duration::from_secs(300);
const PENDING_TTL_MS: i64 = 300_000;

fn normalize_login_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

fn remember_trusted_login_ip_in(
    cache: &mut HashMap<(String, String), i64>,
    email: &str,
    client_ip: &str,
    now_ms: i64,
) {
    cache.retain(|_, expires_at_ms| *expires_at_ms > now_ms);
    if cache.len() >= TRUSTED_LOGIN_IP_CAPACITY {
        if let Some(oldest_key) = cache
            .iter()
            .min_by_key(|(_, expires_at_ms)| **expires_at_ms)
            .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest_key);
        }
    }
    cache.insert(
        (normalize_login_email(email), client_ip.to_owned()),
        now_ms.saturating_add(TRUSTED_LOGIN_IP_TTL_MS),
    );
}

#[derive(Debug, Clone)]
struct PendingEnrollment {
    secret: String,
    expires_at_ms: i64,
}

#[derive(Debug, Clone)]
struct PendingVerification {
    expires_at_ms: i64,
}

#[derive(Debug, Default)]
struct PendingChallenges {
    enrollments: HashMap<Uuid, PendingEnrollment>,
    verifications: HashMap<Uuid, PendingVerification>,
}

/// Administrator authentication service enforcing mandatory 2FA enrollment.
#[derive(Clone)]
pub struct AdminAuthService {
    workspaces: Arc<dyn WorkspaceRepo>,
    admins: Arc<dyn AdminRepo>,
    security: Arc<dyn SecurityRepo>,
    state: Arc<dyn StateStore>,
    hasher: PasswordHasher,
    totp: TotpService,
    pending: Arc<Mutex<PendingChallenges>>,
    trusted_login_ips: Arc<Mutex<HashMap<(String, String), i64>>>,
}

impl std::fmt::Debug for AdminAuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAuthService").finish_non_exhaustive()
    }
}

impl AdminAuthService {
    /// Creates a service with production Argon2id parameters.
    #[must_use]
    pub fn new(
        workspaces: Arc<dyn WorkspaceRepo>,
        admins: Arc<dyn AdminRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
    ) -> Self {
        Self::with_hasher(
            workspaces,
            admins,
            security,
            state,
            PasswordHasher::production(),
        )
    }

    /// Creates a service with an injected [`PasswordHasher`].
    #[must_use]
    pub fn with_hasher(
        workspaces: Arc<dyn WorkspaceRepo>,
        admins: Arc<dyn AdminRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
        hasher: PasswordHasher,
    ) -> Self {
        Self {
            workspaces,
            admins,
            security,
            state,
            hasher,
            totp: TotpService::new(),
            pending: Arc::new(Mutex::new(PendingChallenges::default())),
            trusted_login_ips: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn pending_lock(&self) -> DomainResult<std::sync::MutexGuard<'_, PendingChallenges>> {
        self.pending.lock().map_err(|_| {
            DomainError::Storage("administrator pending-challenge lock poisoned".to_owned())
        })
    }

    fn is_trusted_login_ip(&self, email: &str, client_ip: &str) -> bool {
        let key = (normalize_login_email(email), client_ip.to_owned());
        let now_ms = crate::now_ms();
        let Ok(mut cache) = self.trusted_login_ips.lock() else {
            return false;
        };
        let active = cache
            .get(&key)
            .is_some_and(|expires_at_ms| *expires_at_ms > now_ms);
        if !active {
            cache.remove(&key);
        }
        active
    }

    fn remember_trusted_login_ip(
        &self,
        email: &str,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        let mut cache = self.trusted_login_ips.lock().map_err(|_| {
            DomainError::Storage("administrator trusted-IP cache lock poisoned".to_owned())
        })?;
        remember_trusted_login_ip_in(&mut cache, email, client_ip, now_ms);
        Ok(())
    }

    async fn rollback_login_reservations(
        &self,
        pair_bucket: &str,
        account_bucket: &str,
        account_reserved: bool,
    ) {
        let _ = self.state.release_rate_limit(pair_bucket).await;
        if account_reserved {
            let _ = self.state.release_rate_limit(account_bucket).await;
        }
    }

    async fn audit_login_failed(
        &self,
        admin: &crate::AdminUser,
        client_ip: &str,
        reason: &str,
    ) -> DomainResult<()> {
        record_audit(
            &self.security,
            admin.workspace_id.unwrap_or_default(),
            None,
            AuditActorType::Admin,
            Some(admin.id.to_string()),
            "admin.login_failed",
            Some(client_ip),
            Some(serde_json::json!({"reason": reason})),
        )
        .await
    }

    async fn maybe_audit_lockout_alert(
        &self,
        admin: &crate::AdminUser,
        client_ip: &str,
    ) -> DomainResult<()> {
        let alert_bucket = format!("admin:login:lockout_alert:{}", admin.email);
        let alert_decision = self
            .state
            .check_rate_limit(
                &alert_bucket,
                ADMIN_LOGIN_ALERT_MAX,
                ADMIN_LOGIN_ALERT_WINDOW,
            )
            .await?;
        if alert_decision.allowed {
            record_audit(
                &self.security,
                admin.workspace_id.unwrap_or_default(),
                None,
                AuditActorType::System,
                None,
                "admin.login_lockout_alert",
                Some(client_ip),
                Some(serde_json::json!({
                    "email": admin.email,
                    "threshold": ADMIN_LOGIN_ACCOUNT_FAIL_MAX,
                    "window_secs": ADMIN_LOGIN_ACCOUNT_FAIL_WINDOW.as_secs(),
                })),
            )
            .await?;
        }
        Ok(())
    }

    async fn handle_existing_login_failure(
        &self,
        admin: &crate::AdminUser,
        client_ip: &str,
        reason: &str,
        reserved_account_decision: Option<RateLimitDecision>,
        account_bucket: &str,
    ) -> DomainResult<()> {
        let account_decision = match reserved_account_decision {
            Some(decision) => decision,
            None => {
                self.state
                    .check_rate_limit(
                        account_bucket,
                        ADMIN_LOGIN_ACCOUNT_FAIL_MAX,
                        ADMIN_LOGIN_ACCOUNT_FAIL_WINDOW,
                    )
                    .await?
            }
        };
        self.audit_login_failed(admin, client_ip, reason).await?;
        if !account_decision.allowed || account_decision.remaining == 0 {
            self.maybe_audit_lockout_alert(admin, client_ip).await?;
        }
        Ok(())
    }

    async fn enforce_totp_rate_limit(&self, admin_id: Uuid, client_ip: &str) -> DomainResult<()> {
        let ip_bucket = format!("admin:totp:ip:{client_ip}");
        let ip_decision = self
            .state
            .check_rate_limit(&ip_bucket, ADMIN_TOTP_IP_MAX, ADMIN_TOTP_WINDOW)
            .await?;
        if !ip_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: ip_decision.reset_after_ms,
            });
        }
        let account_bucket = format!("admin:totp:account:{admin_id}");
        let account_decision = self
            .state
            .check_rate_limit(&account_bucket, ADMIN_TOTP_ACCOUNT_MAX, ADMIN_TOTP_WINDOW)
            .await?;
        if !account_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: account_decision.reset_after_ms,
            });
        }
        Ok(())
    }

    async fn audit_totp_failure(
        &self,
        admin: &crate::AdminUser,
        client_ip: &str,
        stage: &str,
    ) -> DomainResult<()> {
        record_audit(
            &self.security,
            admin.workspace_id.unwrap_or_default(),
            None,
            AuditActorType::Admin,
            Some(admin.id.to_string()),
            "admin.totp_failed",
            Some(client_ip),
            Some(serde_json::json!({"stage": stage})),
        )
        .await
    }

    /// Ensures the self-hosted default workspace exists (creating it when
    /// missing), creates a `PlatformAdmin` without 2FA (enrollment is forced at
    /// first login), and writes an `admin.bootstrap` audit entry.
    pub async fn bootstrap_admin(
        &self,
        input: &BootstrapAdminInput,
    ) -> DomainResult<crate::AdminUser> {
        if self.admins.count_admins().await? > 0 {
            return Err(DomainError::AlreadyExists {
                entity: "admin_user",
                field: "bootstrap",
            });
        }
        let password_len = input.password.chars().count();
        if !(8..=256).contains(&password_len) {
            return Err(DomainError::InvalidInput(
                "administrator password must be 8..=256 characters".to_owned(),
            ));
        }
        if !input.email.contains('@') || input.email.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "administrator email is malformed".to_owned(),
            ));
        }
        let slug = input
            .workspace_slug
            .clone()
            .unwrap_or_else(|| DEFAULT_WORKSPACE_SLUG.to_owned());
        let workspace = if let Some(existing) = self.workspaces.get_workspace_by_slug(&slug).await?
        {
            existing
        } else {
            let name = input
                .workspace_name
                .clone()
                .unwrap_or_else(|| "Default Workspace".to_owned());
            self.workspaces
                .create_workspace(&Workspace::new(slug, name, PlanTier::SelfHosted))
                .await?
        };

        let password_hash = self.hasher.hash_password_async(&input.password).await?;
        let new_admin = NewAdminUser {
            workspace_id: Some(workspace.id),
            email: input.email.trim().to_ascii_lowercase(),
            password_hash,
            role: AdminRole::PlatformAdmin,
            totp_secret: None,
            passkey_creds_json: None,
            status: RecordStatus::Active,
        };
        let admin = self.admins.create_admin(&new_admin).await?;
        record_audit(
            &self.security,
            workspace.id,
            None,
            AuditActorType::System,
            Some(admin.id.to_string()),
            "admin.bootstrap",
            None,
            Some(serde_json::json!({"email": admin.email, "role": admin.role.as_str()})),
        )
        .await?;
        Ok(admin)
    }

    /// Step 1 of administrator login: rate-limit, verify password with dummy
    /// hash for unknown accounts, check active status, then demand mandatory
    /// 2FA enrollment or verification.
    #[allow(clippy::too_many_lines)]
    pub async fn start_admin_login(
        &self,
        email: &str,
        password: &str,
        client_ip: &str,
    ) -> DomainResult<AdminLoginStep> {
        // L1: per-IP total request budget (before any Argon2 work).
        let ip_bucket = format!("admin:login:ip:{client_ip}");
        let ip_decision = self
            .state
            .check_rate_limit(&ip_bucket, ADMIN_LOGIN_IP_MAX, ADMIN_LOGIN_WINDOW)
            .await?;
        if !ip_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: ip_decision.reset_after_ms,
            });
        }

        let normalized_email = normalize_login_email(email);
        // Reserve-before-Argon2: L2 consumes one slot atomically before any
        // password hashing so concurrent requests cannot race past the cap.
        let pair_bucket = format!("admin:login:pair_fail:{client_ip}:{normalized_email}");
        let pair_decision = self
            .state
            .check_rate_limit(
                &pair_bucket,
                ADMIN_LOGIN_PAIR_FAIL_MAX,
                ADMIN_LOGIN_PAIR_FAIL_WINDOW,
            )
            .await?;
        if !pair_decision.allowed {
            return Err(DomainError::RateLimited {
                reset_after_ms: pair_decision.reset_after_ms,
            });
        }

        // L3: cross-IP failure budget, reserved atomically before Argon2 for
        // every untrusted IP. 2FA-verified trusted IPs skip the L3 gate.
        let trusted_ip = self.is_trusted_login_ip(&normalized_email, client_ip);
        let account_bucket = format!("admin:login:account_fail:{normalized_email}");
        let account_reserved = !trusted_ip;
        let mut reserved_account_decision: Option<RateLimitDecision> = None;
        if account_reserved {
            let account_decision = match self
                .state
                .check_rate_limit(
                    &account_bucket,
                    ADMIN_LOGIN_ACCOUNT_FAIL_MAX,
                    ADMIN_LOGIN_ACCOUNT_FAIL_WINDOW,
                )
                .await
            {
                Ok(decision) => decision,
                Err(error) => {
                    let _ = self.state.release_rate_limit(&pair_bucket).await;
                    return Err(error);
                }
            };
            if !account_decision.allowed {
                let _ = self.state.release_rate_limit(&pair_bucket).await;
                if let Ok(Some(admin)) = self.admins.find_admin_by_email(&normalized_email).await {
                    self.maybe_audit_lockout_alert(&admin, client_ip).await?;
                }
                return Err(DomainError::RateLimited {
                    reset_after_ms: account_decision.reset_after_ms,
                });
            }
            reserved_account_decision = Some(account_decision);
        }

        let admin = match self.admins.find_admin_by_email(&normalized_email).await {
            Ok(Some(admin)) => admin,
            Ok(None) => {
                // Unknown account: timing-equalized dummy hash; the reserved L2
                // (and L3 for untrusted IP) slots stay consumed as failures.
                if let Err(error) = self.hasher.verify_dummy_async(password).await {
                    self.rollback_login_reservations(
                        &pair_bucket,
                        &account_bucket,
                        account_reserved,
                    )
                    .await;
                    return Err(error);
                }
                return Err(DomainError::InvalidCredentials);
            }
            Err(error) => {
                self.rollback_login_reservations(&pair_bucket, &account_bucket, account_reserved)
                    .await;
                return Err(error);
            }
        };
        let password_valid = match self
            .hasher
            .verify_password_async(password, &admin.password_hash)
            .await
        {
            Ok(valid) => valid,
            Err(error) => {
                self.rollback_login_reservations(&pair_bucket, &account_bucket, account_reserved)
                    .await;
                return Err(error);
            }
        };
        if !password_valid {
            self.handle_existing_login_failure(
                &admin,
                client_ip,
                "invalid_credentials",
                reserved_account_decision,
                &account_bucket,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        }
        if admin.status != RecordStatus::Active {
            self.handle_existing_login_failure(
                &admin,
                client_ip,
                "inactive_account",
                reserved_account_decision,
                &account_bucket,
            )
            .await?;
            return Err(DomainError::InvalidCredentials);
        }
        self.state.reset_rate_limit(&pair_bucket).await?;
        if account_reserved {
            // Return only this request's reserved L3 slot; never reset the
            // account bucket or erase concurrent distributed failure counts.
            self.state.release_rate_limit(&account_bucket).await?;
        }

        let has_totp = admin.totp_secret_enc.is_some();
        let has_passkey = admin
            .passkey_creds_json
            .as_deref()
            .is_some_and(|json| !json.trim().is_empty() && json.trim() != "[]");
        let now_ms = crate::now_ms();
        if !has_totp {
            // Passkey verification is not implemented in T04, so every admin
            // without TOTP (including passkey-only rows) must enroll TOTP.
            let secret = self.totp.generate_secret()?;
            let otpauth_uri = self.totp.otpauth_uri(&admin.email, &secret);
            let mut pending = self.pending_lock()?;
            pending
                .enrollments
                .retain(|_, entry| entry.expires_at_ms > now_ms);
            pending.enrollments.insert(
                admin.id,
                PendingEnrollment {
                    secret: secret.clone(),
                    expires_at_ms: now_ms.saturating_add(PENDING_TTL_MS),
                },
            );
            drop(pending);
            return Ok(AdminLoginStep::RequiresTwoFactorEnrollment {
                admin_id: admin.id,
                totp_secret: secret,
                otpauth_uri,
            });
        }

        {
            let mut pending = self.pending_lock()?;
            pending
                .verifications
                .retain(|_, entry| entry.expires_at_ms > now_ms);
            pending.verifications.insert(
                admin.id,
                PendingVerification {
                    expires_at_ms: now_ms.saturating_add(PENDING_TTL_MS),
                },
            );
        }
        Ok(AdminLoginStep::RequiresTwoFactorVerification {
            admin_id: admin.id,
            has_totp,
            has_passkey,
        })
    }

    /// Verifies a code against the pending enrollment secret, consumes the
    /// time step to prevent replay, persists the TOTP secret (vault-sealed by
    /// the repository), and writes an `admin.totp_enrolled` audit entry.
    pub async fn confirm_totp_enrollment(
        &self,
        admin_id: Uuid,
        pending_totp_secret: &str,
        code: &str,
        now_secs: i64,
        client_ip: &str,
    ) -> DomainResult<crate::AdminUser> {
        self.enforce_totp_rate_limit(admin_id, client_ip).await?;
        let admin = self
            .admins
            .find_admin_by_id(admin_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "admin_user",
            })?;
        if admin.status != RecordStatus::Active {
            return Err(DomainError::InvalidCredentials);
        }
        if admin.totp_secret_enc.is_some() {
            return Err(DomainError::TwoFactorRequired);
        }
        // The secret must match the server-issued pending enrollment created by
        // a successful password step, and that pending entry must still be live.
        let stored_secret = {
            let pending = self.pending_lock()?;
            let now_ms = crate::now_ms();
            match pending.enrollments.get(&admin_id) {
                Some(entry)
                    if entry.expires_at_ms > now_ms
                        && ct_eq_str(&entry.secret, pending_totp_secret) =>
                {
                    entry.secret.clone()
                }
                _ => return Err(DomainError::TwoFactorEnrollmentRequired),
            }
        };
        if let Err(error) = self
            .totp
            .verify_and_consume(&self.state, admin_id, &stored_secret, code, now_secs)
            .await
        {
            self.audit_totp_failure(&admin, client_ip, "enrollment")
                .await?;
            return Err(error);
        }
        self.admins
            .update_admin_totp_secret(admin_id, Some(&stored_secret))
            .await?;
        {
            let mut pending = self.pending_lock()?;
            pending.enrollments.remove(&admin_id);
        }
        record_audit(
            &self.security,
            admin.workspace_id.unwrap_or_default(),
            None,
            AuditActorType::Admin,
            Some(admin.id.to_string()),
            "admin.totp_enrolled",
            Some(client_ip),
            None,
        )
        .await?;
        self.remember_trusted_login_ip(&admin.email, client_ip, crate::now_ms())?;
        self.admins
            .find_admin_by_id(admin_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "admin_user",
            })
    }

    /// Verifies a TOTP code for an administrator that already enrolled 2FA,
    /// consumes its time step, and writes an `admin.login_success` audit entry.
    pub async fn verify_admin_totp(
        &self,
        admin_id: Uuid,
        code: &str,
        now_secs: i64,
        client_ip: &str,
    ) -> DomainResult<crate::AdminUser> {
        self.enforce_totp_rate_limit(admin_id, client_ip).await?;
        let admin = self
            .admins
            .find_admin_by_id(admin_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "admin_user",
            })?;
        if admin.status != RecordStatus::Active {
            return Err(DomainError::InvalidCredentials);
        }
        let Some(secret) = self.admins.load_admin_totp_secret(admin_id).await? else {
            return Err(DomainError::TwoFactorEnrollmentRequired);
        };
        // Second step must follow a successful password step (pending
        // verification challenge with a short TTL).
        {
            let pending = self.pending_lock()?;
            let now_ms = crate::now_ms();
            match pending.verifications.get(&admin_id) {
                Some(entry) if entry.expires_at_ms > now_ms => {}
                _ => return Err(DomainError::TwoFactorRequired),
            }
        }
        if let Err(error) = self
            .totp
            .verify_and_consume(&self.state, admin_id, &secret, code, now_secs)
            .await
        {
            self.audit_totp_failure(&admin, client_ip, "verification")
                .await?;
            return Err(error);
        }
        {
            let mut pending = self.pending_lock()?;
            pending.verifications.remove(&admin_id);
        }
        record_audit(
            &self.security,
            admin.workspace_id.unwrap_or_default(),
            None,
            AuditActorType::Admin,
            Some(admin.id.to_string()),
            "admin.login_success",
            Some(client_ip),
            None,
        )
        .await?;
        self.remember_trusted_login_ip(&admin.email, client_ip, crate::now_ms())?;
        Ok(admin)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        remember_trusted_login_ip_in, PasswordHasher, TotpService, TRUSTED_LOGIN_IP_CAPACITY,
        TRUSTED_LOGIN_IP_TTL_MS,
    };
    use std::collections::HashMap;

    #[test]
    fn argon2id_hash_and_verify_round_trip() {
        let hasher = PasswordHasher::testing();
        let hash = hasher
            .hash_password("correct horse battery staple")
            .expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(hasher
            .verify_password("correct horse battery staple", &hash)
            .expect("verify"));
        assert!(!hasher
            .verify_password("wrong password", &hash)
            .expect("verify"));
        assert!(!hasher
            .verify_password("anything", "not-a-phc-hash")
            .expect("malformed"));
        // Different salts produce different hashes for the same password.
        let second = hasher
            .hash_password("correct horse battery staple")
            .expect("hash");
        assert_ne!(hash, second);
        // Dummy verification always fails but performs the same work shape.
        assert!(hasher.dummy_hash().starts_with("$argon2id$"));
        assert!(!hasher.verify_dummy("wrong password"));
    }

    #[test]
    fn production_argon2id_params_match_protocol() {
        let hasher = PasswordHasher::production();
        let hash = hasher
            .hash_password("production-parameter-check")
            .expect("hash");
        assert!(
            hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"),
            "unexpected PHC header: {hash}"
        );
        assert!(hasher
            .verify_password("production-parameter-check", &hash)
            .expect("verify"));
    }

    #[test]
    fn totp_generates_uri_and_verifies_with_plus_minus_one_step() {
        let totp = TotpService::new();
        let secret = totp.generate_secret().expect("secret");
        assert_eq!(secret.len(), 32, "160-bit secret is 32 Base32 chars");
        assert!(secret
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ('2'..='7').contains(&ch)));

        let uri = totp.otpauth_uri("admin@example.com", &secret);
        assert!(uri.starts_with("otpauth://totp/Lizen:admin%40example.com?secret="));
        assert!(uri.contains("&issuer=Lizen&digits=6&period=30"));
        assert!(uri.contains(&format!("secret={secret}")));

        let now = 1_700_000_000_i64;
        let code = totp.generate_code(&secret, now).expect("code");
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
        let current_step = u64::try_from(now.div_euclid(30)).expect("step");
        // Current step accepted and reports its exact matched time step.
        assert_eq!(
            totp.verify_code(&secret, &code, now).expect("verify"),
            Some(current_step)
        );
        // Previous and next steps accepted (±1 tolerance) with exact steps.
        let previous_code = totp.generate_code(&secret, now - 30).expect("code");
        let next_code = totp.generate_code(&secret, now + 30).expect("code");
        assert_eq!(
            totp.verify_code(&secret, &previous_code, now)
                .expect("verify"),
            Some(current_step - 1)
        );
        assert_eq!(
            totp.verify_code(&secret, &next_code, now).expect("verify"),
            Some(current_step + 1)
        );
        // Two steps away is rejected.
        let too_old = totp.generate_code(&secret, now - 60).expect("code");
        assert_eq!(
            totp.verify_code(&secret, &too_old, now).expect("verify"),
            None
        );
        // Malformed codes are rejected.
        assert_eq!(
            totp.verify_code(&secret, "12345", now).expect("verify"),
            None
        );
        assert_eq!(
            totp.verify_code(&secret, "abcdef", now).expect("verify"),
            None
        );
        // RFC 6238 SHA1 test vector (secret "12345678901234567890").
        let rfc_secret = super::base32_encode(b"12345678901234567890");
        assert_eq!(
            totp.code_for_step(&rfc_secret, 1).expect("rfc vector"),
            "287082"
        );
    }

    #[test]
    fn trusted_login_ip_cache_prunes_expired_and_evicts_oldest() {
        let mut cache = HashMap::new();
        let base = 1_700_000_000_000_i64;
        remember_trusted_login_ip_in(&mut cache, "Root@Example.com", "203.0.113.10", base);
        assert_eq!(cache.len(), 1);

        // Expired entries are removed before insertion.
        remember_trusted_login_ip_in(
            &mut cache,
            "other@example.com",
            "203.0.113.11",
            base + TRUSTED_LOGIN_IP_TTL_MS + 1,
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.contains_key(&("other@example.com".to_owned(), "203.0.113.11".to_owned())));

        let mut bounded = HashMap::new();
        for index in 0..(TRUSTED_LOGIN_IP_CAPACITY + 64) {
            let ip = format!("198.51.{}.{}", index / 256, index % 256);
            remember_trusted_login_ip_in(
                &mut bounded,
                "bulk@example.com",
                &ip,
                base + i64::try_from(index).expect("index fits i64"),
            );
        }
        assert_eq!(bounded.len(), TRUSTED_LOGIN_IP_CAPACITY);
        assert!(bounded.contains_key(&("bulk@example.com".to_owned(), "198.51.0.64".to_owned())));
        assert!(!bounded.contains_key(&("bulk@example.com".to_owned(), "198.51.0.0".to_owned())));
    }
}
