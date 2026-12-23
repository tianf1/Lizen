#![forbid(unsafe_code)]

//! Thread-safe synchronous SDK client: encrypted RPC, clock recovery, session
//! rotation, offline lease verification, and signed WebSocket callbacks.

use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lizen_proto::{
    seal_json_request, verify_offline_lease, HwidFactors, HwidMatchResult, OfflineLeasePayload,
    ResponseEnvelope, RpcRequest, RpcResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{SdkConfig, ValidatedConfig};
use crate::error::SdkError;
use crate::hwid::collect_hwid_factors;
use crate::push::{verify_push_frame, PushFrame};
use crate::transport::{read_ws_text, Transport};

const WS_HANDSHAKE_GRACE_MS: u64 = 1_000;

struct SessionState {
    session_id: Option<Uuid>,
    session_token: Zeroizing<String>,
    rotation_seq: i32,
    last_entitlement: Option<Value>,
    offline_lease: Option<String>,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            session_id: None,
            session_token: Zeroizing::new(String::new()),
            rotation_seq: 0,
            last_entitlement: None,
            offline_lease: None,
        }
    }
}

struct WsRuntime {
    stop: Arc<AtomicBool>,
    shutdown: Arc<Mutex<Option<TcpStream>>>,
    handle: JoinHandle<()>,
}

struct ClientInner {
    config: ValidatedConfig,
    transport: Transport,
    session: Mutex<SessionState>,
    clock_offset_secs: AtomicI64,
    hwid_override: RwLock<Option<HwidFactors>>,
}

impl ClientInner {
    fn hwid_factors(&self) -> HwidFactors {
        if let Ok(guard) = self.hwid_override.read() {
            if let Some(factors) = guard.as_ref() {
                return factors.clone();
            }
        }
        collect_hwid_factors(self.config.app_id, &self.config.custom_hwid_factors)
    }

    fn clear_session(&self) {
        if let Ok(mut session) = self.session.lock() {
            *session = SessionState::default();
        }
    }
}

impl std::fmt::Debug for ClientInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientInner")
            .field("app_id", &self.config.app_id)
            .field("timeout_ms", &self.config.timeout_ms)
            .finish_non_exhaustive()
    }
}

/// Result of zero-network offline lease verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineLeaseVerification {
    /// Signed and validated lease payload.
    pub payload: OfflineLeasePayload,
    /// Local hardware fingerprint matching details.
    pub hwid_match: HwidMatchResult,
}

/// Thread-safe Lizen SDK client.
pub struct LizenClient {
    inner: Arc<ClientInner>,
    ws: Mutex<Option<WsRuntime>>,
}

impl std::fmt::Debug for LizenClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_session = self.has_session();
        f.debug_struct("LizenClient")
            .field("app_id", &self.inner.config.app_id)
            .field("has_session", &has_session)
            .finish_non_exhaustive()
    }
}

impl Drop for LizenClient {
    fn drop(&mut self) {
        let _ = self.ws_disconnect();
    }
}

impl LizenClient {
    /// Validates the configuration and creates a client.
    pub fn new(config: &SdkConfig) -> Result<Self, SdkError> {
        let validated = ValidatedConfig::from_sdk_config(config)?;
        let transport = Transport::new(
            validated.base_url.clone(),
            validated.timeout_ms,
            validated.pins.clone(),
            validated.client_version.clone(),
        )?;
        Ok(Self {
            inner: Arc::new(ClientInner {
                config: validated,
                transport,
                session: Mutex::new(SessionState::default()),
                clock_offset_secs: AtomicI64::new(0),
                hwid_override: RwLock::new(None),
            }),
            ws: Mutex::new(None),
        })
    }

    /// Parses a JSON configuration and creates a client.
    pub fn from_json(config_json: &str) -> Result<Self, SdkError> {
        Self::new(&SdkConfig::from_json(config_json)?)
    }

    /// Injects deterministic HWID factors (primarily for integration tests).
    #[must_use]
    pub fn with_hwid_factors(self, factors: HwidFactors) -> Self {
        if let Ok(mut guard) = self.inner.hwid_override.write() {
            *guard = Some(factors);
        }
        self
    }

    /// Replaces or clears the deterministic HWID override at runtime.
    pub fn set_hwid_factors_override(&self, factors: Option<HwidFactors>) -> Result<(), SdkError> {
        let mut guard = self
            .inner
            .hwid_override
            .write()
            .map_err(|_| SdkError::Internal("HWID override lock poisoned".to_owned()))?;
        *guard = factors;
        Ok(())
    }

    /// Injects an initial local clock offset in seconds (test hook).
    pub fn set_clock_offset_secs(&self, offset_secs: i64) {
        self.inner
            .clock_offset_secs
            .store(offset_secs, Ordering::SeqCst);
    }

    /// Returns the currently applied clock offset in seconds.
    pub fn clock_offset_secs(&self) -> i64 {
        self.inner.clock_offset_secs.load(Ordering::SeqCst)
    }

    /// Returns whether a local active session is currently stored.
    pub fn has_session(&self) -> bool {
        self.inner
            .session
            .lock()
            .map(|session| session.session_id.is_some())
            .unwrap_or(false)
    }

    /// Returns the local session identifier, if any.
    pub fn session_id(&self) -> Option<Uuid> {
        self.inner
            .session
            .lock()
            .ok()
            .and_then(|session| session.session_id)
    }

    /// Returns the current local token rotation sequence.
    pub fn rotation_seq(&self) -> i32 {
        self.inner
            .session
            .lock()
            .map(|session| session.rotation_seq)
            .unwrap_or(0)
    }

    /// Returns the last signed entitlement snapshot, if any.
    pub fn last_entitlement(&self) -> Option<Value> {
        self.inner
            .session
            .lock()
            .ok()
            .and_then(|session| session.last_entitlement.clone())
    }

    /// Returns the last issued offline lease, if any.
    pub fn offline_lease(&self) -> Option<String> {
        self.inner
            .session
            .lock()
            .ok()
            .and_then(|session| session.offline_lease.clone())
    }

    /// Collects (or returns injected) hashed HWID factors.
    pub fn collect_hwid(&self) -> HwidFactors {
        self.inner.hwid_factors()
    }

    /// Activates a license key or re-authenticates an existing key on this device.
    pub fn activate_key(
        &self,
        license_key: &str,
        allow_rebind: bool,
        request_offline_lease: bool,
    ) -> Result<Value, SdkError> {
        let payload = json!({
            "license_key": license_key,
            "hwid_factors": self.collect_hwid(),
            "client_version": self.inner.config.client_version,
            "allow_rebind": allow_rebind,
            "request_offline_lease": request_offline_lease,
            "device_label": self.inner.config.device_label,
        });
        let data = self.rpc_call("activate_key", payload)?;
        self.store_auth_session(&data)?;
        Ok(data)
    }

    /// Registers a new end-user account.
    pub fn register_account(
        &self,
        username: &str,
        email: Option<&str>,
        password: &str,
    ) -> Result<Value, SdkError> {
        let payload = json!({
            "username": username,
            "email": email,
            "password": password,
        });
        self.rpc_call("register", payload)
    }

    /// Logs in an account and stores the issued session.
    pub fn login_account(
        &self,
        username: &str,
        password: &str,
        plan_code: Option<&str>,
        allow_rebind: bool,
        request_offline_lease: bool,
    ) -> Result<Value, SdkError> {
        let payload = json!({
            "username": username,
            "password": password,
            "plan_code": plan_code,
            "hwid_factors": self.collect_hwid(),
            "client_version": self.inner.config.client_version,
            "allow_rebind": allow_rebind,
            "request_offline_lease": request_offline_lease,
            "device_label": self.inner.config.device_label,
        });
        let data = self.rpc_call("login", payload)?;
        self.store_auth_session(&data)?;
        Ok(data)
    }

    /// Recharges a registered account using its active session or password.
    pub fn recharge_key(
        &self,
        subject_id: Option<Uuid>,
        license_key: &str,
        password: Option<&str>,
    ) -> Result<Value, SdkError> {
        let session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        let mut payload = json!({
            "subject_id": subject_id.unwrap_or_else(Uuid::nil),
            "license_key": license_key,
            "password": password,
        });
        if let Some(session_id) = session.session_id {
            payload["session_id"] = json!(session_id);
            payload["session_token"] = json!(session.session_token.as_str());
            return self.rpc_call("recharge_key", payload);
        }
        drop(session);
        if subject_id.is_none() || password.is_none() {
            return Err(SdkError::InvalidArgument(
                "without an active session, subject_id and password are required".to_owned(),
            ));
        }
        self.rpc_call("recharge_key", payload)
    }

    /// Sends one heartbeat and atomically rotates the local session token.
    pub fn heartbeat(&self) -> Result<Value, SdkError> {
        let mut session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        let Some(session_id) = session.session_id else {
            return Err(SdkError::NoSession);
        };
        let payload = json!({
            "session_id": session_id,
            "session_token": session.session_token.as_str(),
            "rotation_seq": session.rotation_seq,
            "client_version": self.inner.config.client_version,
        });
        let data = match self.rpc_call("heartbeat", payload) {
            Ok(data) => data,
            Err(SdkError::Server { code, message }) if code == "TOKEN_ROTATION_CONFLICT" => {
                *session = SessionState::default();
                return Err(SdkError::SessionKicked(message));
            }
            Err(error) => return Err(error),
        };
        let new_token = data
            .get("session_token")
            .and_then(Value::as_str)
            .map(|token| Zeroizing::new(token.to_owned()))
            .ok_or_else(|| malformed_response("heartbeat missing session_token"))?;
        let new_seq = data
            .get("rotation_seq")
            .and_then(Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
            .ok_or_else(|| malformed_response("heartbeat missing rotation_seq"))?;
        let kick = data
            .get("commands")
            .and_then(Value::as_array)
            .is_some_and(|commands| commands.iter().any(|item| item.as_str() == Some("kick")));
        session.session_token = new_token;
        session.rotation_seq = new_seq;
        if kick {
            *session = SessionState::default();
            return Err(SdkError::SessionKicked(
                "server returned kick command in heartbeat".to_owned(),
            ));
        }
        Ok(data)
    }

    /// Consumes usage quota from the active entitlement.
    pub fn consume_usage(&self, amount: i64, request_id: Option<&str>) -> Result<Value, SdkError> {
        let session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        let Some(session_id) = session.session_id else {
            return Err(SdkError::NoSession);
        };
        let payload = json!({
            "session_id": session_id,
            "session_token": session.session_token.as_str(),
            "amount": amount,
            "request_id": request_id,
        });
        self.rpc_call("consume_usage", payload)
    }

    /// Logs out remotely and immediately destroys the local session state.
    pub fn logout(&self) -> Result<Value, SdkError> {
        let snapshot = {
            let mut session = self
                .inner
                .session
                .lock()
                .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
            let Some(session_id) = session.session_id else {
                return Err(SdkError::NoSession);
            };
            let token = session.session_token.clone();
            *session = SessionState::default();
            (session_id, token)
        };
        self.rpc_call(
            "logout",
            json!({
                "session_id": snapshot.0,
                "session_token": snapshot.1.as_str(),
            }),
        )
    }

    /// Verifies a signed offline lease without any network access.
    pub fn verify_offline_lease(
        &self,
        lease_str: &str,
        high_water_ts: Option<i64>,
        max_rollback_jitter_secs: i64,
    ) -> Result<OfflineLeaseVerification, SdkError> {
        let factors = self.collect_hwid();
        let now = local_unix_secs();
        let verified = verify_offline_lease(
            lease_str,
            self.inner.config.app_id,
            &self.inner.config.sign_pub,
            &factors,
            now,
            high_water_ts,
            max_rollback_jitter_secs,
        )
        .map_err(|error| SdkError::from_lease_proto(&error))?;
        Ok(OfflineLeaseVerification {
            payload: verified.payload,
            hwid_match: verified.hwid_match,
        })
    }

    /// Connects the background signed WebSocket push listener.
    ///
    /// Blocks until the WebSocket upgrade completes or fails, so a subsequent
    /// server kick cannot race ahead of subscription.
    #[allow(clippy::too_many_lines)]
    pub fn ws_connect<F>(&self, callback: F) -> Result<(), SdkError>
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.ws_disconnect()?;
        let session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        let Some(session_id) = session.session_id else {
            return Err(SdkError::NoSession);
        };
        let ticket_data = self.rpc_call(
            "ws_ticket",
            json!({"session_id": session_id, "session_token": session.session_token.as_str()}),
        )?;
        drop(session);
        let ticket = ticket_data
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed_response("ws_ticket missing ticket"))?
            .to_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_slot = Arc::new(Mutex::new(None));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), SdkError>>(1);
        let inner = Arc::clone(&self.inner);
        let thread_stop = Arc::clone(&stop);
        let thread_shutdown = Arc::clone(&shutdown_slot);
        let callback: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(callback);
        let handle = thread::Builder::new()
            .name("lizen-sdk-ws".to_owned())
            .spawn(move || {
                let (mut socket, shutdown) = match inner.transport.connect_websocket(&ticket) {
                    Ok(pair) => pair,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                if let Ok(mut slot) = thread_shutdown.lock() {
                    *slot = Some(shutdown);
                }
                if ready_tx.send(Ok(())).is_err() {
                    return;
                }
                while !thread_stop.load(Ordering::SeqCst) {
                    let Ok(Some(raw)) = read_ws_text(&mut socket) else {
                        break;
                    };
                    let Ok(frame) =
                        verify_push_frame(&raw, inner.config.app_id, &inner.config.sign_pub)
                    else {
                        continue;
                    };
                    if !frame_matches_session(&inner, &frame) {
                        continue;
                    }
                    let is_kick = frame.command == lizen_proto::HeartbeatCommand::Kick;
                    if is_kick {
                        inner.clear_session();
                    }
                    let Ok(event_json) = serde_json::to_string(&frame) else {
                        continue;
                    };
                    let callback_ref = &callback;
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        callback_ref(&event_json);
                    }));
                    if is_kick {
                        break;
                    }
                }
            })
            .map_err(|error| SdkError::Internal(format!("failed to spawn WS thread: {error}")))?;

        let wait = Duration::from_millis(
            self.inner
                .config
                .timeout_ms
                .saturating_add(WS_HANDSHAKE_GRACE_MS),
        );
        match ready_rx.recv_timeout(wait) {
            Ok(Ok(())) => {
                let mut guard = self
                    .ws
                    .lock()
                    .map_err(|_| SdkError::Internal("WS runtime lock poisoned".to_owned()))?;
                *guard = Some(WsRuntime {
                    stop,
                    shutdown: shutdown_slot,
                    handle,
                });
                Ok(())
            }
            Ok(Err(error)) => {
                stop.store(true, Ordering::SeqCst);
                let _ = handle.join();
                Err(error)
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                if let Ok(mut slot) = shutdown_slot.lock() {
                    if let Some(tcp) = slot.take() {
                        let _ = tcp.shutdown(Shutdown::Both);
                    }
                }
                Err(SdkError::Network(
                    "WebSocket connection timed out".to_owned(),
                ))
            }
        }
    }

    /// Stops the background WebSocket thread and closes its socket.
    pub fn ws_disconnect(&self) -> Result<(), SdkError> {
        let runtime = match self.ws.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let Some(runtime) = runtime else {
            return Ok(());
        };
        runtime.stop.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = runtime.shutdown.lock() {
            if let Some(tcp) = slot.take() {
                let _ = tcp.shutdown(Shutdown::Both);
            }
        }
        if thread::current().id() != runtime.handle.thread().id() {
            let _ = runtime.handle.join();
        }
        Ok(())
    }

    fn store_auth_session(&self, data: &Value) -> Result<(), SdkError> {
        let session_id = data
            .get("session_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(|| malformed_response("auth response missing session_id"))?;
        let token = data
            .get("session_token")
            .and_then(Value::as_str)
            .map(|value| Zeroizing::new(value.to_owned()))
            .ok_or_else(|| malformed_response("auth response missing session_token"))?;
        let rotation_seq = data
            .get("rotation_seq")
            .and_then(Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
            .ok_or_else(|| malformed_response("auth response missing rotation_seq"))?;
        let entitlement = data.get("entitlement").cloned();
        let offline_lease = data
            .get("offline_lease")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        session.session_id = Some(session_id);
        session.session_token = token;
        session.rotation_seq = rotation_seq;
        session.last_entitlement = entitlement;
        session.offline_lease = offline_lease;
        Ok(())
    }

    fn rpc_call(&self, op: &str, payload: Value) -> Result<Value, SdkError> {
        let request = RpcRequest {
            op: op.to_owned(),
            sdk_version: self.inner.config.client_version.clone(),
            payload,
        };
        for attempt in 0..=1 {
            let timestamp = local_unix_secs()
                .saturating_add(self.inner.clock_offset_secs.load(Ordering::SeqCst));
            let (envelope, request_session) = seal_json_request(
                self.inner.config.app_id,
                &self.inner.config.kex_pub,
                self.inner.config.sign_pub,
                timestamp,
                &request,
            )
            .map_err(|error| SdkError::CryptoVerify(error.to_string()))?;
            let body = serde_json::to_vec(&envelope)
                .map_err(|error| SdkError::Internal(format!("request encoding failed: {error}")))?;
            let response_bytes = self.inner.transport.post_rpc(&body)?;
            let response_envelope: ResponseEnvelope = serde_json::from_slice(&response_bytes)
                .map_err(|error| {
                    SdkError::CryptoVerify(format!("malformed signed response envelope: {error}"))
                })?;
            let response: RpcResponse<Value> = request_session
                .open_json_response(&response_envelope)
                .map_err(|error| SdkError::from_response_proto(&error))?;
            if response.ok {
                return Ok(response.data.unwrap_or(Value::Null));
            }
            let code = response
                .code
                .unwrap_or_else(|| "UNKNOWN_SERVER_ERROR".to_owned());
            let message = response.message.unwrap_or_default();
            if code == "CLOCK_SKEW" && attempt == 0 {
                if let Some(server_ts) = response.server_ts {
                    let local_now = local_unix_secs();
                    self.inner
                        .clock_offset_secs
                        .store(server_ts.saturating_sub(local_now), Ordering::SeqCst);
                    continue;
                }
            }
            return Err(SdkError::Server { code, message });
        }
        Err(SdkError::Internal("CLOCK_SKEW retry exhausted".to_owned()))
    }
}

fn frame_matches_session(inner: &ClientInner, frame: &PushFrame) -> bool {
    let Ok(session) = inner.session.lock() else {
        return false;
    };
    match (session.session_id, frame.session_id) {
        (Some(local), Some(remote)) => local == remote,
        (Some(_), None) => true,
        _ => false,
    }
}

fn malformed_response(message: &str) -> SdkError {
    SdkError::Server {
        code: "MALFORMED_RESPONSE".to_owned(),
        message: message.to_owned(),
    }
}

fn local_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
