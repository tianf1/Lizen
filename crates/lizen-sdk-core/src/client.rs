#![forbid(unsafe_code)]

//! Thread-safe synchronous SDK client: encrypted RPC, zeroized request
//! plaintext, clock recovery, session rotation, offline lease verification,
//! and a serialized signed WebSocket lifecycle.

use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lizen_proto::{
    seal_request, verify_offline_lease, HwidFactors, HwidMatchResult, OfflineLeasePayload,
    ResponseEnvelope, RpcResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{SdkConfig, ValidatedConfig};
use crate::error::SdkError;
use crate::hwid::collect_hwid_factors;
use crate::push::{push_frame_is_fresh, verify_push_frame, PushFrame};
use crate::transport::{read_ws_text, Transport};

const WS_HANDSHAKE_GRACE_MS: u64 = 1_000;
const WS_PUSH_MAX_SKEW_SECS: u64 = 300;

#[derive(Serialize)]
struct WireRequest<'a, T: Serialize> {
    op: &'a str,
    sdk_version: &'a str,
    payload: &'a T,
}

#[derive(Serialize)]
struct ActivatePayload<'a> {
    license_key: &'a str,
    hwid_factors: &'a HwidFactors,
    client_version: &'a str,
    allow_rebind: bool,
    request_offline_lease: bool,
    device_label: &'a Option<String>,
}

#[derive(Serialize)]
struct RegisterPayload<'a> {
    username: &'a str,
    email: Option<&'a str>,
    password: &'a str,
}

#[derive(Serialize)]
struct LoginPayload<'a> {
    username: &'a str,
    password: &'a str,
    plan_code: Option<&'a str>,
    hwid_factors: &'a HwidFactors,
    client_version: &'a str,
    allow_rebind: bool,
    request_offline_lease: bool,
    device_label: &'a Option<String>,
}

#[derive(Serialize)]
struct RechargePayload<'a> {
    subject_id: Uuid,
    license_key: &'a str,
    password: Option<&'a str>,
    session_id: Option<Uuid>,
    session_token: Option<&'a str>,
}

#[derive(Serialize)]
struct HeartbeatPayload<'a> {
    session_id: Uuid,
    session_token: &'a str,
    rotation_seq: i32,
    client_version: &'a str,
}

#[derive(Serialize)]
struct ConsumePayload<'a> {
    session_id: Uuid,
    session_token: &'a str,
    amount: i64,
    request_id: Option<&'a str>,
}

#[derive(Serialize)]
struct SessionPayload<'a> {
    session_id: Uuid,
    session_token: &'a str,
}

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
    session_ops: Mutex<()>,
    clock_offset_secs: AtomicI64,
    hwid_override: RwLock<Option<HwidFactors>>,
    recent_push_sigs: Mutex<VecDeque<(i64, String)>>,
    ws_callback_thread: Mutex<Option<thread::ThreadId>>,
}

impl ClientInner {
    fn is_ws_callback_thread(&self) -> bool {
        let callback_thread = match self.ws_callback_thread.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        };
        callback_thread == Some(thread::current().id())
    }

    fn enter_ws_callback(&self) -> WsCallbackGuard<'_> {
        let mut callback_thread = match self.ws_callback_thread.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *callback_thread = Some(thread::current().id());
        WsCallbackGuard { inner: self }
    }

    fn hwid_factors(&self) -> HwidFactors {
        if let Ok(guard) = self.hwid_override.read() {
            if let Some(factors) = guard.as_ref() {
                return factors.clone();
            }
        }
        collect_hwid_factors(self.config.app_id, &self.config.custom_hwid_factors)
    }

    fn clear_session(&self) {
        match self.session.lock() {
            Ok(mut session) => *session = SessionState::default(),
            Err(poisoned) => *poisoned.into_inner() = SessionState::default(),
        }
    }

    fn clear_session_if(&self, session_id: Uuid, rotation_seq: i32) -> bool {
        match self.session.lock() {
            Ok(mut session) => {
                if session.session_id == Some(session_id) && session.rotation_seq == rotation_seq {
                    *session = SessionState::default();
                    true
                } else {
                    false
                }
            }
            Err(poisoned) => {
                let mut session = poisoned.into_inner();
                if session.session_id == Some(session_id) && session.rotation_seq == rotation_seq {
                    *session = SessionState::default();
                    true
                } else {
                    false
                }
            }
        }
    }

    fn session_snapshot(&self) -> Result<Option<(Uuid, Zeroizing<String>, i32)>, SdkError> {
        let session = self
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        Ok(session.session_id.map(|session_id| {
            (
                session_id,
                session.session_token.clone(),
                session.rotation_seq,
            )
        }))
    }

    fn accept_push_signature(&self, signature: &str, timestamp: i64, now: i64) -> bool {
        let Ok(mut recent) = self.recent_push_sigs.lock() else {
            return false;
        };
        recent.retain(|(known_ts, _)| known_ts.abs_diff(now) <= WS_PUSH_MAX_SKEW_SECS);
        if recent.iter().any(|(_, known)| known == signature) {
            return false;
        }
        recent.push_back((timestamp, signature.to_owned()));
        true
    }
}

struct WsCallbackGuard<'a> {
    inner: &'a ClientInner,
}

impl Drop for WsCallbackGuard<'_> {
    fn drop(&mut self) {
        let mut callback_thread = match self.inner.ws_callback_thread.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *callback_thread = None;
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
    ws_lifecycle: Mutex<()>,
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
                session_ops: Mutex::new(()),
                clock_offset_secs: AtomicI64::new(0),
                hwid_override: RwLock::new(None),
                recent_push_sigs: Mutex::new(VecDeque::new()),
                ws_callback_thread: Mutex::new(None),
            }),
            ws: Mutex::new(None),
            ws_lifecycle: Mutex::new(()),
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
        let ops_guard = self.lock_session_ops()?;
        let factors = self.collect_hwid();
        let payload = ActivatePayload {
            license_key,
            hwid_factors: &factors,
            client_version: &self.inner.config.client_version,
            allow_rebind,
            request_offline_lease,
            device_label: &self.inner.config.device_label,
        };
        let data = self.rpc_call("activate_key", &payload)?;
        self.store_auth_session(&data)?;
        drop(ops_guard);
        Ok(data)
    }

    /// Registers a new end-user account.
    pub fn register_account(
        &self,
        username: &str,
        email: Option<&str>,
        password: &str,
    ) -> Result<Value, SdkError> {
        let payload = RegisterPayload {
            username,
            email,
            password,
        };
        self.rpc_call("register", &payload)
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
        let ops_guard = self.lock_session_ops()?;
        let factors = self.collect_hwid();
        let payload = LoginPayload {
            username,
            password,
            plan_code,
            hwid_factors: &factors,
            client_version: &self.inner.config.client_version,
            allow_rebind,
            request_offline_lease,
            device_label: &self.inner.config.device_label,
        };
        let data = self.rpc_call("login", &payload)?;
        self.store_auth_session(&data)?;
        drop(ops_guard);
        Ok(data)
    }

    /// Recharges a registered account using its active session or password.
    pub fn recharge_key(
        &self,
        subject_id: Option<Uuid>,
        license_key: &str,
        password: Option<&str>,
    ) -> Result<Value, SdkError> {
        if self.inner.session_snapshot()?.is_some() {
            let ops_guard = self.lock_session_ops()?;
            if let Some((session_id, token, _seq)) = self.inner.session_snapshot()? {
                let payload = RechargePayload {
                    subject_id: subject_id.unwrap_or_else(Uuid::nil),
                    license_key,
                    password,
                    session_id: Some(session_id),
                    session_token: Some(token.as_str()),
                };
                let result = self.rpc_call("recharge_key", &payload);
                drop(ops_guard);
                return result;
            }
            drop(ops_guard);
        }
        if subject_id.is_none() || password.is_none() {
            return Err(SdkError::InvalidArgument(
                "without an active session, subject_id and password are required".to_owned(),
            ));
        }
        let payload = RechargePayload {
            subject_id: subject_id.unwrap_or_else(Uuid::nil),
            license_key,
            password,
            session_id: None,
            session_token: None,
        };
        self.rpc_call("recharge_key", &payload)
    }

    /// Sends one heartbeat and atomically rotates the local session token.
    pub fn heartbeat(&self) -> Result<Value, SdkError> {
        let ops_guard = self.lock_session_ops()?;
        let Some((session_id, token, rotation_seq)) = self.inner.session_snapshot()? else {
            return Err(SdkError::NoSession);
        };
        let payload = HeartbeatPayload {
            session_id,
            session_token: token.as_str(),
            rotation_seq,
            client_version: &self.inner.config.client_version,
        };
        let data = match self.rpc_call("heartbeat", &payload) {
            Ok(data) => data,
            Err(SdkError::Server { code, message }) if code == "TOKEN_ROTATION_CONFLICT" => {
                let _ = self.inner.clear_session_if(session_id, rotation_seq);
                drop(ops_guard);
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
        if kick {
            let _ = self.inner.clear_session_if(session_id, rotation_seq);
            drop(ops_guard);
            return Err(SdkError::SessionKicked(
                "server returned kick command in heartbeat".to_owned(),
            ));
        }
        let mut session = self
            .inner
            .session
            .lock()
            .map_err(|_| SdkError::Internal("session lock poisoned".to_owned()))?;
        if session.session_id != Some(session_id) || session.rotation_seq != rotation_seq {
            drop(session);
            drop(ops_guard);
            return Err(SdkError::SessionKicked(
                "local session changed while heartbeat was in flight".to_owned(),
            ));
        }
        session.session_token = new_token;
        session.rotation_seq = new_seq;
        drop(session);
        drop(ops_guard);
        Ok(data)
    }

    /// Consumes usage quota from the active entitlement.
    pub fn consume_usage(&self, amount: i64, request_id: Option<&str>) -> Result<Value, SdkError> {
        let ops_guard = self.lock_session_ops()?;
        let Some((session_id, token, _seq)) = self.inner.session_snapshot()? else {
            return Err(SdkError::NoSession);
        };
        let payload = ConsumePayload {
            session_id,
            session_token: token.as_str(),
            amount,
            request_id,
        };
        let result = self.rpc_call("consume_usage", &payload);
        drop(ops_guard);
        result
    }

    /// Logs out remotely and immediately destroys the local session state.
    pub fn logout(&self) -> Result<Value, SdkError> {
        let (session_id, token) = {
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
        let payload = SessionPayload {
            session_id,
            session_token: token.as_str(),
        };
        self.rpc_call("logout", &payload)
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
    /// Lifecycle operations are serialized; on every return path the worker is
    /// either installed and later joinable, or already shut down and joined.
    #[allow(clippy::too_many_lines)]
    pub fn ws_connect<F>(&self, callback: F) -> Result<(), SdkError>
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        if self.inner.is_ws_callback_thread() {
            return Err(SdkError::InvalidArgument(
                "ws_connect cannot be called synchronously from the WS callback thread".to_owned(),
            ));
        }
        let lifecycle_guard = self.lock_ws_lifecycle();
        self.stop_ws_runtime();

        let ops_guard = self.lock_session_ops()?;
        let Some((session_id, token, _seq)) = self.inner.session_snapshot()? else {
            return Err(SdkError::NoSession);
        };
        let ticket_payload = SessionPayload {
            session_id,
            session_token: token.as_str(),
        };
        let ticket_data = self.rpc_call("ws_ticket", &ticket_payload)?;
        drop(ops_guard);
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
                let cancel_slot = Arc::clone(&thread_shutdown);
                let (mut socket, shutdown) =
                    match inner
                        .transport
                        .connect_websocket(&ticket, move |cancel_handle| {
                            let mut slot = cancel_slot.lock().map_err(|_| {
                                SdkError::Internal("WS shutdown lock poisoned".to_owned())
                            })?;
                            *slot = Some(cancel_handle);
                            Ok(())
                        }) {
                        Ok(pair) => pair,
                        Err(error) => {
                            let _ = ready_tx.send(Err(error));
                            return;
                        }
                    };
                if let Ok(mut slot) = thread_shutdown.lock() {
                    *slot = Some(shutdown);
                }
                if thread_stop.load(Ordering::SeqCst) {
                    return;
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
                    let now = local_unix_secs()
                        .saturating_add(inner.clock_offset_secs.load(Ordering::SeqCst));
                    if !push_frame_is_fresh(&frame, now, WS_PUSH_MAX_SKEW_SECS) {
                        continue;
                    }
                    if !frame_matches_session(&inner, &frame) {
                        continue;
                    }
                    if !inner.accept_push_signature(&frame.sig, frame.ts, now) {
                        continue;
                    }
                    let is_kick = frame.command == lizen_proto::HeartbeatCommand::Kick;
                    if is_kick {
                        inner.clear_session();
                    }
                    let Ok(event_json) = serde_json::to_string(&frame) else {
                        continue;
                    };
                    {
                        let _callback_guard = inner.enter_ws_callback();
                        let callback_ref = &callback;
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            callback_ref(&event_json);
                        }));
                    }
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
        let status = match ready_rx.recv_timeout(wait) {
            Ok(Ok(())) => {
                let mut guard = match self.ws.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                *guard = Some(WsRuntime {
                    stop: Arc::clone(&stop),
                    shutdown: Arc::clone(&shutdown_slot),
                    handle,
                });
                drop(guard);
                drop(lifecycle_guard);
                return Ok(());
            }
            Ok(Err(error)) => {
                stop.store(true, Ordering::SeqCst);
                shutdown_ws_socket(&shutdown_slot);
                let _ = handle.join();
                Err(error)
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                shutdown_ws_socket(&shutdown_slot);
                let _ = handle.join();
                Err(SdkError::Network(
                    "WebSocket connection timed out".to_owned(),
                ))
            }
        };
        drop(lifecycle_guard);
        status
    }

    /// Stops the background WebSocket thread and closes its socket.
    pub fn ws_disconnect(&self) -> Result<(), SdkError> {
        if self.inner.is_ws_callback_thread() {
            self.signal_stop_current_runtime();
            return Ok(());
        }
        let lifecycle_guard = self.lock_ws_lifecycle();
        self.stop_ws_runtime();
        drop(lifecycle_guard);
        Ok(())
    }

    fn lock_ws_lifecycle(&self) -> MutexGuard<'_, ()> {
        match self.ws_lifecycle.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_session_ops(&self) -> Result<MutexGuard<'_, ()>, SdkError> {
        self.inner
            .session_ops
            .lock()
            .map_err(|_| SdkError::Internal("session operation lock poisoned".to_owned()))
    }

    fn stop_ws_runtime(&self) {
        let runtime = match self.ws.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let Some(runtime) = runtime else {
            return;
        };
        runtime.stop.store(true, Ordering::SeqCst);
        shutdown_ws_socket(&runtime.shutdown);
        if thread::current().id() != runtime.handle.thread().id() {
            let _ = runtime.handle.join();
        }
    }

    fn signal_stop_current_runtime(&self) {
        let guard = match self.ws.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(runtime) = guard.as_ref() {
            runtime.stop.store(true, Ordering::SeqCst);
            shutdown_ws_socket(&runtime.shutdown);
        }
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

    fn rpc_call<T: Serialize>(&self, op: &str, payload: &T) -> Result<Value, SdkError> {
        let request = WireRequest {
            op,
            sdk_version: &self.inner.config.client_version,
            payload,
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&request).map_err(|error| {
            SdkError::InvalidArgument(format!("request serialization failed: {error}"))
        })?);
        for attempt in 0..=1 {
            let timestamp = local_unix_secs()
                .saturating_add(self.inner.clock_offset_secs.load(Ordering::SeqCst));
            let (envelope, request_session) = seal_request(
                self.inner.config.app_id,
                &self.inner.config.kex_pub,
                self.inner.config.sign_pub,
                timestamp,
                &plaintext,
            )
            .map_err(|error| SdkError::CryptoVerify(error.to_string()))?;
            let body = serde_json::to_vec(&envelope)
                .map_err(|error| SdkError::Internal(format!("request encoding failed: {error}")))?;
            let response_bytes = self.inner.transport.post_rpc(&body)?;
            let response_envelope: ResponseEnvelope = serde_json::from_slice(&response_bytes)
                .map_err(|error| {
                    SdkError::CryptoVerify(format!("malformed signed response envelope: {error}"))
                })?;
            let response_plaintext = Zeroizing::new(
                request_session
                    .open_response(&response_envelope)
                    .map_err(|error| SdkError::from_response_proto(&error))?,
            );
            let response: RpcResponse<Value> = serde_json::from_slice(&response_plaintext)
                .map_err(|error| {
                    SdkError::CryptoVerify(format!("malformed response payload: {error}"))
                })?;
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

fn shutdown_ws_socket(slot: &Arc<Mutex<Option<TcpStream>>>) {
    let mut guard = match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(tcp) = guard.take() {
        let _ = tcp.shutdown(Shutdown::Both);
    }
}

fn frame_matches_session(inner: &ClientInner, frame: &PushFrame) -> bool {
    let Ok(session) = inner.session.lock() else {
        return false;
    };
    match (session.session_id, frame.session_id) {
        (Some(local), Some(remote)) => local == remote,
        (Some(_), None) => frame.command != lizen_proto::HeartbeatCommand::Kick,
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
