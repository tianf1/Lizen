//! Wire Protocol v1 HTTP RPC and WebSocket endpoints, one-time WS ticket store,
//! and signed millisecond kick/announcement push frames.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use lizen_domain::{
    Application, DomainError, DomainResult, EntitlementKind, EntitlementStatus, HeartbeatCommand,
    SessionPushEvent, SessionRepo, SessionState, SubjectStatus, WsTicketOutput, WsTicketPort,
    WsTicketRequest,
};
use lizen_proto::{ct_eq_str, hash_token, RequestEnvelope};
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::auth::random_token;
use crate::error::ApiError;
use crate::extract::{client_ip, extract_client_network, scope_request_network, ApiJson, ApiQuery};
use crate::state::AppState;
use crate::unix_secs;

/// WebSocket ticket lifetime in seconds.
pub const WS_TICKET_TTL_SECS: u32 = 15;
const WS_TICKET_CAPACITY: u64 = 4_096;
const WS_FRAME_LIMIT: usize = 64 * 1024;
const WS_REVALIDATE_INTERVAL_SECS: u64 = 5;

/// Server-side grant bound to a one-time WebSocket upgrade ticket.
#[derive(Debug, Clone, Copy)]
pub struct WsTicketGrant {
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Authenticated session.
    pub session_id: Uuid,
    /// Entitlement attached to the session.
    pub entitlement_id: Uuid,
    /// Device attached to the session.
    pub device_id: Uuid,
    /// Expiry timestamp in UTC milliseconds.
    pub expires_at_ms: i64,
}

/// Bounded 15-second single-use ticket cache.
#[derive(Clone)]
pub struct WsTicketStore {
    tickets: Cache<String, WsTicketGrant>,
}

impl std::fmt::Debug for WsTicketStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WsTicketStore([SINGLE_USE])")
    }
}

impl WsTicketStore {
    /// Creates a bounded ticket cache with a 15-second TTL.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tickets: Cache::builder()
                .max_capacity(WS_TICKET_CAPACITY)
                .time_to_live(Duration::from_secs(u64::from(WS_TICKET_TTL_SECS)))
                .build(),
        }
    }

    /// Stores a freshly minted ticket grant.
    pub async fn insert(&self, ticket: String, grant: WsTicketGrant) {
        self.tickets.insert(ticket, grant).await;
    }

    /// Atomically removes and returns a non-expired ticket grant.
    pub async fn consume(&self, ticket: &str) -> Option<WsTicketGrant> {
        let grant = self.tickets.remove(ticket).await?;
        if grant.expires_at_ms <= lizen_domain::now_ms() {
            return None;
        }
        Some(grant)
    }
}

impl Default for WsTicketStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Runtime `WsTicketPort` verifying active session credentials and storing the
/// one-time grant in the shared ticket cache.
pub struct ServerWsTicketPort {
    tickets: WsTicketStore,
    sessions: Arc<dyn SessionRepo>,
}

impl std::fmt::Debug for ServerWsTicketPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerWsTicketPort([REDACTED])")
    }
}

impl ServerWsTicketPort {
    /// Creates the ticket issuer port.
    #[must_use]
    pub fn new(tickets: WsTicketStore, sessions: Arc<dyn SessionRepo>) -> Self {
        Self { tickets, sessions }
    }
}

#[async_trait]
impl WsTicketPort for ServerWsTicketPort {
    async fn issue_ws_ticket(
        &self,
        app: &Application,
        request: WsTicketRequest,
        _client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<WsTicketOutput> {
        let session = self
            .sessions
            .get_active_session(app.workspace_id, app.id, request.session_id)
            .await?
            .ok_or(DomainError::InvalidCredentials)?;
        if session.state != SessionState::Online || session.expires_at_ms <= now_ms {
            return Err(DomainError::InvalidCredentials);
        }
        if !ct_eq_str(&hash_token(&request.session_token), &session.token_hash) {
            return Err(DomainError::InvalidCredentials);
        }
        let ticket = random_token(32);
        let grant = WsTicketGrant {
            workspace_id: app.workspace_id,
            app_id: app.id,
            session_id: session.id,
            entitlement_id: session.entitlement_id,
            device_id: session.device_id,
            expires_at_ms: now_ms.saturating_add(i64::from(WS_TICKET_TTL_SECS) * 1_000),
        };
        self.tickets.insert(ticket.clone(), grant).await;
        Ok(WsTicketOutput {
            ticket,
            expires_in_sec: WS_TICKET_TTL_SECS,
            ws_path: "/v1/ws".to_owned(),
        })
    }
}

/// `POST /v1/rpc` encrypted Wire Protocol v1 endpoint.
pub async fn rpc(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(envelope): ApiJson<RequestEnvelope>,
) -> Result<Response, ApiError> {
    let client_ip = client_ip(&state.config, &headers, peer);
    let now_secs = unix_secs();
    match state
        .wire
        .handle_request_envelope(&envelope, &client_ip, now_secs)
        .await
    {
        Ok(response) => Ok(Json(response).into_response()),
        Err(DomainError::NotFound { .. }) => Err(ApiError::not_found("application not found")),
        Err(DomainError::RateLimited { .. }) => Err(ApiError::rate_limited("rate limited")),
        Err(DomainError::Crypto(_) | DomainError::InvalidInput(_)) => Err(ApiError::bad_request(
            "INVALID_REQUEST",
            "malformed request envelope",
        )),
        Err(DomainError::Storage(_)) => Err(ApiError::internal()),
        Err(other) => Err(ApiError::from_domain(&other)),
    }
}

/// Query parameters for `GET /v1/ws`.
#[derive(Debug, Clone, Deserialize)]
pub struct WsQuery {
    /// Single-use upgrade ticket.
    pub ticket: Option<String>,
}

fn invalid_ticket() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "INVALID_TICKET",
        "WebSocket ticket is invalid, expired, or already used",
    )
}

async fn session_is_live(state: &AppState, grant: &WsTicketGrant) -> bool {
    let now_ms = lizen_domain::now_ms();
    let Ok(Some(session)) = state
        .sessions_repo
        .get_active_session(grant.workspace_id, grant.app_id, grant.session_id)
        .await
    else {
        return false;
    };
    if session.state != SessionState::Online || session.expires_at_ms <= now_ms {
        return false;
    }
    let Ok(Some(entitlement)) = state
        .licensing_repo
        .get_entitlement(grant.workspace_id, grant.app_id, grant.entitlement_id)
        .await
    else {
        return false;
    };
    if entitlement.status != EntitlementStatus::Active
        || entitlement
            .expires_at_ms
            .is_some_and(|expires_at_ms| expires_at_ms <= now_ms)
        || (entitlement.kind == EntitlementKind::UsageCount && entitlement.remaining_uses <= 0)
    {
        return false;
    }
    let Ok(Some(subject)) = state
        .licensing_repo
        .get_subject(grant.workspace_id, grant.app_id, entitlement.subject_id)
        .await
    else {
        return false;
    };
    subject.status == SubjectStatus::Active
}

/// `GET /v1/ws?ticket=...` one-time WebSocket upgrade endpoint.
pub async fn ws(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<WsQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let ticket = query
        .ticket
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid_ticket)?;
    let grant = state
        .ws_tickets
        .consume(ticket)
        .await
        .ok_or_else(invalid_ticket)?;
    // Subscribe BEFORE re-checking the DB session state so a kick racing with
    // the upgrade is either observed in the DB or buffered on the receiver.
    let receiver = state.state_store.subscribe_session_commands(grant.app_id);
    if !session_is_live(&state, &grant).await {
        return Err(invalid_ticket());
    }
    let network_info = extract_client_network(&state.config, &headers, peer);
    let client_ip = network_info.client_ip.clone();
    Ok(upgrade
        .max_message_size(WS_FRAME_LIMIT)
        .max_frame_size(WS_FRAME_LIMIT)
        .on_upgrade(move |socket| async move {
            scope_request_network(
                network_info,
                handle_socket(state, grant, receiver, client_ip, socket),
            )
            .await;
        }))
}

async fn handle_socket(
    state: Arc<AppState>,
    grant: WsTicketGrant,
    mut receiver: broadcast::Receiver<SessionPushEvent>,
    client_ip: String,
    mut socket: WebSocket,
) {
    // Re-check after upgrade as the final gate; any kick after subscription is
    // already buffered on `receiver`.
    if !session_is_live(&state, &grant).await {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }
    let mut revalidate = tokio::time::interval(Duration::from_secs(WS_REVALIDATE_INTERVAL_SECS));
    revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revalidate.tick().await;

    loop {
        tokio::select! {
            _ = revalidate.tick() => {
                if !session_is_live(&state, &grant).await {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > WS_FRAME_LIMIT
                            || !handle_uplink(&state, grant, &client_ip, text.as_bytes(), &mut socket).await
                        {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > WS_FRAME_LIMIT
                            || !handle_uplink(&state, grant, &client_ip, &bytes, &mut socket).await
                        {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                }
            }
            event = receiver.recv() => {
                match event {
                    Ok(event) => {
                        if event.app_id != grant.app_id {
                            continue;
                        }
                        if event.session_id.is_some_and(|target| target != grant.session_id) {
                            continue;
                        }
                        let Ok(frame) = build_push_frame(&state, &event).await else {
                            break;
                        };
                        let Ok(json) = serde_json::to_string(&frame) else {
                            break;
                        };
                        if socket.send(Message::Text(json.into())).await.is_err() {
                            break;
                        }
                        if event.command == HeartbeatCommand::Kick {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !session_is_live(&state, &grant).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_uplink(
    state: &Arc<AppState>,
    grant: WsTicketGrant,
    client_ip: &str,
    payload: &[u8],
    socket: &mut WebSocket,
) -> bool {
    let Ok(envelope) = serde_json::from_slice::<RequestEnvelope>(payload) else {
        return false;
    };
    if envelope.app_id != grant.app_id {
        return false;
    }
    let Ok(response) = state
        .wire
        .handle_request_envelope(&envelope, client_ip, unix_secs())
        .await
    else {
        return false;
    };
    let Ok(json) = serde_json::to_string(&response) else {
        return false;
    };
    socket.send(Message::Text(json.into())).await.is_ok()
}

#[derive(Debug, Serialize)]
struct WsPushFrame {
    v: u8,
    #[serde(rename = "type")]
    frame_type: &'static str,
    app_id: Uuid,
    session_id: Option<Uuid>,
    command: HeartbeatCommand,
    ts: i64,
    payload: Value,
    sig: String,
}

async fn build_push_frame(state: &AppState, event: &SessionPushEvent) -> DomainResult<WsPushFrame> {
    let (sign_keypair, _) = state.applications.load_app_keypairs(event.app_id).await?;
    let ts = if event.issued_at_ms > 0 {
        event.issued_at_ms.div_euclid(1_000)
    } else {
        unix_secs()
    };
    let command_str = command_str(event.command);
    let payload = match event.message.as_deref() {
        Some(message) => serde_json::json!({"message": message}),
        None => serde_json::json!({}),
    };
    let payload_bytes =
        serde_json::to_vec(&payload).map_err(|error| DomainError::Storage(error.to_string()))?;
    let mut transcript = Vec::with_capacity(18 + 16 + 8 + command_str.len() + payload_bytes.len());
    transcript.extend_from_slice(b"lizen-v1-ws-push:");
    transcript.extend_from_slice(event.app_id.as_bytes());
    transcript.extend_from_slice(&ts.to_be_bytes());
    transcript.extend_from_slice(command_str.as_bytes());
    transcript.extend_from_slice(&payload_bytes);
    let signature = sign_keypair.sign(&transcript);
    Ok(WsPushFrame {
        v: 1,
        frame_type: "push",
        app_id: event.app_id,
        session_id: event.session_id,
        command: event.command,
        ts,
        payload,
        sig: lizen_proto::encode_base64url(&signature),
    })
}

/// Stable `snake_case` command string used in the WS push signing transcript.
#[must_use]
pub const fn command_str(command: HeartbeatCommand) -> &'static str {
    match command {
        HeartbeatCommand::Ok => "ok",
        HeartbeatCommand::Kick => "kick",
        HeartbeatCommand::UpdateRequired => "update_required",
        HeartbeatCommand::Announcement => "announcement",
    }
}
