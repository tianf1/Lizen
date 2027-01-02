//! Shared application state, router assembly, security headers, CORS, and
//! static/API fallback isolation.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use lizen_domain::GeoIpPort;
use lizen_domain::{
    AdminAuthService, AdminRepo, ApplicationRepo, AuditActorType, AuditLog, AuditLogQuery,
    BlacklistEntry, BlacklistTargetType, CloudFnPort, CloudFnRepo, DomainResult, LicensingRepo,
    LicensingService, NewBlacklistEntry, NoopGeoIp, PasswordHasher, RiskRepo, RiskService,
    SecurityRepo, SessionRepo, SessionService, StateStore, WireGateway, WorkspaceRepo,
};
use lizen_proto::MasterKeyRing;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::admin;
use crate::admin_cloudfn;
use crate::admin_risk;
use crate::auth::{self, AdminSessionStore, ChallengeStore, ServerCrypto};
use crate::config::{validate_trust_proxy_config, ServerConfig};
use crate::error::ApiError;
use crate::extract::{
    current_request_network, extract_client_network, scope_request_network, ClientNetworkInfo,
};
use crate::geoip::MmdbGeoIp;
use crate::static_ui::StaticUi;
use crate::wire::{self, ServerWsTicketPort, WsTicketStore};

const ADMIN_BODY_LIMIT: usize = 256 * 1024;
const RPC_BODY_LIMIT: usize = 64 * 1024;
const MAX_CONCURRENT_MINT_EXECUTORS: usize = 4;

fn merge_network_detail(original: Option<&str>, network: &ClientNetworkInfo) -> Option<String> {
    let mut network_object = serde_json::Map::new();
    network_object.insert(
        "peer_ip".to_owned(),
        serde_json::Value::String(network.peer_ip.clone()),
    );
    network_object.insert(
        "via_trusted_proxy".to_owned(),
        serde_json::Value::Bool(network.via_trusted_proxy),
    );
    if let Some(forwarded_for) = &network.forwarded_for {
        network_object.insert(
            "forwarded_for".to_owned(),
            serde_json::Value::String(forwarded_for.clone()),
        );
    }
    let network_value = serde_json::Value::Object(network_object);
    let mut object =
        match original.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok()) {
            Some(serde_json::Value::Object(map)) => map,
            Some(other) => {
                let mut map = serde_json::Map::new();
                map.insert("detail".to_owned(), other);
                map
            }
            None => {
                let mut map = serde_json::Map::new();
                if let Some(raw) = original {
                    map.insert(
                        "detail".to_owned(),
                        serde_json::Value::String(raw.to_owned()),
                    );
                }
                map
            }
        };
    object.entry("network".to_owned()).or_insert(network_value);
    serde_json::to_string(&serde_json::Value::Object(object)).ok()
}

/// `SecurityRepo` decorator that appends request-scoped network forensics to
/// every audit entry written inside an HTTP/WebSocket request task.
struct NetworkEnrichingSecurityRepo {
    inner: Arc<dyn SecurityRepo>,
    geoip: Arc<dyn GeoIpPort>,
}

impl NetworkEnrichingSecurityRepo {
    fn new(inner: Arc<dyn SecurityRepo>, geoip: Arc<dyn GeoIpPort>) -> Self {
        Self { inner, geoip }
    }
}

#[async_trait]
impl SecurityRepo for NetworkEnrichingSecurityRepo {
    async fn add_blacklist_entry(&self, new: &NewBlacklistEntry) -> DomainResult<BlacklistEntry> {
        self.inner.add_blacklist_entry(new).await
    }

    async fn remove_blacklist_entry(
        &self,
        workspace_id: uuid::Uuid,
        entry_id: uuid::Uuid,
    ) -> DomainResult<bool> {
        self.inner
            .remove_blacklist_entry(workspace_id, entry_id)
            .await
    }

    async fn find_blacklist_match(
        &self,
        workspace_id: uuid::Uuid,
        app_id: Option<uuid::Uuid>,
        target_type: BlacklistTargetType,
        target_value: &str,
        now_ms: i64,
    ) -> DomainResult<Option<BlacklistEntry>> {
        self.inner
            .find_blacklist_match(workspace_id, app_id, target_type, target_value, now_ms)
            .await
    }

    async fn list_blacklist_entries(
        &self,
        workspace_id: uuid::Uuid,
        app_id: Option<uuid::Uuid>,
        include_global: bool,
    ) -> DomainResult<Vec<BlacklistEntry>> {
        self.inner
            .list_blacklist_entries(workspace_id, app_id, include_global)
            .await
    }

    async fn append_audit_log(&self, entry: &AuditLog) -> DomainResult<AuditLog> {
        let mut enriched = entry.clone();
        if let Some(network) = current_request_network() {
            enriched.detail_json = merge_network_detail(entry.detail_json.as_deref(), &network);
        }
        if enriched.region.is_none() {
            if let Some(ip) = enriched.ip.as_deref().filter(|ip| !ip.trim().is_empty()) {
                enriched.region = self
                    .geoip
                    .lookup_str(ip)
                    .and_then(|location| location.region_label());
            }
        }
        self.inner.append_audit_log(&enriched).await
    }

    async fn list_audit_logs(
        &self,
        workspace_id: uuid::Uuid,
        query: &AuditLogQuery,
    ) -> DomainResult<Vec<AuditLog>> {
        self.inner.list_audit_logs(workspace_id, query).await
    }
}

/// Shared runtime state for every route handler. Cheap to clone via `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub(crate) store: Arc<lizen_storage::SeaOrmStore>,
    pub(crate) state_store: Arc<dyn StateStore>,
    pub(crate) workspaces: Arc<dyn WorkspaceRepo>,
    pub(crate) admins: Arc<dyn AdminRepo>,
    pub(crate) applications: Arc<dyn ApplicationRepo>,
    pub(crate) licensing_repo: Arc<dyn LicensingRepo>,
    pub(crate) sessions_repo: Arc<dyn SessionRepo>,
    pub(crate) security: Arc<dyn SecurityRepo>,
    pub(crate) geoip: Arc<dyn GeoIpPort>,
    pub(crate) risk_repo: Arc<dyn RiskRepo>,
    pub(crate) risk: Arc<RiskService>,
    pub(crate) cloud_repo: Arc<dyn CloudFnRepo>,
    pub(crate) cloudfn: Arc<dyn CloudFnPort>,
    pub(crate) admin_auth: Arc<AdminAuthService>,
    pub(crate) licensing: Arc<LicensingService>,
    pub(crate) sessions: Arc<SessionService>,
    pub(crate) wire: Arc<WireGateway>,
    pub(crate) config: ServerConfig,
    pub(crate) admin_sessions: AdminSessionStore,
    pub(crate) challenges: ChallengeStore,
    pub(crate) crypto: Arc<ServerCrypto>,
    pub(crate) ws_tickets: WsTicketStore,
    pub(crate) static_ui: StaticUi,
    pub(crate) mint_slots: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("ui_available", &self.static_ui.is_available())
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Wires domain services, repositories, HMAC crypto, session caches, and
    /// the Wire v1 gateway from concrete storage + ephemeral state stores.
    pub fn new(
        store: Arc<lizen_storage::SeaOrmStore>,
        state_store: Arc<dyn StateStore>,
        config: ServerConfig,
        key_ring: &MasterKeyRing,
        cookie_secret: Option<&str>,
        hasher: PasswordHasher,
    ) -> lizen_domain::DomainResult<Self> {
        let geoip: Arc<dyn GeoIpPort> = match &config.geoip_db {
            None => Arc::new(NoopGeoIp),
            Some(path) => Arc::new(
                MmdbGeoIp::from_file(path).map_err(lizen_domain::DomainError::InvalidInput)?,
            ),
        };
        Self::new_with_geoip(
            store,
            state_store,
            config,
            key_ring,
            cookie_secret,
            hasher,
            geoip,
        )
    }

    /// Wires the application state with an explicitly injected `GeoIP` port
    /// (used by integration tests to supply `StaticGeoIp`).
    #[allow(clippy::too_many_lines)]
    pub fn new_with_geoip(
        store: Arc<lizen_storage::SeaOrmStore>,
        state_store: Arc<dyn StateStore>,
        config: ServerConfig,
        key_ring: &MasterKeyRing,
        cookie_secret: Option<&str>,
        hasher: PasswordHasher,
        geoip: Arc<dyn GeoIpPort>,
    ) -> lizen_domain::DomainResult<Self> {
        validate_trust_proxy_config(config.trust_proxy, &config.trusted_proxies)
            .map_err(lizen_domain::DomainError::InvalidInput)?;
        for origin in &config.cors_origins {
            crate::config::normalize_origin(origin)
                .map_err(lizen_domain::DomainError::InvalidInput)?;
        }
        let workspaces: Arc<dyn WorkspaceRepo> = store.clone();
        let admins: Arc<dyn AdminRepo> = store.clone();
        let applications: Arc<dyn ApplicationRepo> = store.clone();
        let licensing_repo: Arc<dyn LicensingRepo> = store.clone();
        let sessions_repo: Arc<dyn SessionRepo> = store.clone();
        let base_security: Arc<dyn SecurityRepo> = store.clone();
        let security: Arc<dyn SecurityRepo> = Arc::new(NetworkEnrichingSecurityRepo::new(
            base_security,
            Arc::clone(&geoip),
        ));
        let risk_repo: Arc<dyn RiskRepo> = store.clone();
        let risk = Arc::new(
            RiskService::new(
                Arc::clone(&risk_repo),
                Arc::clone(&licensing_repo),
                Arc::clone(&sessions_repo),
                Arc::clone(&security),
                Arc::clone(&state_store),
            )
            .with_geoip(Arc::clone(&geoip)),
        );
        let cloud_repo: Arc<dyn CloudFnRepo> = store.clone();
        let cloudfn: Arc<dyn CloudFnPort> = Arc::new(lizen_cloudfn::QuickJsCloudFnEngine::new(
            &cloud_repo,
            lizen_cloudfn::CloudFnEngineConfig::default(),
        )?);

        let licensing = Arc::new(
            LicensingService::with_hasher(
                Arc::clone(&applications),
                Arc::clone(&licensing_repo),
                Arc::clone(&sessions_repo),
                Arc::clone(&security),
                Arc::clone(&state_store),
                hasher.clone(),
            )
            .with_geoip(Arc::clone(&geoip))
            .with_risk(Arc::clone(&risk)),
        );
        let sessions = Arc::new(
            SessionService::new(
                Arc::clone(&applications),
                Arc::clone(&licensing_repo),
                Arc::clone(&sessions_repo),
                Arc::clone(&security),
                Arc::clone(&state_store),
            )
            .with_geoip(Arc::clone(&geoip))
            .with_risk(Arc::clone(&risk)),
        );
        let ws_tickets = WsTicketStore::new();
        let ws_ticket_port = Arc::new(ServerWsTicketPort::new(
            ws_tickets.clone(),
            Arc::clone(&sessions_repo),
        ));
        let wire = Arc::new(
            WireGateway::new(
                Arc::clone(&applications),
                Arc::clone(&security),
                Arc::clone(&state_store),
                Arc::clone(&licensing),
                Arc::clone(&sessions),
            )
            .with_ws_ticket_port(ws_ticket_port)
            .with_cloudfn(Arc::clone(&cloud_repo), Arc::clone(&cloudfn)),
        );
        let admin_auth = Arc::new(AdminAuthService::with_hasher(
            workspaces.clone(),
            admins.clone(),
            Arc::clone(&security),
            Arc::clone(&state_store),
            hasher,
        ));
        let crypto = Arc::new(ServerCrypto::derive(key_ring, cookie_secret)?);
        let static_ui = StaticUi::new(config.ui_dir.clone())?;

        Ok(Self {
            store,
            state_store,
            workspaces,
            admins,
            applications,
            licensing_repo,
            sessions_repo,
            security,
            geoip,
            risk_repo,
            risk,
            cloud_repo,
            cloudfn,
            admin_auth,
            licensing,
            sessions,
            wire,
            config,
            admin_sessions: AdminSessionStore::new(),
            challenges: ChallengeStore::new(),
            crypto,
            ws_tickets,
            static_ui,
            mint_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MINT_EXECUTORS)),
        })
    }

    /// Returns the concrete `SeaOrmStore`.
    #[must_use]
    pub fn store(&self) -> &Arc<lizen_storage::SeaOrmStore> {
        &self.store
    }

    /// Returns the ephemeral state store.
    #[must_use]
    pub fn state_store(&self) -> &Arc<dyn StateStore> {
        &self.state_store
    }

    /// Returns the administrator authentication service.
    #[must_use]
    pub fn admin_auth(&self) -> &Arc<AdminAuthService> {
        &self.admin_auth
    }

    /// Returns the licensing service.
    #[must_use]
    pub fn licensing(&self) -> &Arc<LicensingService> {
        &self.licensing
    }

    /// Returns the session service.
    #[must_use]
    pub fn sessions(&self) -> &Arc<SessionService> {
        &self.sessions
    }

    /// Returns the application repository.
    #[must_use]
    pub fn applications(&self) -> &Arc<dyn ApplicationRepo> {
        &self.applications
    }

    /// Returns the active runtime configuration.
    #[must_use]
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Returns the active offline `GeoIP` port.
    #[must_use]
    pub fn geoip(&self) -> &Arc<dyn GeoIpPort> {
        &self.geoip
    }

    /// Returns the shared rule risk engine.
    #[must_use]
    pub fn risk(&self) -> &Arc<RiskService> {
        &self.risk
    }
}

/// Builds the complete Axum router from shared [`AppState`].
#[allow(clippy::too_many_lines)]
pub fn build_router(state: Arc<AppState>) -> Router {
    let admin_routes = Router::new()
        .route("/api/v1/admin/auth/login", post(auth::login))
        .route("/api/v1/admin/auth/2fa/enroll", post(auth::enroll))
        .route("/api/v1/admin/auth/2fa/verify", post(auth::verify))
        .route("/api/v1/admin/auth/logout", post(auth::logout))
        .route("/api/v1/admin/auth/me", get(auth::me))
        .route("/api/v1/admin/overview", get(admin::overview))
        .route(
            "/api/v1/admin/apps",
            get(admin::list_apps).post(admin::create_app),
        )
        .route("/api/v1/admin/apps/{app_id}", get(admin::get_app))
        .route(
            "/api/v1/admin/apps/{app_id}/policy",
            patch(admin::update_app_policy),
        )
        .route("/api/v1/admin/apps/{app_id}/keys", get(admin::list_keys))
        .route(
            "/api/v1/admin/apps/{app_id}/keys/batch",
            post(admin::mint_keys_batch),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/keys/{key_id}/status",
            patch(admin::update_key_status),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/subjects",
            get(admin::list_subjects),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/subjects/{subject_id}/status",
            patch(admin::update_subject_status),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/offline-lease",
            post(admin::issue_offline_lease),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/sessions",
            get(admin::list_sessions),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/sessions/{session_id}/kick",
            post(admin::kick_session),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices",
            get(admin::list_devices),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/devices/{device_id}/unbind",
            post(admin::unbind_device),
        )
        .route(
            "/api/v1/admin/blacklist",
            get(admin::list_blacklist).post(admin::add_blacklist),
        )
        .route(
            "/api/v1/admin/blacklist/{entry_id}",
            delete(admin::remove_blacklist),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/vars",
            get(admin_cloudfn::list_vars),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/vars/{var_key}",
            put(admin_cloudfn::upsert_var).delete(admin_cloudfn::delete_var),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/functions",
            get(admin_cloudfn::list_functions).post(admin_cloudfn::create_function),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/functions/{function_id}",
            get(admin_cloudfn::get_function)
                .patch(admin_cloudfn::update_function)
                .delete(admin_cloudfn::delete_function),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/functions/{function_id}/revisions",
            get(admin_cloudfn::list_revisions),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/functions/{function_id}/rollback",
            post(admin_cloudfn::rollback_function),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/functions/{function_id}/test",
            post(admin_cloudfn::test_function),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/kv",
            get(admin_cloudfn::list_kv),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/kv/{kv_key}",
            delete(admin_cloudfn::delete_kv),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/risk-rules",
            get(admin_risk::list_risk_rules).post(admin_risk::create_risk_rule),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/risk-rules/{rule_id}",
            patch(admin_risk::update_risk_rule).delete(admin_risk::delete_risk_rule),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/risk-events",
            get(admin_risk::list_risk_events),
        )
        .route("/api/v1/admin/audit-logs", get(admin::list_audit_logs))
        .layer(DefaultBodyLimit::max(ADMIN_BODY_LIMIT));

    let rpc_routes = Router::new()
        .route("/v1/rpc", post(wire::rpc))
        .layer(DefaultBodyLimit::max(RPC_BODY_LIMIT));

    let cors = build_cors(&state.config);
    let attach_state = Arc::clone(&state);
    Router::new()
        .merge(admin_routes)
        .merge(rpc_routes)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/ws", get(wire::ws))
        .fallback(fallback)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(cors)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            attach_state,
            attach_request_network,
        ))
        .with_state(state)
}

fn build_cors(config: &ServerConfig) -> CorsLayer {
    let origins: Vec<HeaderValue> = config
        .cors_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
}

async fn security_headers(
    State(_state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let no_store = {
        let path = request.uri().path();
        path.starts_with("/api/v1/admin/") || path == "/api/v1/admin" || path == "/v1/rpc"
    };
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if no_store {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn attach_request_network(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(
            || SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            |ConnectInfo(peer)| *peer,
        );
    let info = extract_client_network(&state.config, request.headers(), peer);
    request.extensions_mut().insert(info.clone());
    scope_request_network(info, next.run(request)).await
}

fn is_reserved_path(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/v1"
        || path.starts_with("/v1/")
        || path == "/healthz"
        || path == "/readyz"
}

async fn fallback(State(state): State<Arc<AppState>>, method: Method, uri: Uri) -> Response {
    let path = uri.path();
    let Some(decoded) = crate::static_ui::decode_request_path(path) else {
        return ApiError::not_found("not found").into_response();
    };
    let normalized = format!("/{}", decoded.trim_start_matches('/'));
    if is_reserved_path(path) || is_reserved_path(&normalized) {
        return ApiError::not_found("not found").into_response();
    }
    state.static_ui.serve(path, &method).await
}

async fn method_not_allowed() -> Response {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "METHOD_NOT_ALLOWED",
        "method not allowed",
    )
    .into_response()
}

/// `GET /healthz` public liveness probe.
pub async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol_version": lizen_proto::PROTOCOL_VERSION,
    }))
}

/// `GET /readyz` public database readiness probe.
pub async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    match state.store.ping().await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))).into_response(),
        Err(_) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "NOT_READY",
            "database unavailable",
        )
        .into_response(),
    }
}

impl AppState {
    /// Appends an administrator audit entry scoped to this session.
    pub(crate) async fn append_admin_audit(
        &self,
        workspace_id: uuid::Uuid,
        app_id: Option<uuid::Uuid>,
        admin_id: uuid::Uuid,
        event_type: &str,
        client_ip: &str,
        detail: Option<serde_json::Value>,
    ) -> Result<(), ApiError> {
        let mut entry = AuditLog::new(
            workspace_id,
            app_id,
            AuditActorType::Admin,
            Some(admin_id.to_string()),
            event_type,
        );
        entry.ip = Some(client_ip.to_owned());
        entry.detail_json = detail.map(|value| value.to_string());
        self.security
            .append_audit_log(&entry)
            .await
            .map_err(|error| ApiError::from_domain(&error))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::merge_network_detail;
    use crate::extract::ClientNetworkInfo;
    use serde_json::Value;

    fn network() -> ClientNetworkInfo {
        ClientNetworkInfo {
            client_ip: "198.51.100.56".to_owned(),
            peer_ip: "127.0.0.1".to_owned(),
            via_trusted_proxy: true,
            forwarded_for: Some("203.0.113.78, 198.51.100.56".to_owned()),
        }
    }

    #[test]
    fn network_detail_is_added_to_empty_and_object_details() {
        let merged = merge_network_detail(None, &network()).expect("merged");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert_eq!(value["network"]["peer_ip"], "127.0.0.1");
        assert_eq!(value["network"]["via_trusted_proxy"], true);
        assert_eq!(
            value["network"]["forwarded_for"],
            "203.0.113.78, 198.51.100.56"
        );

        let merged = merge_network_detail(Some("{\"username\":\"alice\",\"count\":2}"), &network())
            .expect("merged object");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert_eq!(value["username"], "alice");
        assert_eq!(value["count"], 2);
        assert_eq!(value["network"]["peer_ip"], "127.0.0.1");
    }

    #[test]
    fn existing_network_key_and_non_object_details_are_preserved() {
        let merged = merge_network_detail(
            Some("{\"network\":{\"keep\":true},\"other\":1}"),
            &network(),
        )
        .expect("merged existing network");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert_eq!(value["network"]["keep"], true);
        assert!(value["network"]["peer_ip"].is_null());
        assert_eq!(value["other"], 1);

        let merged = merge_network_detail(Some("[1,2,3]"), &network()).expect("wrapped array");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert_eq!(value["detail"], serde_json::json!([1, 2, 3]));
        assert_eq!(value["network"]["peer_ip"], "127.0.0.1");

        let merged = merge_network_detail(Some("plain-non-json"), &network()).expect("wrapped raw");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert_eq!(value["detail"], "plain-non-json");
        assert_eq!(value["network"]["peer_ip"], "127.0.0.1");
    }

    #[test]
    fn omitted_forwarded_for_is_absent_from_network_object() {
        let mut info = network();
        info.forwarded_for = None;
        let merged = merge_network_detail(None, &info).expect("merged");
        let value: Value = serde_json::from_str(&merged).expect("JSON");
        assert!(value["network"].get("forwarded_for").is_none());
        assert_eq!(value["network"]["peer_ip"], "127.0.0.1");
    }
}
