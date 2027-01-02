//! T05 end-to-end integration tests against real `SeaOrmStore` (`SQLite`),
//! `InMemoryStateStore`, and a real Axum TCP listener.

#![allow(clippy::wildcard_imports)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::needless_pass_by_value)]
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use futures_util::StreamExt as _;
use lizen_domain::*;
use lizen_proto::{
    build_hwid_factors, decode_base64url_array, seal_json_request, verify_offline_lease,
    AppKexPublicKey, AppSignPublicKey, MasterKey, MasterKeyRing, ResponseEnvelope, RpcRequest,
    RpcResponse,
};
use lizen_server::config::{parse_master_key, ServerConfig, ServerMode};
use lizen_server::{build_router, AppState};
use lizen_storage::{InMemoryStateStore, ReencryptReport, SeaOrmStore};
use reqwest::{Client, Method};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const ADMIN_EMAIL: &str = "admin@example.com";
const ADMIN_PASSWORD: &str = "AdminPass!234";

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-t05-{name}-{}-{}.sqlite",
            std::process::id(),
            Uuid::now_v7()
        ));
        Self { path }
    }

    fn url(&self) -> String {
        format!("sqlite://{}?mode=rwc", self.path.display())
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
        }
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-t05-cli-{name}-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct TestServer {
    _db: TempDb,
    store: Arc<SeaOrmStore>,
    state_store: Arc<InMemoryStateStore>,
    app_state: Arc<AppState>,
    addr: SocketAddr,
    base: String,
    handle: JoinHandle<()>,
    workspace_id: Uuid,
    admin_id: Uuid,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_server(name: &str, adjust: impl FnOnce(&mut ServerConfig)) -> TestServer {
    let db = TempDb::new(name);
    let key_ring = Arc::new(MasterKeyRing::new(
        MasterKey::generate("k1").expect("master key"),
    ));
    let store = Arc::new(
        SeaOrmStore::connect_and_migrate(&db.url(), Arc::clone(&key_ring))
            .await
            .expect("migrate"),
    );
    let state_store = Arc::new(InMemoryStateStore::new());
    let mut config = ServerConfig {
        database_url: db.url(),
        bind: "127.0.0.1:0".to_owned(),
        mode: ServerMode::SelfHosted,
        trust_proxy: false,
        trusted_proxies: lizen_server::config::default_trusted_proxies(),
        cookie_secure: false,
        cors_origins: Vec::new(),
        ui_dir: None,
        geoip_db: None,
    };
    adjust(&mut config);
    let app_state = Arc::new(
        AppState::new(
            Arc::clone(&store),
            Arc::clone(&state_store) as Arc<dyn StateStore>,
            config,
            &key_ring,
            None,
            PasswordHasher::testing(),
        )
        .expect("app state"),
    );
    let admin = app_state
        .admin_auth()
        .bootstrap_admin(&BootstrapAdminInput::new(ADMIN_EMAIL, ADMIN_PASSWORD))
        .await
        .expect("bootstrap admin");
    let workspace_id = admin.workspace_id.expect("workspace id");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let router = build_router(Arc::clone(&app_state));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    TestServer {
        _db: db,
        store,
        state_store,
        app_state,
        addr,
        base: format!("http://{addr}"),
        handle,
        workspace_id,
        admin_id: admin.id,
    }
}

fn http_client() -> Client {
    Client::builder()
        .cookie_store(true)
        .build()
        .expect("http client")
}

async fn expect_json(response: reqwest::Response, expected: StatusCode) -> (Value, HeaderMap) {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("response text");
    assert_eq!(status, expected, "unexpected status; body={text}");
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid JSON: {error}: {text}"));
    (value, headers)
}

async fn admin_http(
    client: &Client,
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> reqwest::Response {
    let mut request = client
        .request(method, format!("{base}{path}"))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    request.send().await.expect("admin request")
}

async fn admin_ok(
    client: &Client,
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (Value, HeaderMap) {
    let response = admin_http(client, base, token, method, path, body).await;
    expect_json(response, StatusCode::OK).await
}

async fn login_and_enroll(client: &Client, base: &str) -> String {
    let response = client
        .post(format!("{base}/api/v1/admin/auth/login"))
        .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
        .send()
        .await
        .expect("login request");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["status"], "requires_2fa_enrollment");
    let challenge = body["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let secret = body["totp_secret"].as_str().expect("secret").to_owned();
    let code = TotpService::new()
        .generate_code(&secret, lizen_server::unix_secs())
        .expect("code");
    let response = client
        .post(format!("{base}/api/v1/admin/auth/2fa/enroll"))
        .json(&json!({
            "challenge_token": challenge,
            "totp_secret": secret,
            "code": code,
        }))
        .send()
        .await
        .expect("enroll request");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    body["session_token"]
        .as_str()
        .expect("session token")
        .to_owned()
}

async fn create_app(client: &Client, base: &str, token: &str, body: Value) -> Value {
    let (response, _) = admin_ok(
        client,
        base,
        token,
        Method::POST,
        "/api/v1/admin/apps",
        Some(body),
    )
    .await;
    response["app"].clone()
}

async fn mint_keys(client: &Client, base: &str, token: &str, app_id: &str, body: Value) -> Value {
    let (response, _) = admin_ok(
        client,
        base,
        token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/keys/batch"),
        Some(body),
    )
    .await;
    response
}

fn factors_with(app_id: Uuid, suffix: &str) -> HwidFactors {
    let board = format!("BOARD-{suffix}");
    let disk = format!("DISK-{suffix}");
    let os = format!("OS-{suffix}");
    let cpu = format!("CPU-{suffix}");
    build_hwid_factors(
        app_id,
        [
            ("board_uuid", board.as_str()),
            ("disk_serial", disk.as_str()),
            ("os_machine_id", os.as_str()),
            ("cpu_sig", cpu.as_str()),
        ],
    )
}

async fn rpc_call(
    client: &Client,
    base: &str,
    app_id: Uuid,
    kex_pub: &str,
    sign_pub: &str,
    op: &str,
    payload: Value,
    ts: i64,
) -> RpcResponse<Value> {
    let request = RpcRequest {
        op: op.to_owned(),
        sdk_version: "t05-test/0.1.0".to_owned(),
        payload,
    };
    let kex = AppKexPublicKey::from_base64url(kex_pub).expect("kex pub");
    let sign = AppSignPublicKey::from_base64url(sign_pub).expect("sign pub");
    let (envelope, session) =
        seal_json_request(app_id, &kex, sign, ts, &request).expect("seal request");
    let response = client
        .post(format!("{base}/v1/rpc"))
        .json(&envelope)
        .send()
        .await
        .expect("rpc request");
    assert_eq!(response.status(), StatusCode::OK);
    let response_envelope: ResponseEnvelope = response.json().await.expect("response envelope");
    session
        .open_json_response::<RpcResponse<Value>>(&response_envelope)
        .expect("open response")
}

fn assert_security_headers(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get("x-frame-options")
            .and_then(|value| value.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers
            .get("referrer-policy")
            .and_then(|value| value.to_str().ok()),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        headers
            .get("permissions-policy")
            .and_then(|value| value.to_str().ok()),
        Some("camera=(), microphone=(), geolocation=()")
    );
}

fn raw_http_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    use std::io::{Read as _, Write as _};

    let mut stream = std::net::TcpStream::connect(addr).expect("connect raw http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .expect("write raw request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read raw response");
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let content_type = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-type")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    (status, content_type, body.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_health_ready_security_headers_and_api_404_isolation() {
    let ui_dir = TempDir::new("ui");
    std::fs::write(
        ui_dir.path.join("index.html"),
        "<!doctype html><html><body>lizen-spa</body></html>",
    )
    .expect("write index");
    std::fs::create_dir_all(ui_dir.path.join("assets")).expect("assets dir");
    std::fs::write(ui_dir.path.join("assets/app.js"), "console.log('lizen');")
        .expect("write asset");
    let ui_path = ui_dir.path.clone();
    let server = start_server("health", move |config| {
        config.ui_dir = Some(ui_path);
    })
    .await;
    let client = http_client();

    let response = client
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .expect("healthz");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["protocol_version"], 1);
    assert_security_headers(&headers);

    let response = client
        .get(format!("{}/readyz", server.base))
        .send()
        .await
        .expect("readyz");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["status"], "ok");
    assert_security_headers(&headers);

    let response = client
        .get(format!("{}/api/v1/admin/does-not-exist", server.base))
        .send()
        .await
        .expect("missing admin api");
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.contains("application/json")),
        Some(true)
    );
    let (body, headers) = expect_json(response, StatusCode::NOT_FOUND).await;
    assert_eq!(body["error"]["code"], "NOT_FOUND");
    assert!(!body.to_string().contains("<html"));
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_security_headers(&headers);

    let response = client
        .get(format!("{}/v1/does-not-exist", server.base))
        .send()
        .await
        .expect("missing wire api");
    let (body, headers) = expect_json(response, StatusCode::NOT_FOUND).await;
    assert_eq!(body["error"]["code"], "NOT_FOUND");
    assert_security_headers(&headers);

    let response = client
        .get(format!("{}/", server.base))
        .send()
        .await
        .expect("spa index");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let html = response.text().await.expect("html");
    assert!(html.contains("lizen-spa"));

    let response = client
        .get(format!("{}/assets/app.js", server.base))
        .send()
        .await
        .expect("asset");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("public, max-age=31536000, immutable")
    );

    let response = client
        .get(format!("{}/dashboard", server.base))
        .send()
        .await
        .expect("spa route");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response
        .text()
        .await
        .expect("spa route body")
        .contains("lizen-spa"));

    // Percent-encoded reserved paths must never fall back to the SPA index.
    for encoded_path in [
        "/api%2Fv1%2Fadmin%2Fdoes-not-exist",
        "/%61pi/v1/admin/does-not-exist",
        "/v1%2Fdoes-not-exist",
        "/%68ealthz",
    ] {
        let addr = server.addr;
        let path = encoded_path.to_owned();
        let (status, content_type, _body) =
            tokio::task::spawn_blocking(move || raw_http_get(addr, &path))
                .await
                .expect("raw probe task");
        assert_eq!(status, 404, "expected JSON 404 for {encoded_path}");
        assert!(
            content_type.contains("application/json"),
            "expected JSON content-type for {encoded_path}, got {content_type}"
        );
    }

    // Admin body limit is 256 KiB; oversized payloads are rejected before JSON parsing.
    let oversized = format!("{{\"email\":\"{}\"}}", "a".repeat(300 * 1024));
    let response = client
        .post(format!("{}/api/v1/admin/auth/login", server.base))
        .header("content-type", "application/json")
        .body(oversized)
        .send()
        .await
        .expect("oversized admin body");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_admin_mandatory_2fa_full_http_lifecycle() {
    let server = start_server("twofa", |_| {}).await;
    let client = http_client();
    let totp = TotpService::new();

    // Password step must not issue an admin session cookie.
    let response = client
        .post(format!("{}/api/v1/admin/auth/login", server.base))
        .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
        .send()
        .await
        .expect("login");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["status"], "requires_2fa_enrollment");
    let challenge_one = body["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let secret = body["totp_secret"].as_str().expect("secret").to_owned();
    assert!(body["otpauth_uri"].as_str().expect("uri").contains(&secret));
    assert!(!headers.contains_key("set-cookie"));

    // Challenge token is never accepted as a full admin session.
    let response = client
        .get(format!("{}/api/v1/admin/apps", server.base))
        .bearer_auth(&challenge_one)
        .send()
        .await
        .expect("challenge bearer");
    let (body, _) = expect_json(response, StatusCode::UNAUTHORIZED).await;
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");
    let response = Client::new()
        .get(format!("{}/api/v1/admin/apps", server.base))
        .header("cookie", format!("lizen_admin_session={challenge_one}"))
        .send()
        .await
        .expect("challenge cookie");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let code = totp
        .generate_code(&secret, lizen_server::unix_secs())
        .expect("enroll code");
    let response = client
        .post(format!("{}/api/v1/admin/auth/2fa/enroll", server.base))
        .json(&json!({
            "challenge_token": challenge_one,
            "totp_secret": secret,
            "code": code,
        }))
        .send()
        .await
        .expect("enroll");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    let session_one = body["session_token"]
        .as_str()
        .expect("session token")
        .to_owned();
    let cookie = headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .expect("set-cookie")
        .to_owned();
    assert!(cookie.contains("lizen_admin_session="));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(cookie.contains("Path=/"));
    assert!(!body.to_string().contains("password_hash"));
    assert!(!body.to_string().contains("totp_secret_enc"));

    // Cookie jar drives /auth/me and the DTO is sanitized.
    let response = client
        .get(format!("{}/api/v1/admin/auth/me", server.base))
        .send()
        .await
        .expect("me");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["admin"]["email"], ADMIN_EMAIL);
    assert_eq!(body["admin"]["has_totp"], true);
    assert_eq!(body["workspace"]["slug"], "default");
    assert_eq!(body["server_mode"], "self_hosted");
    let text = body.to_string();
    assert!(!text.contains("password_hash"));
    assert!(!text.contains("totp_secret_enc"));

    let response = client
        .post(format!("{}/api/v1/admin/auth/logout", server.base))
        .send()
        .await
        .expect("logout");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["logged_out"], true);
    assert!(headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("Max-Age=0")));
    // The revoked old cookie is rejected.
    let response = Client::new()
        .get(format!("{}/api/v1/admin/auth/me", server.base))
        .header("cookie", format!("lizen_admin_session={session_one}"))
        .send()
        .await
        .expect("old cookie");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Second login: password step only yields a verification challenge.
    let response = client
        .post(format!("{}/api/v1/admin/auth/login", server.base))
        .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
        .send()
        .await
        .expect("login 2");
    let (body, headers) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["status"], "requires_2fa_verification");
    assert_eq!(body["has_totp"], true);
    assert_eq!(body["has_passkey"], false);
    assert!(!headers.contains_key("set-cookie"));
    let challenge_two = body["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();

    // Enrollment consumed the current TOTP step; use the next step now.
    let next_step_code = totp
        .generate_code(&secret, lizen_server::unix_secs() + 30)
        .expect("verify code");
    let response = client
        .post(format!("{}/api/v1/admin/auth/2fa/verify", server.base))
        .json(&json!({"challenge_token": challenge_two, "code": next_step_code}))
        .send()
        .await
        .expect("verify");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["admin"]["email"], ADMIN_EMAIL);
    assert!(!body.to_string().contains("password_hash"));
    assert!(!body.to_string().contains("totp_secret_enc"));

    // Replaying the consumed challenge token is rejected.
    let response = client
        .post(format!("{}/api/v1/admin/auth/2fa/verify", server.base))
        .json(&json!({"challenge_token": challenge_two, "code": next_step_code}))
        .send()
        .await
        .expect("replay challenge");
    let (body, _) = expect_json(response, StatusCode::UNAUTHORIZED).await;
    assert_eq!(body["error"]["code"], "INVALID_CHALLENGE");

    // A fresh challenge with the already-consumed TOTP step is rejected.
    let response = client
        .post(format!("{}/api/v1/admin/auth/login", server.base))
        .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
        .send()
        .await
        .expect("login 3");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    let challenge_three = body["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let response = client
        .post(format!("{}/api/v1/admin/auth/2fa/verify", server.base))
        .json(&json!({"challenge_token": challenge_three, "code": next_step_code}))
        .send()
        .await
        .expect("replay totp");
    let (body, _) = expect_json(response, StatusCode::CONFLICT).await;
    assert_eq!(body["error"]["code"], "REPLAY_DETECTED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization() {
    let server = start_server("crud", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({
            "name": "CRUD App",
            "slug": "crud-app",
            "auth_mode": "license_key",
            "heartbeat_mode": "http_heartbeat",
            "hwid_match_mode": "strict",
            "offline_lease_max_sec": 86_400,
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let sign_pub = app["sign_pub_key"].as_str().expect("sign pub").to_owned();
    let kex_pub = app["kex_pub_key"].as_str().expect("kex pub").to_owned();
    assert!(!app.to_string().contains("priv_key"));

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        "/api/v1/admin/apps",
        None,
    )
    .await;
    assert_eq!(body["apps"].as_array().expect("apps").len(), 1);
    assert!(!body.to_string().contains("priv_key"));

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/policy"),
        Some(json!({
            "latest_version": "1.2.3",
            "min_supported_version": "1.0.0",
            "announcement_md": "Hello T05",
            "offline_lease_max_sec": 86_400,
        })),
    )
    .await;
    assert_eq!(body["app"]["latest_version"], "1.2.3");
    assert_eq!(body["app"]["announcement_md"], "Hello T05");

    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/keys/batch"),
        Some(json!({
            "prefix": "LZN",
            "quantity": 4,
            "kind": "duration",
            "grant_duration_sec": 3_600,
            "grant_uses": 0,
            "plan_code": "pro",
            "max_devices": 1,
            "max_concurrent": 1,
        })),
    )
    .await;
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let (batch, _) = expect_json(response, StatusCode::OK).await;
    let batch_id = batch["batch_id"].as_str().expect("batch").to_owned();
    let keys = batch["keys"].as_array().expect("keys").clone();
    let plaintext: Vec<String> = batch["plaintext_keys"]
        .as_array()
        .expect("plaintext")
        .iter()
        .map(|value| value.as_str().expect("key").to_owned())
        .collect();
    assert_eq!(keys.len(), 4);
    assert_eq!(plaintext.len(), 4);
    for key in &keys {
        assert!(key.get("key_hash").is_none());
    }
    let key_ids: Vec<String> = keys
        .iter()
        .map(|key| key["id"].as_str().expect("key id").to_owned())
        .collect();

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!(
            "/api/v1/admin/apps/{app_id}/keys?batch_id={batch_id}&status=unused&limit=10&offset=0"
        ),
        None,
    )
    .await;
    assert_eq!(body["keys"].as_array().expect("keys").len(), 4);
    let keys_text = body.to_string();
    assert!(!keys_text.contains("key_hash"));
    for plain in &plaintext {
        assert!(!keys_text.contains(plain));
    }

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/keys/{}/status", key_ids[1]),
        Some(json!({"status": "frozen", "revoke_entitlement": false})),
    )
    .await;
    assert_eq!(body["key"]["status"], "frozen");
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/keys/{}/status", key_ids[2]),
        Some(json!({"status": "revoked", "revoke_entitlement": false})),
    )
    .await;
    assert_eq!(body["key"]["status"], "revoked");

    let factors = factors_with(app_uuid, "crud");
    let activation = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": plaintext[0],
            "hwid_factors": &factors,
            "client_version": "1.0.0",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let data = activation.data.expect("activation data");
    let session_id = data["session_id"].as_str().expect("session id").to_owned();
    let subject_id = data["subject_id"].as_str().expect("subject id").to_owned();
    let entitlement_id = data["entitlement_id"]
        .as_str()
        .expect("entitlement id")
        .to_owned();
    let device_id = data["device_id"].as_str().expect("device id").to_owned();

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/subjects?limit=10&offset=0"),
        None,
    )
    .await;
    let subjects_text = body.to_string();
    assert!(!subjects_text.contains("password_hash"));
    assert_eq!(body["subjects"].as_array().expect("subjects").len(), 1);
    assert_eq!(body["subjects"][0]["id"], subject_id);
    assert_eq!(body["subjects"][0]["entitlements"][0]["id"], entitlement_id);

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices"),
        None,
    )
    .await;
    assert_eq!(body["devices"].as_array().expect("devices").len(), 1);
    assert_eq!(body["devices"][0]["id"], device_id);

    let expected_actor = server.admin_id.to_string();
    let (body, headers) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/offline-lease"),
        Some(json!({
            "hwid_factors": &factors,
            "duration_sec": 600,
            "features": ["pro", "export"],
            "custom_meta": {"actor_id": "spoofed-actor", "note": "keep"},
        })),
    )
    .await;
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let lease = body["lease"].as_str().expect("lease").to_owned();
    let sign_public = AppSignPublicKey::from_base64url(&sign_pub).expect("sign public");
    let verified = verify_offline_lease(
        &lease,
        app_uuid,
        &sign_public,
        &factors,
        lizen_server::unix_secs(),
        None,
        0,
    )
    .expect("verify offline lease");
    assert_eq!(verified.payload.entitlement_id.to_string(), entitlement_id);
    assert_eq!(verified.payload.features, vec!["pro", "export"]);
    assert_eq!(
        verified
            .payload
            .custom_meta
            .get("actor_id")
            .and_then(Value::as_str),
        Some(expected_actor.as_str())
    );
    assert_eq!(
        verified
            .payload
            .custom_meta
            .get("note")
            .and_then(Value::as_str),
        Some("keep")
    );

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/sessions"),
        None,
    )
    .await;
    assert_eq!(body["sessions"].as_array().expect("sessions").len(), 1);
    assert_eq!(body["sessions"][0]["id"], session_id);
    assert!(!body.to_string().contains("token_hash"));

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/subjects/{subject_id}/status"),
        Some(json!({
            "status": "banned",
            "ban_reason": "abuse test",
            "kick_sessions": true,
        })),
    )
    .await;
    assert_eq!(body["subject"]["status"], "banned");
    assert_eq!(body["subject"]["ban_reason"], "abuse test");
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/sessions"),
        None,
    )
    .await;
    assert!(body["sessions"].as_array().expect("sessions").is_empty());

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/devices/{device_id}/unbind"),
        None,
    )
    .await;
    assert_eq!(body["device"]["status"], "unbound");
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices"),
        None,
    )
    .await;
    assert!(body["devices"].as_array().expect("devices").is_empty());

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/blacklist",
        Some(json!({
            "app_id": app_id,
            "target_type": "ip",
            "target_value": "198.51.100.7",
            "reason": "test block",
        })),
    )
    .await;
    let entry_id = body["entry"]["id"].as_str().expect("entry id").to_owned();
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/blacklist?app_id={app_id}&include_global=true"),
        None,
    )
    .await;
    assert_eq!(body["entries"].as_array().expect("entries").len(), 1);
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("/api/v1/admin/blacklist/{entry_id}"),
        None,
    )
    .await;
    assert_eq!(body["removed"], true);
    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/blacklist?app_id={app_id}&include_global=true"),
        None,
    )
    .await;
    assert!(body["entries"].as_array().expect("entries").is_empty());

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        "/api/v1/admin/overview",
        None,
    )
    .await;
    let counts = &body["counts"];
    assert_eq!(counts["total_apps"], 1);
    assert_eq!(counts["active_apps"], 1);
    assert_eq!(counts["total_subjects"], 1);
    assert_eq!(counts["unused_keys"], 1);
    assert_eq!(counts["redeemed_keys"], 1);
    assert_eq!(counts["online_sessions"], 0);
    assert!(
        body["recent_audit_logs"]
            .as_array()
            .expect("recent logs")
            .len()
            <= 10
    );

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/audit-logs?app_id={app_id}&limit=200&offset=0"),
        None,
    )
    .await;
    let logs = body["audit_logs"].as_array().expect("audit logs");
    let mut timestamps: Vec<i64> = logs
        .iter()
        .map(|log| log["created_at_ms"].as_i64().expect("timestamp"))
        .collect();
    let sorted = {
        let mut copy = timestamps.clone();
        copy.sort_unstable_by(|a, b| b.cmp(a));
        copy
    };
    assert_eq!(timestamps, sorted);
    timestamps.clear();
    let events: Vec<String> = logs
        .iter()
        .map(|log| log["event_type"].as_str().expect("event").to_owned())
        .collect();
    for expected in [
        "app.created",
        "app.policy_updated",
        "keys.batch_created",
        "key.status_changed",
        "key.redeemed",
        "lease.issued",
        "subject.status_updated",
        "session.kicked",
        "device.unbound_by_admin",
        "blacklist.added",
        "blacklist.removed",
    ] {
        assert!(
            events.iter().any(|event| event == expected),
            "missing audit event {expected}; events={events:?}"
        );
    }
    let lease_log = logs
        .iter()
        .find(|log| log["event_type"] == "lease.issued")
        .expect("lease.issued audit log");
    assert_eq!(lease_log["actor_id"], expected_actor);

    // Input validation must reject invalid policy/targets as 400 JSON.
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/apps",
        Some(json!({"name": "Bad App", "slug": "bad-app", "heartbeat_interval_sec": 0})),
    )
    .await;
    let (body, _) = expect_json(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/policy"),
        Some(json!({"unbind_max_count": -1})),
    )
    .await;
    let (body, _) = expect_json(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/keys/batch"),
        Some(json!({
            "prefix": "BAD",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 60,
            "plan_code": "x".repeat(100),
        })),
    )
    .await;
    let (body, _) = expect_json(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/blacklist",
        Some(json!({
            "app_id": app_id,
            "target_type": "cidr",
            "target_value": "not-a-cidr",
        })),
    )
    .await;
    let (body, _) = expect_json(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/subjects/{subject_id}/status"),
        Some(json!({
            "status": "banned",
            "ban_reason": "x".repeat(513),
            "kick_sessions": false,
        })),
    )
    .await;
    let (body, _) = expect_json(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["code"], "INVALID_INPUT");

    // Cookie-authenticated mutations enforce the Origin CSRF check.
    let response = client
        .patch(format!("{}/api/v1/admin/apps/{app_id}/policy", server.base))
        .header("origin", "https://evil.example")
        .json(&json!({"latest_version": "9.9.9"}))
        .send()
        .await
        .expect("csrf mismatch request");
    let (body, _) = expect_json(response, StatusCode::FORBIDDEN).await;
    assert_eq!(body["error"]["code"], "CSRF_ORIGIN_MISMATCH");

    let same_origin = format!("http://{}", server.addr);
    let response = client
        .patch(format!("{}/api/v1/admin/apps/{app_id}/policy", server.base))
        .header("origin", same_origin)
        .json(&json!({"latest_version": "1.2.4"}))
        .send()
        .await
        .expect("same origin request");
    let (body, _) = expect_json(response, StatusCode::OK).await;
    assert_eq!(body["app"]["latest_version"], "1.2.4");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wire_v1_http_rpc_end_to_end_and_body_limit() {
    let server = start_server("wire", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({"name": "Wire App", "slug": "wire-app", "auth_mode": "license_key"}),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();
    let keys = mint_keys(
        &client,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "WR",
            "quantity": 1,
            "kind": "usage_count",
            "grant_uses": 5,
            "plan_code": "quota",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let now = lizen_server::unix_secs();
    let activation = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "wire"),
            "client_version": "1.0.0",
        }),
        now,
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let data = activation.data.expect("data");
    let session_id = data["session_id"].as_str().expect("session id").to_owned();
    let token_zero = data["session_token"].as_str().expect("token").to_owned();

    let heartbeat = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "heartbeat",
        json!({
            "session_id": session_id,
            "session_token": token_zero,
            "rotation_seq": 0,
            "client_version": "1.0.0",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(heartbeat.ok, "heartbeat failed: {:?}", heartbeat.message);
    let heartbeat_data = heartbeat.data.expect("heartbeat data");
    assert_eq!(heartbeat_data["rotation_seq"], 1);
    let token_one = heartbeat_data["session_token"]
        .as_str()
        .expect("rotated token")
        .to_owned();

    let consume = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "consume_usage",
        json!({
            "session_id": session_id,
            "session_token": token_one,
            "amount": 2,
            "request_id": "t05-req-1",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(consume.ok, "consume failed: {:?}", consume.message);
    assert_eq!(consume.data.expect("consume data")["remaining_uses"], 3);

    let logout = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "logout",
        json!({"session_id": session_id, "session_token": token_one}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(logout.ok, "logout failed: {:?}", logout.message);
    assert_eq!(logout.data.expect("logout data")["logged_out"], true);

    let skewed = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "heartbeat",
        json!({
            "session_id": session_id,
            "session_token": token_one,
            "rotation_seq": 1,
        }),
        now - 3_600,
    )
    .await;
    assert!(!skewed.ok);
    assert_eq!(skewed.code.as_deref(), Some("CLOCK_SKEW"));
    assert!(skewed.server_ts.is_some());

    // Replay: send one valid envelope twice and decrypt the second response
    // with the still-unused single-use ClientRequestSession.
    let replay_request = RpcRequest {
        op: "heartbeat".to_owned(),
        sdk_version: "t05-test/0.1.0".to_owned(),
        payload: json!({
            "session_id": session_id,
            "session_token": token_one,
            "rotation_seq": 2,
        }),
    };
    let kex = AppKexPublicKey::from_base64url(&kex_pub).expect("kex");
    let sign = AppSignPublicKey::from_base64url(&sign_pub).expect("sign");
    let (envelope, replay_session) = seal_json_request(
        app_uuid,
        &kex,
        sign,
        lizen_server::unix_secs(),
        &replay_request,
    )
    .expect("seal replay");
    let first = client
        .post(format!("{}/v1/rpc", server.base))
        .json(&envelope)
        .send()
        .await
        .expect("first replay send");
    assert_eq!(first.status(), StatusCode::OK);
    let second = client
        .post(format!("{}/v1/rpc", server.base))
        .json(&envelope)
        .send()
        .await
        .expect("second replay send");
    assert_eq!(second.status(), StatusCode::OK);
    let replay_envelope: ResponseEnvelope = second.json().await.expect("replay response");
    let replay_response: RpcResponse<Value> = replay_session
        .open_json_response(&replay_envelope)
        .expect("open replay response");
    assert!(!replay_response.ok);
    assert_eq!(replay_response.code.as_deref(), Some("REPLAY_DETECTED"));

    let oversized = format!("{{\"pad\":\"{}\"}}", "a".repeat(70 * 1024));
    let response = client
        .post(format!("{}/v1/rpc", server.base))
        .header("content-type", "application/json")
        .body(oversized)
        .send()
        .await
        .expect("oversized rpc");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_websocket_ticket_and_millisecond_kick_push() {
    let server = start_server("ws", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({
            "name": "WS App",
            "slug": "ws-app",
            "auth_mode": "license_key",
            "heartbeat_mode": "websocket",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();
    let keys = mint_keys(
        &client,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "WS",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3_600,
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let activation = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "ws"),
            "client_version": "1.0.0",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let data = activation.data.expect("data");
    let session_id = data["session_id"].as_str().expect("session id").to_owned();
    let session_token = data["session_token"].as_str().expect("token").to_owned();

    let ticket_response = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "ws_ticket",
        json!({"session_id": session_id, "session_token": session_token}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(
        ticket_response.ok,
        "ticket failed: {:?}",
        ticket_response.message
    );
    let ticket_data = ticket_response.data.expect("ticket data");
    assert_eq!(ticket_data["expires_in_sec"], 15);
    assert_eq!(ticket_data["ws_path"], "/v1/ws");
    let ticket = ticket_data["ticket"].as_str().expect("ticket").to_owned();

    let ws_url = format!("ws://{}/v1/ws?ticket={ticket}", server.addr);
    let (mut socket, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    let second = tokio_tungstenite::connect_async(&ws_url).await;
    match second {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status().as_u16(), 401);
        }
        other => panic!("expected HTTP 401 for reused ticket, got {other:?}"),
    }

    let started = Instant::now();
    let response = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/sessions/{session_id}/kick"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let message = tokio::time::timeout(Duration::from_millis(300), socket.next())
        .await
        .expect("kick push timeout")
        .expect("ws stream ended")
        .expect("ws frame");
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "kick push exceeded 300ms: {:?}",
        started.elapsed()
    );
    let Message::Text(text) = message else {
        panic!("expected text push frame, got {message:?}");
    };
    let frame: Value = serde_json::from_str(&text).expect("push JSON");
    assert_eq!(frame["v"], 1);
    assert_eq!(frame["type"], "push");
    assert_eq!(frame["app_id"], app_id);
    assert_eq!(frame["session_id"], session_id);
    assert_eq!(frame["command"], "kick");
    let ts = frame["ts"].as_i64().expect("ts");
    let payload = frame["payload"].clone();
    let payload_bytes = serde_json::to_vec(&payload).expect("payload JSON");
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"lizen-v1-ws-push:");
    transcript.extend_from_slice(app_uuid.as_bytes());
    transcript.extend_from_slice(&ts.to_be_bytes());
    transcript.extend_from_slice(b"kick");
    transcript.extend_from_slice(&payload_bytes);
    let signature = decode_base64url_array::<64>(frame["sig"].as_str().expect("sig"), "push.sig")
        .expect("sig decode");
    AppSignPublicKey::from_base64url(&sign_pub)
        .expect("sign pub")
        .verify_strict(&transcript, &signature)
        .expect("push signature");

    let closed = tokio::time::timeout(Duration::from_secs(1), socket.next())
        .await
        .expect("close timeout");
    assert!(matches!(
        closed,
        None | Some(Ok(Message::Close(_)) | Err(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_trust_proxy_blocks_spoofed_forwarded_ip() {
    let server = start_server("proxy", |config| {
        assert!(!config.trust_proxy);
    })
    .await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({"name": "Proxy App", "slug": "proxy-app"}),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();
    let keys = mint_keys(
        &client,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "PX",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3_600,
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/blacklist",
        Some(json!({
            "app_id": app_id,
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "reason": "block local peer",
        })),
    )
    .await;

    let request = RpcRequest {
        op: "activate_key".to_owned(),
        sdk_version: "t05-test/0.1.0".to_owned(),
        payload: json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "proxy"),
            "client_version": "1.0.0",
        }),
    };
    let kex = AppKexPublicKey::from_base64url(&kex_pub).expect("kex");
    let sign = AppSignPublicKey::from_base64url(&sign_pub).expect("sign");
    let (envelope, session) =
        seal_json_request(app_uuid, &kex, sign, lizen_server::unix_secs(), &request).expect("seal");
    let response = client
        .post(format!("{}/v1/rpc", server.base))
        .header("x-forwarded-for", "1.2.3.4")
        .header("x-real-ip", "1.2.3.4")
        .json(&envelope)
        .send()
        .await
        .expect("spoofed request");
    assert_eq!(response.status(), StatusCode::OK);
    let response_envelope: ResponseEnvelope = response.json().await.expect("envelope");
    let rpc_response: RpcResponse<Value> = session
        .open_json_response(&response_envelope)
        .expect("open");
    assert!(!rpc_response.ok);
    assert_eq!(rpc_response.code.as_deref(), Some("BLACKLISTED"));

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/keys?status=unused"),
        None,
    )
    .await;
    assert_eq!(body["keys"].as_array().expect("keys").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_websocket_revalidation_closes_banned_subject_without_kick() {
    let server = start_server("ws-revalidate", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({
            "name": "WS Revalidate App",
            "slug": "ws-revalidate-app",
            "auth_mode": "license_key",
            "heartbeat_mode": "websocket",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();
    let keys = mint_keys(
        &client,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "WRV",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3_600,
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();
    let activation = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "ws-revalidate"),
            "client_version": "1.0.0",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let data = activation.data.expect("data");
    let session_id = data["session_id"].as_str().expect("session id").to_owned();
    let session_token = data["session_token"].as_str().expect("token").to_owned();
    let subject_id = data["subject_id"].as_str().expect("subject id").to_owned();
    let ticket_response = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "ws_ticket",
        json!({"session_id": session_id, "session_token": session_token}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(ticket_response.ok);
    let ticket = ticket_response.data.expect("ticket data")["ticket"]
        .as_str()
        .expect("ticket")
        .to_owned();
    let ws_url = format!("ws://{}/v1/ws?ticket={ticket}", server.addr);
    let (mut socket, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/subjects/{subject_id}/status"),
        Some(json!({
            "status": "banned",
            "ban_reason": "periodic revalidation",
            "kick_sessions": false,
        })),
    )
    .await;
    assert_eq!(body["subject"]["status"], "banned");

    let closed = tokio::time::timeout(Duration::from_secs(8), socket.next())
        .await
        .expect("websocket should close after periodic revalidation");
    assert!(matches!(
        closed,
        None | Some(Ok(Message::Close(_)) | Err(_))
    ));
}

fn run_lizen(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_lizen"))
        .args(args)
        .env_remove("LIZEN_MASTER_KEY")
        .env_remove("LIZEN_PREVIOUS_MASTER_KEYS")
        .env_remove("LIZEN_DATABASE_URL")
        .env_remove("LIZEN_INIT_PASSWORD")
        .env_remove("LIZEN_BIND")
        .env_remove("LIZEN_MODE")
        .env_remove("LIZEN_TRUST_PROXY")
        .env_remove("LIZEN_COOKIE_SECURE")
        .env_remove("LIZEN_CORS_ORIGINS")
        .env_remove("LIZEN_UI_DIR")
        .env_remove("LIZEN_COOKIE_SECRET")
        .output()
        .expect("run lizen CLI")
}

fn read_env_file(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in std::fs::read_to_string(path).expect("read env").lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_owned(), value.to_owned());
        }
    }
    map
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cli_init_migrate_keygen_reencrypt_and_doctor() {
    let temp = TempDir::new("lifecycle");
    let db_path = temp.path.join("cli.sqlite");
    let env_path = temp.path.join(".env");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let db_url_str = db_url.as_str();
    let env_path_str = env_path.to_string_lossy().into_owned();
    let password = "StrongInitPass!234";

    let init = run_lizen(&[
        "init",
        "--database-url",
        db_url_str,
        "--email",
        ADMIN_EMAIL,
        "--password",
        password,
        "--workspace-slug",
        "acme",
        "--workspace-name",
        "Acme Workspace",
        "--write-env",
        &env_path_str,
    ]);
    let init_stdout = String::from_utf8_lossy(&init.stdout).into_owned();
    let init_stderr = String::from_utf8_lossy(&init.stderr).into_owned();
    assert!(
        init.status.success(),
        "init failed: stdout={init_stdout} stderr={init_stderr}"
    );
    assert!(!init_stdout.contains(password));
    assert!(!init_stderr.contains(password));
    let env_text = std::fs::read_to_string(&env_path).expect("env file");
    assert!(!env_text.contains(password));
    let env = read_env_file(&env_path);
    let k1_text = env
        .get("LIZEN_MASTER_KEY")
        .expect("env master key")
        .to_owned();
    assert_eq!(
        env.get("LIZEN_DATABASE_URL").map(String::as_str),
        Some(db_url_str)
    );
    assert!(k1_text.starts_with("k1:"));
    let k1 = parse_master_key(&k1_text).expect("parse k1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&env_path)
            .expect("env metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // `migrate --status` on a virgin database must be read-only: it reports
    // Pending migrations without creating the `seaql_migrations` ledger table.
    let status_db_path = temp.path.join("status-only.sqlite");
    let status_db_url = format!("sqlite://{}?mode=rwc", status_db_path.display());
    let status_url_str = status_db_url.as_str();
    let status_only = run_lizen(&[
        "--database-url",
        status_url_str,
        "--master-key",
        &k1_text,
        "migrate",
        "--status",
    ]);
    let status_stdout = String::from_utf8_lossy(&status_only.stdout).into_owned();
    assert!(
        status_only.status.success(),
        "status-only failed: stdout={status_stdout} stderr={}",
        String::from_utf8_lossy(&status_only.stderr)
    );
    assert!(status_stdout.contains("Pending"));
    assert!(!status_stdout.contains("Applied"));
    let status_store =
        SeaOrmStore::connect(status_url_str, Arc::new(MasterKeyRing::new(k1.clone())))
            .await
            .expect("connect status db");
    let row = status_store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='seaql_migrations'"
                .to_owned(),
        ))
        .await
        .expect("ledger query")
        .expect("ledger count row");
    assert_eq!(
        row.try_get_by_index::<i64>(0).expect("ledger count"),
        0,
        "migrate --status must not create seaql_migrations"
    );
    drop(status_store);

    // Seed one application and one admin TOTP secret under k1 so rotation can
    // be verified by reopening with only k2.
    let store = SeaOrmStore::connect(&db_url, Arc::new(MasterKeyRing::new(k1.clone())))
        .await
        .expect("connect k1");
    let workspace = store
        .get_workspace_by_slug("acme")
        .await
        .expect("workspace lookup")
        .expect("workspace");
    let app = store
        .create_application(&NewApplication::new(workspace.id, "CLI App", "cli-app"))
        .await
        .expect("create app");
    let admin = store
        .find_admin_by_email(ADMIN_EMAIL)
        .await
        .expect("admin lookup")
        .expect("admin");
    let totp_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".to_owned();
    store
        .update_admin_totp_secret(admin.id, Some(&totp_secret))
        .await
        .expect("set totp");
    store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "CLI_SECRET".to_owned(),
            value: "cli-secret-value".to_owned(),
            is_secret: true,
            require_auth: true,
            server_only: true,
            description: None,
        })
        .await
        .expect("seed encrypted remote var");
    drop(store);

    let status = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k1_text,
        "migrate",
        "--status",
    ]);
    assert!(
        status.status.success(),
        "migrate --status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(String::from_utf8_lossy(&status.stdout).contains("Applied"));
    let migrate = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k1_text,
        "migrate",
    ]);
    assert!(
        migrate.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrate.stderr)
    );
    assert!(String::from_utf8_lossy(&migrate.stdout).contains("migrations applied"));

    let generated = run_lizen(&["keygen", "--key-id", "k2"]);
    assert!(
        generated.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let k2_text = String::from_utf8_lossy(&generated.stdout).trim().to_owned();
    assert!(k2_text.starts_with("k2:"));
    let k2 = parse_master_key(&k2_text).expect("parse k2");
    assert_ne!(k2_text, k1_text);

    let rotated = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "--previous-master-keys",
        &k1_text,
        "keygen",
        "--reencrypt",
    ]);
    assert!(
        rotated.status.success(),
        "reencrypt failed: {}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    let report: ReencryptReport =
        serde_json::from_slice(&rotated.stdout).expect("reencrypt report JSON");
    assert_eq!(report.active_key_id, "k2");
    assert_eq!(report.applications_scanned, 1);
    assert_eq!(report.applications_reencrypted, 1);
    assert_eq!(report.admin_users_scanned, 1);
    assert_eq!(report.admin_users_reencrypted, 1);
    assert_eq!(report.remote_vars_scanned, 1);
    assert_eq!(report.remote_vars_reencrypted, 1);

    let idempotent = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "keygen",
        "--reencrypt",
    ]);
    assert!(idempotent.status.success());
    let second_report: ReencryptReport =
        serde_json::from_slice(&idempotent.stdout).expect("second report");
    assert_eq!(second_report.applications_reencrypted, 0);
    assert_eq!(second_report.admin_users_reencrypted, 0);
    assert_eq!(second_report.remote_vars_scanned, 1);
    assert_eq!(second_report.remote_vars_reencrypted, 0);

    // Only k2 remains: both app private keys and the admin TOTP secret must open.
    let store_k2 = SeaOrmStore::connect(&db_url, Arc::new(MasterKeyRing::new(k2)))
        .await
        .expect("connect k2 only");
    let (sign_keypair, kex_keypair) = store_k2
        .load_app_keypairs(app.id)
        .await
        .expect("decrypt app keys with k2");
    assert_eq!(sign_keypair.public_key().to_base64url(), app.sign_pub_key);
    assert_eq!(kex_keypair.public_key().to_base64url(), app.kex_pub_key);
    assert_eq!(
        store_k2
            .load_admin_totp_secret(admin.id)
            .await
            .expect("decrypt totp with k2")
            .as_deref(),
        Some(totp_secret.as_str())
    );
    let rotated_var = store_k2
        .get_remote_var(workspace.id, app.id, "CLI_SECRET")
        .await
        .expect("decrypt remote var with k2")
        .expect("remote var exists");
    assert_eq!(rotated_var.value, "cli-secret-value");
    drop(store_k2);

    let ui_dir = temp.path.join("ui-dist");
    std::fs::create_dir_all(&ui_dir).expect("create temp ui dir");
    std::fs::write(
        ui_dir.join("index.html"),
        "<!doctype html><html><body><div id=\"root\"></div></body></html>",
    )
    .expect("write minimal index.html");
    let ui_dir = ui_dir.to_string_lossy().into_owned();
    let doctor = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "--ui-dir",
        &ui_dir,
        "doctor",
        "--json",
    ]);
    let doctor_stdout = String::from_utf8_lossy(&doctor.stdout).into_owned();
    assert!(
        doctor.status.success(),
        "doctor failed: stdout={doctor_stdout} stderr={}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let report: Value = serde_json::from_str(&doctor_stdout).expect("doctor JSON");
    assert_eq!(report["ok"], true);
    let checks = report["checks"].as_array().expect("checks");
    for name in [
        "database",
        "sqlite_wal",
        "migrations",
        "master_key",
        "admin_initialized",
        "system_clock",
        "frontend",
        "proxy_trust",
    ] {
        let check = checks
            .iter()
            .find(|check| check["name"] == name)
            .unwrap_or_else(|| panic!("missing doctor check {name}"));
        assert_eq!(check["ok"], true, "doctor check failed: {check}");
    }

    let bad_doctor = run_lizen(&[
        "--database-url",
        db_url_str,
        "--ui-dir",
        &ui_dir,
        "doctor",
        "--json",
    ]);
    assert!(!bad_doctor.status.success());
    let bad_report: Value = serde_json::from_slice(&bad_doctor.stdout).expect("bad doctor JSON");
    assert_eq!(bad_report["ok"], false);

    let disabled_check = checks
        .iter()
        .find(|check| check["name"] == "proxy_trust")
        .expect("proxy_trust check");
    assert_eq!(disabled_check["detail"], "disabled (direct TCP peer)");

    let enabled_doctor = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "--ui-dir",
        &ui_dir,
        "--trust-proxy",
        "--trusted-proxies",
        "127.0.0.0/8,::1/128",
        "doctor",
        "--json",
    ]);
    let enabled_stdout = String::from_utf8_lossy(&enabled_doctor.stdout).into_owned();
    assert!(
        enabled_doctor.status.success(),
        "doctor with valid proxy trust failed: stdout={enabled_stdout} stderr={}",
        String::from_utf8_lossy(&enabled_doctor.stderr)
    );
    let enabled_report: Value = serde_json::from_str(&enabled_stdout).expect("enabled JSON");
    assert_eq!(enabled_report["ok"], true);
    let enabled_check = enabled_report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "proxy_trust")
        .expect("proxy_trust check");
    assert_eq!(enabled_check["ok"], true);
    assert_eq!(enabled_check["detail"], "enabled (127.0.0.0/8,::1/128)");

    for bad_proxy_list in ["", "0.0.0.0/0"] {
        let invalid_proxy_doctor = run_lizen(&[
            "--database-url",
            db_url_str,
            "--master-key",
            &k2_text,
            "--ui-dir",
            &ui_dir,
            "--trust-proxy",
            "--trusted-proxies",
            bad_proxy_list,
            "doctor",
            "--json",
        ]);
        assert!(!invalid_proxy_doctor.status.success());
        let report: Value =
            serde_json::from_slice(&invalid_proxy_doctor.stdout).expect("proxy doctor JSON");
        assert_eq!(report["ok"], false);
        let check = report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["name"] == "proxy_trust")
            .expect("proxy_trust check");
        assert_eq!(check["ok"], false, "proxy list {bad_proxy_list:?}");
    }

    let disabled_invalid_proxy_doctor = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "--ui-dir",
        &ui_dir,
        "--trusted-proxies",
        "0.0.0.0/0",
        "doctor",
        "--json",
    ]);
    assert!(!disabled_invalid_proxy_doctor.status.success());
    let disabled_invalid_report: Value =
        serde_json::from_slice(&disabled_invalid_proxy_doctor.stdout).expect("doctor JSON");
    assert_eq!(disabled_invalid_report["ok"], false);
    let disabled_invalid_check = disabled_invalid_report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "proxy_trust")
        .expect("proxy_trust check");
    assert_eq!(disabled_invalid_check["ok"], false);
    assert!(
        disabled_invalid_check["detail"]
            .as_str()
            .expect("detail")
            .contains("invalid LIZEN_TRUSTED_PROXIES"),
        "unexpected detail: {disabled_invalid_check}"
    );

    let bad_serve = run_lizen(&[
        "--database-url",
        db_url_str,
        "--master-key",
        &k2_text,
        "--trust-proxy",
        "--trusted-proxies",
        "",
        "serve",
    ]);
    assert!(!bad_serve.status.success());
    let bad_serve_stderr = String::from_utf8_lossy(&bad_serve.stderr);
    assert!(
        bad_serve_stderr.contains("trust_proxy=true requires at least one trusted proxy CIDR"),
        "unexpected serve failure: {bad_serve_stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_app_state_rejects_trust_proxy_without_trusted_cidrs() {
    let db = TempDb::new("t10-fail-closed-config");
    let key_ring = Arc::new(MasterKeyRing::new(
        MasterKey::generate("k1").expect("master key"),
    ));
    let store = Arc::new(
        SeaOrmStore::connect_and_migrate(&db.url(), Arc::clone(&key_ring))
            .await
            .expect("migrate"),
    );
    let state_store = Arc::new(InMemoryStateStore::new());
    let config = ServerConfig {
        database_url: db.url(),
        bind: "127.0.0.1:0".to_owned(),
        mode: ServerMode::SelfHosted,
        trust_proxy: true,
        trusted_proxies: Vec::new(),
        cookie_secure: false,
        cors_origins: Vec::new(),
        ui_dir: None,
        geoip_db: None,
    };
    let error = AppState::new(
        store,
        state_store as Arc<dyn StateStore>,
        config,
        &key_ring,
        None,
        PasswordHasher::testing(),
    )
    .expect_err("AppState must reject trust_proxy without trusted proxies");
    assert!(
        matches!(error, DomainError::InvalidInput(ref message) if message.contains("trust_proxy=true")),
        "unexpected error: {error:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn() {
    let server = start_server("hardening", |_| {}).await;
    let workspace_id = server.workspace_id;
    let mut new_app = NewApplication::new(workspace_id, "Hardening App", "hardening-app");
    new_app.auth_mode = AuthMode::Hybrid;
    let app = server
        .store
        .create_application(&new_app)
        .await
        .expect("create app");
    let licensing = Arc::clone(server.app_state.licensing());

    let username = "hardening-user";
    let password = "CorrectPass!123";
    let subject = licensing
        .register_account(&RegisterAccountInput {
            workspace_id,
            app_id: app.id,
            username: username.to_owned(),
            email: Some("hardening@example.com".to_owned()),
            password: password.to_owned(),
            client_ip: "127.0.0.1".to_owned(),
            now_ms: lizen_domain::now_ms(),
        })
        .await
        .expect("register account");

    let minted = licensing
        .mint_license_key_batch(&MintKeyBatchInput {
            workspace_id,
            app_id: app.id,
            prefix: "HRD".to_owned(),
            quantity: 3,
            kind: EntitlementKind::Duration,
            grant_duration_sec: 3_600,
            grant_uses: 0,
            plan_code: "pro".to_owned(),
            max_devices: 1,
            max_concurrent: 1,
            agent_id: None,
            actor_id: None,
        })
        .await
        .expect("mint keys");
    let keys: Vec<String> = minted.plaintext_keys.to_vec();
    let key_ids: Vec<Uuid> = minted.keys.iter().map(|key| key.id).collect();

    // Ensure the recharge password path uses its own rate-limit buckets.
    for _ in 0..10 {
        let error = licensing
            .login_with_account(&LoginAccountInput {
                workspace_id,
                app_id: app.id,
                username: username.to_owned(),
                password: "WrongPass!123".to_owned(),
                plan_code: None,
                hwid_factors: HwidFactors::default(),
                client_ip: "127.0.0.1".to_owned(),
                client_version: "1.0.0".to_owned(),
                allow_rebind: false,
                request_offline_lease: false,
                device_label: None,
                now_ms: lizen_domain::now_ms(),
            })
            .await
            .expect_err("wrong login password");
        assert!(matches!(error, DomainError::InvalidCredentials));
    }
    let login_limited = licensing
        .login_with_account(&LoginAccountInput {
            workspace_id,
            app_id: app.id,
            username: username.to_owned(),
            password: "WrongPass!123".to_owned(),
            plan_code: None,
            hwid_factors: HwidFactors::default(),
            client_ip: "127.0.0.1".to_owned(),
            client_version: "1.0.0".to_owned(),
            allow_rebind: false,
            request_offline_lease: false,
            device_label: None,
            now_ms: lizen_domain::now_ms(),
        })
        .await
        .expect_err("login should be limited");
    assert!(matches!(login_limited, DomainError::RateLimited { .. }));

    let recharge = |password_value: String, key: String, now_ms: i64| RechargeKeyInput {
        workspace_id,
        app_id: app.id,
        subject_id: subject.id,
        license_key: key,
        session_id: None,
        session_token: None,
        password: Some(password_value),
        client_ip: "127.0.0.1".to_owned(),
        now_ms,
    };
    let first_recharge = licensing
        .recharge_account_with_key(&recharge(
            password.to_owned(),
            keys[0].clone(),
            lizen_domain::now_ms(),
        ))
        .await
        .expect("recharge own password succeeds despite login limit");
    assert_eq!(first_recharge.subject.id, subject.id);
    for _ in 0..9 {
        let error = licensing
            .recharge_account_with_key(&recharge(
                "WrongPass!123".to_owned(),
                keys[1].clone(),
                lizen_domain::now_ms(),
            ))
            .await
            .expect_err("wrong recharge password");
        assert!(matches!(error, DomainError::InvalidCredentials));
    }
    let recharge_limited = licensing
        .recharge_account_with_key(&recharge(
            password.to_owned(),
            keys[1].clone(),
            lizen_domain::now_ms(),
        ))
        .await
        .expect_err("recharge should be rate limited");
    assert!(matches!(recharge_limited, DomainError::RateLimited { .. }));

    let empty_factors_error = licensing
        .activate_with_license_key(&ActivateKeyInput {
            workspace_id,
            app_id: app.id,
            license_key: keys[2].clone(),
            hwid_factors: HwidFactors::default(),
            client_ip: "127.0.0.1".to_owned(),
            client_version: "1.0.0".to_owned(),
            allow_rebind: false,
            request_offline_lease: false,
            device_label: None,
            now_ms: lizen_domain::now_ms(),
        })
        .await
        .expect_err("empty hwid factors must be rejected");
    assert!(
        matches!(&empty_factors_error, DomainError::InvalidInput(message) if message.contains("hwid_factors")),
        "unexpected error: {empty_factors_error:?}"
    );
    let untouched = server
        .store
        .get_license_key(workspace_id, app.id, key_ids[2])
        .await
        .expect("get key")
        .expect("key row");
    assert_eq!(untouched.status, LicenseKeyStatus::Unused);
    assert!(untouched.redeemed_by_subject_id.is_none());
    assert!(untouched.redeemed_at_ms.is_none());
    let still_unused = server
        .store
        .get_license_key(workspace_id, app.id, key_ids[1])
        .await
        .expect("get key 1")
        .expect("key row 1");
    assert_eq!(still_unused.status, LicenseKeyStatus::Unused);

    // Touch the server state to keep the real HTTP runtime alive for the test.
    let response = http_client()
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .expect("healthz");
    assert_eq!(response.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// T10 security hardening regressions (trusted proxy, blacklist, lockout DoS)
// ---------------------------------------------------------------------------

async fn raw_admin_login(
    base: &str,
    xff: Option<&str>,
    email: &str,
    password: &str,
) -> (StatusCode, Value) {
    let client = Client::new();
    let mut request = client
        .post(format!("{base}/api/v1/admin/auth/login"))
        .json(&json!({"email": email, "password": password}));
    if let Some(value) = xff {
        request = request.header("x-forwarded-for", value);
    }
    let response = request.send().await.expect("admin login request");
    let status = response.status();
    let text = response.text().await.expect("admin login body");
    let body = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, body)
}

async fn rpc_call_with_xff(
    client: &Client,
    base: &str,
    app_id: Uuid,
    kex_pub: &str,
    sign_pub: &str,
    op: &str,
    payload: Value,
    ts: i64,
    xff: &str,
) -> RpcResponse<Value> {
    let request = RpcRequest {
        op: op.to_owned(),
        sdk_version: "t10-test/0.1.0".to_owned(),
        payload,
    };
    let kex = AppKexPublicKey::from_base64url(kex_pub).expect("kex pub");
    let sign = AppSignPublicKey::from_base64url(sign_pub).expect("sign pub");
    let (envelope, session) =
        seal_json_request(app_id, &kex, sign, ts, &request).expect("seal request");
    let response = client
        .post(format!("{base}/v1/rpc"))
        .header("x-forwarded-for", xff)
        .json(&envelope)
        .send()
        .await
        .expect("rpc request with xff");
    assert_eq!(response.status(), StatusCode::OK);
    let response_envelope: ResponseEnvelope = response.json().await.expect("response envelope");
    session
        .open_json_response::<RpcResponse<Value>>(&response_envelope)
        .expect("open response")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_trusted_proxy_blocks_xff_rate_limit_bypass() {
    let server = start_server("t10-xff-ratelimit", |config| {
        config.trust_proxy = true;
        config.trusted_proxies =
            lizen_server::config::parse_trusted_proxies("127.0.0.1/32").expect("trusted proxies");
    })
    .await;
    let base = server.base.as_str();

    // Same account: rotating the attacker-controlled left XFF hop must not
    // change the authoritative rightmost client IP (198.51.100.40). Five
    // failures exhaust L2 and the sixth request is rejected before Argon2.
    for attempt in 1..=5_u8 {
        let xff = format!("203.0.113.{attempt}, 198.51.100.40");
        let (status, _) = raw_admin_login(base, Some(&xff), ADMIN_EMAIL, "wrong-password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let sixth_xff = "203.0.113.99, 198.51.100.40";
    let (status, body) =
        raw_admin_login(base, Some(sixth_xff), ADMIN_EMAIL, "wrong-password").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "RATE_LIMITED");

    // Different accounts share L1 for the authoritative client IP. 24 more
    // requests bring the total to 30; the 31st must hit the IP bucket even
    // though the forged left prefix rotates on every request.
    for index in 0..24_u8 {
        let xff = format!("203.0.113.{}, 198.51.100.40", 100 + index);
        let (status, _) = raw_admin_login(
            base,
            Some(&xff),
            &format!("unknown-{index}@example.invalid"),
            "wrong-password",
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body) = raw_admin_login(
        base,
        Some("203.0.113.250, 198.51.100.40"),
        "unknown-31@example.invalid",
        "wrong-password",
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "RATE_LIMITED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_trusted_proxy_blacklist_and_network_audit_forensics() {
    let server = start_server("t10-proxy-blacklist", |config| {
        config.trust_proxy = true;
        config.trusted_proxies =
            lizen_server::config::parse_trusted_proxies("127.0.0.1/32").expect("trusted proxies");
    })
    .await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;
    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({
            "name": "T10 Proxy Forensics",
            "slug": "t10-proxy-forensics",
            "auth_mode": "hybrid",
            "heartbeat_mode": "http_heartbeat"
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();

    admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/blacklist",
        Some(json!({
            "target_type": "ip",
            "target_value": "198.51.100.55",
            "reason": "T10 blocked proxy client"
        })),
    )
    .await;

    let blocked = rpc_call_with_xff(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "register",
        json!({
            "username": "blocked-proxy-user",
            "email": "blocked-proxy@example.invalid",
            "password": "BlockedPass!234",
        }),
        lizen_server::unix_secs(),
        "203.0.113.77, 198.51.100.55",
    )
    .await;
    assert!(!blocked.ok);
    assert_eq!(blocked.code.as_deref(), Some("BLACKLISTED"));

    let allowed = rpc_call_with_xff(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "register",
        json!({
            "username": "allowed-proxy-user",
            "email": "allowed-proxy@example.invalid",
            "password": "AllowedPass!234",
        }),
        lizen_server::unix_secs(),
        "203.0.113.78, 198.51.100.56",
    )
    .await;
    assert!(
        allowed.ok,
        "allowed client registration failed: {:?}",
        allowed.message
    );
    let data = allowed.data.expect("register data");
    assert_eq!(data["username"], "allowed-proxy-user");

    let (audit, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        "/api/v1/admin/audit-logs?limit=200",
        None,
    )
    .await;
    let logs = audit["audit_logs"].as_array().expect("audit logs");
    let registered: Vec<&Value> = logs
        .iter()
        .filter(|row| row["event_type"] == "subject.registered")
        .collect();
    assert_eq!(
        registered.len(),
        1,
        "only the allowed registration should audit"
    );
    let row = registered[0];
    assert_eq!(row["ip"], "198.51.100.56");
    let detail_text = row["detail_json"].as_str().expect("detail_json string");
    let detail: Value = serde_json::from_str(detail_text).expect("detail JSON");
    assert_eq!(detail["username"], "allowed-proxy-user");
    assert_eq!(detail["network"]["peer_ip"], "127.0.0.1");
    assert_eq!(detail["network"]["via_trusted_proxy"], true);
    let forwarded_for = detail["network"]["forwarded_for"]
        .as_str()
        .expect("forwarded_for snapshot");
    assert!(forwarded_for.contains("203.0.113.78"));
    assert!(forwarded_for.contains("198.51.100.56"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_admin_login_lockout_resilience_and_trusted_ip_e2e() {
    let server = start_server("t10-admin-lockout", |config| {
        config.trust_proxy = true;
        config.trusted_proxies =
            lizen_server::config::parse_trusted_proxies("127.0.0.1/32").expect("trusted proxies");
    })
    .await;
    let base = server.base.as_str();
    let attacker_ip = "198.51.100.70";
    let trusted_ip = "198.51.100.71";

    // Single attacker IP is cut off at L2 after five failures.
    for _ in 0..5 {
        let (status, _) =
            raw_admin_login(base, Some(attacker_ip), ADMIN_EMAIL, "wrong-password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body) =
        raw_admin_login(base, Some(attacker_ip), ADMIN_EMAIL, "wrong-password").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "RATE_LIMITED");

    // Another IP can still authenticate with the correct password and enroll
    // TOTP, becoming a 2FA-verified trusted login IP.
    let (status, login) =
        raw_admin_login(base, Some(trusted_ip), ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login["status"], "requires_2fa_enrollment");
    let challenge = login["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let secret = login["totp_secret"].as_str().expect("secret").to_owned();
    let totp = TotpService::new();
    let enroll_code = totp
        .generate_code(&secret, lizen_server::unix_secs())
        .expect("enroll code");
    let enroll = client_post_json(
        base,
        "/api/v1/admin/auth/2fa/enroll",
        json!({
            "challenge_token": challenge,
            "totp_secret": secret,
            "code": enroll_code,
        }),
        Some(trusted_ip),
    )
    .await;
    let (status, enrolled) = enroll;
    assert_eq!(status, StatusCode::OK, "enrollment failed: {enrolled}");
    let admin_token = enrolled["session_token"]
        .as_str()
        .expect("session token")
        .to_owned();

    // Distributed failures from five more IPs (25) plus the initial attacker's
    // five reach the 30-failure L3 threshold for admin@example.com.
    for octet in 80..85_u8 {
        let ip = format!("198.51.100.{octet}");
        for _ in 0..5 {
            let (status, _) = raw_admin_login(base, Some(&ip), ADMIN_EMAIL, "wrong-password").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
    let (status, body) =
        raw_admin_login(base, Some("198.51.100.99"), ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "RATE_LIMITED");

    // Verified trusted IP still logs in, including TOTP verification.
    let (status, login) =
        raw_admin_login(base, Some(trusted_ip), ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login["status"], "requires_2fa_verification");
    let challenge = login["challenge_token"]
        .as_str()
        .expect("challenge")
        .to_owned();
    // Use the next TOTP step (accepted within the +/-1 window) so the code
    // consumed during enrollment cannot be replayed here.
    let verify_code = totp
        .generate_code(&secret, lizen_server::unix_secs() + 30)
        .expect("verify code");
    let (status, verified) = client_post_json(
        base,
        "/api/v1/admin/auth/2fa/verify",
        json!({"challenge_token": challenge, "code": verify_code}),
        Some(trusted_ip),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "trusted TOTP verification failed: {verified}"
    );
    assert!(verified["session_token"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));

    // Alert audit exists exactly once, and login_failed rows were written for
    // the 30 failed guesses against the existing administrator.
    let req = Client::new();
    let response = req
        .get(format!("{base}/api/v1/admin/audit-logs?limit=200"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .expect("audit request");
    let (audit, _) = expect_json(response, StatusCode::OK).await;
    let logs = audit["audit_logs"].as_array().expect("audit logs");
    let alerts: Vec<&Value> = logs
        .iter()
        .filter(|row| row["event_type"] == "admin.login_lockout_alert")
        .collect();
    assert_eq!(alerts.len(), 1);
    let alert_detail: Value =
        serde_json::from_str(alerts[0]["detail_json"].as_str().expect("alert detail"))
            .expect("alert JSON");
    assert_eq!(alert_detail["email"], ADMIN_EMAIL);
    assert_eq!(alert_detail["threshold"], 30);
    assert_eq!(alert_detail["window_secs"], 300);
    assert_eq!(
        logs.iter()
            .filter(|row| row["event_type"] == "admin.login_failed")
            .count(),
        30
    );
}

async fn client_post_json(
    base: &str,
    path: &str,
    body: Value,
    xff: Option<&str>,
) -> (StatusCode, Value) {
    let client = Client::new();
    let mut request = client.post(format!("{base}{path}")).json(&body);
    if let Some(value) = xff {
        request = request.header("x-forwarded-for", value);
    }
    let response = request.send().await.expect("post JSON request");
    let status = response.status();
    let text = response.text().await.expect("post JSON body");
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e() {
    let server = start_server("t11-cloudfn", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({"name": "CloudFn App", "slug": "cloudfn-app", "auth_mode": "hybrid"}),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();

    // --- Admin remote vars: public, encrypted client var, server-only secret.
    let (public_upsert, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PUT,
        &format!("/api/v1/admin/apps/{app_id}/vars/PUBLIC_FLAG"),
        Some(json!({
            "value": "public-ok",
            "is_secret": false,
            "require_auth": false,
            "server_only": false,
            "description": "public flag",
        })),
    )
    .await;
    assert_eq!(public_upsert["var"]["value"], "public-ok");
    assert_eq!(public_upsert["var"]["has_value"], true);

    let secret_response = admin_http(
        &client,
        &server.base,
        &token,
        Method::PUT,
        &format!("/api/v1/admin/apps/{app_id}/vars/CLIENT_SECRET"),
        Some(json!({
            "value": "client-secret-plain",
            "is_secret": true,
            "require_auth": true,
            "server_only": false,
        })),
    )
    .await;
    assert_eq!(secret_response.status(), StatusCode::OK);
    let secret_text = secret_response.text().await.expect("secret response text");
    assert!(!secret_text.contains("client-secret-plain"));
    let secret_body: Value = serde_json::from_str(&secret_text).expect("secret JSON");
    assert!(secret_body["var"]["value"].is_null());
    assert_eq!(secret_body["var"]["has_value"], true);

    let server_only_response = admin_http(
        &client,
        &server.base,
        &token,
        Method::PUT,
        &format!("/api/v1/admin/apps/{app_id}/vars/SERVER_ONLY_KEY"),
        Some(json!({
            "value": "server-only-secret",
            "is_secret": true,
            "require_auth": true,
            "server_only": true,
            "description": "server-only env",
        })),
    )
    .await;
    assert_eq!(server_only_response.status(), StatusCode::OK);
    let server_only_text = server_only_response
        .text()
        .await
        .expect("server-only response text");
    assert!(!server_only_text.contains("server-only-secret"));
    let server_only_body: Value = serde_json::from_str(&server_only_text).expect("JSON");
    assert!(server_only_body["var"]["value"].is_null());
    assert_eq!(server_only_body["var"]["has_value"], true);

    // Secret variables must require auth; invalid keys are rejected.
    let bad_secret = admin_http(
        &client,
        &server.base,
        &token,
        Method::PUT,
        &format!("/api/v1/admin/apps/{app_id}/vars/BAD_SECRET"),
        Some(json!({
            "value": "x",
            "is_secret": true,
            "require_auth": false,
        })),
    )
    .await;
    let (bad_body, _) = expect_json(bad_secret, StatusCode::BAD_REQUEST).await;
    assert_eq!(bad_body["error"]["code"], "INVALID_INPUT");
    let bad_key = admin_http(
        &client,
        &server.base,
        &token,
        Method::PUT,
        &format!("/api/v1/admin/apps/{app_id}/vars/1bad-key"),
        Some(json!({"value": "x", "require_auth": false})),
    )
    .await;
    let (bad_key_body, _) = expect_json(bad_key, StatusCode::BAD_REQUEST).await;
    assert_eq!(bad_key_body["error"]["code"], "INVALID_INPUT");

    let vars_response = admin_http(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/vars"),
        None,
    )
    .await;
    assert_eq!(vars_response.status(), StatusCode::OK);
    let vars_text = vars_response.text().await.expect("vars list text");
    assert!(!vars_text.contains("client-secret-plain"));
    assert!(!vars_text.contains("server-only-secret"));
    let vars_body: Value = serde_json::from_str(&vars_text).expect("vars list JSON");
    let listed_vars = vars_body["vars"].as_array().expect("vars array");
    assert_eq!(listed_vars.len(), 3);
    let client_secret = listed_vars
        .iter()
        .find(|row| row["var_key"] == "CLIENT_SECRET")
        .expect("CLIENT_SECRET present");
    assert!(client_secret["value"].is_null());
    assert_eq!(client_secret["has_value"], true);
    assert_eq!(client_secret["is_secret"], true);
    let public_var = listed_vars
        .iter()
        .find(|row| row["var_key"] == "PUBLIC_FLAG")
        .expect("PUBLIC_FLAG present");
    assert_eq!(public_var["value"], "public-ok");

    // --- Admin cloud functions: create, metadata list, update/versioning,
    // revisions, rollback, and online test with dry-run KV isolation.
    let code_v1 = r#"function main(args) {
        const current = lizen.kv.get("count");
        const count = (current === null ? 0 : current) + 1;
        lizen.kv.set("count", count);
        console.log("count", count, lizen.env.SERVER_ONLY_KEY, lizen.ctx.plan_code, lizen.ctx.username);
        return {
            total: (args.a || 0) + (args.b || 0),
            count: count,
            env: lizen.env.SERVER_ONLY_KEY,
            plan: lizen.ctx.plan_code,
            username: lizen.ctx.username,
            isAdminTest: lizen.ctx.is_admin_test
        };
    }"#;
    let (created, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions"),
        Some(json!({
            "name": "compute",
            "description": "calc",
            "code_js": code_v1,
            "memory_limit_mb": 8,
            "timeout_ms": 100,
        })),
    )
    .await;
    let function = created["function"].clone();
    let function_id = function["id"].as_str().expect("function id").to_owned();
    assert_eq!(function["version"], 1);
    assert_eq!(function["code_js"], code_v1);

    let (function_list, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/functions"),
        None,
    )
    .await;
    let functions = function_list["functions"]
        .as_array()
        .expect("functions array");
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0]["name"], "compute");
    assert!(functions[0].get("code_js").is_none());

    let (function_detail, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        None,
    )
    .await;
    assert_eq!(function_detail["function"]["code_js"], code_v1);

    // Invalid definitions fail validation.
    let bad_function = admin_http(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions"),
        Some(json!({"name": "1bad", "code_js": "function main(){}"})),
    )
    .await;
    let (bad_function_body, _) = expect_json(bad_function, StatusCode::BAD_REQUEST).await;
    assert_eq!(bad_function_body["error"]["code"], "INVALID_INPUT");

    let code_v2 = "function main(args) { return { v: 2, total: (args.a || 0) + (args.b || 0) }; }";
    let (updated, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        Some(json!({"code_js": code_v2})),
    )
    .await;
    assert_eq!(updated["function"]["version"], 2);
    assert_eq!(updated["function"]["code_js"], code_v2);

    // Metadata-only change must not bump the version.
    let (disabled, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(disabled["function"]["version"], 2);
    assert_eq!(disabled["function"]["enabled"], false);

    let (revisions, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}/revisions"),
        None,
    )
    .await;
    let revision_rows = revisions["revisions"].as_array().expect("revisions array");
    assert_eq!(
        revision_rows
            .iter()
            .map(|row| row["version"].as_i64().expect("version"))
            .collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert_eq!(revision_rows[1]["code_js"], code_v1);

    let (rolled, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}/rollback"),
        Some(json!({"version": 1})),
    )
    .await;
    assert_eq!(rolled["function"]["version"], 3);
    assert_eq!(rolled["function"]["code_js"], code_v1);
    assert_eq!(rolled["function"]["enabled"], false);

    // Re-enable metadata only (version stays 3).
    let (enabled, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(enabled["function"]["version"], 3);

    // Online admin test defaults to dry_run_kv=true: logs returned, real KV
    // untouched, server-only env and admin_test context visible.
    let (tested, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}/test"),
        Some(json!({"args": {"a": 1, "b": 2}})),
    )
    .await;
    assert_eq!(tested["result"]["total"], 3);
    assert_eq!(tested["result"]["count"], 1);
    assert_eq!(tested["result"]["env"], "server-only-secret");
    assert_eq!(tested["result"]["plan"], "admin_test");
    assert_eq!(tested["result"]["username"], ADMIN_EMAIL);
    assert_eq!(tested["result"]["isAdminTest"], true);
    assert_eq!(tested["kv_ops"], 2);
    assert!(tested["duration_ms"].as_u64().is_some());
    let logs = tested["logs"].as_array().expect("test logs");
    assert!(!logs.is_empty());
    assert!(logs[0]
        .as_str()
        .expect("log line")
        .contains("server-only-secret"));

    let (kv_after_dry_run, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/kv"),
        None,
    )
    .await;
    assert_eq!(kv_after_dry_run["count"], 0);
    assert_eq!(kv_after_dry_run["max_keys"], 500);
    assert!(kv_after_dry_run["entries"]
        .as_array()
        .expect("kv entries")
        .is_empty());

    let (override_test, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}/test"),
        Some(json!({
            "code_override": "function main(args) { return args.x * 2; }",
            "args": {"x": 21},
        })),
    )
    .await;
    assert_eq!(override_test["result"], 42);
    assert_eq!(override_test["kv_ops"], 0);

    // --- Wire v1 get_vars visibility matrix.
    let anonymous = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(
        anonymous.ok,
        "anonymous get_vars failed: {:?}",
        anonymous.message
    );
    let anonymous_data = anonymous.data.expect("anonymous vars data");
    assert_eq!(anonymous_data["authenticated"], false);
    assert_eq!(anonymous_data["vars"]["PUBLIC_FLAG"], "public-ok");
    assert!(anonymous_data["vars"].get("CLIENT_SECRET").is_none());
    assert!(anonymous_data["vars"].get("SERVER_ONLY_KEY").is_none());

    let partial = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": Uuid::now_v7()}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!partial.ok);
    assert_eq!(partial.code.as_deref(), Some("INVALID_INPUT"));

    // Register a real account, grant an entitlement, and login to obtain a
    // live authenticated session with a non-null username.
    let registered = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "register",
        json!({
            "username": "cloud-user",
            "email": "cloud-user@example.invalid",
            "password": "CloudPass!234",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(registered.ok, "register failed: {:?}", registered.message);
    let subject_id = Uuid::parse_str(
        registered.data.expect("register data")["id"]
            .as_str()
            .expect("subject id"),
    )
    .expect("subject uuid");
    let mut entitlement = NewEntitlement::new(
        server.workspace_id,
        app_uuid,
        subject_id,
        "pro",
        EntitlementKind::Duration,
    );
    entitlement.expires_at_ms = Some(lizen_domain::now_ms() + 3_600_000);
    server
        .store
        .create_entitlement(&entitlement)
        .await
        .expect("grant account entitlement");

    let login = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "login",
        json!({
            "username": "cloud-user",
            "password": "CloudPass!234",
            "plan_code": "pro",
            "hwid_factors": factors_with(app_uuid, "cloud-user"),
            "client_version": "1.2.3",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(login.ok, "login failed: {:?}", login.message);
    let login_data = login.data.expect("login data");
    let session_id = login_data["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();
    let session_token = login_data["session_token"]
        .as_str()
        .expect("session token")
        .to_owned();
    let session_uuid = Uuid::parse_str(&session_id).expect("session uuid");

    let authed_vars = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": session_id, "session_token": session_token}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(
        authed_vars.ok,
        "authed get_vars failed: {:?}",
        authed_vars.message
    );
    let authed_data = authed_vars.data.expect("authed vars");
    assert_eq!(authed_data["authenticated"], true);
    assert_eq!(authed_data["vars"]["PUBLIC_FLAG"], "public-ok");
    assert_eq!(authed_data["vars"]["CLIENT_SECRET"], "client-secret-plain");
    assert!(authed_data["vars"].get("SERVER_ONLY_KEY").is_none());

    let filtered_vars = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "keys": ["CLIENT_SECRET", "SERVER_ONLY_KEY"],
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(filtered_vars.ok);
    let filtered_data = filtered_vars.data.expect("filtered vars");
    assert_eq!(
        filtered_data["vars"]
            .as_object()
            .expect("vars object")
            .len(),
        1
    );
    assert_eq!(
        filtered_data["vars"]["CLIENT_SECRET"],
        "client-secret-plain"
    );
    assert!(filtered_data["vars"].get("SERVER_ONLY_KEY").is_none());

    // Wrong/fake credentials must never degrade into anonymous public vars.
    let wrong_token = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": session_id, "session_token": "wrong-token"}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!wrong_token.ok);
    assert_eq!(wrong_token.code.as_deref(), Some("TOKEN_ROTATION_CONFLICT"));
    assert!(wrong_token.data.is_none());

    let fake_session = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": Uuid::now_v7(), "session_token": session_token}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!fake_session.ok);
    assert_eq!(fake_session.code.as_deref(), Some("NOT_FOUND"));

    // --- Wire v1 eval_fn: authenticated execution reads server-only env,
    // ctx plan/username, and persists KV counter; response omits logs.
    let eval_one = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "compute",
            "args": {"a": 4, "b": 5},
            "client_version": "1.2.3",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(eval_one.ok, "eval_fn failed: {:?}", eval_one.message);
    let eval_data = eval_one.data.expect("eval data");
    let result = &eval_data["result"];
    assert_eq!(result["total"], 9);
    assert_eq!(result["count"], 1);
    assert_eq!(result["env"], "server-only-secret");
    assert_eq!(result["plan"], "pro");
    assert_eq!(result["username"], "cloud-user");
    assert_eq!(result["isAdminTest"], false);
    assert!(eval_data["duration_ms"].as_u64().is_some());
    assert!(eval_data.get("logs").is_none());
    assert!(eval_data.get("env").is_none());
    assert_eq!(eval_data.as_object().expect("eval data object").len(), 2);

    let (kv_after_eval, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/kv"),
        None,
    )
    .await;
    assert_eq!(kv_after_eval["count"], 1);
    let entries = kv_after_eval["entries"].as_array().expect("kv entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["kv_key"], "count");
    assert_eq!(entries[0]["kv_value_json"], "1");

    let eval_two = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "compute",
            "args": {"a": 1, "b": 1},
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(eval_two.ok, "second eval_fn failed: {:?}", eval_two.message);
    assert_eq!(
        eval_two.data.expect("second eval data")["result"]["count"],
        2
    );

    // Unauthenticated / bad-token eval_fn calls fail.
    let eval_no_auth = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({"name": "compute"}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!eval_no_auth.ok);
    assert_eq!(eval_no_auth.code.as_deref(), Some("INVALID_INPUT"));

    let eval_bad_token = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": "not-the-token",
            "name": "compute",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!eval_bad_token.ok);
    assert_eq!(
        eval_bad_token.code.as_deref(),
        Some("TOKEN_ROTATION_CONFLICT")
    );

    let eval_missing_fn = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "does_not_exist",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!eval_missing_fn.ok);
    assert_eq!(eval_missing_fn.code.as_deref(), Some("NOT_FOUND"));

    // Disabled function returns CLOUDFN_DISABLED.
    admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        Some(json!({"enabled": false})),
    )
    .await;
    let eval_disabled = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "compute",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!eval_disabled.ok);
    assert_eq!(eval_disabled.code.as_deref(), Some("CLOUDFN_DISABLED"));
    admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        Some(json!({"enabled": true})),
    )
    .await;

    // Kicked session is rejected for both get_vars and eval_fn.
    admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/sessions/{session_uuid}/kick"),
        None,
    )
    .await;
    let kicked_vars = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": session_id, "session_token": session_token}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!kicked_vars.ok);
    assert_eq!(kicked_vars.code.as_deref(), Some("TOKEN_ROTATION_CONFLICT"));
    let kicked_eval = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "compute",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!kicked_eval.ok);

    // Fresh login, then expire the session row: both ops reject without
    // degrading to anonymous variables.
    let relogin = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "login",
        json!({
            "username": "cloud-user",
            "password": "CloudPass!234",
            "plan_code": "pro",
            "hwid_factors": factors_with(app_uuid, "cloud-user"),
            "client_version": "1.2.3",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(relogin.ok, "relogin failed: {:?}", relogin.message);
    let relogin_data = relogin.data.expect("relogin data");
    let session_two = relogin_data["session_id"]
        .as_str()
        .expect("session two id")
        .to_owned();
    let token_two = relogin_data["session_token"]
        .as_str()
        .expect("session two token")
        .to_owned();
    let session_two_uuid = Uuid::parse_str(&session_two).expect("session two uuid");
    let ok_vars = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": session_two, "session_token": token_two}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(ok_vars.ok);

    server
        .store
        .database()
        .execute_unprepared(&format!(
            "UPDATE active_sessions SET expires_at_ms = 1 WHERE id = '{session_two_uuid}'"
        ))
        .await
        .expect("expire session row");
    let expired_vars = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({"session_id": session_two, "session_token": token_two}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!expired_vars.ok);
    assert_eq!(
        expired_vars.code.as_deref(),
        Some("TOKEN_ROTATION_CONFLICT")
    );
    let expired_eval = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_two,
            "session_token": token_two,
            "name": "compute",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!expired_eval.ok);

    // --- Audit trail: lifecycle events present and no secret values leaked.
    let (audit, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/audit-logs?app_id={app_id}&limit=200"),
        None,
    )
    .await;
    let audit_text = serde_json::to_string(&audit["audit_logs"]).expect("audit text");
    assert!(!audit_text.contains("client-secret-plain"));
    assert!(!audit_text.contains("server-only-secret"));
    for event in [
        "remote_var.upserted",
        "cloud_function.created",
        "cloud_function.updated",
        "cloud_function.rolled_back",
        "cloud_function.tested",
    ] {
        assert!(
            audit_text.contains(event),
            "audit trail missing event {event}"
        );
    }

    // --- Admin KV delete + var delete + function delete endpoints.
    let deleted_kv = admin_ok(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("/api/v1/admin/apps/{app_id}/kv/count"),
        None,
    )
    .await;
    assert_eq!(deleted_kv.0["deleted"], true);
    let (kv_empty, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/kv"),
        None,
    )
    .await;
    assert_eq!(kv_empty["count"], 0);

    let deleted_var = admin_ok(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("/api/v1/admin/apps/{app_id}/vars/PUBLIC_FLAG"),
        None,
    )
    .await;
    assert_eq!(deleted_var.0["deleted"], true);

    let deleted_fn = admin_ok(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        None,
    )
    .await;
    assert_eq!(deleted_fn.0["deleted"], true);
    let missing_fn = admin_http(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/functions/{function_id}"),
        None,
    )
    .await;
    expect_json(missing_fn, StatusCode::NOT_FOUND).await;

    // --- IP blacklist is enforced before get_vars visibility decisions.
    admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        "/api/v1/admin/blacklist",
        Some(json!({
            "app_id": app_id,
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "reason": "cloudfn e2e blacklist",
        })),
    )
    .await;
    let blocked = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "get_vars",
        json!({}),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!blocked.ok);
    assert_eq!(blocked.code.as_deref(), Some("BLACKLISTED"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_t11_eval_fn_session_rate_limit_returns_rate_limited() {
    let server = start_server("t11-ratelimit", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;

    let app = create_app(
        &client,
        &server.base,
        &token,
        json!({"name": "Rate Limit App", "slug": "rate-limit-app"}),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("app uuid");
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();
    let keys = mint_keys(
        &client,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "RL",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3_600,
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();
    let activation = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "rate-limit"),
            "client_version": "1.0.0",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let activation_data = activation.data.expect("activation data");
    let session_id = activation_data["session_id"].as_str().expect("session id");
    let session_token = activation_data["session_token"]
        .as_str()
        .expect("session token");

    admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/functions"),
        Some(json!({
            "name": "noop",
            "code_js": "function main() { return 1; }",
        })),
    )
    .await;

    for attempt in 0..60 {
        let response = rpc_call(
            &client,
            &server.base,
            app_uuid,
            &kex_pub,
            &sign_pub,
            "eval_fn",
            json!({
                "session_id": session_id,
                "session_token": session_token,
                "name": "noop",
            }),
            lizen_server::unix_secs(),
        )
        .await;
        assert!(
            response.ok,
            "eval_fn #{attempt} failed: {:?}",
            response.message
        );
    }
    let limited = rpc_call(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "eval_fn",
        json!({
            "session_id": session_id,
            "session_token": session_token,
            "name": "noop",
        }),
        lizen_server::unix_secs(),
    )
    .await;
    assert!(!limited.ok);
    assert_eq!(limited.code.as_deref(), Some("RATE_LIMITED"));
}
