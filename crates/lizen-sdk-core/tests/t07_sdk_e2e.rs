//! T07 end-to-end tests against a real `lizen-server` TCP listener,
//! SQLite-backed `SeaOrmStore`, and `InMemoryStateStore`.

#![allow(unsafe_code)]
#![allow(dead_code)]
#![allow(clippy::borrow_as_ptr)]
#![allow(clippy::wildcard_imports)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::cast_possible_truncation)]

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use lizen_domain::{BootstrapAdminInput, PasswordHasher, StateStore, TotpService};
use lizen_proto::{build_hwid_factors, HwidFactors, MasterKey, MasterKeyRing};
use lizen_sdk_core::ffi::{
    lizen_activate_key, lizen_client_create, lizen_client_free, lizen_collect_hwid_json,
    lizen_consume_usage, lizen_heartbeat, lizen_logout, lizen_protocol_version, lizen_sdk_version,
    lizen_string_free, lizen_verify_offline_lease, lizen_ws_connect, lizen_ws_disconnect,
    LizenClient, LizenStatus,
};
use lizen_sdk_core::{LizenClient as RustClient, SdkConfig};
use lizen_server::config::{ServerConfig, ServerMode};
use lizen_server::{build_router, AppState};
use lizen_storage::{InMemoryStateStore, SeaOrmStore};
use reqwest::{Client as HttpClient, Method};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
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
            "lizen-t07-{name}-{}-{}.sqlite",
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

struct TestServer {
    _db: TempDb,
    _store: Arc<SeaOrmStore>,
    _state_store: Arc<InMemoryStateStore>,
    _app_state: Arc<AppState>,
    base: String,
    handle: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_server(name: &str) -> TestServer {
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
    let config = ServerConfig {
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
    app_state
        .admin_auth()
        .bootstrap_admin(&BootstrapAdminInput::new(ADMIN_EMAIL, ADMIN_PASSWORD))
        .await
        .expect("bootstrap admin");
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
        _store: store,
        _state_store: state_store,
        _app_state: app_state,
        base: format!("http://{addr}"),
        handle,
    }
}

fn http_client() -> HttpClient {
    HttpClient::builder()
        .cookie_store(true)
        .build()
        .expect("http client")
}

async fn expect_json(response: reqwest::Response, expected: StatusCode) -> Value {
    let status = response.status();
    let text = response.text().await.expect("response text");
    assert_eq!(status, expected, "unexpected status; body={text}");
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid JSON: {error}: {text}"))
}

async fn admin_http(
    client: &HttpClient,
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
    client: &HttpClient,
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Value {
    let response = admin_http(client, base, token, method, path, body).await;
    expect_json(response, StatusCode::OK).await
}

async fn login_and_enroll(client: &HttpClient, base: &str) -> String {
    let response = client
        .post(format!("{base}/api/v1/admin/auth/login"))
        .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
        .send()
        .await
        .expect("login request");
    let body = expect_json(response, StatusCode::OK).await;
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
    let body = expect_json(response, StatusCode::OK).await;
    body["session_token"]
        .as_str()
        .expect("session token")
        .to_owned()
}

async fn create_app(client: &HttpClient, base: &str, token: &str, body: Value) -> Value {
    admin_ok(
        client,
        base,
        token,
        Method::POST,
        "/api/v1/admin/apps",
        Some(body),
    )
    .await["app"]
        .clone()
}

async fn mint_keys(
    client: &HttpClient,
    base: &str,
    token: &str,
    app_id: &str,
    body: Value,
) -> Value {
    admin_ok(
        client,
        base,
        token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/keys/batch"),
        Some(body),
    )
    .await
}

fn factors_with(app_id: Uuid, suffix: &str) -> HwidFactors {
    let board = format!("T07-BOARD-{suffix}");
    let disk = format!("T07-DISK-{suffix}");
    let os = format!("T07-OS-{suffix}");
    let cpu = format!("T07-CPU-{suffix}");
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

fn config_for(app: &Value, base: &str, custom: BTreeMap<String, String>) -> SdkConfig {
    SdkConfig {
        base_url: base.to_owned(),
        app_id: Uuid::parse_str(app["id"].as_str().expect("app id")).expect("app uuid"),
        sign_pub_key: app["sign_pub_key"].as_str().expect("sign pub").to_owned(),
        kex_pub_key: app["kex_pub_key"].as_str().expect("kex pub").to_owned(),
        client_version: lizen_sdk_core::DEFAULT_CLIENT_VERSION.to_owned(),
        spki_pins: Vec::new(),
        timeout_ms: 5_000,
        device_label: Some("t07-e2e".to_owned()),
        custom_hwid_factors: custom,
    }
}

fn config_json_for(app: &Value, base: &str, custom: BTreeMap<String, String>) -> String {
    let config = config_for(app, base, custom);
    json!({
        "base_url": config.base_url,
        "app_id": config.app_id,
        "sign_pub_key": config.sign_pub_key,
        "kex_pub_key": config.kex_pub_key,
        "client_version": config.client_version,
        "spki_pins": config.spki_pins,
        "timeout_ms": config.timeout_ms,
        "device_label": config.device_label,
        "custom_hwid_factors": config.custom_hwid_factors,
    })
    .to_string()
}

fn take_string(pointer: *mut c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    // SAFETY: SDK output strings are NUL-terminated allocations released once.
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .expect("utf8 output")
        .to_owned();
    lizen_string_free(pointer);
    text
}

fn take_success_json(status: i32, out_json: *mut c_char, out_err: *mut c_char) -> Value {
    let error = take_string(out_err);
    assert_eq!(status, LizenStatus::LIZEN_OK as i32, "FFI error: {error}");
    assert!(error.is_empty());
    let text = take_string(out_json);
    serde_json::from_str(&text).expect("success JSON")
}

fn take_error_json(status: i32, out_json: *mut c_char, out_err: *mut c_char) -> Value {
    let json_text = take_string(out_json);
    assert!(
        json_text.is_empty(),
        "error call returned JSON: {json_text}"
    );
    let error = take_string(out_err);
    assert!(!error.is_empty(), "error call must return error JSON");
    assert_ne!(status, 0);
    serde_json::from_str(&error).expect("error JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_activate_heartbeat_consume_logout_e2e() {
    let server = start_server("lifecycle").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK Lifecycle",
            "slug": "sdk-lifecycle",
            "auth_mode": "license_key",
            "heartbeat_mode": "http_heartbeat",
            "hwid_match_mode": "strict",
            "offline_lease_max_sec": 3600,
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "T7",
            "quantity": 1,
            "kind": "usage_count",
            "grant_uses": 10,
            "plan_code": "quota",
            "max_devices": 1,
            "max_concurrent": 1,
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let client = RustClient::new(&config_for(&app, &server.base, BTreeMap::new()))
        .expect("client")
        .with_hwid_factors(factors_with(app_uuid, "lifecycle"));
    let activation = client
        .activate_key(&license_key, false, false)
        .expect("activate");
    assert_eq!(activation["rotation_seq"], 0);
    assert!(client.has_session());
    assert_eq!(client.rotation_seq(), 0);
    assert!(client.session_id().is_some());

    let first = client.heartbeat().expect("heartbeat one");
    assert_eq!(first["rotation_seq"], 1);
    assert_eq!(client.rotation_seq(), 1);
    let second = client.heartbeat().expect("heartbeat two");
    assert_eq!(second["rotation_seq"], 2);
    assert_eq!(client.rotation_seq(), 2);
    assert!(second["session_token"].is_string());

    let consumed = client
        .consume_usage(2, Some("t07-sdk-consume-1"))
        .expect("consume");
    assert_eq!(consumed["remaining_uses"], 8);

    let logout = client.logout().expect("logout");
    assert_eq!(logout["logged_out"], true);
    assert!(!client.has_session());
    assert!(matches!(
        client.heartbeat(),
        Err(lizen_sdk_core::SdkError::NoSession)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_auto_clock_skew_recovery() {
    let server = start_server("clock").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK Clock",
            "slug": "sdk-clock",
            "auth_mode": "license_key",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "CK",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3600,
            "plan_code": "clock",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let client = RustClient::new(&config_for(&app, &server.base, BTreeMap::new()))
        .expect("client")
        .with_hwid_factors(factors_with(app_uuid, "clock"));
    client.set_clock_offset_secs(-180);
    let activation = client
        .activate_key(&license_key, false, false)
        .expect("clock recovery activation");
    assert_eq!(activation["rotation_seq"], 0);
    assert!(
        client.clock_offset_secs().abs() <= 2,
        "clock offset was not corrected: {}",
        client.clock_offset_secs()
    );
    assert!(client.has_session());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_account_register_recharge_and_login_e2e() {
    let server = start_server("account").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK Account",
            "slug": "sdk-account",
            "auth_mode": "hybrid",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "AC",
            "quantity": 2,
            "kind": "duration",
            "grant_duration_sec": 3600,
            "plan_code": "pro",
            "max_devices": 1,
            "max_concurrent": 1,
        }),
    )
    .await;
    let plaintext: Vec<String> = keys["plaintext_keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|value| value.as_str().expect("key").to_owned())
        .collect();
    assert_eq!(plaintext.len(), 2);

    let client = RustClient::new(&config_for(&app, &server.base, BTreeMap::new()))
        .expect("client")
        .with_hwid_factors(factors_with(app_uuid, "account"));
    let username = "t07-sdk-user";
    let password = "CorrectPass!123";
    let registered = client
        .register_account(username, Some("t07-sdk@example.com"), password)
        .expect("register");
    let subject_id =
        Uuid::parse_str(registered["id"].as_str().expect("subject id")).expect("subject uuid");
    assert_eq!(registered["username"], username);

    let first_recharge = client
        .recharge_key(Some(subject_id), &plaintext[0], Some(password))
        .expect("password recharge");
    assert_eq!(first_recharge["subject"]["id"], subject_id.to_string());
    assert!(!client.has_session());

    let login = client
        .login_account(username, password, Some("pro"), false, false)
        .expect("login after recharge");
    assert_eq!(login["rotation_seq"], 0);
    assert!(client.has_session());

    let session_recharge = client
        .recharge_key(None, &plaintext[1], None)
        .expect("session recharge");
    assert_eq!(session_recharge["subject"]["id"], subject_id.to_string());

    let logout = client.logout().expect("logout");
    assert_eq!(logout["logged_out"], true);
    assert!(!client.has_session());
}

struct CCallbackSink {
    sender: SyncSender<String>,
}

extern "C" fn capture_push_event(event_json: *const c_char, user_data: *mut c_void) {
    if event_json.is_null() || user_data.is_null() {
        return;
    }
    // SAFETY: event_json is a NUL-terminated string valid for this callback.
    let text = unsafe { CStr::from_ptr(event_json) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: user_data points to CCallbackSink kept alive until ws_disconnect.
    let sink = unsafe { &*user_data.cast::<CCallbackSink>() };
    let _ = sink.sender.try_send(text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_websocket_signed_kick_callback_e2e() {
    let server = start_server("ws").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK WS",
            "slug": "sdk-ws",
            "auth_mode": "license_key",
            "heartbeat_mode": "websocket",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "WS",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3600,
            "plan_code": "ws",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();
    let config =
        CString::new(config_json_for(&app, &server.base, BTreeMap::new())).expect("config cstring");
    let key = CString::new(license_key).expect("key cstring");
    let mut client: *mut LizenClient = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let status = lizen_client_create(config.as_ptr(), &mut client, &mut err);
    let _ = take_string(err);
    assert_eq!(status, 0);
    assert!(!client.is_null());

    let mut activation_json = ptr::null_mut();
    let mut activation_err = ptr::null_mut();
    let status = lizen_activate_key(
        client,
        key.as_ptr(),
        false,
        false,
        &mut activation_json,
        &mut activation_err,
    );
    let activation = take_success_json(status, activation_json, activation_err);
    let session_id = activation["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();

    let (tx, rx) = mpsc::sync_channel(8);
    let sink_ptr = Box::into_raw(Box::new(CCallbackSink { sender: tx }));
    let mut ws_err: *mut c_char = ptr::null_mut();
    // SAFETY: sink_ptr originates from Box::into_raw and stays valid until
    // lizen_ws_disconnect before we reclaim it below.
    let status = lizen_ws_connect(
        client,
        Some(capture_push_event),
        sink_ptr.cast::<c_void>(),
        &mut ws_err,
    );
    let ws_error = take_string(ws_err);
    assert_eq!(status, 0, "ws connect failed: {ws_error}");

    let kick_started = Instant::now();
    let response = admin_http(
        &http,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/sessions/{session_id}/kick"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let event_text = rx
        .recv_timeout(Duration::from_millis(500))
        .expect("C callback did not fire within 500ms");
    assert!(
        kick_started.elapsed() < Duration::from_millis(500),
        "kick callback exceeded 500ms: {:?}",
        kick_started.elapsed()
    );
    let event: Value = serde_json::from_str(&event_text).expect("event JSON");
    assert_eq!(event["type"], "push");
    assert_eq!(event["command"], "kick");
    assert_eq!(event["app_id"], app_id);
    assert_eq!(event["session_id"], session_id);

    let mut hb_json = ptr::null_mut();
    let mut hb_err = ptr::null_mut();
    let status = lizen_heartbeat(client, &mut hb_json, &mut hb_err);
    let error = take_error_json(status, hb_json, hb_err);
    assert_eq!(status, LizenStatus::LIZEN_ERR_NO_SESSION as i32);
    assert_eq!(error["code"], "NO_SESSION");

    assert_eq!(lizen_ws_disconnect(client), 0);
    // SAFETY: The callback thread has been joined and sink_ptr was allocated
    // by Box::into_raw above, so ownership can be reclaimed exactly once.
    drop(unsafe { Box::from_raw(sink_ptr) });
    lizen_client_free(client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_offline_lease_verify_and_rollback_detection() {
    let server = start_server("lease").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK Lease",
            "slug": "sdk-lease",
            "auth_mode": "license_key",
            "hwid_match_mode": "strict",
            "offline_lease_max_sec": 3600,
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "LS",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 7200,
            "plan_code": "lease",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();
    let key = CString::new(license_key).expect("key cstring");

    let mut custom_a = BTreeMap::new();
    custom_a.insert("device".to_owned(), "device-alpha".to_owned());
    let config_a = CString::new(config_json_for(&app, &server.base, custom_a)).expect("config");
    let mut client_a: *mut LizenClient = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let status = lizen_client_create(config_a.as_ptr(), &mut client_a, &mut err);
    let _ = take_string(err);
    assert_eq!(status, 0);
    assert!(!client_a.is_null());

    let mut activation_json = ptr::null_mut();
    let mut activation_err = ptr::null_mut();
    let status = lizen_activate_key(
        client_a,
        key.as_ptr(),
        false,
        true,
        &mut activation_json,
        &mut activation_err,
    );
    let activation = take_success_json(status, activation_json, activation_err);
    let lease = activation["offline_lease"]
        .as_str()
        .expect("activation must issue offline lease")
        .to_owned();

    let mut verify_json = ptr::null_mut();
    let mut verify_err = ptr::null_mut();
    let status = lizen_verify_offline_lease(
        client_a,
        CString::new(lease.clone()).expect("lease cstring").as_ptr(),
        0,
        60,
        &mut verify_json,
        &mut verify_err,
    );
    let verified = take_success_json(status, verify_json, verify_err);
    assert_eq!(verified["payload"]["app_id"], app_uuid.to_string());
    assert_eq!(verified["payload"]["entitlement_kind"], "duration");
    assert_eq!(verified["hwid_match"]["matched"], true);

    let high_water = lizen_server::unix_secs() + 600;
    let mut rollback_json = ptr::null_mut();
    let mut rollback_err = ptr::null_mut();
    let status = lizen_verify_offline_lease(
        client_a,
        CString::new(lease.clone()).expect("lease cstring").as_ptr(),
        high_water,
        60,
        &mut rollback_json,
        &mut rollback_err,
    );
    let rollback = take_error_json(status, rollback_json, rollback_err);
    assert_eq!(status, LizenStatus::LIZEN_ERR_CLOCK_ROLLBACK as i32);
    assert_eq!(rollback["code"], "CLOCK_ROLLBACK");

    let mut custom_b = BTreeMap::new();
    custom_b.insert("device".to_owned(), "device-beta".to_owned());
    let config_b = CString::new(config_json_for(&app, &server.base, custom_b)).expect("config");
    let mut client_b: *mut LizenClient = ptr::null_mut();
    let mut err_b: *mut c_char = ptr::null_mut();
    let status = lizen_client_create(config_b.as_ptr(), &mut client_b, &mut err_b);
    let _ = take_string(err_b);
    assert_eq!(status, 0);
    assert!(!client_b.is_null());

    let mut mismatch_json = ptr::null_mut();
    let mut mismatch_err = ptr::null_mut();
    let status = lizen_verify_offline_lease(
        client_b,
        CString::new(lease).expect("lease cstring").as_ptr(),
        0,
        60,
        &mut mismatch_json,
        &mut mismatch_err,
    );
    let mismatch = take_error_json(status, mismatch_json, mismatch_err);
    assert_eq!(status, LizenStatus::LIZEN_ERR_HWID_MISMATCH as i32);
    assert_eq!(mismatch["code"], "HWID_MISMATCH");

    lizen_client_free(client_a);
    lizen_client_free(client_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_c_abi_full_lifecycle_and_header_compile() {
    assert_eq!(lizen_protocol_version(), 1);
    // SAFETY: Static SDK version is a valid NUL-terminated string.
    let version = unsafe { CStr::from_ptr(lizen_sdk_version()) }
        .to_str()
        .expect("version");
    assert!(version.starts_with("lizen-sdk-core/"));

    let header_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("include")
        .join("lizen_core.h");
    let header_compile = Command::new("cc")
        .args(["-fsyntax-only", "-std=c11", "-Wall", "-Wextra", "-Werror"])
        .arg(&header_path)
        .output()
        .expect("run cc");
    assert!(
        header_compile.status.success(),
        "header compile failed: {}",
        String::from_utf8_lossy(&header_compile.stderr)
    );
    let c99_compile = Command::new("cc")
        .args(["-fsyntax-only", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&header_path)
        .output()
        .expect("run cc c99");
    assert!(
        c99_compile.status.success(),
        "C99 header compile failed: {}",
        String::from_utf8_lossy(&c99_compile.stderr)
    );
    if Command::new("c++").arg("--version").output().is_ok() {
        let cxx_compile = Command::new("c++")
            .args([
                "-x",
                "c++",
                "-fsyntax-only",
                "-std=c++11",
                "-Wall",
                "-Wextra",
                "-Werror",
            ])
            .arg(&header_path)
            .output()
            .expect("run c++11");
        assert!(
            cxx_compile.status.success(),
            "C++11 header compile failed: {}",
            String::from_utf8_lossy(&cxx_compile.stderr)
        );
    }

    let server = start_server("cabi").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK C ABI",
            "slug": "sdk-c-abi",
            "auth_mode": "license_key",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "CA",
            "quantity": 1,
            "kind": "usage_count",
            "grant_uses": 5,
            "plan_code": "cabi",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let mut custom = BTreeMap::new();
    custom.insert("device".to_owned(), "c-abi-device".to_owned());
    let config = CString::new(config_json_for(&app, &server.base, custom)).expect("config");
    let key = CString::new(license_key).expect("key");

    let mut client: *mut LizenClient = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let status = lizen_client_create(config.as_ptr(), &mut client, &mut err);
    let _ = take_string(err);
    assert_eq!(status, 0);
    assert!(!client.is_null());

    let mut hwid_json = ptr::null_mut();
    let mut hwid_err = ptr::null_mut();
    let status = lizen_collect_hwid_json(client, &mut hwid_json, &mut hwid_err);
    let hwid = take_success_json(status, hwid_json, hwid_err);
    assert!(hwid.as_object().is_some_and(|factors| !factors.is_empty()));

    let mut activation_json = ptr::null_mut();
    let mut activation_err = ptr::null_mut();
    let status = lizen_activate_key(
        client,
        key.as_ptr(),
        false,
        false,
        &mut activation_json,
        &mut activation_err,
    );
    let activation = take_success_json(status, activation_json, activation_err);
    assert_eq!(activation["rotation_seq"], 0);

    let mut heartbeat_json = ptr::null_mut();
    let mut heartbeat_err = ptr::null_mut();
    let status = lizen_heartbeat(client, &mut heartbeat_json, &mut heartbeat_err);
    let heartbeat = take_success_json(status, heartbeat_json, heartbeat_err);
    assert_eq!(heartbeat["rotation_seq"], 1);

    let mut logout_json = ptr::null_mut();
    let mut logout_err = ptr::null_mut();
    let status = lizen_logout(client, &mut logout_json, &mut logout_err);
    let logout = take_success_json(status, logout_json, logout_err);
    assert_eq!(logout["logged_out"], true);

    let mut consume_json = ptr::null_mut();
    let mut consume_err = ptr::null_mut();
    let status = lizen_consume_usage(client, 1, ptr::null(), &mut consume_json, &mut consume_err);
    let consume = take_error_json(status, consume_json, consume_err);
    assert_eq!(status, LizenStatus::LIZEN_ERR_NO_SESSION as i32);
    assert_eq!(consume["code"], "NO_SESSION");

    lizen_client_free(client);
    assert_eq!(lizen_ws_disconnect(ptr::null_mut()), -1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_websocket_concurrent_connect_lifecycle() {
    let server = start_server("ws-concurrent").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK WS Concurrent",
            "slug": "sdk-ws-concurrent",
            "auth_mode": "license_key",
            "heartbeat_mode": "websocket",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "WC",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3600,
            "plan_code": "ws-concurrent",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let client = Arc::new(
        RustClient::new(&config_for(&app, &server.base, BTreeMap::new()))
            .expect("client")
            .with_hwid_factors(factors_with(app_uuid, "ws-concurrent")),
    );
    let activation = client
        .activate_key(&license_key, false, false)
        .expect("activate");
    let session_id = activation["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();

    let (tx, rx) = mpsc::sync_channel::<String>(16);
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let client = Arc::clone(&client);
        let sender = tx.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            client.ws_connect(move |event| {
                let _ = sender.try_send(event.to_owned());
            })
        }));
    }
    barrier.wait();
    for handle in handles {
        handle
            .join()
            .expect("ws_connect thread")
            .expect("ws_connect result");
    }
    assert!(
        rx.try_recv().is_err(),
        "no callback expected before server push"
    );

    let response = admin_http(
        &http,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/sessions/{session_id}/kick"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let event_text = rx
        .recv_timeout(Duration::from_millis(500))
        .expect("active connection callback missing");
    let event: Value = serde_json::from_str(&event_text).expect("event JSON");
    assert_eq!(event["command"], "kick");
    assert_eq!(event["session_id"], session_id);
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "stale superseded WebSocket connection must not deliver duplicate callbacks"
    );
    assert!(!client.has_session());
    client.ws_disconnect().expect("ws_disconnect");
    drop(tx);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sdk_ws_disconnect_waits_for_callback_completion_e2e() {
    let server = start_server("ws-callback-wait").await;
    let http = http_client();
    let token = login_and_enroll(&http, &server.base).await;
    let app = create_app(
        &http,
        &server.base,
        &token,
        json!({
            "name": "SDK WS Callback Wait",
            "slug": "sdk-ws-callback-wait",
            "auth_mode": "license_key",
            "heartbeat_mode": "websocket",
            "hwid_match_mode": "strict",
        }),
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();
    let app_uuid = Uuid::parse_str(&app_id).expect("uuid");
    let keys = mint_keys(
        &http,
        &server.base,
        &token,
        &app_id,
        json!({
            "prefix": "CW",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 3600,
            "plan_code": "ws-callback-wait",
        }),
    )
    .await;
    let license_key = keys["plaintext_keys"][0].as_str().expect("key").to_owned();

    let client = RustClient::new(&config_for(&app, &server.base, BTreeMap::new()))
        .expect("client")
        .with_hwid_factors(factors_with(app_uuid, "ws-callback-wait"));
    let activation = client
        .activate_key(&license_key, false, false)
        .expect("activate");
    let session_id = activation["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();

    let callback_entered = Arc::new(Barrier::new(2));
    let callback_finished = Arc::new(AtomicBool::new(false));
    let (finished_tx, finished_rx) = mpsc::sync_channel::<()>(1);
    let entered_in_callback = Arc::clone(&callback_entered);
    let finished_in_callback = Arc::clone(&callback_finished);
    client
        .ws_connect(move |_event| {
            entered_in_callback.wait();
            std::thread::sleep(Duration::from_millis(300));
            finished_in_callback.store(true, Ordering::SeqCst);
            let _ = finished_tx.try_send(());
        })
        .expect("ws_connect");

    let response = admin_http(
        &http,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/sessions/{session_id}/kick"),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    callback_entered.wait();
    let started = Instant::now();
    client.ws_disconnect().expect("ws_disconnect");
    let elapsed = started.elapsed();
    assert!(
        callback_finished.load(Ordering::SeqCst),
        "ws_disconnect returned before the callback completed"
    );
    assert!(
        elapsed >= Duration::from_millis(250),
        "external ws_disconnect returned before the callback finished: {elapsed:?}"
    );
    assert!(finished_rx.try_recv().is_ok());
    assert!(!client.has_session());
}
