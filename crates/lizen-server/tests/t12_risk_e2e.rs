//! T12 end-to-end tests: Admin REST risk rules/events, offline `.mmdb` `GeoIP`,
//! `lizen doctor --geoip-db`, Wire v1 risk blocking, and audit/session region
//! enrichment.

#![allow(clippy::wildcard_imports)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use lizen_domain::*;
use lizen_proto::{
    build_hwid_factors, seal_json_request, AppKexPublicKey, AppSignPublicKey, MasterKey,
    MasterKeyRing, ResponseEnvelope, RpcRequest, RpcResponse,
};
use lizen_server::config::{format_master_key, ServerConfig, ServerMode};
use lizen_server::{build_router, AppState};
use lizen_storage::{InMemoryStateStore, SeaOrmStore};
use reqwest::{Client, Method};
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
            "lizen-t12-{name}-{}-{}.sqlite",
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
            "lizen-t12-dir-{name}-{}-{}",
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
    app_state: Arc<AppState>,
    addr: SocketAddr,
    base: String,
    handle: JoinHandle<()>,
    workspace_id: Uuid,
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
        app_state,
        addr,
        base: format!("http://{addr}"),
        handle,
        workspace_id,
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

async fn admin_status(
    client: &Client,
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
    expected: StatusCode,
) -> Value {
    let response = admin_http(client, base, token, method, path, body).await;
    let (body, _) = expect_json(response, expected).await;
    body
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

async fn create_app(
    client: &Client,
    base: &str,
    token: &str,
    name: &str,
    slug: &str,
    heartbeat_interval_sec: Option<i32>,
) -> Value {
    let mut body = json!({"name": name, "slug": slug});
    if let Some(interval) = heartbeat_interval_sec {
        body["heartbeat_interval_sec"] = json!(interval);
    }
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

async fn rpc_call_xff(
    client: &Client,
    base: &str,
    app_id: Uuid,
    kex_pub: &str,
    sign_pub: &str,
    op: &str,
    payload: Value,
    ts: i64,
    xff: Option<&str>,
) -> RpcResponse<Value> {
    let request = RpcRequest {
        op: op.to_owned(),
        sdk_version: "t12-test/0.1.0".to_owned(),
        payload,
    };
    let kex = AppKexPublicKey::from_base64url(kex_pub).expect("kex pub");
    let sign = AppSignPublicKey::from_base64url(sign_pub).expect("sign pub");
    let (envelope, session) =
        seal_json_request(app_id, &kex, sign, ts, &request).expect("seal request");
    let mut builder = client.post(format!("{base}/v1/rpc")).json(&envelope);
    if let Some(ip) = xff {
        builder = builder.header("x-forwarded-for", ip);
    }
    let response = builder.send().await.expect("rpc request");
    assert_eq!(response.status(), StatusCode::OK);
    let response_envelope: ResponseEnvelope = response.json().await.expect("response envelope");
    session
        .open_json_response::<RpcResponse<Value>>(&response_envelope)
        .expect("open response")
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
        .env_remove("LIZEN_GEOIP_DB")
        .output()
        .expect("run lizen CLI")
}

// ---------------------------------------------------------------------------
// Minimal compliant MaxMind DB v2.0 builder (pure Rust, no real `.mmdb` file)
// ---------------------------------------------------------------------------

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

fn mmdb_control(out: &mut Vec<u8>, type_num: u8, size: usize) {
    let size = u8::try_from(size).expect("small size");
    if type_num >= 8 {
        out.push(size);
        out.push(type_num - 7);
    } else {
        out.push((type_num << 5) | size);
    }
}

fn mmdb_string(out: &mut Vec<u8>, value: &str) {
    mmdb_control(out, 2, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn mmdb_double(out: &mut Vec<u8>, value: f64) {
    mmdb_control(out, 3, 8);
    out.extend_from_slice(&value.to_be_bytes());
}

fn mmdb_u16(out: &mut Vec<u8>, value: u16) {
    mmdb_control(out, 5, 2);
    out.extend_from_slice(&value.to_be_bytes());
}

fn mmdb_u32(out: &mut Vec<u8>, value: u32) {
    mmdb_control(out, 6, 4);
    out.extend_from_slice(&value.to_be_bytes());
}

fn mmdb_u64(out: &mut Vec<u8>, value: u64) {
    mmdb_control(out, 9, 8);
    out.extend_from_slice(&value.to_be_bytes());
}

fn mmdb_map(out: &mut Vec<u8>, entries: &[(&str, Vec<u8>)]) {
    mmdb_control(out, 7, entries.len());
    for (key, value) in entries {
        mmdb_string(out, key);
        out.extend_from_slice(value);
    }
}

fn mmdb_string_value(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    mmdb_string(&mut out, value);
    out
}

fn mmdb_map_value(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    mmdb_map(&mut out, entries);
    out
}

fn push_u24(out: &mut Vec<u8>, value: u32) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

fn city_record(country: &str, city: &str, latitude: f64, longitude: f64) -> Vec<u8> {
    let mut location = Vec::new();
    let mut lat = Vec::new();
    mmdb_double(&mut lat, latitude);
    let mut lon = Vec::new();
    mmdb_double(&mut lon, longitude);
    mmdb_map(&mut location, &[("latitude", lat), ("longitude", lon)]);
    mmdb_map_value(&[
        (
            "country",
            mmdb_map_value(&[("iso_code", mmdb_string_value(country))]),
        ),
        (
            "city",
            mmdb_map_value(&[("names", mmdb_map_value(&[("en", mmdb_string_value(city))]))]),
        ),
        ("location", location),
    ])
}

#[derive(Clone, Copy, Default)]
enum Branch {
    #[default]
    Empty,
    Node(usize),
    Data(usize),
}

#[derive(Clone, Copy, Default)]
struct TrieNode {
    left: Branch,
    right: Branch,
}

fn insert_prefix(nodes: &mut Vec<TrieNode>, prefix: u32, record_index: usize) {
    let mut current = 0_usize;
    for depth in 0..24_usize {
        let bit = ((prefix >> (31 - depth)) & 1) as usize;
        if depth == 23 {
            if bit == 0 {
                nodes[current].left = Branch::Data(record_index);
            } else {
                nodes[current].right = Branch::Data(record_index);
            }
        } else {
            let existing = if bit == 0 {
                nodes[current].left
            } else {
                nodes[current].right
            };
            let next = if let Branch::Node(index) = existing {
                index
            } else {
                let index = nodes.len();
                nodes.push(TrieNode::default());
                if bit == 0 {
                    nodes[current].left = Branch::Node(index);
                } else {
                    nodes[current].right = Branch::Node(index);
                }
                index
            };
            current = next;
        }
    }
}

/// Builds an IPv4 `MaxMind` DB v2.0 database with one `/24` City record per
/// `(network_prefix, country, city, latitude, longitude)` entry.
fn build_mmdb(records: &[(&str, &str, &str, f64, f64)]) -> Vec<u8> {
    let mut nodes = vec![TrieNode::default()];
    let encoded_records: Vec<Vec<u8>> = records
        .iter()
        .map(|(_, country, city, latitude, longitude)| {
            city_record(country, city, *latitude, *longitude)
        })
        .collect();
    for (index, (network, _, _, _, _)) in records.iter().enumerate() {
        let prefix = u32::from(network.parse::<Ipv4Addr>().expect("network"));
        insert_prefix(&mut nodes, prefix, index);
    }
    let node_count = u32::try_from(nodes.len()).expect("node count");
    let mut data_section = Vec::new();
    let mut offsets = Vec::with_capacity(encoded_records.len());
    for record in &encoded_records {
        offsets.push(data_section.len());
        data_section.extend_from_slice(record);
    }
    let resolve = |branch: Branch| -> u32 {
        match branch {
            Branch::Empty => node_count,
            Branch::Node(index) => u32::try_from(index).expect("node index"),
            Branch::Data(index) => {
                node_count + 16 + u32::try_from(offsets[index]).expect("data offset")
            }
        }
    };
    let mut db = Vec::new();
    for node in &nodes {
        push_u24(&mut db, resolve(node.left));
        push_u24(&mut db, resolve(node.right));
    }
    db.extend_from_slice(&[0_u8; 16]);
    db.extend_from_slice(&data_section);
    db.extend_from_slice(MMDB_METADATA_MARKER);
    let mut metadata = Vec::new();
    let mut major = Vec::new();
    mmdb_u16(&mut major, 2);
    let mut minor = Vec::new();
    mmdb_u16(&mut minor, 0);
    let mut epoch = Vec::new();
    mmdb_u64(&mut epoch, 1_700_000_000);
    let mut ip_version = Vec::new();
    mmdb_u16(&mut ip_version, 4);
    let mut languages = Vec::new();
    mmdb_control(&mut languages, 11, 1);
    mmdb_string(&mut languages, "en");
    let mut node_count_bytes = Vec::new();
    mmdb_u32(&mut node_count_bytes, node_count);
    let mut record_size = Vec::new();
    mmdb_u16(&mut record_size, 24);
    mmdb_map(
        &mut metadata,
        &[
            ("binary_format_major_version", major),
            ("binary_format_minor_version", minor),
            ("build_epoch", epoch),
            ("database_type", mmdb_string_value("Test-City")),
            (
                "description",
                mmdb_map_value(&[("en", mmdb_string_value("Minimal test database"))]),
            ),
            ("ip_version", ip_version),
            ("languages", languages),
            ("node_count", node_count_bytes),
            ("record_size", record_size),
        ],
    );
    db.extend_from_slice(&metadata);
    db
}

fn test_database() -> Vec<u8> {
    build_mmdb(&[
        ("203.0.113.0", "CN", "Beijing", 39.9042, 116.4074),
        ("198.51.100.0", "US", "New York", 40.7128, -74.0060),
        ("192.0.2.0", "DE", "Berlin", 52.52, 13.405),
    ])
}

// ---------------------------------------------------------------------------
// 1. Admin REST risk-rules CRUD, validation, CSRF, isolation, audit
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_admin_risk_rules_crud_validation_csrf_and_isolation() {
    let server = start_server("admin-risk", |_| {}).await;
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;
    let app = create_app(
        &client,
        &server.base,
        &token,
        "Risk Admin App",
        "risk-admin-app",
        None,
    )
    .await;
    let app_id = app["id"].as_str().expect("app id").to_owned();

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-rules"),
        None,
    )
    .await;
    assert_eq!(body["rules"].as_array().expect("rules").len(), 0);
    assert_eq!(body["max_rules"], 64);
    assert_eq!(body["geoip_loaded"], false);

    let (body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-events"),
        None,
    )
    .await;
    assert_eq!(body["events"].as_array().expect("events").len(), 0);
    assert_eq!(body["limit"], 50);
    assert_eq!(body["offset"], 0);

    // Validation failures return 400 INVALID_INPUT.
    let base_path = format!("/api/v1/admin/apps/{app_id}/risk-rules");
    for bad_body in [
        json!({
            "name": "   ",
            "rule_type": "rapid_unbind",
            "threshold": {"window_sec": 300, "max_unbinds": 2},
            "action": "alert"
        }),
        json!({
            "name": "x".repeat(129),
            "rule_type": "rapid_unbind",
            "threshold": {"window_sec": 300, "max_unbinds": 2},
            "action": "alert"
        }),
        json!({
            "name": "mismatch",
            "rule_type": "rapid_unbind",
            "threshold": {"window_sec": 300, "max_failures": 2},
            "action": "alert"
        }),
        json!({
            "name": "bad range",
            "rule_type": "brute_force",
            "threshold": {"window_sec": 5, "max_failures": 2},
            "action": "alert"
        }),
        json!({
            "name": "bad action",
            "rule_type": "brute_force",
            "threshold": {"window_sec": 60, "max_failures": 2},
            "action": "explode"
        }),
        json!({
            "name": "bad type",
            "rule_type": "unknown_rule",
            "threshold": {"window_sec": 60, "max_failures": 2},
            "action": "alert"
        }),
    ] {
        let body = admin_status(
            &client,
            &server.base,
            &token,
            Method::POST,
            &base_path,
            Some(bad_body),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
    }

    let (created_alert, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &base_path,
        Some(json!({
            "name": "  rapid alert  ",
            "rule_type": "rapid_unbind",
            "threshold": {"window_sec": 300, "max_unbinds": 2},
            "action": "alert"
        })),
    )
    .await;
    let alert_rule = created_alert["rule"].clone();
    let alert_id = alert_rule["id"].as_str().expect("rule id").to_owned();
    assert_eq!(alert_rule["name"], "rapid alert");
    assert_eq!(alert_rule["rule_type"], "rapid_unbind");
    assert_eq!(alert_rule["action"], "alert");
    assert_eq!(alert_rule["enabled"], true);
    assert_eq!(alert_rule["threshold"]["window_sec"], 300);
    assert_eq!(alert_rule["threshold"]["max_unbinds"], 2);
    assert_eq!(alert_rule["threshold"]["ban_ttl_sec"], Value::Null);
    assert!(alert_rule["created_at_ms"].as_i64().expect("created") > 0);

    let (created_freeze, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &base_path,
        Some(json!({
            "name": "rapid freeze",
            "rule_type": "rapid_unbind",
            "threshold": {"window_sec": 600, "max_unbinds": 5, "ban_ttl_sec": 120},
            "action": "freeze",
            "enabled": true
        })),
    )
    .await;
    let freeze_id = created_freeze["rule"]["id"]
        .as_str()
        .expect("freeze id")
        .to_owned();
    let (created_shared, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &base_path,
        Some(json!({
            "name": "shared devices",
            "rule_type": "shared_account",
            "threshold": {"window_sec": 600, "max_distinct_devices": 3},
            "action": "freeze",
            "enabled": false
        })),
    )
    .await;
    assert_eq!(created_shared["rule"]["enabled"], false);
    assert_eq!(
        created_shared["rule"]["threshold"]["max_distinct_devices"],
        3
    );
    assert_eq!(
        created_shared["rule"]["threshold"]["max_distinct_ips"],
        Value::Null
    );

    let (listed, _) = admin_ok(&client, &server.base, &token, Method::GET, &base_path, None).await;
    assert_eq!(listed["rules"].as_array().expect("rules").len(), 3);
    assert_eq!(listed["max_rules"], 64);
    assert_eq!(listed["geoip_loaded"], false);

    // PATCH: partial update, immutable rule_type, cross-type rejection, 404.
    let patch_path = format!("{base_path}/{alert_id}");
    let (updated, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &patch_path,
        Some(json!({
            "name": "rapid alert v2",
            "threshold": {"window_sec": 900, "max_unbinds": 3, "ban_ttl_sec": 120},
            "action": "freeze",
            "enabled": false
        })),
    )
    .await;
    assert_eq!(updated["rule"]["name"], "rapid alert v2");
    assert_eq!(updated["rule"]["action"], "freeze");
    assert_eq!(updated["rule"]["enabled"], false);
    assert_eq!(updated["rule"]["threshold"]["window_sec"], 900);
    assert_eq!(updated["rule"]["threshold"]["max_unbinds"], 3);
    assert_eq!(updated["rule"]["threshold"]["ban_ttl_sec"], 120);

    let immutable = admin_status(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &patch_path,
        Some(json!({"rule_type": "brute_force"})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(immutable["error"]["code"], "INVALID_INPUT");
    let cross_threshold = admin_status(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &patch_path,
        Some(json!({"threshold": {"window_sec": 60, "max_failures": 2}})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(cross_threshold["error"]["code"], "INVALID_INPUT");
    let bad_action = admin_status(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &patch_path,
        Some(json!({"action": "nuke"})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(bad_action["error"]["code"], "INVALID_INPUT");
    let missing_patch = admin_status(
        &client,
        &server.base,
        &token,
        Method::PATCH,
        &format!("{base_path}/{}", Uuid::now_v7()),
        Some(json!({"enabled": true})),
        StatusCode::NOT_FOUND,
    )
    .await;
    assert_eq!(missing_patch["error"]["code"], "NOT_FOUND");

    // Cookie-authenticated mutation without bearer token enforces CSRF Origin.
    let csrf = client
        .patch(format!(
            "{}/api/v1/admin/apps/{app_id}/risk-rules/{alert_id}",
            server.base
        ))
        .header("origin", "https://evil.example")
        .json(&json!({"enabled": true}))
        .send()
        .await
        .expect("csrf request");
    let (csrf_body, _) = expect_json(csrf, StatusCode::FORBIDDEN).await;
    assert_eq!(csrf_body["error"]["code"], "CSRF_ORIGIN_MISMATCH");
    let csrf_create = client
        .post(format!(
            "{}/api/v1/admin/apps/{app_id}/risk-rules",
            server.base
        ))
        .header("origin", "https://evil.example")
        .json(&json!({
            "name": "csrf",
            "rule_type": "brute_force",
            "threshold": {"window_sec": 60, "max_failures": 1},
            "action": "alert"
        }))
        .send()
        .await
        .expect("csrf create");
    let (csrf_create_body, _) = expect_json(csrf_create, StatusCode::FORBIDDEN).await;
    assert_eq!(csrf_create_body["error"]["code"], "CSRF_ORIGIN_MISMATCH");
    // Same-origin cookie mutation succeeds and updates the rule.
    let same_origin = format!("http://{}", server.addr);
    let same_origin_patch = client
        .patch(format!(
            "{}/api/v1/admin/apps/{app_id}/risk-rules/{alert_id}",
            server.base
        ))
        .header("origin", same_origin)
        .json(&json!({"enabled": true}))
        .send()
        .await
        .expect("same origin patch");
    let (same_origin_body, _) = expect_json(same_origin_patch, StatusCode::OK).await;
    assert_eq!(same_origin_body["rule"]["enabled"], true);

    // Cross-workspace isolation: first admin's token cannot see/touch another
    // workspace's application or rules (all 404).
    let other_ws = Workspace::new("risk-other-ws", "Risk Other", PlanTier::Free);
    server
        .store
        .create_workspace(&other_ws)
        .await
        .expect("create other workspace");
    let other_app = server
        .store
        .create_application(&NewApplication::new(
            other_ws.id,
            "Other Risk App",
            "risk-other-app",
        ))
        .await
        .expect("create other app");
    let other_rule = server
        .store
        .create_risk_rule(
            &CreateRiskRule {
                workspace_id: other_ws.id,
                app_id: other_app.id,
                name: "other rule".to_owned(),
                rule_type: RiskRuleType::BruteForce,
                threshold: RiskThreshold::BruteForce {
                    window_sec: 60,
                    max_failures: 2,
                    ban_ttl_sec: None,
                },
                action: RiskAction::Alert,
                enabled: true,
            },
            RISK_RULES_MAX_PER_APP,
        )
        .await
        .expect("create other rule");

    for (method, path, body) in [
        (
            Method::GET,
            format!("/api/v1/admin/apps/{}/risk-rules", other_app.id),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/admin/apps/{}/risk-rules", other_app.id),
            Some(json!({
                "name": "cross",
                "rule_type": "brute_force",
                "threshold": {"window_sec": 60, "max_failures": 1},
                "action": "alert"
            })),
        ),
        (
            Method::GET,
            format!("/api/v1/admin/apps/{}/risk-events", other_app.id),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/v1/admin/apps/{app_id}/risk-rules/{}", other_rule.id),
            Some(json!({"enabled": false})),
        ),
        (
            Method::DELETE,
            format!("/api/v1/admin/apps/{app_id}/risk-rules/{}", other_rule.id),
            None,
        ),
    ] {
        let response = admin_http(&client, &server.base, &token, method, &path, body).await;
        let (error_body, _) = expect_json(response, StatusCode::NOT_FOUND).await;
        assert_eq!(error_body["error"]["code"], "NOT_FOUND", "path={path}");
    }
    // The foreign rule remains untouched in its own tenant.
    let still_there = server
        .store
        .get_risk_rule(other_ws.id, other_app.id, other_rule.id)
        .await
        .expect("get foreign rule")
        .expect("foreign rule preserved");
    assert_eq!(still_there.name, "other rule");

    // DELETE own rules; deleting twice or deleting missing returns 404.
    let (deleted, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("{base_path}/{freeze_id}"),
        None,
    )
    .await;
    assert_eq!(deleted["deleted"], true);
    let missing_delete = admin_status(
        &client,
        &server.base,
        &token,
        Method::DELETE,
        &format!("{base_path}/{freeze_id}"),
        None,
        StatusCode::NOT_FOUND,
    )
    .await;
    assert_eq!(missing_delete["error"]["code"], "NOT_FOUND");
    let (listed, _) = admin_ok(&client, &server.base, &token, Method::GET, &base_path, None).await;
    assert_eq!(listed["rules"].as_array().expect("rules").len(), 2);

    // Write operations produced audit entries.
    let audits = server
        .store
        .list_audit_logs(
            server.workspace_id,
            &AuditLogQuery {
                app_id: Some(app_id.parse().expect("uuid")),
                limit: 200,
                offset: 0,
            },
        )
        .await
        .expect("list audits");
    let count = |event_type: &str| {
        audits
            .iter()
            .filter(|log| log.event_type == event_type)
            .count()
    };
    assert_eq!(count("risk_rule.created"), 3);
    assert!(count("risk_rule.updated") >= 2);
    assert_eq!(count("risk_rule.deleted"), 1);

    // Event query validation.
    for query in ["rule_type=bogus", "action=bogus", "subject_id=not-a-uuid"] {
        let body = admin_status(
            &client,
            &server.base,
            &token,
            Method::GET,
            &format!("/api/v1/admin/apps/{app_id}/risk-events?{query}"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
    }
    let (clamped, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-events?limit=999&offset=3"),
        None,
    )
    .await;
    assert_eq!(clamped["limit"], 200);
    assert_eq!(clamped["offset"], 3);
}

// ---------------------------------------------------------------------------
// 2. `lizen doctor --geoip-db` tri-state diagnostics
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_doctor_geoip_db_not_configured_loaded_missing_and_corrupt() {
    let temp = TempDir::new("doctor");
    let db_path = temp.path.join("doctor.sqlite");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let ui_dir = temp.path.join("ui");
    std::fs::create_dir_all(&ui_dir).expect("create ui dir");
    std::fs::write(
        ui_dir.join("index.html"),
        "<!doctype html><html><body><div id=\"root\"></div></body></html>",
    )
    .expect("write index");
    let key = MasterKey::generate("k1").expect("master key");
    let key_text = format_master_key(&key);
    let init = run_lizen(&[
        "init",
        "--database-url",
        &db_url,
        "--master-key",
        &key_text,
        "--email",
        ADMIN_EMAIL,
        "--password",
        ADMIN_PASSWORD,
        "--workspace-slug",
        "doctor-risk",
        "--workspace-name",
        "Doctor Risk",
    ]);
    assert!(
        init.status.success(),
        "init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    let ui_text = ui_dir.to_string_lossy().into_owned();
    let run_doctor = |extra: &[&str]| -> (bool, Value) {
        let mut args = vec![
            "--database-url",
            db_url.as_str(),
            "--master-key",
            key_text.as_str(),
            "--ui-dir",
            ui_text.as_str(),
        ];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["doctor", "--json"]);
        let output = run_lizen(&args);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let report: Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
            panic!(
                "invalid doctor JSON ({error}): stdout={stdout} stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output.status.success(), report)
    };
    let geo_check = |report: &Value| -> Value {
        report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["name"] == "geoip_db")
            .unwrap_or_else(|| panic!("missing geoip_db check: {report}"))
            .clone()
    };

    // Not configured: ok true, GeoIP gracefully disabled, doctor still passes.
    let (success, report) = run_doctor(&[]);
    assert!(success, "zero-config doctor must pass: {report}");
    assert_eq!(report["ok"], true);
    let check = geo_check(&report);
    assert_eq!(check["ok"], true);
    assert_eq!(check["detail"], "not configured (GeoIP disabled)");

    // Valid `.mmdb`: ok true, loaded with database_type.
    let mmdb_path = temp.path.join("test.mmdb");
    std::fs::write(&mmdb_path, test_database()).expect("write mmdb");
    let mmdb_text = mmdb_path.to_string_lossy().into_owned();
    let (success, report) = run_doctor(&["--geoip-db", mmdb_text.as_str()]);
    assert!(success, "valid geoip doctor must pass: {report}");
    let check = geo_check(&report);
    assert_eq!(check["ok"], true);
    assert_eq!(check["detail"], "loaded (Test-City)");

    // Missing path: ok false, doctor overall fails.
    let missing_path = temp.path.join("missing.mmdb");
    let missing_text = missing_path.to_string_lossy().into_owned();
    let (success, report) = run_doctor(&["--geoip-db", missing_text.as_str()]);
    assert!(!success, "missing geoip db must fail doctor");
    assert_eq!(report["ok"], false);
    let check = geo_check(&report);
    assert_eq!(check["ok"], false);
    assert!(!check["detail"].as_str().expect("detail").is_empty());

    // Corrupt file: ok false with a clear error detail.
    let corrupt_path = temp.path.join("corrupt.mmdb");
    std::fs::write(&corrupt_path, b"this is not a maxmind database").expect("write corrupt");
    let corrupt_text = corrupt_path.to_string_lossy().into_owned();
    let (success, report) = run_doctor(&["--geoip-db", corrupt_text.as_str()]);
    assert!(!success, "corrupt geoip db must fail doctor");
    assert_eq!(report["ok"], false);
    let check = geo_check(&report);
    assert_eq!(check["ok"], false);
    assert!(!check["detail"].as_str().expect("detail").is_empty());
}

// ---------------------------------------------------------------------------
// 3. Wire v1 + real temp `.mmdb`: region enrichment, geo ban, brute ban
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wire_risk_geoip_region_enrichment_geo_ban_brute_force_and_events() {
    let temp = TempDir::new("wire-risk");
    let mmdb_path = temp.path.join("risk.mmdb");
    std::fs::write(&mmdb_path, test_database()).expect("write temp mmdb");
    let mmdb_for_config = mmdb_path.clone();
    let server = start_server("wire-risk", move |config| {
        config.geoip_db = Some(mmdb_for_config);
        config.trust_proxy = true;
    })
    .await;
    assert!(server.app_state.geoip().is_loaded());
    let client = http_client();
    let token = login_and_enroll(&client, &server.base).await;
    let app = create_app(
        &client,
        &server.base,
        &token,
        "Wire Risk App",
        "wire-risk-app",
        Some(300),
    )
    .await;
    let app_uuid: Uuid = app["id"].as_str().expect("app id").parse().expect("uuid");
    let app_id = app_uuid.to_string();
    let kex_pub = app["kex_pub_key"].as_str().expect("kex").to_owned();
    let sign_pub = app["sign_pub_key"].as_str().expect("sign").to_owned();

    // geoip_loaded is reported as true for the Admin REST endpoint.
    let (rules_body, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-rules"),
        None,
    )
    .await;
    assert_eq!(rules_body["geoip_loaded"], true);

    // Configure geo_impossible_travel (ban) and brute_force (ban).
    let (geo_created, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/risk-rules"),
        Some(json!({
            "name": "geo ban",
            "rule_type": "geo_impossible_travel",
            "threshold": {
                "window_sec": 86400,
                "max_speed_kmh": 900.0,
                "min_distance_km": 500.0,
                "ban_ttl_sec": 3600
            },
            "action": "ban"
        })),
    )
    .await;
    assert_eq!(geo_created["rule"]["rule_type"], "geo_impossible_travel");
    let (brute_created, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/risk-rules"),
        Some(json!({
            "name": "brute ban",
            "rule_type": "brute_force",
            "threshold": {"window_sec": 300, "max_failures": 5, "ban_ttl_sec": 1800},
            "action": "ban"
        })),
    )
    .await;
    assert_eq!(brute_created["rule"]["rule_type"], "brute_force");

    let (minted, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::POST,
        &format!("/api/v1/admin/apps/{app_id}/keys/batch"),
        Some(json!({
            "prefix": "E2E",
            "quantity": 1,
            "kind": "duration",
            "grant_duration_sec": 86400,
            "plan_code": "pro",
            "max_devices": 1,
            "max_concurrent": 2
        })),
    )
    .await;
    let license_key = minted["plaintext_keys"][0]
        .as_str()
        .expect("plaintext key")
        .to_owned();

    let base_ms = lizen_domain::now_ms();
    let beijing_ip = "203.0.113.10";
    let new_york_ip = "198.51.100.20";
    let attacker_ip = "192.0.2.66";
    let activation = rpc_call_xff(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": license_key,
            "hwid_factors": factors_with(app_uuid, "e2e-geo"),
            "client_version": "1.0.0",
            "now_ms": base_ms,
        }),
        lizen_server::unix_secs(),
        Some(beijing_ip),
    )
    .await;
    assert!(activation.ok, "activation failed: {:?}", activation.message);
    let data = activation.data.expect("activation data");
    let session_id = data["session_id"].as_str().expect("session id").to_owned();
    let session_uuid: Uuid = session_id.parse().expect("session uuid");
    let subject_id = data["subject_id"].as_str().expect("subject id").to_owned();
    let token_zero = data["session_token"].as_str().expect("token").to_owned();

    // active_sessions.region_code was populated from the offline .mmdb.
    let stored_session = server
        .store
        .get_active_session(server.workspace_id, app_uuid, session_uuid)
        .await
        .expect("get active session")
        .expect("session exists");
    assert_eq!(stored_session.region_code.as_deref(), Some("CN"));
    assert_eq!(stored_session.client_ip.as_deref(), Some(beijing_ip));

    // audit_logs.region was auto-filled by NetworkEnrichingSecurityRepo.
    let audits = server
        .store
        .list_audit_logs(
            server.workspace_id,
            &AuditLogQuery {
                app_id: Some(app_uuid),
                limit: 200,
                offset: 0,
            },
        )
        .await
        .expect("list audits");
    assert!(
        audits.iter().any(|log| log.event_type == "key.redeemed"
            && log.ip.as_deref() == Some(beijing_ip)
            && log.region.as_deref() == Some("CN/Beijing")),
        "key.redeemed audit must carry region CN/Beijing: {audits:?}"
    );

    // Heartbeat from New York 10 minutes later triggers geo ban. The rotated
    // token must never be returned because the heartbeat fails.
    let bad_now = base_ms + 600_000;
    let heartbeat = rpc_call_xff(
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
            "now_ms": bad_now,
        }),
        lizen_server::unix_secs(),
        Some(new_york_ip),
    )
    .await;
    assert!(!heartbeat.ok, "geo impossible travel must fail heartbeat");
    assert_eq!(heartbeat.code.as_deref(), Some("RISK_BLOCKED"));
    assert!(heartbeat.data.is_none(), "no rotated token may be returned");
    let subject_uuid: Uuid = subject_id.parse().expect("subject uuid");
    let subject = server
        .store
        .get_subject(server.workspace_id, app_uuid, subject_uuid)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Banned);
    assert!(server
        .store
        .list_active_sessions_by_entitlement(
            server.workspace_id,
            app_uuid,
            stored_session.entitlement_id
        )
        .await
        .expect("list sessions")
        .is_empty());

    // Subsequent request from the blacklisted New York IP reports BLACKLISTED.
    let blocked = rpc_call_xff(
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
            "now_ms": bad_now + 1_000,
        }),
        lizen_server::unix_secs(),
        Some(new_york_ip),
    )
    .await;
    assert!(!blocked.ok);
    assert_eq!(blocked.code.as_deref(), Some("BLACKLISTED"));

    // Brute force via Wire v1 from Berlin: 6 unknown-key attempts.
    let brute_base = base_ms + 700_000;
    for attempt in 0..5_i64 {
        let response = rpc_call_xff(
            &client,
            &server.base,
            app_uuid,
            &kex_pub,
            &sign_pub,
            "activate_key",
            json!({
                "license_key": "LZN-NOPE-NOPE-NOPE-NOPE",
                "hwid_factors": factors_with(app_uuid, &format!("e2e-brute-{attempt}")),
                "client_version": "1.0.0",
                "now_ms": brute_base + attempt * 1_000,
            }),
            lizen_server::unix_secs(),
            Some(attacker_ip),
        )
        .await;
        assert!(!response.ok, "attempt {attempt} must fail");
        assert_eq!(
            response.code.as_deref(),
            Some("INVALID_CREDENTIALS"),
            "attempt {attempt} must preserve INVALID_CREDENTIALS"
        );
    }
    let sixth = rpc_call_xff(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": "LZN-NOPE-NOPE-NOPE-NOPE",
            "hwid_factors": factors_with(app_uuid, "e2e-brute-5"),
            "client_version": "1.0.0",
            "now_ms": brute_base + 5_000,
        }),
        lizen_server::unix_secs(),
        Some(attacker_ip),
    )
    .await;
    assert!(!sixth.ok, "6th failure must trigger brute-force ban");
    assert_eq!(sixth.code.as_deref(), Some("RISK_BLOCKED"));
    let attacker_blacklisted = rpc_call_xff(
        &client,
        &server.base,
        app_uuid,
        &kex_pub,
        &sign_pub,
        "activate_key",
        json!({
            "license_key": "LZN-NOPE-NOPE-NOPE-NOPE",
            "hwid_factors": factors_with(app_uuid, "e2e-brute-6"),
            "client_version": "1.0.0",
            "now_ms": brute_base + 6_000,
        }),
        lizen_server::unix_secs(),
        Some(attacker_ip),
    )
    .await;
    assert!(!attacker_blacklisted.ok);
    assert_eq!(attacker_blacklisted.code.as_deref(), Some("BLACKLISTED"));

    // Risk events API: newest first, structured evidence object, filters,
    // pagination, TTL record.
    let (first_page, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-events?limit=1&offset=0"),
        None,
    )
    .await;
    assert_eq!(first_page["limit"], 1);
    assert_eq!(first_page["offset"], 0);
    let first_events = first_page["events"].as_array().expect("events");
    assert_eq!(first_events.len(), 1);
    let brute_event = &first_events[0];
    assert_eq!(brute_event["rule_type"], "brute_force");
    assert_eq!(brute_event["action_taken"], "ban");
    assert_eq!(brute_event["subject_id"], Value::Null);
    assert_eq!(brute_event["entitlement_id"], Value::Null);
    assert_eq!(brute_event["client_ip"], attacker_ip);
    assert_eq!(brute_event["region"], "DE/Berlin");
    assert!(brute_event.get("evidence_json").is_none());
    let brute_evidence = brute_event["evidence"]
        .as_object()
        .expect("evidence object");
    assert_eq!(brute_evidence["observed_failures"], 6);
    assert_eq!(brute_evidence["max_failures"], 5);
    assert_eq!(brute_evidence["failure_reason"], "invalid_license_key");
    assert!(!brute_evidence.contains_key("password"));

    let (second_page, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!("/api/v1/admin/apps/{app_id}/risk-events?limit=1&offset=1"),
        None,
    )
    .await;
    let second_events = second_page["events"].as_array().expect("events");
    assert_eq!(second_events.len(), 1);
    let geo_event = &second_events[0];
    assert_eq!(geo_event["rule_type"], "geo_impossible_travel");
    assert_eq!(geo_event["action_taken"], "ban");
    assert_eq!(geo_event["subject_id"], subject_id.as_str());
    assert_eq!(geo_event["client_ip"], new_york_ip);
    assert_eq!(geo_event["region"], "US/New York");
    assert!(geo_event.get("evidence_json").is_none());
    let geo_evidence = geo_event["evidence"].as_object().expect("evidence object");
    let distance = geo_evidence["distance_km"].as_f64().expect("distance");
    let speed = geo_evidence["speed_kmh"].as_f64().expect("speed");
    assert!((10_980.0..=11_020.0).contains(&distance));
    assert!(speed > 900.0 && speed.is_finite());
    // Wire v1 overwrites payload `now_ms` with the authoritative server time
    // (seconds precision), so the observation delta is 0..a few seconds; the
    // engine floors effective duration at 1 second and still detects the
    // geographically impossible jump.
    let dt_ms = geo_evidence["dt_ms"].as_i64().expect("dt_ms");
    assert!(
        (0..=5_000).contains(&dt_ms),
        "unexpected wire dt_ms: {dt_ms}"
    );
    assert_eq!(geo_evidence["max_speed_kmh"], 900.0);

    let (filtered, _) = admin_ok(
        &client,
        &server.base,
        &token,
        Method::GET,
        &format!(
            "/api/v1/admin/apps/{app_id}/risk-events?rule_type=geo_impossible_travel&action=ban&subject_id={subject_id}&limit=50&offset=0"
        ),
        None,
    )
    .await;
    let filtered_events = filtered["events"].as_array().expect("events");
    assert_eq!(filtered_events.len(), 1);
    assert_eq!(filtered_events[0]["id"], geo_event["id"]);

    // Risk-triggered audit entries also carry geo region + client IP.
    let audits_after = server
        .store
        .list_audit_logs(
            server.workspace_id,
            &AuditLogQuery {
                app_id: Some(app_uuid),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits");
    let risk_audits: Vec<&AuditLog> = audits_after
        .iter()
        .filter(|log| log.event_type == "risk.triggered")
        .collect();
    assert_eq!(risk_audits.len(), 2);
    assert!(risk_audits
        .iter()
        .any(|log| log.ip.as_deref() == Some(new_york_ip)
            && log.region.as_deref() == Some("US/New York")
            && log.actor_type == AuditActorType::System));
    assert!(risk_audits
        .iter()
        .any(|log| log.ip.as_deref() == Some(attacker_ip)
            && log.region.as_deref() == Some("DE/Berlin")
            && log.actor_type == AuditActorType::System));

    // Both banned IPs are present in the application blacklist with TTLs.
    let ny_entry = server
        .store
        .find_blacklist_match(
            server.workspace_id,
            Some(app_uuid),
            BlacklistTargetType::Ip,
            new_york_ip,
            bad_now,
        )
        .await
        .expect("find ny blacklist")
        .expect("ny blacklisted");
    let geo_created_at_ms = geo_event["created_at_ms"].as_i64().expect("geo created_at");
    assert_eq!(ny_entry.expires_at_ms, Some(geo_created_at_ms + 3_600_000));
    let attacker_entry = server
        .store
        .find_blacklist_match(
            server.workspace_id,
            Some(app_uuid),
            BlacklistTargetType::Ip,
            attacker_ip,
            brute_base + 5_000,
        )
        .await
        .expect("find attacker blacklist")
        .expect("attacker blacklisted");
    let brute_created_at_ms = brute_event["created_at_ms"]
        .as_i64()
        .expect("brute created_at");
    assert_eq!(
        attacker_entry.expires_at_ms,
        Some(brute_created_at_ms + 1_800_000)
    );
}
