//! T04 end-to-end domain service integration tests driven by a real `SQLite`
//! `SeaOrmStore` plus `InMemoryStateStore`.

#![allow(clippy::wildcard_imports)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::too_many_arguments)]
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use lizen_domain::*;
use lizen_proto::{
    build_hwid_factors, hash_license_key, seal_json_request, verify_offline_lease, AppKexPublicKey,
    AppSignPublicKey, HeartbeatCommand, MasterKey, MasterKeyRing, ResponseEnvelope, RpcRequest,
    RpcResponse,
};
use lizen_storage::{InMemoryStateStore, SeaOrmStore};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use serde::Serialize;
use tokio::sync::Barrier;
use uuid::Uuid;

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-t04-{name}-{}-{}.sqlite",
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

fn test_key_ring() -> Arc<MasterKeyRing> {
    let key = MasterKey::generate("k1").expect("master key");
    Arc::new(MasterKeyRing::new(key))
}

struct TestEnv {
    _db: TempDb,
    store: Arc<SeaOrmStore>,
    state: Arc<InMemoryStateStore>,
    geoip: Arc<dyn GeoIpPort>,
    risk: Arc<RiskService>,
    applications: Arc<dyn ApplicationRepo>,
    licensing_repo: Arc<dyn LicensingRepo>,
    sessions_repo: Arc<dyn SessionRepo>,
    security: Arc<dyn SecurityRepo>,
    licensing: Arc<LicensingService>,
    sessions: Arc<SessionService>,
    gateway: Arc<WireGateway>,
    admin_auth: Arc<AdminAuthService>,
    totp: TotpService,
}

async fn setup(name: &str) -> TestEnv {
    setup_with_geoip(name, Arc::new(NoopGeoIp)).await
}

async fn setup_with_geoip(name: &str, geoip: Arc<dyn GeoIpPort>) -> TestEnv {
    let db = TempDb::new(name);
    let store = Arc::new(
        SeaOrmStore::connect_and_migrate(&db.url(), test_key_ring())
            .await
            .expect("migrate"),
    );
    let state = Arc::new(InMemoryStateStore::new());
    let workspaces: Arc<dyn WorkspaceRepo> = store.clone();
    let admins: Arc<dyn AdminRepo> = store.clone();
    let applications: Arc<dyn ApplicationRepo> = store.clone();
    let licensing_repo: Arc<dyn LicensingRepo> = store.clone();
    let sessions_repo: Arc<dyn SessionRepo> = store.clone();
    let security: Arc<dyn SecurityRepo> = store.clone();
    let risk_repo: Arc<dyn RiskRepo> = store.clone();
    let state_port = Arc::clone(&state) as Arc<dyn StateStore>;
    let risk = Arc::new(
        RiskService::new(
            risk_repo,
            Arc::clone(&licensing_repo),
            Arc::clone(&sessions_repo),
            Arc::clone(&security),
            Arc::clone(&state_port),
        )
        .with_geoip(Arc::clone(&geoip)),
    );
    let hasher = PasswordHasher::testing();
    let licensing = Arc::new(
        LicensingService::with_hasher(
            Arc::clone(&applications),
            Arc::clone(&licensing_repo),
            Arc::clone(&sessions_repo),
            Arc::clone(&security),
            Arc::clone(&state_port),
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
            Arc::clone(&state_port),
        )
        .with_geoip(Arc::clone(&geoip))
        .with_risk(Arc::clone(&risk)),
    );
    let gateway = Arc::new(WireGateway::new(
        Arc::clone(&applications),
        Arc::clone(&security),
        Arc::clone(&state_port),
        Arc::clone(&licensing),
        Arc::clone(&sessions),
    ));
    let admin_auth = Arc::new(AdminAuthService::with_hasher(
        workspaces,
        admins,
        Arc::clone(&security),
        state_port,
        hasher,
    ));
    TestEnv {
        _db: db,
        store,
        state,
        geoip,
        risk,
        applications,
        licensing_repo,
        sessions_repo,
        security,
        licensing,
        sessions,
        gateway,
        admin_auth,
        totp: TotpService::new(),
    }
}

async fn seed_app(
    env: &TestEnv,
    workspace_slug: &str,
    app_slug: &str,
    configure: impl FnOnce(&mut NewApplication),
) -> (Workspace, Application) {
    let workspace = Workspace::new(
        workspace_slug,
        format!("Workspace {workspace_slug}"),
        PlanTier::SelfHosted,
    );
    env.store
        .create_workspace(&workspace)
        .await
        .expect("create workspace");
    let mut new_app = NewApplication::new(workspace.id, format!("App {app_slug}"), app_slug);
    configure(&mut new_app);
    let app = env
        .store
        .create_application(&new_app)
        .await
        .expect("create application");
    (workspace, app)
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

async fn mint_keys(
    env: &TestEnv,
    workspace_id: Uuid,
    app_id: Uuid,
    prefix: &str,
    quantity: u32,
    kind: EntitlementKind,
    grant_duration_sec: i64,
    grant_uses: i64,
    plan_code: &str,
    max_devices: i32,
    max_concurrent: i32,
) -> (Vec<String>, Vec<LicenseKey>) {
    let mut input = MintKeyBatchInput::new(workspace_id, app_id, prefix, quantity, kind);
    input.grant_duration_sec = grant_duration_sec;
    input.grant_uses = grant_uses;
    plan_code.clone_into(&mut input.plan_code);
    input.max_devices = max_devices;
    input.max_concurrent = max_concurrent;
    let output = env
        .licensing
        .mint_license_key_batch(&input)
        .await
        .expect("mint keys");
    let plaintext: Vec<String> = output.plaintext_keys.to_vec();
    (plaintext, output.keys)
}

fn activate_input(
    workspace_id: Uuid,
    app_id: Uuid,
    license_key: &str,
    hwid_factors: HwidFactors,
    client_ip: &str,
    client_version: &str,
    allow_rebind: bool,
    now_ms: i64,
) -> ActivateKeyInput {
    ActivateKeyInput {
        workspace_id,
        app_id,
        license_key: license_key.to_owned(),
        hwid_factors,
        client_ip: client_ip.to_owned(),
        client_version: client_version.to_owned(),
        allow_rebind,
        request_offline_lease: false,
        device_label: Some("Test Device".to_owned()),
        now_ms,
    }
}

async fn rpc_call<T: Serialize>(
    env: &TestEnv,
    app: &Application,
    op: &str,
    payload: &T,
    client_ip: &str,
    ts: i64,
    now_secs: i64,
) -> RpcResponse<serde_json::Value> {
    let sign_pub = AppSignPublicKey::from_base64url(&app.sign_pub_key).expect("sign pub");
    let kex_pub = AppKexPublicKey::from_base64url(&app.kex_pub_key).expect("kex pub");
    let request = RpcRequest {
        op: op.to_owned(),
        sdk_version: "lizen-sdk-rust/0.1.0".to_owned(),
        payload,
    };
    let (envelope, session) =
        seal_json_request(app.id, &kex_pub, sign_pub, ts, &request).expect("seal request");
    let response = env
        .gateway
        .handle_request_envelope(&envelope, client_ip, now_secs)
        .await
        .expect("gateway handles request");
    session
        .open_json_response::<RpcResponse<serde_json::Value>>(&response)
        .expect("open signed response")
}

async fn audit_events(env: &TestEnv, workspace_id: Uuid, app_id: Option<Uuid>) -> Vec<AuditLog> {
    env.store
        .list_audit_logs(
            workspace_id,
            &AuditLogQuery {
                app_id,
                limit: 200,
                offset: 0,
            },
        )
        .await
        .expect("list audit logs")
}

fn now_secs() -> i64 {
    lizen_domain::now_ms().div_euclid(1_000)
}

// ---------------------------------------------------------------------------
// 1. Wire v1 end-to-end key activation and fuzzy relogin
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_wire_v1_end_to_end_key_activation_and_relogin() {
    let env = setup("wire-activate").await;
    let (workspace, app) = seed_app(&env, "ws-wire-act", "app-wire-act", |new_app| {
        new_app.hwid_match_mode = HwidMatchMode::Fuzzy { threshold_pct: 70 };
    })
    .await;

    let (plaintext_keys, persisted_keys) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "LZN",
        2,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "pro",
        1,
        2,
    )
    .await;
    assert_eq!(plaintext_keys.len(), 2);
    assert_eq!(persisted_keys.len(), 2);
    let key = &plaintext_keys[0];
    // Format: PREFIX-XXXX-XXXX-XXXX-XXXX using the ambiguity-free alphabet.
    let groups: Vec<&str> = key.split('-').collect();
    assert_eq!(groups.len(), 5);
    assert_eq!(groups[0], "LZN");
    assert!(groups[1..].iter().all(|group| group.len() == 4));
    let mut body = String::new();
    for group in &groups[1..] {
        body.push_str(group);
    }
    assert!(body
        .chars()
        .all(|ch| ch.is_ascii_uppercase() || ('2'..='9').contains(&ch)));
    assert!(!body.contains(['0', 'O', '1', 'I']));
    // Stored rows contain only salted hashes and truncated display prefixes.
    assert_eq!(persisted_keys[0].key_hash, hash_license_key(app.id, key));
    assert!(!persisted_keys[0].key_prefix.contains(&body[4..]));
    assert_eq!(persisted_keys[0].status, LicenseKeyStatus::Unused);

    let factors_a = factors_with(app.id, "A");
    let ts = now_secs();
    let response = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            key,
            factors_a.clone(),
            "203.0.113.10",
            "1.0.0",
            false,
            ts * 1000,
        ),
        "203.0.113.10",
        ts,
        ts,
    )
    .await;
    assert!(response.ok, "activation failed: {:?}", response.message);
    assert_eq!(response.code.as_deref(), Some("OK"));
    let output: ClientAuthOutput =
        serde_json::from_value(response.data.expect("activation data")).expect("auth output");
    assert_eq!(output.rotation_seq, 0);
    assert!(output.session_token.len() >= 40);
    assert!(output.entitlement.expires_at_ms.expect("expiry") > ts * 1000 + 29 * 24 * 3600 * 1000);
    assert_eq!(output.subject_id, output.entitlement.subject_id);
    assert!(output.commands.contains(&HeartbeatCommand::Ok));

    // The same key logs in again with a 3-of-4 fuzzy HWID variation.
    let mut factors_b = factors_with(app.id, "A");
    factors_b.insert(
        "cpu_sig".to_owned(),
        lizen_proto::compute_factor_digest(app.id, "cpu_sig", "CPU-DRIFTED"),
    );
    let ts2 = now_secs();
    let relogin = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            key,
            factors_b,
            "203.0.113.10",
            "1.0.0",
            false,
            ts2 * 1000,
        ),
        "203.0.113.10",
        ts2,
        ts2,
    )
    .await;
    assert!(relogin.ok, "relogin failed: {:?}", relogin.message);
    let relogin_output: ClientAuthOutput =
        serde_json::from_value(relogin.data.expect("relogin data")).expect("auth output");
    assert_eq!(relogin_output.subject_id, output.subject_id);
    assert_eq!(relogin_output.entitlement_id, output.entitlement_id);

    // Audit: one key.redeemed and a fuzzy drift event for the second login.
    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "key.redeemed")
            .count(),
        1
    );
    assert!(logs.iter().any(|log| log.event_type == "hwid.fuzzy_drift"));
    assert!(logs
        .iter()
        .any(|log| log.event_type == "keys.batch_created"));
}

// ---------------------------------------------------------------------------
// 2. Device limit, atomic rebind deduction, and rebind cap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_hwid_device_limit_and_atomic_rebind_deduction() {
    let env = setup("rebind").await;
    let (workspace, app) = seed_app(&env, "ws-rebind", "app-rebind", |new_app| {
        new_app.unbind_max_count = 1;
        new_app.unbind_deduct_sec = 600;
        new_app.concurrency_policy = ConcurrencyPolicy::RejectNew;
    })
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "RBD",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let key = &keys[0];
    let now = lizen_domain::now_ms();

    let factors_a = factors_with(app.id, "A");
    let first = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_a,
            "198.51.100.1",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("first activation");
    let entitlement_id = first.entitlement_id;
    let initial_expiry = first.entitlement.expires_at_ms.expect("expiry");
    let old_session_id = first.session_id;
    let mut kick_receiver = env.state.subscribe_session_commands(app.id);

    // New device at the limit without allow_rebind -> DEVICE_LIMIT_REACHED.
    let factors_b = factors_with(app.id, "B");
    let ts = now_secs();
    let denied = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            key,
            factors_b.clone(),
            "198.51.100.2",
            "1.0.0",
            false,
            ts * 1000,
        ),
        "198.51.100.2",
        ts,
        ts,
    )
    .await;
    assert!(!denied.ok);
    assert_eq!(denied.code.as_deref(), Some("DEVICE_LIMIT_REACHED"));

    // allow_rebind=true: old device unbound, session kicked, time deducted.
    let ts2 = now_secs();
    let rebound = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            key,
            factors_b.clone(),
            "198.51.100.2",
            "1.0.0",
            true,
            ts2 * 1000,
        ),
        "198.51.100.2",
        ts2,
        ts2,
    )
    .await;
    assert!(rebound.ok, "rebind failed: {:?}", rebound.message);
    let rebound_output: ClientAuthOutput =
        serde_json::from_value(rebound.data.expect("rebind data")).expect("auth output");
    assert_eq!(rebound_output.entitlement_id, entitlement_id);
    assert_eq!(
        rebound_output.entitlement.expires_at_ms,
        Some(initial_expiry - 600_000),
        "duration entitlement must be deducted exactly unbind_deduct_sec"
    );
    assert_ne!(rebound_output.device_id, first.device_id);

    // Old device is Unbound, new device is Active, counter incremented once.
    let active_devices = env
        .sessions_repo
        .list_active_devices(workspace.id, app.id, entitlement_id)
        .await
        .expect("list active devices");
    assert_eq!(active_devices.len(), 1);
    assert_eq!(active_devices[0].id, rebound_output.device_id);
    let old_device_row = env
        .store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT status FROM device_bindings WHERE id = '{}'",
                first.device_id
            ),
        ))
        .await
        .expect("query old device")
        .expect("old device row");
    let old_device_status: String = old_device_row.try_get_by_index(0).expect("decode status");
    assert_eq!(old_device_status, "unbound");
    let old_session = env
        .sessions_repo
        .get_active_session(workspace.id, app.id, old_session_id)
        .await
        .expect("get old session")
        .expect("old session exists");
    assert_eq!(old_session.state, SessionState::Kicked);
    assert!(env
        .state
        .get_online_session(app.id, old_session_id)
        .await
        .expect("state lookup")
        .is_none());
    let entitlement_after = env
        .store
        .get_entitlement(workspace.id, app.id, entitlement_id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(entitlement_after.unbind_used_count, 1);

    // Subscribers receive the Kick for the old session in milliseconds.
    let kick = tokio::time::timeout(Duration::from_millis(300), kick_receiver.recv())
        .await
        .expect("kick timeout")
        .expect("kick recv");
    assert_eq!(kick.command, HeartbeatCommand::Kick);
    assert_eq!(kick.session_id, Some(old_session_id));

    // Exceeding unbind_max_count is rejected atomically.
    let factors_c = factors_with(app.id, "C");
    let ts3 = now_secs();
    let over_limit = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            key,
            factors_c,
            "198.51.100.3",
            "1.0.0",
            true,
            ts3 * 1000,
        ),
        "198.51.100.3",
        ts3,
        ts3,
    )
    .await;
    assert!(!over_limit.ok);
    assert_eq!(over_limit.code.as_deref(), Some("REBIND_LIMIT_EXCEEDED"));
    let entitlement_still = env
        .store
        .get_entitlement(workspace.id, app.id, entitlement_id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(
        entitlement_still.expires_at_ms,
        Some(initial_expiry - 600_000)
    );
    assert_eq!(entitlement_still.unbind_used_count, 1);

    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "device.rebound")
            .count(),
        1
    );
}

// ---------------------------------------------------------------------------
// 3. Concurrency policy RejectNew vs EvictOldest broadcast
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_concurrency_reject_new_and_evict_oldest_broadcast() {
    let env = setup("concurrency").await;
    let (workspace, app) = seed_app(&env, "ws-conc", "app-conc", |new_app| {
        new_app.concurrency_policy = ConcurrencyPolicy::RejectNew;
    })
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "CON",
        1,
        EntitlementKind::Duration,
        24 * 60 * 60,
        0,
        "pro",
        2,
        1,
    )
    .await;
    let key = &keys[0];
    let now = lizen_domain::now_ms();

    let first = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "A"),
            "198.51.100.10",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("first session");

    // RejectNew blocks the second concurrent session.
    let rejected = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "B"),
            "198.51.100.11",
            "1.0.0",
            false,
            now + 1_000,
        ))
        .await
        .expect_err("second concurrent session must be rejected");
    assert!(matches!(
        rejected,
        DomainError::ConcurrencyLimitReached { max_concurrent: 1 }
    ));

    // Switch the application policy to EvictOldest.
    env.store
        .update_application_policy(
            workspace.id,
            app.id,
            &ApplicationPolicyUpdate {
                concurrency_policy: Some(ConcurrencyPolicy::EvictOldest),
                ..ApplicationPolicyUpdate::default()
            },
        )
        .await
        .expect("update concurrency policy");
    let mut receiver = env.state.subscribe_session_commands(app.id);

    let second = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "B"),
            "198.51.100.11",
            "1.0.0",
            false,
            now + 2_000,
        ))
        .await
        .expect("EvictOldest allows the new session");
    assert_ne!(second.session_id, first.session_id);

    let kick = tokio::time::timeout(Duration::from_millis(300), receiver.recv())
        .await
        .expect("kick timeout")
        .expect("kick recv");
    assert_eq!(kick.command, HeartbeatCommand::Kick);
    assert_eq!(kick.session_id, Some(first.session_id));

    let old_session = env
        .sessions_repo
        .get_active_session(workspace.id, app.id, first.session_id)
        .await
        .expect("get old session")
        .expect("old session exists");
    assert_eq!(old_session.state, SessionState::Kicked);
    let new_session = env
        .sessions_repo
        .get_active_session(workspace.id, app.id, second.session_id)
        .await
        .expect("get new session")
        .expect("new session exists");
    assert_eq!(new_session.state, SessionState::Online);
    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert!(logs.iter().any(|log| log.event_type == "session.evicted"));
}

// ---------------------------------------------------------------------------
// 4. Account register/login/recharge and auth-mode guards
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_account_register_login_recharge_and_auth_mode_guards() {
    let env = setup("accounts").await;
    let (workspace, app) = seed_app(&env, "ws-account", "app-account", |new_app| {
        new_app.auth_mode = AuthMode::LicenseKey;
    })
    .await;
    let now = lizen_domain::now_ms();

    // LicenseKey mode rejects registration and login.
    let register_input = RegisterAccountInput {
        workspace_id: workspace.id,
        app_id: app.id,
        username: "alice".to_owned(),
        email: Some("alice@example.com".to_owned()),
        password: "CorrectHorse!9".to_owned(),
        client_ip: "198.51.100.20".to_owned(),
        now_ms: now,
    };
    let err = env
        .licensing
        .register_account(&register_input)
        .await
        .expect_err("registration must be rejected in LicenseKey mode");
    assert!(matches!(
        err,
        DomainError::AuthModeNotAllowed {
            mode: AuthMode::LicenseKey
        }
    ));
    let login_guard = LoginAccountInput {
        workspace_id: workspace.id,
        app_id: app.id,
        username: "alice".to_owned(),
        password: "CorrectHorse!9".to_owned(),
        plan_code: None,
        hwid_factors: factors_with(app.id, "ACC"),
        client_ip: "198.51.100.20".to_owned(),
        client_version: "1.0.0".to_owned(),
        allow_rebind: false,
        request_offline_lease: false,
        device_label: None,
        now_ms: now,
    };
    let err = env
        .licensing
        .login_with_account(&login_guard)
        .await
        .expect_err("account login must be rejected in LicenseKey mode");
    assert!(matches!(
        err,
        DomainError::AuthModeNotAllowed {
            mode: AuthMode::LicenseKey
        }
    ));

    // Switch to Hybrid.
    env.store
        .update_application_policy(
            workspace.id,
            app.id,
            &ApplicationPolicyUpdate {
                auth_mode: Some(AuthMode::Hybrid),
                ..ApplicationPolicyUpdate::default()
            },
        )
        .await
        .expect("switch to hybrid");

    let subject = env
        .licensing
        .register_account(&register_input)
        .await
        .expect("register account");
    assert_eq!(subject.subject_type, SubjectType::RegisteredUser);
    assert_eq!(subject.username.as_deref(), Some("alice"));
    assert!(subject
        .password_hash
        .as_deref()
        .is_some_and(|hash| hash.starts_with("$argon2id$")));

    // Wrong password is rejected with InvalidCredentials.
    let mut bad_login = login_guard.clone();
    bad_login.now_ms = now + 1_000;
    bad_login.password = "WrongPassword!".to_owned();
    let err = env
        .licensing
        .login_with_account(&bad_login)
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, DomainError::InvalidCredentials));

    // Recharge the registered account with two duration keys (stacking).
    let thirty_days = 30 * 24 * 60 * 60;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "ACC",
        1,
        EntitlementKind::Duration,
        thirty_days,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let recharge_input = RechargeKeyInput {
        workspace_id: workspace.id,
        app_id: app.id,
        subject_id: subject.id,
        license_key: keys[0].clone(),
        session_id: None,
        session_token: None,
        password: Some("CorrectHorse!9".to_owned()),
        client_ip: "198.51.100.20".to_owned(),
        now_ms: now + 2_000,
    };
    let first_recharge = env
        .licensing
        .recharge_account_with_key(&recharge_input)
        .await
        .expect("first recharge");
    assert_eq!(first_recharge.subject.id, subject.id);
    assert_eq!(first_recharge.entitlement.kind, EntitlementKind::Duration);
    let first_expiry = first_recharge.entitlement.expires_at_ms.expect("expiry");
    assert_eq!(first_expiry, now + 2_000 + thirty_days * 1_000);

    let (keys2, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "ACC",
        1,
        EntitlementKind::Duration,
        thirty_days,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let mut second_recharge_input = recharge_input.clone();
    second_recharge_input.license_key = keys2[0].clone();
    second_recharge_input.now_ms = now + 3_000;
    let second_recharge = env
        .licensing
        .recharge_account_with_key(&second_recharge_input)
        .await
        .expect("second recharge stacks");
    assert_eq!(
        second_recharge.entitlement.id,
        first_recharge.entitlement.id
    );
    assert_eq!(
        second_recharge.entitlement.expires_at_ms,
        Some(first_expiry + thirty_days * 1_000)
    );

    // Reusing a key for recharge is rejected.
    let replay = env
        .licensing
        .recharge_account_with_key(&recharge_input)
        .await
        .expect_err("reused key must be rejected");
    assert!(matches!(replay, DomainError::LicenseKeyAlreadyRedeemed));

    // Correct password logs in and locates the active entitlement.
    let mut good_login = login_guard.clone();
    good_login.now_ms = now + 4_000;
    let logged_in = env
        .licensing
        .login_with_account(&good_login)
        .await
        .expect("account login");
    assert_eq!(logged_in.subject_id, subject.id);
    assert_eq!(logged_in.entitlement_id, first_recharge.entitlement.id);
    let subject_after = env
        .store
        .get_subject(workspace.id, app.id, subject.id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject_after.last_login_at_ms, Some(now + 4_000));

    // A single-key direct login with a key used to recharge an account is rejected.
    let direct_login = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "OTHER"),
            "198.51.100.21",
            "1.0.0",
            false,
            now + 5_000,
        ))
        .await
        .expect_err("account-recharge key cannot be used for direct key login");
    assert!(matches!(
        direct_login,
        DomainError::LicenseKeyAlreadyRedeemed
    ));

    // Banned subject is rejected even with the correct password.
    env.store
        .update_subject_status(
            workspace.id,
            app.id,
            subject.id,
            SubjectStatus::Banned,
            Some("abuse"),
        )
        .await
        .expect("ban subject");
    let mut banned_login = login_guard.clone();
    banned_login.now_ms = now + 6_000;
    let err = env
        .licensing
        .login_with_account(&banned_login)
        .await
        .expect_err("banned subject must be rejected");
    assert!(matches!(
        err,
        DomainError::SubjectSuspended {
            status: SubjectStatus::Banned
        }
    ));

    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert!(logs
        .iter()
        .any(|log| log.event_type == "subject.registered"));
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "key.recharged")
            .count(),
        2
    );
}

// ---------------------------------------------------------------------------
// 5. Heartbeat rotation, version update, and token-clone auto-kill
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_heartbeat_rotation_version_update_and_token_clone_autokill() {
    let env = setup("heartbeat").await;
    let (workspace, app) = seed_app(&env, "ws-heartbeat", "app-heartbeat", |new_app| {
        new_app.min_supported_version = Some("2.0.0".to_owned());
        new_app.latest_version = Some("2.1.0".to_owned());
        new_app.announcement_md = Some("Scheduled maintenance".to_owned());
    })
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "HBT",
        1,
        EntitlementKind::Duration,
        24 * 60 * 60,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let now = lizen_domain::now_ms();
    let activated = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "HB"),
            "198.51.100.30",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("activate");
    let session_id = activated.session_id;
    let token_0 = activated.session_token.clone();

    // Heartbeat #1: seq 0 -> 1, old client version below min supported.
    let beat_1 = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id,
            session_token: token_0.clone(),
            rotation_seq: 0,
            client_ip: "198.51.100.30".to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: now + 1_000,
        })
        .await
        .expect("first heartbeat");
    assert_eq!(beat_1.rotation_seq, 1);
    assert_ne!(beat_1.session_token, token_0);
    assert!(beat_1.commands.contains(&HeartbeatCommand::Ok));
    assert!(beat_1.commands.contains(&HeartbeatCommand::UpdateRequired));
    assert!(beat_1.commands.contains(&HeartbeatCommand::Announcement));
    let token_1 = beat_1.session_token.clone();

    // Heartbeat #2: seq 1 -> 2, up-to-date client version.
    let beat_2 = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id,
            session_token: token_1.clone(),
            rotation_seq: 1,
            client_ip: "198.51.100.30".to_owned(),
            client_version: "2.0.0".to_owned(),
            now_ms: now + 2_000,
        })
        .await
        .expect("second heartbeat");
    assert_eq!(beat_2.rotation_seq, 2);
    assert!(beat_2.commands.contains(&HeartbeatCommand::Ok));
    assert!(!beat_2.commands.contains(&HeartbeatCommand::UpdateRequired));
    assert!(beat_2.commands.contains(&HeartbeatCommand::Announcement));
    let token_2 = beat_2.session_token.clone();
    assert_ne!(token_2, token_1);

    // A random/unknown token presented at the CURRENT sequence is a plain
    // conflict and must not kick the live session (prevents unauthenticated
    // kick amplification).
    let random_token = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id,
            session_token: "not-a-valid-session-token".to_owned(),
            rotation_seq: 2,
            client_ip: "198.51.100.30".to_owned(),
            client_version: "2.0.0".to_owned(),
            now_ms: now + 2_500,
        })
        .await
        .expect_err("random token must be rejected");
    assert!(matches!(random_token, DomainError::SessionRotationConflict));
    let still_online = env
        .sessions_repo
        .get_active_session(workspace.id, app.id, session_id)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(still_online.state, SessionState::Online);

    // Replaying the old token_0 must immediately trigger clone auto-kill.
    let mut kick_receiver = env.state.subscribe_session_commands(app.id);
    let replay = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id,
            session_token: token_0,
            rotation_seq: 0,
            client_ip: "198.51.100.30".to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: now + 3_000,
        })
        .await
        .expect_err("token replay must be rejected");
    assert!(matches!(replay, DomainError::SessionRotationConflict));

    let session = env
        .sessions_repo
        .get_active_session(workspace.id, app.id, session_id)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(session.state, SessionState::Kicked);
    assert!(env
        .state
        .get_online_session(app.id, session_id)
        .await
        .expect("state lookup")
        .is_none());
    let kick = tokio::time::timeout(Duration::from_millis(300), kick_receiver.recv())
        .await
        .expect("kick timeout")
        .expect("kick recv");
    assert_eq!(kick.command, HeartbeatCommand::Kick);
    assert_eq!(kick.session_id, Some(session_id));

    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert!(logs
        .iter()
        .any(|log| log.event_type == "session.token_clone_detected"));

    // Even the most recent token can no longer rotate once the session is kicked.
    let after_kick = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id,
            session_token: token_2,
            rotation_seq: 2,
            client_ip: "198.51.100.30".to_owned(),
            client_version: "2.0.0".to_owned(),
            now_ms: now + 4_000,
        })
        .await
        .expect_err("kicked session cannot heartbeat");
    assert!(matches!(after_kick, DomainError::SessionRotationConflict));
}

// ---------------------------------------------------------------------------
// 6. Wire gateway replay and clock-skew signed responses
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_wire_gateway_replay_and_clock_skew_signed_responses() {
    let env = setup("replay-skew").await;
    let (workspace, app) = seed_app(&env, "ws-wire-replay", "app-wire-replay", |_| {}).await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "RPL",
        1,
        EntitlementKind::Duration,
        24 * 60 * 60,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let sign_pub = AppSignPublicKey::from_base64url(&app.sign_pub_key).expect("sign pub");
    let kex_pub = AppKexPublicKey::from_base64url(&app.kex_pub_key).expect("kex pub");
    let now = now_secs();

    // Build one request envelope and submit it twice.
    let payload = activate_input(
        workspace.id,
        app.id,
        &keys[0],
        factors_with(app.id, "RPL"),
        "198.51.100.40",
        "1.0.0",
        false,
        now * 1000,
    );
    let request = RpcRequest {
        op: "activate_key".to_owned(),
        sdk_version: "lizen-sdk-rust/0.1.0".to_owned(),
        payload,
    };
    let (envelope, client_session) =
        seal_json_request(app.id, &kex_pub, sign_pub, now, &request).expect("seal request");
    let first_response: ResponseEnvelope = env
        .gateway
        .handle_request_envelope(&envelope, "198.51.100.40", now)
        .await
        .expect("first submission");
    assert_eq!(first_response.v, 1);
    // Do not open the first response: reuse the same single-use client session
    // to authenticate the signed REPLAY_DETECTED response to the second call.
    let second_response: ResponseEnvelope = env
        .gateway
        .handle_request_envelope(&envelope, "198.51.100.40", now)
        .await
        .expect("second submission");
    let replay: RpcResponse<serde_json::Value> = client_session
        .open_json_response(&second_response)
        .expect("signed replay response must verify and decrypt");
    assert!(!replay.ok);
    assert_eq!(replay.code.as_deref(), Some("REPLAY_DETECTED"));
    assert_eq!(replay.server_ts, Some(now));
    assert!(audit_events(&env, workspace.id, Some(app.id))
        .await
        .iter()
        .any(|log| log.event_type == "proto.replay_blocked"));

    // A request 120 seconds off must get a properly signed CLOCK_SKEW error
    // with the authoritative server timestamp.
    let skewed_ts = now - 120;
    let skew_request = RpcRequest {
        op: "activate_key".to_owned(),
        sdk_version: "lizen-sdk-rust/0.1.0".to_owned(),
        payload: activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "RPL"),
            "198.51.100.40",
            "1.0.0",
            false,
            skewed_ts * 1000,
        ),
    };
    let (skew_envelope, skew_session) =
        seal_json_request(app.id, &kex_pub, sign_pub, skewed_ts, &skew_request)
            .expect("seal skewed request");
    let skew_response = env
        .gateway
        .handle_request_envelope(&skew_envelope, "198.51.100.40", now)
        .await
        .expect("clock skew handled");
    let skew: RpcResponse<serde_json::Value> = skew_session
        .open_json_response(&skew_response)
        .expect("signed clock skew response must verify and decrypt");
    assert!(!skew.ok);
    assert_eq!(skew.code.as_deref(), Some("CLOCK_SKEW"));
    assert_eq!(skew.server_ts, Some(now));
}

// ---------------------------------------------------------------------------
// 7. Mandatory admin 2FA enrollment and TOTP anti-replay
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_mandatory_admin_2fa_enrollment_and_totp_anti_replay() {
    let env = setup("admin-2fa").await;
    let now = now_secs();
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    let admin = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap admin");
    assert_eq!(admin.role, AdminRole::PlatformAdmin);
    assert!(admin.totp_secret_enc.is_none());
    let workspace = env
        .store
        .get_workspace_by_slug("default")
        .await
        .expect("get default workspace")
        .expect("default workspace auto-created");
    assert_eq!(workspace.plan_tier, PlanTier::SelfHosted);

    // Wrong password is rejected.
    let wrong = env
        .admin_auth
        .start_admin_login("root@example.com", "wrong-password", "198.51.100.50")
        .await
        .expect_err("wrong admin password must fail");
    assert!(matches!(wrong, DomainError::InvalidCredentials));
    // Unknown account goes through the dummy-hash path and fails identically.
    let unknown = env
        .admin_auth
        .start_admin_login("nobody@example.com", "whatever", "198.51.100.50")
        .await
        .expect_err("unknown email must fail");
    assert!(matches!(unknown, DomainError::InvalidCredentials));

    // First successful password step demands mandatory 2FA enrollment.
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.50")
        .await
        .expect("password step");
    let step_debug = format!("{step:?}");
    let (admin_id, pending_secret, otpauth_uri) = match step {
        AdminLoginStep::RequiresTwoFactorEnrollment {
            admin_id,
            totp_secret,
            otpauth_uri,
        } => (admin_id, totp_secret, otpauth_uri),
        other @ AdminLoginStep::RequiresTwoFactorVerification { .. } => {
            panic!("expected enrollment step, got {other:?}")
        }
    };
    // Debug output must not leak the pending TOTP secret through either field.
    assert!(!step_debug.contains(&pending_secret));
    assert!(!step_debug.contains("secret="));
    assert_eq!(admin_id, admin.id);
    assert!(otpauth_uri.starts_with("otpauth://totp/Lizen:root%40example.com?secret="));
    assert!(otpauth_uri.contains("&issuer=Lizen&digits=6&period=30"));

    // An invalid code must not enroll 2FA.
    let good_code = env.totp.generate_code(&pending_secret, now).expect("code");
    let mut bad_digits: Vec<char> = good_code.chars().collect();
    bad_digits[0] = if bad_digits[0] == '0' { '1' } else { '0' };
    let wrong_code: String = bad_digits.into_iter().collect();
    let err = env
        .admin_auth
        .confirm_totp_enrollment(admin_id, &pending_secret, &wrong_code, now, "198.51.100.50")
        .await
        .expect_err("wrong TOTP code must be rejected");
    assert!(matches!(err, DomainError::InvalidTwoFactorCode));
    let not_enrolled = env
        .store
        .find_admin_by_id(admin_id)
        .await
        .expect("find admin")
        .expect("admin exists");
    assert!(
        not_enrolled.totp_secret_enc.is_none(),
        "failed enrollment must not persist TOTP secret"
    );

    // Enroll with a valid code.
    let enrolled = env
        .admin_auth
        .confirm_totp_enrollment(admin_id, &pending_secret, &good_code, now, "198.51.100.50")
        .await
        .expect("confirm enrollment");
    assert!(enrolled
        .totp_secret_enc
        .as_deref()
        .is_some_and(|enc| enc.starts_with("v1:k1:")));

    // Next login now requires TOTP verification.
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.50")
        .await
        .expect("password step after enrollment");
    assert!(matches!(
        step,
        AdminLoginStep::RequiresTwoFactorVerification {
            admin_id: id,
            has_totp: true,
            has_passkey: false,
        } if id == admin_id
    ));

    // A fresh code for the next time step passes once, then its replay fails.
    let verify_time = now + 30;
    let fresh_code = env
        .totp
        .generate_code(&pending_secret, verify_time)
        .expect("fresh code");
    let verified = env
        .admin_auth
        .verify_admin_totp(admin_id, &fresh_code, verify_time, "198.51.100.50")
        .await
        .expect("first verification succeeds");
    assert_eq!(verified.id, admin_id);
    // The verification challenge is single-use: a second call without a fresh
    // password step is rejected as TwoFactorRequired.
    let without_challenge = env
        .admin_auth
        .verify_admin_totp(admin_id, &fresh_code, verify_time, "198.51.100.50")
        .await
        .expect_err("verification without a password challenge must fail");
    assert!(matches!(
        without_challenge,
        DomainError::TwoFactorRequired | DomainError::ReplayDetected
    ));
    // Start a fresh password step, then replay the previously used TOTP code:
    // the TOTP time step itself was consumed and must be rejected as replay.
    let new_challenge = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.50")
        .await
        .expect("fresh password step");
    assert!(matches!(
        new_challenge,
        AdminLoginStep::RequiresTwoFactorVerification { .. }
    ));
    let replay = env
        .admin_auth
        .verify_admin_totp(admin_id, &fresh_code, verify_time, "198.51.100.50")
        .await
        .expect_err("replayed TOTP code must be rejected");
    assert!(matches!(replay, DomainError::ReplayDetected));

    // The login code from enrollment was also consumed by enrollment; the
    // pending verification from above is still active for this attempt.
    let replay_enrollment_code = env
        .admin_auth
        .verify_admin_totp(admin_id, &good_code, now, "198.51.100.50")
        .await
        .expect_err("code consumed during enrollment cannot be replayed");
    assert!(matches!(
        replay_enrollment_code,
        DomainError::ReplayDetected
    ));

    // Audit records exist for bootstrap, enrollment, and login success.
    let logs = audit_events(&env, workspace.id, None).await;
    for expected in [
        "admin.bootstrap",
        "admin.totp_enrolled",
        "admin.login_success",
    ] {
        assert!(
            logs.iter().any(|log| log.event_type == expected),
            "missing audit event {expected}"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. Offline lease issuance and local proto verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_offline_lease_issuance_and_local_proto_verify() {
    let env = setup("offline-lease").await;
    let (workspace, app) = seed_app(&env, "ws-lease", "app-lease", |new_app| {
        new_app.offline_lease_max_sec = 3_600;
        new_app.hwid_match_mode = HwidMatchMode::Fuzzy { threshold_pct: 70 };
    })
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "LIC",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let now = lizen_domain::now_ms();
    let factors = factors_with(app.id, "LEASE");
    let activated = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors.clone(),
            "198.51.100.60",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("activate key");
    let entitlement_id = activated.entitlement_id;

    // Requested duration above the app cap is rejected.
    let over_cap = IssueOfflineLeaseInput {
        workspace_id: workspace.id,
        app_id: app.id,
        entitlement_id,
        hwid_factors: factors.clone(),
        duration_sec: Some(7_200),
        allow_perpetual: false,
        features: Vec::new(),
        custom_meta: BTreeMap::new(),
        now_ms: now,
    };
    let err = env
        .sessions
        .issue_offline_lease(&over_cap)
        .await
        .expect_err("duration above offline_lease_max_sec must fail");
    assert!(matches!(err, DomainError::InvalidInput(_)));

    let input = IssueOfflineLeaseInput {
        workspace_id: workspace.id,
        app_id: app.id,
        entitlement_id,
        hwid_factors: factors.clone(),
        duration_sec: Some(1_800),
        allow_perpetual: false,
        features: vec!["pro".to_owned(), "export".to_owned()],
        custom_meta: BTreeMap::new(),
        now_ms: now,
    };
    let lease = env
        .sessions
        .issue_offline_lease(&input)
        .await
        .expect("issue lease");
    assert!(lease.starts_with("LIZEN-LEASE-V1."));

    // Zero-network client-side verification with the public key only.
    let sign_pub = AppSignPublicKey::from_base64url(&app.sign_pub_key).expect("sign pub");
    let now_s = now.div_euclid(1_000);
    let verified = verify_offline_lease(&lease, app.id, &sign_pub, &factors, now_s, None, 0)
        .expect("offline verification");
    assert_eq!(verified.payload.entitlement_id, entitlement_id);
    assert_eq!(verified.payload.app_id, app.id);
    assert_eq!(verified.payload.features, vec!["pro", "export"]);
    assert_eq!(verified.payload.expires_at, Some(now_s + 1_800));
    assert_eq!(
        verified.payload.hwid_mode,
        HwidMatchMode::Fuzzy { threshold_pct: 70 }
    );
    assert!(verified.hwid_match.matched);

    // A different device fails HWID verification; tampering fails signature check.
    let other_factors = factors_with(app.id, "OTHER");
    assert!(
        verify_offline_lease(&lease, app.id, &sign_pub, &other_factors, now_s, None, 0).is_err()
    );
    let tampered = format!("{lease}X");
    assert!(verify_offline_lease(&tampered, app.id, &sign_pub, &factors, now_s, None, 0).is_err());

    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert!(logs.iter().any(|log| log.event_type == "lease.issued"));
}

// ---------------------------------------------------------------------------
// 9. Blacklist enforcement and atomic usage consumption
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_blacklist_enforcement_and_atomic_usage_consumption() {
    let env = setup("blacklist-usage").await;
    let (workspace, app) = seed_app(&env, "ws-bl", "app-bl", |_| {}).await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "BLK",
        2,
        EntitlementKind::Duration,
        24 * 60 * 60,
        0,
        "pro",
        1,
        1,
    )
    .await;
    let now = lizen_domain::now_ms();

    // IP blacklist blocks activation.
    env.security
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            "203.0.113.50",
        ))
        .await
        .expect("add ip blacklist");
    let factors_a = factors_with(app.id, "BLKA");
    let blocked_ip = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_a.clone(),
            "203.0.113.50",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect_err("blacklisted IP must be rejected");
    assert!(matches!(
        blocked_ip,
        DomainError::Blacklisted {
            target_type: BlacklistTargetType::Ip
        }
    ));

    // Activation from a clean IP succeeds; then blacklisting that IP blocks
    // heartbeat for the live session.
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_a,
            "198.51.100.70",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("activation from clean IP");
    env.security
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            "198.51.100.70",
        ))
        .await
        .expect("blacklist live session IP");
    let blocked_heartbeat = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: session.session_token.clone(),
            rotation_seq: 0,
            client_ip: "198.51.100.70".to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: now + 1_000,
        })
        .await
        .expect_err("blacklisted IP must be rejected on heartbeat");
    assert!(matches!(
        blocked_heartbeat,
        DomainError::Blacklisted {
            target_type: BlacklistTargetType::Ip
        }
    ));

    // HWID factor blacklist blocks activation of a device carrying that digest.
    let factors_b = factors_with(app.id, "BLKB");
    let blacklisted_digest = factors_b
        .get("board_uuid")
        .expect("board_uuid digest")
        .clone();
    env.security
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::HwidFactor,
            blacklisted_digest,
        ))
        .await
        .expect("add hwid blacklist");
    let blocked_hwid = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[1],
            factors_b,
            "198.51.100.71",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect_err("blacklisted HWID factor must be rejected");
    assert!(matches!(
        blocked_hwid,
        DomainError::Blacklisted {
            target_type: BlacklistTargetType::HwidFactor
        }
    ));

    // Usage-count key: 10 uses under 20 concurrent consumers consumes exactly 10.
    let (usage_keys, usage_rows) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "USE",
        1,
        EntitlementKind::UsageCount,
        0,
        10,
        "usage",
        1,
        1,
    )
    .await;
    assert_eq!(usage_rows[0].grant_uses, 10);
    let usage_session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &usage_keys[0],
            factors_with(app.id, "USAGE"),
            "198.51.100.72",
            "1.0.0",
            false,
            now,
        ))
        .await
        .expect("activate usage key");
    assert_eq!(usage_session.entitlement.remaining_uses, 10);

    let sessions = Arc::clone(&env.sessions);
    let contenders = 20_usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for _ in 0..contenders {
        let sessions = Arc::clone(&sessions);
        let barrier = Arc::clone(&barrier);
        let input = ConsumeUsageInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: usage_session.session_id,
            session_token: usage_session.session_token.clone(),
            amount: 1,
            request_id: None,
            now_ms: now + 1_500,
        };
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            sessions.consume_usage(&input).await
        }));
    }
    let mut successes = 0_usize;
    let mut quota_errors = 0_usize;
    let mut unexpected = Vec::new();
    for handle in handles {
        match handle.await.expect("join consumer") {
            Ok(_) => successes += 1,
            Err(DomainError::InsufficientUsageQuota {
                remaining,
                requested,
            }) => {
                assert_eq!(remaining, 0);
                assert_eq!(requested, 1);
                quota_errors += 1;
            }
            Err(other) => unexpected.push(other.to_string()),
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected usage errors: {unexpected:?}"
    );
    assert_eq!(successes, 10, "exactly 10 of 20 consumers must succeed");
    assert_eq!(quota_errors, 10, "the other 10 must see quota exhaustion");

    let entitlement_after = env
        .store
        .get_entitlement(workspace.id, app.id, usage_session.entitlement_id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(entitlement_after.remaining_uses, 0);

    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "entitlement.usage_consumed")
            .count(),
        10
    );
}

// ---------------------------------------------------------------------------
// 10. Audit hardening regressions: 2FA bypass, unauthenticated recharge,
//     concurrent device/concurrency limits, rebind expiry boundary.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_audit_hardening_admin_2fa_overwrite_and_rate_limit() {
    let env = setup("hardening-2fa").await;
    let now = now_secs();
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    let admin = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap");
    // A second bootstrap must be rejected by the initialized guard.
    let duplicate = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect_err("second bootstrap must be rejected");
    assert!(matches!(duplicate, DomainError::AlreadyExists { .. }));

    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.80")
        .await
        .expect("enrollment step");
    let (admin_id, pending_secret) = match step {
        AdminLoginStep::RequiresTwoFactorEnrollment {
            admin_id,
            totp_secret,
            ..
        } => (admin_id, totp_secret),
        other @ AdminLoginStep::RequiresTwoFactorVerification { .. } => {
            panic!("expected enrollment, got {other:?}")
        }
    };
    let code = env.totp.generate_code(&pending_secret, now).expect("code");
    let enrolled = env
        .admin_auth
        .confirm_totp_enrollment(admin_id, &pending_secret, &code, now, "198.51.100.80")
        .await
        .expect("enroll");
    let original_ciphertext = enrolled.totp_secret_enc.clone();
    assert!(original_ciphertext.is_some());

    // Attacker-chosen secret cannot be used without a server-issued pending
    // enrollment (no password step).
    let attacker_secret = env.totp.generate_secret().expect("attacker secret");
    let attacker_time = now + 60;
    let attacker_code = env
        .totp
        .generate_code(&attacker_secret, attacker_time)
        .expect("attacker code");
    let err = env
        .admin_auth
        .confirm_totp_enrollment(
            admin_id,
            &attacker_secret,
            &attacker_code,
            attacker_time,
            "198.51.100.81",
        )
        .await
        .expect_err("overwrite without password step must fail");
    assert!(matches!(
        err,
        DomainError::TwoFactorEnrollmentRequired | DomainError::TwoFactorRequired
    ));

    // Even after a password step (now requiring verification, not enrollment),
    // overwriting the enrolled TOTP secret is rejected.
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.80")
        .await
        .expect("verification step");
    assert!(matches!(
        step,
        AdminLoginStep::RequiresTwoFactorVerification { has_totp: true, .. }
    ));
    let err = env
        .admin_auth
        .confirm_totp_enrollment(
            admin_id,
            &attacker_secret,
            &attacker_code,
            attacker_time,
            "198.51.100.81",
        )
        .await
        .expect_err("overwrite of enrolled TOTP must fail");
    assert!(matches!(err, DomainError::TwoFactorRequired));
    let still_enrolled = env
        .store
        .find_admin_by_id(admin_id)
        .await
        .expect("find admin")
        .expect("admin exists");
    assert_eq!(still_enrolled.totp_secret_enc, original_ciphertext);

    // Attacker code is checked against the original secret and rejected.
    let err = env
        .admin_auth
        .verify_admin_totp(admin_id, &attacker_code, attacker_time, "198.51.100.81")
        .await
        .expect_err("attacker code must not verify");
    assert!(matches!(err, DomainError::InvalidTwoFactorCode));

    // Brute-forcing TOTP codes is rate limited per account/IP.
    let mut rate_limited = 0_usize;
    let mut invalid = 0_usize;
    for offset in 0..20_i64 {
        let err = env
            .admin_auth
            .verify_admin_totp(admin_id, "000000", now + offset, "198.51.100.82")
            .await
            .expect_err("wrong code");
        match err {
            DomainError::RateLimited { .. } => rate_limited += 1,
            DomainError::InvalidTwoFactorCode => invalid += 1,
            _ => {}
        }
    }
    assert!(invalid >= 1, "wrong codes should be reported as invalid");
    assert!(rate_limited >= 1, "TOTP brute force must be rate limited");
    let logs = audit_events(&env, admin.workspace_id.unwrap_or_default(), None).await;
    assert!(logs.iter().any(|log| log.event_type == "admin.totp_failed"));
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.bootstrap")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_audit_hardening_recharge_auth_and_concurrency_limits() {
    let env = setup("hardening-auth").await;
    let (workspace, app) = seed_app(&env, "ws-hard", "app-hard", |new_app| {
        new_app.auth_mode = AuthMode::Hybrid;
        new_app.concurrency_policy = ConcurrencyPolicy::RejectNew;
    })
    .await;
    let now = lizen_domain::now_ms();

    // --- Recharge requires ownership proof (password or session token) ---
    let register = RegisterAccountInput {
        workspace_id: workspace.id,
        app_id: app.id,
        username: "hardening".to_owned(),
        email: Some("hardening@example.com".to_owned()),
        password: "CorrectHorse!9".to_owned(),
        client_ip: "198.51.100.90".to_owned(),
        now_ms: now,
    };
    let subject = env
        .licensing
        .register_account(&register)
        .await
        .expect("register hardening account");
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "HRD",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "wire",
        1,
        1,
    )
    .await;
    let base_recharge = RechargeKeyInput {
        workspace_id: workspace.id,
        app_id: app.id,
        subject_id: subject.id,
        license_key: keys[0].clone(),
        session_id: None,
        session_token: None,
        password: None,
        client_ip: "198.51.100.90".to_owned(),
        now_ms: now + 1_000,
    };
    let unauth = env
        .licensing
        .recharge_account_with_key(&base_recharge)
        .await
        .expect_err("recharge without ownership proof must fail");
    assert!(matches!(unauth, DomainError::InvalidCredentials));
    let mut wrong_password = base_recharge.clone();
    wrong_password.password = Some("WrongPassword!".to_owned());
    let err = env
        .licensing
        .recharge_account_with_key(&wrong_password)
        .await
        .expect_err("wrong account password must fail");
    assert!(matches!(err, DomainError::InvalidCredentials));
    // The rejected attempts did not consume the key.
    let stored_key = env
        .store
        .find_license_key_by_hash(workspace.id, app.id, &hash_license_key(app.id, &keys[0]))
        .await
        .expect("find key")
        .expect("key exists");
    assert_eq!(stored_key.status, LicenseKeyStatus::Unused);

    // --- Wire register/recharge responses never expose password_hash/key_hash ---
    let ts = now_secs();
    let wire_register = RegisterAccountInput {
        workspace_id: Uuid::nil(),
        app_id: Uuid::nil(),
        username: "wireuser".to_owned(),
        email: Some("wire@example.com".to_owned()),
        password: "WirePass!123".to_owned(),
        client_ip: String::new(),
        now_ms: 0,
    };
    let response = rpc_call(
        &env,
        &app,
        "register",
        &wire_register,
        "198.51.100.91",
        ts,
        ts,
    )
    .await;
    assert!(response.ok, "wire register failed: {:?}", response.message);
    let data = response.data.expect("register data");
    assert!(data.get("password_hash").is_none());
    assert!(!data.to_string().contains("$argon2"));
    let wire_subject_id = Uuid::parse_str(data["id"].as_str().expect("subject id")).expect("uuid");

    let mut wire_recharge = base_recharge.clone();
    wire_recharge.subject_id = wire_subject_id;
    let response = rpc_call(
        &env,
        &app,
        "recharge_key",
        &wire_recharge,
        "198.51.100.91",
        ts,
        ts,
    )
    .await;
    assert!(!response.ok);
    assert_eq!(response.code.as_deref(), Some("INVALID_CREDENTIALS"));

    wire_recharge.password = Some("WirePass!123".to_owned());
    let ts2 = now_secs();
    let response = rpc_call(
        &env,
        &app,
        "recharge_key",
        &wire_recharge,
        "198.51.100.91",
        ts2,
        ts2,
    )
    .await;
    assert!(response.ok, "wire recharge failed: {:?}", response.message);
    let data = response.data.expect("recharge data");
    assert!(data.get("password_hash").is_none());
    assert!(data.get("key_hash").is_none());
    assert!(!data.to_string().contains("$argon2"));
    assert_eq!(data["entitlement"]["plan_code"], "wire");
    assert_eq!(data["entitlement"]["max_devices"], 1);

    // --- Concurrent login cannot exceed max_concurrent ---
    let register_conc = RegisterAccountInput {
        username: "conc_user".to_owned(),
        email: None,
        password: "ConcPassword!1".to_owned(),
        ..register.clone()
    };
    let conc_subject = env
        .licensing
        .register_account(&register_conc)
        .await
        .expect("register conc");
    let (conc_keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "CNC",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "conc",
        2,
        1,
    )
    .await;
    env.licensing
        .recharge_account_with_key(&RechargeKeyInput {
            workspace_id: workspace.id,
            app_id: app.id,
            subject_id: conc_subject.id,
            license_key: conc_keys[0].clone(),
            session_id: None,
            session_token: None,
            password: Some("ConcPassword!1".to_owned()),
            client_ip: "198.51.100.92".to_owned(),
            now_ms: now + 2_000,
        })
        .await
        .expect("recharge conc");

    let contenders = 8_usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for index in 0..contenders {
        let licensing = Arc::clone(&env.licensing);
        let barrier = Arc::clone(&barrier);
        let factors = factors_with(app.id, "CONC");
        let ip = format!("198.51.100.{}", 101 + index);
        handles.push(tokio::spawn(async move {
            let input = LoginAccountInput {
                workspace_id: workspace.id,
                app_id: app.id,
                username: "conc_user".to_owned(),
                password: "ConcPassword!1".to_owned(),
                plan_code: Some("conc".to_owned()),
                hwid_factors: factors,
                client_ip: ip,
                client_version: "2.0.0".to_owned(),
                allow_rebind: false,
                request_offline_lease: false,
                device_label: None,
                now_ms: now + 10_000,
            };
            barrier.wait().await;
            licensing.login_with_account(&input).await
        }));
    }
    let mut conc_success = 0_usize;
    let mut conc_limit = 0_usize;
    let mut conc_other = Vec::new();
    for handle in handles {
        match handle.await.expect("join conc") {
            Ok(_) => conc_success += 1,
            Err(DomainError::ConcurrencyLimitReached { .. }) => conc_limit += 1,
            Err(other) => conc_other.push(other.to_string()),
        }
    }
    assert!(
        conc_other.is_empty(),
        "unexpected conc errors: {conc_other:?}"
    );
    assert_eq!(
        conc_success, 1,
        "RejectNew must allow only one concurrent login"
    );
    assert_eq!(conc_limit, contenders - 1);
    let conc_entitlements = env
        .store
        .list_entitlements_by_subject(workspace.id, app.id, conc_subject.id)
        .await
        .expect("list conc entitlements");
    assert_eq!(conc_entitlements.len(), 1);
    let conc_ent_id = conc_entitlements[0].id;
    let conc_devices = env
        .store
        .list_active_devices(workspace.id, app.id, conc_ent_id)
        .await
        .expect("list conc devices");
    assert_eq!(conc_devices.len(), 1);
    let conc_sessions = env
        .store
        .list_active_sessions_by_entitlement(workspace.id, app.id, conc_ent_id)
        .await
        .expect("list conc sessions");
    assert_eq!(conc_sessions.len(), 1);

    // A rejected RejectNew login with a brand-new device must not leave a
    // device binding behind.
    let rejected = env
        .licensing
        .login_with_account(&LoginAccountInput {
            workspace_id: workspace.id,
            app_id: app.id,
            username: "conc_user".to_owned(),
            password: "ConcPassword!1".to_owned(),
            plan_code: Some("conc".to_owned()),
            hwid_factors: factors_with(app.id, "BRANDNEW"),
            client_ip: "198.51.100.120".to_owned(),
            client_version: "2.0.0".to_owned(),
            allow_rebind: false,
            request_offline_lease: false,
            device_label: None,
            now_ms: now + 11_000,
        })
        .await
        .expect_err("RejectNew must reject");
    assert!(matches!(
        rejected,
        DomainError::ConcurrencyLimitReached { .. }
    ));
    let conc_devices_after = env
        .store
        .list_active_devices(workspace.id, app.id, conc_ent_id)
        .await
        .expect("list conc devices after reject");
    assert_eq!(
        conc_devices_after.len(),
        1,
        "rejected login must not consume a device slot"
    );

    // --- Concurrent login cannot exceed max_devices ---
    let register_dev = RegisterAccountInput {
        username: "dev_user".to_owned(),
        email: None,
        password: "DevPassword!12".to_owned(),
        ..register.clone()
    };
    let dev_subject = env
        .licensing
        .register_account(&register_dev)
        .await
        .expect("register dev");
    let (dev_keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "DEV",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "dev",
        2,
        5,
    )
    .await;
    env.licensing
        .recharge_account_with_key(&RechargeKeyInput {
            workspace_id: workspace.id,
            app_id: app.id,
            subject_id: dev_subject.id,
            license_key: dev_keys[0].clone(),
            session_id: None,
            session_token: None,
            password: Some("DevPassword!12".to_owned()),
            client_ip: "198.51.100.93".to_owned(),
            now_ms: now + 3_000,
        })
        .await
        .expect("recharge dev");
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for index in 0..contenders {
        let licensing = Arc::clone(&env.licensing);
        let barrier = Arc::clone(&barrier);
        let factors = factors_with(app.id, &format!("DEV{index}"));
        let ip = format!("198.51.100.{}", 130 + index);
        handles.push(tokio::spawn(async move {
            let input = LoginAccountInput {
                workspace_id: workspace.id,
                app_id: app.id,
                username: "dev_user".to_owned(),
                password: "DevPassword!12".to_owned(),
                plan_code: Some("dev".to_owned()),
                hwid_factors: factors,
                client_ip: ip,
                client_version: "2.0.0".to_owned(),
                allow_rebind: false,
                request_offline_lease: false,
                device_label: None,
                now_ms: now + 20_000,
            };
            barrier.wait().await;
            licensing.login_with_account(&input).await
        }));
    }
    let mut dev_success = 0_usize;
    let mut dev_limit = 0_usize;
    let mut dev_other = Vec::new();
    for handle in handles {
        match handle.await.expect("join dev") {
            Ok(_) => dev_success += 1,
            Err(DomainError::DeviceLimitReached { .. }) => dev_limit += 1,
            Err(other) => dev_other.push(other.to_string()),
        }
    }
    assert!(dev_other.is_empty(), "unexpected dev errors: {dev_other:?}");
    assert_eq!(
        dev_success, 2,
        "max_devices=2 must cap concurrent device creation"
    );
    assert_eq!(dev_limit, contenders - 2);
    let dev_entitlements = env
        .store
        .list_entitlements_by_subject(workspace.id, app.id, dev_subject.id)
        .await
        .expect("list dev entitlements");
    let dev_ent_id = dev_entitlements[0].id;
    let dev_devices = env
        .store
        .list_active_devices(workspace.id, app.id, dev_ent_id)
        .await
        .expect("list dev devices");
    assert_eq!(dev_devices.len(), 2);
    let dev_sessions = env
        .store
        .list_active_sessions_by_entitlement(workspace.id, app.id, dev_ent_id)
        .await
        .expect("list dev sessions");
    assert_eq!(dev_sessions.len(), 2);

    // --- apply_rebind_atomic rejects deductions that would expire the entitlement ---
    let (_boundary_plaintext, boundary_rows) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "BND",
        1,
        EntitlementKind::Duration,
        500,
        0,
        "boundary",
        1,
        1,
    )
    .await;
    let redeemed = env
        .store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(
            workspace.id,
            app.id,
            boundary_rows[0].id,
        ))
        .await
        .expect("redeem boundary key");
    let old_binding = env
        .store
        .create_device_binding(&NewDeviceBinding::new(
            workspace.id,
            app.id,
            redeemed.entitlement.id,
            factors_with(app.id, "OLD"),
        ))
        .await
        .expect("old binding");
    let expiry_before = redeemed.entitlement.expires_at_ms;
    let rebind_request = ApplyRebindRequest {
        workspace_id: workspace.id,
        app_id: app.id,
        entitlement_id: redeemed.entitlement.id,
        old_device_id: old_binding.id,
        new_factor_hashes: factors_with(app.id, "NEW"),
        new_device_label: None,
        new_last_ip: None,
        max_unbind_count: 5,
        deduct_sec: 600,
        now_ms: lizen_domain::now_ms(),
    };
    let err = env
        .store
        .apply_rebind_atomic(&rebind_request)
        .await
        .expect_err("deduction beyond remaining lifetime must be rejected");
    assert!(matches!(err, DomainError::EntitlementExpired));
    let after = env
        .store
        .get_entitlement(workspace.id, app.id, redeemed.entitlement.id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(after.unbind_used_count, 0);
    assert_eq!(after.expires_at_ms, expiry_before);
    let devices_after = env
        .store
        .list_active_devices(workspace.id, app.id, redeemed.entitlement.id)
        .await
        .expect("list devices");
    assert_eq!(devices_after.len(), 1);
    assert_eq!(devices_after[0].id, old_binding.id);

    let mut negative_deduct = rebind_request.clone();
    negative_deduct.deduct_sec = -1;
    let err = env
        .store
        .apply_rebind_atomic(&negative_deduct)
        .await
        .expect_err("negative deduct must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));

    // --- Logout audit actor_id is the subject id and terminal logout is idempotent ---
    let ts3 = now_secs();
    let activated = rpc_call(
        &env,
        &app,
        "activate_key",
        &activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "LOGOUT"),
            "198.51.100.94",
            "2.0.0",
            false,
            ts3 * 1000,
        ),
        "198.51.100.94",
        ts3,
        ts3,
    )
    .await;
    // key[0] was already consumed via wire recharge above, so activation fails
    // as already redeemed; logout coverage uses the wire recharge account's
    // session instead.
    assert!(!activated.ok);

    // Use the account login session from the "hardening" account? It has no
    // session yet; log in with the wire-recharged account via password.
    let login_wire = LoginAccountInput {
        workspace_id: workspace.id,
        app_id: app.id,
        username: "wireuser".to_owned(),
        password: "WirePass!123".to_owned(),
        plan_code: Some("wire".to_owned()),
        hwid_factors: factors_with(app.id, "WIRELOGIN"),
        client_ip: "198.51.100.95".to_owned(),
        client_version: "2.0.0".to_owned(),
        allow_rebind: false,
        request_offline_lease: false,
        device_label: None,
        now_ms: now + 30_000,
    };
    let logged_in = env
        .licensing
        .login_with_account(&login_wire)
        .await
        .expect("login wireuser");
    env.sessions
        .logout_session(
            workspace.id,
            app.id,
            logged_in.session_id,
            &logged_in.session_token,
            "198.51.100.95",
        )
        .await
        .expect("logout");
    // Second logout on a terminal session is idempotent.
    env.sessions
        .logout_session(
            workspace.id,
            app.id,
            logged_in.session_id,
            &logged_in.session_token,
            "198.51.100.95",
        )
        .await
        .expect("idempotent logout");
    let logs = audit_events(&env, workspace.id, Some(app.id)).await;
    let logout_log = logs
        .iter()
        .find(|log| log.event_type == "session.logout")
        .expect("logout audit");
    assert_eq!(
        logout_log.actor_id.as_deref(),
        Some(logged_in.subject_id.to_string().as_str())
    );

    // --- CIDR blacklist blocks matching IP ranges ---
    env.security
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Cidr,
            "203.0.113.0/24",
        ))
        .await
        .expect("add cidr");
    let blocked = env
        .licensing
        .register_account(&RegisterAccountInput {
            workspace_id: workspace.id,
            app_id: app.id,
            username: "cidruser".to_owned(),
            email: None,
            password: "CidrPassword!1".to_owned(),
            client_ip: "203.0.113.77".to_owned(),
            now_ms: now + 31_000,
        })
        .await
        .expect_err("CIDR-blocked IP must be rejected");
    assert!(matches!(
        blocked,
        DomainError::Blacklisted {
            target_type: BlacklistTargetType::Cidr
        }
    ));

    // --- Key revocation only revokes entitlements linked by plan/kind, and
    //     re-running with revoke_entitlement=true is idempotent ---
    let (basic_keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "BAS",
        1,
        EntitlementKind::Duration,
        30 * 24 * 60 * 60,
        0,
        "basic",
        1,
        1,
    )
    .await;
    let basic_redeemed = env
        .licensing
        .recharge_account_with_key(&RechargeKeyInput {
            workspace_id: workspace.id,
            app_id: app.id,
            subject_id: wire_subject_id,
            license_key: basic_keys[0].clone(),
            session_id: None,
            session_token: None,
            password: Some("WirePass!123".to_owned()),
            client_ip: "198.51.100.91".to_owned(),
            now_ms: now + 32_000,
        })
        .await
        .expect("recharge basic plan");
    assert_eq!(basic_redeemed.entitlement.plan_code, "basic");

    let revoked_key = env
        .licensing
        .update_license_key_status(
            workspace.id,
            app.id,
            stored_key.id,
            LicenseKeyStatus::Revoked,
            true,
            Some("admin-1"),
            Some("198.51.100.91"),
        )
        .await
        .expect("revoke wire key and linked entitlement");
    assert_eq!(revoked_key.status, LicenseKeyStatus::Revoked);
    let wire_entitlements = env
        .store
        .list_entitlements_by_subject(workspace.id, app.id, wire_subject_id)
        .await
        .expect("list wire entitlements");
    let wire_plan = wire_entitlements
        .iter()
        .find(|entitlement| entitlement.plan_code == "wire")
        .expect("wire entitlement");
    let basic_plan = wire_entitlements
        .iter()
        .find(|entitlement| entitlement.plan_code == "basic")
        .expect("basic entitlement");
    assert_eq!(wire_plan.status, EntitlementStatus::Revoked);
    assert_eq!(
        basic_plan.status,
        EntitlementStatus::Active,
        "revoking one plan must not revoke unrelated plans"
    );
    // Second call on the already-Revoked key still works idempotently.
    env.licensing
        .update_license_key_status(
            workspace.id,
            app.id,
            stored_key.id,
            LicenseKeyStatus::Revoked,
            true,
            Some("admin-1"),
            Some("198.51.100.91"),
        )
        .await
        .expect("idempotent revoke");
    let after_second = env
        .store
        .get_entitlement(workspace.id, app.id, basic_plan.id)
        .await
        .expect("get basic")
        .expect("basic exists");
    assert_eq!(after_second.status, EntitlementStatus::Active);
}

#[tokio::test]
async fn test_admin_login_pair_lockout_and_trusted_ip_immunity() {
    let env = setup("admin-login-lockout").await;
    let now = now_secs();
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    let admin = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap admin");
    let workspace_id = admin.workspace_id.expect("workspace id");

    // Attacker IP A: five wrong passwords exhaust only the (IP, account) pair
    // bucket; the sixth request is rejected before Argon2.
    let attacker_ip = "198.51.100.10";
    for attempt in 1..=5 {
        let error = env
            .admin_auth
            .start_admin_login("root@example.com", "wrong-password", attacker_ip)
            .await
            .expect_err("wrong password must fail");
        assert!(
            matches!(error, DomainError::InvalidCredentials),
            "attempt {attempt} must be InvalidCredentials, got {error:?}"
        );
    }
    let blocked = env
        .admin_auth
        .start_admin_login("root@example.com", "wrong-password", attacker_ip)
        .await
        .expect_err("sixth pair attempt must be rate limited");
    assert!(matches!(blocked, DomainError::RateLimited { .. }));

    // A different IP B with the correct password is not affected by IP A's
    // pair failures and can proceed to mandatory 2FA enrollment.
    let trusted_ip = "198.51.100.11";
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", trusted_ip)
        .await
        .expect("other IP must not be locked out");
    let (admin_id, pending_secret) = match step {
        AdminLoginStep::RequiresTwoFactorEnrollment {
            admin_id,
            totp_secret,
            ..
        } => (admin_id, totp_secret),
        other @ AdminLoginStep::RequiresTwoFactorVerification { .. } => {
            panic!("expected enrollment step, got {other:?}")
        }
    };
    let enroll_code = env
        .totp
        .generate_code(&pending_secret, now)
        .expect("enrollment code");
    env.admin_auth
        .confirm_totp_enrollment(admin_id, &pending_secret, &enroll_code, now, trusted_ip)
        .await
        .expect("complete 2FA enrollment from trusted IP B");

    // Distributed attack: five more external IPs each burn five failures.
    // Together with IP A's five failures this reaches the 30-failure L3
    // threshold for the account.
    for ip_octet in 20..25_u8 {
        let ip = format!("198.51.100.{ip_octet}");
        for _ in 0..5 {
            let error = env
                .admin_auth
                .start_admin_login("root@example.com", "wrong-password", &ip)
                .await
                .expect_err("distributed wrong password must fail");
            assert!(matches!(error, DomainError::InvalidCredentials));
        }
    }
    let logs = audit_events(&env, workspace_id, None).await;
    let failed_logs: Vec<_> = logs
        .iter()
        .filter(|log| log.event_type == "admin.login_failed")
        .collect();
    assert_eq!(failed_logs.len(), 30);
    assert!(failed_logs
        .iter()
        .all(|log| log.detail_json.as_deref() == Some("{\"reason\":\"invalid_credentials\"}")));
    let alert_logs: Vec<_> = logs
        .iter()
        .filter(|log| log.event_type == "admin.login_lockout_alert")
        .collect();
    assert_eq!(alert_logs.len(), 1, "lockout alert must be deduplicated");
    let alert_detail: serde_json::Value =
        serde_json::from_str(alert_logs[0].detail_json.as_deref().expect("alert detail"))
            .expect("alert detail JSON");
    assert_eq!(alert_detail["email"], "root@example.com");
    assert_eq!(alert_detail["threshold"], 30);
    assert_eq!(alert_detail["window_secs"], 300);

    // A new external IP is now blocked at L3 even with the correct password.
    let blocked_correct = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", "198.51.100.99")
        .await
        .expect_err("L3 must block fresh external IPs");
    assert!(matches!(blocked_correct, DomainError::RateLimited { .. }));
    // Another external failure must not spam the alert audit (1 / 300s dedup).
    let _ = env
        .admin_auth
        .start_admin_login("root@example.com", "wrong-password", "198.51.100.98")
        .await
        .expect_err("L3 remains blocked");
    let logs = audit_events(&env, workspace_id, None).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.login_lockout_alert")
            .count(),
        1
    );

    // The IP that previously completed full 2FA is exempt from L3 and can
    // still log in with the correct password, then finish TOTP verification.
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", trusted_ip)
        .await
        .expect("trusted IP must bypass L3 lockout");
    assert!(matches!(
        step,
        AdminLoginStep::RequiresTwoFactorVerification {
            admin_id: id,
            has_totp: true,
            ..
        } if id == admin_id
    ));
    let verify_time = now + 30;
    let verify_code = env
        .totp
        .generate_code(&pending_secret, verify_time)
        .expect("verification code");
    let verified = env
        .admin_auth
        .verify_admin_totp(admin_id, &verify_code, verify_time, trusted_ip)
        .await
        .expect("trusted IP completes full 2FA login");
    assert_eq!(verified.id, admin_id);

    // Trusted-IP immunity does NOT bypass L2: five wrong passwords from the
    // trusted IP still trigger a RateLimited response on the sixth attempt.
    for _ in 0..5 {
        let error = env
            .admin_auth
            .start_admin_login("root@example.com", "wrong-password", trusted_ip)
            .await
            .expect_err("wrong password from trusted IP must fail");
        assert!(matches!(error, DomainError::InvalidCredentials));
    }
    let trusted_blocked = env
        .admin_auth
        .start_admin_login("root@example.com", "wrong-password", trusted_ip)
        .await
        .expect_err("trusted IP is still bounded by L2 pair failures");
    assert!(matches!(trusted_blocked, DomainError::RateLimited { .. }));

    // Unknown accounts still fail uniformly and never write login_failed audit
    // rows (prevents audit-log flooding with arbitrary emails).
    let unknown = env
        .admin_auth
        .start_admin_login("ghost@example.com", "whatever", "198.51.100.200")
        .await
        .expect_err("unknown account must fail uniformly");
    assert!(matches!(unknown, DomainError::InvalidCredentials));
    let logs = audit_events(&env, workspace_id, None).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.login_failed")
            .count(),
        35
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_admin_login_l2_reservation_is_atomic_under_concurrency() {
    let env = setup("admin-l2-concurrent").await;
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    let admin = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap admin");
    let workspace_id = admin.workspace_id.expect("workspace id");

    let barrier = Arc::new(Barrier::new(12));
    let mut handles = Vec::new();
    for _ in 0..12 {
        let auth = Arc::clone(&env.admin_auth);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            auth.start_admin_login("root@example.com", "wrong-password", "198.51.100.10")
                .await
        }));
    }
    let mut invalid = 0_usize;
    let mut limited = 0_usize;
    for handle in handles {
        match handle.await.expect("join login task") {
            Err(DomainError::InvalidCredentials) => invalid += 1,
            Err(DomainError::RateLimited { .. }) => limited += 1,
            other => panic!("unexpected concurrent result: {other:?}"),
        }
    }
    assert_eq!(invalid, 5, "exactly five L2 failures may pass");
    assert_eq!(
        limited, 7,
        "remaining seven concurrent requests must be limited"
    );
    let logs = audit_events(&env, workspace_id, None).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.login_failed")
            .count(),
        5
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_admin_login_l3_reservation_is_atomic_under_concurrency() {
    let env = setup("admin-l3-concurrent").await;
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    let admin = env
        .admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap admin");
    let workspace_id = admin.workspace_id.expect("workspace id");

    let barrier = Arc::new(Barrier::new(40));
    let mut handles = Vec::new();
    for index in 0..40_u16 {
        let auth = Arc::clone(&env.admin_auth);
        let barrier = Arc::clone(&barrier);
        let client_ip = format!("198.51.{}.{}", 100 + index / 250, 1 + index % 250);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            auth.start_admin_login("root@example.com", "wrong-password", &client_ip)
                .await
        }));
    }
    let mut invalid = 0_usize;
    let mut limited = 0_usize;
    for handle in handles {
        match handle.await.expect("join login task") {
            Err(DomainError::InvalidCredentials) => invalid += 1,
            Err(DomainError::RateLimited { .. }) => limited += 1,
            other => panic!("unexpected concurrent result: {other:?}"),
        }
    }
    assert_eq!(invalid, 30, "exactly thirty L3 failures may pass");
    assert_eq!(
        limited, 10,
        "remaining ten concurrent requests must be limited"
    );
    let logs = audit_events(&env, workspace_id, None).await;
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.login_failed")
            .count(),
        30
    );
    assert_eq!(
        logs.iter()
            .filter(|log| log.event_type == "admin.login_lockout_alert")
            .count(),
        1,
        "lockout alert must be deduplicated"
    );
}

#[tokio::test]
async fn test_admin_login_success_releases_only_its_reserved_l3_slot() {
    let env = setup("admin-l3-release-success").await;
    let bootstrap = BootstrapAdminInput::new("root@example.com", "Sup3rSecret!pass");
    env.admin_auth
        .bootstrap_admin(&bootstrap)
        .await
        .expect("bootstrap admin");

    // Accumulate three failures from a separate attacker IP.
    let attacker_ip = "198.51.100.21";
    for _ in 0..3 {
        let error = env
            .admin_auth
            .start_admin_login("root@example.com", "wrong-password", attacker_ip)
            .await
            .expect_err("wrong password must fail");
        assert!(matches!(error, DomainError::InvalidCredentials));
    }
    let account_bucket = "admin:login:account_fail:root@example.com";
    let before = env
        .state
        .peek_rate_limit(account_bucket, 30, Duration::from_secs(300))
        .await
        .expect("peek before success");
    assert!(before.allowed);
    assert_eq!(
        before.remaining, 27,
        "three attacker failures must be counted"
    );

    // A correct password from a non-trusted IP reserves L3 and then releases
    // exactly its own slot; the three attacker failures must remain.
    let success_ip = "198.51.100.20";
    let step = env
        .admin_auth
        .start_admin_login("root@example.com", "Sup3rSecret!pass", success_ip)
        .await
        .expect("correct password login step");
    assert!(matches!(
        step,
        AdminLoginStep::RequiresTwoFactorEnrollment { .. }
    ));
    let after = env
        .state
        .peek_rate_limit(account_bucket, 30, Duration::from_secs(300))
        .await
        .expect("peek after success");
    assert!(after.allowed);
    assert_eq!(
        after.remaining, 27,
        "successful login must not consume or clear L3 failure quota"
    );

    // The successful (IP, account) pair bucket is reset; the attacker pair
    // bucket keeps its three failures.
    let success_pair = env
        .state
        .peek_rate_limit(
            "admin:login:pair_fail:198.51.100.20:root@example.com",
            5,
            Duration::from_secs(60),
        )
        .await
        .expect("peek success pair");
    assert_eq!(success_pair.remaining, 5);
    let attacker_pair = env
        .state
        .peek_rate_limit(
            "admin:login:pair_fail:198.51.100.21:root@example.com",
            5,
            Duration::from_secs(60),
        )
        .await
        .expect("peek attacker pair");
    assert_eq!(attacker_pair.remaining, 2);
}

// ---------------------------------------------------------------------------
// T12: risk engine integration scenarios
// ---------------------------------------------------------------------------

async fn create_risk_rule(
    env: &TestEnv,
    workspace_id: Uuid,
    app_id: Uuid,
    name: &str,
    rule_type: RiskRuleType,
    threshold: RiskThreshold,
    action: RiskAction,
) -> RiskRule {
    env.store
        .create_risk_rule(
            &CreateRiskRule {
                workspace_id,
                app_id,
                name: name.to_owned(),
                rule_type,
                threshold,
                action,
                enabled: true,
            },
            RISK_RULES_MAX_PER_APP,
        )
        .await
        .expect("create risk rule")
}

async fn risk_events_of(env: &TestEnv, workspace_id: Uuid, app_id: Uuid) -> Vec<RiskEvent> {
    env.store
        .list_risk_events(
            workspace_id,
            app_id,
            &RiskEventQuery {
                limit: 200,
                ..RiskEventQuery::default()
            },
        )
        .await
        .expect("list risk events")
}

fn drain_events(
    receiver: &mut tokio::sync::broadcast::Receiver<SessionPushEvent>,
) -> Vec<SessionPushEvent> {
    let mut events = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        events.push(event);
    }
    events
}

fn geo_location(country: &str, city: &str, latitude: f64, longitude: f64) -> GeoLocation {
    GeoLocation {
        country_code: Some(country.to_owned()),
        city: Some(city.to_owned()),
        latitude: Some(latitude),
        longitude: Some(longitude),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_rapid_unbind_alert_then_freeze_blocks_new_session() {
    let env = setup("risk-rapid").await;
    let (workspace, app) = seed_app(&env, "risk-rapid-ws", "risk-rapid-app", |new_app| {
        new_app.unbind_max_count = 10;
    })
    .await;
    let alert_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "rapid alert",
        RiskRuleType::RapidUnbind,
        RiskThreshold::RapidUnbind {
            window_sec: 3_600,
            max_unbinds: 1,
            ban_ttl_sec: None,
        },
        RiskAction::Alert,
    )
    .await;
    let freeze_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "rapid freeze",
        RiskRuleType::RapidUnbind,
        RiskThreshold::RapidUnbind {
            window_sec: 3_600,
            max_unbinds: 2,
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "RPD",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let key = &keys[0];
    let base = 1_800_000_000_000_i64;
    let initial = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "rapid-0"),
            "203.0.113.1",
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("initial activation");
    assert!(risk_events_of(&env, workspace.id, app.id).await.is_empty());

    // Rebind #1: count = 1, no rule triggers.
    let first = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "rapid-1"),
            "203.0.113.1",
            "1.0.0",
            true,
            base + 1_000,
        ))
        .await
        .expect("first rebind allowed");
    assert_ne!(first.session_id, initial.session_id);
    assert!(risk_events_of(&env, workspace.id, app.id).await.is_empty());

    // Rebind #2: count = 2 > 1 -> Alert only, request is still allowed.
    let second = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "rapid-2"),
            "203.0.113.1",
            "1.0.0",
            true,
            base + 2_000,
        ))
        .await
        .expect("second rebind only alerts");
    let subject = env
        .store
        .get_subject(workspace.id, app.id, second.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Active);
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action_taken, RiskAction::Alert);
    assert_eq!(events[0].rule_id, Some(alert_rule.id));
    assert_eq!(events[0].rule_type, RiskRuleType::RapidUnbind);
    assert_eq!(events[0].subject_id, Some(second.subject_id));
    assert_eq!(events[0].entitlement_id, Some(second.entitlement_id));
    assert_eq!(events[0].client_ip.as_deref(), Some("203.0.113.1"));
    let evidence: serde_json::Value =
        serde_json::from_str(&events[0].evidence_json).expect("evidence JSON");
    assert_eq!(evidence["observed_unbinds"], 2);
    assert_eq!(evidence["max_unbinds"], 1);

    let mut receiver = env.state.subscribe_session_commands(app.id);
    // Rebind #3: count = 3 > 2 -> strongest action Freeze blocks issuance.
    let error = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            key,
            factors_with(app.id, "rapid-3"),
            "203.0.113.1",
            "1.0.0",
            true,
            base + 3_000,
        ))
        .await
        .expect_err("third rebind must be frozen");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::RapidUnbind,
                action: RiskAction::Freeze
            }
        ),
        "unexpected error: {error:?}"
    );
    let subject = env
        .store
        .get_subject(workspace.id, app.id, initial.subject_id)
        .await
        .expect("get frozen subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Frozen);
    assert!(subject
        .ban_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("rapid_unbind")));
    let active_sessions = env
        .sessions_repo
        .list_active_sessions_by_entitlement(workspace.id, app.id, initial.entitlement_id)
        .await
        .expect("list active sessions");
    assert!(
        active_sessions.is_empty(),
        "no new session may be issued and all old sessions must be kicked"
    );
    assert!(env
        .state
        .list_online_sessions(app.id)
        .await
        .expect("list online snapshots")
        .is_empty());
    let pushes = drain_events(&mut receiver);
    assert!(pushes.iter().any(|event| {
        event.command == HeartbeatCommand::Kick && event.session_id == Some(second.session_id)
    }));

    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 3, "2nd rebind alert + 3rd alert/freeze");
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action_taken == RiskAction::Alert)
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action_taken == RiskAction::Freeze)
            .count(),
        1
    );
    assert!(events
        .iter()
        .any(|event| event.rule_id == Some(freeze_rule.id)
            && event.action_taken == RiskAction::Freeze));
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .into_iter()
        .filter(|log| log.event_type == "risk.triggered")
        .collect::<Vec<_>>();
    assert_eq!(audits.len(), 3);
    assert!(audits
        .iter()
        .all(|log| log.actor_type == AuditActorType::System
            && log.ip.as_deref() == Some("203.0.113.1")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_geo_impossible_travel_ban_heartbeat_and_slow_travel_allowed() {
    let beijing_ip = "203.0.113.10";
    let new_york_ip = "198.51.100.20";
    let build_geo = || {
        let mut table = StaticGeoIp::default();
        table.insert(
            beijing_ip.parse().expect("beijing ip"),
            geo_location("CN", "Beijing", 39.904_2, 116.407_4),
        );
        table.insert(
            new_york_ip.parse().expect("new york ip"),
            geo_location("US", "New York", 40.712_8, -74.006_0),
        );
        Arc::new(table) as Arc<dyn GeoIpPort>
    };
    let env = setup_with_geoip("risk-geo-ban", build_geo()).await;
    let (workspace, app) = seed_app(&env, "risk-geo-ws", "risk-geo-app", |new_app| {
        new_app.heartbeat_interval_sec = 600;
    })
    .await;
    let rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "impossible travel",
        RiskRuleType::GeoImpossibleTravel,
        RiskThreshold::GeoImpossibleTravel {
            window_sec: 86_400,
            max_speed_kmh: 900.0,
            min_distance_km: 500.0,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "GEO",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "geo-0"),
            beijing_ip,
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("beijing login");
    let mut receiver = env.state.subscribe_session_commands(app.id);
    let bad_now = base + 600_000;
    let error = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: session.session_token.clone(),
            rotation_seq: 0,
            client_ip: new_york_ip.to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: bad_now,
        })
        .await
        .expect_err("10-minute Beijing->New York heartbeat must be banned");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::GeoImpossibleTravel,
                action: RiskAction::Ban
            }
        ),
        "unexpected error: {error:?}"
    );
    let subject = env
        .store
        .get_subject(workspace.id, app.id, session.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Banned);
    assert!(env
        .sessions_repo
        .list_active_sessions_by_entitlement(workspace.id, app.id, session.entitlement_id)
        .await
        .expect("list active sessions")
        .is_empty());
    assert!(env
        .state
        .list_online_sessions(app.id)
        .await
        .expect("list online sessions")
        .is_empty());
    let pushes = drain_events(&mut receiver);
    assert!(pushes.iter().any(|event| {
        event.command == HeartbeatCommand::Kick && event.session_id == Some(session.session_id)
    }));
    let blacklist = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            new_york_ip,
            bad_now,
        )
        .await
        .expect("find blacklist")
        .expect("new york IP auto-blacklisted");
    assert_eq!(blacklist.app_id, Some(app.id));
    assert_eq!(blacklist.target_type, BlacklistTargetType::Ip);
    assert_eq!(blacklist.expires_at_ms, Some(bad_now + 3_600_000));
    assert!(blacklist
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("geo_impossible_travel")));

    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.rule_id, Some(rule.id));
    assert_eq!(event.rule_type, RiskRuleType::GeoImpossibleTravel);
    assert_eq!(event.action_taken, RiskAction::Ban);
    assert_eq!(event.subject_id, Some(session.subject_id));
    assert_eq!(event.entitlement_id, Some(session.entitlement_id));
    assert_eq!(event.client_ip.as_deref(), Some(new_york_ip));
    assert_eq!(event.region.as_deref(), Some("US/New York"));
    assert!(!event.evidence_json.contains("NaN"));
    assert!(!event.evidence_json.contains("infinity"));
    let evidence: serde_json::Value =
        serde_json::from_str(&event.evidence_json).expect("evidence JSON");
    let distance = evidence["distance_km"].as_f64().expect("distance");
    let speed = evidence["speed_kmh"].as_f64().expect("speed");
    assert!((10_980.0..=11_020.0).contains(&distance));
    assert!(speed > 900.0 && speed.is_finite());
    assert_eq!(evidence["dt_ms"], 600_000);
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .into_iter()
        .filter(|log| log.event_type == "risk.triggered")
        .collect::<Vec<_>>();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].actor_type, AuditActorType::System);
    assert_eq!(audits[0].ip.as_deref(), Some(new_york_ip));
    assert_eq!(audits[0].region.as_deref(), Some("US/New York"));

    // 20 hours later the same legitimate journey is physically plausible.
    let slow_env = setup_with_geoip("risk-geo-slow", build_geo()).await;
    let (slow_ws, slow_app) =
        seed_app(&slow_env, "risk-geo-slow-ws", "risk-geo-slow-app", |_| {}).await;
    create_risk_rule(
        &slow_env,
        slow_ws.id,
        slow_app.id,
        "impossible travel",
        RiskRuleType::GeoImpossibleTravel,
        RiskThreshold::GeoImpossibleTravel {
            window_sec: 86_400,
            max_speed_kmh: 900.0,
            min_distance_km: 500.0,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    let (slow_keys, _) = mint_keys(
        &slow_env,
        slow_ws.id,
        slow_app.id,
        "SLW",
        1,
        EntitlementKind::Duration,
        7 * 86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let slow_factors = factors_with(slow_app.id, "slow-0");
    slow_env
        .licensing
        .activate_with_license_key(&activate_input(
            slow_ws.id,
            slow_app.id,
            &slow_keys[0],
            slow_factors.clone(),
            beijing_ip,
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("slow baseline beijing");
    let slow_login = slow_env
        .licensing
        .activate_with_license_key(&activate_input(
            slow_ws.id,
            slow_app.id,
            &slow_keys[0],
            slow_factors.clone(),
            new_york_ip,
            "1.0.0",
            false,
            base + 20 * 3_600_000,
        ))
        .await
        .expect("20-hour journey must be allowed");
    assert!(risk_events_of(&slow_env, slow_ws.id, slow_app.id)
        .await
        .is_empty());
    let stored_session = slow_env
        .store
        .get_active_session(slow_ws.id, slow_app.id, slow_login.session_id)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(stored_session.region_code.as_deref(), Some("US"));

    // Without GeoIP (NoopGeoIp) the identical rule never false-positives.
    let noop_env = setup("risk-geo-noop").await;
    let (noop_ws, noop_app) =
        seed_app(&noop_env, "risk-geo-noop-ws", "risk-geo-noop-app", |_| {}).await;
    create_risk_rule(
        &noop_env,
        noop_ws.id,
        noop_app.id,
        "impossible travel",
        RiskRuleType::GeoImpossibleTravel,
        RiskThreshold::GeoImpossibleTravel {
            window_sec: 86_400,
            max_speed_kmh: 900.0,
            min_distance_km: 500.0,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    let (noop_keys, _) = mint_keys(
        &noop_env,
        noop_ws.id,
        noop_app.id,
        "NOP",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let noop_factors = factors_with(noop_app.id, "noop-0");
    noop_env
        .licensing
        .activate_with_license_key(&activate_input(
            noop_ws.id,
            noop_app.id,
            &noop_keys[0],
            noop_factors.clone(),
            beijing_ip,
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("noop beijing");
    noop_env
        .licensing
        .activate_with_license_key(&activate_input(
            noop_ws.id,
            noop_app.id,
            &noop_keys[0],
            noop_factors,
            new_york_ip,
            "1.0.0",
            false,
            base + 600_000,
        ))
        .await
        .expect("noop geo must never report impossible travel");
    assert!(risk_events_of(&noop_env, noop_ws.id, noop_app.id)
        .await
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_shared_account_distinct_ips_and_devices_freeze() {
    // Part 1: 3rd distinct IP exceeds max_distinct_ips = 2.
    let env = setup("risk-shared-ips").await;
    let (workspace, app) = seed_app(&env, "risk-shared-ws", "risk-shared-app", |_| {}).await;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "shared ips",
        RiskRuleType::SharedAccount,
        RiskThreshold::SharedAccount {
            window_sec: 3_600,
            max_distinct_ips: Some(2),
            max_distinct_devices: None,
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "SHR",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "shared-0"),
            "203.0.113.10",
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("first ip");
    let first_beat = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: session.session_token.clone(),
            rotation_seq: 0,
            client_ip: "203.0.113.11".to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: base + 1_000,
        })
        .await
        .expect("second distinct ip allowed");
    let mut receiver = env.state.subscribe_session_commands(app.id);
    let error = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: first_beat.session_token.clone(),
            rotation_seq: 1,
            client_ip: "203.0.113.12".to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: base + 2_000,
        })
        .await
        .expect_err("third distinct ip must freeze");
    assert!(matches!(
        error,
        DomainError::RiskBlocked {
            rule_type: RiskRuleType::SharedAccount,
            action: RiskAction::Freeze
        }
    ));
    let subject = env
        .store
        .get_subject(workspace.id, app.id, session.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Frozen);
    assert!(env
        .sessions_repo
        .list_active_sessions_by_entitlement(workspace.id, app.id, session.entitlement_id)
        .await
        .expect("list active")
        .is_empty());
    assert!(env
        .state
        .list_online_sessions(app.id)
        .await
        .expect("online snapshots")
        .is_empty());
    let pushes = drain_events(&mut receiver);
    assert!(pushes.iter().any(|event| {
        event.command == HeartbeatCommand::Kick && event.session_id == Some(session.session_id)
    }));
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_type, RiskRuleType::SharedAccount);
    assert_eq!(events[0].action_taken, RiskAction::Freeze);
    let evidence: serde_json::Value =
        serde_json::from_str(&events[0].evidence_json).expect("evidence JSON");
    assert_eq!(evidence["distinct_ips"], 3);
    assert_eq!(evidence["distinct_devices"], 1);

    // Part 2: 2nd distinct device exceeds max_distinct_devices = 1.
    let device_env = setup("risk-shared-devices").await;
    let (device_ws, device_app) = seed_app(
        &device_env,
        "risk-shared-dev-ws",
        "risk-shared-dev-app",
        |_| {},
    )
    .await;
    create_risk_rule(
        &device_env,
        device_ws.id,
        device_app.id,
        "shared devices",
        RiskRuleType::SharedAccount,
        RiskThreshold::SharedAccount {
            window_sec: 3_600,
            max_distinct_ips: None,
            max_distinct_devices: Some(1),
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let (device_keys, _) = mint_keys(
        &device_env,
        device_ws.id,
        device_app.id,
        "DEV",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        2,
        4,
    )
    .await;
    let device_session = device_env
        .licensing
        .activate_with_license_key(&activate_input(
            device_ws.id,
            device_app.id,
            &device_keys[0],
            factors_with(device_app.id, "shared-dev-a"),
            "203.0.113.10",
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("first device");
    let mut device_rx = device_env.state.subscribe_session_commands(device_app.id);
    let error = device_env
        .licensing
        .activate_with_license_key(&activate_input(
            device_ws.id,
            device_app.id,
            &device_keys[0],
            factors_with(device_app.id, "shared-dev-b"),
            "203.0.113.10",
            "1.0.0",
            false,
            base + 1_000,
        ))
        .await
        .expect_err("second distinct device must freeze");
    assert!(matches!(
        error,
        DomainError::RiskBlocked {
            rule_type: RiskRuleType::SharedAccount,
            action: RiskAction::Freeze
        }
    ));
    let subject = device_env
        .store
        .get_subject(device_ws.id, device_app.id, device_session.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Frozen);
    assert!(device_env
        .sessions_repo
        .list_active_sessions_by_entitlement(
            device_ws.id,
            device_app.id,
            device_session.entitlement_id
        )
        .await
        .expect("list active")
        .is_empty());
    let pushes = drain_events(&mut device_rx);
    assert!(pushes.iter().any(|event| {
        event.command == HeartbeatCommand::Kick
            && event.session_id == Some(device_session.session_id)
    }));
    let events = risk_events_of(&device_env, device_ws.id, device_app.id).await;
    assert_eq!(events.len(), 1);
    let evidence: serde_json::Value =
        serde_json::from_str(&events[0].evidence_json).expect("evidence JSON");
    assert_eq!(evidence["distinct_devices"], 2);
    assert_eq!(evidence["distinct_ips"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_brute_force_blacklists_attacker_without_locking_victim() {
    let env = setup("risk-brute").await;
    let (workspace, app) = seed_app(&env, "risk-brute-ws", "risk-brute-app", |new_app| {
        new_app.auth_mode = AuthMode::Account;
    })
    .await;
    let attacker_ip = "198.51.100.66";
    let victim_ip = "203.0.113.55";
    let base = 1_800_000_000_000_i64;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "brute force",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 300,
            max_failures: 5,
            ban_ttl_sec: Some(1_800),
        },
        RiskAction::Ban,
    )
    .await;
    let victim = env
        .licensing
        .register_account(&RegisterAccountInput {
            workspace_id: workspace.id,
            app_id: app.id,
            username: "victim".to_owned(),
            email: Some("victim@example.com".to_owned()),
            password: "VictimPass!234".to_owned(),
            client_ip: victim_ip.to_owned(),
            now_ms: base,
        })
        .await
        .expect("register victim");
    let mut entitlement = NewEntitlement::new(
        workspace.id,
        app.id,
        victim.id,
        "pro",
        EntitlementKind::Permanent,
    );
    entitlement.max_devices = 2;
    entitlement.max_concurrent = 3;
    env.store
        .create_entitlement(&entitlement)
        .await
        .expect("grant victim entitlement");

    let wrong_login = |now_ms: i64| LoginAccountInput {
        workspace_id: workspace.id,
        app_id: app.id,
        username: "victim".to_owned(),
        password: "WrongPass!999".to_owned(),
        plan_code: None,
        hwid_factors: factors_with(app.id, "attacker-dev"),
        client_ip: attacker_ip.to_owned(),
        client_version: "1.0.0".to_owned(),
        allow_rebind: false,
        request_offline_lease: false,
        device_label: Some("attacker device".to_owned()),
        now_ms,
    };
    for attempt in 0..5_i64 {
        let error = env
            .licensing
            .login_with_account(&wrong_login(base + attempt * 1_000))
            .await
            .expect_err("wrong password");
        assert!(
            matches!(error, DomainError::InvalidCredentials),
            "attempt {attempt}: unexpected {error:?}"
        );
    }
    assert!(risk_events_of(&env, workspace.id, app.id).await.is_empty());
    let ban_now = base + 6_000;
    let error = env
        .licensing
        .login_with_account(&wrong_login(ban_now))
        .await
        .expect_err("6th failure must ban the attacking IP");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::BruteForce,
                action: RiskAction::Ban
            }
        ),
        "unexpected error: {error:?}"
    );

    // Victim subject is untouched: still Active, never frozen or banned.
    let victim_after = env
        .store
        .get_subject(workspace.id, app.id, victim.id)
        .await
        .expect("get victim")
        .expect("victim exists");
    assert_eq!(victim_after.status, SubjectStatus::Active);
    assert_eq!(victim_after.ban_reason, None);

    // Legitimate login from the victim's own IP succeeds.
    let legitimate = env
        .licensing
        .login_with_account(&LoginAccountInput {
            workspace_id: workspace.id,
            app_id: app.id,
            username: "victim".to_owned(),
            password: "VictimPass!234".to_owned(),
            plan_code: None,
            hwid_factors: factors_with(app.id, "victim-dev"),
            client_ip: victim_ip.to_owned(),
            client_version: "1.0.0".to_owned(),
            allow_rebind: false,
            request_offline_lease: false,
            device_label: Some("victim device".to_owned()),
            now_ms: base + 10_000,
        })
        .await
        .expect("victim login from own IP must still succeed");
    assert_eq!(legitimate.subject_id, victim.id);

    // Attacking IP is blacklisted with the configured TTL and blocked even
    // when the credentials are correct.
    let blacklist = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            attacker_ip,
            ban_now,
        )
        .await
        .expect("find blacklist")
        .expect("attacker IP blacklisted");
    assert_eq!(blacklist.app_id, Some(app.id));
    assert_eq!(blacklist.expires_at_ms, Some(ban_now + 1_800_000));
    assert!(blacklist
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("brute_force")));
    let blocked = env
        .licensing
        .login_with_account(&LoginAccountInput {
            workspace_id: workspace.id,
            app_id: app.id,
            username: "victim".to_owned(),
            password: "VictimPass!234".to_owned(),
            plan_code: None,
            hwid_factors: factors_with(app.id, "attacker-dev"),
            client_ip: attacker_ip.to_owned(),
            client_version: "1.0.0".to_owned(),
            allow_rebind: false,
            request_offline_lease: false,
            device_label: Some("attacker device".to_owned()),
            now_ms: base + 11_000,
        })
        .await
        .expect_err("blacklisted attacker IP must be rejected");
    assert!(matches!(
        blocked,
        DomainError::Blacklisted {
            target_type: BlacklistTargetType::Ip
        }
    ));

    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.rule_type, RiskRuleType::BruteForce);
    assert_eq!(event.action_taken, RiskAction::Ban);
    assert_eq!(
        event.subject_id, None,
        "brute_force never targets a subject"
    );
    assert_eq!(event.entitlement_id, None);
    assert_eq!(event.client_ip.as_deref(), Some(attacker_ip));
    let evidence: serde_json::Value =
        serde_json::from_str(&event.evidence_json).expect("evidence JSON");
    assert_eq!(evidence["observed_failures"], 6);
    assert_eq!(evidence["max_failures"], 5);
    assert_eq!(evidence["failure_reason"], "wrong_password");
    assert!(!event.evidence_json.contains("VictimPass"));
    assert!(!event.evidence_json.contains("WrongPass"));
    assert!(!event.evidence_json.contains("victim"));
    assert_eq!(event.region, None, "NoopGeoIp yields no region label");
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .into_iter()
        .filter(|log| log.event_type == "risk.triggered")
        .collect::<Vec<_>>();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].ip.as_deref(), Some(attacker_ip));
    let detail = audits[0].detail_json.as_deref().unwrap_or_default();
    assert!(detail.contains("\"subject_id\":null"));
    assert!(!detail.contains("VictimPass"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn test_risk_multi_rule_priority_alert_then_ban() {
    let env = setup("risk-priority").await;
    let (workspace, app) = seed_app(&env, "risk-priority-ws", "risk-priority-app", |_| {}).await;
    let alert_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "brute alert",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 300,
            max_failures: 1,
            ban_ttl_sec: None,
        },
        RiskAction::Alert,
    )
    .await;
    let ban_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "brute ban",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 300,
            max_failures: 3,
            ban_ttl_sec: Some(900),
        },
        RiskAction::Ban,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let attacker_ip = "198.51.100.77";
    for attempt in 1..=3_i64 {
        let error = env
            .licensing
            .activate_with_license_key(&activate_input(
                workspace.id,
                app.id,
                "LZN-NOPE-NOPE-NOPE-NOPE",
                factors_with(app.id, &format!("priority-{attempt}")),
                attacker_ip,
                "1.0.0",
                false,
                base + attempt * 1_000,
            ))
            .await
            .expect_err("unknown key");
        assert!(
            matches!(error, DomainError::InvalidCredentials),
            "attempt {attempt}: alert-only must preserve InvalidCredentials, got {error:?}"
        );
        assert!(
            env.store
                .find_blacklist_match(
                    workspace.id,
                    Some(app.id),
                    BlacklistTargetType::Ip,
                    attacker_ip,
                    base + attempt * 1_000,
                )
                .await
                .expect("blacklist check")
                .is_none(),
            "alert-only must not blacklist"
        );
    }
    let events_after_alert = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events_after_alert.len(), 2);
    assert!(events_after_alert
        .iter()
        .all(|event| event.action_taken == RiskAction::Alert));
    assert!(events_after_alert
        .iter()
        .any(|event| event.rule_id == Some(alert_rule.id)));
    assert!(!events_after_alert
        .iter()
        .any(|event| event.rule_id == Some(ban_rule.id)));

    let ban_now = base + 4_000;
    let error = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            "LZN-NOPE-NOPE-NOPE-NOPE",
            factors_with(app.id, "priority-4"),
            attacker_ip,
            "1.0.0",
            false,
            ban_now,
        ))
        .await
        .expect_err("4th failure triggers high-threshold ban");
    assert!(matches!(
        error,
        DomainError::RiskBlocked {
            rule_type: RiskRuleType::BruteForce,
            action: RiskAction::Ban
        }
    ));
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 4, "2 alerts + (alert + ban)");
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action_taken == RiskAction::Alert)
            .count(),
        3
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action_taken == RiskAction::Ban)
            .count(),
        1
    );
    assert!(events.iter().all(|event| event.subject_id.is_none()));
    // Strongest action executes once using the Ban rule's TTL.
    let blacklist = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            attacker_ip,
            ban_now,
        )
        .await
        .expect("blacklist lookup")
        .expect("attacker blacklisted");
    assert_eq!(blacklist.expires_at_ms, Some(ban_now + 900_000));
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .into_iter()
        .filter(|log| log.event_type == "risk.triggered")
        .collect::<Vec<_>>();
    assert_eq!(audits.len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_forged_heartbeat_token_never_triggers_geo_or_shared_rules() {
    let mut table = StaticGeoIp::default();
    table.insert(
        "203.0.113.10".parse().expect("beijing ip"),
        geo_location("CN", "Beijing", 39.904_2, 116.407_4),
    );
    table.insert(
        "198.51.100.20".parse().expect("new york ip"),
        geo_location("US", "New York", 40.712_8, -74.006_0),
    );
    let geoip: Arc<dyn GeoIpPort> = Arc::new(table);
    let env = setup_with_geoip("risk-forged", geoip).await;
    let (workspace, app) = seed_app(&env, "risk-forged-ws", "risk-forged-app", |_| {}).await;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "geo ban",
        RiskRuleType::GeoImpossibleTravel,
        RiskThreshold::GeoImpossibleTravel {
            window_sec: 86_400,
            max_speed_kmh: 900.0,
            min_distance_km: 500.0,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "shared freeze",
        RiskRuleType::SharedAccount,
        RiskThreshold::SharedAccount {
            window_sec: 3_600,
            max_distinct_ips: Some(1),
            max_distinct_devices: None,
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "FRG",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "forged-0"),
            "203.0.113.10",
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("beijing login");
    let mut receiver = env.state.subscribe_session_commands(app.id);
    for (index, forged_ip) in ["198.51.100.20", "198.51.100.21", "198.51.100.22"]
        .into_iter()
        .enumerate()
    {
        let error = env
            .sessions
            .heartbeat(&HeartbeatInput {
                workspace_id: workspace.id,
                app_id: app.id,
                session_id: session.session_id,
                session_token: format!("forged-token-{index}"),
                rotation_seq: 0,
                client_ip: forged_ip.to_owned(),
                client_version: "1.0.0".to_owned(),
                now_ms: base + 60_000 + i64::try_from(index).unwrap_or(0) * 1_000,
            })
            .await
            .expect_err("forged heartbeat must fail token verification");
        assert!(
            matches!(error, DomainError::SessionRotationConflict),
            "unexpected error: {error:?}"
        );
        let subject = env
            .store
            .get_subject(workspace.id, app.id, session.subject_id)
            .await
            .expect("get subject")
            .expect("subject exists");
        assert_eq!(subject.status, SubjectStatus::Active);
        let stored = env
            .store
            .get_active_session(workspace.id, app.id, session.session_id)
            .await
            .expect("get session")
            .expect("session exists");
        assert_eq!(stored.state, SessionState::Online);
        assert!(drain_events(&mut receiver).is_empty());
    }
    assert!(risk_events_of(&env, workspace.id, app.id).await.is_empty());
    assert!(env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .iter()
        .all(|log| log.event_type != "risk.triggered"));
    assert!(env
        .state
        .list_online_sessions(app.id)
        .await
        .expect("online snapshots")
        .iter()
        .any(|snapshot| snapshot.session_id == session.session_id));
}

// ---------------------------------------------------------------------------
// T12 Round 1 audit-fix regressions
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_shared_account_heartbeat_flood_does_not_bypass_detection() {
    let env = setup("risk-shared-flood").await;
    let (workspace, app) = seed_app(
        &env,
        "risk-shared-flood-ws",
        "risk-shared-flood-app",
        |new_app| {
            new_app.heartbeat_interval_sec = 300;
        },
    )
    .await;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "shared ips",
        RiskRuleType::SharedAccount,
        RiskThreshold::SharedAccount {
            window_sec: 3_600,
            max_distinct_ips: Some(2),
            max_distinct_devices: None,
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "FLD",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let ip_a = "203.0.113.1";
    let ip_b = "203.0.113.2";
    let ip_c = "203.0.113.3";
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "flood-0"),
            ip_a,
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("IP-A activation");
    let mut token = session.session_token.clone();
    let mut rotation_seq = session.rotation_seq;
    let second_ip_beat = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: token.clone(),
            rotation_seq,
            client_ip: ip_b.to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: base + 1_000,
        })
        .await
        .expect("IP-B heartbeat must be allowed while distinct_ips = 2");
    token = second_ip_beat.session_token;
    rotation_seq = second_ip_beat.rotation_seq;

    // 1,200 valid heartbeats from IP-A within the same shared-account window.
    for _ in 0..1_200 {
        let beat = env
            .sessions
            .heartbeat(&HeartbeatInput {
                workspace_id: workspace.id,
                app_id: app.id,
                session_id: session.session_id,
                session_token: token.clone(),
                rotation_seq,
                client_ip: ip_a.to_owned(),
                client_version: "1.0.0".to_owned(),
                now_ms: base + 2_000,
            })
            .await
            .expect("IP-A heartbeat flood must remain allowed");
        token = beat.session_token;
        rotation_seq = beat.rotation_seq;
    }
    assert_eq!(rotation_seq, 1_201);

    // IP-C login is the 3rd distinct IP and must still trigger Freeze.
    let error = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "flood-0"),
            ip_c,
            "1.0.0",
            false,
            base + 3_000,
        ))
        .await
        .expect_err("third distinct IP must freeze despite the heartbeat flood");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::SharedAccount,
                action: RiskAction::Freeze
            }
        ),
        "unexpected error: {error:?}"
    );
    let subject = env
        .store
        .get_subject(workspace.id, app.id, session.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Frozen);
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_type, RiskRuleType::SharedAccount);
    assert_eq!(events[0].action_taken, RiskAction::Freeze);
    let evidence: serde_json::Value =
        serde_json::from_str(&events[0].evidence_json).expect("evidence JSON");
    assert_eq!(
        evidence["distinct_ips"], 3,
        "IP-B must not be evicted by 1,200 IP-A heartbeats"
    );
    assert_eq!(evidence["distinct_devices"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_brute_force_threshold_above_1024_is_reachable() {
    let env = setup("risk-brute-2000").await;
    let (workspace, app) =
        seed_app(&env, "risk-brute-2000-ws", "risk-brute-2000-app", |_| {}).await;
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "brute ban 2000",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 86_400,
            max_failures: 2_000,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    let attacker_ip = "198.51.100.200";
    let base = 1_800_000_000_000_i64;
    for attempt in 0..2_000_i64 {
        env.risk
            .on_auth_failure(
                workspace.id,
                app.id,
                attacker_ip,
                "invalid_license_key",
                base + attempt,
            )
            .await
            .unwrap_or_else(|error| {
                panic!("failure #{attempt} must not trigger max_failures=2000: {error:?}")
            });
    }
    assert!(risk_events_of(&env, workspace.id, app.id).await.is_empty());
    let error = env
        .risk
        .on_auth_failure(
            workspace.id,
            app.id,
            attacker_ip,
            "invalid_license_key",
            base + 2_000,
        )
        .await
        .expect_err("2001st failure must trigger max_failures=2000");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::BruteForce,
                action: RiskAction::Ban
            }
        ),
        "unexpected error: {error:?}"
    );
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    let evidence: serde_json::Value =
        serde_json::from_str(&events[0].evidence_json).expect("evidence JSON");
    assert_eq!(evidence["observed_failures"], 2_001);
    assert_eq!(evidence["max_failures"], 2_000);
    assert_eq!(events[0].subject_id, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_joint_geo_freeze_and_shared_ban_executes_strongest() {
    let beijing_ip = "203.0.113.10";
    let new_york_ip = "198.51.100.20";
    let mut table = StaticGeoIp::default();
    table.insert(
        beijing_ip.parse().expect("beijing ip"),
        geo_location("CN", "Beijing", 39.904_2, 116.407_4),
    );
    table.insert(
        new_york_ip.parse().expect("new york ip"),
        geo_location("US", "New York", 40.712_8, -74.006_0),
    );
    let geoip: Arc<dyn GeoIpPort> = Arc::new(table);
    let env = setup_with_geoip("risk-joint-rules", geoip).await;
    let (workspace, app) = seed_app(&env, "risk-joint-ws", "risk-joint-app", |new_app| {
        new_app.heartbeat_interval_sec = 600;
    })
    .await;
    let geo_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "geo freeze",
        RiskRuleType::GeoImpossibleTravel,
        RiskThreshold::GeoImpossibleTravel {
            window_sec: 86_400,
            max_speed_kmh: 900.0,
            min_distance_km: 500.0,
            ban_ttl_sec: None,
        },
        RiskAction::Freeze,
    )
    .await;
    let shared_rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "shared ban",
        RiskRuleType::SharedAccount,
        RiskThreshold::SharedAccount {
            window_sec: 3_600,
            max_distinct_ips: Some(1),
            max_distinct_devices: None,
            ban_ttl_sec: Some(3_600),
        },
        RiskAction::Ban,
    )
    .await;
    let (keys, _) = mint_keys(
        &env,
        workspace.id,
        app.id,
        "JNT",
        1,
        EntitlementKind::Duration,
        86_400,
        0,
        "pro",
        1,
        3,
    )
    .await;
    let base = 1_800_000_000_000_i64;
    let session = env
        .licensing
        .activate_with_license_key(&activate_input(
            workspace.id,
            app.id,
            &keys[0],
            factors_with(app.id, "joint-0"),
            beijing_ip,
            "1.0.0",
            false,
            base,
        ))
        .await
        .expect("beijing baseline");
    let bad_now = base + 600_000;
    let error = env
        .sessions
        .heartbeat(&HeartbeatInput {
            workspace_id: workspace.id,
            app_id: app.id,
            session_id: session.session_id,
            session_token: session.session_token.clone(),
            rotation_seq: 0,
            client_ip: new_york_ip.to_owned(),
            client_version: "1.0.0".to_owned(),
            now_ms: bad_now,
        })
        .await
        .expect_err("simultaneous geo(Freeze) and shared(Ban) must block");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::SharedAccount,
                action: RiskAction::Ban
            }
        ),
        "strongest shared_account Ban must win: {error:?}"
    );
    let subject = env
        .store
        .get_subject(workspace.id, app.id, session.subject_id)
        .await
        .expect("get subject")
        .expect("subject exists");
    assert_eq!(subject.status, SubjectStatus::Banned);
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 2, "both hit rules must be recorded");
    assert!(events.iter().any(|event| event.rule_id == Some(geo_rule.id)
        && event.rule_type == RiskRuleType::GeoImpossibleTravel
        && event.action_taken == RiskAction::Freeze));
    assert!(events
        .iter()
        .any(|event| event.rule_id == Some(shared_rule.id)
            && event.rule_type == RiskRuleType::SharedAccount
            && event.action_taken == RiskAction::Ban));
    let blacklist = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            new_york_ip,
            bad_now,
        )
        .await
        .expect("find blacklist")
        .expect("strongest Ban must blacklist the attacking IP");
    assert_eq!(blacklist.expires_at_ms, Some(bad_now + 3_600_000));
    assert!(blacklist
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("shared_account")));
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 500,
                offset: 0,
            },
        )
        .await
        .expect("list audits")
        .into_iter()
        .filter(|log| log.event_type == "risk.triggered")
        .count();
    assert_eq!(audits, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_longer_or_permanent_ban_replaces_short_lived_ip_blacklist() {
    let env = setup("risk-blacklist-upgrade").await;
    let (workspace, app) = seed_app(
        &env,
        "risk-blacklist-upgrade-ws",
        "risk-blacklist-upgrade-app",
        |_| {},
    )
    .await;
    let attacker_ip = "198.51.100.210";
    let base = 1_800_000_000_000_i64;
    let mut temporary = NewBlacklistEntry::new(
        workspace.id,
        Some(app.id),
        BlacklistTargetType::Ip,
        attacker_ip,
    );
    temporary.reason = Some("temporary 60s block".to_owned());
    temporary.expires_at_ms = Some(base + 60_000);
    env.store
        .add_blacklist_entry(&temporary)
        .await
        .expect("seed temporary blacklist");
    create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "permanent brute ban",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 300,
            max_failures: 1,
            ban_ttl_sec: None,
        },
        RiskAction::Ban,
    )
    .await;
    env.risk
        .on_auth_failure(
            workspace.id,
            app.id,
            attacker_ip,
            "invalid_license_key",
            base + 1_000,
        )
        .await
        .expect("first failure count=1 is not > max_failures=1");
    let error = env
        .risk
        .on_auth_failure(
            workspace.id,
            app.id,
            attacker_ip,
            "invalid_license_key",
            base + 2_000,
        )
        .await
        .expect_err("second failure triggers permanent Ban");
    assert!(
        matches!(
            error,
            DomainError::RiskBlocked {
                rule_type: RiskRuleType::BruteForce,
                action: RiskAction::Ban
            }
        ),
        "unexpected error: {error:?}"
    );
    let entries = env
        .store
        .list_blacklist_entries(workspace.id, Some(app.id), true)
        .await
        .expect("list blacklist entries");
    let matching: Vec<&BlacklistEntry> = entries
        .iter()
        .filter(|entry| {
            entry.target_type == BlacklistTargetType::Ip && entry.target_value == attacker_ip
        })
        .collect();
    assert_eq!(
        matching.len(),
        2,
        "permanent entry must be inserted alongside the temporary entry"
    );
    assert!(
        matching.iter().any(|entry| entry.expires_at_ms.is_none()),
        "permanent Ban entry must be persisted"
    );
    let after_60s = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            attacker_ip,
            base + 61_000,
        )
        .await
        .expect("find after 60s")
        .expect("IP must stay blocked after the old 60s entry expires");
    assert_eq!(after_60s.expires_at_ms, None);
    let much_later = env
        .store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            attacker_ip,
            base + 30 * 86_400_000,
        )
        .await
        .expect("find much later")
        .expect("permanent Ban must still block");
    assert_eq!(much_later.expires_at_ms, None);
}

struct RacingRiskRepo {
    inner: Arc<SeaOrmStore>,
    rule_to_delete: Uuid,
    armed: AtomicBool,
}

#[async_trait]
impl RiskRepo for RacingRiskRepo {
    async fn create_risk_rule(
        &self,
        input: &CreateRiskRule,
        max_rules: u64,
    ) -> DomainResult<RiskRule> {
        self.inner.create_risk_rule(input, max_rules).await
    }

    async fn get_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<Option<RiskRule>> {
        self.inner
            .get_risk_rule(workspace_id, app_id, rule_id)
            .await
    }

    async fn list_risk_rules(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<RiskRule>> {
        self.inner.list_risk_rules(workspace_id, app_id).await
    }

    async fn list_enabled_risk_rules_by_type(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_type: RiskRuleType,
    ) -> DomainResult<Vec<RiskRule>> {
        self.inner
            .list_enabled_risk_rules_by_type(workspace_id, app_id, rule_type)
            .await
    }

    async fn update_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
        update: &UpdateRiskRule,
    ) -> DomainResult<RiskRule> {
        self.inner
            .update_risk_rule(workspace_id, app_id, rule_id, update)
            .await
    }

    async fn delete_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<bool> {
        self.inner
            .delete_risk_rule(workspace_id, app_id, rule_id)
            .await
    }

    async fn append_risk_event(&self, event: &NewRiskEvent) -> DomainResult<RiskEvent> {
        if event.rule_id == Some(self.rule_to_delete) && self.armed.swap(false, Ordering::SeqCst) {
            // Simulate an administrator deleting the rule between rule
            // listing and event append.
            let _ = self
                .inner
                .delete_risk_rule(event.workspace_id, event.app_id, self.rule_to_delete)
                .await?;
        }
        self.inner.append_risk_event(event).await
    }

    async fn list_risk_events(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        query: &RiskEventQuery,
    ) -> DomainResult<Vec<RiskEvent>> {
        self.inner
            .list_risk_events(workspace_id, app_id, query)
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_risk_event_survives_concurrent_rule_deletion_with_null_rule_id() {
    let env = setup("risk-concurrent-delete").await;
    let (workspace, app) = seed_app(
        &env,
        "risk-concurrent-delete-ws",
        "risk-concurrent-delete-app",
        |_| {},
    )
    .await;
    let rule = create_risk_rule(
        &env,
        workspace.id,
        app.id,
        "brute alert",
        RiskRuleType::BruteForce,
        RiskThreshold::BruteForce {
            window_sec: 300,
            max_failures: 1,
            ban_ttl_sec: None,
        },
        RiskAction::Alert,
    )
    .await;
    let racing_repo: Arc<dyn RiskRepo> = Arc::new(RacingRiskRepo {
        inner: Arc::clone(&env.store),
        rule_to_delete: rule.id,
        armed: AtomicBool::new(true),
    });
    let racing_risk = RiskService::new(
        racing_repo,
        Arc::clone(&env.licensing_repo),
        Arc::clone(&env.sessions_repo),
        Arc::clone(&env.security),
        Arc::clone(&env.state) as Arc<dyn StateStore>,
    );
    let attacker_ip = "198.51.100.220";
    let base = 1_800_000_000_000_i64;
    racing_risk
        .on_auth_failure(
            workspace.id,
            app.id,
            attacker_ip,
            "invalid_license_key",
            base + 1_000,
        )
        .await
        .expect("first failure count=1 is not > max_failures=1");
    racing_risk
        .on_auth_failure(
            workspace.id,
            app.id,
            attacker_ip,
            "invalid_license_key",
            base + 2_000,
        )
        .await
        .expect("alert-only flow must not fail when the rule is deleted concurrently");
    assert!(env
        .store
        .get_risk_rule(workspace.id, app.id, rule.id)
        .await
        .expect("get deleted rule")
        .is_none());
    let events = risk_events_of(&env, workspace.id, app.id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_id, None);
    assert_eq!(events[0].rule_type, RiskRuleType::BruteForce);
    assert_eq!(events[0].action_taken, RiskAction::Alert);
    assert_eq!(events[0].subject_id, None);
    let audits = env
        .store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 50,
                offset: 0,
            },
        )
        .await
        .expect("list audits");
    assert!(audits
        .iter()
        .any(|log| log.event_type == "risk.triggered" && log.ip.as_deref() == Some(attacker_ip)));
}
