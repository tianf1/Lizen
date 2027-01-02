//! T03 integration tests: migrations, envelope encryption, atomic license
//! redemption, workspace isolation, session rotation, in-memory state store,
//! blacklist, and append-only audit logs.

#![allow(clippy::wildcard_imports)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::match_same_arms)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use lizen_domain::*;
use lizen_proto::{
    compute_factor_digest, decode_base64url, encode_base64url, hash_license_key, hash_token,
    open_request, seal_request, AppKexPublicKey, AppSignPublicKey, MasterKey, MasterKeyRing,
};
use lizen_storage::entities::{admin_users, applications};
use lizen_storage::{InMemoryStateStore, SeaOrmStore};
use sea_orm::{ConnectionTrait, DatabaseBackend, EntityTrait, Statement};
use tokio::sync::Barrier;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "lizen-t03-{name}-{}-{}.sqlite",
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
    let key = MasterKey::generate("k1").expect("generate master key");
    Arc::new(MasterKeyRing::new(key))
}

async fn setup(name: &str) -> (TempDb, SeaOrmStore) {
    let db = TempDb::new(name);
    let store = SeaOrmStore::connect_and_migrate(&db.url(), test_key_ring())
        .await
        .expect("connect and migrate");
    (db, store)
}

async fn seed_workspace(store: &SeaOrmStore, slug: &str) -> Workspace {
    let workspace = Workspace::new(slug, format!("Workspace {slug}"), PlanTier::Free);
    store
        .create_workspace(&workspace)
        .await
        .expect("create workspace")
}

async fn seed_app(store: &SeaOrmStore, workspace: &Workspace, slug: &str) -> Application {
    let new_app = NewApplication::new(workspace.id, format!("App {slug}"), slug);
    store
        .create_application(&new_app)
        .await
        .expect("create app")
}

async fn seed_workspace_app(
    store: &SeaOrmStore,
    workspace_slug: &str,
    app_slug: &str,
) -> (Workspace, Application) {
    let workspace = seed_workspace(store, workspace_slug).await;
    let app = seed_app(store, &workspace, app_slug).await;
    (workspace, app)
}

async fn issue_duration_key(
    store: &SeaOrmStore,
    workspace_id: Uuid,
    app_id: Uuid,
    plaintext: &str,
    duration_sec: i64,
) -> LicenseKey {
    let batch_id = Uuid::now_v7();
    let key_hash = hash_license_key(app_id, plaintext);
    let mut new_key = NewLicenseKey::new(
        workspace_id,
        app_id,
        key_hash,
        "LZN-TEST-...",
        batch_id,
        EntitlementKind::Duration,
    );
    new_key.grant_duration_sec = duration_sec;
    "pro_duration".clone_into(&mut new_key.plan_code);
    let mut created = store
        .create_license_keys_batch(&[new_key])
        .await
        .expect("create license batch");
    created.remove(0)
}

fn sample_factors() -> HwidFactors {
    let mut factors = BTreeMap::new();
    factors.insert(
        "board_uuid".to_owned(),
        compute_factor_digest(Uuid::nil(), "board_uuid", "BOARD-1"),
    );
    factors.insert(
        "disk_serial".to_owned(),
        compute_factor_digest(Uuid::nil(), "disk_serial", "DISK-1"),
    );
    factors
}

// ---------------------------------------------------------------------------
// 1. Migrations are idempotent and SQLite runs in WAL mode
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_migrations_idempotent_and_sqlite_wal() {
    let db = TempDb::new("migrations");
    let url = db.url();

    let first = SeaOrmStore::connect_and_migrate(&url, test_key_ring())
        .await
        .expect("first connect_and_migrate");
    first.close().await.expect("close first store");

    let store = SeaOrmStore::connect_and_migrate(&url, test_key_ring())
        .await
        .expect("second connect_and_migrate must be idempotent");

    let journal_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA journal_mode".to_owned(),
        ))
        .await
        .expect("query journal_mode")
        .expect("journal_mode row");
    let journal_mode: String = journal_row
        .try_get_by_index(0)
        .expect("decode journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let fk_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA foreign_keys".to_owned(),
        ))
        .await
        .expect("query foreign_keys")
        .expect("foreign_keys row");
    let foreign_keys: i64 = fk_row.try_get_by_index(0).expect("decode foreign_keys");
    assert_eq!(foreign_keys, 1);

    for (pragma, expected) in [("synchronous", 1_i64), ("busy_timeout", 5_000_i64)] {
        let row = store
            .database()
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA {pragma}"),
            ))
            .await
            .expect("query sqlite pragma")
            .expect("pragma row");
        let value: i64 = row.try_get_by_index(0).expect("decode pragma value");
        assert_eq!(value, expected, "unexpected value for PRAGMA {pragma}");
    }

    // All ten core tables exist.
    for table in [
        "workspaces",
        "admin_users",
        "applications",
        "subjects",
        "entitlements",
        "license_keys",
        "device_bindings",
        "active_sessions",
        "blacklist_entries",
        "audit_logs",
    ] {
        let row = store
            .database()
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}'"
                ),
            ))
            .await
            .expect("query sqlite_master")
            .expect("count row");
        let count: i64 = row.try_get_by_index(0).expect("decode count");
        assert_eq!(count, 1, "table {table} must exist");
    }

    // All 23 unique and composite indexes are present.
    let expected_indexes = [
        "idx_workspaces_slug",
        "idx_admin_users_email",
        "idx_admin_users_workspace",
        "idx_applications_workspace_slug",
        "idx_subjects_app_username",
        "idx_subjects_workspace_app",
        "idx_entitlements_app_subject",
        "idx_entitlements_app_status_expires",
        "idx_entitlements_workspace_app",
        "idx_license_keys_key_hash",
        "idx_license_keys_app_batch",
        "idx_license_keys_app_status",
        "idx_license_keys_agent_status",
        "idx_license_keys_workspace_app",
        "idx_device_bindings_entitlement_status",
        "idx_device_bindings_workspace_app",
        "idx_active_sessions_app_state",
        "idx_active_sessions_entitlement_state",
        "idx_active_sessions_workspace_app",
        "idx_blacklist_workspace_target",
        "idx_blacklist_app_target",
        "idx_audit_logs_workspace_created",
        "idx_audit_logs_app_created",
    ];
    for index in expected_indexes {
        let row = store
            .database()
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = '{index}'"
                ),
            ))
            .await
            .expect("query sqlite_master indexes")
            .expect("index count row");
        let count: i64 = row.try_get_by_index(0).expect("decode count");
        assert_eq!(count, 1, "index {index} must exist");
    }
    // Unique indexes must actually be marked unique, and column order must
    // match the specification.
    for (table, index, expected_unique, expected_columns) in [
        (
            "applications",
            "idx_applications_workspace_slug",
            true,
            vec!["workspace_id", "slug"],
        ),
        (
            "license_keys",
            "idx_license_keys_app_status",
            false,
            vec!["app_id", "status"],
        ),
        (
            "active_sessions",
            "idx_active_sessions_entitlement_state",
            false,
            vec!["entitlement_id", "state"],
        ),
    ] {
        let index_list = store
            .database()
            .query_all(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA index_list('{table}')"),
            ))
            .await
            .expect("pragma index_list");
        let matched = index_list
            .iter()
            .find(|row| row.try_get_by_index::<String>(1).expect("index name") == index)
            .expect("index present in pragma index_list");
        let unique_flag: i64 = matched.try_get_by_index(2).expect("unique flag");
        assert_eq!(unique_flag == 1, expected_unique, "uniqueness for {index}");
        let info = store
            .database()
            .query_all(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA index_info('{index}')"),
            ))
            .await
            .expect("pragma index_info");
        let columns: Vec<String> = info
            .iter()
            .map(|row| row.try_get_by_index::<String>(2).expect("column name"))
            .collect();
        assert_eq!(columns, expected_columns, "column order for {index}");
    }

    store.close().await.expect("close store");
}

#[tokio::test]
async fn test_sqlite_memory_mode_connects_without_wal_error() {
    // `:memory:` databases cannot use WAL; initialization must still succeed
    // (SQLite reports "memory" instead of erroring) and enforce foreign keys.
    let store = SeaOrmStore::connect_and_migrate("sqlite::memory:", test_key_ring())
        .await
        .expect("in-memory SQLite must connect and migrate");
    let row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA journal_mode".to_owned(),
        ))
        .await
        .expect("query journal_mode")
        .expect("journal_mode row");
    let journal_mode: String = row.try_get_by_index(0).expect("decode journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "memory");
    let fk_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA foreign_keys".to_owned(),
        ))
        .await
        .expect("query foreign_keys")
        .expect("foreign_keys row");
    let foreign_keys: i64 = fk_row.try_get_by_index(0).expect("decode foreign_keys");
    assert_eq!(foreign_keys, 1);
    let workspace = seed_workspace(&store, "ws-memory").await;
    assert!(store
        .get_workspace(workspace.id)
        .await
        .expect("get workspace")
        .is_some());
}

// ---------------------------------------------------------------------------
// 2. Application private keys are envelope encrypted at rest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_application_keys_envelope_encrypted_at_rest() {
    let (_db, store) = setup("envelope").await;
    let workspace = seed_workspace(&store, "ws-envelope").await;
    let app = seed_app(&store, &workspace, "app-envelope").await;

    // Raw database columns, bypassing the repository conversion layer.
    let raw_row = applications::Entity::find_by_id(app.id.to_string())
        .one(store.database())
        .await
        .expect("raw application query")
        .expect("application row");
    let sign_enc = raw_row.sign_priv_key_enc.clone();
    let kex_enc = raw_row.kex_priv_key_enc.clone();

    assert!(
        sign_enc.starts_with("v1:k1:"),
        "sign key must be vault ciphertext"
    );
    assert!(
        kex_enc.starts_with("v1:k1:"),
        "kex key must be vault ciphertext"
    );
    assert_ne!(sign_enc, kex_enc);

    let (sign_keypair, kex_keypair) = store
        .load_app_keypairs(app.id)
        .await
        .expect("load decrypted keypairs");
    assert_eq!(sign_keypair.public_key().to_base64url(), app.sign_pub_key);
    assert_eq!(kex_keypair.public_key().to_base64url(), app.kex_pub_key);

    // Neither the Base64URL secret nor the raw secret bytes appear anywhere in
    // the stored ciphertext payload.
    let sign_secret = sign_keypair.to_secret_bytes();
    let kex_secret = kex_keypair.to_secret_bytes();
    for (column, enc, secret) in [
        ("sign_priv_key_enc", &sign_enc, &sign_secret[..]),
        ("kex_priv_key_enc", &kex_enc, &kex_secret[..]),
    ] {
        assert!(
            !enc.contains(&encode_base64url(secret)),
            "{column} leaked b64 secret"
        );
        let payload = enc.splitn(3, ':').nth(2).expect("vault payload segment");
        let decoded = decode_base64url(payload).expect("decode vault payload");
        assert!(
            !decoded.windows(secret.len()).any(|window| window == secret),
            "{column} leaked raw secret bytes"
        );
    }
    assert_eq!(format!("{sign_keypair:?}"), "AppSignKeypair([REDACTED])");
    assert_eq!(format!("{kex_keypair:?}"), "AppKexKeypair([REDACTED])");

    // Full wire-protocol round trip using the decrypted server keypairs.
    let sign_pub = AppSignPublicKey::from_base64url(&app.sign_pub_key).expect("sign public key");
    let kex_pub = AppKexPublicKey::from_base64url(&app.kex_pub_key).expect("kex public key");
    let timestamp = 1_800_000_000_i64;
    let request_plaintext = br#"{"op":"activate","payload":{"license_key":"LZN-TEST"}}"#;
    let (request_envelope, client_session) =
        seal_request(app.id, &kex_pub, sign_pub, timestamp, request_plaintext)
            .expect("client seal_request");
    let opened =
        open_request(&request_envelope, &kex_keypair, timestamp).expect("server open_request");
    assert_eq!(opened.app_id, app.id);
    assert_eq!(opened.payload, request_plaintext);

    let response_plaintext = br#"{"ok":true,"commands":["ok"]}"#;
    let response_envelope = opened
        .seal_response(&sign_keypair, timestamp, response_plaintext)
        .expect("server seal_response");
    let opened_response = client_session
        .open_response(&response_envelope)
        .expect("client open_response");
    assert_eq!(opened_response, response_plaintext);

    // TOTP secrets follow the same vault-at-rest rule for admin users.
    let mut new_admin = NewAdminUser::new("owner@example.com", "argon2id-hash", AdminRole::Owner);
    new_admin.workspace_id = Some(workspace.id);
    new_admin.totp_secret = Some("JBSWY3DPEHPK3PXP".to_owned());
    let admin_debug = format!("{new_admin:?}");
    assert!(!admin_debug.contains("JBSWY3DPEHPK3PXP"));
    assert!(admin_debug.contains("[REDACTED]"));
    let admin = store.create_admin(&new_admin).await.expect("create admin");
    let admin_row = admin_users::Entity::find_by_id(admin.id.to_string())
        .one(store.database())
        .await
        .expect("raw admin query")
        .expect("admin row");
    let totp_enc = admin_row.totp_secret_enc.expect("sealed TOTP column");
    assert!(totp_enc.starts_with("v1:k1:"));
    assert!(!totp_enc.contains("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        store
            .load_admin_totp_secret(admin.id)
            .await
            .expect("load totp"),
        Some("JBSWY3DPEHPK3PXP".to_owned())
    );

    store
        .update_admin_totp_secret(admin.id, Some("NEWTOTPSECRET234"))
        .await
        .expect("rotate totp");
    assert_eq!(
        store
            .load_admin_totp_secret(admin.id)
            .await
            .expect("load rotated totp"),
        Some("NEWTOTPSECRET234".to_owned())
    );

    // Application policy updates resolve exactly one fuzzy threshold (PostgreSQL
    // rejects duplicate assignments to the same column in a single UPDATE).
    let explicit_wins = ApplicationPolicyUpdate {
        hwid_match_mode: Some(HwidMatchMode::Fuzzy { threshold_pct: 75 }),
        hwid_fuzzy_threshold: Some(80),
        ..ApplicationPolicyUpdate::default()
    };
    let updated = store
        .update_application_policy(workspace.id, app.id, &explicit_wins)
        .await
        .expect("policy update with fuzzy mode and explicit threshold");
    assert_eq!(updated.hwid_fuzzy_threshold, 80);
    assert_eq!(
        updated.hwid_match_mode,
        HwidMatchMode::Fuzzy { threshold_pct: 80 }
    );
    let embedded_only = ApplicationPolicyUpdate {
        hwid_match_mode: Some(HwidMatchMode::Fuzzy { threshold_pct: 66 }),
        ..ApplicationPolicyUpdate::default()
    };
    let updated = store
        .update_application_policy(workspace.id, app.id, &embedded_only)
        .await
        .expect("embedded fuzzy threshold");
    assert_eq!(updated.hwid_fuzzy_threshold, 66);
    assert_eq!(
        updated.hwid_match_mode,
        HwidMatchMode::Fuzzy { threshold_pct: 66 }
    );
    let invalid_embedded = ApplicationPolicyUpdate {
        hwid_match_mode: Some(HwidMatchMode::Fuzzy { threshold_pct: 0 }),
        ..ApplicationPolicyUpdate::default()
    };
    let err = store
        .update_application_policy(workspace.id, app.id, &invalid_embedded)
        .await
        .expect_err("embedded threshold 0 must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));
    let mut invalid_create = NewApplication::new(workspace.id, "Bad Fuzzy", "bad-fuzzy");
    invalid_create.hwid_match_mode = HwidMatchMode::Fuzzy { threshold_pct: 250 };
    let err = store
        .create_application(&invalid_create)
        .await
        .expect_err("embedded creation threshold must be validated");
    assert!(matches!(err, DomainError::InvalidInput(_)));

    // Wrong vault context or cross-row substitution must fail decryption.
    let ring = test_key_ring();
    let wrong_id = Uuid::nil().to_string();
    let wrong_ctx = lizen_proto::VaultContext::new("applications", &wrong_id, "sign_priv_key_enc");
    assert!(lizen_proto::vault_open(&ring, &wrong_ctx, &sign_enc).is_err());
}

// ---------------------------------------------------------------------------
// 3. Concurrent redemption prevents double spend (core security red line)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_license_key_concurrent_redemption_prevents_double_spend() {
    let (_db, store) = setup("double-spend").await;
    let store = Arc::new(store);
    let (workspace, app) = seed_workspace_app(&store, "ws-spend", "app-spend").await;

    const GRANT_SEC: i64 = 30 * 24 * 60 * 60;
    let grant_ms = GRANT_SEC * 1_000;
    let key = issue_duration_key(&store, workspace.id, app.id, "LZN-30DAY-CARD", GRANT_SEC).await;
    assert_eq!(key.status, LicenseKeyStatus::Unused);

    let base_now = lizen_domain::now_ms();
    let contenders = 50_usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);

    for index in 0..contenders {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let request = RedeemLicenseKeyRequest {
                workspace_id: workspace.id,
                app_id: app.id,
                license_key_id: key.id,
                existing_subject_id: None,
                existing_entitlement_id: None,
                now_ms: base_now + i64::try_from(index % 2).expect("small index"),
            };
            barrier.wait().await;
            (
                request.now_ms,
                store.redeem_license_key_atomic(&request).await,
            )
        }));
    }

    let mut winners = Vec::new();
    let mut already_redeemed = 0_usize;
    let mut unexpected_errors = Vec::new();
    for handle in handles {
        let (requested_at, result) = handle.await.expect("join contender");
        match result {
            Ok(result) => winners.push((requested_at, result)),
            Err(DomainError::LicenseKeyAlreadyRedeemed) => already_redeemed += 1,
            Err(DomainError::LicenseKeyNotRedeemable { .. }) => already_redeemed += 1,
            Err(other) => unexpected_errors.push(other.to_string()),
        }
    }

    assert!(
        unexpected_errors.is_empty(),
        "unexpected redemption errors: {unexpected_errors:?}"
    );
    assert_eq!(
        winners.len(),
        1,
        "exactly one contender must redeem the key"
    );
    assert_eq!(already_redeemed, contenders - 1, "all 49 others must fail");
    let (winner_requested_at, winner) = &winners[0];

    // Final database state: key redeemed exactly once, bound to the winner.
    let stored_key = store
        .get_license_key(workspace.id, app.id, key.id)
        .await
        .expect("get key")
        .expect("key exists");
    assert_eq!(stored_key.status, LicenseKeyStatus::Redeemed);
    assert_eq!(stored_key.redeemed_by_subject_id, Some(winner.subject.id));
    assert_eq!(stored_key.redeemed_at_ms, Some(*winner_requested_at));

    // Exactly one entitlement was created for the winning anonymous subject.
    let entitlements = store
        .list_entitlements_by_subject(workspace.id, app.id, winner.subject.id)
        .await
        .expect("list entitlements");
    assert_eq!(entitlements.len(), 1);
    assert_eq!(entitlements[0].id, winner.entitlement.id);
    assert_eq!(entitlements[0].kind, EntitlementKind::Duration);
    assert_eq!(entitlements[0].status, EntitlementStatus::Active);
    let expires_at = entitlements[0].expires_at_ms.expect("duration expiry");
    assert_eq!(expires_at, *winner_requested_at + grant_ms);

    let count_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT COUNT(*) FROM entitlements WHERE workspace_id = '{}' AND app_id = '{}'",
                workspace.id, app.id
            ),
        ))
        .await
        .expect("count entitlements")
        .expect("count row");
    let entitlement_count: i64 = count_row.try_get_by_index(0).expect("decode count");
    assert_eq!(
        entitlement_count, 1,
        "entitlement must be created only once"
    );

    // Account-recharge mode stacks onto the existing entitlement exactly once.
    let second_key =
        issue_duration_key(&store, workspace.id, app.id, "LZN-30DAY-RENEW", GRANT_SEC).await;
    let renew_at = base_now + 5_000;
    let renew_request = RedeemLicenseKeyRequest {
        workspace_id: workspace.id,
        app_id: app.id,
        license_key_id: second_key.id,
        existing_subject_id: Some(winner.subject.id),
        existing_entitlement_id: Some(winner.entitlement.id),
        now_ms: renew_at,
    };
    let renewed = store
        .redeem_license_key_atomic(&renew_request)
        .await
        .expect("stack renewal onto existing entitlement");
    assert_eq!(renewed.entitlement.id, winner.entitlement.id);
    assert_eq!(
        renewed.entitlement.expires_at_ms,
        Some(expires_at + grant_ms)
    );
    assert_eq!(renewed.subject.id, winner.subject.id);

    // Replaying the first key through the stacking path must not extend again.
    let replay_request = RedeemLicenseKeyRequest {
        workspace_id: workspace.id,
        app_id: app.id,
        license_key_id: key.id,
        existing_subject_id: Some(winner.subject.id),
        existing_entitlement_id: Some(winner.entitlement.id),
        now_ms: renew_at + 1_000,
    };
    let replay_err = store
        .redeem_license_key_atomic(&replay_request)
        .await
        .expect_err("already redeemed key must fail");
    assert!(matches!(replay_err, DomainError::LicenseKeyAlreadyRedeemed));
    let after_replay = store
        .get_entitlement(workspace.id, app.id, winner.entitlement.id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(after_replay.expires_at_ms, Some(expires_at + grant_ms));

    // Usage-count stacking.
    let mut uses_key = NewLicenseKey::new(
        workspace.id,
        app.id,
        hash_license_key(app.id, "LZN-USES-100"),
        "LZN-USES-...",
        Uuid::now_v7(),
        EntitlementKind::UsageCount,
    );
    uses_key.grant_uses = 100;
    let uses_key = store
        .create_license_keys_batch(&[uses_key])
        .await
        .expect("create usage key")
        .remove(0);
    let uses_result = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(
            workspace.id,
            app.id,
            uses_key.id,
        ))
        .await
        .expect("redeem usage key");
    assert_eq!(uses_result.entitlement.remaining_uses, 100);
    assert_eq!(uses_result.entitlement.expires_at_ms, None);

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 4. Workspace isolation is enforced on every scoped query and mutation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_workspace_isolation_enforced() {
    let (_db, store) = setup("isolation").await;
    let (workspace_a, app_a) = seed_workspace_app(&store, "ws-iso-a", "app-iso-a").await;
    let (workspace_b, app_b) = seed_workspace_app(&store, "ws-iso-b", "app-iso-b").await;

    let key_a = issue_duration_key(&store, workspace_a.id, app_a.id, "LZN-ISO-A", 3_600).await;
    let key_b = issue_duration_key(&store, workspace_b.id, app_b.id, "LZN-ISO-B", 3_600).await;

    // Application lookups are tenant-scoped.
    assert!(store
        .find_application(workspace_a.id, app_b.id)
        .await
        .expect("find app cross")
        .is_none());
    assert!(store
        .find_application_by_slug(workspace_a.id, "app-iso-b")
        .await
        .expect("find slug cross")
        .is_none());
    assert!(store
        .find_application(workspace_b.id, app_b.id)
        .await
        .expect("find own app")
        .is_some());

    // License key listings never reveal another workspace's keys.
    assert!(store
        .list_license_keys(workspace_a.id, app_b.id, &LicenseKeyQuery::default())
        .await
        .expect("list cross")
        .is_empty());
    let list_a = store
        .list_license_keys(workspace_a.id, app_a.id, &LicenseKeyQuery::default())
        .await
        .expect("list own");
    assert_eq!(list_a.len(), 1);
    assert_eq!(list_a[0].id, key_a.id);
    assert!(store
        .get_license_key(workspace_a.id, app_b.id, key_b.id)
        .await
        .expect("get key cross")
        .is_none());
    assert!(store
        .get_license_key(workspace_a.id, app_a.id, key_b.id)
        .await
        .expect("get key mismatched app")
        .is_none());

    // Cross-workspace freeze/revoke must fail and leave the key untouched.
    let freeze_err = store
        .update_license_key_status(workspace_a.id, app_b.id, key_b.id, LicenseKeyStatus::Frozen)
        .await
        .expect_err("cross-workspace freeze must fail");
    assert!(matches!(freeze_err, DomainError::NotFound { .. }));
    let revoke_err = store
        .update_license_key_status(
            workspace_a.id,
            app_a.id,
            key_b.id,
            LicenseKeyStatus::Revoked,
        )
        .await
        .expect_err("cross-workspace revoke must fail");
    assert!(matches!(revoke_err, DomainError::NotFound { .. }));
    let untouched = store
        .get_license_key(workspace_b.id, app_b.id, key_b.id)
        .await
        .expect("get key b")
        .expect("key b exists");
    assert_eq!(untouched.status, LicenseKeyStatus::Unused);

    // Cross-workspace redemption must fail for every mismatched scope tuple.
    for (ws, app) in [
        (workspace_a.id, app_b.id),
        (workspace_a.id, app_a.id),
        (workspace_b.id, app_a.id),
    ] {
        let request = RedeemLicenseKeyRequest::new(ws, app, key_b.id);
        let err = store
            .redeem_license_key_atomic(&request)
            .await
            .expect_err("cross-workspace redeem must fail");
        assert!(
            matches!(err, DomainError::NotFound { .. }),
            "expected NotFound, got {err:?}"
        );
    }
    let still_unused = store
        .get_license_key(workspace_b.id, app_b.id, key_b.id)
        .await
        .expect("get key b")
        .expect("key b exists");
    assert_eq!(still_unused.status, LicenseKeyStatus::Unused);
    assert!(store
        .list_license_keys(workspace_b.id, app_b.id, &LicenseKeyQuery::default())
        .await
        .expect("list b")
        .iter()
        .all(|key| key.redeemed_by_subject_id.is_none()));

    // Cross-workspace batch issuance with a mismatched app fails up front.
    let mismatched = NewLicenseKey::new(
        workspace_a.id,
        app_b.id,
        hash_license_key(app_b.id, "LZN-MISMATCH"),
        "LZN-MISM-...",
        Uuid::now_v7(),
        EntitlementKind::Duration,
    );
    let batch_err = store
        .create_license_keys_batch(&[mismatched])
        .await
        .expect_err("mismatched workspace/app batch must fail");
    assert!(matches!(batch_err, DomainError::NotFound { .. }));
    assert!(store
        .list_license_keys(workspace_b.id, app_b.id, &LicenseKeyQuery::default())
        .await
        .expect("list b")
        .iter()
        .all(|key| key.key_hash != hash_license_key(app_b.id, "LZN-MISMATCH")));

    // Only workspace B can redeem its own key successfully.
    let redeemed = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(
            workspace_b.id,
            app_b.id,
            key_b.id,
        ))
        .await
        .expect("owner workspace redeems own key");
    assert_eq!(redeemed.entitlement.workspace_id, workspace_b.id);
    assert_eq!(redeemed.entitlement.app_id, app_b.id);
    assert!(store
        .list_license_keys(workspace_a.id, app_a.id, &LicenseKeyQuery::default())
        .await
        .expect("list a")
        .iter()
        .all(|key| key.id != key_b.id));

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 5. Session token rotation and forced kick
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_session_token_rotation_and_kick() {
    let (_db, store) = setup("sessions").await;
    let (workspace, app) = seed_workspace_app(&store, "ws-session", "app-session").await;
    let key = issue_duration_key(&store, workspace.id, app.id, "LZN-SESSION", 7_200).await;
    let redeemed = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(workspace.id, app.id, key.id))
        .await
        .expect("redeem key");
    let entitlement = redeemed.entitlement;
    let now = lizen_domain::now_ms();

    // Device binding.
    let binding = store
        .create_device_binding(&NewDeviceBinding::new(
            workspace.id,
            app.id,
            entitlement.id,
            sample_factors(),
        ))
        .await
        .expect("create device binding");
    assert_eq!(binding.status, DeviceStatus::Active);
    let active_devices = store
        .list_active_devices(workspace.id, app.id, entitlement.id)
        .await
        .expect("list active devices");
    assert_eq!(active_devices.len(), 1);
    assert_eq!(active_devices[0].id, binding.id);
    assert_eq!(active_devices[0].factor_hashes, sample_factors());

    // Unbind counter increments atomically.
    assert_eq!(
        store
            .increment_unbind_count(workspace.id, app.id, entitlement.id)
            .await
            .expect("increment unbind"),
        1
    );
    assert_eq!(
        store
            .increment_unbind_count(workspace.id, app.id, entitlement.id)
            .await
            .expect("increment unbind"),
        2
    );
    let entitlement_after = store
        .get_entitlement(workspace.id, app.id, entitlement.id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(entitlement_after.unbind_used_count, 2);

    // Active session starts at rotation_seq 0 with an online state.
    let token_0 = hash_token("session-token-0");
    let token_1 = hash_token("session-token-1");
    let token_2 = hash_token("session-token-2");
    let token_evil = hash_token("session-token-evil");
    let session = store
        .create_active_session(&NewActiveSession::new(
            workspace.id,
            app.id,
            entitlement.id,
            binding.id,
            TransportMode::HttpHeartbeat,
            token_0.clone(),
            now + 3_600_000,
        ))
        .await
        .expect("create session");
    assert_eq!(session.rotation_seq, 0);
    assert_eq!(session.state, SessionState::Online);

    // Rotation #1 succeeds and strictly increments rotation_seq.
    let rotated_1 = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_0,
            0,
            &token_1,
            now + 7_200_000,
            now + 1_000,
        ))
        .await
        .expect("first rotation");
    assert_eq!(rotated_1.rotation_seq, 1);
    assert_eq!(rotated_1.token_hash, token_1);
    assert_eq!(rotated_1.expires_at_ms, now + 7_200_000);
    assert_eq!(rotated_1.last_heartbeat_at_ms, now + 1_000);

    // Old token or old sequence numbers are rejected.
    let stale_token = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_0,
            0,
            &token_evil,
            now + 8_000_000,
            now + 2_000,
        ))
        .await
        .expect_err("old token must be rejected");
    assert!(matches!(stale_token, DomainError::SessionRotationConflict));

    let stale_seq = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_1,
            0,
            &token_evil,
            now + 8_000_000,
            now + 2_000,
        ))
        .await
        .expect_err("stale sequence must be rejected");
    assert!(matches!(stale_seq, DomainError::SessionRotationConflict));

    let wrong_token = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_evil,
            1,
            &token_0,
            now + 8_000_000,
            now + 2_000,
        ))
        .await
        .expect_err("unknown token must be rejected");
    assert!(matches!(wrong_token, DomainError::SessionRotationConflict));

    // The rejected attempts did not alter the session.
    let after_rejections = store
        .get_active_session(workspace.id, app.id, session.id)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(after_rejections.rotation_seq, 1);
    assert_eq!(after_rejections.token_hash, token_1);

    // Rotation #2 with the current token + seq succeeds.
    let rotated_2 = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_1,
            1,
            &token_2,
            now + 9_000_000,
            now + 3_000,
        ))
        .await
        .expect("second rotation");
    assert_eq!(rotated_2.rotation_seq, 2);
    assert_eq!(rotated_2.token_hash, token_2);

    // Forced kick (admin action): state changes and the session leaves the
    // active list; further rotation is rejected.
    let kicked = store
        .update_session_state(workspace.id, app.id, session.id, SessionState::Kicked)
        .await
        .expect("kick session");
    assert_eq!(kicked.state, SessionState::Kicked);
    let rotate_after_kick = store
        .rotate_session_token(&SessionTokenRotation::new(
            workspace.id,
            app.id,
            session.id,
            &token_2,
            2,
            &token_evil,
            now + 10_000_000,
            now + 4_000,
        ))
        .await
        .expect_err("kicked session cannot rotate");
    assert!(matches!(
        rotate_after_kick,
        DomainError::SessionRotationConflict
    ));
    assert!(store
        .list_active_sessions(workspace.id, app.id)
        .await
        .expect("list active sessions")
        .is_empty());

    // Device unbind removes it from the active device list.
    let unbound = store
        .update_device_status(workspace.id, app.id, binding.id, DeviceStatus::Unbound)
        .await
        .expect("unbind device");
    assert_eq!(unbound.status, DeviceStatus::Unbound);
    assert!(store
        .list_active_devices(workspace.id, app.id, entitlement.id)
        .await
        .expect("list active devices")
        .is_empty());

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 6. In-memory nonce anti-replay is atomic under 50-way concurrency
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_in_memory_state_store_concurrent_nonce_replay() {
    let store = Arc::new(InMemoryStateStore::new());
    let app_id = Uuid::now_v7();
    let nonce = [0x42_u8; 16];
    let contenders = 50_usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let ttl = Duration::from_secs(5);

    let mut handles = Vec::with_capacity(contenders);
    for _ in 0..contenders {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store.check_and_record_nonce(app_id, &nonce, ttl).await
        }));
    }

    let mut accepted = 0_usize;
    let mut rejected = 0_usize;
    for handle in handles {
        let accepted_first = handle
            .await
            .expect("join contender")
            .expect("nonce check succeeds");
        if accepted_first {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(accepted, 1, "strictly one contender may record the nonce");
    assert_eq!(rejected, contenders - 1, "the other 49 must be replays");

    // Later replay with the same (app_id, nonce) is still rejected.
    assert!(!store
        .check_and_record_nonce(app_id, &nonce, ttl)
        .await
        .expect("later replay check"));

    // The same nonce bytes under a different app_id are independent.
    let other_app = Uuid::now_v7();
    assert!(store
        .check_and_record_nonce(other_app, &nonce, ttl)
        .await
        .expect("different app nonce"));

    // A different nonce for the same app is independent.
    let other_nonce = [0x24_u8; 16];
    assert!(store
        .check_and_record_nonce(app_id, &other_nonce, ttl)
        .await
        .expect("different nonce for same app"));

    // TTL expiry releases the nonce again.
    let expiring_nonce = [0x99_u8; 16];
    let short_ttl = Duration::from_millis(80);
    assert!(store
        .check_and_record_nonce(app_id, &expiring_nonce, short_ttl)
        .await
        .expect("first short-ttl nonce"));
    assert!(!store
        .check_and_record_nonce(app_id, &expiring_nonce, short_ttl)
        .await
        .expect("immediate replay of short-ttl nonce"));
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(store
        .check_and_record_nonce(app_id, &expiring_nonce, short_ttl)
        .await
        .expect("expired nonce may be recorded again"));
    assert!(!store
        .check_and_record_nonce(app_id, &expiring_nonce, short_ttl)
        .await
        .expect("replay after re-record is rejected"));
}

// ---------------------------------------------------------------------------
// 7. In-memory rate limiting and per-app pub/sub kick isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_in_memory_state_store_peek_and_reset_rate_limit() {
    let store = InMemoryStateStore::new();
    let bucket = "admin:login:pair_fail:peek";
    let window = Duration::from_secs(60);

    let empty = store
        .peek_rate_limit(bucket, 2, window)
        .await
        .expect("peek empty");
    assert!(empty.allowed);
    assert_eq!(empty.remaining, 2);
    assert!(empty.reset_after_ms > 0 && empty.reset_after_ms <= 60_000);
    // Peeking must never consume quota.
    assert_eq!(
        store
            .peek_rate_limit(bucket, 2, window)
            .await
            .expect("peek again")
            .remaining,
        2
    );

    let first = store
        .check_rate_limit(bucket, 2, window)
        .await
        .expect("first check");
    assert!(first.allowed);
    assert_eq!(first.remaining, 1);
    let peeked = store
        .peek_rate_limit(bucket, 2, window)
        .await
        .expect("peek after first");
    assert!(peeked.allowed);
    assert_eq!(peeked.remaining, 1);

    let second = store
        .check_rate_limit(bucket, 2, window)
        .await
        .expect("second check");
    assert!(second.allowed);
    assert_eq!(second.remaining, 0);
    let exhausted = store
        .peek_rate_limit(bucket, 2, window)
        .await
        .expect("peek exhausted");
    assert!(!exhausted.allowed);
    assert_eq!(exhausted.remaining, 0);
    assert!(exhausted.reset_after_ms > 0);

    store
        .reset_rate_limit(bucket)
        .await
        .expect("reset existing bucket");
    let after_reset = store
        .peek_rate_limit(bucket, 2, window)
        .await
        .expect("peek after reset");
    assert!(after_reset.allowed);
    assert_eq!(after_reset.remaining, 2);
    store
        .reset_rate_limit("never-created-bucket")
        .await
        .expect("reset missing bucket is a no-op");

    // Expired windows are reported as fresh by peek without mutating them.
    let short_bucket = "peek-short-window";
    let short_window = Duration::from_millis(60);
    let _ = store
        .check_rate_limit(short_bucket, 1, short_window)
        .await
        .expect("consume short bucket");
    assert!(
        !store
            .peek_rate_limit(short_bucket, 1, short_window)
            .await
            .expect("peek short bucket")
            .allowed
    );
    tokio::time::sleep(Duration::from_millis(90)).await;
    let expired = store
        .peek_rate_limit(short_bucket, 1, short_window)
        .await
        .expect("peek expired bucket");
    assert!(expired.allowed);
    assert_eq!(expired.remaining, 1);

    // Zero quota or zero windows are rejected consistently on both paths.
    assert!(store.peek_rate_limit(bucket, 0, window).await.is_err());
    assert!(store
        .peek_rate_limit(bucket, 1, Duration::ZERO)
        .await
        .is_err());
    assert!(store.check_rate_limit(bucket, 0, window).await.is_err());
    assert!(store
        .check_rate_limit(bucket, 1, Duration::ZERO)
        .await
        .is_err());
}

#[tokio::test]
async fn test_in_memory_state_store_rate_limit_and_pubsub_kick() {
    let store = InMemoryStateStore::new();

    // Rate limiting: exactly `max_requests` requests pass, then denials.
    let bucket = "login:203.0.113.10";
    let window = Duration::from_secs(60);
    let first = store
        .check_rate_limit(bucket, 3, window)
        .await
        .expect("rate limit 1");
    assert!(first.allowed);
    assert_eq!(first.remaining, 2);
    assert!(first.reset_after_ms > 0 && first.reset_after_ms <= 60_000);

    let second = store
        .check_rate_limit(bucket, 3, window)
        .await
        .expect("rate limit 2");
    assert!(second.allowed);
    assert_eq!(second.remaining, 1);

    let third = store
        .check_rate_limit(bucket, 3, window)
        .await
        .expect("rate limit 3");
    assert!(third.allowed);
    assert_eq!(third.remaining, 0);

    for _ in 0..3 {
        let denied = store
            .check_rate_limit(bucket, 3, window)
            .await
            .expect("rate limit denied");
        assert!(!denied.allowed);
        assert_eq!(denied.remaining, 0);
        assert!(denied.reset_after_ms > 0);
    }

    // Independent buckets do not share quota.
    let other_bucket = store
        .check_rate_limit("login:203.0.113.11", 1, window)
        .await
        .expect("other bucket");
    assert!(other_bucket.allowed);
    assert_eq!(other_bucket.remaining, 0);

    // Window rolls over automatically.
    let short_bucket = "short-window";
    let short_window = Duration::from_millis(70);
    assert!(
        store
            .check_rate_limit(short_bucket, 1, short_window)
            .await
            .expect("short window first")
            .allowed
    );
    assert!(
        !store
            .check_rate_limit(short_bucket, 1, short_window)
            .await
            .expect("short window second")
            .allowed
    );
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        store
            .check_rate_limit(short_bucket, 1, short_window)
            .await
            .expect("short window reset")
            .allowed
    );

    // Online session cache with app isolation and TTL eviction.
    let app_a = Uuid::now_v7();
    let app_b = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    let snapshot = OnlineSessionSnapshot::new(
        app_a,
        session_id,
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        lizen_domain::now_ms() + 60_000,
    );
    store
        .upsert_online_session(snapshot.clone(), Duration::from_secs(30))
        .await
        .expect("upsert session");
    assert_eq!(
        store
            .get_online_session(app_a, session_id)
            .await
            .expect("get session"),
        Some(snapshot.clone())
    );
    assert!(store
        .get_online_session(app_b, session_id)
        .await
        .expect("cross-app session lookup")
        .is_none());
    assert_eq!(
        store
            .list_online_sessions(app_a)
            .await
            .expect("list sessions a"),
        vec![snapshot.clone()]
    );
    assert!(store
        .list_online_sessions(app_b)
        .await
        .expect("list sessions b")
        .is_empty());
    store
        .remove_online_session(app_a, session_id)
        .await
        .expect("remove session");
    assert!(store
        .get_online_session(app_a, session_id)
        .await
        .expect("get removed session")
        .is_none());

    let expiring = OnlineSessionSnapshot::new(
        app_a,
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        lizen_domain::now_ms() + 60_000,
    );
    store
        .upsert_online_session(expiring.clone(), Duration::from_millis(50))
        .await
        .expect("upsert expiring session");
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert!(store
        .get_online_session(app_a, expiring.session_id)
        .await
        .expect("get expired session")
        .is_none());
    assert!(store
        .list_online_sessions(app_a)
        .await
        .expect("list expired sessions")
        .is_empty());

    // Pub/sub: multiple subscribers on app_a receive the Kick in milliseconds.
    let mut sub_a_1 = store.subscribe_session_commands(app_a);
    let mut sub_a_2 = store.subscribe_session_commands(app_a);
    let mut sub_b = store.subscribe_session_commands(app_b);

    let kick = SessionPushEvent::kick(app_a, session_id, lizen_domain::now_ms());
    store
        .publish_session_command(kick.clone())
        .await
        .expect("publish kick");

    let received_1 = tokio::time::timeout(Duration::from_millis(200), sub_a_1.recv())
        .await
        .expect("subscriber 1 timeout")
        .expect("subscriber 1 recv");
    let received_2 = tokio::time::timeout(Duration::from_millis(200), sub_a_2.recv())
        .await
        .expect("subscriber 2 timeout")
        .expect("subscriber 2 recv");
    assert_eq!(received_1, kick);
    assert_eq!(received_2, kick);
    assert_eq!(received_1.command, HeartbeatCommand::Kick);
    assert_eq!(received_1.session_id, Some(session_id));

    // app_b strictly does not see app_a's event.
    let leaked = tokio::time::timeout(Duration::from_millis(80), sub_b.recv()).await;
    assert!(leaked.is_err(), "app_b must not receive app_a kick events");

    // Announcement on app_b reaches only app_b subscribers.
    let announcement =
        SessionPushEvent::announcement(app_b, "maintenance window", 1_800_000_000_000);
    store
        .publish_session_command(announcement.clone())
        .await
        .expect("publish announcement");
    let received_b = tokio::time::timeout(Duration::from_millis(200), sub_b.recv())
        .await
        .expect("subscriber b timeout")
        .expect("subscriber b recv");
    assert_eq!(received_b, announcement);
    assert_eq!(received_b.command, HeartbeatCommand::Announcement);
    let leaked_to_a = tokio::time::timeout(Duration::from_millis(80), sub_a_1.recv()).await;
    assert!(leaked_to_a.is_err(), "app_a must not receive app_b events");
}

// ---------------------------------------------------------------------------
// 8. Blacklist CRUD and append-only descending audit log pagination
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_blacklist_and_append_only_audit_logs() {
    let (_db, store) = setup("security").await;
    let (workspace, app) = seed_workspace_app(&store, "ws-sec", "app-sec").await;
    let (other_workspace, other_app) =
        seed_workspace_app(&store, "ws-sec-other", "app-sec-other").await;
    let now = lizen_domain::now_ms();

    // IP (app-scoped), HWID factor (workspace-global), subject (app-scoped).
    let ip_entry = store
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            "203.0.113.9",
        ))
        .await
        .expect("add ip blacklist");

    let factor_digest = compute_factor_digest(app.id, "board_uuid", "RAW-BOARD-UUID");
    let mut factor_input = NewBlacklistEntry::new(
        workspace.id,
        None,
        BlacklistTargetType::HwidFactor,
        factor_digest.clone(),
    );
    factor_input.reason = Some("shared hardware factor".to_owned());
    let factor_entry = store
        .add_blacklist_entry(&factor_input)
        .await
        .expect("add hwid factor blacklist");

    let subject_target = Uuid::now_v7().to_string();
    let subject_entry = store
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Subject,
            subject_target.clone(),
        ))
        .await
        .expect("add subject blacklist");

    // All three types match in their own scope.
    assert_eq!(
        store
            .find_blacklist_match(
                workspace.id,
                Some(app.id),
                BlacklistTargetType::Ip,
                "203.0.113.9",
                now
            )
            .await
            .expect("match ip"),
        Some(ip_entry.clone())
    );
    assert_eq!(
        store
            .find_blacklist_match(
                workspace.id,
                Some(app.id),
                BlacklistTargetType::HwidFactor,
                &factor_digest,
                now
            )
            .await
            .expect("match hwid factor"),
        Some(factor_entry.clone())
    );
    assert_eq!(
        store
            .find_blacklist_match(
                workspace.id,
                Some(app.id),
                BlacklistTargetType::Subject,
                &subject_target,
                now
            )
            .await
            .expect("match subject"),
        Some(subject_entry.clone())
    );
    // Workspace-global entries also match when querying with `app_id = None`.
    assert_eq!(
        store
            .find_blacklist_match(
                workspace.id,
                None,
                BlacklistTargetType::HwidFactor,
                &factor_digest,
                now
            )
            .await
            .expect("match global"),
        Some(factor_entry.clone())
    );
    // App-scoped entries do not match a different app or global scope.
    assert!(store
        .find_blacklist_match(
            workspace.id,
            Some(other_app.id),
            BlacklistTargetType::Ip,
            "203.0.113.9",
            now
        )
        .await
        .expect("match other app")
        .is_none());
    assert!(store
        .find_blacklist_match(
            workspace.id,
            None,
            BlacklistTargetType::Ip,
            "203.0.113.9",
            now
        )
        .await
        .expect("match global ip")
        .is_none());

    // Another workspace cannot observe or remove the entries.
    assert!(store
        .find_blacklist_match(
            other_workspace.id,
            Some(other_app.id),
            BlacklistTargetType::HwidFactor,
            &factor_digest,
            now
        )
        .await
        .expect("cross-workspace match")
        .is_none());
    assert!(!store
        .remove_blacklist_entry(other_workspace.id, ip_entry.id)
        .await
        .expect("cross-workspace remove"));

    // Listing honours scope.
    let all_in_ws = store
        .list_blacklist_entries(workspace.id, None, true)
        .await
        .expect("list all");
    assert_eq!(all_in_ws.len(), 3);
    let for_app = store
        .list_blacklist_entries(workspace.id, Some(app.id), true)
        .await
        .expect("list for app incl global");
    assert_eq!(for_app.len(), 3);
    let app_only = store
        .list_blacklist_entries(workspace.id, Some(app.id), false)
        .await
        .expect("list app only");
    assert_eq!(app_only.len(), 2);
    let global_only = store
        .list_blacklist_entries(workspace.id, None, false)
        .await
        .expect("list global only");
    assert_eq!(global_only.len(), 1);
    assert_eq!(global_only[0].id, factor_entry.id);

    // Removal is effective and idempotent.
    assert!(store
        .remove_blacklist_entry(workspace.id, ip_entry.id)
        .await
        .expect("remove ip"));
    assert!(store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Ip,
            "203.0.113.9",
            now
        )
        .await
        .expect("match removed ip")
        .is_none());
    assert!(!store
        .remove_blacklist_entry(workspace.id, ip_entry.id)
        .await
        .expect("remove ip twice"));

    // Expired entries never match.
    let mut expired_input = NewBlacklistEntry::new(
        workspace.id,
        None,
        BlacklistTargetType::Cidr,
        "198.51.100.0/24",
    );
    expired_input.expires_at_ms = Some(now - 1);
    let _expired_entry = store
        .add_blacklist_entry(&expired_input)
        .await
        .expect("add expired entry");
    assert!(store
        .find_blacklist_match(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::Cidr,
            "198.51.100.0/24",
            now
        )
        .await
        .expect("match expired")
        .is_none());

    // Append-only audit logs: newest first, stable offset/limit pagination.
    let base_ms = 1_800_000_000_000_i64;
    for index in 0..5_i64 {
        let mut entry = AuditLog::new(
            workspace.id,
            Some(app.id),
            AuditActorType::Admin,
            Some("admin-1".to_owned()),
            format!("event_{index}"),
        );
        entry.created_at_ms = base_ms + index * 1_000;
        entry.ip = Some("203.0.113.20".to_owned());
        entry.detail_json = Some(format!("{{\"seq\":{index}}}"));
        let appended = store.append_audit_log(&entry).await.expect("append audit");
        assert_eq!(appended, entry);
    }
    // A workspace-level log from the same workspace plus a foreign workspace log.
    let mut workspace_level = AuditLog::new(
        workspace.id,
        None,
        AuditActorType::System,
        None,
        "workspace_event",
    );
    workspace_level.created_at_ms = base_ms + 9_000;
    store
        .append_audit_log(&workspace_level)
        .await
        .expect("append workspace log");
    let mut foreign = AuditLog::new(
        other_workspace.id,
        Some(other_app.id),
        AuditActorType::System,
        None,
        "foreign_event",
    );
    foreign.created_at_ms = base_ms + 99_000;
    store
        .append_audit_log(&foreign)
        .await
        .expect("append foreign log");

    // Duplicate primary key is rejected: the log is append-only.
    let mut duplicate = AuditLog::new(
        workspace.id,
        Some(app.id),
        AuditActorType::System,
        None,
        "duplicate_event",
    );
    duplicate.created_at_ms = base_ms + 9_500;
    let duplicate_again = AuditLog {
        id: duplicate.id,
        ..duplicate.clone()
    };
    store
        .append_audit_log(&duplicate)
        .await
        .expect("append first copy");
    let dup_err = store
        .append_audit_log(&duplicate_again)
        .await
        .expect_err("duplicate audit id must fail");
    assert!(matches!(dup_err, DomainError::AlreadyExists { .. }));

    // Descending pagination across all workspace logs (6 real logs + duplicate_event at index 6).
    let page1 = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: None,
                limit: 2,
                offset: 0,
            },
        )
        .await
        .expect("audit page 1");
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].event_type, "duplicate_event");
    assert_eq!(page1[1].event_type, "workspace_event");

    let page2 = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: None,
                limit: 2,
                offset: 2,
            },
        )
        .await
        .expect("audit page 2");
    assert_eq!(page2.len(), 2);
    assert_eq!(page2[0].event_type, "event_4");
    assert_eq!(page2[1].event_type, "event_3");
    assert!(page2[0].created_at_ms >= page2[1].created_at_ms);

    let page3 = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: None,
                limit: 2,
                offset: 4,
            },
        )
        .await
        .expect("audit page 3");
    assert_eq!(page3.len(), 2);
    assert_eq!(page3[0].event_type, "event_2");
    assert_eq!(page3[1].event_type, "event_1");

    let page4 = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: None,
                limit: 2,
                offset: 6,
            },
        )
        .await
        .expect("audit page 4");
    assert_eq!(page4.len(), 1);
    assert_eq!(page4[0].event_type, "event_0");

    let page5 = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: None,
                limit: 2,
                offset: 8,
            },
        )
        .await
        .expect("audit page 5");
    assert!(page5.is_empty());

    // App filter excludes workspace-level and foreign logs.
    let app_logs = store
        .list_audit_logs(
            workspace.id,
            &AuditLogQuery {
                app_id: Some(app.id),
                limit: 20,
                offset: 0,
            },
        )
        .await
        .expect("audit app filter");
    assert_eq!(app_logs.len(), 6);
    assert!(app_logs.iter().all(|log| log.workspace_id == workspace.id));
    assert!(app_logs.iter().all(|log| log.app_id == Some(app.id)));
    assert!(app_logs.iter().all(|log| log.event_type != "foreign_event"));
    let timestamps: Vec<i64> = app_logs.iter().map(|log| log.created_at_ms).collect();
    let mut sorted = timestamps.clone();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(timestamps, sorted, "audit logs must be newest-first");

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 9. Concurrent stacking of distinct license keys onto one entitlement
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_concurrent_stacking_of_distinct_keys_is_atomic() {
    let (_db, store) = setup("stacking").await;
    let store = Arc::new(store);
    let (workspace, app) = seed_workspace_app(&store, "ws-stack", "app-stack").await;

    const GRANT_SEC: i64 = 7 * 24 * 60 * 60;
    let grant_ms = GRANT_SEC * 1_000;
    let initial_key =
        issue_duration_key(&store, workspace.id, app.id, "LZN-STACK-INITIAL", GRANT_SEC).await;
    let base_now = lizen_domain::now_ms();
    let initial = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest {
            workspace_id: workspace.id,
            app_id: app.id,
            license_key_id: initial_key.id,
            existing_subject_id: None,
            existing_entitlement_id: None,
            now_ms: base_now,
        })
        .await
        .expect("initial redemption");
    let base_expiry = initial.entitlement.expires_at_ms.expect("initial expiry");
    assert_eq!(base_expiry, base_now + grant_ms);

    let contenders = 16_usize;
    let batch_id = Uuid::now_v7();
    let mut new_keys = Vec::new();
    for index in 0..contenders {
        let mut new_key = NewLicenseKey::new(
            workspace.id,
            app.id,
            hash_license_key(app.id, &format!("LZN-STACK-{index}")),
            format!("LZN-STK-{index:02}"),
            batch_id,
            EntitlementKind::Duration,
        );
        new_key.grant_duration_sec = GRANT_SEC;
        "pro_duration".clone_into(&mut new_key.plan_code);
        new_keys.push(new_key);
    }
    let created = store
        .create_license_keys_batch(&new_keys)
        .await
        .expect("create stacking batch");
    let key_ids: Vec<Uuid> = created.iter().map(|key| key.id).collect();

    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for (index, key_id) in key_ids.into_iter().enumerate() {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let subject_id = initial.subject.id;
        let entitlement_id = initial.entitlement.id;
        handles.push(tokio::spawn(async move {
            let request = RedeemLicenseKeyRequest {
                workspace_id: workspace.id,
                app_id: app.id,
                license_key_id: key_id,
                existing_subject_id: Some(subject_id),
                existing_entitlement_id: Some(entitlement_id),
                now_ms: base_now + 5_000 + i64::try_from(index).expect("small index"),
            };
            barrier.wait().await;
            store.redeem_license_key_atomic(&request).await
        }));
    }

    let mut successes = 0_usize;
    let mut failures = Vec::new();
    for handle in handles {
        match handle.await.expect("join contender") {
            Ok(_) => successes += 1,
            Err(error) => failures.push(error.to_string()),
        }
    }
    assert!(failures.is_empty(), "stacking failures: {failures:?}");
    assert_eq!(successes, contenders);

    let entitlement = store
        .get_entitlement(workspace.id, app.id, initial.entitlement.id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(
        entitlement.expires_at_ms,
        Some(base_expiry + grant_ms * i64::try_from(contenders).expect("small contender count")),
        "every redeemed card must add its full grant exactly once"
    );

    let keys = store
        .list_license_keys(workspace.id, app.id, &LicenseKeyQuery::default())
        .await
        .expect("list keys");
    assert_eq!(keys.len(), 1 + contenders);
    assert!(keys
        .iter()
        .all(|key| key.status == LicenseKeyStatus::Redeemed));
    let entitlements = store
        .list_entitlements_by_subject(workspace.id, app.id, initial.subject.id)
        .await
        .expect("list entitlements");
    assert_eq!(entitlements.len(), 1, "stacking must reuse the entitlement");

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 10. Stacking compatibility rules, grant validation and parent scoping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_entitlement_stacking_rules_and_grant_validation() {
    let (_db, store) = setup("stack-rules").await;
    let (workspace, app) = seed_workspace_app(&store, "ws-rules", "app-rules").await;
    let (other_workspace, other_app) =
        seed_workspace_app(&store, "ws-rules-other", "app-rules-other").await;

    let duration_key =
        issue_duration_key(&store, workspace.id, app.id, "LZN-RULES-DUR", 3_600).await;
    let redeemed = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(
            workspace.id,
            app.id,
            duration_key.id,
        ))
        .await
        .expect("redeem duration key");
    let subject_id = redeemed.subject.id;
    let entitlement_id = redeemed.entitlement.id;
    let original_expiry = redeemed.entitlement.expires_at_ms.expect("expiry");

    // A usage-count card must not be stacked onto a duration entitlement.
    let mut usage_key = NewLicenseKey::new(
        workspace.id,
        app.id,
        hash_license_key(app.id, "LZN-RULES-USES"),
        "LZN-RULE-U...",
        Uuid::now_v7(),
        EntitlementKind::UsageCount,
    );
    usage_key.grant_uses = 50;
    let usage_key = store
        .create_license_keys_batch(&[usage_key])
        .await
        .expect("create usage key")
        .remove(0);
    let incompatible = RedeemLicenseKeyRequest {
        workspace_id: workspace.id,
        app_id: app.id,
        license_key_id: usage_key.id,
        existing_subject_id: Some(subject_id),
        existing_entitlement_id: Some(entitlement_id),
        now_ms: lizen_domain::now_ms() + 1_000,
    };
    let err = store
        .redeem_license_key_atomic(&incompatible)
        .await
        .expect_err("cross-kind stacking must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));
    let usage_after = store
        .get_license_key(workspace.id, app.id, usage_key.id)
        .await
        .expect("get usage key")
        .expect("usage key exists");
    assert_eq!(usage_after.status, LicenseKeyStatus::Unused);
    let entitlement_after = store
        .get_entitlement(workspace.id, app.id, entitlement_id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(entitlement_after.expires_at_ms, Some(original_expiry));
    assert_eq!(entitlement_after.remaining_uses, 0);

    // Negative grants and limits are rejected at issuance.
    let mut negative = NewLicenseKey::new(
        workspace.id,
        app.id,
        hash_license_key(app.id, "LZN-RULES-NEG"),
        "LZN-RULE-N...",
        Uuid::now_v7(),
        EntitlementKind::Duration,
    );
    negative.grant_duration_sec = -60;
    let err = store
        .create_license_keys_batch(&[negative])
        .await
        .expect_err("negative grant must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));
    let mut negative_uses = NewLicenseKey::new(
        workspace.id,
        app.id,
        hash_license_key(app.id, "LZN-RULES-NEG-USES"),
        "LZN-RULE-N2",
        Uuid::now_v7(),
        EntitlementKind::UsageCount,
    );
    negative_uses.grant_uses = -1;
    let err = store
        .create_license_keys_batch(&[negative_uses])
        .await
        .expect_err("negative uses must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));
    let mut negative_entitlement = NewEntitlement::new(
        workspace.id,
        app.id,
        subject_id,
        "bad",
        EntitlementKind::UsageCount,
    );
    negative_entitlement.remaining_uses = -1;
    let err = store
        .create_entitlement(&negative_entitlement)
        .await
        .expect_err("negative remaining uses must be rejected");
    assert!(matches!(err, DomainError::InvalidInput(_)));

    // Cross-workspace parent references are rejected on write paths.
    let cross_subject =
        NewSubject::registered(other_workspace.id, app.id, "cross-user", None, None);
    let err = store
        .create_subject(&cross_subject)
        .await
        .expect_err("foreign app subject must be rejected");
    assert!(matches!(err, DomainError::NotFound { .. }));
    let cross_blacklist = NewBlacklistEntry::new(
        workspace.id,
        Some(other_app.id),
        BlacklistTargetType::Ip,
        "198.51.100.7",
    );
    let err = store
        .add_blacklist_entry(&cross_blacklist)
        .await
        .expect_err("foreign app blacklist entry must be rejected");
    assert!(matches!(err, DomainError::NotFound { .. }));
    let cross_binding = NewDeviceBinding::new(
        other_workspace.id,
        other_app.id,
        entitlement_id,
        sample_factors(),
    );
    let err = store
        .create_device_binding(&cross_binding)
        .await
        .expect_err("foreign entitlement binding must be rejected");
    assert!(matches!(err, DomainError::NotFound { .. }));

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 11. Session expiry is enforced and concurrent rotation has one winner
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_session_expiry_and_concurrent_rotation() {
    let (_db, store) = setup("session-expiry").await;
    let store = Arc::new(store);
    let (workspace, app) = seed_workspace_app(&store, "ws-sess-exp", "app-sess-exp").await;
    let key = issue_duration_key(&store, workspace.id, app.id, "LZN-SESS-EXP", 7_200).await;
    let redeemed = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest::new(workspace.id, app.id, key.id))
        .await
        .expect("redeem key");
    let entitlement = redeemed.entitlement;
    let binding = store
        .create_device_binding(&NewDeviceBinding::new(
            workspace.id,
            app.id,
            entitlement.id,
            sample_factors(),
        ))
        .await
        .expect("create binding");
    let now = lizen_domain::now_ms();

    let past_expiry = store
        .create_active_session(&NewActiveSession::new(
            workspace.id,
            app.id,
            entitlement.id,
            binding.id,
            TransportMode::HttpHeartbeat,
            hash_token("expired-before-create"),
            now - 1,
        ))
        .await
        .expect_err("past expiry must be rejected");
    assert!(matches!(past_expiry, DomainError::InvalidInput(_)));

    let token_0 = hash_token("expiry-token-0");
    let session = store
        .create_active_session(&NewActiveSession::new(
            workspace.id,
            app.id,
            entitlement.id,
            binding.id,
            TransportMode::HttpHeartbeat,
            token_0.clone(),
            now + 60_000,
        ))
        .await
        .expect("create session");

    // The row still says `online`, but its expiry timestamp has passed.
    let expired_rotation = SessionTokenRotation::new(
        workspace.id,
        app.id,
        session.id,
        token_0.clone(),
        0,
        hash_token("expiry-token-expired"),
        now + 120_000,
        now + 60_001,
    );
    let err = store
        .rotate_session_token(&expired_rotation)
        .await
        .expect_err("time-expired session must not rotate");
    assert!(matches!(err, DomainError::SessionRotationConflict));

    let non_future_expiry = SessionTokenRotation::new(
        workspace.id,
        app.id,
        session.id,
        token_0.clone(),
        0,
        hash_token("expiry-token-nonfuture"),
        now + 10_000,
        now + 10_000,
    );
    let err = store
        .rotate_session_token(&non_future_expiry)
        .await
        .expect_err("new expiry must be in the future");
    assert!(matches!(err, DomainError::InvalidInput(_)));

    // An already-expired online row must not be listed as active.
    let short_expiry = lizen_domain::now_ms() + 40;
    let short_session = store
        .create_active_session(&NewActiveSession::new(
            workspace.id,
            app.id,
            entitlement.id,
            binding.id,
            TransportMode::HttpHeartbeat,
            hash_token("expiry-token-short"),
            short_expiry,
        ))
        .await
        .expect("create short session");
    tokio::time::sleep(Duration::from_millis(90)).await;
    let active = store
        .list_active_sessions(workspace.id, app.id)
        .await
        .expect("list active sessions");
    assert!(
        active.iter().all(|item| item.id != short_session.id),
        "time-expired session must not be listed as active"
    );

    // Concurrent rotation using the same old token/sequence: one winner only.
    let contenders = 16_usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for index in 0..contenders {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let session_id = session.id;
        let old_token = token_0.clone();
        handles.push(tokio::spawn(async move {
            let rotation = SessionTokenRotation::new(
                workspace.id,
                app.id,
                session_id,
                old_token,
                0,
                hash_token(&format!("expiry-rotated-{index}")),
                now + 120_000,
                now + 1_000,
            );
            barrier.wait().await;
            store.rotate_session_token(&rotation).await
        }));
    }
    let mut winners = 0_usize;
    let mut conflicts = 0_usize;
    let mut unexpected = Vec::new();
    for handle in handles {
        match handle.await.expect("join contender") {
            Ok(rotated) => {
                winners += 1;
                assert_eq!(rotated.rotation_seq, 1);
            }
            Err(DomainError::SessionRotationConflict) => conflicts += 1,
            Err(error) => unexpected.push(error.to_string()),
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected rotation errors: {unexpected:?}"
    );
    assert_eq!(winners, 1, "exactly one concurrent rotation may win");
    assert_eq!(conflicts, contenders - 1);
    let final_session = store
        .get_active_session(workspace.id, app.id, session.id)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(final_session.rotation_seq, 1);

    // A kicked session can never be resurrected to `online`.
    let kicked = store
        .update_session_state(workspace.id, app.id, session.id, SessionState::Kicked)
        .await
        .expect("kick session");
    assert_eq!(kicked.state, SessionState::Kicked);
    let resurrect = store
        .update_session_state(workspace.id, app.id, session.id, SessionState::Online)
        .await
        .expect_err("kicked session must not return online");
    assert!(matches!(
        resurrect,
        DomainError::InvalidStatusTransition { .. }
    ));

    store.close().await.expect("close store");
}

// ---------------------------------------------------------------------------
// 12. Optional cross-database contract test (PostgreSQL / MySQL)
// ---------------------------------------------------------------------------

/// Runs the same contract against real PostgreSQL/MySQL servers when
/// `LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL` are set. Without those
/// environment variables the test is a no-op, so the default SQLite-only
/// acceptance run stays self-contained.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_external_database_backends_when_configured() {
    for variable in ["LIZEN_TEST_POSTGRES_URL", "LIZEN_TEST_MYSQL_URL"] {
        let Ok(url) = std::env::var(variable) else {
            continue;
        };
        run_external_backend_contract(variable, &url).await;
    }
}

async fn run_external_backend_contract(label: &str, url: &str) {
    const GRANT_SEC: i64 = 7 * 24 * 60 * 60;
    let grant_ms = GRANT_SEC * 1_000;

    let store = Arc::new(
        SeaOrmStore::connect_and_migrate(url, test_key_ring())
            .await
            .unwrap_or_else(|error| panic!("{label}: first migrate failed: {error}")),
    );
    let second = SeaOrmStore::connect_and_migrate(url, test_key_ring())
        .await
        .unwrap_or_else(|error| panic!("{label}: second migrate failed: {error}"));
    second
        .close()
        .await
        .unwrap_or_else(|error| panic!("{label}: close second store failed: {error}"));

    // Migration replay after losing the ledger must not fail on duplicate
    // index names (MySQL lacks CREATE INDEX IF NOT EXISTS).
    store
        .database()
        .execute_unprepared("DELETE FROM seaql_migrations")
        .await
        .unwrap_or_else(|error| panic!("{label}: clear ledger failed: {error}"));
    store.run_migrations().await.unwrap_or_else(|error| {
        panic!("{label}: migration replay after ledger loss failed: {error}")
    });

    let suffix = Uuid::now_v7().simple().to_string();

    // Case-sensitive slug uniqueness and lookup must match SQLite semantics.
    let slug_upper = format!("CaseSlug{suffix}");
    let slug_lower = format!("caseslug{suffix}");
    let workspace = Workspace::new(slug_upper.clone(), "External Upper", PlanTier::Free);
    let lower_workspace = Workspace::new(slug_lower.clone(), "External Lower", PlanTier::Free);
    store
        .create_workspace(&workspace)
        .await
        .unwrap_or_else(|error| panic!("{label}: create upper-case slug failed: {error}"));
    store
        .create_workspace(&lower_workspace)
        .await
        .unwrap_or_else(|error| {
            panic!("{label}: lower-case slug must not collide with upper-case slug: {error}")
        });
    assert!(store
        .get_workspace_by_slug(&slug_upper)
        .await
        .expect("lookup upper slug")
        .is_some());

    // Policy update with both a Fuzzy mode and an explicit threshold must
    // emit a single column assignment (PostgreSQL rejects duplicates).
    let app = store
        .create_application(&NewApplication::new(
            workspace.id,
            "External Policy App",
            format!("policy-app-{suffix}"),
        ))
        .await
        .unwrap_or_else(|error| panic!("{label}: create application failed: {error}"));
    let policy = ApplicationPolicyUpdate {
        hwid_match_mode: Some(HwidMatchMode::Fuzzy { threshold_pct: 75 }),
        hwid_fuzzy_threshold: Some(80),
        ..ApplicationPolicyUpdate::default()
    };
    let updated = store
        .update_application_policy(workspace.id, app.id, &policy)
        .await
        .unwrap_or_else(|error| panic!("{label}: fuzzy policy update failed: {error}"));
    assert_eq!(
        updated.hwid_fuzzy_threshold, 80,
        "{label}: explicit threshold wins"
    );
    assert_eq!(
        updated.hwid_match_mode,
        HwidMatchMode::Fuzzy { threshold_pct: 80 },
        "{label}: stored mode must use the effective threshold"
    );

    // Blacklist target comparison must be byte/case-sensitive.
    let target = format!("CaseTarget{suffix}");
    store
        .add_blacklist_entry(&NewBlacklistEntry::new(
            workspace.id,
            Some(app.id),
            BlacklistTargetType::HwidFactor,
            target.clone(),
        ))
        .await
        .unwrap_or_else(|error| panic!("{label}: add blacklist entry failed: {error}"));
    let lower_target = target.to_ascii_lowercase();
    assert!(
        store
            .find_blacklist_match(
                workspace.id,
                Some(app.id),
                BlacklistTargetType::HwidFactor,
                &lower_target,
                lizen_domain::now_ms(),
            )
            .await
            .expect("match lower target")
            .is_none(),
        "{label}: blacklist matching must be case-sensitive"
    );

    // 16 distinct cards concurrently stacked onto one entitlement must all be
    // counted exactly once (row lock / serialized update, no lost updates).
    let initial_key = issue_duration_key(
        &store,
        workspace.id,
        app.id,
        &format!("LZN-EXT-INIT-{suffix}"),
        GRANT_SEC,
    )
    .await;
    let base_now = lizen_domain::now_ms();
    let initial = store
        .redeem_license_key_atomic(&RedeemLicenseKeyRequest {
            workspace_id: workspace.id,
            app_id: app.id,
            license_key_id: initial_key.id,
            existing_subject_id: None,
            existing_entitlement_id: None,
            now_ms: base_now,
        })
        .await
        .unwrap_or_else(|error| panic!("{label}: initial redeem failed: {error}"));
    let base_expiry = initial.entitlement.expires_at_ms.expect("initial expiry");

    let contenders = 16_usize;
    let batch_id = Uuid::now_v7();
    let mut keys = Vec::new();
    for index in 0..contenders {
        let mut new_key = NewLicenseKey::new(
            workspace.id,
            app.id,
            hash_license_key(app.id, &format!("LZN-EXT-{suffix}-{index}")),
            format!("LZN-EXT-{index:02}"),
            batch_id,
            EntitlementKind::Duration,
        );
        new_key.grant_duration_sec = GRANT_SEC;
        "pro_duration".clone_into(&mut new_key.plan_code);
        keys.push(new_key);
    }
    let created = store
        .create_license_keys_batch(&keys)
        .await
        .unwrap_or_else(|error| panic!("{label}: create stacking keys failed: {error}"));

    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::with_capacity(contenders);
    for (index, key) in created.iter().enumerate() {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let key_id = key.id;
        let subject_id = initial.subject.id;
        let entitlement_id = initial.entitlement.id;
        handles.push(tokio::spawn(async move {
            let request = RedeemLicenseKeyRequest {
                workspace_id: workspace.id,
                app_id: app.id,
                license_key_id: key_id,
                existing_subject_id: Some(subject_id),
                existing_entitlement_id: Some(entitlement_id),
                now_ms: base_now + 5_000 + i64::try_from(index).expect("small index"),
            };
            barrier.wait().await;
            store.redeem_license_key_atomic(&request).await
        }));
    }
    let mut successes = 0_usize;
    let mut failures = Vec::new();
    for handle in handles {
        match handle.await.expect("join contender") {
            Ok(_) => successes += 1,
            Err(error) => failures.push(error.to_string()),
        }
    }
    assert!(
        failures.is_empty(),
        "{label}: concurrent stacking failures: {failures:?}"
    );
    assert_eq!(
        successes, contenders,
        "{label}: all card redemptions succeed"
    );
    let entitlement = store
        .get_entitlement(workspace.id, app.id, initial.entitlement.id)
        .await
        .expect("get entitlement")
        .expect("entitlement exists");
    assert_eq!(
        entitlement.expires_at_ms,
        Some(base_expiry + grant_ms * i64::try_from(contenders).expect("small contenders")),
        "{label}: concurrent stacking must not lose any grant"
    );

    // v0.2 cloudfn schema contract: remote_vars, cloud_functions,
    // cloud_function_revisions, and cloud_kv on the external backend.
    let secret_value = format!("ext-secret-{suffix}");
    let secret_var = store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "EXT_SECRET".to_owned(),
            value: secret_value.clone(),
            is_secret: true,
            require_auth: true,
            server_only: true,
            description: None,
        })
        .await
        .unwrap_or_else(|error| panic!("{label}: upsert remote var failed: {error}"));
    assert_eq!(secret_var.value, secret_value);
    assert_eq!(
        store
            .get_remote_var(workspace.id, app.id, "EXT_SECRET")
            .await
            .unwrap_or_else(|error| panic!("{label}: get remote var failed: {error}"))
            .expect("remote var exists")
            .value,
        secret_value,
        "{label}: secret remote var must decrypt"
    );

    let function = store
        .create_cloud_function(&CreateCloudFunction {
            workspace_id: workspace.id,
            app_id: app.id,
            name: format!("ext_fn_{suffix}"),
            description: None,
            code_js: "function main() { return 1; }".to_owned(),
            memory_limit_mb: 8,
            timeout_ms: 100,
            enabled: true,
            created_by_admin_id: None,
        })
        .await
        .unwrap_or_else(|error| panic!("{label}: create cloud function failed: {error}"));
    assert_eq!(function.version, 1);
    let updated_function = store
        .update_cloud_function(
            workspace.id,
            app.id,
            function.id,
            &UpdateCloudFunction {
                code_js: Some("function main() { return 2; }".to_owned()),
                ..UpdateCloudFunction::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: update cloud function failed: {error}"));
    assert_eq!(updated_function.version, 2);
    let rolled = store
        .rollback_cloud_function(workspace.id, app.id, function.id, 1, None)
        .await
        .unwrap_or_else(|error| panic!("{label}: rollback cloud function failed: {error}"));
    assert_eq!(rolled.version, 3);
    assert_eq!(rolled.code_js, "function main() { return 1; }");
    let revisions = store
        .list_cloud_function_revisions(workspace.id, app.id, function.id)
        .await
        .unwrap_or_else(|error| panic!("{label}: list revisions failed: {error}"));
    assert_eq!(
        revisions.iter().map(|rev| rev.version).collect::<Vec<_>>(),
        vec![3, 2, 1],
        "{label}: immutable revision history"
    );

    let kv_now = lizen_domain::now_ms();
    let kv_entry = |key: &str, value: &str, expires_at_ms: Option<i64>| CloudKvEntry {
        workspace_id: workspace.id,
        app_id: app.id,
        kv_key: key.to_owned(),
        kv_value_json: value.to_owned(),
        expires_at_ms,
        updated_at_ms: kv_now,
    };
    store
        .set_cloud_kv(&kv_entry("k1", "\"one\"", None), 2, kv_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: set kv k1 failed: {error}"));
    store
        .set_cloud_kv(&kv_entry("k1", "\"two\"", None), 2, kv_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: overwrite kv k1 failed: {error}"));
    store
        .set_cloud_kv(&kv_entry("k2", "\"three\"", None), 2, kv_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: set kv k2 failed: {error}"));
    let kv_quota = store
        .set_cloud_kv(&kv_entry("k3", "\"four\"", None), 2, kv_now)
        .await
        .expect_err("kv quota must be enforced");
    assert!(matches!(
        kv_quota,
        DomainError::CloudKvQuotaExceeded { max_keys: 2 }
    ));
    // Expiring an existing key and writing again must purge it and free a slot.
    store
        .set_cloud_kv(&kv_entry("k1", "\"two\"", Some(kv_now - 10)), 2, kv_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: expire kv k1 failed: {error}"));
    store
        .set_cloud_kv(&kv_entry("k3", "\"four\"", None), 2, kv_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: set kv k3 after purge failed: {error}"));
    let kv_list = store
        .list_cloud_kv(workspace.id, app.id, kv_now, 10, 0)
        .await
        .unwrap_or_else(|error| panic!("{label}: list kv failed: {error}"));
    assert_eq!(
        kv_list
            .iter()
            .map(|entry| entry.kv_key.as_str())
            .collect::<Vec<_>>(),
        vec!["k2", "k3"],
        "{label}: active kv ordering"
    );
    assert_eq!(
        store
            .count_active_cloud_kv(workspace.id, app.id, kv_now)
            .await
            .unwrap_or_else(|error| panic!("{label}: count kv failed: {error}")),
        2
    );

    // Concurrent KV quota stress: with max_keys = 2 and one existing key, six
    // contenders writing distinct new keys must serialize on the locked parent
    // application row so exactly one insert wins and the quota is never
    // oversold on PostgreSQL/MySQL READ COMMITTED.
    let quota_app = seed_app(&store, &workspace, &format!("ext-kv-quota-{suffix}")).await;
    let quota_now = lizen_domain::now_ms();
    let quota_entry = |key: &str| CloudKvEntry {
        workspace_id: workspace.id,
        app_id: quota_app.id,
        kv_key: key.to_owned(),
        kv_value_json: "\"seed\"".to_owned(),
        expires_at_ms: None,
        updated_at_ms: quota_now,
    };
    store
        .set_cloud_kv(&quota_entry("seed"), 2, quota_now)
        .await
        .unwrap_or_else(|error| panic!("{label}: seed kv quota key failed: {error}"));
    let kv_contenders = 6_usize;
    let kv_barrier = Arc::new(Barrier::new(kv_contenders));
    let mut kv_handles = Vec::with_capacity(kv_contenders);
    for index in 0..kv_contenders {
        let store = Arc::clone(&store);
        let kv_barrier = Arc::clone(&kv_barrier);
        let entry = quota_entry(&format!("race-{index}"));
        kv_handles.push(tokio::spawn(async move {
            kv_barrier.wait().await;
            store.set_cloud_kv(&entry, 2, quota_now).await
        }));
    }
    let mut kv_successes = 0_usize;
    let mut kv_failures = Vec::new();
    for handle in kv_handles {
        match handle.await.expect("join kv contender") {
            Ok(_) => kv_successes += 1,
            Err(error) => kv_failures.push(error),
        }
    }
    assert_eq!(
        kv_successes, 1,
        "{label}: exactly one concurrent KV write may succeed, failures: {kv_failures:?}"
    );
    assert_eq!(
        kv_failures.len(),
        kv_contenders - 1,
        "{label}: all losing contenders must report quota errors"
    );
    for error in &kv_failures {
        assert!(
            matches!(error, DomainError::CloudKvQuotaExceeded { max_keys: 2 }),
            "{label}: expected CloudKvQuotaExceeded {{ max_keys: 2 }}, got {error:?}"
        );
    }
    assert_eq!(
        store
            .count_active_cloud_kv(workspace.id, quota_app.id, quota_now)
            .await
            .unwrap_or_else(|error| panic!("{label}: count raced kv failed: {error}")),
        2,
        "{label}: final active KV count must respect max_keys = 2"
    );

    run_risk_repo_contract(&store, &workspace, &app, label, true).await;

    store
        .close()
        .await
        .unwrap_or_else(|error| panic!("{label}: close store failed: {error}"));
}

#[tokio::test]
async fn test_in_memory_state_store_release_rate_limit() {
    let store = InMemoryStateStore::new();
    let bucket = "admin:login:pair_fail:release";
    let window = Duration::from_secs(60);

    // Releasing a missing bucket is a no-op.
    store
        .release_rate_limit("missing-bucket")
        .await
        .expect("release missing bucket");

    let _ = store
        .check_rate_limit(bucket, 3, window)
        .await
        .expect("consume 1");
    let _ = store
        .check_rate_limit(bucket, 3, window)
        .await
        .expect("consume 2");
    let before = store
        .peek_rate_limit(bucket, 3, window)
        .await
        .expect("peek before release");
    assert_eq!(before.remaining, 1);

    // One release returns exactly one reserved unit without resetting the bucket.
    store
        .release_rate_limit(bucket)
        .await
        .expect("release once");
    let after_one = store
        .peek_rate_limit(bucket, 3, window)
        .await
        .expect("peek after one release");
    assert!(after_one.allowed);
    assert_eq!(after_one.remaining, 2);

    // count<=1 removes the bucket, restoring full quota.
    store
        .release_rate_limit(bucket)
        .await
        .expect("release to zero");
    let after_zero = store
        .peek_rate_limit(bucket, 3, window)
        .await
        .expect("peek after zero");
    assert_eq!(after_zero.remaining, 3);
    assert!(store.release_rate_limit(bucket).await.is_ok());

    // Exhausted bucket: releasing restores exactly one usable slot.
    let full_bucket = "admin:login:account_fail:release";
    for _ in 0..3 {
        let decision = store
            .check_rate_limit(full_bucket, 3, window)
            .await
            .expect("consume full bucket");
        assert!(decision.allowed);
    }
    assert!(
        !store
            .peek_rate_limit(full_bucket, 3, window)
            .await
            .expect("peek exhausted")
            .allowed
    );
    store
        .release_rate_limit(full_bucket)
        .await
        .expect("release exhausted bucket");
    let restored = store
        .peek_rate_limit(full_bucket, 3, window)
        .await
        .expect("peek restored");
    assert!(restored.allowed);
    assert_eq!(restored.remaining, 1);
    assert!(
        store
            .check_rate_limit(full_bucket, 3, window)
            .await
            .expect("consume restored slot")
            .allowed
    );

    // Expired buckets are removed (no-op) and a subsequent check starts fresh.
    let expired_bucket = "release-expired";
    let short_window = Duration::from_millis(50);
    let _ = store
        .check_rate_limit(expired_bucket, 1, short_window)
        .await
        .expect("consume short bucket");
    tokio::time::sleep(Duration::from_millis(80)).await;
    store
        .release_rate_limit(expired_bucket)
        .await
        .expect("release expired bucket");
    let fresh = store
        .check_rate_limit(expired_bucket, 1, short_window)
        .await
        .expect("fresh after expired release");
    assert!(fresh.allowed);
    assert_eq!(fresh.remaining, 0);
}

// ---------------------------------------------------------------------------
// T11 v0.2 cloud functions, encrypted remote variables, and application KV
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant() {
    let (_db, store) = setup("v02-vars").await;
    let (workspace, app) = seed_workspace_app(&store, "v02-vars-ws", "v02-vars-app").await;

    let secret_input = UpsertRemoteVar {
        workspace_id: workspace.id,
        app_id: app.id,
        var_key: "API_SECRET".to_owned(),
        value: "plaintext-secret-value".to_owned(),
        is_secret: true,
        require_auth: true,
        server_only: true,
        description: Some("server secret".to_owned()),
    };
    let secret = store
        .upsert_remote_var(&secret_input)
        .await
        .expect("upsert secret var");
    assert_eq!(secret.value, "plaintext-secret-value");
    assert!(secret.is_secret);

    let sealed_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT value_plain_or_enc FROM remote_vars WHERE id = '{}'",
                secret.id
            ),
        ))
        .await
        .expect("raw select secret")
        .expect("secret row exists");
    let sealed_ciphertext: String = sealed_row.try_get_by_index(0).expect("raw value");
    assert!(
        sealed_ciphertext.starts_with("v1:k1:"),
        "secret must be vault sealed: {sealed_ciphertext}"
    );
    assert!(!sealed_ciphertext.contains("plaintext-secret-value"));

    let debug = format!("{secret:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("plaintext-secret-value"));

    let public = store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "PUBLIC_FLAG".to_owned(),
            value: "public-value".to_owned(),
            is_secret: false,
            require_auth: false,
            server_only: false,
            description: None,
        })
        .await
        .expect("upsert public var");
    let public_row = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT value_plain_or_enc FROM remote_vars WHERE id = '{}'",
                public.id
            ),
        ))
        .await
        .expect("raw select public")
        .expect("public row exists");
    let plaintext_stored: String = public_row.try_get_by_index(0).expect("public raw");
    assert_eq!(plaintext_stored, "public-value");

    // Overwriting the same key keeps the row id (and vault AAD binding) stable.
    let updated = store
        .upsert_remote_var(&UpsertRemoteVar {
            value: "rotated-secret-value".to_owned(),
            ..secret_input.clone()
        })
        .await
        .expect("update secret var");
    assert_eq!(updated.id, secret.id);
    assert_eq!(updated.created_at_ms, secret.created_at_ms);
    assert_eq!(updated.value, "rotated-secret-value");
    let raw_updated: String = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT value_plain_or_enc FROM remote_vars WHERE id = '{}'",
                secret.id
            ),
        ))
        .await
        .expect("raw select updated")
        .expect("updated row exists")
        .try_get_by_index(0)
        .expect("updated raw");
    assert!(!raw_updated.contains("rotated-secret-value"));

    let vars = store
        .list_remote_vars(workspace.id, app.id)
        .await
        .expect("list vars");
    assert_eq!(vars.len(), 2);
    assert_eq!(vars[0].var_key, "API_SECRET");
    assert_eq!(vars[0].value, "rotated-secret-value");
    assert_eq!(vars[1].var_key, "PUBLIC_FLAG");
    assert_eq!(vars[1].value, "public-value");

    // Secret variables must never be readable without authentication.
    let invalid = store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "BAD_SECRET".to_owned(),
            value: "x".to_owned(),
            is_secret: true,
            require_auth: false,
            server_only: false,
            description: None,
        })
        .await
        .expect_err("secret without auth must be rejected");
    assert!(matches!(invalid, DomainError::InvalidInput(_)));

    // Cross-tenant isolation.
    let other_workspace = seed_workspace(&store, "v02-vars-other").await;
    let other_app = seed_app(&store, &other_workspace, "v02-vars-other-app").await;
    assert!(store
        .get_remote_var(other_workspace.id, other_app.id, "API_SECRET")
        .await
        .expect("other tenant get")
        .is_none());
    assert!(store
        .list_remote_vars(other_workspace.id, other_app.id)
        .await
        .expect("other tenant list")
        .is_empty());
    assert!(store
        .get_remote_var(workspace.id, other_app.id, "API_SECRET")
        .await
        .expect("wrong app get")
        .is_none());
    assert!(!store
        .delete_remote_var(workspace.id, other_app.id, "API_SECRET")
        .await
        .expect("wrong app delete"));

    assert!(store
        .delete_remote_var(workspace.id, app.id, "API_SECRET")
        .await
        .expect("delete secret"));
    assert!(store
        .get_remote_var(workspace.id, app.id, "API_SECRET")
        .await
        .expect("get deleted")
        .is_none());
}

#[tokio::test]
async fn test_v02_cloud_functions_revision_history_rollback_and_isolation() {
    let (_db, store) = setup("v02-functions").await;
    let (workspace, app) = seed_workspace_app(&store, "v02-fn-ws", "v02-fn-app").await;
    let admin_one = Uuid::from_u128(101);
    let admin_two = Uuid::from_u128(102);
    let admin_three = Uuid::from_u128(103);

    let created = store
        .create_cloud_function(&CreateCloudFunction {
            workspace_id: workspace.id,
            app_id: app.id,
            name: "calculate".to_owned(),
            description: Some("v1 description".to_owned()),
            code_js: "function main(args) { return 1; }".to_owned(),
            memory_limit_mb: 8,
            timeout_ms: 100,
            enabled: true,
            created_by_admin_id: Some(admin_one),
        })
        .await
        .expect("create cloud function");
    assert_eq!(created.version, 1);
    let revisions = store
        .list_cloud_function_revisions(workspace.id, app.id, created.id)
        .await
        .expect("list revisions");
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].version, 1);
    assert_eq!(revisions[0].created_by_admin_id, Some(admin_one));

    // Duplicate function name in the same app must collide.
    let duplicate = store
        .create_cloud_function(&CreateCloudFunction {
            workspace_id: workspace.id,
            app_id: app.id,
            name: "calculate".to_owned(),
            description: None,
            code_js: "function main() { return 2; }".to_owned(),
            memory_limit_mb: 8,
            timeout_ms: 100,
            enabled: true,
            created_by_admin_id: None,
        })
        .await
        .expect_err("duplicate function name");
    assert!(matches!(duplicate, DomainError::AlreadyExists { .. }));

    // Metadata-only change (enabled) does not bump the version or add a revision.
    let disabled = store
        .update_cloud_function(
            workspace.id,
            app.id,
            created.id,
            &UpdateCloudFunction {
                enabled: Some(false),
                updated_by_admin_id: Some(admin_one),
                ..UpdateCloudFunction::default()
            },
        )
        .await
        .expect("disable function");
    assert_eq!(disabled.version, 1);
    assert!(!disabled.enabled);
    assert_eq!(
        store
            .list_cloud_function_revisions(workspace.id, app.id, created.id)
            .await
            .expect("revisions after metadata change")
            .len(),
        1
    );

    // Code and limit changes bump the version and append immutable revisions.
    let v2 = store
        .update_cloud_function(
            workspace.id,
            app.id,
            created.id,
            &UpdateCloudFunction {
                code_js: Some("function main(args) { return 2; }".to_owned()),
                memory_limit_mb: Some(16),
                timeout_ms: Some(200),
                updated_by_admin_id: Some(admin_two),
                ..UpdateCloudFunction::default()
            },
        )
        .await
        .expect("update to v2");
    assert_eq!(v2.version, 2);
    assert_eq!(v2.memory_limit_mb, 16);
    assert_eq!(v2.timeout_ms, 200);
    let v3 = store
        .update_cloud_function(
            workspace.id,
            app.id,
            created.id,
            &UpdateCloudFunction {
                timeout_ms: Some(250),
                updated_by_admin_id: Some(admin_two),
                ..UpdateCloudFunction::default()
            },
        )
        .await
        .expect("update to v3");
    assert_eq!(v3.version, 3);
    let revisions = store
        .list_cloud_function_revisions(workspace.id, app.id, created.id)
        .await
        .expect("revisions newest first");
    assert_eq!(
        revisions.iter().map(|rev| rev.version).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(revisions[0].timeout_ms, 250);
    assert_eq!(revisions[1].memory_limit_mb, 16);
    assert_eq!(revisions[2].code_js, created.code_js);

    // Rollback restores code/limits as a new monotonically increasing version
    // while preserving every prior revision.
    let rolled = store
        .rollback_cloud_function(workspace.id, app.id, created.id, 1, Some(admin_three))
        .await
        .expect("rollback to v1");
    assert_eq!(rolled.version, 4);
    assert_eq!(rolled.code_js, created.code_js);
    assert_eq!(rolled.memory_limit_mb, 8);
    assert_eq!(rolled.timeout_ms, 100);
    assert!(!rolled.enabled, "rollback must keep current enable flag");
    let revisions = store
        .list_cloud_function_revisions(workspace.id, app.id, created.id)
        .await
        .expect("revisions after rollback");
    assert_eq!(
        revisions.iter().map(|rev| rev.version).collect::<Vec<_>>(),
        vec![4, 3, 2, 1]
    );
    assert_eq!(revisions[0].code_js, created.code_js);
    assert_eq!(revisions[0].created_by_admin_id, Some(admin_three));

    let missing = store
        .rollback_cloud_function(workspace.id, app.id, created.id, 999, None)
        .await
        .expect_err("missing revision");
    assert!(matches!(missing, DomainError::NotFound { .. }));

    // Cross-tenant isolation for every function access path.
    let other_workspace = seed_workspace(&store, "v02-fn-other").await;
    let other_app = seed_app(&store, &other_workspace, "v02-fn-other-app").await;
    assert!(store
        .get_cloud_function(other_workspace.id, other_app.id, created.id)
        .await
        .expect("other tenant get")
        .is_none());
    assert!(store
        .find_cloud_function_by_name(workspace.id, other_app.id, "calculate")
        .await
        .expect("wrong app find")
        .is_none());
    assert!(store
        .list_cloud_functions(other_workspace.id, other_app.id)
        .await
        .expect("other tenant list")
        .is_empty());
    assert!(store
        .list_cloud_function_revisions(workspace.id, other_app.id, created.id)
        .await
        .is_err());
    assert!(!store
        .delete_cloud_function(workspace.id, other_app.id, created.id)
        .await
        .expect("wrong app delete"));

    assert!(store
        .delete_cloud_function(workspace.id, app.id, created.id)
        .await
        .expect("delete function"));
    assert!(store
        .get_cloud_function(workspace.id, app.id, created.id)
        .await
        .expect("get deleted function")
        .is_none());
    assert!(store
        .list_cloud_function_revisions(workspace.id, app.id, created.id)
        .await
        .is_err());
}

#[tokio::test]
async fn test_v02_cloud_kv_ttl_quota_overwrite_and_ordering() {
    let (_db, store) = setup("v02-kv").await;
    let (workspace, app) = seed_workspace_app(&store, "v02-kv-ws", "v02-kv-app").await;
    let now = lizen_domain::now_ms();

    let make_entry = |key: &str, value: &str, expires_at_ms: Option<i64>| CloudKvEntry {
        workspace_id: workspace.id,
        app_id: app.id,
        kv_key: key.to_owned(),
        kv_value_json: value.to_owned(),
        expires_at_ms,
        updated_at_ms: now,
    };

    store
        .set_cloud_kv(&make_entry("b", "{\"n\":1}", None), 2, now)
        .await
        .expect("set b");
    let fetched = store
        .get_cloud_kv(workspace.id, app.id, "b", now)
        .await
        .expect("get b")
        .expect("b exists");
    assert_eq!(fetched.kv_value_json, "{\"n\":1}");

    // Overwriting an existing key does not consume a new quota slot.
    store
        .set_cloud_kv(&make_entry("b", "{\"n\":2}", None), 2, now)
        .await
        .expect("overwrite b");
    assert_eq!(
        store
            .get_cloud_kv(workspace.id, app.id, "b", now)
            .await
            .expect("get overwritten b")
            .expect("b still exists")
            .kv_value_json,
        "{\"n\":2}"
    );
    assert_eq!(
        store
            .count_active_cloud_kv(workspace.id, app.id, now)
            .await
            .expect("count after overwrite"),
        1
    );
    store
        .set_cloud_kv(&make_entry("a", "{\"n\":3}", None), 2, now)
        .await
        .expect("set a");
    let quota = store
        .set_cloud_kv(&make_entry("c", "{\"n\":4}", None), 2, now)
        .await
        .expect_err("third key exceeds quota");
    assert!(matches!(
        quota,
        DomainError::CloudKvQuotaExceeded { max_keys: 2 }
    ));

    // Mark `a` as already expired: lazy reads ignore it, listing filters it,
    // and the next write purges it to free a quota slot.
    store
        .set_cloud_kv(&make_entry("a", "{\"n\":3}", Some(now - 10)), 2, now)
        .await
        .expect("expire a");
    assert!(store
        .get_cloud_kv(workspace.id, app.id, "a", now)
        .await
        .expect("get expired a")
        .is_none());
    assert_eq!(
        store
            .count_active_cloud_kv(workspace.id, app.id, now)
            .await
            .expect("count with expired"),
        1
    );
    let listed = store
        .list_cloud_kv(workspace.id, app.id, now, 10, 0)
        .await
        .expect("list active");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].kv_key, "b");

    store
        .set_cloud_kv(&make_entry("c", "{\"n\":4}", None), 2, now)
        .await
        .expect("expired row purged and c inserted");
    let listed = store
        .list_cloud_kv(workspace.id, app.id, now, 10, 0)
        .await
        .expect("list sorted");
    assert_eq!(
        listed
            .iter()
            .map(|entry| entry.kv_key.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "c"]
    );
    let paged = store
        .list_cloud_kv(workspace.id, app.id, now, 1, 1)
        .await
        .expect("paged list");
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].kv_key, "c");
    assert_eq!(
        store
            .count_active_cloud_kv(workspace.id, app.id, now)
            .await
            .expect("count two"),
        2
    );

    // Cross-tenant isolation and delete semantics.
    let other_workspace = seed_workspace(&store, "v02-kv-other").await;
    let other_app = seed_app(&store, &other_workspace, "v02-kv-other-app").await;
    assert!(store
        .get_cloud_kv(other_workspace.id, other_app.id, "b", now)
        .await
        .expect("other tenant get")
        .is_none());
    assert!(!store
        .delete_cloud_kv(workspace.id, other_app.id, "b")
        .await
        .expect("wrong app delete"));
    assert!(store
        .delete_cloud_kv(workspace.id, app.id, "b")
        .await
        .expect("delete b"));
    assert!(!store
        .delete_cloud_kv(workspace.id, app.id, "b")
        .await
        .expect("delete missing b"));
    assert!(store
        .get_cloud_kv(workspace.id, app.id, "b", now)
        .await
        .expect("get deleted b")
        .is_none());
}

#[tokio::test]
async fn test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently() {
    let db = TempDb::new("reencrypt-vars");
    let k1 = MasterKey::generate("k1").expect("k1");
    let k2 = MasterKey::generate("k2").expect("k2");
    let store =
        SeaOrmStore::connect_and_migrate(&db.url(), Arc::new(MasterKeyRing::new(k1.clone())))
            .await
            .expect("migrate k1");
    let workspace = seed_workspace(&store, "reencrypt-ws").await;
    let app = seed_app(&store, &workspace, "reencrypt-app").await;
    let secret = store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "ROTATE_ME".to_owned(),
            value: "must-survive-rotation".to_owned(),
            is_secret: true,
            require_auth: true,
            server_only: true,
            description: None,
        })
        .await
        .expect("create secret var");
    store
        .upsert_remote_var(&UpsertRemoteVar {
            workspace_id: workspace.id,
            app_id: app.id,
            var_key: "PLAIN".to_owned(),
            value: "plain-value".to_owned(),
            is_secret: false,
            require_auth: false,
            server_only: false,
            description: None,
        })
        .await
        .expect("create public var");
    drop(store);

    let mut ring = MasterKeyRing::new(k1);
    ring.add_key(k2.clone()).expect("add k2");
    ring.set_active("k2").expect("activate k2");
    let store = SeaOrmStore::connect(&db.url(), Arc::new(ring))
        .await
        .expect("connect rotated ring");
    let report = store
        .reencrypt_all_vault_fields()
        .await
        .expect("reencrypt k1 -> k2");
    assert_eq!(report.active_key_id, "k2");
    assert_eq!(report.remote_vars_scanned, 1);
    assert_eq!(report.remote_vars_reencrypted, 1);

    let raw: String = store
        .database()
        .query_one(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "SELECT value_plain_or_enc FROM remote_vars WHERE id = '{}'",
                secret.id
            ),
        ))
        .await
        .expect("raw select rotated")
        .expect("rotated row exists")
        .try_get_by_index(0)
        .expect("rotated raw");
    assert!(raw.starts_with("v1:k2:"));
    assert!(!raw.contains("must-survive-rotation"));

    let second = store
        .reencrypt_all_vault_fields()
        .await
        .expect("second reencrypt");
    assert_eq!(second.remote_vars_scanned, 1);
    assert_eq!(second.remote_vars_reencrypted, 0);
    drop(store);

    // Only k2 remains in the ring: the secret remote var must still open.
    let store_k2 = SeaOrmStore::connect(&db.url(), Arc::new(MasterKeyRing::new(k2)))
        .await
        .expect("connect k2 only");
    let vars = store_k2
        .list_remote_vars(workspace.id, app.id)
        .await
        .expect("decrypt with k2 only");
    assert_eq!(vars.len(), 2);
    let secret = vars
        .iter()
        .find(|var| var.var_key == "ROTATE_ME")
        .expect("secret var present");
    assert_eq!(secret.value, "must-survive-rotation");
    let plain = vars
        .iter()
        .find(|var| var.var_key == "PLAIN")
        .expect("plain var present");
    assert_eq!(plain.value, "plain-value");
}

// ---------------------------------------------------------------------------
// 13. v0.2 risk rules / risk events contract (SQLite + external backends)
// ---------------------------------------------------------------------------

fn risk_rule_input(
    workspace_id: Uuid,
    app_id: Uuid,
    name: &str,
    rule_type: RiskRuleType,
    threshold: RiskThreshold,
    action: RiskAction,
    enabled: bool,
) -> CreateRiskRule {
    CreateRiskRule {
        workspace_id,
        app_id,
        name: name.to_owned(),
        rule_type,
        threshold,
        action,
        enabled,
    }
}

fn rapid_threshold(max_unbinds: u32) -> RiskThreshold {
    RiskThreshold::RapidUnbind {
        window_sec: 300,
        max_unbinds,
        ban_ttl_sec: Some(3600),
    }
}

async fn run_risk_repo_contract(
    store: &Arc<SeaOrmStore>,
    workspace: &Workspace,
    app: &Application,
    label: &str,
    run_concurrency: bool,
) {
    let quota_app = seed_app(
        store,
        workspace,
        &format!("ext-risk-quota-{}", Uuid::now_v7()),
    )
    .await;

    // Threshold mismatches, invalid ranges, and blank names are rejected.
    let mismatch = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "mismatch",
                RiskRuleType::BruteForce,
                rapid_threshold(2),
                RiskAction::Alert,
                true,
            ),
            64,
        )
        .await
        .expect_err("cross-type threshold must be rejected");
    assert!(matches!(mismatch, DomainError::InvalidInput(_)));
    let bad_name = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "   ",
                RiskRuleType::RapidUnbind,
                rapid_threshold(2),
                RiskAction::Alert,
                true,
            ),
            64,
        )
        .await
        .expect_err("blank name must be rejected");
    assert!(matches!(bad_name, DomainError::InvalidInput(_)));
    let missing_parent = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                Uuid::now_v7(),
                "orphan",
                RiskRuleType::RapidUnbind,
                rapid_threshold(2),
                RiskAction::Alert,
                true,
            ),
            64,
        )
        .await
        .expect_err("missing application must fail");
    assert!(matches!(
        missing_parent,
        DomainError::NotFound {
            entity: "application"
        }
    ));

    let alert_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "  rapid alert  ",
                RiskRuleType::RapidUnbind,
                rapid_threshold(2),
                RiskAction::Alert,
                true,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create alert rule failed: {error}"));
    assert_eq!(
        alert_rule.name, "rapid alert",
        "{label}: name must be trimmed"
    );
    assert!(alert_rule.enabled);
    let ban_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "rapid ban",
                RiskRuleType::RapidUnbind,
                rapid_threshold(5),
                RiskAction::Ban,
                true,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create ban rule failed: {error}"));
    let disabled_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "rapid disabled",
                RiskRuleType::RapidUnbind,
                rapid_threshold(9),
                RiskAction::Freeze,
                false,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create disabled rule failed: {error}"));
    let geo_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "impossible travel",
                RiskRuleType::GeoImpossibleTravel,
                RiskThreshold::GeoImpossibleTravel {
                    window_sec: 3600,
                    max_speed_kmh: 900.0,
                    min_distance_km: 500.0,
                    ban_ttl_sec: None,
                },
                RiskAction::Freeze,
                true,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create geo rule failed: {error}"));
    let shared_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "shared devices",
                RiskRuleType::SharedAccount,
                RiskThreshold::SharedAccount {
                    window_sec: 600,
                    max_distinct_ips: Some(2),
                    max_distinct_devices: None,
                    ban_ttl_sec: None,
                },
                RiskAction::Alert,
                true,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create shared rule failed: {error}"));
    let brute_rule = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                app.id,
                "brute force",
                RiskRuleType::BruteForce,
                RiskThreshold::BruteForce {
                    window_sec: 300,
                    max_failures: 5,
                    ban_ttl_sec: Some(1800),
                },
                RiskAction::Ban,
                true,
            ),
            64,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: create brute rule failed: {error}"));

    // Lookup, full listing, and enabled-by-type filtering.
    let fetched = store
        .get_risk_rule(workspace.id, app.id, alert_rule.id)
        .await
        .expect("get rule")
        .expect("rule present");
    assert_eq!(fetched, alert_rule);
    let all_rules = store
        .list_risk_rules(workspace.id, app.id)
        .await
        .unwrap_or_else(|error| panic!("{label}: list rules failed: {error}"));
    assert_eq!(all_rules.len(), 6, "{label}: six rules expected");
    let rapid_enabled = store
        .list_enabled_risk_rules_by_type(workspace.id, app.id, RiskRuleType::RapidUnbind)
        .await
        .unwrap_or_else(|error| panic!("{label}: list rapid rules failed: {error}"));
    assert_eq!(rapid_enabled.len(), 2, "{label}: disabled rule excluded");
    assert!(rapid_enabled.iter().all(|rule| rule.enabled));
    assert!(rapid_enabled.iter().any(|rule| rule.id == alert_rule.id));
    assert!(rapid_enabled.iter().any(|rule| rule.id == ban_rule.id));
    assert!(!rapid_enabled.iter().any(|rule| rule.id == disabled_rule.id));
    let geo_enabled = store
        .list_enabled_risk_rules_by_type(workspace.id, app.id, RiskRuleType::GeoImpossibleTravel)
        .await
        .unwrap_or_else(|error| panic!("{label}: list geo rules failed: {error}"));
    assert_eq!(geo_enabled, vec![geo_rule.clone()]);
    let shared_enabled = store
        .list_enabled_risk_rules_by_type(workspace.id, app.id, RiskRuleType::SharedAccount)
        .await
        .unwrap_or_else(|error| panic!("{label}: list shared rules failed: {error}"));
    assert_eq!(shared_enabled, vec![shared_rule.clone()]);
    let brute_enabled = store
        .list_enabled_risk_rules_by_type(workspace.id, app.id, RiskRuleType::BruteForce)
        .await
        .unwrap_or_else(|error| panic!("{label}: list brute rules failed: {error}"));
    assert_eq!(brute_enabled, vec![brute_rule.clone()]);

    // Partial update: name, threshold, action, enabled.
    let updated = store
        .update_risk_rule(
            workspace.id,
            app.id,
            alert_rule.id,
            &UpdateRiskRule {
                name: Some("rapid alert v2".to_owned()),
                threshold: Some(rapid_threshold(3)),
                action: Some(RiskAction::Freeze),
                enabled: Some(true),
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: update rule failed: {error}"));
    assert_eq!(updated.name, "rapid alert v2");
    assert_eq!(updated.action, RiskAction::Freeze);
    assert_eq!(updated.threshold, rapid_threshold(3));
    assert_eq!(updated.created_at_ms, alert_rule.created_at_ms);
    let persisted = store
        .get_risk_rule(workspace.id, app.id, alert_rule.id)
        .await
        .expect("get updated")
        .expect("updated rule present");
    assert_eq!(persisted, updated);
    // Updating the threshold to another rule type must be rejected.
    let bad_update = store
        .update_risk_rule(
            workspace.id,
            app.id,
            alert_rule.id,
            &UpdateRiskRule {
                threshold: Some(RiskThreshold::BruteForce {
                    window_sec: 60,
                    max_failures: 2,
                    ban_ttl_sec: None,
                }),
                ..UpdateRiskRule::default()
            },
        )
        .await
        .expect_err("cross-type threshold update must fail");
    assert!(matches!(bad_update, DomainError::InvalidInput(_)));
    let disable_only = store
        .update_risk_rule(
            workspace.id,
            app.id,
            alert_rule.id,
            &UpdateRiskRule {
                enabled: Some(false),
                ..UpdateRiskRule::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: disable rule failed: {error}"));
    assert!(!disable_only.enabled);
    assert_eq!(disable_only.name, "rapid alert v2");
    // Re-enable for later runtime-oriented assertions.
    store
        .update_risk_rule(
            workspace.id,
            app.id,
            alert_rule.id,
            &UpdateRiskRule {
                enabled: Some(true),
                ..UpdateRiskRule::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: re-enable rule failed: {error}"));
    let missing_update = store
        .update_risk_rule(
            workspace.id,
            app.id,
            Uuid::now_v7(),
            &UpdateRiskRule {
                name: Some("missing".to_owned()),
                ..UpdateRiskRule::default()
            },
        )
        .await
        .expect_err("missing rule update must fail");
    assert!(matches!(
        missing_update,
        DomainError::NotFound {
            entity: "risk_rule"
        }
    ));

    // Cross-workspace / cross-app isolation.
    let other_workspace =
        seed_workspace(store, &format!("ext-risk-other-{}", Uuid::now_v7())).await;
    let other_app = seed_app(store, &other_workspace, "ext-risk-other-app").await;
    assert!(store
        .get_risk_rule(other_workspace.id, other_app.id, alert_rule.id)
        .await
        .expect("other tenant get")
        .is_none());
    assert!(store
        .list_risk_rules(other_workspace.id, other_app.id)
        .await
        .expect("other tenant list")
        .is_empty());
    assert!(store
        .list_enabled_risk_rules_by_type(
            other_workspace.id,
            other_app.id,
            RiskRuleType::RapidUnbind
        )
        .await
        .expect("other tenant enabled by type")
        .is_empty());
    let cross_update = store
        .update_risk_rule(
            other_workspace.id,
            other_app.id,
            alert_rule.id,
            &UpdateRiskRule {
                name: Some("hijack".to_owned()),
                ..UpdateRiskRule::default()
            },
        )
        .await
        .expect_err("cross-tenant update must fail");
    assert!(matches!(cross_update, DomainError::NotFound { .. }));
    assert!(!store
        .delete_risk_rule(other_workspace.id, other_app.id, alert_rule.id)
        .await
        .expect("cross-tenant delete"));
    assert!(store
        .get_risk_rule(workspace.id, app.id, alert_rule.id)
        .await
        .expect("original still present")
        .is_some());

    // Rule quota (sequential) on a dedicated application.
    let quota_one = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                quota_app.id,
                "quota 1",
                RiskRuleType::BruteForce,
                RiskThreshold::BruteForce {
                    window_sec: 60,
                    max_failures: 3,
                    ban_ttl_sec: None,
                },
                RiskAction::Alert,
                true,
            ),
            2,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: quota create 1 failed: {error}"));
    let quota_two = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                quota_app.id,
                "quota 2",
                RiskRuleType::SharedAccount,
                RiskThreshold::SharedAccount {
                    window_sec: 60,
                    max_distinct_ips: Some(2),
                    max_distinct_devices: None,
                    ban_ttl_sec: None,
                },
                RiskAction::Alert,
                true,
            ),
            2,
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: quota create 2 failed: {error}"));
    assert_ne!(quota_one.id, quota_two.id);
    let quota_over = store
        .create_risk_rule(
            &risk_rule_input(
                workspace.id,
                quota_app.id,
                "quota 3",
                RiskRuleType::RapidUnbind,
                rapid_threshold(1),
                RiskAction::Alert,
                true,
            ),
            2,
        )
        .await
        .expect_err("third rule exceeds quota");
    assert!(matches!(
        quota_over,
        DomainError::RiskRuleLimitExceeded { max_rules: 2 }
    ));
    assert_eq!(
        store
            .list_risk_rules(workspace.id, quota_app.id)
            .await
            .expect("quota list")
            .len(),
        2
    );

    // Concurrent quota stress on PostgreSQL/MySQL: with max_rules = 2 and six
    // contenders, the locked parent application row serializes checks so
    // exactly two succeed. (SQLite's deferred read-to-write upgrade can return
    // SQLITE_BUSY_SNAPSHOT instead of waiting, so its quota path is covered by
    // the sequential assertions above.)
    if run_concurrency {
        let race_app = seed_app(
            store,
            workspace,
            &format!("ext-risk-race-{}", Uuid::now_v7()),
        )
        .await;
        let contenders = 6_usize;
        let barrier = Arc::new(Barrier::new(contenders));
        let mut handles = Vec::with_capacity(contenders);
        for index in 0..contenders {
            let store = Arc::clone(store);
            let barrier = Arc::clone(&barrier);
            let input = risk_rule_input(
                workspace.id,
                race_app.id,
                &format!("race {index}"),
                RiskRuleType::RapidUnbind,
                rapid_threshold(2),
                RiskAction::Alert,
                true,
            );
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                store.create_risk_rule(&input, 2).await
            }));
        }
        let mut successes = 0_usize;
        let mut failures = Vec::new();
        for handle in handles {
            match handle.await.expect("join risk contender") {
                Ok(_) => successes += 1,
                Err(error) => failures.push(error),
            }
        }
        assert_eq!(
            successes, 2,
            "{label}: exactly two concurrent rule creates may succeed, failures: {failures:?}"
        );
        assert_eq!(failures.len(), contenders - 2);
        for error in &failures {
            assert!(
                matches!(error, DomainError::RiskRuleLimitExceeded { max_rules: 2 }),
                "{label}: expected RiskRuleLimitExceeded {{ max_rules: 2 }}, got {error:?}"
            );
        }
        assert_eq!(
            store
                .list_risk_rules(workspace.id, race_app.id)
                .await
                .expect("race list")
                .len(),
            2,
            "{label}: final rule count must respect max_rules = 2"
        );
    }

    // Risk events: append-only, filterable, paginated newest-first.
    let subject_id = Uuid::now_v7();
    let event_input = |rule: &RiskRule, subject: Option<Uuid>, created_at_ms: i64| NewRiskEvent {
        workspace_id: workspace.id,
        app_id: app.id,
        rule_id: Some(rule.id),
        rule_type: rule.rule_type,
        action_taken: rule.action,
        subject_id: subject,
        entitlement_id: None,
        client_ip: Some("203.0.113.9".to_owned()),
        region: Some("US/San Francisco".to_owned()),
        summary: format!("{} triggered", rule.name),
        evidence_json: "{\"observed\":3}".to_owned(),
        created_at_ms,
    };
    let event_old = store
        .append_risk_event(&event_input(&alert_rule, Some(subject_id), 1_000))
        .await
        .unwrap_or_else(|error| panic!("{label}: append old event failed: {error}"));
    let event_tie_a = store
        .append_risk_event(&event_input(&ban_rule, Some(subject_id), 2_000))
        .await
        .unwrap_or_else(|error| panic!("{label}: append tie a failed: {error}"));
    let event_tie_b = store
        .append_risk_event(&event_input(&ban_rule, None, 2_000))
        .await
        .unwrap_or_else(|error| panic!("{label}: append tie b failed: {error}"));
    let event_new = store
        .append_risk_event(&event_input(&brute_rule, None, 3_000))
        .await
        .unwrap_or_else(|error| panic!("{label}: append new event failed: {error}"));
    let no_rule_event = NewRiskEvent {
        rule_id: None,
        rule_type: RiskRuleType::SharedAccount,
        action_taken: RiskAction::Alert,
        summary: "manual event".to_owned(),
        evidence_json: "{}".to_owned(),
        created_at_ms: 4_000,
        ..event_input(&shared_rule, None, 4_000)
    };
    let event_manual = store
        .append_risk_event(&no_rule_event)
        .await
        .unwrap_or_else(|error| panic!("{label}: append manual event failed: {error}"));
    assert_eq!(event_old.rule_id, Some(alert_rule.id));
    assert_eq!(event_tie_a.created_at_ms, 2_000);
    let bad_evidence = store
        .append_risk_event(&NewRiskEvent {
            evidence_json: "not-json".to_owned(),
            ..event_input(&alert_rule, None, 5_000)
        })
        .await
        .expect_err("invalid evidence JSON must be rejected");
    assert!(matches!(bad_evidence, DomainError::InvalidInput(_)));

    let all_events = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                limit: 50,
                offset: 0,
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: list events failed: {error}"));
    assert_eq!(all_events.len(), 5, "{label}: five events expected");
    assert_eq!(all_events[0].id, event_manual.id);
    assert_eq!(all_events[1].id, event_new.id);
    // Same timestamp is tie-broken by id descending.
    let expected_tie = if event_tie_a.id > event_tie_b.id {
        [event_tie_a.id, event_tie_b.id]
    } else {
        [event_tie_b.id, event_tie_a.id]
    };
    assert_eq!(all_events[2].id, expected_tie[0]);
    assert_eq!(all_events[3].id, expected_tie[1]);
    assert_eq!(all_events[4].id, event_old.id);
    assert!(all_events
        .windows(2)
        .all(|pair| (pair[0].created_at_ms, pair[0].id) >= (pair[1].created_at_ms, pair[1].id)));

    let page = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                limit: 2,
                offset: 1,
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: page events failed: {error}"));
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].id, event_new.id);
    assert_eq!(page[1].id, expected_tie[0]);

    let by_type = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                rule_type: Some(RiskRuleType::BruteForce),
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: filter by type failed: {error}"));
    assert_eq!(by_type.len(), 1);
    assert_eq!(by_type[0].id, event_new.id);
    let by_action = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                action: Some(RiskAction::Alert),
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: filter by action failed: {error}"));
    assert_eq!(by_action.len(), 2);
    let by_subject = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                subject_id: Some(subject_id),
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: filter by subject failed: {error}"));
    assert_eq!(by_subject.len(), 2);
    assert!(by_subject
        .iter()
        .all(|event| event.subject_id == Some(subject_id)));

    // ON DELETE SET NULL: deleting the referenced rule retains historical
    // events with `rule_id = None` on SQLite, PostgreSQL, and MySQL.
    let brute_event_before = all_events
        .iter()
        .find(|event| event.id == event_new.id)
        .expect("brute event present");
    assert_eq!(brute_event_before.rule_id, Some(brute_rule.id));
    assert!(store
        .delete_risk_rule(workspace.id, app.id, brute_rule.id)
        .await
        .expect("delete brute rule"));
    assert!(!store
        .delete_risk_rule(workspace.id, app.id, brute_rule.id)
        .await
        .expect("second delete is false"));
    assert!(store
        .get_risk_rule(workspace.id, app.id, brute_rule.id)
        .await
        .expect("get deleted rule")
        .is_none());
    let events_after_delete = store
        .list_risk_events(
            workspace.id,
            app.id,
            &RiskEventQuery {
                rule_type: Some(RiskRuleType::BruteForce),
                ..RiskEventQuery::default()
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{label}: list after rule delete failed: {error}"));
    assert_eq!(
        events_after_delete.len(),
        1,
        "{label}: historical event must survive rule deletion"
    );
    assert_eq!(events_after_delete[0].id, event_new.id);
    assert_eq!(events_after_delete[0].rule_id, None);
    assert_eq!(events_after_delete[0].evidence_json, "{\"observed\":3}");
    assert!(store
        .list_risk_events(other_workspace.id, other_app.id, &RiskEventQuery::default())
        .await
        .expect("other tenant events")
        .is_empty());
}

#[tokio::test]
async fn test_v02_risk_rules_and_events_crud_quota_and_set_null() {
    let (_db, store) = setup("v02-risk").await;
    let store = Arc::new(store);
    let (workspace, app) = seed_workspace_app(&store, "v02-risk-ws", "v02-risk-app").await;
    run_risk_repo_contract(&store, &workspace, &app, "sqlite", false).await;
}
