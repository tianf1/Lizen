//! T11 `QuickJS` sandbox security, isolation, resource-limit, and concurrency
//! regression tests.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::items_after_statements)]

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lizen_cloudfn::{CloudFnEngineConfig, QuickJsCloudFnEngine};
use lizen_domain::{
    CloudFnAuthContext, CloudFnExecRequest, CloudFnPort, CloudFnRepo, CloudFunction,
    CloudFunctionRevision, CloudKvEntry, CreateCloudFunction, DomainError, DomainResult,
    EntitlementKind, RemoteVar, SubjectType, UpdateCloudFunction, UpsertRemoteVar,
};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Default)]
struct FakeRepo {
    kv: Mutex<HashMap<(Uuid, String), CloudKvEntry>>,
}

impl FakeRepo {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

#[async_trait]
impl CloudFnRepo for FakeRepo {
    async fn upsert_remote_var(&self, _input: &UpsertRemoteVar) -> DomainResult<RemoteVar> {
        Err(DomainError::InvalidInput(
            "not implemented in sandbox test repo".to_owned(),
        ))
    }

    async fn list_remote_vars(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
    ) -> DomainResult<Vec<RemoteVar>> {
        Ok(Vec::new())
    }

    async fn get_remote_var(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _var_key: &str,
    ) -> DomainResult<Option<RemoteVar>> {
        Ok(None)
    }

    async fn delete_remote_var(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _var_key: &str,
    ) -> DomainResult<bool> {
        Ok(false)
    }

    async fn create_cloud_function(
        &self,
        _input: &CreateCloudFunction,
    ) -> DomainResult<CloudFunction> {
        Err(DomainError::InvalidInput(
            "not implemented in sandbox test repo".to_owned(),
        ))
    }

    async fn get_cloud_function(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _function_id: Uuid,
    ) -> DomainResult<Option<CloudFunction>> {
        Ok(None)
    }

    async fn find_cloud_function_by_name(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _name: &str,
    ) -> DomainResult<Option<CloudFunction>> {
        Ok(None)
    }

    async fn list_cloud_functions(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
    ) -> DomainResult<Vec<CloudFunction>> {
        Ok(Vec::new())
    }

    async fn update_cloud_function(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _function_id: Uuid,
        _update: &UpdateCloudFunction,
    ) -> DomainResult<CloudFunction> {
        Err(DomainError::InvalidInput(
            "not implemented in sandbox test repo".to_owned(),
        ))
    }

    async fn delete_cloud_function(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _function_id: Uuid,
    ) -> DomainResult<bool> {
        Ok(false)
    }

    async fn list_cloud_function_revisions(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _function_id: Uuid,
    ) -> DomainResult<Vec<CloudFunctionRevision>> {
        Ok(Vec::new())
    }

    async fn rollback_cloud_function(
        &self,
        _workspace_id: Uuid,
        _app_id: Uuid,
        _function_id: Uuid,
        _version: i32,
        _admin_id: Option<Uuid>,
    ) -> DomainResult<CloudFunction> {
        Err(DomainError::InvalidInput(
            "not implemented in sandbox test repo".to_owned(),
        ))
    }

    async fn get_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
        now_ms: i64,
    ) -> DomainResult<Option<CloudKvEntry>> {
        let guard = self.kv.lock().expect("kv lock");
        let entry = guard.get(&(app_id, kv_key.to_owned()));
        match entry {
            Some(entry)
                if entry.workspace_id == workspace_id
                    && entry.expires_at_ms.is_none_or(|expires| expires > now_ms) =>
            {
                Ok(Some(entry.clone()))
            }
            _ => Ok(None),
        }
    }

    async fn set_cloud_kv(
        &self,
        entry: &CloudKvEntry,
        max_keys: u64,
        now_ms: i64,
    ) -> DomainResult<CloudKvEntry> {
        let mut guard = self.kv.lock().expect("kv lock");
        guard.retain(|(app_id, _), stored| {
            *app_id != entry.app_id || stored.expires_at_ms.is_none_or(|expires| expires > now_ms)
        });
        let key = (entry.app_id, entry.kv_key.clone());
        if !guard.contains_key(&key) {
            let active = guard
                .keys()
                .filter(|(app_id, _)| *app_id == entry.app_id)
                .count();
            if active as u64 >= max_keys {
                return Err(DomainError::CloudKvQuotaExceeded { max_keys });
            }
        }
        guard.insert(key, entry.clone());
        Ok(entry.clone())
    }

    async fn delete_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
    ) -> DomainResult<bool> {
        let mut guard = self.kv.lock().expect("kv lock");
        let key = (app_id, kv_key.to_owned());
        let matches = guard
            .get(&key)
            .is_some_and(|entry| entry.workspace_id == workspace_id);
        if matches {
            guard.remove(&key);
        }
        Ok(matches)
    }

    async fn list_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
        limit: u64,
        offset: u64,
    ) -> DomainResult<Vec<CloudKvEntry>> {
        let guard = self.kv.lock().expect("kv lock");
        let mut entries: Vec<CloudKvEntry> = guard
            .values()
            .filter(|entry| {
                entry.workspace_id == workspace_id
                    && entry.app_id == app_id
                    && entry.expires_at_ms.is_none_or(|expires| expires > now_ms)
            })
            .cloned()
            .collect();
        entries.sort_by(|left, right| left.kv_key.cmp(&right.kv_key));
        Ok(entries
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect())
    }

    async fn count_active_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<u64> {
        Ok(self
            .list_cloud_kv(workspace_id, app_id, now_ms, u64::MAX, 0)
            .await?
            .len() as u64)
    }
}

fn make_engine(repo: &Arc<FakeRepo>, config: CloudFnEngineConfig) -> Arc<QuickJsCloudFnEngine> {
    let repo_dyn: Arc<dyn CloudFnRepo> = repo.clone();
    Arc::new(QuickJsCloudFnEngine::new(&repo_dyn, config).expect("create cloudfn engine"))
}

fn auth_context(app_id: Uuid) -> CloudFnAuthContext {
    CloudFnAuthContext {
        workspace_id: Uuid::from_u128(1),
        app_id,
        subject_id: Uuid::from_u128(2),
        subject_type: SubjectType::RegisteredUser,
        username: Some("alice".to_owned()),
        entitlement_id: Uuid::from_u128(3),
        plan_code: "pro".to_owned(),
        entitlement_kind: EntitlementKind::Duration,
        expires_at_ms: Some(9_999_999_999_999),
        remaining_uses: 10,
        device_id: Uuid::from_u128(4),
        session_id: Uuid::from_u128(5),
        client_ip: "198.51.100.10".to_owned(),
        client_version: "1.2.3".to_owned(),
        server_ts_ms: 1_700_000_000_000,
        is_admin_test: false,
    }
}

fn request(
    workspace_id: Uuid,
    app_id: Uuid,
    code_js: &str,
    args: Value,
    memory_limit_mb: i32,
    timeout_ms: i32,
    dry_run_kv: bool,
) -> CloudFnExecRequest {
    let mut env = BTreeMap::new();
    env.insert("SECRET".to_owned(), "s3cr3t".to_owned());
    env.insert("EMPTY".to_owned(), String::new());
    let mut ctx = auth_context(app_id);
    ctx.workspace_id = workspace_id;
    CloudFnExecRequest {
        workspace_id,
        app_id,
        function_name: "test_fn".to_owned(),
        code_js: code_js.to_owned(),
        memory_limit_mb,
        timeout_ms,
        args,
        env,
        ctx,
        dry_run_kv,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_normal_execution_env_ctx_kv_logs_and_ttl() {
    let repo = FakeRepo::new();
    let engine = make_engine(
        &repo,
        CloudFnEngineConfig {
            worker_threads: 2,
            max_log_lines: 3,
            max_log_line_bytes: 16,
            ..CloudFnEngineConfig::default()
        },
    );
    let workspace_id = Uuid::from_u128(10);
    let app_id = Uuid::from_u128(20);
    let code = r#"
        function main(args) {
            const previous = lizen.kv.get("counter");
            const next = (previous === null ? 0 : previous) + (args.step || 1);
            lizen.kv.set("counter", next);
            console.log("env", lizen.env.SECRET);
            console.log(lizen.ctx.plan_code, lizen.ctx.username);
            console.log("x".repeat(100));
            console.log("dropped-line");
            console.log("dropped-line-2");
            const ghost = lizen.kv.del("ghost");
            lizen.kv.set("temp", { ok: true }, 1);
            return {
                next: next,
                env: lizen.env.SECRET,
                plan: lizen.ctx.plan_code,
                user: lizen.ctx.username,
                isAdmin: lizen.ctx.is_admin_test,
                temp: lizen.kv.get("temp"),
                ghost: ghost,
                frozenEnv: Object.isFrozen(lizen.env),
                frozenCtx: Object.isFrozen(lizen.ctx),
                frozenKv: Object.isFrozen(lizen.kv),
                frozenLizen: Object.isFrozen(lizen)
            };
        }
    "#;
    let first = engine
        .execute(request(
            workspace_id,
            app_id,
            code,
            json!({"step": 1}),
            8,
            500,
            false,
        ))
        .await
        .expect("first execution");
    assert_eq!(first.result["next"], json!(1));
    assert_eq!(first.result["env"], json!("s3cr3t"));
    assert_eq!(first.result["plan"], json!("pro"));
    assert_eq!(first.result["user"], json!("alice"));
    assert_eq!(first.result["isAdmin"], json!(false));
    assert_eq!(first.result["temp"], json!({"ok": true}));
    assert_eq!(first.result["ghost"], json!(false));
    assert_eq!(first.result["frozenEnv"], json!(true));
    assert_eq!(first.result["frozenCtx"], json!(true));
    assert_eq!(first.result["frozenKv"], json!(true));
    assert_eq!(first.result["frozenLizen"], json!(true));
    assert_eq!(first.kv_ops, 5);
    assert_eq!(first.logs.len(), 3);
    assert_eq!(first.logs[0], "env s3cr3t");
    assert_eq!(first.logs[1], "pro alice");
    assert_eq!(first.logs[2].len(), 16);
    assert_eq!(first.logs[2], "x".repeat(16));

    let second = engine
        .execute(request(
            workspace_id,
            app_id,
            code,
            json!({"step": 2}),
            8,
            500,
            false,
        ))
        .await
        .expect("second execution");
    assert_eq!(second.result["next"], json!(3));

    let ttl_set = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { lizen.kv.set('short_lived', 'v', 1); return lizen.kv.get('short_lived'); }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("ttl set");
    assert_eq!(ttl_set.result, json!("v"));
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let expired = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return lizen.kv.get('short_lived'); }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("ttl expired read");
    assert_eq!(expired.result, Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cpu_infinite_loop_is_killed_before_300ms() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let started = Instant::now();
    let error = engine
        .execute(request(
            Uuid::from_u128(11),
            Uuid::from_u128(21),
            "function main() { while (true) {} }",
            Value::Null,
            8,
            50,
            false,
        ))
        .await
        .expect_err("infinite loop must time out");
    assert!(
        matches!(error, DomainError::CloudFnTimeout { timeout_ms: 50 }),
        "unexpected error: {error:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "timeout took {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_console_log_shared_large_string_args_are_bounded() {
    let repo = FakeRepo::new();
    let engine = make_engine(
        &repo,
        CloudFnEngineConfig {
            max_log_line_bytes: 512,
            ..CloudFnEngineConfig::default()
        },
    );
    let code = r#"
        function main() {
            const big = "a".repeat(1024 * 1024);
            const args = new Array(1000).fill(big);
            console.log(...args);
            return "ok";
        }
    "#;
    let started = Instant::now();
    let output = engine
        .execute(request(
            Uuid::from_u128(31),
            Uuid::from_u128(32),
            code,
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("shared large string log must succeed");
    let elapsed = started.elapsed();
    assert_eq!(output.result, json!("ok"));
    assert_eq!(output.logs.len(), 1);
    assert_eq!(output.logs[0].len(), 512);
    assert_eq!(output.logs[0], "a".repeat(512));
    assert!(
        elapsed < Duration::from_millis(200),
        "bounded console.log took {elapsed:?}; shared large strings must not be copied to host heap"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_memory_bomb_is_contained_and_process_survives() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(12);
    let app_id = Uuid::from_u128(22);
    let error = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { const a = []; while (true) a.push('x'.repeat(65536)); }",
            Value::Null,
            4,
            2_000,
            false,
        ))
        .await
        .expect_err("memory bomb must be rejected");
    assert!(
        matches!(error, DomainError::CloudFnMemoryLimitExceeded),
        "unexpected error: {error:?}"
    );
    let alive = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return 42; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("worker survives memory bomb");
    assert_eq!(alive.result, json!(42));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_infinite_recursion_returns_runtime_error_and_process_survives() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(13);
    let app_id = Uuid::from_u128(23);
    let error = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return main(); }",
            Value::Null,
            8,
            2_000,
            false,
        ))
        .await
        .expect_err("recursion must be rejected");
    assert!(
        matches!(error, DomainError::CloudFnRuntimeError(_)),
        "unexpected error: {error:?}"
    );
    let alive = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return 'alive'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("worker survives recursion");
    assert_eq!(alive.result, json!("alive"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_zero_host_permissions_exposed() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let output = engine
        .execute(request(
            Uuid::from_u128(14),
            Uuid::from_u128(24),
            r"function main() {
                return [typeof require, typeof process, typeof fetch, typeof os, typeof std, typeof importScripts];
            }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("permissions probe");
    assert_eq!(
        output.result,
        json!([
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "undefined"
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_cross_call_prototype_pollution_is_isolated() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(15);
    let app_id = Uuid::from_u128(25);
    let first = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { Object.prototype.hacked = 'yes'; return ({}).hacked; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("polluting call");
    assert_eq!(first.result, json!("yes"));
    let second = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return ({}).hacked === undefined ? 'clean' : 'polluted'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("clean call");
    assert_eq!(second.result, json!("clean"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_kv_operation_limit_value_size_dry_run_and_quota() {
    let repo = FakeRepo::new();
    let engine = make_engine(
        &repo,
        CloudFnEngineConfig {
            worker_threads: 2,
            max_kv_keys_per_app: 2,
            ..CloudFnEngineConfig::default()
        },
    );
    let workspace_id = Uuid::from_u128(16);
    let app_id = Uuid::from_u128(26);

    // > 20 KV operations in one call are rejected.
    let limit_error = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { for (let i = 0; i < 21; i++) { lizen.kv.get('k' + i); } return 'no'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect_err("21 KV ops must fail");
    assert!(
        matches!(&limit_error, DomainError::CloudFnRuntimeError(message) if message.contains("kv operation limit exceeded")),
        "unexpected error: {limit_error:?}"
    );

    // Serialized value > 16 KiB is rejected.
    let size_error = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { lizen.kv.set('big', 'x'.repeat(20000)); return 'no'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect_err("oversized value must fail");
    assert!(
        matches!(&size_error, DomainError::CloudFnRuntimeError(message) if message.contains("kv value exceeds")),
        "unexpected error: {size_error:?}"
    );

    // Prepare production KV data.
    let prepared = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { lizen.kv.set('prod', 42); return 'ok'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("prepare prod kv");
    assert_eq!(prepared.result, json!("ok"));

    // dry_run_kv=true writes/deletes stay in a per-call overlay and never
    // touch the real database, while reads still see real data.
    let dry_run = engine
        .execute(request(
            workspace_id,
            app_id,
            r"function main() {
                const seen = lizen.kv.get('prod');
                lizen.kv.set('dry_only', { v: 1 });
                const deleted = lizen.kv.del('prod');
                const after = lizen.kv.get('prod');
                const dryValue = lizen.kv.get('dry_only');
                return { seen: seen, deleted: deleted, after: after, dryValue: dryValue };
            }",
            Value::Null,
            8,
            500,
            true,
        ))
        .await
        .expect("dry run execution");
    assert_eq!(dry_run.result["seen"], json!(42));
    assert_eq!(dry_run.result["deleted"], json!(true));
    assert_eq!(dry_run.result["after"], Value::Null);
    assert_eq!(dry_run.result["dryValue"], json!({"v": 1}));

    let check = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return { prod: lizen.kv.get('prod'), dry: lizen.kv.get('dry_only') }; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect("post dry run check");
    assert_eq!(check.result, json!({"prod": 42, "dry": Value::Null}));

    // Per-app KV key quota is enforced by the repository and surfaced by the
    // sandbox as the stable CloudKvQuotaExceeded domain error.
    let quota_error = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { lizen.kv.set('second', 2); lizen.kv.set('third', 3); return 'no'; }",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect_err("third key must exceed quota");
    assert!(
        matches!(
            quota_error,
            DomainError::CloudKvQuotaExceeded { max_keys: 2 }
        ),
        "unexpected error: {quota_error:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_backpressure_rejects_excess_in_flight_immediately() {
    let repo = FakeRepo::new();
    let engine = make_engine(
        &repo,
        CloudFnEngineConfig {
            worker_threads: 1,
            max_in_flight: 1,
            ..CloudFnEngineConfig::default()
        },
    );
    let workspace_id = Uuid::from_u128(17);
    let app_id = Uuid::from_u128(27);
    let first_engine = Arc::clone(&engine);
    let first = tokio::spawn(async move {
        first_engine
            .execute(request(
                workspace_id,
                app_id,
                "function main() { while (true) {} }",
                Value::Null,
                8,
                300,
                false,
            ))
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let busy = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return 1; }",
            Value::Null,
            8,
            300,
            false,
        ))
        .await
        .expect_err("second concurrent call must be rejected");
    assert!(
        matches!(busy, DomainError::CloudFnPoolBusy),
        "unexpected error: {busy:?}"
    );
    let first_result = first.await.expect("join first");
    assert!(matches!(
        first_result,
        Err(DomainError::CloudFnTimeout { timeout_ms: 300 })
    ));
    // Slot is released after the first invocation finishes.
    let recovered = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return 'recovered'; }",
            Value::Null,
            8,
            300,
            false,
        ))
        .await
        .expect("slot recovered");
    assert_eq!(recovered.result, json!("recovered"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_async_main_and_thenable_are_rejected() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(18);
    let app_id = Uuid::from_u128(28);
    for code in [
        "async function main() { return 1; }",
        "function main() { return { then: function () {} }; }",
    ] {
        let error = engine
            .execute(request(
                workspace_id,
                app_id,
                code,
                Value::Null,
                8,
                500,
                false,
            ))
            .await
            .expect_err("async/thenable must be rejected");
        assert!(
            matches!(&error, DomainError::CloudFnRuntimeError(message) if message == "async main() is not supported; return a synchronous JSON value"),
            "unexpected error: {error:?}"
        );
    }
    let missing = engine
        .execute(request(
            workspace_id,
            app_id,
            "const notMain = 1;",
            Value::Null,
            8,
            500,
            false,
        ))
        .await
        .expect_err("missing main must be rejected");
    assert!(
        matches!(&missing, DomainError::CloudFnRuntimeError(message) if message == "cloud function must define function main(args)"),
        "unexpected error: {missing:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_aborted_request_holds_slot_until_worker_finishes() {
    let repo = FakeRepo::new();
    let engine = make_engine(
        &repo,
        CloudFnEngineConfig {
            worker_threads: 1,
            max_in_flight: 1,
            ..CloudFnEngineConfig::default()
        },
    );
    let workspace_id = Uuid::from_u128(19);
    let app_id = Uuid::from_u128(29);
    let first_engine = Arc::clone(&engine);
    let handle = tokio::spawn(async move {
        first_engine
            .execute(request(
                workspace_id,
                app_id,
                "function main() { while (true) {} }",
                Value::Null,
                8,
                300,
                false,
            ))
            .await
    });
    // Let the job reach the OS worker thread, then simulate the HTTP client
    // disconnecting by aborting the Tokio task that owns the oneshot receiver.
    tokio::time::sleep(Duration::from_millis(50)).await;
    handle.abort();
    let _ = handle.await;

    // The worker is still burning CPU for roughly another 250 ms; the slot must
    // stay occupied rather than being released when the caller future dropped.
    let probe_started = Instant::now();
    let busy = engine
        .execute(request(
            workspace_id,
            app_id,
            "function main() { return 1; }",
            Value::Null,
            8,
            300,
            false,
        ))
        .await
        .expect_err("aborted in-flight job must keep the slot occupied");
    assert!(
        matches!(busy, DomainError::CloudFnPoolBusy),
        "unexpected error: {busy:?}"
    );
    assert!(
        probe_started.elapsed() < Duration::from_millis(100),
        "backpressure rejection must be immediate, took {:?}",
        probe_started.elapsed()
    );

    // Once the worker hits its 300 ms CPU deadline and drops the job, the slot
    // recovers automatically.
    let mut recovered = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match engine
            .execute(request(
                workspace_id,
                app_id,
                "function main() { return 'recovered'; }",
                Value::Null,
                8,
                300,
                false,
            ))
            .await
        {
            Ok(output) => {
                recovered = Some(output);
                break;
            }
            Err(DomainError::CloudFnPoolBusy) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(other) => panic!("unexpected recovery error: {other:?}"),
        }
    }
    let output = recovered.expect("slot must recover after the worker exits");
    assert_eq!(output.result, json!("recovered"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_exception_classification_regressions() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(21);
    let app_id = Uuid::from_u128(31);
    for (label, code) in [
        ("throw null", "function main() { throw null; }"),
        ("throw undefined", "function main() { throw undefined; }"),
        (
            "error mentioning interrupted",
            "function main() { throw new Error(\"connection interrupted\"); }",
        ),
    ] {
        let error = engine
            .execute(request(
                workspace_id,
                app_id,
                code,
                Value::Null,
                8,
                500,
                false,
            ))
            .await
            .expect_err("script exception must surface as an error");
        assert!(
            matches!(error, DomainError::CloudFnRuntimeError(_)),
            "{label}: expected CloudFnRuntimeError, got {error:?}"
        );
    }

    for (label, code) in [
        (
            "then getter loop",
            "function main() { return { get then() { while (true) {} } }; }",
        ),
        (
            "console.log toJSON loop",
            "function main() { console.log({ toJSON() { while (true) {} } }); return 1; }",
        ),
    ] {
        let error = engine
            .execute(request(
                workspace_id,
                app_id,
                code,
                Value::Null,
                8,
                50,
                false,
            ))
            .await
            .expect_err("host callback interrupt must surface as a timeout");
        assert!(
            matches!(error, DomainError::CloudFnTimeout { timeout_ms: 50 }),
            "{label}: expected CloudFnTimeout(50), got {error:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance probe: run explicitly with --ignored --nocapture"]
async fn perf_probe_quickjs_single_execution_latency() {
    let repo = FakeRepo::new();
    let engine = make_engine(&repo, CloudFnEngineConfig::default());
    let workspace_id = Uuid::from_u128(900);
    let app_id = Uuid::from_u128(901);
    let code = "function main(args) { let sum = 0; for (let i = 0; i < 100; i++) sum += i; return { sum: sum, x: args.x }; }";
    // Warm up once.
    engine
        .execute(request(
            workspace_id,
            app_id,
            code,
            json!({"x": 1}),
            8,
            500,
            false,
        ))
        .await
        .expect("warmup");

    let iterations = 200;
    let mut wall_times = Vec::with_capacity(iterations);
    let mut reported = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let started = Instant::now();
        let output = engine
            .execute(request(
                workspace_id,
                app_id,
                code,
                json!({"x": index}),
                8,
                500,
                false,
            ))
            .await
            .expect("bench execution");
        wall_times.push(started.elapsed());
        reported.push(output.duration_ms);
        assert_eq!(output.result["sum"], json!(4950));
    }
    wall_times.sort_unstable();
    reported.sort_unstable();
    let total: Duration = wall_times.iter().sum();
    let average = total / u32::try_from(iterations).expect("iterations fit");
    eprintln!(
        "quickjs latency probe: iterations={iterations} min={:?} p50={:?} p95={:?} avg={:?} max={:?} reported_p50_ms={}",
        wall_times[0],
        wall_times[iterations / 2],
        wall_times[(iterations * 95) / 100],
        average,
        wall_times[iterations - 1],
        reported[iterations / 2]
    );
}
