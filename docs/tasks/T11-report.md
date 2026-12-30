# Task T11 完成报告：`lizen-cloudfn` QuickJS 隔离云函数、加密远程变量、应用级 KV 与 CI/Release 降风控

- **分支**：`feat/t11-cloudfn`（基于 `main` `7de2ccb` 切出）
- **实现范围**：严格限定在任务书 `Allowed Paths` 内；未修改 `web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`crates/lizen-payments/**`、`sdks/**` 及任何禁止路径。
- **依赖红线**：仅新增 `rquickjs = "0.15.0"`（默认特性 `std`，未开启 `rust-alloc` / `bindgen`）；`cargo tree -p lizen-cloudfn -e features -i rquickjs` 确认仅启用 `default` 与 `std`。

## 1. 改动清单

### 1.1 工作区与依赖
- `Cargo.toml`：新增 `rquickjs = "0.15.0"` workspace 依赖。
- `Cargo.lock`：新增 `rquickjs` / `rquickjs-core` / `rquickjs-sys` 及其必要传递依赖。
- `crates/lizen-cloudfn/Cargo.toml`：仅新增 `async-trait`、`rquickjs`、`serde`、`serde_json`、`tokio`、`uuid` 等基础序列化/并发依赖；无 `sea-orm`、`axum`、`reqwest`。

### 1.2 `lizen-domain`
- 新增 `src/cloudfn.rs`：`RemoteVar`（`Debug` 对 secret 值脱敏）、`UpsertRemoteVar`（`is_secret && !require_auth` 直接 `InvalidInput`）、`CloudFunction`、`CreateCloudFunction`、`UpdateCloudFunction`、`CloudFunctionRevision`、`CloudKvEntry`、`CloudFnAuthContext`、`CloudFnExecRequest`（`Debug` 仅输出 env key，不泄露值）、`CloudFnExecOutput`，以及 key/name/限额/代码校验与全部硬限制常量。
- `src/ports.rs`：新增 dyn-safe `CloudFnRepo`（全部方法强制 `workspace_id + app_id` 租户隔离）与 `CloudFnPort`。
- `src/error.rs`：新增 `CloudFnDisabled`、`CloudFnTimeout`、`CloudFnMemoryLimitExceeded`、`CloudFnRuntimeError`、`CloudFnPoolBusy`、`CloudKvQuotaExceeded`。
- `src/services/session.rs`：抽取公开 `SessionService::verify_active_session_context(...) -> VerifiedSessionContext`，统一完成应用 Active、IP 黑名单、会话 Online/未过期、常量时间 `token_hash`、权益 Active/未过期/次卡余量、主体 Active 校验。
- `src/services/wire_gateway.rs`：
  - 注入可选 `CloudFnRepo` / `CloudFnPort`（`with_cloudfn`），默认未装配返回清晰 `InvalidInput`。
  - `get_vars`：支持 `keys`（≤64）、IP 黑名单前置拦截、匿名仅公开变量、仅提供单边会话凭证返回 `InvalidInput`、双凭证严格调用 `verify_active_session_context` 且绝不向客户端下发 `server_only`。
  - `eval_fn`：强制活跃会话鉴权、`cloudfn:session:{app_id}:{session_id}` 60/60s 与 `cloudfn:ip:{app_id}:{client_ip}` 120/60s 双限流、`NOT_FOUND`/`CLOUDFN_DISABLED` 语义、加载全部远程变量（含 `server_only`）构造 `lizen.env` 与 `CloudFnAuthContext`、响应仅含 `result` 与 `duration_ms`。
  - `error_code` 补齐 6 个稳定错误码。
- `src/lib.rs`、`src/services/mod.rs`：导出新增领域类型、端口与错误码辅助。

### 1.3 `lizen-cloudfn`
- `src/config.rs`：`CloudFnEngineConfig` 默认值（`worker_threads` = `available_parallelism().clamp(2, 4)`、`max_in_flight = 64`、栈 256 KiB、结果 64 KiB、日志 32×512B、单次 KV 操作 20、app KV key 500、value 16 KiB 等）。
- `src/engine.rs`：`QuickJsCloudFnEngine` 实现 `CloudFnPort`；有界独立同步 OS 线程池（`lizen-qjs-{i}`）、`Semaphore::try_acquire_owned()` O(1) 背压、`execute` 捕获当前 Tokio `Handle` 传递工作线程、`Drop` 优雅关闭回收线程。
- `src/sandbox.rs`：每次调用新建干净 `Runtime` + `Context`；内存/栈/CPU 超时三重硬限制；仅注入冻结的 `lizen.env` / `lizen.ctx` / `lizen.kv`（`get`/`set`/`del`）与 `console.log`；`dry_run_kv` 临时 Overlay 隔离；KV 操作/大小/TTL/配额校验；日志与结果长度截断；拒绝 `async main`/thenable；`require`、`process`、`fetch`、`os`、`std`、`importScripts` 全部 `undefined`。

### 1.4 `lizen-storage`
- 新增迁移 `src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs` 并注册到 `Migrator`：创建 `remote_vars`、`cloud_functions`、`cloud_function_revisions`、`cloud_kv` 四表、外键与 8 个索引；全部索引用 `manager.has_index` catalog 守卫。
- `src/entities.rs`：新增四个 SeaORM 实体，`cloud_kv` 使用复合主键 `(app_id, kv_key)`。
- 新增 `src/store/cloudfn.rs`：实现 `CloudFnRepo` 全部方法：
  - `remote_vars`：secret 值使用 `VaultContext::new("remote_vars", id, "value_plain_or_enc")` 的 `vault_seal`/`vault_open`；明文变量原样落盘；upsert 保持行 id 与 AAD 绑定稳定。
  - `cloud_functions`：创建事务同时写入 `v1` revision；代码/限额变化事务内递增版本并追加不可变 revision；元数据（描述/开关）变化不递增版本；回滚在事务内恢复目标版本并生成新的递增版本与 revision，历史完整保留。
  - `cloud_kv`：惰性忽略过期条目；写入前清理该 app 过期条目后校验 `max_keys`（覆盖已有 key 不占新槽位）；`kv_key` 升序分页；配额超限返回 `CloudKvQuotaExceeded`。
- `src/store/maintenance.rs`：`ReencryptReport` 新增 `#[serde(default)] remote_vars_scanned` / `remote_vars_reencrypted`；`reencrypt_all_vault_fields` 在同一事务扫描 `remote_vars WHERE is_secret = true`，以 `inspect_key_id` 跳过现行密钥实现幂等，并以 `WHERE id = ? AND value_plain_or_enc = ?` CAS 更新。

### 1.5 `lizen-server`
- `src/state.rs`：`AppState` 装配 `cloud_repo` 与 `QuickJsCloudFnEngine`，WireGateway 通过 `with_cloudfn` 启用新指令；注册全部 Admin REST 路由。
- 新增 `src/admin_cloudfn.rs`：实现远程变量（列表/创建更新/删除）、云函数（列表/创建/详情/部分更新/删除/历史/回滚/在线试运行）、应用 KV（列表/删除）全部 13 个处理器；全部受 `AdminContext`（强制 2FA）+ `require_workspace()` + 应用归属校验 + 审计日志保护。
  - 变量 DTO 对 secret 返回 `value: null` 且 `has_value: true`；审计 `remote_var.upserted` 只记录 key/标志/`has_value`，绝不记录 `value`。
  - 云函数校验 name/code/限额；`/test` 默认 `dry_run_kv = true`，返回 `{result, logs, duration_ms, kv_ops}`，审计不记录代码/参数/env。
  - KV 列表返回 `{entries, count, max_keys: 500}`；删除审计 `cloud_kv.deleted`。
- `src/error.rs`：新增错误变体到 HTTP 状态映射（403/408/422/503）。
- `src/admin.rs`：仅将 `ensure_app` 提升为 `pub(crate)` 供新模块复用。
- `src/lib.rs`：导出 `admin_cloudfn` 模块。

### 1.6 CI / Release / 部署校验
- `.github/workflows/ci.yml`：`push` 与 `pull_request` 均新增 `paths-ignore: ["docs/**", "**/*.md"]`；边界守卫同步加入 `rquickjs` 禁用项。
- `.github/workflows/release.yml`：
  - 触发改为 `workflow_dispatch`（可选输入 `release_tag`），不再自动监听 `push: tags`。
  - 32 位易语言 DLL 打包为 `lizen-sdk-epl-i686-pc-windows-msvc.zip` 并删除裸 DLL，Release 仅发布 `.tar.gz`/`.zip`/`SHA256SUMS.txt`，不再上传 `artifacts/**/*.dll`。
  - Docker 任务移除 `docker/setup-qemu-action`，仅原生 `platforms: linux/amd64`。
- `deploy/verify-deploy.py`：同步增加 CI `paths-ignore` 与 Release 手动触发、无 QEMU、无 arm64 模拟、无裸 DLL、EPL zip 命名的正向/负向静态断言。

### 1.7 自动化测试
- `crates/lizen-cloudfn/tests/cloudfn_security.rs`（9 项常规测试 + 1 项 `#[ignore]` 性能探针）：
  - 正常执行（`lizen.env`/`lizen.ctx`/KV `get`/`set`/`del`/TTL 过期/`console.log` 条数与 16B 截断/冻结断言）；
  - CPU 死循环 `timeout_ms=50` → `CloudFnTimeout` 且耗时 <300ms；
  - 4 MiB 内存炸弹 → `CloudFnMemoryLimitExceeded` 且后续调用正常；
  - 无限递归 → `CloudFnRuntimeError` 且后续调用正常；
  - 零宿主机权限 `require/process/fetch/os/std/importScripts` 全部 `undefined`；
  - 跨调用 `Object.prototype` 污染隔离；
  - KV 单次 >20 操作 / value >16 KiB 拦截 / `dry_run_kv=true` 不落库且可读生产数据 / app KV 配额错误透传；
  - 背压饱和 `max_in_flight=1` → 立即 `CloudFnPoolBusy`，释放后恢复；
  - `async main` 与 thenable 拒绝、缺失 `main` 拒绝。
- `crates/lizen-storage/tests/t03_storage.rs`：新增 remote_vars 密文落盘（直查 SQL 断言 `v1:` 且无明文）、跨租户隔离、secret 不变量；cloud_functions 创建/更新版本递增/无损回滚/跨租户隔离；cloud_kv 写入/读取/覆盖/TTL 过期清理/配额/排序分页；`reencrypt_all_vault_fields` 对 remote_vars `k1→k2` 幂等轮换并仅用 k2 解密；`run_external_backend_contract` 扩展覆盖全部 4 张新表（供 PG 16 / MySQL 8.4 CI 矩阵执行）。
- `crates/lizen-server/tests/t05_server_e2e.rs`：
  - 新增 `test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e`：Admin 变量/函数 CRUD、版本历史、回滚、`/test` dry-run 与 logs、`/kv` 配额视图、Audit 无明文；Wire `get_vars` 匿名/鉴权/keys 过滤/错 token/假会话/被踢/过期/不降级；`eval_fn` 读取 `server_only` env、`ctx.plan_code/username`、持久化 KV 计数、响应不含 `logs`/`env`、未鉴权/被踢/过期/禁用/不存在函数；IP 黑名单前置拦截；删除端点。
  - 新增 `test_t11_eval_fn_session_rate_limit_returns_rate_limited`：同一 session 第 61 次 `eval_fn` 返回 `RATE_LIMITED`。
  - 扩展 `test_cli_init_migrate_keygen_reencrypt_and_doctor`：补验加密 `remote_vars` 在 `k1→k2` 轮换后报告计数、幂等与仅 k2 可解密读取。

## 2. 沙箱安全边界说明

1. **执行隔离**：QuickJS 不在 Tokio 异步工作线程运行；`QuickJsCloudFnEngine` 启动固定数量命名 OS 线程，`max_in_flight` 由 `Semaphore::try_acquire_owned()` 做 O(1) 背压，槽位耗尽立即 `CloudFnPoolBusy`，不会无限堆积任务或内存。
2. **每次调用全新运行时**：每次 `execute` 新建并销毁独立 `rquickjs::Runtime` 与 `Context`，跨应用/跨请求的 `Object.prototype`、全局变量、函数对象无法残留或互相污染。
3. **内存硬上限**：`runtime.set_memory_limit(clamp(memory_limit_mb, 1, 32) * 1 MiB)`；使用默认 libc 分配器（未启用 `rust-alloc`），保证 QuickJS 内存限制真实生效。OOM（含 OOM 时异常对象构造失败导致 pending exception 为 null 的情况）统一映射 `CloudFnMemoryLimitExceeded`，不影响宿主进程。
4. **栈深硬上限**：`set_max_stack_size(256 KiB)`，无限递归返回 `CloudFnRuntimeError`，不触发宿主栈溢出崩溃。
5. **CPU 超时硬终止**：`set_interrupt_handler` 基于 `Instant::now() >= deadline` 中断死循环（`timeout_ms` 限制在 `10..=2000`），映射 `CloudFnTimeout { timeout_ms }`；所有宿主 `lizen.kv.*` 的 `handle.block_on(...)` 均外包 `tokio::time::timeout(remaining, ...)`，慢 IO 同样受总 deadline 硬约束。
6. **零宿主机能力**：不加载任何文件/进程/OS/模块加载器/网络对象，仅保留纯 ECMAScript 内建对象；测试硬断言 `require`、`process`、`fetch`、`os`、`std`、`importScripts` 全部 `undefined`。
7. **最小受控宿主 API**：`lizen`、`lizen.env`、`lizen.ctx`、`lizen.kv`、`console` 均 `Object.freeze`；`lizen.env` 仅字符串键值；`lizen.ctx` 为已鉴权主体/权益只读快照；`lizen.kv` 每次调用最多 20 次操作、key 1..=128 字符且无控制字符、序列化 value ≤16 KiB、`ttlSec` 为 1..=31536000 整数；`dry_run_kv` 模式仅读写本次调用的内存 Overlay，写/删绝不触碰真实数据库；日志最多 32 行、每行按 UTF-8 边界裁剪至 512 字节；返回值 `JSON.stringify` 后 ≤64 KiB。
8. **异步拒绝**：检测到 Promise 或带函数 `then` 的 thenable 时明确报错 `"async main() is not supported; return a synchronous JSON value"`，避免半截事件循环挂死。
9. **机密边界**：`remote_vars` 的 secret 值由 `VaultContext("remote_vars", id, "value_plain_or_enc")` 信封加密落盘；`RemoteVar`/`UpsertRemoteVar`/`CloudFnExecRequest` 的 `Debug` 均不输出明文；Admin GET 对 secret 返回 `value: null, has_value: true`，审计不写 `value`；`get_vars` 永不下发 `server_only`；`eval_fn` 响应仅含 `result` 与 `duration_ms`，不向终端客户端返回 `logs` 或 `env`。
10. **密钥轮换安全**：`reencrypt_all_vault_fields` 对 secret remote_vars 使用 `inspect_key_id` 幂等跳过现行密钥，并以旧密文 CAS 条件更新，防止并发覆盖；轮换后仅保留新密钥仍可正常解密读取。

## 3. 性能说明（实测）

### 3.1 单二进制体积变化
在同一 release 配置（`cargo +1.90.0 build --release --locked -p lizen-server`，默认 features，release profile：LTO、`opt-level="z"`、`strip=true`、`panic="abort"`）下实测：

| 构建 | 字节数 | MiB |
|---|---:|---:|
| `main`（`7de2ccb`） | 5,344,080 | 5.10 |
| `feat/t11-cloudfn` | 6,117,040 | 5.83 |
| 变化 | **+772,960** | **+0.74 MiB（+754.84 KiB，+14.46%）** |

> 说明：该对比为未开启 `embed-ui` 的默认 release 构建，两边编译参数与依赖版本完全一致，仅分支代码差异。

### 3.2 单次 QuickJS 执行耗时实测
使用 `#[ignore]` 性能探针（release 构建，200 次迭代；每次调用新建 `Runtime` + `Context`，执行一个含 100 次循环的 `main(args)` 并返回 JSON 对象；含任务投递、线程唤醒与结果回传的端到端 `execute` 耗时）：

```text
quickjs latency probe: iterations=200 min=177.5µs p50=234.667µs p95=401.708µs avg=264.454µs max=759.042µs reported_p50_ms=0
```

- 复现命令：`cargo +1.90.0 test --release --locked -p lizen-cloudfn --test cloudfn_security perf_probe -- --ignored --nocapture`
- Debug 构建同一探针实测：min≈669µs、p50≈893µs、p95≈1521µs、avg≈958µs、max≈2838µs（仅作开发环境参考）。
- CPU 死循环 `timeout_ms=50` 回归测试断言实际返回耗时 `< 300ms`；内存炸弹（4 MiB）在毫秒级被 QuickJS OOM 拦截并保持进程/工作线程存活。

## 4. 三库兼容说明（SQLite / PostgreSQL 16 / MySQL 8.4）

- 迁移仅使用 SeaORM/SeaQuery 跨库 `ColumnDef`/`Table`/`Index` 构建器：UUID 一律 `CHAR(36)`，时间戳一律 `BIGINT` UTC 毫秒，布尔为原生 `BOOLEAN`，JSON 为 `TEXT`；未使用 `JSONB`、`RETURNING`、`CREATE INDEX IF NOT EXISTS` 等非跨库语法。
- 全部 8 个索引通过 `manager.has_index(table, name)` 目录守卫创建，迁移重放/部分失败重跑幂等；MySQL 表统一追加 `utf8mb4` / `utf8mb4_bin` 保持大小写敏感语义与 v0.1 一致。
- `cloud_kv` 使用复合主键 `(app_id, kv_key)`，通过 `TableCreateStatement::primary_key` 跨库生成。
- `t03_storage.rs` 的 `run_external_backend_contract` 已扩展到四张新表（secret remote_vars 写入/解密、cloud_functions 创建/更新/回滚/历史、cloud_kv 写入/覆盖/过期清理/配额/排序计数），CI 的 `storage-db-matrix` 在配置 `LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL` 时执行；本机验收未提供外部数据库 URL，因此该测试在本地为自包含通过，外库契约由 CI 矩阵执行。

## 5. 验收命令完整输出

以下为最终状态下逐条执行任务书 §5 命令的完整输出（所有命令退出码均为 0，零错误、零警告）；`cargo +1.90.0 test --workspace` 汇总 **149 passed / 0 failed / 1 ignored**（唯一 ignored 为显式 `perf_probe_quickjs_single_execution_latency` 性能探针）：


### 5.1 `git diff --name-only main`

退出码：`0`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
Cargo.lock
Cargo.toml
crates/lizen-cloudfn/Cargo.toml
crates/lizen-cloudfn/src/config.rs
crates/lizen-cloudfn/src/engine.rs
crates/lizen-cloudfn/src/lib.rs
crates/lizen-cloudfn/src/sandbox.rs
crates/lizen-cloudfn/tests/cloudfn_security.rs
crates/lizen-domain/src/cloudfn.rs
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-server/src/admin.rs
crates/lizen-server/src/admin_cloudfn.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/state.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/store/cloudfn.rs
crates/lizen-storage/src/store/maintenance.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/tests/t03_storage.rs
deploy/verify-deploy.py
docs/tasks/T11-report.md
```

### 5.2 `cargo +1.90.0 fmt --all -- --check`

退出码：`0`

（无输出，退出码 0）

### 5.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

退出码：`0`

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.72s
```

### 5.4 `cargo tree -p lizen-proto ...` 边界守卫

退出码：`0`

```text
lizen-proto boundary OK
```

### 5.5 `cargo tree -p lizen-sdk-core ...` 边界守卫

退出码：`0`

```text
lizen-sdk-core boundary OK
```

### 5.6 `cargo +1.90.0 test --workspace`

退出码：`0`

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.30s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-f316b6cb8ac3b815)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cloudfn_security.rs (target/debug/deps/cloudfn_security-baf26595de115e8c)

running 10 tests
test perf_probe_quickjs_single_execution_latency ... ignored, performance probe: run explicitly with --ignored --nocapture
test test_cross_call_prototype_pollution_is_isolated ... ok
test test_infinite_recursion_returns_runtime_error_and_process_survives ... ok
test test_cpu_infinite_loop_is_killed_before_300ms ... ok
test test_async_main_and_thenable_are_rejected ... ok
test test_zero_host_permissions_exposed ... ok
test test_kv_operation_limit_value_size_dry_run_and_quota ... ok
test test_memory_bomb_is_contained_and_process_survives ... ok
test test_backpressure_rejects_excess_in_flight_immediately ... ok
test test_normal_execution_env_ctx_kv_logs_and_ttl ... ok

test result: ok. 9 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.20s

     Running unittests src/lib.rs (target/debug/deps/lizen_domain-8e4ad448f1ba0821)

running 9 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.34s

     Running unittests src/lib.rs (target/debug/deps/lizen_payments-0e81d4a6da7f916a)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_proto-a4ef4c5415d0538b)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/deps/protocol_tests-99f89ad4f67454fc)

running 20 tests
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-b5984afb827223aa)

running 23 tests
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.80s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-14427091522a424b)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-22beeaf88229d311)

running 22 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test extract::tests::task_local_network_context_is_scoped ... ok

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-2ce842ef50412aad)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-e1e105c1efb6b8ee)

running 15 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_t11_eval_fn_session_rate_limit_returns_rate_limited ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.07s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-942128f6edd07c09)

running 7 tests
test store::tests::normalizes_windows_drive_sqlite_urls_without_touching_query ... ok
test tests::links_against_domain ... ok
test store::tests::leaves_non_windows_and_non_sqlite_urls_unchanged ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test store::tests::normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options ... ok
test store::tests::normalized_windows_url_passes_sea_orm_url_parse_gate ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-3098e999a57141c8)

running 19 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_token_rotation_and_kick ... ok
test test_v02_cloud_functions_revision_history_rollback_and_isolation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_v02_cloud_kv_ttl_quota_overwrite_and_ordering ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant ... ok
test test_workspace_isolation_enforced ... ok

test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.56s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2cb1bbab6b10c7ca)

running 15 tests
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.93s

   Doc-tests lizen_cloudfn

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_domain

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_payments

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_proto

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_sdk_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_server

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_storage

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 5.7 `python3 deploy/verify-deploy.py`

退出码：`0`

```text
[PASS] Dockerfile: required markers present
[PASS] Dockerfile: three stages in order (web-builder, rust-builder, runtime)
[PASS] Dockerfile: no root USER
[PASS] Dockerfile no hardcoded master key: pattern check passed
[PASS] .dockerignore: required markers present
[PASS] Compose base: required markers present
[PASS] Compose base no hardcoded master key: pattern check passed
[PASS] Compose PostgreSQL overlay: required markers present
[PASS] PostgreSQL overlay has no default password: pattern check passed
[PASS] Compose MySQL overlay: required markers present
[PASS] MySQL overlay has no default password: pattern check passed
[PASS] .env.example: required markers present
[PASS] .env.example: LIZEN_MASTER_KEY left blank
[PASS] .env.example: no default administrator password
[PASS] CI workflow: required markers present
[PASS] CI workflow docs paths-ignore: required markers present
[PASS] CI workflow: paths-ignore present for both push and pull_request
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
[PASS] Release workflow does not use QEMU emulation: pattern check passed
[PASS] Release workflow docker build is native linux/amd64 only: pattern check passed
[PASS] Release workflow never publishes bare DLL artifacts: pattern check passed
[PASS] Release workflow is manual workflow_dispatch only: pattern check passed
[PASS] Release workflow does not auto-trigger on version tags: pattern check passed
[PASS] release.yml indentation uses spaces
[PASS] systemd unit: required markers present
[PASS] Nginx Baota template: required markers present
[PASS] Nginx template must overwrite X-Forwarded-For (never append client-supplied hops): pattern check passed
[PASS] install.sh: required markers present
[PASS] install.sh: password only via environment or hidden prompt
[PASS] install.sh: init invocation has no password flag
[PASS] install.sh: dry-run exits before host mutation
[PASS] install.sh: chown -R lizen:lizen + chmod 0750 run after init/doctor and before service start
[PASS] install.sh: systemd unit paths are rendered from --install-dir/--data-dir/--config-dir
[PASS] install.sh: unit template renderer escapes sed replacement metacharacters
[PASS] package-release.sh: required markers present
[PASS] package-release.sh: never deletes a hard-coded absolute path
[PASS] package-release.sh: init uses LIZEN_INIT_PASSWORD env only
[PASS] bash -n deploy/install.sh: exit 0
[PASS] bash -n deploy/package-release.sh: exit 0
[PASS] install.sh --dry-run: exit 0
[PASS] install.sh --dry-run output contains the planned safe steps
[PASS] deploy README non-interactive install: required markers present
[PASS] deploy/README.md: preserves password only through sudo --preserve-env
[PASS] secret scan: no hardcoded master key, admin password or weak defaults
[PASS] English README: required markers present
[PASS] Chinese README: required markers present
[PASS] English README EPL platform row: required markers present
[PASS] Chinese README EPL platform row: required markers present
[PASS] README.md: no hardcoded key or password
[PASS] README.zh-CN.md: no hardcoded key or password

verify-deploy: 51 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

### 5.8 `python3 sdks/verify_abi_parity.py`

退出码：`0`

```text
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
```

---

# Round 1 返工修复（依据 `T11-fixes.md`，提交前已删除该返工单）

## 6. Round 1 修复摘要

### 6.1 P1-1 请求取消不再提前释放 `Semaphore` 许可

- `crates/lizen-cloudfn/src/engine.rs`
  - 将 `_permit: OwnedSemaphorePermit` 从异步 `execute()` 栈帧移入 `WorkerJob`，许可严格持有到该任务在工作线程上执行完毕（或跳过）并 drop；
  - `worker_loop` 取到任务后、调用 `execute_sandbox` 前检查 `job.respond_to.is_closed()`，调用方已断开则直接 `continue` 跳过 QuickJS 执行并自然释放许可；
  - 新增回归测试 `test_aborted_request_holds_slot_until_worker_finishes`：`max_in_flight=1, worker_threads=1`，300ms 死循环任务启动 50ms 后 `abort()` Tokio 句柄，期间第二次 `execute()` 立即返回 `CloudFnPoolBusy`（断言耗时 < 100ms），工作线程 300ms 超时退出后槽位自动恢复并成功执行。

### 6.2 P1-2 QuickJS 异常分类与宿主回调错误传播

- `crates/lizen-cloudfn/src/sandbox.rs`、`crates/lizen-cloudfn/src/engine.rs`
  - `execute_sandbox` 创建 `interrupted = Arc<AtomicBool>`，仅在 `set_interrupt_handler` 判定 `Instant::now() >= interrupt_deadline` 时置位；中断处理器不再依赖异常文本；
  - `map_rquickjs_error` 重写判定优先级：① 超时（`interrupted` 置位或首个致命错误为 `CloudFnTimeout`）→ `CloudFnTimeout`；② OOM（`Error::Allocation`、`"out of memory"` 文本、未中断的 uncatchable 异常、或本次调用分配器已标记内存耗尽）→ `CloudFnMemoryLimitExceeded`；③ 首个宿主致命错误原样返回；④ 其余 JS 异常（含 `throw null;`、`throw undefined;`、`throw new Error("connection interrupted")`）统一 `CloudFnRuntimeError`；删除 `lower.contains("interrupted")` 与无条件 `caught.is_null()/is_undefined()` 猜测；
  - `then` getter：`match object.get::<_, Value>("then")` 的 `Err` 直接交由 `map_rquickjs_error` 返回，不再吞错；
  - `console_log` 改为返回 `rquickjs::Result<()>`：开头在达到 `max_log_lines` 时直接 `return Ok(())`（不再对后续参数执行格式化/`json_stringify`）；`format_js_value` 返回 `Result<String>`，`json_stringify` 失败且中断/内存耗尽/`Error::Allocation`/pending 为 uncatchable 时向上传播，其余普通异常清理后回退 `"[unserializable]"`；
  - 四处宿主致命错误写入由 `state.borrow_mut().fatal = Some(error)` 改为 `fatal.get_or_insert(error)`，保留首个致命错误（超时 / KV 配额等）不被次生错误覆盖；
  - **OOM 精确判定补充说明**：实测 QuickJS 在内存耗尽且无法分配 `InternalError` 对象时抛出 `JS_NULL` 哨兵，异常栈展开后 `ctx.memory_usage()` 的 `malloc_size` 已回落到约 109 KB（限额 4 MiB），无法仅凭事后内存水位与脚本 `throw null;` 区分。因此新增 `crates/lizen-cloudfn/src/allocator.rs`（`TrackingAllocator`，通过 `Runtime::new_with_alloc` 接入，默认 `std` 特性即可用），在分配器内部执行逐调用字节硬上限并置位 `memory_exhausted`，使 `throw null/undefined` 绝不会被误判为 OOM，同时内存炸弹测试仍稳定返回 `CloudFnMemoryLimitExceeded`；
  - 新增回归测试 `test_exception_classification_regressions`：`throw null;` / `throw undefined;` / `throw new Error("connection interrupted");` → `CloudFnRuntimeError`；`{ get then() { while (true) {} } }`（`timeout_ms=50`）→ `CloudFnTimeout(50)`；`console.log({ toJSON() { while (true) {} } })`（`timeout_ms=50`）→ `CloudFnTimeout(50)`。

### 6.3 P2-3 乐观版本 CAS 与事务化

- `crates/lizen-storage/src/store/cloudfn.rs`
  - `update_cloud_function` 与 `rollback_cloud_function` 的 `Functions::update_many()` 均追加 `.filter(FunctionColumn::Version.eq(existing.version))`，`rows_affected != 1` 时返回 `DomainError::ConcurrentModification { entity: "cloud_function" }`；
  - `upsert_remote_var` 的查询与更新/插入收拢到同一数据库事务（`begin`/`&txn`/`commit`）中执行。

### 6.4 P2-4 `UpsertVarRequest` 脱敏 `Debug`

- `crates/lizen-server/src/admin_cloudfn.rs`
  - 移除 `#[derive(Debug)]`，手写 `std::fmt::Debug`，`value` 固定输出 `"[REDACTED]"`，其余字段保留。

### 6.5 P2-5 `release.yml` 手动触发防呆与 Docker 版本标签

- `.github/workflows/release.yml`
  - `inputs.release_tag.required: true`；
  - 新增 `validate-tag` 轻量 job（校验非空且匹配 `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`），`build-release` / `release` / `docker` 均通过 `needs` 前置依赖它；
  - `release` job 的 `tag_name` 固定为 `${{ inputs.release_tag }}`，不再回退 `github.ref_name`；
  - `docker` job 移除依赖 `github.ref` 的 `type=semver` 标签，新增 `Compute image tags` 步骤用 `tag_no_v="${RELEASE_TAG#v}"` 显式生成 `ghcr.io/<owner>/lizen:<semver>` 与 `:latest`；`docker/metadata-action@v5` 仅保留 `images` 与 `labels`；
- `deploy/verify-deploy.py`
  - 新增静态断言：`required: true`、`validate-tag:`、`RELEASE_TAG: ${{ inputs.release_tag }}`、tag 正则、`tag_no_v="${RELEASE_TAG#v}"`、显式版本镜像标签；并断言不存在 `type=semver` 与 `inputs.release_tag || github.ref_name`。

### 6.6 P2-6 活跃设备绑定纵深校验

- `crates/lizen-domain/src/services/session.rs`
  - `verify_active_session_context` 在权益校验后调用 `list_active_devices(workspace_id, app.id, entitlement.id)`，若结果不包含 `session.device_id` 返回 `DomainError::SessionRotationConflict`，与 `heartbeat` 的校验对齐，已解绑设备无法继续调用 `get_vars` / `eval_fn`。

### 6.7 新增/修改文件（相对 `d7903cd`）

- 新增：`crates/lizen-cloudfn/src/allocator.rs`
- 修改：`.github/workflows/release.yml`、`crates/lizen-cloudfn/src/engine.rs`、`crates/lizen-cloudfn/src/lib.rs`、`crates/lizen-cloudfn/src/sandbox.rs`、`crates/lizen-cloudfn/tests/cloudfn_security.rs`、`crates/lizen-domain/src/services/session.rs`、`crates/lizen-server/src/admin_cloudfn.rs`、`crates/lizen-storage/src/store/cloudfn.rs`、`deploy/verify-deploy.py`
- 未触碰 `web/**`、`lizen-proto`、`lizen-sdk-core`、`sdks/**`；`Cargo.toml` 与依赖未新增任何第三方 crate（`rquickjs` 仍仅默认 `std` 特性）。

## 7. Round 1 最新验收命令完整输出

> 汇总：8 条命令全部退出码 `0`；`cargo test --workspace` 为 **151 passed / 0 failed / 1 ignored**（唯一 ignored 为显式 `perf_probe_quickjs_single_execution_latency`，新增 2 个回归测试）；`verify-deploy` 由 51 项增至 **54 passed, 0 failed**；`sdks/verify_abi_parity.py` PASSED。

### 7.1 `git diff --name-only main`

退出码：`0`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
Cargo.lock
Cargo.toml
crates/lizen-cloudfn/Cargo.toml
crates/lizen-cloudfn/src/allocator.rs
crates/lizen-cloudfn/src/config.rs
crates/lizen-cloudfn/src/engine.rs
crates/lizen-cloudfn/src/lib.rs
crates/lizen-cloudfn/src/sandbox.rs
crates/lizen-cloudfn/tests/cloudfn_security.rs
crates/lizen-domain/src/cloudfn.rs
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-server/src/admin.rs
crates/lizen-server/src/admin_cloudfn.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/state.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/store/cloudfn.rs
crates/lizen-storage/src/store/maintenance.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/tests/t03_storage.rs
deploy/verify-deploy.py
docs/tasks/T11-report.md
```

### 7.2 `cargo +1.90.0 fmt --all -- --check`

退出码：`0`

```text
（无输出）
```

### 7.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

退出码：`0`

```text
    Checking lizen-cloudfn v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-cloudfn)
    Checking lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Checking lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.28s
```

### 7.4 `cargo tree -p lizen-proto ...` 边界守卫

退出码：`0`

```text
lizen-proto boundary OK
```

### 7.5 `cargo tree -p lizen-sdk-core ...` 边界守卫

退出码：`0`

```text
lizen-sdk-core boundary OK
```

### 7.6 `cargo +1.90.0 test --workspace`

退出码：`0`

```text
   Compiling lizen-cloudfn v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-cloudfn)
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
   Compiling lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 9.18s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-f316b6cb8ac3b815)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cloudfn_security.rs (target/debug/deps/cloudfn_security-baf26595de115e8c)

running 12 tests
test perf_probe_quickjs_single_execution_latency ... ignored, performance probe: run explicitly with --ignored --nocapture
test test_async_main_and_thenable_are_rejected ... ok
test test_cross_call_prototype_pollution_is_isolated ... ok
test test_infinite_recursion_returns_runtime_error_and_process_survives ... ok
test test_kv_operation_limit_value_size_dry_run_and_quota ... ok
test test_cpu_infinite_loop_is_killed_before_300ms ... ok
test test_zero_host_permissions_exposed ... ok
test test_memory_bomb_is_contained_and_process_survives ... ok
test test_exception_classification_regressions ... ok
test test_backpressure_rejects_excess_in_flight_immediately ... ok
test test_aborted_request_holds_slot_until_worker_finishes ... ok
test test_normal_execution_env_ctx_kv_logs_and_ttl ... ok

test result: ok. 11 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.15s

     Running unittests src/lib.rs (target/debug/deps/lizen_domain-8e4ad448f1ba0821)

running 9 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.57s

     Running unittests src/lib.rs (target/debug/deps/lizen_payments-0e81d4a6da7f916a)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_proto-a4ef4c5415d0538b)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/deps/protocol_tests-99f89ad4f67454fc)

running 20 tests
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-b5984afb827223aa)

running 23 tests
test config::tests::invalid_pin_formats_are_rejected ... ok
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-14427091522a424b)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.32s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-22beeaf88229d311)

running 22 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test extract::tests::task_local_network_context_is_scoped ... ok

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-2ce842ef50412aad)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-e1e105c1efb6b8ee)

running 15 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_t11_eval_fn_session_rate_limit_returns_rate_limited ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.90s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-942128f6edd07c09)

running 7 tests
test store::tests::normalizes_windows_drive_sqlite_urls_without_touching_query ... ok
test tests::links_against_domain ... ok
test store::tests::leaves_non_windows_and_non_sqlite_urls_unchanged ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test store::tests::normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options ... ok
test store::tests::normalized_windows_url_passes_sea_orm_url_parse_gate ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-3098e999a57141c8)

running 19 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_token_rotation_and_kick ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_v02_cloud_kv_ttl_quota_overwrite_and_ordering ... ok
test test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant ... ok
test test_workspace_isolation_enforced ... ok
test test_v02_cloud_functions_revision_history_rollback_and_isolation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.53s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2cb1bbab6b10c7ca)

running 15 tests
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.87s

   Doc-tests lizen_cloudfn

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_domain

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_payments

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_proto

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_sdk_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_server

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests lizen_storage

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 7.7 `python3 deploy/verify-deploy.py`

退出码：`0`

```text
[PASS] Dockerfile: required markers present
[PASS] Dockerfile: three stages in order (web-builder, rust-builder, runtime)
[PASS] Dockerfile: no root USER
[PASS] Dockerfile no hardcoded master key: pattern check passed
[PASS] .dockerignore: required markers present
[PASS] Compose base: required markers present
[PASS] Compose base no hardcoded master key: pattern check passed
[PASS] Compose PostgreSQL overlay: required markers present
[PASS] PostgreSQL overlay has no default password: pattern check passed
[PASS] Compose MySQL overlay: required markers present
[PASS] MySQL overlay has no default password: pattern check passed
[PASS] .env.example: required markers present
[PASS] .env.example: LIZEN_MASTER_KEY left blank
[PASS] .env.example: no default administrator password
[PASS] CI workflow: required markers present
[PASS] CI workflow docs paths-ignore: required markers present
[PASS] CI workflow: paths-ignore present for both push and pull_request
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
[PASS] Release workflow does not use QEMU emulation: pattern check passed
[PASS] Release workflow docker build is native linux/amd64 only: pattern check passed
[PASS] Release workflow never publishes bare DLL artifacts: pattern check passed
[PASS] Release workflow manual tag validation: required markers present
[PASS] Release workflow docker tags never rely on ref-based type=semver: pattern check passed
[PASS] Release workflow never falls back to github.ref_name for release tags: pattern check passed
[PASS] Release workflow is manual workflow_dispatch only: pattern check passed
[PASS] Release workflow does not auto-trigger on version tags: pattern check passed
[PASS] release.yml indentation uses spaces
[PASS] systemd unit: required markers present
[PASS] Nginx Baota template: required markers present
[PASS] Nginx template must overwrite X-Forwarded-For (never append client-supplied hops): pattern check passed
[PASS] install.sh: required markers present
[PASS] install.sh: password only via environment or hidden prompt
[PASS] install.sh: init invocation has no password flag
[PASS] install.sh: dry-run exits before host mutation
[PASS] install.sh: chown -R lizen:lizen + chmod 0750 run after init/doctor and before service start
[PASS] install.sh: systemd unit paths are rendered from --install-dir/--data-dir/--config-dir
[PASS] install.sh: unit template renderer escapes sed replacement metacharacters
[PASS] package-release.sh: required markers present
[PASS] package-release.sh: never deletes a hard-coded absolute path
[PASS] package-release.sh: init uses LIZEN_INIT_PASSWORD env only
[PASS] bash -n deploy/install.sh: exit 0
[PASS] bash -n deploy/package-release.sh: exit 0
[PASS] install.sh --dry-run: exit 0
[PASS] install.sh --dry-run output contains the planned safe steps
[PASS] deploy README non-interactive install: required markers present
[PASS] deploy/README.md: preserves password only through sudo --preserve-env
[PASS] secret scan: no hardcoded master key, admin password or weak defaults
[PASS] English README: required markers present
[PASS] Chinese README: required markers present
[PASS] English README EPL platform row: required markers present
[PASS] Chinese README EPL platform row: required markers present
[PASS] README.md: no hardcoded key or password
[PASS] README.zh-CN.md: no hardcoded key or password

verify-deploy: 54 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

### 7.8 `python3 sdks/verify_abi_parity.py`

退出码：`0`

```text
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
```


## 8. Round 2 修复摘要（Codex PR #2 复审收口）

基于 `a7e4917` 直接追加，严格保持在 T11 原 `Allowed Paths` 内，未改动 `web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`crates/lizen-payments/**`、`sdks/**` 或任何禁止路径。

### 8.1 [P1] `console_log` / 结果 / KV 序列化有界拷贝与 deadline 中止（`crates/lizen-cloudfn/src/sandbox.rs`）

- `console_log` 参数遍历逐次检查 `Instant::now() >= host.deadline`，超时立即置位 `host.interrupted` 并返回中断错误（映射为 `CloudFnTimeout`）；每轮先判断 `line.len() >= host.max_log_line_bytes` 即 `break`，空格仅在仍有剩余预算时追加，剩余预算 `remaining` 透传给 `format_js_value`，`remaining == 0` 立即终止，杜绝上万参数绕过超时或撑爆宿主机堆。
- `format_js_value` 对 `value.is_string()` 与 `ctx.json_stringify(...)` 返回的 `rquickjs::String` 不再调用无界 `to_string()` / `to_string_lossy()`；统一改为 `to_cstring()`（缓冲位于 QuickJS `TrackingAllocator` 配额内，超限按 `Allocation`/OOM 正常传播），仅截取最多 `remaining.saturating_add(3)` 字节前缀做 `from_utf8_lossy` 后再经 `truncate_utf8(..., remaining)` 写入宿主机 `String`，单参宿主机堆分配恒 ≤ 约 2 KiB。
- `execute_in_context` 的结果序列化抽为 `serialize_result`，与 `kv_set` 均先以 `to_cstring()` 在 QuickJS 堆上测量 `cstr.len()`，分别超过 `host.max_result_bytes` / `host.max_kv_value_bytes` 时直接拒绝，超限路径零宿主机 `String` 分配；未超限才转换并分配宿主字符串。
- 新增回归测试 `test_console_log_shared_large_string_args_are_bounded`（`crates/lizen-cloudfn/tests/cloudfn_security.rs`）：脚本 `const big = "a".repeat(1024 * 1024); const args = new Array(1000).fill(big); console.log(...args); return "ok";`，`memory_limit_mb = 8`、`timeout_ms = 500`、`max_log_line_bytes = 512`；断言返回 `"ok"`、`logs.len() == 1`、`logs[0].len() == 512` 且总耗时 `< 200ms`。

### 8.2 [P2] `set_cloud_kv` 锁定 `applications` 父行串行化 PG/MySQL 并发配额（`crates/lizen-storage/src/store/cloudfn.rs`）

- `set_cloud_kv` 开启事务 `txn` 后、清理过期与计数之前，按 `(app_id, workspace_id)` 查询 `applications` 父行；当 `txn.get_database_backend() != DbBackend::Sqlite` 时附加 `.lock_exclusive()`（`SELECT ... FOR UPDATE`），使同一应用的过期清理、计数与插入严格串行，父行不存在或不属于该 workspace 时返回 `DomainError::NotFound { entity: "application" }`。SQLite 保持单写事务语义不生成 `FOR UPDATE`。
- 在 `crates/lizen-storage/tests/t03_storage.rs` 的 `run_external_backend_contract` 新增并发 KV 配额压测：独立应用预置 1 条 key（`max_keys = 2`），以 `tokio::sync::Barrier` 同步 6 个并发任务写入 6 个不同新 key，断言严格只有 1 个成功、其余 5 个全部为 `DomainError::CloudKvQuotaExceeded { max_keys: 2 }`，且最终 `count_active_cloud_kv == 2`；由 CI 的 PostgreSQL 16 / MySQL 8.4 矩阵实测执行。

### 8.3 Round 2 修改文件（相对 `a7e4917`）

- `crates/lizen-cloudfn/src/sandbox.rs`
- `crates/lizen-cloudfn/tests/cloudfn_security.rs`
- `crates/lizen-storage/src/store/cloudfn.rs`
- `crates/lizen-storage/tests/t03_storage.rs`
- `docs/tasks/T11-report.md`

## 9. Round 2 最新验收命令完整输出

全部命令退出码均为 `0`，零错误、零警告。

### 9.1 `git diff --name-only main`

命令：`git diff --name-only main`

退出码：`0`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
Cargo.lock
Cargo.toml
crates/lizen-cloudfn/Cargo.toml
crates/lizen-cloudfn/src/allocator.rs
crates/lizen-cloudfn/src/config.rs
crates/lizen-cloudfn/src/engine.rs
crates/lizen-cloudfn/src/lib.rs
crates/lizen-cloudfn/src/sandbox.rs
crates/lizen-cloudfn/tests/cloudfn_security.rs
crates/lizen-domain/src/cloudfn.rs
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-server/src/admin.rs
crates/lizen-server/src/admin_cloudfn.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/state.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/store/cloudfn.rs
crates/lizen-storage/src/store/maintenance.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/tests/t03_storage.rs
deploy/verify-deploy.py
docs/tasks/T11-report.md
```

### 9.2 `cargo +1.90.0 fmt --all -- --check`

命令：`cargo +1.90.0 fmt --all -- --check`

退出码：`0`

```text
fmt check OK
```

### 9.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

命令：`cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

退出码：`0`

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.42s
clippy_exit=0
```

### 9.4 `cargo tree -p lizen-proto ...` 边界守卫

命令：`cargo tree -p lizen-proto -e normal --prefix none | grep -Eiq ... && exit 1 || echo "lizen-proto boundary OK"`

退出码：`0`

```text
lizen-proto boundary OK
```

### 9.5 `cargo tree -p lizen-sdk-core ...` 边界守卫

命令：`cargo tree -p lizen-sdk-core -e normal --prefix none | grep -Eiq ... && exit 1 || echo "lizen-sdk-core boundary OK"`

退出码：`0`

```text
lizen-sdk-core boundary OK
```

### 9.6 `cargo +1.90.0 test --workspace`

命令：`cargo +1.90.0 test --workspace`

退出码：`0`

```text
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-f316b6cb8ac3b815)
running 1 test
test tests::links_against_domain ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/cloudfn_security.rs (target/debug/deps/cloudfn_security-baf26595de115e8c)
running 13 tests
test perf_probe_quickjs_single_execution_latency ... ignored, performance probe: run explicitly with --ignored --nocapture
test test_cross_call_prototype_pollution_is_isolated ... ok
test test_async_main_and_thenable_are_rejected ... ok
test test_console_log_shared_large_string_args_are_bounded ... ok
test test_infinite_recursion_returns_runtime_error_and_process_survives ... ok
test test_kv_operation_limit_value_size_dry_run_and_quota ... ok
test test_cpu_infinite_loop_is_killed_before_300ms ... ok
test test_zero_host_permissions_exposed ... ok
test test_memory_bomb_is_contained_and_process_survives ... ok
test test_exception_classification_regressions ... ok
test test_backpressure_rejects_excess_in_flight_immediately ... ok
test test_aborted_request_holds_slot_until_worker_finishes ... ok
test test_normal_execution_env_ctx_kv_logs_and_ttl ... ok
test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.19s
     Running unittests src/lib.rs (target/debug/deps/lizen_domain-8e4ad448f1ba0821)
running 9 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.88s
     Running unittests src/lib.rs (target/debug/deps/lizen_payments-0e81d4a6da7f916a)
running 1 test
test tests::links_against_domain ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/lib.rs (target/debug/deps/lizen_proto-a4ef4c5415d0538b)
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/protocol_tests.rs (target/debug/deps/protocol_tests-99f89ad4f67454fc)
running 20 tests
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-b5984afb827223aa)
running 23 tests
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.27s
     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-14427091522a424b)
running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.25s
     Running unittests src/lib.rs (target/debug/deps/lizen_server-22beeaf88229d311)
running 22 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::task_local_network_context_is_scoped ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/main.rs (target/debug/deps/lizen-2ce842ef50412aad)
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-e1e105c1efb6b8ee)
running 15 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_t11_eval_fn_session_rate_limit_returns_rate_limited ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.82s
     Running unittests src/lib.rs (target/debug/deps/lizen_storage-942128f6edd07c09)
running 7 tests
test store::tests::normalizes_windows_drive_sqlite_urls_without_touching_query ... ok
test tests::links_against_domain ... ok
test store::tests::leaves_non_windows_and_non_sqlite_urls_unchanged ... ok
test store::tests::normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test store::tests::normalized_windows_url_passes_sea_orm_url_parse_gate ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
     Running tests/t03_storage.rs (target/debug/deps/t03_storage-3098e999a57141c8)
running 19 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently ... ok
test test_session_token_rotation_and_kick ... ok
test test_v02_cloud_functions_revision_history_rollback_and_isolation ... ok
test test_v02_cloud_kv_ttl_quota_overwrite_and_ordering ... ok
test test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant ... ok
test test_workspace_isolation_enforced ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.54s
     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2cb1bbab6b10c7ca)
running 15 tests
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.86s
   Doc-tests lizen_cloudfn
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_domain
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_payments
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_proto
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_sdk_core
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_server
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests lizen_storage
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test_exit=0
```

### 9.7 `python3 deploy/verify-deploy.py`

命令：`python3 deploy/verify-deploy.py`

退出码：`0`

```text
[PASS] README.md: no hardcoded key or password
[PASS] README.zh-CN.md: no hardcoded key or password

verify-deploy: 54 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
deploy_exit=0
```

### 9.8 `python3 sdks/verify_abi_parity.py`

命令：`python3 sdks/verify_abi_parity.py`

退出码：`0`

```text
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
abi_exit=0
```

