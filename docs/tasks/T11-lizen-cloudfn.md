# Task T11：`lizen-cloudfn` QuickJS 隔离云函数、加密远程变量、应用级 KV 与 CI/Release 降风控

- **目标分支**：`feat/t11-cloudfn`（基于最新 `main` 切出）
- **前置依赖**：`T01`–`T10` 均已验收合并入 `main`
- **里程碑定位**：本任务是 **Lizen `v0.2`（安全护城河与开放生态版）的首张核心任务单**，补齐软件授权领域最具差异化的纵深防破解能力——让开发者把核心算法、签名逻辑与敏感配置留在服务端 QuickJS 沙箱中执行，即使客户端被本地爆破跳过本地校验也无法脱机运行核心业务。同时顺带完成 `.github/workflows/{ci,release}.yml` 的防误封/降风控改造。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`（§3 单向依赖边界、§6.2 QuickJS 云函数隔离执行）
  - `docs/data-model.md`（§1 三库兼容规范、§3.5 `remote_vars` / `cloud_functions` / `cloud_kv`）
  - `docs/protocol.md`（§3 Envelope v1、§7 信封加密）
  - `crates/lizen-storage/src/migrations/m20261223_000001_create_v01_schema.rs`
  - `crates/lizen-storage/src/store/maintenance.rs`（`reencrypt_all_vault_fields`）
  - `crates/lizen-domain/src/services/session.rs` & `wire_gateway.rs`

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`、`Cargo.lock`（**仅允许新增 `rquickjs = "0.15.0"`**，严禁引入其他非必要第三方 Crate！）
- `crates/lizen-domain/src/lib.rs`
- `crates/lizen-domain/src/error.rs`
- `crates/lizen-domain/src/models.rs`
- `crates/lizen-domain/src/cloudfn.rs`（新增）
- `crates/lizen-domain/src/ports.rs`
- `crates/lizen-domain/src/services/mod.rs`
- `crates/lizen-domain/src/services/cloudfn.rs`（新增，可选）
- `crates/lizen-domain/src/services/session.rs`
- `crates/lizen-domain/src/services/wire_gateway.rs`
- `crates/lizen-cloudfn/Cargo.toml`
- `crates/lizen-cloudfn/src/**`
- `crates/lizen-cloudfn/tests/**`
- `crates/lizen-storage/src/entities.rs`
- `crates/lizen-storage/src/migrations/mod.rs`
- `crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs`（新增）
- `crates/lizen-storage/src/store/mod.rs`
- `crates/lizen-storage/src/store/cloudfn.rs`（新增）
- `crates/lizen-storage/src/store/maintenance.rs`
- `crates/lizen-storage/tests/t03_storage.rs`
- `crates/lizen-storage/tests/t04_domain_services.rs`
- `crates/lizen-server/src/lib.rs`
- `crates/lizen-server/src/error.rs`
- `crates/lizen-server/src/state.rs`
- `crates/lizen-server/src/admin.rs`
- `crates/lizen-server/src/admin_cloudfn.rs`（新增，推荐拆分以保持 `admin.rs` 精简）
- `crates/lizen-server/tests/t05_server_e2e.rs`
- `crates/lizen-server/tests/t11_cloudfn_e2e.rs`（新增，推荐独立 E2E 测试文件）
- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `deploy/verify-deploy.py`
- `docs/tasks/T11-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端代码！`T11` 验收合并后再由总架构师安排 `T11b` UI 接入）**
- **`crates/lizen-proto/**`**（必须保持零 IO、零 async）
- **`crates/lizen-sdk-core/**`**（必须保持零 `tokio`、零 `openssl`、零 `rquickjs`）
- **`crates/lizen-payments/**`**
- **`sdks/**`**
- `AGENTS.md`、`SECURITY.md`、`clippy.toml`、`README.md`、`README.zh-CN.md`、`docs/protocol.md`、`docs/architecture.md`、`docs/data-model.md`、`docs/features.md`、`docs/features.zh-CN.md`

---

## 2. 本机工具链与核心工程红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

1. **依赖边界铁律**：
   - `lizen-domain` 绝不依赖 `lizen-cloudfn`、`rquickjs`、`sea-orm` 或 `axum`；通过 dyn-safe `CloudFnPort` Trait 解耦；
   - `lizen-cloudfn` 仅依赖 `lizen-domain` + `rquickjs` + 基础序列化/并发库，绝不引入 `sea-orm`、`axum`、`reqwest`；
   - `lizen-proto` 与 `lizen-sdk-core` 的 `cargo tree` 依赖边界守卫必须保持 100% 通过。
2. **`rquickjs` 编译与内存硬限红线（极其关键！）**：
   - 工作区 `Cargo.toml` 添加：`rquickjs = "0.15.0"`（**仅使用默认特性 `std`**）；
   - **绝对禁止启用 `rquickjs` 的 `rust-alloc` 特性**！启用 `rust-alloc` 会令 `Runtime::set_memory_limit(...)` 失效变为 no-op；使用默认 libc 分配器才能实现真正的字节级内存硬上限；
   - **绝对禁止启用 `bindgen` 特性**！`rquickjs-sys 0.15.0` 已为 `x86_64/aarch64` 的 Linux / macOS / Windows MSVC 内置预编译绑定，启用 `bindgen` 会破坏 CI 与 Docker 构建；
   - 严守工作区 `unsafe_code = "deny"`、`unwrap_used = "deny"`、`cargo +1.90.0 fmt --all -- --check`、`cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`。
3. **跨三库兼容铁律**：
   - v0.2 迁移脚本必须与 v0.1 保持完全一致的跨库风格（`CHAR(36)` 主键/外键、`BIGINT` UTC 毫秒时间戳、无 MySQL 不支持的 `CREATE INDEX IF NOT EXISTS`、无 PG 专属 `JSONB`/`RETURNING`），并在 `t03_storage.rs` 的外部 PG 16 / MySQL 8.4 契约函数中覆盖全部新表！

---

## 3. 交付物详细规格

### 3.1 v0.2 数据库迁移与静态密钥轮换联动（`lizen-storage`）

新增 `crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs`，注册到 `Migrator::migrations()`，建 4 张表（所有索引按 v0.1 的 `index_exists` catalog 守卫创建，确保 SQLite / PostgreSQL / MySQL 幂等兼容）：

1. **`remote_vars`**：
   - `id` PK `CHAR(36)`、`workspace_id` `CHAR(36)` NOT NULL、`app_id` `CHAR(36)` NOT NULL（FK → `applications(id)` `ON DELETE CASCADE`）
   - `var_key` `VARCHAR(128)` NOT NULL
   - `is_secret` `BOOLEAN` NOT NULL DEFAULT `false`
   - `value_plain_or_enc` `TEXT` NOT NULL（当 `is_secret == true` 时，**强制**以 `VaultContext::new("remote_vars", &id_str, "value_plain_or_enc")` 经 `vault_seal` 加密落盘；当 `is_secret == false` 时存明文）
   - `require_auth` `BOOLEAN` NOT NULL DEFAULT `true`
   - `server_only` `BOOLEAN` NOT NULL DEFAULT `false`（`true` 表示仅服务端 QuickJS `lizen.env` 可读取，客户端 `get_vars` 永不下发！）
   - `description` `VARCHAR(256)` NULL
   - `created_at_ms` `BIGINT` NOT NULL、`updated_at_ms` `BIGINT` NOT NULL
   - 唯一索引 `idx_remote_vars_app_key(app_id, var_key)`；普通索引 `idx_remote_vars_workspace_app(workspace_id, app_id)`。
2. **`cloud_functions`**：
   - `id` PK `CHAR(36)`、`workspace_id` `CHAR(36)` NOT NULL、`app_id` `CHAR(36)` NOT NULL（FK → `applications(id)` `ON DELETE CASCADE`）
   - `name` `VARCHAR(64)` NOT NULL
   - `description` `VARCHAR(256)` NULL
   - `code_js` `TEXT` NOT NULL
   - `memory_limit_mb` `INTEGER` NOT NULL DEFAULT `8`
   - `timeout_ms` `INTEGER` NOT NULL DEFAULT `100`
   - `enabled` `BOOLEAN` NOT NULL DEFAULT `true`
   - `version` `INTEGER` NOT NULL DEFAULT `1`
   - `created_at_ms` `BIGINT` NOT NULL、`updated_at_ms` `BIGINT` NOT NULL
   - 唯一索引 `idx_cloud_functions_app_name(app_id, name)`；普通索引 `idx_cloud_functions_workspace_app(workspace_id, app_id)`。
3. **`cloud_function_revisions`**（版本历史，支持无损回滚）：
   - `id` PK `CHAR(36)`、`workspace_id` `CHAR(36)` NOT NULL、`app_id` `CHAR(36)` NOT NULL
   - `function_id` `CHAR(36)` NOT NULL（FK → `cloud_functions(id)` `ON DELETE CASCADE`）
   - `version` `INTEGER` NOT NULL
   - `code_js` `TEXT` NOT NULL
   - `memory_limit_mb` `INTEGER` NOT NULL
   - `timeout_ms` `INTEGER` NOT NULL
   - `created_by_admin_id` `CHAR(36)` NULL
   - `created_at_ms` `BIGINT` NOT NULL
   - 唯一索引 `idx_cloud_fn_revisions_fn_ver(function_id, version)`；普通索引 `idx_cloud_fn_revisions_workspace_app(workspace_id, app_id)`。
4. **`cloud_kv`**：
   - `workspace_id` `CHAR(36)` NOT NULL、`app_id` `CHAR(36)` NOT NULL（FK → `applications(id)` `ON DELETE CASCADE`）
   - `kv_key` `VARCHAR(128)` NOT NULL
   - `kv_value_json` `TEXT` NOT NULL
   - `expires_at_ms` `BIGINT` NULL
   - `updated_at_ms` `BIGINT` NOT NULL
   - 复合主键 `(app_id, kv_key)`；普通索引 `idx_cloud_kv_workspace_app(workspace_id, app_id)`、`idx_cloud_kv_app_expires(app_id, expires_at_ms)`。

**静态密钥轮换联动（`crates/lizen-storage/src/store/maintenance.rs`）**：
- `reencrypt_all_vault_fields` 必须在同一事务中扫描所有 `remote_vars WHERE is_secret = true` 的行：
  - 使用 `inspect_key_id` 跳过已是 `active_key_id` 的密文（幂等）；
  - 使用 `VaultContext::new("remote_vars", &row.id, "value_plain_or_enc")` 执行 `vault_reencrypt` 并带 CAS 条件 `WHERE id = ? AND value_plain_or_enc = ?` 更新；
  - `ReencryptReport` 新增 `#[serde(default)] pub remote_vars_scanned: u64` 与 `#[serde(default)] pub remote_vars_reencrypted: u64`；
  - 现有 `keygen --reencrypt` E2E 测试中必须补验：加密远程变量在 `k1 → k2` 轮换后只保留 `k2` 仍可正常解密读取！

---

### 3.2 领域契约、端口与会话校验复用（`lizen-domain`）

1. **新增领域模型**（推荐新建 `crates/lizen-domain/src/cloudfn.rs` 并在 `lib.rs` re-export）：
   - `RemoteVar`（`Debug` 实现必须脱敏 `value` 当 `is_secret == true`！）、`UpsertRemoteVar`（安全不变量：`is_secret == true` 时若 `require_auth == false` 直接返回 `DomainError::InvalidInput`！）
   - `CloudFunction`、`CreateCloudFunction`、`UpdateCloudFunction`、`CloudFunctionRevision`
   - `CloudKvEntry`
   - `CloudFnAuthContext`（`workspace_id`、`app_id`、`subject_id`、`subject_type`、`username`、`entitlement_id`、`plan_code`、`entitlement_kind`、`expires_at_ms`、`remaining_uses`、`device_id`、`session_id`、`client_ip`、`client_version`、`server_ts_ms`、`is_admin_test`）
   - `CloudFnExecRequest`（`workspace_id`、`app_id`、`function_name`、`code_js`、`memory_limit_mb`、`timeout_ms`、`args: serde_json::Value`、`env: BTreeMap<String, String>`、`ctx: CloudFnAuthContext`、`dry_run_kv: bool`）
   - `CloudFnExecOutput`（`result: serde_json::Value`、`logs: Vec<String>`、`duration_ms: u64`、`kv_ops: u32`）
2. **新增 `CloudFnRepo` Trait（`ports.rs`，全部查询强制带 `workspace_id` 与 `app_id` 租户隔离！）**：
   - Remote vars：`upsert_remote_var`、`list_remote_vars`（返回解密后的 `RemoteVar` 列表，调用方按角色脱敏）、`get_remote_var`、`delete_remote_var`
   - Cloud functions：`create_cloud_function`（事务内同时写 `v1` 到 `cloud_function_revisions`）、`get_cloud_function`、`find_cloud_function_by_name`、`list_cloud_functions`、`update_cloud_function`（代码或限额变化时事务内递增 `version` 并追加新 revision）、`delete_cloud_function`、`list_cloud_function_revisions`、`rollback_cloud_function`（事务内恢复目标版本代码/限额并生成递增的新 `version` 与 revision，保留完整不可篡改历史！）
   - Cloud KV：`get_cloud_kv`（惰性忽略过期条目，即 `expires_at_ms <= now_ms` 视作 `None`）、`set_cloud_kv`（先清理该 app 已过期条目再校验配额 `max_keys`，已存在的 key 覆盖不额外占用新槽位；超额返回 `DomainError::CloudKvQuotaExceeded`）、`delete_cloud_kv`、`list_cloud_kv`（过滤掉已过期条目并按 `kv_key` 升序分页）、`count_active_cloud_kv`
3. **新增 `CloudFnPort` Trait（`ports.rs` / `cloudfn.rs`）**：
   ```rust
   #[async_trait]
   pub trait CloudFnPort: Send + Sync {
       async fn execute(&self, request: CloudFnExecRequest) -> DomainResult<CloudFnExecOutput>;
   }
   ```
4. **新增 `DomainError` 变体与稳定错误码（`error.rs`、`wire_gateway.rs`、`lizen-server/src/error.rs`）**：
   - `CloudFnDisabled` → `"CLOUDFN_DISABLED"`（HTTP `403`）
   - `CloudFnTimeout { timeout_ms: u32 }` → `"CLOUDFN_TIMEOUT"`（HTTP `408`）
   - `CloudFnMemoryLimitExceeded` → `"CLOUDFN_MEMORY_LIMIT"`（HTTP `422`）
   - `CloudFnRuntimeError(String)` → `"CLOUDFN_RUNTIME_ERROR"`（HTTP `422`）
   - `CloudFnPoolBusy` → `"CLOUDFN_POOL_BUSY"`（HTTP `503`）
   - `CloudKvQuotaExceeded { max_keys: u64 }` → `"CLOUD_KV_QUOTA_EXCEEDED"`（HTTP `403`）
5. **共享会话鉴权抽取（`crates/lizen-domain/src/services/session.rs`）**：
   - 抽取公开方法 `SessionService::verify_active_session_context(&self, workspace_id, app_id, session_id, session_token, client_ip, now_ms) -> DomainResult<VerifiedSessionContext>`（校验 IP 黑名单、应用 Active、会话 Online 且未过期、常量时间 `token_hash` 匹配、权益 Active 且未过期且次卡 `remaining_uses > 0`、主体 Active），供 `WireGateway` 的 `get_vars` 与 `eval_fn` 共同复用（杜绝重复鉴权逻辑）。

---

### 3.3 `lizen-cloudfn` QuickJS 隔离沙箱引擎

在 `crates/lizen-cloudfn/src/` 实现 `QuickJsCloudFnEngine`（实现 `CloudFnPort`）：

1. **有界独立同步线程池（绝不阻塞 Tokio 异步工作线程！）**：
   - 配置 `CloudFnEngineConfig`：
     - `worker_threads`（默认 `available_parallelism().clamp(2, 4)`）
     - `max_in_flight`（默认 `64`，使用 `tokio::sync::Semaphore::try_acquire_owned()` 实现 O(1) 背压；队列满立即返回 `DomainError::CloudFnPoolBusy`，绝不无限堆积内存！）
     - `max_stack_bytes = 256 * 1024`
     - `max_result_bytes = 64 * 1024`
     - `max_log_lines = 32`、`max_log_line_bytes = 512`
     - `max_kv_ops_per_call = 20`
     - `max_kv_keys_per_app = 500`、`max_kv_value_bytes = 16 * 1024`
   - 启动 `worker_threads` 个命名 OS 线程（`lizen-qjs-{i}`），在每次 `async fn execute(...)` 调用时捕获当前 `tokio::runtime::Handle::current()` 随任务传递给工作线程（避免 `AppState::new` 在非 Tokio 上下文构造时 panic），供同步宿主回调桥接 `CloudFnRepo`（并在 `Drop` 时优雅关闭通道回收线程）。
   - **每次调用新建干净 `rquickjs::Runtime` + `rquickjs::Context`**：彻底杜绝跨应用/跨请求的原型链污染（`Object.prototype`）与全局状态残留！
2. **三道不可绕过的资源硬限制**：
   - **内存硬上限**：`runtime.set_memory_limit(usize::from(memory_limit_mb.clamp(1, 32)) * 1024 * 1024)`；若捕获到内存耗尽（QuickJS `OutOfMemory` / `"out of memory"`），统一映射为 `DomainError::CloudFnMemoryLimitExceeded`；
   - **栈深硬上限**：`runtime.set_max_stack_size(config.max_stack_bytes)`；无限递归安全返回 `DomainError::CloudFnRuntimeError` 而不崩溃；
   - **CPU 超时硬强杀**：记录 `deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(10, 2_000))`，通过 `runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)))` 强行中断死循环，映射为 `DomainError::CloudFnTimeout { timeout_ms }`；同时所有宿主 `lizen.kv.*` 的 `handle.block_on(...)` 调用都套 `tokio::time::timeout(remaining_duration, ...)`，确保慢 IO 同样受总超时硬约束！
3. **零宿主机权限暴露**：
   - 仅使用纯 ECMAScript 內建对象，严禁挂载任何文件、进程、OS、模块加载器或网络对象（单测硬断言：`require`、`process`、`fetch`、`os`、`std`、`importScripts` 均为 `undefined`）。
4. **受控宿主对象（`lizen` 与 `console.log`）**：
   - 全局注入冻结（`Object.freeze`）的 `lizen` 对象：
     - `lizen.env`：当前应用全部远程变量的只读冻结对象 `{ [key]: string }`；
     - `lizen.ctx`：当前 `CloudFnAuthContext` 的只读冻结对象；
     - `lizen.kv`：
       - `get(key: string)` → 解析 JSON 返回 JS 值（不存在或已过期返回 `null`）；
       - `set(key: string, value: any, ttlSec?: number)` → 校验 key 规则（1..=128 字符、无控制字符）、校验 `JSON.stringify(value)` ≤ `16 KiB`、`ttlSec` 可选正整数（`1..=31_536_000`）、校验单次调用 KV 操作计数 ≤ `20`、调用 `repo.set_cloud_kv`（或在 `dry_run_kv == true` 时仅写入本次调用的临时内存 Overlay，**绝不污染真实数据库**！）；
       - `del(key: string)` → 返回 `boolean`（同样计入 KV 操作配额与 `dry_run_kv` Overlay 隔离）。
   - 全局注入 `console.log(...args)`：将参数安全转为字符串，裁剪至 `max_log_line_bytes`，最多收集 `max_log_lines` 行写入 `output.logs`。
5. **脚本执行入口与返回值规范**：
   - 用户代码定义 `function main(args) { ... }`；
   - 沙箱加载用户脚本后，检验 `typeof main === "function"`（否则报 `CloudFnRuntimeError("cloud function must define function main(args)")`），再以传入的 `args` JSON 调用 `main(args)`，将返回值经 `JSON.stringify` 序列化并校验长度 ≤ `64 KiB` 后解析为 `serde_json::Value`（`undefined` 统一转为 `Value::Null`）；
   - 若返回 Promise（`async function main`）或不支持的异步操作：明确拒绝或仅同步执行（在 v0.2 先明确要求同步 `function main(args)`，若检测到返回 thenable/Promise 给出清晰报错 `"async main() is not supported; return a synchronous JSON value"`，避免半吊子事件循环挂死）。

---

### 3.4 Wire Protocol v1 新增 2 个加密指令（`wire_gateway.rs`）

在 `WireGateway` 注入可选的 `cloud_repo: Option<Arc<dyn CloudFnRepo>>` 与 `cloudfn: Option<Arc<dyn CloudFnPort>>`（默认未启用时返回清晰的 `InvalidInput`，`lizen-server` 的 `AppState::new` 默认全部装配启用）：

1. **`op = "get_vars"`**：
   - 请求载荷：`{ "session_id"?: Uuid, "session_token"?: String, "keys"?: Vec<String> }`（`keys` 最多 64 项）；
   - IP 黑名单前置拦截；
   - 鉴权语义（严禁静默降级！）：
     - 若 `session_id` 与 `session_token` **均未提供**：仅返回 `require_auth == false && server_only == false` 的公开远程变量，`authenticated: false`；
     - 若只提供了其中之一：直接返回 `InvalidInput`；
     - 若两者均提供：调用 `SessionService::verify_active_session_context(...)` 严格鉴权，通过后返回全部 `server_only == false` 的变量（含 `require_auth == true` 与 `is_secret == true` 的客户端可读加密变量），`authenticated: true`；鉴权失败直接返回对应错误码！
   - 响应载荷：`{ "vars": { "<k>": "<v>", ... }, "authenticated": bool }`。
2. **`op = "eval_fn"`**：
   - 请求载荷：`{ "session_id": Uuid, "session_token": String, "name": String, "args"?: Value, "client_version"?: String }`；
   - **强制活跃会话鉴权**（调用 `verify_active_session_context`）；
   - **防 CPU 滥用双限流**：
     - `cloudfn:session:{app_id}:{session_id}`：`60 / 60s`；
     - `cloudfn:ip:{app_id}:{client_ip}`：`120 / 60s`；
   - 按 `(workspace_id, app_id, name)` 读取云函数：不存在返 `NOT_FOUND`，`!enabled` 返 `CLOUDFN_DISABLED`；
   - 加载应用全部远程变量（含 `server_only == true` 的服务端机密变量，供 `lizen.env` 使用！），构造 `CloudFnAuthContext`（`is_admin_test: false`），以 `dry_run_kv: false` 调用 `CloudFnPort::execute`；
   - 响应载荷：`{ "result": <Value>, "duration_ms": <u64> }`（**绝不向终端客户端返回 `logs` 或 `env` 详情**！）。

---

### 3.5 Admin REST API（`crates/lizen-server/src/admin.rs` & `state.rs`）

全部受强制 2FA `AdminContext` + `workspace_id` 隔离 + 审计日志保护：

| 方法与路径 | 说明与安全红线 |
|---|---|
| `GET /api/v1/admin/apps/{app_id}/vars` | 列出应用远程变量；**`is_secret == true` 时 `value` 必须返回 `null` 且附加 `"has_value": true`**，绝不明文吐出密钥！ |
| `PUT /api/v1/admin/apps/{app_id}/vars/{var_key}` | 创建/更新变量（校验 `var_key` `^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`、`value` ≤ `16 KiB`、`is_secret == true` 时拒绝 `require_auth == false`；审计 `remote_var.upserted` **严禁把 `value` 写入 `detail_json`**） |
| `DELETE /api/v1/admin/apps/{app_id}/vars/{var_key}` | 删除变量（审计 `remote_var.deleted`） |
| `GET /api/v1/admin/apps/{app_id}/functions` | 列出应用云函数元数据（含 `id`/`name`/`description`/`memory_limit_mb`/`timeout_ms`/`enabled`/`version`/`updated_at_ms`） |
| `POST /api/v1/admin/apps/{app_id}/functions` | 新建云函数（校验 `name` `^[A-Za-z][A-Za-z0-9_-]{0,63}$`、`code_js` 1..=65536 字节、`memory_limit_mb` `1..=32`、`timeout_ms` `10..=2000`；审计 `cloud_function.created`） |
| `GET /api/v1/admin/apps/{app_id}/functions/{function_id}` | 读取单个云函数详情（含 `code_js`） |
| `PATCH /api/v1/admin/apps/{app_id}/functions/{function_id}` | 部分更新代码/描述/限额/开关（代码或限额变化时自动递增 `version` 并归档历史；审计 `cloud_function.updated`） |
| `DELETE /api/v1/admin/apps/{app_id}/functions/{function_id}` | 删除云函数及级联历史（审计 `cloud_function.deleted`） |
| `GET /api/v1/admin/apps/{app_id}/functions/{function_id}/revisions` | 按版本号倒序列出历史版本（含 `version`/`code_js`/`memory_limit_mb`/`timeout_ms`/`created_at_ms`） |
| `POST /api/v1/admin/apps/{app_id}/functions/{function_id}/rollback` | 请求 `{ "version": i32 }`，回滚并生成新递增版本（审计 `cloud_function.rolled_back`） |
| `POST /api/v1/admin/apps/{app_id}/functions/{function_id}/test` | 管理员在线试运行：`{ "args"?: Value, "code_override"?: String, "dry_run_kv"?: bool (默认 true) }`，使用真实 QuickJS 沙箱与当前应用 `lizen.env`，`is_admin_test: true`，返回 `{ "result", "logs", "duration_ms", "kv_ops" }`（审计 `cloud_function.tested`） |
| `GET /api/v1/admin/apps/{app_id}/kv` | 列出当前未过期 KV 及配额 `{ "entries": [...], "count": u64, "max_keys": 500 }` |
| `DELETE /api/v1/admin/apps/{app_id}/kv/{kv_key}` | 删除单条 KV（审计 `cloud_kv.deleted`） |

---

### 3.6 CI / Release 降风控与防误封改造

1. **`.github/workflows/ci.yml`**：
   - 在 `on.push` 与 `on.pull_request` 下添加：
     ```yaml
     paths-ignore:
       - "docs/**"
       - "**/*.md"
     ```
     避免纯文档/任务书提交重复拉起 8 路跨平台编译任务。
2. **`.github/workflows/release.yml`**：
   - 触发方式改为手动触发 `workflow_dispatch`（带可选输入 `release_tag`，不再自动监听 `push: tags` 防止误触与高频删改 tag 风控）；
   - 将 32 位易语言 `lizen_sdk_core-i686-pc-windows-msvc.dll` 打包进 `lizen-sdk-epl-i686-pc-windows-msvc.zip`（或 `.tar.gz`），**不再直接裸传 `artifacts/**/*.dll`**；
   - Docker 推送任务移除 QEMU 跨架构模拟编译（移除 `docker/setup-qemu-action`，改为仅原生编译 `platforms: linux/amd64`，大幅缩短构建时间从 ~40 分钟降至 ~2 分钟，彻底规避长时间高 CPU 算力误报风险）。
3. **`deploy/verify-deploy.py`**：
   - 同步更新 `ci.yml`（断言 `paths-ignore`）与 `release.yml`（断言 `workflow_dispatch`、`platforms: linux/amd64`、禁止裸传 `artifacts/**/*.dll`、不再要求 `docker/setup-qemu-action`）静态校验规则，确保 `python3 deploy/verify-deploy.py` 100% 通过。

---

## 4. 必须补齐的自动化安全与功能测试

1. **`crates/lizen-cloudfn` 沙箱安全与隔离测试**：
   - **正常执行**：`lizen.env`、`lizen.ctx`、`lizen.kv`（`get`/`set`/`del`/TTL 过期）+ `console.log` 捕获与条数/长度截断；
   - **CPU 死循环强杀**：`function main() { while (true) {} }`（`timeout_ms = 50`）→ 必须稳定返回 `DomainError::CloudFnTimeout` 且实际耗时 < 300 ms；
   - **内存炸弹拦截**：`function main() { const a = []; while (true) a.push("x".repeat(65536)); }`（`memory_limit_mb = 4`）→ 必须返回 `DomainError::CloudFnMemoryLimitExceeded` 且进程存活无崩溃；
   - **无限递归防栈溢出**：`function main() { return main(); }` → 返回 `DomainError::CloudFnRuntimeError` 且进程存活；
   - **零宿主机权限断言**：`typeof require`, `typeof process`, `typeof fetch`, `typeof os`, `typeof std`, `typeof importScripts` 全部为 `"undefined"`；
   - **跨调用原型链隔离**：第 1 次执行 `Object.prototype.hacked = "yes"`，第 2 次执行验证 `({}).hacked === undefined`；
   - **KV 配额与单次调用操作数上限**：单次 > 20 次 KV 操作被拦截；value > 16 KiB 被拦截；`dry_run_kv = true` 写入不落库；
   - **背压饱和**：占满 `max_in_flight` 槽位后超额并发请求立即返回 `DomainError::CloudFnPoolBusy`；
   - **拒绝 `async function main`**：返回清晰的 `CloudFnRuntimeError`。
2. **`crates/lizen-storage/tests/t03_storage.rs`（含三库外部契约 `run_external_backend_contract`）**：
   - `remote_vars` 加密落盘验证（直接查 SQL 确认 `is_secret=true` 密文以 `v1:` 开头且不含明文）、跨租户隔离、`is_secret=true && require_auth=false` 拒绝；
   - `cloud_functions` + `cloud_function_revisions` 创建/更新版本递增/无损回滚；
   - `cloud_kv` 写入/读取/覆盖/TTL 过期清理/配额超限；
   - `reencrypt_all_vault_fields` 对 `remote_vars` 密钥轮换 `k1 → k2` 幂等验证！
3. **`crates/lizen-server/tests/t05_server_e2e.rs` 全链路 E2E**：
   - Admin CRUD 全链路：创建公开变量、加密客户端变量、`server_only` 机密变量（验证 `GET /vars` 对 secret 返回 `value: null, has_value: true` 且审计日志无明文值）；创建/更新/查看历史/回滚云函数；调用 `/test` 验证 `dry_run_kv=true` 不改生产 KV 且返回 `logs`；
   - Wire v1 `get_vars`：
     - 未携带会话仅收到公开变量（收不到 `require_auth=true` 与 `server_only=true`）；
     - 携带合法活跃会话收到公开 + `require_auth=true` 加密变量，但**绝收不到 `server_only=true`**；
     - 携带被踢/过期/假会话 token 被拒绝（绝不静默降级为公开变量）；
   - Wire v1 `eval_fn`：
     - 携带合法活跃会话调用云函数：函数内成功读取 `lizen.env` 中的 `server_only` 机密变量、读取 `lizen.ctx.plan_code` / `username`、读写 `lizen.kv` 持久化计数，并返回计算结果（且响应不含 `logs`）；
     - 未鉴权或被踢会话调用 `eval_fn` 失败；禁用函数返回 `CLOUDFN_DISABLED`；
   - `lizen keygen --reencrypt` CLI 测试补充 1 条加密 `remote_vars` 轮换验证。

---

## 5. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo +1.90.0 fmt --all -- --check
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo tree -p lizen-proto -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|sqlx|reqwest|hyper|axum|sea-orm|rustls|rquickjs)([[:space:]]|$)' && exit 1 || echo "lizen-proto boundary OK"
cargo tree -p lizen-sdk-core -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|rquickjs)([[:space:]]|$)' && exit 1 || echo "lizen-sdk-core boundary OK"
cargo +1.90.0 test --workspace
python3 deploy/verify-deploy.py
python3 sdks/verify_abi_parity.py
```

完成后将改动清单、沙箱安全边界与性能说明（含单二进制体积变化与单次 QuickJS 执行耗时实测）、三库兼容说明以及上述全部命令的完整输出写入 `docs/tasks/T11-report.md`，提交至分支 `feat/t11-cloudfn` 后汇报完成。
