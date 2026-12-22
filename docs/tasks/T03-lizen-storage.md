# Task T03：`lizen-domain` 端口契约与 `lizen-storage`（三库数据层 + 内存 StateStore）

- **目标分支**：`feat/t03-storage`（基于 `main` 切出）
- **前置依赖**：`T01`（Workspace）、`T02`（`lizen-proto` 已验收通过）
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`
  - `docs/data-model.md`
  - `docs/protocol.md`
  - `SECURITY.md`
  - `crates/lizen-proto/src/lib.rs`（务必直接复用其中导出的枚举与密码学函数）

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`（仅允许在 `[workspace.dependencies]` 增加本任务必需依赖）
- `Cargo.lock`
- `crates/lizen-domain/**`
- `crates/lizen-storage/**`
- `docs/tasks/T03-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- `web/**`（**严禁修改任何 UI 文件**）
- `crates/lizen-proto/**`（已审计通过，且必须维持严格零 IO / 零 async 运行时依赖）
- `crates/lizen-server/**`、`crates/lizen-sdk-core/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`
- `docs/protocol.md`、`docs/architecture.md`、`SECURITY.md`、`AGENTS.md`、`clippy.toml`

---

## 2. 本机 Rust 工具链提醒

执行所有 Cargo 命令前务必导出 PATH：
```bash
export PATH="$HOME/.cargo/bin:$PATH"
```
- 默认编译测试工具链：`rustc 1.100.1`（MSRV 设定为 `1.90`）。
- 格式化与 Clippy 工具链在 `+1.90.0` 下，必须同时通过：
  - `cargo test --workspace`
  - `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.90.0 fmt --all -- --check`
- 工作区全局开启 `unsafe_code = "deny"`、`unwrap_used = "deny"`、`clippy::pedantic`、`missing_debug_implementations = "warn"`、`unreachable_pub = "warn"`；生产代码零 `unwrap()` / `expect()` / `panic!()`。

---

## 3. 允许新增的 Workspace 依赖

在根 `Cargo.toml` 的 `[workspace.dependencies]` 按需声明以下依赖（仅被 `lizen-domain` 或 `lizen-storage` 引用，**绝不引入 `lizen-proto`**）：

- `async-trait`（用于 `lizen-domain` 异步 Repository / StateStore Trait，保持 dyn-safe 与清晰签名）
- `tokio`（`features = ["sync", "time", "macros", "rt-multi-thread"]`，注意 `lizen-domain` 尽量仅用最小 feature 或仅 `sync`）
- `sea-orm`（`features = ["sqlx-sqlite", "sqlx-postgres", "sqlx-mysql", "runtime-tokio-rustls", "macros", "with-uuid", "with-json"]`；注意确保 SQLite 支持零系统库内嵌构建）
- `sea-orm-migration`（`features = ["sqlx-sqlite", "sqlx-postgres", "sqlx-mysql", "runtime-tokio-rustls"]`）
- `moka`（`features = ["future"]`，用于带精确 TTL 的 Nonce 防重放与限流状态）
- `dashmap`（用于高并发在线会话索引）
- `tracing`（结构化日志埋点）

> 若 `sea-orm` 与当前 `uuid 1.29` / `rust-version = "1.90"` 存在版本适配细节，请选用稳定兼容版本并确保 `cargo check --workspace` 与 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings` 全绿。

---

## 4. `crates/lizen-domain` 实现规格（纯领域模型与端口 Trait）

> **边界说明**：`T03` 在 `lizen-domain` 中只落地**领域值对象、枚举、错误类型与存储/状态层端口 Trait**；完整业务编排服务（注册、登录、心跳机、换绑规则计算等）留给 `T04`。

### 4.1 枚举对齐（强制 100% 复用 `lizen-proto`）
- 直接 `pub use lizen_proto::{AuthMode, EntitlementKind, HeartbeatCommand, HwidFactors, HwidMatchMode, TransportMode};`，禁止重复定义导致命名漂移。
- 领域专属枚举（统一 `#[serde(rename_all = "snake_case")]` 并提供稳定的 `as_str()` / `from_str()` 供数据库字符串列映射）：
  - `PlanTier`: `SelfHosted`, `Free`, `Pro`, `Enterprise`
  - `AdminRole`: `PlatformAdmin`, `Owner`, `Developer`, `Agent`
  - `RecordStatus`: `Active`, `Paused`, `Suspended`（或各实体显式枚举）
  - `ConcurrencyPolicy`: `RejectNew`, `EvictOldest`
  - `SubjectType`: `AnonymousKey`, `RegisteredUser`
  - `SubjectStatus`: `Active`, `Frozen`, `Banned`
  - `EntitlementStatus`: `Active`, `Frozen`, `Expired`, `Revoked`
  - `LicenseKeyStatus`: `Unused`, `Redeemed`, `Frozen`, `Revoked`
  - `DeviceStatus`: `Active`, `Unbound`, `Blacklisted`
  - `SessionState`: `Online`, `Kicked`, `Expired`
  - `BlacklistTargetType`: `Ip`, `Cidr`, `HwidFactor`, `Subject`
  - `AuditActorType`: `Admin`, `Agent`, `Client`, `System`

### 4.2 核心领域结构体（对应 `docs/data-model.md` §3）
所有结构体必须派生 `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`（含敏感密文/哈希字段的结构体请做好字段命名区分，且绝不包含明文私钥；解密后的密钥材料走 `lizen_proto::AppSignKeypair` / `AppKexKeypair` 等自带 `[REDACTED]` 与 `ZeroizeOnDrop` 的类型）：
1. `Workspace`
2. `AdminUser`
3. `Application`（含 `sign_pub_key: String`, `kex_pub_key: String`；私密钥密文仅在内部存储模型或显式 `ApplicationSecrets` 中流转）
4. `Subject`
5. `Entitlement`
6. `LicenseKey`（含 `key_hash: String`, `key_prefix: String`，**绝不存明文卡密**）
7. `DeviceBinding`（含 `factor_hashes: HwidFactors`）
8. `ActiveSession`（含 `token_hash: String`, `rotation_seq: i32`）
9. `BlacklistEntry`
10. `AuditLog`

### 4.3 统一错误类型 `DomainError`
至少覆盖以下清晰变体（`thiserror`）：
- `NotFound { entity: &'static str }`
- `AlreadyExists { entity: &'static str, field: &'static str }`
- `LicenseKeyAlreadyRedeemed`
- `LicenseKeyNotRedeemable { status: LicenseKeyStatus }`
- `WorkspaceIsolationViolation`
- `Crypto(#[from] lizen_proto::ProtoError)`
- `Storage(String)`
- `InvalidInput(String)`

### 4.4 端口 Trait 定义（`crates/lizen-domain/src/ports.rs`）
1. **`StateStore`（异步状态层 Trait）**：
   - `async fn check_and_record_nonce(&self, app_id: Uuid, nonce: &[u8; 16], ttl: Duration) -> DomainResult<bool>`（返回 `true` 表示首次出现且已原子记录；`false` 表示重放攻击）
   - `async fn check_rate_limit(&self, bucket_key: &str, max_requests: u64, window: Duration) -> DomainResult<RateLimitDecision>`（返回是否放行、剩余配额、重置毫秒数）
   - `async fn upsert_online_session(&self, session: OnlineSessionSnapshot, ttl: Duration) -> DomainResult<()>`
   - `async fn get_online_session(&self, app_id: Uuid, session_id: Uuid) -> DomainResult<Option<OnlineSessionSnapshot>>`
   - `async fn remove_online_session(&self, app_id: Uuid, session_id: Uuid) -> DomainResult<()>`
   - `async fn list_online_sessions(&self, app_id: Uuid) -> DomainResult<Vec<OnlineSessionSnapshot>>`
   - `async fn publish_session_command(&self, event: SessionPushEvent) -> DomainResult<()>`
   - `fn subscribe_session_commands(&self, app_id: Uuid) -> broadcast::Receiver<SessionPushEvent>`（用于 WebSocket 秒级踢人与实时公告推送）
2. **Repository Traits（每个查询方法都强制携带 `workspace_id: Uuid` 防止跨租户越权）**：
   - `WorkspaceRepo`：创建/按 ID 或 slug 查询
   - `AdminRepo`：创建管理员、按邮箱查询、更新 2FA 密文
   - `ApplicationRepo`：创建应用（自动信封加密 Ed25519 & X25519 私钥落盘）、按 `(workspace_id, app_id)` / `(workspace_id, slug)` 查询、**读取并解密应用密钥对**（`load_app_keypairs(app_id)`，返回 `(AppSignKeypair, AppKexKeypair)`）、更新应用策略配置
   - `LicensingRepo`：
     - 批量写入卡密批次（入参为已哈希的 `NewLicenseKey` 列表，事务批量写入）
     - 按 `(workspace_id, app_id)` 分页/按状态/按批次查询卡密
     - 更新卡密状态（冻结/解冻/作废）
     - **核心原子事务：`redeem_license_key_atomic(...)`**
       - 在单个数据库事务中执行条件更新：
         `UPDATE license_keys SET status = 'redeemed', redeemed_by_subject_id = ?, redeemed_at_ms = ? WHERE id = ? AND workspace_id = ? AND app_id = ? AND status = 'unused'`
       - 严格检查 `rows_affected == 1`；若为 `0`，立即回滚并返回 `DomainError::LicenseKeyAlreadyRedeemed`（或先查状态区分冻结/作废）；
       - 确认 `rows_affected == 1` 后，在同一事务内创建或叠加 `Entitlement`（单卡密模式可同时创建匿名 `Subject` + 新 `Entitlement`；账号充值模式对已有 `Entitlement` 叠加 `expires_at_ms` 或 `remaining_uses`）。
     - Subject & Entitlement 的增删改查与按 `(app_id, username)` 查询
   - `SessionRepo`：
     - `DeviceBinding` 绑定、查询活跃设备、解绑计数更新
     - `ActiveSession` 创建、原子轮换令牌（校验旧 `token_hash` 与 `rotation_seq` 递增）、标记 `kicked` / `expired`、列出活跃会话
   - `SecurityRepo`：
     - `BlacklistEntry` 新增、移除、命中查询
     - `AuditLog` 追加写入（无更新/删除方法，确保只追加语义）与分页倒序查询

---

## 5. `crates/lizen-storage` 实现规格

### 5.1 三数据库兼容强制规范（SQLite / PostgreSQL / MySQL）
严格遵守 `docs/data-model.md` §1：
1. 所有主键与外键 UUID 一律使用定长 `CHAR(36)`（由应用层 `Uuid::now_v7()` 生成）。
2. 所有时间戳一律使用 UTC 毫秒 `BIGINT`（`*_at_ms`），禁止依赖数据库本地时区或 `TIMESTAMP` 2038 上限。
3. 禁止在迁移脚本或查询中使用任何单一数据库专属方言（如 Postgres 专属 `RETURNING` 盲依赖、原生 `JSONB` 硬编码或 `ENUM` DDL）；统一用 SeaORM 跨库 `ColumnDef`（`char_len(36)`、`big_integer()`、`string_len(...)`、`text()`、`boolean()`）。
4. **SQLite 生产调优**：连接 URL 以 `sqlite:` 开头时，初始化后自动执行：
   ```sql
   PRAGMA journal_mode = WAL;
   PRAGMA synchronous = NORMAL;
   PRAGMA foreign_keys = ON;
   PRAGMA busy_timeout = 5000;
   ```
   对于 `sqlite::memory:` 模式，`journal_mode = WAL` 无效但不可报错中断；对文件型 SQLite 必须验证 WAL 生效。

### 5.2 v0.1 数据库迁移（10 张核心表）
在 `crates/lizen-storage/src/migrations/` 实现标准 `MigratorTrait` 迁移，建齐以下 10 张表及 `docs/data-model.md` 中定义的全部唯一索引和联合索引：
1. `workspaces`
2. `admin_users`
3. `applications`
4. `subjects`
5. `entitlements`
6. `license_keys`
7. `device_bindings`
8. `active_sessions`
9. `blacklist_entries`
10. `audit_logs`

### 5.3 静态密钥信封加密集成
- `StorageContext` / `SeaOrmStore` 持有 `Arc<MasterKeyRing>`（来自 `lizen_proto::MasterKeyRing`）。
- 以下字段写入前强制走 `lizen_proto::vault_seal`，读取时走 `lizen_proto::vault_open`：
  - `applications.sign_priv_key_enc`（`VaultContext::new("applications", &app_id_str, "sign_priv_key_enc")`）
  - `applications.kex_priv_key_enc`（`VaultContext::new("applications", &app_id_str, "kex_priv_key_enc")`）
  - `admin_users.totp_secret_enc`（`VaultContext::new("admin_users", &admin_id_str, "totp_secret_enc")`）
- **严禁将未加密私钥或明文卡密写入数据库列**。

### 5.4 `InMemoryStateStore` 实现（`crates/lizen-storage/src/state/memory.rs`）
- **Nonce 原子防重放**：使用 `moka::future::Cache<(Uuid, [u8; 16]), ()>` 配合自定义 TTL 或 `entry(...).and_upsert_with` / `try_get_with` / `optionally_get_with` 确保高并发下严格原子性（**50 并发提交同一 Nonce 必须严格只有 1 次返回 `true`，其余 49 次返回 `false`**！请特别注意 Moka 的 `insert` 非原子先查后插，必须用原子条目 API 或分片原子逻辑保证零竞态！）。
- **速率限制**：按 `bucket_key` 维护窗口计数与自动过期，支持高并发无死锁。
- **在线会话缓存**：基于 `DashMap<(Uuid, Uuid), OnlineSessionSnapshot>`（按 `app_id` 查询与清理过期项）。
- **实时指令广播**：基于 `DashMap<Uuid, broadcast::Sender<SessionPushEvent>>`，按 `app_id` 隔离频道，支持多订阅者接收 `Kick` / `Announcement` 事件。

---

## 6. 必须通过的自动化测试清单（`crates/lizen-storage/tests/`）

请编写完整集成测试并确保全部稳定通过（无 flaky 竞态）：

1. **`test_migrations_idempotent_and_sqlite_wal`**
   - 在临时文件 SQLite 上执行两次 `connect_and_migrate`，验证幂等不报错，且 `PRAGMA journal_mode` 返回 `wal`、`PRAGMA foreign_keys` 返回 `1`。
2. **`test_application_keys_envelope_encrypted_at_rest`**
   - 创建 `Application` 后，直接读取底层数据库原始 `sign_priv_key_enc` / `kex_priv_key_enc` 列，断言以 `v1:<key_id>:` 开头且不包含原始私钥字节；通过 `load_app_keypairs` 解密后能正常完成一次 `lizen_proto::seal_request` → `open_request` → `seal_response` → `open_response` 全流程验证。
3. **`test_license_key_concurrent_redemption_prevents_double_spend`**（核心安全红线测试）
   - 在本地临时文件 SQLite 上创建 1 张未激活时长卡（30 天）；
   - 使用 `tokio::spawn` 并发拉起 **50 个协程**（通过 `tokio::sync::Barrier` 对齐同时起跑）竞争核销同一张卡密；
   - 断言：**严格只有 1 个协程成功**，其余 **49 个全部失败**；最终数据库中该卡密状态为 `redeemed`，且对应的 `Entitlement` 仅被创建/续期 1 次。
4. **`test_workspace_isolation_enforced`**
   - 创建 Workspace A 与 Workspace B 及其各自的应用与卡密；
   - 验证使用 Workspace A 的 `workspace_id` 无法查询、冻结、作废或核销 Workspace B 的资源。
5. **`test_session_token_rotation_and_kick`**
   - 验证活跃会话创建、`rotation_seq` 严格递增轮换（重复提交旧 token 或旧 seq 被拒绝）、强制下线状态变更。
6. **`test_in_memory_state_store_concurrent_nonce_replay`**
   - 通过 `Barrier` 并发拉起 **50 个协程**同时调用 `check_and_record_nonce` 传入完全相同的 `(app_id, nonce)`；
   - 断言：**严格 1 次返回 `true`，49 次返回 `false`**；TTL 过期后或不同 `app_id` 可正常放行。
7. **`test_in_memory_state_store_rate_limit_and_pubsub_kick`**
   - 验证限流在达到 `max_requests` 后拒绝超额请求；
   - 验证 `subscribe_session_commands` 能毫秒级收到 `publish_session_command` 广播的 `Kick` 事件，且不同 `app_id` 间严格隔离。
8. **`test_blacklist_and_append_only_audit_logs`**
   - 验证 IP / HWID 因子 / 主体黑名单增删查，以及审计日志按时间倒序分页检索。

---

## 7. 交付前必须执行的验收命令

所有命令必须在 `/Users/tfone/.gemini/antigravity/scratch/lizen` 下全部退出码 `0`：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo test --workspace
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 fmt --all -- --check
cargo tree -p lizen-proto -e normal
```

核对清单：
- [ ] `git diff --name-only main` 中**不包含** `web/`、`crates/lizen-proto/` 或任何 Forbidden Path。
- [ ] `cargo tree -p lizen-proto -e normal` 依然严格零 IO、零 async 运行时。
- [ ] 将完整变更清单、关键实现说明（特别是防双花事务与 Nonce 原子去重实现机制）以及上述全部命令的真实输出写入 `docs/tasks/T03-report.md`，并提交至 `feat/t03-storage` 分支。
