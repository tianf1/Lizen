# T03 交付报告：`lizen-domain` 端口契约与 `lizen-storage`

- **任务书**：`docs/tasks/T03-lizen-storage.md`
- **分支**：`feat/t03-storage`（基于 `main` `7aca951` 切出，未在 `main` 上直接修改）
- **状态**：已完成，全部验收命令退出码 `0`
- **边界**：仅修改 `Allowed Paths`；`web/**`、`crates/lizen-proto/**` 及其他 `Forbidden Paths` 零改动

---

## 1. 改动清单

| 路径 | 说明 |
|---|---|
| `Cargo.toml` | 仅在 `[workspace.dependencies]` 增加 `async-trait`、`tokio`、`sea-orm 1.1.20`、`sea-orm-migration 1.1.20`、`moka 0.12`、`dashmap 6`、`tracing 0.1`（`sea-orm` 使用 `default-features = false`，启用 `sqlx-sqlite`/`sqlx-postgres`/`sqlx-mysql`/`runtime-tokio-rustls`/`macros`/`with-uuid`/`with-json`；选用 1.1.20 以兼容 MSRV `1.90` 与 `rustc 1.100.1`） |
| `Cargo.lock` | 依赖锁定更新 |
| `crates/lizen-domain/Cargo.toml` | 依赖 `lizen-proto`、`async-trait`、`serde`、`thiserror`、`uuid`、`tokio`（仅 `sync`，`default-features = false`，不引入数据库/运行时膨胀） |
| `crates/lizen-domain/src/lib.rs` | 模块导出；`pub use lizen_proto::{AuthMode, EntitlementKind, HeartbeatCommand, HwidFactors, HwidMatchMode, TransportMode}`；`now_ms()` UTC 毫秒时钟 |
| `crates/lizen-domain/src/enums.rs` | 12 个领域枚举（`PlanTier`/`AdminRole`/`RecordStatus`/`ConcurrencyPolicy`/`SubjectType`/`SubjectStatus`/`EntitlementStatus`/`LicenseKeyStatus`/`DeviceStatus`/`SessionState`/`BlacklistTargetType`/`AuditActorType`），`#[serde(rename_all = "snake_case")]`，稳定 `as_str()` / `from_db_str()` / `FromStr` / `Display` 与 `ALL` |
| `crates/lizen-domain/src/codec.rs` | `lizen-proto` 枚举（`AuthMode`、`TransportMode`、`EntitlementKind`、`HwidMatchMode`）的数据库字符串编解码，不重复定义协议枚举 |
| `crates/lizen-domain/src/error.rs` | `DomainError`（`thiserror`）：`NotFound`、`AlreadyExists`、`LicenseKeyAlreadyRedeemed`、`LicenseKeyNotRedeemable{status}`、`WorkspaceIsolationViolation`、`Crypto(#[from] ProtoError)`、`Storage(String)`、`InvalidInput(String)`，另含 `SessionRotationConflict`、`InvalidStatusTransition` |
| `crates/lizen-domain/src/models.rs` | 10 个核心结构体（`Workspace`/`AdminUser`/`Application`/`Subject`/`Entitlement`/`LicenseKey`/`DeviceBinding`/`ActiveSession`/`BlacklistEntry`/`AuditLog`）及创建/查询/核销输入结构体与 `SessionTokenRotation`；全部派生 `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`；不含明文私钥或明文卡密 |
| `crates/lizen-domain/src/state.rs` | `RateLimitDecision`、`OnlineSessionSnapshot`、`SessionPushEvent`（`kick`/`announcement` 构造器） |
| `crates/lizen-domain/src/ports.rs` | `StateStore`、`WorkspaceRepo`、`AdminRepo`、`ApplicationRepo`、`LicensingRepo`、`SessionRepo`、`SecurityRepo` 全部 `#[async_trait]`、dyn-safe 端口 |
| `crates/lizen-storage/Cargo.toml` | 依赖 `lizen-domain`、`lizen-proto` 与持久化/状态层依赖 |
| `crates/lizen-storage/src/lib.rs` | 导出 `Migrator`、`SeaOrmStore`、`StorageContext`、`InMemoryStateStore`、`entities` 等 |
| `crates/lizen-storage/src/entities.rs` | 10 张表的 `SeaORM` 实体；UUID 列映射为 `String`（库表 `CHAR(36)`），时间戳 `i64` UTC 毫秒，枚举为稳定字符串，JSON 为 `TEXT`，避免任何数据库专属类型 |
| `crates/lizen-storage/src/migrations/mod.rs` | 标准 `MigratorTrait` 实现 |
| `crates/lizen-storage/src/migrations/m20261223_000001_create_v01_schema.rs` | 跨库建表迁移：10 张核心表、全部唯一索引与联合索引、外键；`up`/`down` 均使用 SeaORM `Table`/`Index`/`ColumnDef`，零方言 DDL |
| `crates/lizen-storage/src/store/mod.rs` | `StorageContext`/`SeaOrmStore`（持有 `Arc<MasterKeyRing>`）；`connect_and_migrate`、`run_migrations`、`close`；SQLite 连接选项与 PRAGMA 初始化（WAL/`synchronous`/`foreign_keys`/`busy_timeout` 并校验 WAL 生效） |
| `crates/lizen-storage/src/store/convert.rs` | 实体模型 ↔ 领域值对象转换及枚举/UUID 校验 |
| `crates/lizen-storage/src/store/workspace.rs` | `WorkspaceRepo` 实现 |
| `crates/lizen-storage/src/store/admin.rs` | `AdminRepo` 实现；TOTP 明文入参经 `vault_seal` 封装后写库，读取时 `vault_open` |
| `crates/lizen-storage/src/store/application.rs` | `ApplicationRepo` 实现；自动生成 Ed25519/X25519 密钥对并信封加密落库；`load_app_keypairs` 解密并校验公钥一致性；策略更新 |
| `crates/lizen-storage/src/store/licensing.rs` | `LicensingRepo` 实现：卡密批次事务写入、分页/筛选、状态流转、**原子防双花核销**、`Subject`/`Entitlement` CRUD |
| `crates/lizen-storage/src/store/session.rs` | `SessionRepo` 实现：设备绑定/活跃设备列表/解绑计数原子递增；会话创建、条件原子令牌轮换、状态变更、活跃会话列表 |
| `crates/lizen-storage/src/store/security.rs` | `SecurityRepo` 实现：黑名单增删查（含全局/应用作用域、过期过滤、租户隔离）、审计日志仅追加与倒序分页 |
| `crates/lizen-storage/src/state/mod.rs` | 状态层模块导出 |
| `crates/lizen-storage/src/state/memory.rs` | `InMemoryStateStore`：Moka Nonce 原子防重放、DashMap 限流与在线会话缓存、`tokio::sync::broadcast` 按 `app_id` 隔离的实时指令广播 |
| `crates/lizen-storage/tests/t03_storage.rs` | 8 项任务书集成测试 + 1 项 `sqlite::memory:` 冒烟测试（共 9 个 `#[tokio::test]`） |
| `docs/tasks/T03-report.md` | 本交付报告 |

---

## 2. 关键实现机制

### 2.1 领域层与协议枚举 100% 复用
- 协议相关枚举直接从 `lizen-proto` 重导出：`AuthMode`、`EntitlementKind`、`HeartbeatCommand`、`HwidFactors`、`HwidMatchMode`、`TransportMode`；领域层仅对数据库字符串做编解码（`codec.rs`），未重复定义任何协议枚举。
- 领域枚举通过宏统一生成 `as_str() -> &'static str`、`from_db_str()`、`FromStr`、`Display`、`Serialize/Deserialize`（`snake_case`），保证数据库列值稳定且可双向解析。
- `Application` 只携带 `sign_pub_key`/`kex_pub_key` 公钥字段；私钥密文仅存在于存储层实体列中，解密后的密钥材料只以 `lizen_proto::AppSignKeypair`/`AppKexKeypair`（`Debug` 为 `[REDACTED]`、`ZeroizeOnDrop`）返回。
- `LicenseKey` 仅含 `key_hash`（`hash_license_key` 域分离盐化摘要）与 `key_prefix`；数据库与迁移中均不存在明文卡密列。

### 2.2 三库兼容迁移与 SQLite 调优
- 迁移全部使用 `Table::create()`/`Index::create()`/`ColumnDef::new()`，无 `ENUM`、`JSONB`、`RETURNING` 等方言依赖：
  - UUID 主键/外键：`char_len(36)`；时间戳：`big_integer()`（UTC 毫秒）；枚举：`string_len(..)`；JSON/密文：`text()`；计数/阈值：`integer()`/`small_integer()`。
- 10 张表与索引：
  - `workspaces`：`idx_workspaces_slug`（UK）
  - `admin_users`：`idx_admin_users_email`（UK）、`idx_admin_users_workspace`
  - `applications`：`idx_applications_workspace_slug`（UK）
  - `subjects`：`idx_subjects_app_username`（UK）、`idx_subjects_workspace_app`
  - `entitlements`：`idx_entitlements_app_subject`、`idx_entitlements_app_status_expires`、`idx_entitlements_workspace_app`
  - `license_keys`：`idx_license_keys_key_hash`（UK）、`idx_license_keys_app_batch`、`idx_license_keys_app_status`、`idx_license_keys_agent_status`、`idx_license_keys_workspace_app`
  - `device_bindings`：`idx_device_bindings_entitlement_status`、`idx_device_bindings_workspace_app`
  - `active_sessions`：`idx_active_sessions_app_state`、`idx_active_sessions_entitlement_state`、`idx_active_sessions_workspace_app`
  - `blacklist_entries`：`idx_blacklist_workspace_target`、`idx_blacklist_app_target`
  - `audit_logs`：`idx_audit_logs_workspace_created`、`idx_audit_logs_app_created`
- SQLite 初始化：
  1. 在 `ConnectOptions::map_sqlx_sqlite_opts` 中为**每条池化连接**设置 `foreign_keys(true)`、`synchronous(Normal)`、`busy_timeout(5000ms)`，文件型数据库设置 `journal_mode(Wal)`；
  2. 连接后再显式执行 `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` 并对文件型数据库查询 `PRAGMA journal_mode` 校验返回 `wal`（否则报错）；
  3. `sqlite::memory:` 不设置 WAL 且连接池限制为 1，`PRAGMA journal_mode` 返回 `memory` 不报错、不中断（由额外测试 `test_sqlite_memory_mode_connects_without_wal_error` 验证）。
- `connect_and_migrate` 重复调用幂等：`sea-orm-migration` 的 `seaql_migrations` 账本跳过已应用迁移；测试同时验证 10 张表与关键索引存在。

### 2.3 私钥/2FA 静态密钥信封加密
- `SeaOrmStore`/`StorageContext` 持有 `Arc<MasterKeyRing>`（来自 `lizen_proto::MasterKeyRing`）。
- 写入前强制 `lizen_proto::vault_seal`，读取时 `vault_open`：
  - `applications.sign_priv_key_enc`：`VaultContext::new("applications", &app_id_str, "sign_priv_key_enc")`
  - `applications.kex_priv_key_enc`：`VaultContext::new("applications", &app_id_str, "kex_priv_key_enc")`
  - `admin_users.totp_secret_enc`：`VaultContext::new("admin_users", &admin_id_str, "totp_secret_enc")`
- 创建应用时生成密钥对，私钥原始 32 字节从 `Zeroizing` 缓冲直接 `vault_seal`；`load_app_keypairs(app_id)` 解密后重新构造密钥对，并校验派生公钥与数据库中 `sign_pub_key`/`kex_pub_key` 一致，防止行级替换/密文错配。
- 测试直接读取底层实体列，验证 `v1:k1:` 前缀、Base64URL 形态密文与解码 payload 均不含私钥原文，并通过 `seal_request → open_request → seal_response → open_response` 全流程验证解密密钥可用；错误 AAD 上下文解密失败。

### 2.4 原子防双花核销（核心安全红线）
`LicensingRepo::redeem_license_key_atomic` 在**单个数据库事务**内完成：

1. `BEGIN` 事务（`DatabaseConnection::begin`）。
2. 解析/创建 `Subject`（仅匿名单卡密模式新建 `Uuid::now_v7()` 匿名主体；账号模式读取并校验 `(workspace_id, app_id)` 作用域及 `active` 状态）。新匿名主体在事务内插入，若后续核销失败则随事务整体回滚，不会留下孤儿主体；同时满足 `license_keys.redeemed_by_subject_id` 外键的即时校验。
3. 执行带状态条件的原子更新（`WHERE` 同时限定 `id`、`workspace_id`、`app_id`、`status = 'unused'`）：
   - `status = 'redeemed'`
   - `redeemed_by_subject_id = subject_id`
   - `redeemed_at_ms = now_ms`
4. **严格检查 `rows_affected == 1`**：若为 `0`，立即回滚事务，并在回滚后的新快照上按 `(workspace_id, app_id)` 重新诊断：不存在 → `NotFound`；已核销 → `LicenseKeyAlreadyRedeemed`；冻结/作废 → `LicenseKeyNotRedeemable{status}`。
5. 仅在 `rows_affected == 1` 时，在同一事务内：
   - 读取并校验已更新卡密属于该租户/应用；
   - 新卡密模式：创建 `Entitlement`（时长/订阅模式 `expires_at_ms = now + grant_duration_sec * 1000`；永久模式 `None`；次数模式 `remaining_uses = grant_uses`；`status = active`）；
   - 账号充值模式：对既有 `Entitlement` 叠加（时长：`base = max(existing.expires_at, now)` 后增加 `grant_duration_sec * 1000`；次数：`remaining_uses += grant_uses`；永久：清空到期时间；刷新 `max_devices`/`max_concurrent` 取较大值并激活），拒绝已作废/冻结权益的续期；校验权益属于核销主体；
6. `COMMIT` 提交；任何错误路径均回滚，不会出现“卡密已核销但权益未发放”或“多次发放权益”。

**并发正确性补充（SQLite WAL 路径）**：
- SQLite WAL 下 `SeaORM`/`sqlx` 的 `begin()` 为 deferred 事务，多写者竞争时可能返回 `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT`/`database is locked`。核销外层实现至多 80 次重试循环：对可重试错误（消息含 `locked`/`busy`/`deadlock`/`serialization`）执行 1–7ms 退避后**重新开启事务**；每次重试的 `UPDATE` 都基于最新已提交快照，因此只有一个赢家能令 `rows_affected == 1`，其余竞争者均得到 `rows_affected == 0` 并回滚返回错误。PostgreSQL/MySQL 上同一条件 `UPDATE` 由行锁串行化，语义一致。
- 实测 50 协程（`tokio::sync::Barrier` 对齐同时起跑）竞争同一 30 天卡密：**严格 1 成功、49 失败**；最终卡密 `status = redeemed`、`redeemed_by_subject_id` 指向赢家主体，`entitlements` 全表仅 1 行且时长恰为 30 天；随后对同一权益叠加充值恰好一次、旧卡密重放不会再次延长。
- 测试套件含并发双花测试的 12 次连续重复运行（另加实现阶段 15 次）均全绿，无 flaky。

### 2.5 `InMemoryStateStore`：Nonce 原子防重放
- Nonce 存储：`moka::future::Cache<(Uuid, [u8; 16]), NonceRecord>`，其中 `NonceRecord { expires_at: Instant }` 记录绝对截止时间；自定义 `impl Expiry<(Uuid, [u8;16]), NonceRecord> for NonceExpiry` 的 `expire_after_create` 返回 `value.expires_at.saturating_duration_since(created_at)`，实现**逐条目精确 TTL**（`Moka 0.12` 无逐条目 `expires_after`，通过自定义 `Expiry` 达到同样效果）。
- 原子记录使用 Moka 的逐 key 串行计算 API，而不是非原子的 get-then-insert：
  ```rust
  let computed = self.nonces
      .entry((app_id, *nonce))
      .and_compute_with(|existing| async move {
          if existing.is_some() { Op::Nop } else { Op::Put(record) }
      })
      .await;
  Ok(matches!(computed, CompResult::Inserted(_)))
  ```
  Moka 对同一 key 的 `and_compute_with` 调用用 key-level 锁严格串行化：仅第一个观察空槽的调用执行 `Op::Put`，返回 `CompResult::Inserted` → `true`；所有并发/后续调用观察已存在条目返回 `Op::Nop`，得 `CompResult::Unchanged` → `false`，且 `Nop` 不会刷新原 TTL（不会滑动延长重放窗口）。TTL 到期后 Moka 将其视为不存在，可重新记录。
- 50 协程 `Barrier` 同时提交相同 `(app_id, nonce)`：严格 1 次 `true`、49 次 `false`；TTL 过期后、不同 `app_id`、不同 nonce 均可正常放行。
- 速率限制：`DashMap<String, RateLimitBucket>` 按 `bucket_key` 固定窗口计数；同 shard 写锁保护的 `Entry` 守卫内同步完成读改写，无 await 持锁、无死锁；窗口过期自动重置；返回 `RateLimitDecision{allowed, remaining, reset_after_ms}`。
- 在线会话：`DashMap<(Uuid, Uuid), CachedSession>` 以 `(app_id, session_id)` 索引，写入时记录 `Instant` 截止时间；读取/列举时惰性清理过期项；`list_online_sessions(app_id)` 仅返回该应用的有效快照并按 `session_id` 排序。
- 实时广播：`DashMap<Uuid, broadcast::Sender<SessionPushEvent>>` 按 `app_id` 分频道；`publish` 使用对应频道 `send`（无订阅者时忽略 `SendError`）；`subscribe` 返回 `broadcast::Receiver`；同一应用多订阅者均可收到 `Kick`/`Announcement`，不同 `app_id` 严格隔离。

### 2.6 租户隔离与会话轮换
- 除任务书明确签名的 `ApplicationRepo::load_app_keypairs(app_id)`（内部密钥加载原语）与平台级 `AdminRepo` 外，所有仓储查询/更新均附加 `workspace_id`（必要时再附加 `app_id`）过滤；跨租户查询返回 `None`/`NotFound`，更新影响 0 行不会泄露存在性。
- 卡密状态流转仅允许：`unused → frozen/revoked`、`frozen → unused/revoked`、`redeemed → revoked`（同状态幂等）；`redeemed` 只能经原子核销进入；更新时在 `WHERE` 中固定旧状态防并发状态覆盖。
- 会话令牌轮换使用单条条件 `UPDATE`：同时匹配 `id`、`workspace_id`、`app_id`、旧 `token_hash`、旧 `rotation_seq`、`state = 'online'`；成功后 `rotation_seq = old + 1`；若 `rows_affected != 1` 则返回 `SessionRotationConflict`（或不存在时 `NotFound`）。旧 token、旧 seq、被踢下线后的会话均被拒绝；`update_session_state` 标记 `kicked`/`expired` 后会话不再出现在活跃列表。
- 审计日志接口仅有 `append_audit_log` 与 `list_audit_logs`，无任何更新/删除方法；按 `created_at_ms DESC, id DESC` 稳定倒序分页，`id` 重复时返回 `AlreadyExists`。

---

## 3. 集成测试清单（`crates/lizen-storage/tests/t03_storage.rs`）

| # | 测试名 | 覆盖要点 |
|---|---|---|
| 1 | `test_migrations_idempotent_and_sqlite_wal` | 临时文件 SQLite 连续两次 `connect_and_migrate` 幂等；`PRAGMA journal_mode = wal`、`PRAGMA foreign_keys = 1`；10 张表与关键唯一/联合索引存在 |
| 2 | `test_application_keys_envelope_encrypted_at_rest` | 直读原始 `sign_priv_key_enc`/`kex_priv_key_enc`：`v1:k1:` 前缀、密文及解码 payload 均不含原始私钥（Base64URL 或原始字节）；`load_app_keypairs` 解密后完成 `seal_request → open_request → seal_response → open_response` 全流程；`Debug` 输出 `[REDACTED]`；错误 AAD 上下文解密失败；Admin TOTP 同样信封加密/轮换/解密 |
| 3 | `test_license_key_concurrent_redemption_prevents_double_spend` | 文件 SQLite 上 50 协程 `Barrier` 同时核销同一 30 天卡密：严格 1 成功、49 失败；DB 中卡密 `redeemed` 且归属赢家；`entitlements` 仅 1 行、时长恰为 30 天；已有权益叠加续期仅 +30 天；旧卡密重放不延长；次数卡叠加 100 次 |
| 4 | `test_workspace_isolation_enforced` | Workspace A 无法查询/按 slug 查询/列举/读取/冻结/作废/核销 Workspace B 的应用与卡密（含三元组错配）；B 卡密保持 `unused` 无权益；A 无法以 B 应用发行批次；B 自身可正常核销 |
| 5 | `test_session_token_rotation_and_kick` | 设备绑定与活跃设备列表、`unbind_used_count` 原子递增、解绑；会话创建 `rotation_seq=0`；令牌轮换 `0→1→2` 严格递增；旧 token、旧 seq、错误 token 均被拒绝且状态不变；`kicked` 后不可轮换、活跃列表为空 |
| 6 | `test_in_memory_state_store_concurrent_nonce_replay` | 50 协程 `Barrier` 并发相同 `(app_id, nonce)`：严格 1 true / 49 false；再次重放 false；不同 `app_id` 与不同 nonce 放行；80ms TTL 过期后重新放行且再次重放被拒 |
| 7 | `test_in_memory_state_store_rate_limit_and_pubsub_kick` | 限流恰放行 `max_requests` 后拒绝、`remaining`/`reset_after_ms` 正确、独立 bucket 隔离、短窗口自动重置；在线会话 app 隔离/删除/TTL 过期；多订阅者毫秒级收到同应用 `Kick`；跨 `app_id` 事件严格隔离；`Announcement` 仅目标应用收到 |
| 8 | `test_blacklist_and_append_only_audit_logs` | IP / HWID 因子（`compute_factor_digest`）/ Subject 黑名单增、删、命中、作用域（应用/全局）、过期过滤、跨租户隔离、列表过滤；审计日志仅追加（重复主键被拒）、`created_at_ms` 倒序分页（offset/limit 逐页校验）、应用过滤与租户隔离 |
| 9 | `test_sqlite_memory_mode_connects_without_wal_error`（附加） | `sqlite::memory:` 初始化不因 WAL 报错、迁移成功、`foreign_keys=1` |

**补充稳定性验证**：`cargo test -p lizen-storage --test t03_storage` 连续 12 次重复运行全部通过（并发双花与并发 Nonce 测试均稳定）。

---

## 4. 验收命令与完整输出

> 环境说明：本会话沙箱对 `~/.cargo/registry` 写入受限，故在执行任务书命令前额外导出了 `CARGO_HOME=/tmp/lizen-cargo-home`（仅影响 Cargo 缓存位置，不改变任何命令语义与仓库内容）；`PATH="$HOME/.cargo/bin:$PATH"` 按任务书导出。以下为真实完整输出。

### 4.1 `git diff --name-only main`

```text
Cargo.lock
Cargo.toml
crates/lizen-domain/Cargo.toml
crates/lizen-domain/src/codec.rs
crates/lizen-domain/src/enums.rs
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/models.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/state.rs
crates/lizen-storage/Cargo.toml
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/lib.rs
crates/lizen-storage/src/migrations/m20261223_000001_create_v01_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/state/memory.rs
crates/lizen-storage/src/state/mod.rs
crates/lizen-storage/src/store/admin.rs
crates/lizen-storage/src/store/application.rs
crates/lizen-storage/src/store/convert.rs
crates/lizen-storage/src/store/licensing.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/src/store/security.rs
crates/lizen-storage/src/store/session.rs
crates/lizen-storage/src/store/workspace.rs
crates/lizen-storage/tests/t03_storage.rs
docs/tasks/T03-report.md
```

核对：不包含 `web/`、`crates/lizen-proto/` 或任何 `Forbidden Paths`；全部位于 `Allowed Paths`。

### 4.2 `cargo test --workspace`（退出码 0）

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.26s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/31ef8c23c7a37408/out/lizen_cloudfn-31ef8c23c7a37408)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/dcabe5b92417e475/out/lizen_domain-dcabe5b92417e475)

running 3 tests
test tests::supports_proto_v1 ... ok
test codec::tests::protocol_enum_codecs_round_trip ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-payments/f6d38aea0f194776/out/lizen_payments-f6d38aea0f194776)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-proto/8ffa1814bbb8d5a0/out/lizen_proto-8ffa1814bbb8d5a0)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/build/lizen-proto/d3b09c26a888541c/out/protocol_tests-d3b09c26a888541c)

running 20 tests
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test license_key_and_token_hashing_and_ct_eq ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s

     Running unittests src/lib.rs (target/debug/build/lizen-sdk-core/31c32f99970a259d/out/lizen_sdk_core-31c32f99970a259d)

running 1 test
test tests::sdk_uses_proto_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/main.rs (target/debug/build/lizen-server/6276d1d93028d2e3/out/lizen-6276d1d93028d2e3)

running 1 test
test tests::banner_reports_protocol_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-storage/29ee1ad9c465cfbf/out/lizen_storage-29ee1ad9c465cfbf)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t03_storage.rs (target/debug/build/lizen-storage/4fa1a02512d617ce/out/t03_storage-4fa1a02512d617ce)

running 9 tests
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_session_token_rotation_and_kick ... ok
test test_workspace_isolation_enforced ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.59s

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

   Doc-tests lizen_storage

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 4.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`（退出码 0）

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.12s
```

### 4.4 `cargo +1.90.0 fmt --all -- --check`（退出码 0）

```text
（无输出，退出码 0；全部 Rust 源文件符合 rustfmt 1.90.0 格式）
```

### 4.5 `cargo tree -p lizen-proto -e normal`（退出码 0）

```text
lizen-proto v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-proto)
├── base64 v0.23.1
├── chacha20poly1305 v0.11.0
│   ├── aead v0.6.1
│   │   ├── crypto-common v0.2.2
│   │   │   ├── getrandom v0.4.3
│   │   │   │   ├── cfg-if v1.0.5
│   │   │   │   ├── libc v0.2.191
│   │   │   │   └── rand_core v0.10.1
│   │   │   ├── hybrid-array v0.4.15
│   │   │   │   └── typenum v1.20.1
│   │   │   └── rand_core v0.10.1
│   │   └── inout v0.2.6
│   │       └── hybrid-array v0.4.15 (*)
│   ├── chacha20 v0.10.2
│   │   ├── cfg-if v1.0.5
│   │   ├── cipher v0.5.2
│   │   │   ├── block-buffer v0.12.1
│   │   │   │   ├── hybrid-array v0.4.15 (*)
│   │   │   │   └── zeroize v1.9.2
│   │   │   │       └── zeroize_derive v1.5.0 (proc-macro)
│   │   │   │           ├── proc-macro2 v1.0.107
│   │   │   │           │   └── unicode-ident v1.0.27
│   │   │   │           ├── quote v1.0.47
│   │   │   │           │   └── proc-macro2 v1.0.107 (*)
│   │   │   │           └── syn v2.0.119
│   │   │   │               ├── proc-macro2 v1.0.107 (*)
│   │   │   │               ├── quote v1.0.47 (*)
│   │   │   │               └── unicode-ident v1.0.27
│   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   └── inout v0.2.6 (*)
│   │   ├── rand_core v0.10.1
│   │   └── zeroize v1.9.2 (*)
│   ├── cipher v0.5.2 (*)
│   ├── poly1305 v0.9.1
│   │   └── universal-hash v0.6.1
│   │       ├── crypto-common v0.2.2 (*)
│   │       └── ctutils v0.4.8
│   │           └── cmov v0.5.4
│   └── zeroize v1.9.2 (*)
├── ed25519-dalek v3.0.0
│   ├── curve25519-dalek v5.1.0
│   │   ├── cfg-if v1.0.5
│   │   ├── digest v0.11.3
│   │   │   ├── block-buffer v0.12.1 (*)
│   │   │   ├── const-oid v0.10.3
│   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   ├── ctutils v0.4.8 (*)
│   │   │   └── zeroize v1.9.2 (*)
│   │   ├── rand_core v0.10.1
│   │   ├── subtle v2.6.1
│   │   └── zeroize v1.9.2 (*)
│   ├── ed25519 v3.0.0
│   │   └── signature v3.0.0
│   │       └── rand_core v0.10.1
│   ├── rand_core v0.10.1
│   ├── sha2 v0.11.3
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.3.1
│   │   │   └── libc v0.2.191
│   │   └── digest v0.11.3 (*)
│   ├── signature v3.0.0 (*)
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2 (*)
├── hkdf v0.13.0
│   └── hmac v0.13.0
│       └── digest v0.11.3 (*)
├── hmac v0.13.0 (*)
├── rand v0.10.4
│   ├── chacha20 v0.10.2 (*)
│   ├── getrandom v0.4.3 (*)
│   └── rand_core v0.10.1
├── rand_core v0.10.1
├── serde v1.0.229
│   ├── serde_core v1.0.229
│   └── serde_derive v1.0.229 (proc-macro)
│       ├── proc-macro2 v1.0.107 (*)
│       ├── quote v1.0.47 (*)
│       └── syn v3.0.10
│           ├── proc-macro2 v1.0.107 (*)
│           ├── quote v1.0.47 (*)
│           └── unicode-ident v1.0.27
├── serde_json v1.0.154
│   ├── itoa v1.0.19
│   ├── memchr v2.8.3
│   ├── serde_core v1.0.229
│   └── zmij v1.0.23
├── sha2 v0.11.3 (*)
├── subtle v2.6.1
├── thiserror v2.0.21
│   └── thiserror-impl v2.0.21 (proc-macro)
│       ├── proc-macro2 v1.0.107 (*)
│       ├── quote v1.0.47 (*)
│       └── syn v3.0.10 (*)
├── uuid v1.29.3
│   ├── getrandom v0.4.3 (*)
│   └── serde_core v1.0.229
├── x25519-dalek v3.0.0
│   ├── curve25519-dalek v5.1.0 (*)
│   ├── getrandom v0.4.3 (*)
│   ├── rand_core v0.10.1
│   └── zeroize v1.9.2 (*)
└── zeroize v1.9.2 (*)
```

核对：`lizen-proto` 依赖树中仅含密码学/序列化/标识类 crate，无 `tokio`、`sqlx`、`sea-orm`、`axum`、`reqwest`、`hyper`、`async-std`、`moka`、`dashmap` 等任何 IO 或 async 运行时依赖。

---

## 5. 任务书核对清单

- [x] 分支 `feat/t03-storage` 基于 `main` 切出，`main` 未改动
- [x] `git diff --name-only main` 不含 `web/`、`crates/lizen-proto/` 或任何 Forbidden Path
- [x] `lizen-domain`：协议枚举 100% 复用、12 个领域枚举、10 个核心结构体、`DomainError`、全部异步端口 Trait
- [x] `lizen-storage`：三库兼容迁移（10 表 + 全部索引）、SQLite WAL 调优、私钥/TOTP 信封加密、原子防双花核销、租户隔离、会话令牌轮换、黑名单/审计
- [x] `InMemoryStateStore`：Moka 原子 Nonce 去重、DashMap 限流、在线会话缓存、按 `app_id` 隔离的广播
- [x] 8 项集成测试全部通过（另加 1 项 `sqlite::memory:` 冒烟测试）
- [x] `cargo test --workspace`、`cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`、`cargo +1.90.0 fmt --all -- --check`、`cargo tree -p lizen-proto -e normal` 全部退出码 0
- [x] 报告已写入 `docs/tasks/T03-report.md` 并提交到 `feat/t03-storage`
