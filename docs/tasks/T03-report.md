# T03 交付报告：`lizen-domain` 端口契约与 `lizen-storage`

- **任务书**：`docs/tasks/T03-lizen-storage.md`
- **分支**：`feat/t03-storage`（基于 `main` `7aca951` 切出，未在 `main` 上直接修改）
- **状态**：已完成并通过四路独立子代理审计后的修复轮（首轮交付 `64391ca`；本报告对应审计修复提交）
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
| `crates/lizen-domain/src/codec.rs` | `lizen-proto` 枚举（`AuthMode`、`TransportMode`、`EntitlementKind`、`HwidMatchMode`）的数据库字符串编解码，不重复定义协议枚举；读取兼容 `key_only`、`lifetime`、`quota_count`、`http` 等文档别名 |
| `crates/lizen-domain/src/error.rs` | `DomainError`（`thiserror`）：`NotFound`、`AlreadyExists`、`LicenseKeyAlreadyRedeemed`、`LicenseKeyNotRedeemable{status}`、`WorkspaceIsolationViolation`、`Crypto(#[from] ProtoError)`、`Storage(String)`、`InvalidInput(String)`、`SessionRotationConflict`、`InvalidStatusTransition`、`ConcurrentModification` |
| `crates/lizen-domain/src/models.rs` | 10 个核心结构体（`Workspace`/`AdminUser`/`Application`/`Subject`/`Entitlement`/`LicenseKey`/`DeviceBinding`/`ActiveSession`/`BlacklistEntry`/`AuditLog`）及创建/查询/核销输入结构体与 `SessionTokenRotation`；全部派生 `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`；`NewAdminUser` 手写 `Debug` 对 `totp_secret`/`password_hash` 打码 `[REDACTED]`；不含明文私钥或明文卡密 |
| `crates/lizen-domain/src/state.rs` | `RateLimitDecision`、`OnlineSessionSnapshot`、`SessionPushEvent`（`kick`/`announcement` 构造器） |
| `crates/lizen-domain/src/ports.rs` | `StateStore`、`WorkspaceRepo`、`AdminRepo`、`ApplicationRepo`、`LicensingRepo`、`SessionRepo`、`SecurityRepo` 全部 `#[async_trait]`、dyn-safe 端口 |
| `crates/lizen-storage/Cargo.toml` | 依赖 `lizen-domain`、`lizen-proto` 与持久化/状态层依赖 |
| `crates/lizen-storage/src/lib.rs` | 导出 `Migrator`、`SeaOrmStore`、`StorageContext`、`InMemoryStateStore`、`entities` 等 |
| `crates/lizen-storage/src/entities.rs` | 10 张表的 `SeaORM` 实体；UUID 列 `Char(Some(36))`、哈希列 `Char(Some(64))`、时间戳 `i64` UTC 毫秒、枚举稳定字符串、JSON `TEXT`，与迁移 DDL 类型元数据一致 |
| `crates/lizen-storage/src/migrations/mod.rs` | 标准 `MigratorTrait` 实现 |
| `crates/lizen-storage/src/migrations/m20261223_000001_create_v01_schema.rs` | 跨库建表迁移：10 张核心表、23 个索引（全部文档唯一/联合索引 + 租户辅助索引）、外键、文档默认值（45/70/1/1/0）；迁移前用 `SchemaManager::has_index` 按目录判断索引存在再创建（兼容 MySQL 不支持 `CREATE INDEX IF NOT EXISTS`）；仅 MySQL 在 `TableCreateStatement` 上设置 `utf8mb4` + `utf8mb4_bin` 保持大小写敏感语义与 SQLite/PostgreSQL 一致 |
| `crates/lizen-storage/src/store/mod.rs` | `StorageContext`/`SeaOrmStore`（持有 `Arc<MasterKeyRing>`）；`connect_and_migrate`、`run_migrations`、`close`；SQLite 逐连接选项与 PRAGMA 初始化/校验 |
| `crates/lizen-storage/src/store/convert.rs` | 实体模型 ↔ 领域值对象转换及枚举/UUID 校验 |
| `crates/lizen-storage/src/store/workspace.rs` | `WorkspaceRepo` 实现 |
| `crates/lizen-storage/src/store/admin.rs` | `AdminRepo` 实现；TOTP 明文入参经 `vault_seal` 封装后写库，读取时 `vault_open` |
| `crates/lizen-storage/src/store/application.rs` | `ApplicationRepo` 实现；自动生成 Ed25519/X25519 密钥对并信封加密落库；`load_app_keypairs` 解密并校验公钥一致性；策略更新只生成唯一的 `hwid_fuzzy_threshold` 赋值并统一校验 1..=100（含模式内嵌阈值） |
| `crates/lizen-storage/src/store/licensing.rs` | `LicensingRepo` 实现：卡密批次事务写入与负值校验、分页/筛选、状态流转、**原子防双花核销**、**行锁 + 条件更新 + `rows_affected` 校验的并发安全叠加续期**、不兼容卡密/权益类型叠加拒绝、`Subject`/`Entitlement` CRUD、父行归属校验、带总时间预算与抖动的重试 |
| `crates/lizen-storage/src/store/session.rs` | `SessionRepo` 实现：设备绑定/活跃设备/解绑计数；会话创建校验到期时间、父行归属；令牌轮换条件 UPDATE 增加 `expires_at_ms > now_ms`、新到期时间必须晚于当前时间、常量时间哈希比较、按本轮 token+seq 精确回读；状态迁移禁止 `kicked/expired → online`；活跃列表过滤时间过期 |
| `crates/lizen-storage/src/store/security.rs` | `SecurityRepo` 实现：黑名单增删查（全局/应用作用域、过期过滤、租户隔离、app 归属校验）、审计日志仅追加（app 归属校验）与倒序分页 |
| `crates/lizen-storage/src/state/mod.rs` | 状态层模块导出 |
| `crates/lizen-storage/src/state/memory.rs` | `InMemoryStateStore`：Moka Nonce 原子防重放（无容量驱逐、TTL 从实际插入时刻起算、零 TTL 拒绝）、DashMap 限流（周期清扫过期 bucket）与在线会话缓存（generation 防误删）、`tokio::sync::broadcast` 按 `app_id` 隔离广播（无订阅者不建 channel、接收者归零后回收） |
| `crates/lizen-storage/tests/t03_storage.rs` | 任务书 8 项集成测试 + 内存模式测试 + 并发叠加/叠加规则与授权校验/会话过期与并发轮换/可选外部 PG/MySQL 契约测试（共 13 个集成测试） |
| `docs/tasks/T03-report.md` | 本交付报告 |

---

## 2. 关键实现机制

### 2.1 领域层与协议枚举 100% 复用
- 协议相关枚举直接从 `lizen-proto` 重导出：`AuthMode`、`EntitlementKind`、`HeartbeatCommand`、`HwidFactors`、`HwidMatchMode`、`TransportMode`；领域层仅对数据库字符串做编解码（`codec.rs`），未重复定义任何协议枚举。
- 领域枚举通过宏统一生成 `as_str() -> &'static str`、`from_db_str()`、`FromStr`、`Display`、`Serialize/Deserialize`（`snake_case`），保证数据库列值稳定且可双向解析。
- `Application` 只携带 `sign_pub_key`/`kex_pub_key` 公钥字段；私钥密文仅存在于存储层实体列中，解密后的密钥材料只以 `lizen_proto::AppSignKeypair`/`AppKexKeypair`（`Debug` 为 `[REDACTED]`、`ZeroizeOnDrop`）返回。
- `LicenseKey` 仅含 `key_hash`（`hash_license_key` 域分离盐化摘要）与 `key_prefix`；数据库与迁移中均不存在明文卡密列。

### 2.2 三库兼容迁移、默认值与 SQLite 调优
- 迁移全部使用 `Table::create()`/`Index::create()`/`ColumnDef::new()`，无 `ENUM`、`JSONB`、`RETURNING` 等方言依赖：
  - UUID 主键/外键：`char_len(36)`；时间戳：`big_integer()`（UTC 毫秒）；枚举：`string_len(..)`；JSON/密文：`text()`；计数/阈值：`integer()`/`small_integer()`。
  - 文档默认值写入 DDL：`applications.heartbeat_interval_sec` 默认 `45`、`hwid_fuzzy_threshold` 默认 `70`；`entitlements.max_devices`/`max_concurrent` 默认 `1`、`unbind_used_count` 默认 `0`。
- 10 张表与 **23 个索引**（文档要求 5 个唯一索引 + 8 个联合查询索引全部覆盖，另加租户/查询辅助索引）：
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
- **MySQL 索引重放幂等**：不依赖 MySQL 忽略的 `CREATE INDEX IF NOT EXISTS`，创建每个索引前先查询 `SchemaManager::has_index(table, name)`，已存在则跳过；即使迁移中途失败或 `seaql_migrations` 账本丢失也能安全重放（真实 MySQL 8.0.46 上删除账本后重放验证通过）。
- **MySQL 大小写语义对齐**：MySQL 8 默认 `utf8mb4_0900_ai_ci` 大小写/重音不敏感；迁移在 MySQL 后端为每张表通过 `TableCreateStatement::character_set("utf8mb4").collate("utf8mb4_bin")` 指定二进制排序规则（SQLite/PostgreSQL 不输出该选项），使 slug/email/username/key_hash/token_hash/blacklist target 的等值匹配与唯一约束均为字节级大小写敏感。真实 MySQL 8.0.46 实测 `TABLE_COLLATION = utf8mb4_bin`，`CaseSlug…` 与 `caseslug…` 可共存，黑名单 `CaseTarget…` 不匹配小写查询。
- SQLite 初始化：
  1. 在 `ConnectOptions::map_sqlx_sqlite_opts` 中为**每条池化连接**设置 `foreign_keys(true)`、`synchronous(Normal)`、`busy_timeout(5000ms)`，文件型数据库设置 `journal_mode(Wal)`；
  2. 连接后再显式执行 `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` 并对文件型数据库查询 `PRAGMA journal_mode` 校验返回 `wal`（否则报错）；
  3. `sqlite::memory:` 连接池限制为 1，不在连接选项中设置 WAL；初始化阶段仍执行 `PRAGMA journal_mode = WAL`，SQLite 对内存库返回 `memory` 且不报错、不中断（额外测试验证 `journal_mode=memory`、`foreign_keys=1`）。
- `connect_and_migrate` 重复调用幂等：`sea-orm-migration` 的 `seaql_migrations` 账本跳过已应用迁移；测试同时验证 10 张表、全部 23 个索引名称、关键索引唯一性/列顺序及 `synchronous`/`busy_timeout`。

### 2.3 私钥/2FA 静态密钥信封加密
- `SeaOrmStore`/`StorageContext` 持有 `Arc<MasterKeyRing>`（来自 `lizen_proto::MasterKeyRing`）。
- 写入前强制 `lizen_proto::vault_seal`，读取时 `vault_open`：
  - `applications.sign_priv_key_enc`：`VaultContext::new("applications", &app_id_str, "sign_priv_key_enc")`
  - `applications.kex_priv_key_enc`：`VaultContext::new("applications", &app_id_str, "kex_priv_key_enc")`
  - `admin_users.totp_secret_enc`：`VaultContext::new("admin_users", &admin_id_str, "totp_secret_enc")`
- 创建应用时生成密钥对，私钥原始 32 字节从 `Zeroizing` 缓冲直接 `vault_seal`；`load_app_keypairs(app_id)` 解密后重新构造密钥对，并校验派生公钥与数据库中 `sign_pub_key`/`kex_pub_key` 一致，防止行级替换/密文错配。
- 测试直接读取底层实体列，验证 `v1:k1:` 前缀、Base64URL 形态密文与解码 payload 均不含私钥原文，并通过 `seal_request → open_request → seal_response → open_response` 全流程验证解密密钥可用；错误 AAD 上下文解密失败；`NewAdminUser` 的 `Debug` 输出不泄露 TOTP 明文。

### 2.4 原子防双花核销与并发安全叠加（核心安全红线）
`LicensingRepo::redeem_license_key_atomic` 在**单个数据库事务**内完成：

1. `BEGIN` 事务（`DatabaseConnection::begin`）。
2. 解析/创建 `Subject`（匿名单卡密模式新建 `Uuid::now_v7()` 匿名主体；账号模式读取并校验 `(workspace_id, app_id)` 作用域及 `active` 状态）。新匿名主体在事务内插入，若后续核销失败则随事务整体回滚，不会留下孤儿主体；同时满足 `license_keys.redeemed_by_subject_id` 外键的即时校验。
3. 执行带状态条件的原子更新（`WHERE` 同时限定 `id`、`workspace_id`、`app_id`、`status = 'unused'`）：
   - `status = 'redeemed'`
   - `redeemed_by_subject_id = subject_id`
   - `redeemed_at_ms = now_ms`
4. **严格检查 `rows_affected == 1`**：若为 `0`，立即回滚事务，并在回滚后的新快照上按 `(workspace_id, app_id)` 重新诊断：不存在 → `NotFound`；已核销 → `LicenseKeyAlreadyRedeemed`；冻结/作废 → `LicenseKeyNotRedeemable{status}`。
5. 仅在 `rows_affected == 1` 时，在同一事务内：
   - 读取并校验已更新卡密属于该租户/应用；
   - **新卡密模式**：创建 `Entitlement`（时长/订阅模式 `expires_at_ms = now + grant_duration_sec * 1000`；永久模式 `None`；次数模式 `remaining_uses = grant_uses`；`status = active`）；
   - **账号充值叠加模式（行锁 + 条件回写，防止丢更新）**：
     - PostgreSQL/MySQL 事务内以 `SELECT ... FOR UPDATE`（`lock_exclusive()`）锁定 `entitlements` 行后再读取；SQLite 不支持 `FOR UPDATE`，由 WAL 写锁升级 + 外层整事务重试提供串行化；
     - 校验主体归属；`Frozen`/`Revoked` 拒绝续期，仅 `Active`/`Expired` 可续；
     - **卡密类型与既有权益类型必须兼容**：`Duration`/`Subscription` 可互相叠加到时长类权益；`Permanent` 仅叠加到永久权益；`UsageCount` 仅叠加到次数权益；不兼容时在任何写入前返回 `InvalidInput` 并回滚（卡密保持 `unused`）；
     - 时长/订阅：`base = max(existing.expires_at_ms, now)` 后增加 `grant_duration_sec * 1000`；次数：`remaining_uses += grant_uses`；永久：清空到期时间；取较大 `max_devices`/`max_concurrent` 并激活；
     - 回写 `UPDATE ... WHERE id AND workspace_id AND app_id AND subject_id AND status IN ('active','expired')`，**严格检查 `rows_affected == 1`**，否则返回 `ConcurrentModification` 回滚整个事务（含卡密核销），杜绝“卡密已核销但权益未发放”。
6. `COMMIT` 提交；上述所有错误路径（含叠加回写 `rows_affected != 1`）均回滚，不再出现“卡密已核销但权益未发放”或“多次发放权益”。

**并发正确性补充**：
- SQLite WAL 下 `SeaORM`/`sqlx` 的 `begin()` 为 deferred 事务，多写者竞争时可能返回 `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT`/`database is locked`。核销外层实现重试循环：总时间预算 10 秒、最多 80 次尝试，对可重试错误（含 `locked`/`busy`/`deadlock`/`serialization`/`lock wait timeout`/`lock timeout`/`try again`）执行 1–16ms 指数退避 + 0–4ms 抖动后**重新开启事务**；每次重试都基于最新已提交快照，预算耗尽时保留最后一次底层错误。PostgreSQL/MySQL 上由行锁/条件 UPDATE 串行化。
- 实测：
  - SQLite：50 协程竞争同一 30 天卡密严格 1 成功 / 49 失败；16 张不同 7 天卡并发叠加同一权益全部成功，最终到期时间恰为 `base + 16 × 7天`；`entitlements` 仅 1 行。
  - 真实 PostgreSQL 16.15 与 MySQL 8.0.46（Docker 临时实例，验证后已清理）：同一外部契约测试再次完成首次/二次迁移、删除账本后重放迁移、大小写敏感 slug/黑名单、Fuzzy 策略更新、16 张卡并发叠加全部成功且无丢失；MySQL 表排序规则实测为 `utf8mb4_bin`。

### 2.5 `InMemoryStateStore`：Nonce 原子防重放与状态清理
- Nonce 存储：`moka::future::Cache<(Uuid, [u8; 16]), NonceRecord>`，其中 `NonceRecord { ttl: Duration }`；自定义 `impl Expiry<(Uuid, [u8;16]), NonceRecord> for NonceExpiry` 的 `expire_after_create` 直接返回完整 `ttl`，由 `Moka` 从**实际插入时刻**（`created_at`）起算精确 TTL（修复“加锁前起算导致插入即过期”的边界）。`ttl == 0` 明确返回 `InvalidInput`。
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
  Moka 对同一 key 的 `and_compute_with` 调用用 key-level 锁严格串行化：仅第一个观察空槽的调用执行 `Op::Put`，返回 `CompResult::Inserted` → `true`；所有并发/后续调用观察已存在条目返回 `Op::Nop`，得 `CompResult::Unchanged` → `false`，且 `Nop` 不会刷新原 TTL。**Nonce 缓存不设置 `max_capacity`**，避免容量压力下驱逐尚未到期的 Nonce（安全关键集合不静默淘汰）；过期条目由 Moka 过期策略回收。
- 50 协程 `Barrier` 同时提交相同 `(app_id, nonce)`：严格 1 次 `true`、49 次 `false`；TTL 过期后、不同 `app_id`、不同 nonce 均可正常放行。
- 速率限制：`DashMap<String, RateLimitBucket>` 按 `bucket_key` 固定窗口计数；同 shard 写锁保护的 `Entry` 守卫内同步完成读改写，无 await 持锁、无死锁；返回 `RateLimitDecision{allowed, remaining, reset_after_ms}`。每 256 次调用（在任何 entry guard 获取前）执行一次 `retain` 清扫已过期窗口的 bucket，避免高基数 key 内存长期驻留（单元测试验证清扫后仅剩活跃 bucket）。
- 在线会话：`DashMap<(Uuid, Uuid), CachedSession>` 以 `(app_id, session_id)` 索引，每次 upsert 分配递增 `generation` 与绝对到期时间；读取/列举发现过期时使用 `DashMap::remove_if` 仅在 `generation` 仍匹配时删除，避免误删并发刚续期的新快照；`list_online_sessions(app_id)` 仅返回该应用有效快照并按 `session_id` 排序。
- 实时广播：`DashMap<Uuid, broadcast::Sender<SessionPushEvent>>` 按 `app_id` 分频道；订阅时先清理由 `receiver_count() == 0` 的废弃 channel 再 `entry` 创建/订阅（受 shard 锁保护，避免并发订阅丢失）；`publish` 对无订阅者的 `app_id` 不创建 channel，若 channel 已无接收者则在持有 entry 锁时移除；同一应用多订阅者均可收到 `Kick`/`Announcement`，不同 `app_id` 严格隔离。

### 2.6 租户隔离、父行归属与会话轮换
- 除任务书明确签名的 `ApplicationRepo::load_app_keypairs(app_id)`（内部密钥加载原语，T04 调用前须先完成工作区授权）与平台级 `AdminRepo` 外，所有仓储查询/更新均附加 `workspace_id`（必要时再附加 `app_id`）过滤；跨租户查询返回 `None`/`NotFound`，更新影响 0 行不会泄露存在性。
- **父行归属校验**：`create_subject` 校验应用属于该 workspace；`create_device_binding`/`create_active_session` 校验 entitlement（及 device↔entitlement）属于同一 `(workspace_id, app_id)`；`add_blacklist_entry`/`append_audit_log` 指定 `app_id` 时校验应用属于该 workspace；`create_license_keys_batch` 已校验应用归属。避免写入跨租户自相矛盾的引用行。
- 卡密状态流转仅允许：`unused → frozen/revoked`、`frozen → unused/revoked`、`redeemed → revoked`（同状态幂等）；`redeemed` 只能经原子核销进入；更新时在 `WHERE` 中固定旧状态防并发状态覆盖。
- 卡密签发校验 `grant_duration_sec`/`grant_uses`/`max_devices`/`max_concurrent` 非负；`create_entitlement` 校验 `remaining_uses`/`max_devices`/`max_concurrent` 非负。
- 应用策略更新先计算唯一生效阈值：显式 `hwid_fuzzy_threshold` 优先，否则采用 `Fuzzy{threshold_pct}` 内嵌阈值；两处均校验 1..=100；SQL 只生成一次 `hwid_fuzzy_threshold = ?` 赋值（避免 PostgreSQL 报 `multiple assignments to same column`）；创建应用同样校验并持久化生效阈值。
- 会话令牌轮换使用单条条件 `UPDATE`：同时匹配 `id`、`workspace_id`、`app_id`、旧 `token_hash`、旧 `rotation_seq`、`state = 'online'`，并新增 `expires_at_ms > rotation.now_ms` 拒绝时间上已过期的会话；新 `expires_at_ms` 必须晚于 `rotation.now_ms`；成功后 `rotation_seq = old + 1`，按 `(new token_hash, next_seq)` 精确回读，防止并发轮换泄露后一轮 token hash。旧 token、旧 seq、被踢/过期会话均被拒绝。
- `create_active_session` 要求 `expires_at_ms` 晚于当前时间；`list_active_sessions` 同时过滤 `state = 'online'` 与 `expires_at_ms > now`。
- `update_session_state` 仅允许 `online → kicked/expired`（同状态幂等），禁止 `kicked/expired → online` 复活；更新固定旧状态并校验 `rows_affected`。
- 并发轮换同一旧 token/seq：16 协程 `Barrier` 实测严格 1 成功、15 个 `SessionRotationConflict`，最终 `rotation_seq = 1`。
- `update_device_status`/`update_subject_status`/`update_entitlement_status` 更新时校验状态/`rows_affected`（能检测并发删除），审计日志仍仅有 `append_audit_log` 与 `list_audit_logs` 两个方法，按 `created_at_ms DESC, id DESC` 稳定倒序分页，`id` 重复返回 `AlreadyExists`。

### 2.7 四路审计发现与修复对照

| 审计发现（合并去重） | 严重级别 | 处理 |
|---|---|---|
| PG/MySQL 并发叠加同一权益丢失续期、可复活冻结权益、`rows_affected` 未校验 | High | 行锁 `FOR UPDATE`（PG/MySQL）+ SQLite WAL 重试；`WHERE status IN ('active','expired')`；`rows_affected == 1` 否则 `ConcurrentModification` 回滚；新增 16 卡并发叠加测试与真实 PG/MySQL 验证 |
| PostgreSQL 同时提交 Fuzzy 模式与显式阈值产生重复列赋值报错 | High | 预计算唯一生效阈值，SQL 仅赋值一次；新增策略更新与非法阈值测试；真实 PG 验证 |
| Moka `max_capacity` 淘汰未到期 Nonce | High（state 审计） | 移除容量淘汰；仅按 TTL 过期；零 TTL 拒绝 |
| Nonce TTL 在 key 级锁获取前起算 | Medium | `NonceRecord` 保存完整 `ttl`，`Expiry` 由 Moka `created_at` 起算 |
| 会话时间过期未拦截、可复活、并发轮换覆盖返回 | Medium | 轮换/列表增加 `expires_at_ms > now`；新到期时间校验；状态迁移限制；精确回读；新增测试 |
| 在线会话过期清理 TOCTOU 误删新快照 | Medium | `generation` + `DashMap::remove_if` |
| 限流 bucket / 广播 channel 内存不回收 | Medium | 限流周期 `retain` 清扫；channel 按 `receiver_count() == 0` 回收，无订阅者 publish 不分配 |
| MySQL 默认 ci 排序规则与 SQLite/PG 不一致 | Medium | MySQL 表级 `utf8mb4_bin`；真实 MySQL 大小写 slug/黑名单验证 |
| MySQL 忽略 `CREATE INDEX IF NOT EXISTS` 导致重放失败 | Medium | `SchemaManager::has_index` 目录查询后跳过已存在索引；真实 MySQL 删除账本重放验证 |
| 核销重试固定次数、字符串分类不稳健 | Medium | 10 秒总预算 + 80 次上限；指数退避 + 抖动；补充瞬态锁错误模式；保留最后底层错误 |
| 叠加时不校验卡密/权益类型兼容 | Medium | 同族类型才可叠加，否则 `InvalidInput` 回滚且卡密保持 `unused`；新增测试 |
| 发卡/权益数值可为负 | Low | 批次与权益创建统一拒绝负值；新增测试 |
| 写入路径未校验父行租户归属 | Low | subject/device/session/blacklist/audit 均补 `(workspace_id, app_id)` 归属校验 |
| `NewAdminUser` Debug 泄露 TOTP 明文 | Low | 手写 `Debug` 打码 `[REDACTED]`；测试覆盖 |
| 枚举别名 `key_only`/`lifetime` 缺失 | Low | 读取端增加别名；保留协议规范 snake_case 作为写入值 |
| DDL 默认值缺失、实体 `CHAR` 元数据不一致 | Low | 迁移补默认值；实体补 `Char(Some(36))`/`Char(Some(64))` |
| 嵌入式 Fuzzy 阈值绕过 1..=100 校验 | Low | 创建/更新统一校验内嵌与显式阈值 |
| 测试索引检查不全、仅 SQLite | Low | 测试校验全部 23 个索引 + 唯一性 + 列顺序 + `synchronous`/`busy_timeout`；新增可选外部 PG/MySQL 契约测试并完成真实实例验证 |
| 报告“任何错误路径均回滚，不会出现卡密已核销但权益未发放”过强、“memory 不设置 WAL”表述不精确 | Info | 叠加回写已严格检查 `rows_affected == 1` 并回滚，断言现涵盖叠加路径；§2.2 改写为精确描述（连接选项不对内存库设 WAL，初始化 PRAGMA 返回 `memory` 不报错）；提交响应丢失的 at-most-once 恢复语义作为已知取舍保留 |

**未变更的已知设计取舍（非缺陷）**：
- `list_blacklist_entries` 返回含已过期条目的历史记录；`find_blacklist_match` 严格过滤过期项（过期条目永不命中）。若后台仅需生效列表可在 T04 增加过滤参数。
- 在线会话过期项仅在同一 `app_id` 被 `get`/`list` 或 `remove` 时惰性清理，无全局后台清扫（已用 generation 防止误删）；长期运行若需强制回收可加周期任务。
- 提交阶段极端“已提交但响应丢失”无法区分：实现为 at-most-once，不会重复发放；调用方重试会得到 `LicenseKeyAlreadyRedeemed`，可在 T04 增加对账/幂等查询。
- `load_app_keypairs(app_id)` 按任务书签名不带 `workspace_id`，T04 必须先完成应用归属授权再调用。
- `Duration` 与 `Subscription` 叠加兼容且保留既有权益 `kind`；`plan_code` 沿用既有权益值，升级套餐卡可在 T04 明确定义迁移规则。

---

## 3. 集成与单元测试清单

| # | 测试 | 覆盖要点 |
|---|---|---|
| 1 | `test_migrations_idempotent_and_sqlite_wal` | 临时文件 SQLite 连续两次 `connect_and_migrate` 幂等；`PRAGMA journal_mode = wal`、`foreign_keys = 1`、`synchronous = 1`、`busy_timeout = 5000`；10 张表、全部 23 个索引名称、3 个代表索引的唯一性与列顺序 |
| 2 | `test_application_keys_envelope_encrypted_at_rest` | 原始 `sign_priv_key_enc`/`kex_priv_key_enc`：`v1:k1:` 前缀、密文及解码 payload 不含原始私钥；`load_app_keypairs` 解密后完成 `seal_request → open_request → seal_response → open_response`；`Debug` 脱敏；错误 AAD 上下文失败；Admin TOTP 加密/轮换/解密；`NewAdminUser` Debug 打码；Fuzzy+显式阈值策略更新只生效一个阈值、非法内嵌阈值被拒 |
| 3 | `test_license_key_concurrent_redemption_prevents_double_spend` | 文件 SQLite 50 协程 `Barrier` 竞争同一 30 天卡密：严格 1 成功/49 失败；卡密 `redeemed` 且归属赢家；`entitlements` 仅 1 行、时长恰 30 天；顺序叠加续期 +30 天；旧卡密重放不延长；次数卡 100 次 |
| 4 | `test_workspace_isolation_enforced` | Workspace A 无法查询/列举/读取/冻结/作废/核销 B 的应用与卡密（含错配三元组）；B 卡密保持 `unused` 无权益；A 无法以 B 应用发批次；B 自身可正常核销 |
| 5 | `test_session_token_rotation_and_kick` | 设备绑定/活跃列表/解绑计数/解绑；会话 `rotation_seq=0`；轮换 `0→1→2`；旧 token/旧 seq/错误 token 拒绝且状态不变；`kicked` 后不可轮换、活跃列表为空 |
| 6 | `test_in_memory_state_store_concurrent_nonce_replay` | 50 协程 `Barrier` 并发相同 `(app_id, nonce)` 严格 1 true/49 false；再次重放 false；不同 app/nonce 放行；80ms TTL 过期后重新放行且再次重放被拒 |
| 7 | `test_in_memory_state_store_rate_limit_and_pubsub_kick` | 限流恰放行 `max_requests` 后拒绝、`remaining`/`reset_after_ms` 正确、独立 bucket、短窗口自动重置；在线会话 app 隔离/删除/TTL 过期；多订阅者毫秒级收到 `Kick`；跨 `app_id` 事件隔离；`Announcement` 仅目标应用收到 |
| 8 | `test_blacklist_and_append_only_audit_logs` | IP / HWID 因子 / Subject 黑名单增删查、作用域（应用/全局）、过期不命中、跨租户隔离、列表过滤；审计仅追加（重复主键拒绝）、倒序分页（offset/limit 逐页校验）、应用过滤与租户隔离 |
| 9 | `test_sqlite_memory_mode_connects_without_wal_error`（附加） | `sqlite::memory:` 初始化不因 WAL 报错、迁移成功、`journal_mode=memory`、`foreign_keys=1` |
| 10 | `test_concurrent_stacking_of_distinct_keys_is_atomic`（新增） | 16 张不同 7 天卡 `Barrier` 并发叠加同一既有权益全部成功；最终到期时间 = base + 16 × 7 天；全部卡密 `redeemed`；仅 1 个权益 |
| 11 | `test_entitlement_stacking_rules_and_grant_validation`（新增） | 异类卡（UsageCount→Duration）叠加被 `InvalidInput` 拒绝且卡密保持 `unused`、权益不变；负时长/负次数/负剩余次数拒绝；跨租户 subject/blacklist/device binding 父行归属拒绝 |
| 12 | `test_session_expiry_and_concurrent_rotation`（新增） | 过期时间新建会话被拒；时间已过期但 `state=online` 的会话轮换被 `SessionRotationConflict` 拒绝；新到期时间非未来被拒；过期会话不列入活跃；16 协程并发同一旧 token/seq 轮换严格 1 成功/15 冲突；`kicked → online` 被拒 |
| 13 | `test_external_database_backends_when_configured`（新增，可选） | 仅当设置 `LIZEN_TEST_POSTGRES_URL`/`LIZEN_TEST_MYSQL_URL` 时运行；验证首次/二次迁移、删账本后索引重放、大小写敏感 slug/黑名单、Fuzzy+显式阈值策略更新、16 卡并发叠加无丢失。未设置环境变量时 no-op，默认 SQLite 验收自包含 |

**单元测试（`lizen-storage` lib）**：
- `state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels`
- `state::memory::tests::expired_rate_limit_buckets_are_swept`

**稳定性与动态验证**：
- SQLite 集成测试（13 项）连续 10 次重复运行全部通过（并发双花、并发叠加、并发轮换、并发 Nonce 均稳定）。
- 真实 PostgreSQL 16.15（`postgres:16.15-alpine`）与 MySQL 8.0.46（`mysql:8.0`）临时容器上运行 `test_external_database_backends_when_configured`，连续 3 次全部通过；验证后容器已停止并删除。MySQL `information_schema.TABLES` 实测 `workspaces`/`applications`/`blacklist_entries` 的 `TABLE_COLLATION` 均为 `utf8mb4_bin`。

---

## 4. 验收命令与完整输出

> 环境说明：本会话沙箱对 `~/.cargo/registry` 写入受限，故在执行任务书命令前额外导出了 `CARGO_HOME=/tmp/lizen-cargo-home`（仅影响 Cargo 缓存位置，不改变任何命令语义与仓库内容）；`PATH="$HOME/.cargo/bin:$PATH"` 按任务书导出。以下为修复后重新执行的真实完整输出（退出码均为 `0`）。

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

核对：全部 27 个文件位于 `Allowed Paths`；不含 `web/`、`crates/lizen-proto/` 或任何 `Forbidden Paths`。

### 4.2 `cargo test --workspace`（退出码 0）

```text
   Compiling lizen-payments v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-payments)
   Compiling lizen-cloudfn v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-cloudfn)
   Compiling lizen-storage v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-storage)
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.89s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/31ef8c23c7a37408/out/lizen_cloudfn-31ef8c23c7a37408)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/dcabe5b92417e475/out/lizen_domain-dcabe5b92417e475)

running 3 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test tests::supports_proto_v1 ... ok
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
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_custom_weights_and_mode_serde ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/build/lizen-sdk-core/31c32f99970a259d/out/lizen_sdk_core-31c32f99970a259d)

running 1 test
test tests::sdk_uses_proto_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/build/lizen-server/6276d1d93028d2e3/out/lizen-6276d1d93028d2e3)

running 1 test
test tests::banner_reports_protocol_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-storage/29ee1ad9c465cfbf/out/lizen_storage-29ee1ad9c465cfbf)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/build/lizen-storage/4fa1a02512d617ce/out/t03_storage-4fa1a02512d617ce)

running 13 tests
test test_external_database_backends_when_configured ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_workspace_isolation_enforced ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s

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
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.40s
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

核对：`lizen-proto` 依赖树中无任何 IO 或 async 运行时依赖（无 `tokio`、`sqlx`、`sea-orm`、`axum`、`reqwest`、`hyper`、`async-std`、`moka`、`dashmap`、`tracing`、`futures`、`async-trait`）。

### 4.6 真实外部数据库契约测试（补充动态验证，已清理临时容器）

```text
$ LIZEN_TEST_POSTGRES_URL="postgres://postgres:postgres@127.0.0.1:55432/lizen_test" \
  LIZEN_TEST_MYSQL_URL="mysql://root:root@127.0.0.1:53306/lizen_test" \
  cargo test -p lizen-storage --test t03_storage test_external_database_backends_when_configured -- --nocapture
running 1 test
test test_external_database_backends_when_configured ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 2.29s
```

（随后又重复运行 3 次均通过；MySQL `TABLE_COLLATION` 查询结果：`applications utf8mb4_bin`、`blacklist_entries utf8mb4_bin`、`workspaces utf8mb4_bin`。）

---

## 5. 任务书核对清单

- [x] 分支 `feat/t03-storage` 基于 `main` 切出，`main` 未改动
- [x] `git diff --name-only main` 不含 `web/`、`crates/lizen-proto/` 或任何 Forbidden Path
- [x] `lizen-domain`：协议枚举 100% 复用、12 个领域枚举、10 个核心结构体、`DomainError`、全部异步端口 Trait
- [x] `lizen-storage`：三库兼容迁移（10 表 + 23 索引 + 默认值 + MySQL 排序规则/索引重放幂等）、SQLite WAL 调优、私钥/TOTP 信封加密、原子防双花核销与并发安全叠加、租户/父行隔离、会话过期与令牌轮换、黑名单/审计
- [x] `InMemoryStateStore`：Moka 原子 Nonce 去重（无容量驱逐、TTL 精确）、DashMap 限流清扫、在线会话 generation 防误删、按 `app_id` 隔离广播与 channel 回收
- [x] 任务书 8 项集成测试全部通过（另含内存模式、3 项审计回归测试与可选 PG/MySQL 契约测试，共 13 项集成测试 + 2 项状态层单元测试）
- [x] 四路子代理审计发现的 High/Medium/Low 问题已逐项修复或明确记录为设计取舍（§2.7）
- [x] `cargo test --workspace`、`cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`、`cargo +1.90.0 fmt --all -- --check`、`cargo tree -p lizen-proto -e normal` 全部退出码 0、零错误零警告
- [x] 报告已更新并提交至 `feat/t03-storage`
