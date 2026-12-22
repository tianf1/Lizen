# Lizen 核心数据模型设计（Data Model）

本文档定义 Lizen 的核心关系型数据库表结构、跨数据库兼容规范以及防并发资金账本事务设计。

---

## 1. 三数据库兼容规范（SQLite / PostgreSQL / MySQL）

为确保 `lizen-storage` 中的所有 SeaORM 实体与迁移脚本在 **SQLite、PostgreSQL、MySQL** 三种数据库上行为 100% 一致，强制遵守以下约束：

1. **主键类型**：应用层生成有序 **UUIDv7**，存为定长 `CHAR(36)`（避免 MySQL/SQLite 对原生 `UUID` 类型的差异，且 UUIDv7 具备 B-Tree 顺序写入局部性）。
2. **时间戳**：统一使用 UTC 毫秒整型 `BIGINT`（`created_at_ms`、`expires_at_ms`）或统一 RFC3339/UTC `TIMESTAMP`，推荐关键过期时间与审计时间使用 `BIGINT` UTC 毫秒，彻底规避 MySQL `TIMESTAMP` 2038 年上限及不同驱动的时区解析差异。
3. **JSON 字段**：仅用于非高频过滤的扩展元数据（如硬件因子哈希 Map、配额配置、风控动作参数），跨库使用 `TEXT` / SeaORM `Json` 列，核心过滤与索引列一律展开为标准标量列。
4. **金额字段**：一律采用有符号 `BIGINT` 表示最小货币单位（如人民币分、美元 Cent），严禁使用 `FLOAT`/`DOUBLE`。
5. **SQLite 生产调优**：连接池初始化时自动执行：
   ```sql
   PRAGMA journal_mode = WAL;
   PRAGMA synchronous = NORMAL;
   PRAGMA foreign_keys = ON;
   PRAGMA busy_timeout = 5000;
   ```
6. **多租户隔离预留**：从 `v0.1` 第一天起，所有业务主表均包含 `workspace_id` 字段与联合索引，确保自托管模式零重构平滑升级至 SaaS 平台模式。

---

## 2. 领域实体关系图（ER Diagram）

```mermaid
erDiagram
    WORKSPACES ||--o{ ADMIN_USERS : members
    WORKSPACES ||--o{ APPLICATIONS : owns
    WORKSPACES ||--o{ AGENTS : has
    APPLICATIONS ||--o{ SUBJECTS : owns
    APPLICATIONS ||--o{ LICENSE_KEYS : issues
    APPLICATIONS ||--o{ ENTITLEMENTS : grants
    APPLICATIONS ||--o{ REMOTE_VARS : configures
    APPLICATIONS ||--o{ CLOUD_FUNCTIONS : hosts
    APPLICATIONS ||--o{ RISK_RULES : enforces
    APPLICATIONS ||--o{ WEBHOOK_ENDPOINTS : notifies
    SUBJECTS ||--o{ ENTITLEMENTS : holds
    ENTITLEMENTS ||--o{ DEVICE_BINDINGS : binds
    ENTITLEMENTS ||--o{ ACTIVE_SESSIONS : runs
    AGENTS ||--o{ AGENT_LEDGER_ENTRIES : records
    APPLICATIONS ||--o{ PAYMENT_ORDERS : sells
    PAYMENT_ORDERS ||--o| LICENSE_KEYS : fulfills
```

---

## 3. 核心表结构明细

### 3.1 租户与管理员（v0.1 建表，v1.0 开启多租户注册）

- **`workspaces`**
  - `id` PK (`CHAR(36)`), `slug` UK, `name`, `plan_tier` (`self_hosted` / `free` / `pro` / `enterprise`), `quota_json`, `status`, `created_at_ms`
- **`admin_users`**
  - `id` PK, `workspace_id` FK (可空表示平台超管), `email` UK, `password_hash` (Argon2id), `role` (`platform_admin` / `owner` / `developer` / `agent`), `totp_secret_enc`, `passkey_creds_json`, `status`, `created_at_ms`

### 3.2 应用与密钥配置（v0.1）

- **`applications`**
  - `id` PK, `workspace_id` FK, `name`, `slug`, `status`
  - `auth_mode`: `key_only` | `account` | `hybrid`
  - `heartbeat_mode`: `http` | `websocket`
  - `heartbeat_interval_sec`: `INT` (默认 `45`)
  - `hwid_match_mode`: `strict` | `fuzzy`
  - `hwid_fuzzy_threshold`: `SMALLINT` (默认 `70`)
  - `concurrency_policy`: `reject_new` | `evict_oldest`
  - `unbind_max_count`: `INT`, `unbind_deduct_sec`: `BIGINT`（换绑扣时）
  - `offline_lease_max_sec`: `BIGINT`（0 表示禁用离线租约）
  - `sign_pub_key` (32B Base64URL), `sign_priv_key_enc` (信封加密)
  - `kex_pub_key` (32B Base64URL), `kex_priv_key_enc` (信封加密)
  - `latest_version`, `min_supported_version`, `download_url`, `announcement_md`
  - 唯一索引：`(workspace_id, slug)`

### 3.3 统一“主体 + 权益”与卡密体系（v0.1）

- **`subjects`**（统一抽象“单卡密匿名主体”与“注册账号”）
  - `id` PK, `workspace_id`, `app_id` FK
  - `subject_type`: `anonymous_key` | `registered_user`
  - `username` (可空), `email` (可空), `password_hash` (Argon2id，可空)
  - `status`: `active` | `frozen` | `banned`
  - `ban_reason`, `created_at_ms`, `last_login_at_ms`
  - 唯一索引：`(app_id, username)`（仅注册用户非空时）

- **`entitlements`**（核心授权权益，设备与会话统一挂载于此）
  - `id` PK, `workspace_id`, `app_id` FK, `subject_id` FK
  - `plan_code`（支持同一软件分基础版/专业版等套餐）
  - `kind`: `duration` | `quota_count` | `lifetime`
  - `expires_at_ms` (可空，时长卡截止时间)
  - `remaining_uses` (`BIGINT`，次数卡剩余次数)
  - `max_devices` (`INT`，默认 1), `max_concurrent` (`INT`，默认 1)
  - `unbind_used_count` (`INT`, 默认 0)
  - `status`: `active` | `frozen` | `expired` | `revoked`
  - `custom_meta_json`
  - 索引：`(app_id, subject_id)`、`(app_id, status, expires_at_ms)`

- **`license_keys`**（卡密资产表，**不存明文防脱库**）
  - `id` PK, `workspace_id`, `app_id` FK
  - `key_hash` (`CHAR(64)` UK，存 `SHA-256(key + app_id)`)
  - `key_prefix` (`VARCHAR(16)`，如 `LZN-A9F2-...` 用于后台检索展示)
  - `batch_id` (`CHAR(36)`，批次号，支持按批次冻结/作废/导出统计)
  - `kind`: `duration` | `quota_count` | `lifetime`
  - `grant_duration_sec` (`BIGINT`), `grant_uses` (`BIGINT`), `plan_code`
  - `max_devices`, `max_concurrent`
  - `agent_id` FK (可空，归属某代理提卡)
  - `status`: `unused` | `redeemed` | `frozen` | `revoked`
  - `redeemed_by_subject_id` FK (可空), `redeemed_at_ms`, `created_at_ms`
  - 索引：`(app_id, batch_id)`、`(app_id, status)`、`(agent_id, status)`

### 3.4 设备绑定与在线会话（v0.1）

- **`device_bindings`**
  - `id` PK, `workspace_id`, `app_id`, `entitlement_id` FK
  - `factor_hashes_json`（结构化多维硬件因子加盐哈希）
  - `device_label`（如 `Windows 11 · x86_64`）
  - `status`: `active` | `unbound` | `blacklisted`
  - `first_seen_at_ms`, `last_seen_at_ms`, `last_ip`
  - 索引：`(entitlement_id, status)`

- **`active_sessions`**（持久化会话真相表，高频心跳与 StateStore 协同）
  - `id` PK, `workspace_id`, `app_id`, `entitlement_id` FK, `device_id` FK
  - `transport`: `http` | `websocket`
  - `token_hash` (`CHAR(64)`), `rotation_seq` (`INT`)
  - `client_ip`, `client_version`, `region_code`
  - `state`: `online` | `kicked` | `expired`
  - `last_heartbeat_at_ms`, `expires_at_ms`
  - 索引：`(app_id, state)`、`(entitlement_id, state)`

### 3.5 云函数与远程变量（v0.2）

- **`remote_vars`**
  - `id` PK, `workspace_id`, `app_id` FK, `var_key`, `is_secret` (`BOOL`), `value_plain_or_enc`, `require_auth` (`BOOL`), `updated_at_ms`
  - 唯一索引：`(app_id, var_key)`
- **`cloud_functions`**
  - `id` PK, `workspace_id`, `app_id` FK, `name`, `code_js`, `memory_limit_mb`, `timeout_ms`, `enabled`, `version`, `updated_at_ms`
  - 唯一索引：`(app_id, name)`
- **`cloud_kv`**
  - `app_id`, `kv_key`, `kv_value_json`, `expires_at_ms` — 复合主键 `(app_id, kv_key)`

### 3.6 风控、黑名单、审计与 Webhook（v0.1 基础审计/黑名单，v0.2 规则引擎与 Webhook）

- **`blacklist_entries`**
  - `id` PK, `workspace_id`, `app_id` (可空表示全局), `target_type` (`ip` | `cidr` | `hwid_factor` | `subject`), `target_value`, `reason`, `expires_at_ms`, `created_at_ms`
- **`risk_rules`**
  - `id` PK, `workspace_id`, `app_id` FK, `rule_type` (`rapid_unbind` | `geo_impossible_travel` | `shared_account` | `brute_force`), `threshold_json`, `action` (`alert` | `freeze` | `ban`), `enabled`
- **`audit_logs`**（仅追加不可修改）
  - `id` PK, `workspace_id`, `app_id`, `actor_type` (`admin` | `agent` | `client` | `system`), `actor_id`, `event_type`, `ip`, `region`, `detail_json`, `created_at_ms`
- **`webhook_endpoints`** & **`webhook_deliveries`**
  - 记录订阅事件、信封加密的 `signing_secret_enc`、投递状态、HTTP 状态码与指数退避 `next_retry_at_ms`

### 3.7 代理分销复式账本与支付发卡（v0.3 / v1.0）

- **`agents`**
  - `id` PK, `workspace_id` FK, `admin_user_id` FK, `parent_agent_id` FK (可空，支持 1–3 级可配树状层级), `level` (`SMALLINT`), `currency` (`CHAR(3)`), `balance_cents` (`BIGINT`), `status`, `allowed_apps_json`, `pricing_rules_json`
- **`agent_ledger_entries`**（不可篡改资金流水表）
  - `id` PK, `workspace_id`, `agent_id` FK
  - `idempotency_key` (`VARCHAR(128)` UK，防止并发重复入账/扣款)
  - `entry_type`: `topup` | `draw_key` | `commission` | `refund` | `adjust`
  - `amount_cents` (`BIGINT`，正入负出)
  - `balance_after_cents` (`BIGINT`，快照对账)
  - `ref_type`, `ref_id`（关联支付订单或卡密批次）, `created_at_ms`
- **`payment_channels`**
  - `id` PK, `workspace_id` FK, `provider` (`alipay` | `wechat_v3` | `epay` | `stripe` | `webhook`), `config_enc` (信封加密的商户密钥), `enabled`
- **`payment_orders`**
  - `id` PK, `workspace_id`, `app_id` FK, `order_no` UK, `provider`, `provider_trade_no`, `amount_cents`, `currency`, `buyer_contact`, `product_snapshot_json`, `status` (`pending` | `paid` | `delivered` | `refunded` | `closed`), `delivered_key_id` FK (可空), `paid_at_ms`, `created_at_ms`

---

## 4. 关键资金与卡密并发事务约束

1. **卡密核销防并发双花**：核销事务中执行带状态条件的原子更新 `UPDATE license_keys SET status = 'redeemed', redeemed_by_subject_id = ? WHERE id = ? AND status = 'unused'`，检查 `rows_affected == 1` 后再增加 `entitlements` 时长/次数，防止同一张卡密在并发请求下被重复充值。
2. **代理扣款与支付回调幂等**：
   - 先插入 `agent_ledger_entries`（依赖 `idempotency_key` 唯一约束拦截重复请求），或在同一数据库事务中锁定 `agents` 行并校验 `balance_cents + amount_cents >= 0` 后更新余额并写入流水。
   - 支付异步回调验签通过后，通过条件更新 `WHERE order_no = ? AND status = 'pending'` 保证单笔订单最多发卡/入账一次。
