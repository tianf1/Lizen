# Task T12：规则风控引擎（Risk Engine）与离线 IP 地理库（Offline GeoIP）

- **目标分支**：`feat/t12-risk-engine`（基于最新 `main` 切出）
- **前置依赖**：`T01`–`T11` 及 `T11b` 均已验收合并入 `main`
- **里程碑定位**：本任务是 **Lizen `v0.2` 的第二张核心任务单**，落地 `docs/data-model.md` §3.6 规划的可配置规则风控引擎（`rapid_unbind` 高频换绑、`geo_impossible_travel` 异地瞬移登录、`shared_account` 共享账号异常、`brute_force` 凭据爆破自动处置）以及零外网依赖的离线 MaxMind `.mmdb` 地理库解析，并自动点亮 `v0.1` 预留的 `active_sessions.region_code` 与 `audit_logs.region` 字段。未配置 `.mmdb` 时优雅降级为 no-op，**100% 保持单文件零配置开箱即用体验**。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`（§3 单向依赖边界）
  - `docs/data-model.md`（§1 三库兼容规范、§3.6 `risk_rules` / `blacklist_entries` / `audit_logs`）
  - `crates/lizen-storage/src/migrations/m20261230_000002_create_v02_cloudfn_schema.rs`（v0.2 跨库迁移与 `manager.has_index` 守卫范式）
  - `crates/lizen-storage/src/store/cloudfn.rs`（非 SQLite `.lock_exclusive()` 配额串行化范式）
  - `crates/lizen-domain/src/services/licensing.rs` & `session.rs`
  - `crates/lizen-server/src/state.rs`（`NetworkEnrichingSecurityRepo` 装饰器）与 `admin_cloudfn.rs`（Admin REST 风格）

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`、`Cargo.lock`（**仅允许新增 `maxminddb = "0.35.0"`**，严禁引入其他非必要第三方 Crate！）
- `crates/lizen-domain/src/lib.rs`
- `crates/lizen-domain/src/error.rs`
- `crates/lizen-domain/src/risk.rs`（新增：GeoIP 端口、风控模型/枚举/阈值校验）
- `crates/lizen-domain/src/ports.rs`
- `crates/lizen-domain/src/services/mod.rs`
- `crates/lizen-domain/src/services/risk.rs`（新增：`RiskService` 规则引擎、Haversine 计算、有界内存滑窗追踪器、动作执行）
- `crates/lizen-domain/src/services/licensing.rs`
- `crates/lizen-domain/src/services/session.rs`
- `crates/lizen-domain/src/services/wire_gateway.rs`
- `crates/lizen-storage/src/entities.rs`
- `crates/lizen-storage/src/migrations/mod.rs`
- `crates/lizen-storage/src/migrations/m20261231_000003_create_v02_risk_schema.rs`（新增）
- `crates/lizen-storage/src/store/mod.rs`
- `crates/lizen-storage/src/store/risk.rs`（新增：`RiskRepo` 实现）
- `crates/lizen-storage/tests/t03_storage.rs`
- `crates/lizen-storage/tests/t04_domain_services.rs`
- `crates/lizen-server/Cargo.toml`（仅新增 `maxminddb.workspace = true`）
- `crates/lizen-server/src/lib.rs`
- `crates/lizen-server/src/config.rs`
- `crates/lizen-server/src/cli.rs`
- `crates/lizen-server/src/error.rs`
- `crates/lizen-server/src/extract.rs`（仅更新测试中 `ServerConfig` 字面量，如有需要）
- `crates/lizen-server/src/geoip.rs`（新增：`MmdbGeoIp` 离线解析适配器 + 最小合规 MMDB 二进制测试）
- `crates/lizen-server/src/state.rs`
- `crates/lizen-server/src/admin_risk.rs`（新增：风控规则与风险事件 Admin REST 接口）
- `crates/lizen-server/tests/t05_server_e2e.rs`（仅补 `ServerConfig` 的 `geoip_db: None` 字段或扩展 `doctor` 断言）
- `crates/lizen-server/tests/t12_risk_e2e.rs`（新增：风控全链路 + GeoIP + `doctor` E2E 测试）
- `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs`（**仅允许在 `start_server()` 的 `ServerConfig` 字面量补 `geoip_db: None` 一行**，严禁改动任何其他测试逻辑！）
- `.github/workflows/ci.yml`（仅在依赖边界守卫正则中追加 `maxminddb`）
- `docs/tasks/T12-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端代码！`T12` 验收合并后再由总架构师安排 `T12b` 或 `v0.2` 后台 UI 接入）**
- **`crates/lizen-proto/**`**（必须保持零 IO、零 async、零 `maxminddb`）
- **`crates/lizen-sdk-core/src/**` 与 `crates/lizen-sdk-core/Cargo.toml`**（必须保持零 `tokio`、零 `openssl`、零 `rquickjs`、零 `maxminddb`）
- **`crates/lizen-cloudfn/**`**
- **`crates/lizen-payments/**`**
- **`sdks/**`**
- **严禁向仓库提交任何真实 MaxMind GeoLite2/GeoIP2 `.mmdb` 二进制文件**（存在 MaxMind EULA / CC BY-SA 与 Apache-2.0 许可冲突，测试必须用纯 Rust 构造最小合规 MMDB v2 字节流！）
- `AGENTS.md`、`SECURITY.md`、`clippy.toml`、`README.md`、`README.zh-CN.md`、`docs/protocol.md`、`docs/architecture.md`、`docs/data-model.md`、`docs/features.md`、`docs/features.zh-CN.md`、`.github/workflows/release.yml`、`deploy/**`

---

## 2. 本机工具链与核心工程红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

1. **依赖边界铁律**：
   - `maxminddb` **仅允许出现在 `crates/lizen-server/Cargo.toml`**（工作区 `Cargo.toml` 声明 `maxminddb = "0.35.0"`，**默认特性为空 `[]`，严禁开启 `mmap` 与 `unsafe-str-decode`**，确保 100% safe Rust，完全满足 `unsafe_code = "deny"`）；
   - `lizen-domain`、`lizen-storage`、`lizen-proto`、`lizen-sdk-core`、`lizen-cloudfn` 绝不依赖 `maxminddb`；领域层仅通过同步 `GeoIpPort` Trait 解耦；
   - `.github/workflows/ci.yml` 的 `lizen-proto` 与 `lizen-sdk-core` 依赖边界守卫正则追加 `maxminddb`，且 `cargo tree -p lizen-domain` 也不得出现 `maxminddb`。
2. **代码质量红线**：
   - 严守工作区 `unsafe_code = "deny"`、`unwrap_used = "deny"`、`missing_debug_implementations = "warn"`、`unreachable_pub = "warn"`、`clippy::pedantic`；
   - 验收必须零警告通过 `cargo +1.90.0 fmt --all -- --check` 与 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`。
3. **跨三库兼容铁律**：
   - `m20261231_000003_create_v02_risk_schema.rs` 必须 100% 兼容 `SQLite` / `PostgreSQL 16` / `MySQL 8.4`（`CHAR(36)` 主键/外键、`BIGINT` UTC 毫秒时间戳、原生 `BOOLEAN`、`TEXT` 存 JSON、`manager.has_index` 守卫建索引、MySQL `utf8mb4_bin` 表后缀 `finish_table`）；
   - `crates/lizen-storage/tests/t03_storage.rs` 中的 `run_external_backend_contract` 必须覆盖 `risk_rules` 与 `risk_events` 的全部 CRUD、配额并发上限与外键 `ON DELETE SET NULL` 行为，确保 CI 的 PG 16 / MySQL 8.4 矩阵真实验证！

---

## 3. 交付物详细规格

### 3.1 v0.2 数据库迁移 #3（`lizen-storage`）

新增 `crates/lizen-storage/src/migrations/m20261231_000003_create_v02_risk_schema.rs`，注册到 `Migrator::migrations()`（排在 `m20261230_000002_create_v02_cloudfn_schema` 之后），创建 2 张表（均使用 `finish_table` 与 `manager.has_index` 守卫）：

1. **`risk_rules`**（对齐 `docs/data-model.md` §3.6）：
   - `id` PK `CHAR(36)`
   - `workspace_id` `CHAR(36)` NOT NULL（FK → `workspaces(id)` `ON DELETE CASCADE`）
   - `app_id` `CHAR(36)` NOT NULL（FK → `applications(id)` `ON DELETE CASCADE`）
   - `name` `VARCHAR(128)` NOT NULL
   - `rule_type` `VARCHAR(32)` NOT NULL（`rapid_unbind` | `geo_impossible_travel` | `shared_account` | `brute_force`）
   - `threshold_json` `TEXT` NOT NULL（强类型 `RiskThreshold` JSON）
   - `action` `VARCHAR(16)` NOT NULL（`alert` | `freeze` | `ban`）
   - `enabled` `BOOLEAN` NOT NULL DEFAULT `true`
   - `created_at_ms` `BIGINT` NOT NULL
   - `updated_at_ms` `BIGINT` NOT NULL
   - 索引：
     - `idx_risk_rules_workspace_app(workspace_id, app_id)`
     - `idx_risk_rules_app_type_enabled(app_id, rule_type, enabled)`
   - 注：**允许同一应用下同一种 `rule_type` 配置多条阶梯规则**（如低阈值 `alert` + 高阈值 `ban`），单应用规则总数硬上限 `RISK_RULES_MAX_PER_APP = 64`。
2. **`risk_events`**（仅追加的风险触发事件日志，供后台独立检索与取证）：
   - `id` PK `CHAR(36)`
   - `workspace_id` `CHAR(36)` NOT NULL（FK → `workspaces(id)` `ON DELETE CASCADE`）
   - `app_id` `CHAR(36)` NOT NULL（FK → `applications(id)` `ON DELETE CASCADE`）
   - `rule_id` `CHAR(36)` NULL（FK → `risk_rules(id)` **`ON DELETE SET NULL`** — 删除规则后保留历史风险事件！）
   - `rule_type` `VARCHAR(32)` NOT NULL
   - `action_taken` `VARCHAR(16)` NOT NULL（`alert` | `freeze` | `ban`）
   - `subject_id` `CHAR(36)` NULL
   - `entitlement_id` `CHAR(36)` NULL
   - `client_ip` `VARCHAR(64)` NULL
   - `region` `VARCHAR(64)` NULL
   - `summary` `VARCHAR(256)` NOT NULL
   - `evidence_json` `TEXT` NOT NULL（结构化证据 JSON，不含任何明文密码/卡密/Token）
   - `created_at_ms` `BIGINT` NOT NULL
   - 索引：
     - `idx_risk_events_workspace_app_created(workspace_id, app_id, created_at_ms)`
     - `idx_risk_events_app_type_created(app_id, rule_type, created_at_ms)`
     - `idx_risk_events_app_subject(app_id, subject_id)`

---

### 3.2 领域契约、GeoIP 端口与规则阈值模型（`lizen-domain`）

新增 `crates/lizen-domain/src/risk.rs`（在 `lib.rs` re-export），包含：

1. **同步离线 GeoIP 端口**：
   - `GeoLocation`：
     - `pub country_code: Option<String>`（ISO 3166-1 alpha-2 大写，如 `"US"`、`"CN"`、`"JP"`）
     - `pub city: Option<String>`（英文城市名，如 `"Tokyo"`、`"San Francisco"`）
     - `pub latitude: Option<f64>`
     - `pub longitude: Option<f64>`
     - `pub fn region_code(&self) -> Option<String>`：返回规范化 `country_code`（UTF-8 安全截断至 `<= 32` 字节，适配 `active_sessions.region_code` `VARCHAR(32)`）。
     - `pub fn region_label(&self) -> Option<String>`：同时存在国家与城市时返回 `"CC/City"`，否则回退 `"CC"` 或 `"City"`（UTF-8 安全截断至 `<= 64` 字节，适配 `audit_logs.region` 与 `risk_events.region` `VARCHAR(64)`）。
     - `pub fn coordinates(&self) -> Option<(f64, f64)>`：仅当经纬度均为有限值且 `(-90.0..=90.0)` × `(-180.0..=180.0)` 时返回 `Some((lat, lon))`。
   - `pub trait GeoIpPort: Send + Sync`：
     - `fn lookup(&self, ip: IpAddr) -> Option<GeoLocation>;`
     - `fn is_loaded(&self) -> bool { false }`（用于 Admin REST 返回 `geoip_loaded` 状态）
     - 默认方法 `fn lookup_str(&self, ip: &str) -> Option<GeoLocation>`：解析 `ip.trim().parse::<IpAddr>()` 后对 `addr.to_canonical()` 调用 `self.lookup(...)`（自动将 IPv4-mapped IPv6 如 `::ffff:1.2.3.4` 规范化为 IPv4）。
   - `NoopGeoIp`（零配置默认实现：`lookup` 返回 `None`，`is_loaded()` 返回 `false`）。
   - `StaticGeoIp`（内置测试/嵌入式内存表实现，内部持有 `HashMap<IpAddr, GeoLocation>`，规范化 `ip.to_canonical()` 查找，`is_loaded()` 返回 `true`）。
2. **风控枚举与强类型阈值**：
   - `RiskRuleType`（`serde(rename_all = "snake_case")`）：`RapidUnbind` | `GeoImpossibleTravel` | `SharedAccount` | `BruteForce`（附 `as_str` / `from_db`）。
   - `RiskAction`（`serde(rename_all = "snake_case")`）：`Alert` | `Freeze` | `Ban`（附 `as_str` / `from_db` 与严重度序 `Ban > Freeze > Alert`）。
   - `RiskThreshold`（强类型枚举或按 `rule_type` 校验的结构体，推荐使用 `#[serde(untagged)]` 或由 handler 按 `rule_type` 精确反序列化校验，禁止跨类型混传无效字段！）：
     - `RapidUnbind { window_sec: u64, max_unbinds: u32, #[serde(default)] ban_ttl_sec: Option<u64> }`
       - 校验：`window_sec` ∈ `60..=604_800`；`max_unbinds` ∈ `1..=1_000`；`ban_ttl_sec` 若 `Some(v)` 则 `v` ∈ `60..=31_536_000`。
     - `GeoImpossibleTravel { window_sec: u64, max_speed_kmh: f64, min_distance_km: f64, #[serde(default)] ban_ttl_sec: Option<u64> }`
       - 校验：`window_sec` ∈ `60..=604_800`；`max_speed_kmh` 必须 `is_finite()` 且 ∈ `100.0..=20_000.0`；`min_distance_km` 必须 `is_finite()` 且 ∈ `50.0..=20_000.0`；`ban_ttl_sec` 同上。
     - `SharedAccount { window_sec: u64, #[serde(default)] max_distinct_ips: Option<u32>, #[serde(default)] max_distinct_devices: Option<u32>, #[serde(default)] ban_ttl_sec: Option<u64> }`
       - 校验：`window_sec` ∈ `60..=604_800`；`max_distinct_ips` 与 `max_distinct_devices` **至少有一项为 `Some`**，且非空值必须 ∈ `1..=1_000`；`ban_ttl_sec` 同上。
     - `BruteForce { window_sec: u64, max_failures: u32, #[serde(default)] ban_ttl_sec: Option<u64> }`
       - 校验：`window_sec` ∈ `10..=86_400`；`max_failures` ∈ `1..=10_000`；`ban_ttl_sec` 同上。
   - `RiskRule`、`CreateRiskRule`、`UpdateRiskRule`、`RiskEvent`、`NewRiskEvent`、`RiskEventQuery`（支持可选 `rule_type`、`action`、`subject_id`、`limit`、`offset` 过滤）。
   - 常量：`RISK_RULES_MAX_PER_APP: u64 = 64`。
3. **新增 `RiskRepo` Trait（`ports.rs`，全部查询强制带 `(workspace_id, app_id)` 租户隔离！）**：
   - `create_risk_rule(&self, input: &CreateRiskRule, max_rules: u64) -> DomainResult<RiskRule>`：
     - **并发安全红线**：必须在数据库事务内校验父 `applications` 行存在（非 SQLite 后端使用 `.lock_exclusive()` 串行化计数与插入，对齐 `set_cloud_kv` 范式），超限返回 `DomainError::RiskRuleLimitExceeded { max_rules }`，父应用不存在或跨工作区返回 `DomainError::NotFound { entity: "application" }`！
   - `get_risk_rule(&self, workspace_id: Uuid, app_id: Uuid, rule_id: Uuid) -> DomainResult<Option<RiskRule>>`
   - `list_risk_rules(&self, workspace_id: Uuid, app_id: Uuid) -> DomainResult<Vec<RiskRule>>`
   - `list_enabled_risk_rules_by_type(&self, workspace_id: Uuid, app_id: Uuid, rule_type: RiskRuleType) -> DomainResult<Vec<RiskRule>>`
   - `update_risk_rule(&self, workspace_id: Uuid, app_id: Uuid, rule_id: Uuid, update: &UpdateRiskRule) -> DomainResult<RiskRule>`（不允许修改 `rule_type`；修改 `threshold` 时必须与现有 `rule_type` 匹配并通过校验！）
   - `delete_risk_rule(&self, workspace_id: Uuid, app_id: Uuid, rule_id: Uuid) -> DomainResult<bool>`
   - `append_risk_event(&self, event: &NewRiskEvent) -> DomainResult<RiskEvent>`（仅追加，无修改/删除接口）
   - `list_risk_events(&self, workspace_id: Uuid, app_id: Uuid, query: &RiskEventQuery) -> DomainResult<Vec<RiskEvent>>`（按 `created_at_ms DESC, id DESC` 倒序分页）
4. **新增 `DomainError` 变体与稳定错误码（`error.rs`、`wire_gateway.rs`、`lizen-server/src/error.rs`）**：
   - `RiskBlocked { rule_type: RiskRuleType, action: RiskAction }` → `"RISK_BLOCKED"`（HTTP `403 Forbidden`）
   - `RiskRuleLimitExceeded { max_rules: u64 }` → `"RISK_RULE_LIMIT_EXCEEDED"`（HTTP `403 Forbidden`）

---

### 3.3 规则风控引擎与业务流水线集成（`lizen-domain`）

新增 `crates/lizen-domain/src/services/risk.rs`，实现 `RiskService`（通过 `Arc<RiskService>` 在 `LicensingService` 与 `SessionService` 间共享同一份有界内存状态！）：

1. **统一触发不等式语义（消除任何 `>` / `>=` 歧义！）**：
   所有 `max_*` 阈值统一表示**允许的最大值**，**严格超过（`observed > max_*`）时触发**：

   | `rule_type` | 观测指标 | 触发条件 | 示例 |
   |---|---|---|---|
   | `rapid_unbind` | `(app_id, entitlement_id)` 在 `window_sec` 内的成功换绑次数 | `count > max_unbinds` | `max_unbinds = 2` → 第 1、2 次放行，第 3 次（`3 > 2`）触发 |
   | `geo_impossible_travel` | `(app_id, subject_id)` 相邻两次有效经纬度观测的球面距离 `distance_km` 与估算速度 `speed_kmh` | `0 <= dt_ms <= window_sec * 1000` 且 `distance_km >= min_distance_km` 且 `speed_kmh > max_speed_kmh` | 北京→纽约（~10,987 km）间隔 10 分钟 → `65,922 km/h > 900 km/h` 触发；间隔 20 小时 → `549 km/h <= 900 km/h` 放行 |
   | `shared_account` | `(app_id, subject_id)` 在 `window_sec` 内出现的去重 `client_ip` 数或去重 `device_id` 数 | `distinct_ips > max_distinct_ips` 或 `distinct_devices > max_distinct_devices` | `max_distinct_ips = 2` → 出现第 3 个不同 IP（`3 > 2`）触发 |
   | `brute_force` | `(app_id, client_ip)` 在 `window_sec` 内的认证失败（`InvalidCredentials`）次数 | `failures > max_failures` | `max_failures = 5` → 第 6 次失败（`6 > 5`）触发 |

2. **Haversine 距离与数值安全**：
   - 地球平均半径 `EARTH_RADIUS_KM = 6_371.0088_f64`；导出纯函数 `pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64` 并附独立单测（同点 = `0.0`、北京↔纽约 ≈ `10_980..11_020 km`、对跖点 ≈ `20_015 km`）。
   - `dt_ms = now_ms - prev.observed_at_ms`：
     - 若 `dt_ms < 0`（时钟回拨或乱序）或 `dt_ms > window_ms`，不误报；
     - 计算速度时使用 `effective_secs = (dt_ms as f64 / 1000.0).max(1.0)`，保证 `speed_kmh` 永远有限，**绝不向 `evidence_json` 写入 `NaN` 或 `Infinity`**；
     - 当 `GeoIpPort` 为 `NoopGeoIp`、IP 为私有内网地址或仅配置 Country 库缺失经纬度时，安静跳过并零误报；
     - 观测到有效坐标后更新 `(app_id, subject_id)` 的最近位置快照（避免 `Alert` 规则在用户合法切换地区/VPN 后每次心跳无限重复告警）。
3. **内存有界滑窗追踪器（防 OOM 红线！）**：
   - 追踪器全部使用请求传入的 `now_ms` 计算窗口（**不依赖 `Instant::now()`**，使风控与跨小时异地旅行测试完全确定、毫秒级执行、零 `sleep` 抖动）；
   - 每个追踪表必须设定键上限（如 `MAX_TRACKED_KEYS = 50_000`），写入时周期性/超限时清理过期键，超上限时淘汰最旧条目；单键时间戳队列上限（如 `MAX_EVENTS_PER_KEY = 1_024`），防止攻击者轮换大量 IP 或高频失败触发服务端内存膨胀。
4. **动作执行与防定向锁死 DoS 安全红线（极其关键！）**：
   - 当同一次请求命中多条同类型规则时：
     - 按严重度选出最强动作（`Ban` > `Freeze` > `Alert`）；
     - 为每条命中的规则记录一条 `risk_events` + `audit_logs`（`actor_type = System`, `event_type = "risk.triggered"`, `ip = Some(client_ip)`, `region = geo_region_label`）；
     - 仅执行一次最强处置动作，避免重复写库或重复踢人。
   - **主体级规则（`rapid_unbind`、`geo_impossible_travel`、`shared_account`）**：
     - `Alert`：记录事件与审计，返回 `Allowed` 放行。
     - `Freeze`：调用 `licensing.update_subject_status(..., SubjectStatus::Frozen, Some(&reason))`；遍历该 subject 全部 entitlements，调用 `sessions.kick_sessions_by_entitlement(...)` 并清理 `StateStore` 在线缓存 + 广播 `SessionPushEvent::kick`；返回 `Err(DomainError::RiskBlocked { rule_type, action: Freeze })`。
     - `Ban`：调用 `licensing.update_subject_status(..., SubjectStatus::Banned, Some(&reason))`；踢出该 subject 全部在线会话（DB + `StateStore` + WS 广播）；若 `client_ip` 非空且 `security.find_blacklist_match(workspace_id, Some(app_id), Ip, client_ip, now_ms)` 为 `None`，自动插入 `BlacklistTargetType::Ip` 黑名单条目（`app_id = Some(app_id)`，`expires_at_ms` 按 `ban_ttl_sec` 计算，未设则永久）；返回 `Err(DomainError::RiskBlocked { rule_type, action: Ban })`。
   - **IP 级未认证规则（`brute_force`）— 严禁定向锁死受害者账号！**：
     - 未认证攻击者可随意填任意合法用户的 `username` 发送错误密码，因此 **`brute_force` 绝对禁止冻结或封禁目标 `subject_id`**！
     - `Alert`：记录 `risk_events`（`subject_id = None`）与审计，返回 `Allowed`（由调用方原样返回 `InvalidCredentials`）。
     - `Freeze`：对 `client_ip` 自动加入应用级临时 IP 黑名单（`expires_at_ms = Some(now_ms + ban_ttl_sec.unwrap_or(window_sec) * 1000)`，已存在活跃条目则跳过重复插入），返回 `Err(DomainError::RiskBlocked { rule_type: BruteForce, action: Freeze })`。
     - `Ban`：对 `client_ip` 自动加入应用级 IP 黑名单（`expires_at_ms = ban_ttl_sec.map(|s| now_ms + s * 1000)`，未设则永久，已存在活跃条目则跳过重复插入），返回 `Err(DomainError::RiskBlocked { rule_type: BruteForce, action: Ban })`。
5. **在 `LicensingService` 与 `SessionService` 中的精确挂载点（含安全先后顺序！）**：
   - 保持 `SessionService::new(...)` 与 `LicensingService::new(...)` / `with_hasher(...)` **100% 向后兼容**；新增 builder 方法：
     - `SessionService::with_geoip(mut self, geoip: Arc<dyn GeoIpPort>) -> Self`
     - `SessionService::with_risk(mut self, risk: Arc<RiskService>) -> Self`
     - `LicensingService::with_geoip(mut self, geoip: Arc<dyn GeoIpPort>) -> Self`（同步转发给内部 `self.session_service`！）
     - `LicensingService::with_risk(mut self, risk: Arc<RiskService>) -> Self`（同步转发给内部 `self.session_service`！）
   - **挂点 1 — `SessionService::issue_session`**：
     - 当发生换绑（`apply_rebind_atomic` 成功）后、创建新会话前：调用 `risk.on_rebind(...)`，若返回 `RiskBlocked` 则立即返回错误，**不签发新会话**；
     - 创建新会话前：调用 `risk.on_authenticated_activity(...)` 评估 `geo_impossible_travel` 与 `shared_account`（传入 `subject.id`, `entitlement.id`, `Some(device_id)`, `client_ip`, `now_ms`），若任一返回 `RiskBlocked` 则立即返回错误，**不签发新会话**；
     - 签发新会话时：`NewActiveSession.region_code = self.geoip.lookup_str(&params.client_ip).and_then(|loc| loc.region_code())`（真实落库到 `active_sessions.region_code`！）。
   - **挂点 2 — `SessionService::heartbeat`（关键防未认证 DoS 顺序！）**：
     - **严禁在校验 `session_token` 之前触发风控！** 必须在 `self.sessions.rotate_session_token(&rotation).await` **成功之后**、返回 `HeartbeatOutput` 之前，调用 `risk.on_authenticated_activity(...)`（传入 `subject.id`, `entitlement.id`, `Some(rotated.device_id)`, `&input.client_ip`, `input.now_ms`）；
     - 若返回 `RiskBlocked`（`Freeze`/`Ban`），`RiskService` 已冻结/封禁 subject 并踢出刚轮换的会话，心跳直接返回 `Err(DomainError::RiskBlocked { ... })`，**绝不将新 `session_token` 返回给客户端**！
     - 既保证未认证伪造心跳绝不能触发任何风控规则，又保留原有 `session.token_clone_detected` 检测 100% 不受影响，且并发心跳竞争时仅胜出的那一次轮换会触发风控计数！
   - **挂点 3 — `LicensingService` 认证失败（`brute_force`）**：
     - 在 `activate_with_license_key`（未知卡密 `InvalidCredentials`）、`login_with_account`（未知用户名或错误密码 `InvalidCredentials`）、`recharge_account_with_key`（无效 session/密码/卡密 `InvalidCredentials`）的失败路径上调用 `risk.on_auth_failure(workspace_id, app.id, &input.client_ip, reason, input.now_ms)`；
     - 若 `risk.on_auth_failure` 返回 `Err(DomainError::RiskBlocked { .. })`（即触发 `Freeze`/`Ban`），向上透传 `RiskBlocked`；若返回 `Ok(())`（无规则或仅 `Alert`），保持原样返回 `Err(DomainError::InvalidCredentials)`！

---

### 3.4 离线 GeoIP 适配器、CLI 配置、审计自动补全与 Admin REST（`lizen-server`）

1. **`crates/lizen-server/src/geoip.rs`（`MmdbGeoIp`）**：
   - 使用 `maxminddb = "0.35.0"`（默认无特性，100% safe Rust，`Reader<Vec<u8>>` 天然 `Send + Sync`）；
   - `MmdbGeoIp::from_file(path: &Path) -> Result<Self, String>`：`Reader::open_readfile(path)`；
   - `MmdbGeoIp::from_bytes(bytes: Vec<u8>) -> Result<Self, String>`：`Reader::from_source(bytes)`；
   - `lookup(&self, ip: IpAddr) -> Option<GeoLocation>`：
     - 使用 `maxminddb 0.35.0` API：`let lookup = self.reader.lookup(ip).ok()?;`
     - `let city = lookup.decode::<maxminddb::geoip2::City<'_>>().ok()??;`
     - 提取 `city.country.iso_code`（大写规范化）、`city.city.names.english`、`city.location.latitude`、`city.location.longitude`；若四项全为 `None`，返回 `None`。
   - `is_loaded(&self) -> bool { true }`；
   - **纯 Rust 最小合规 MMDB v2 单测**：在 `geoip.rs` 的 `#[cfg(test)]` 中用纯 Rust 编写最小合规 MaxMind DB v2.0 测试构造器（约 80 行，写入 IPv4 记录含 `country.iso_code`、`city.names.en`、`location.latitude/longitude`），实测：
     - `MmdbGeoIp::from_bytes` 与 `MmdbGeoIp::from_file` 正确解析国家、城市、经纬度及 `region_code`/`region_label`；
     - 未收录 IP 与私有 IP 返回 `None`；
     - 损坏/空文件返回明确错误。
2. **CLI 与 `ServerConfig` 集成（`config.rs`、`cli.rs`、`state.rs`）**：
   - `GlobalArgs` 与 `ServerConfig` 新增可选字段：`--geoip-db` / `LIZEN_GEOIP_DB: Option<PathBuf>`（默认 `None`）；
   - `AppState::new(...)` 保持原有 6 参签名 100% 不变：
     - 若 `config.geoip_db` 为 `Some(path)`，调用 `MmdbGeoIp::from_file(path)`，文件缺失或损坏时 fail-fast 返回 `DomainError::InvalidInput(...)`；
     - 若为 `None`，使用 `Arc::new(NoopGeoIp)`；
   - 新增 `AppState::new_with_geoip(...)`（接收 `geoip: Arc<dyn GeoIpPort>`）供集成测试便捷注入 `StaticGeoIp`；
   - **`NetworkEnrichingSecurityRepo` 同步增强（`state.rs`）**：注入 `geoip: Arc<dyn GeoIpPort>`，在 `append_audit_log` 中当 `enriched.region.is_none()` 且 `enriched.ip` 非空时自动填充 `geoip.lookup_str(ip).and_then(|loc| loc.region_label())`！全站所有审计日志自动具备地理位置标签；
   - 在 `AppState` 中创建一份共享 `Arc<RiskService>`，通过 `.with_geoip(Arc::clone(&geoip)).with_risk(Arc::clone(&risk))` 同时注入 `licensing` 与 `sessions`，保证登录/激活与心跳共享同一份风控状态；
   - **`lizen doctor` 新增 `geoip_db` 检查项（`cli.rs`）**：
     - 未配置 `--geoip-db` / `LIZEN_GEOIP_DB` 时：`ok: true`, `detail: "not configured (GeoIP disabled)"`（绝不影响现有零配置 `doctor` 通过！）；
     - 配置有效 `.mmdb` 时：`ok: true`, `detail: "loaded (<database_type>)"`；
     - 配置缺失或损坏路径时：`ok: false`, `detail: "<错误原因>"`。
3. **Admin REST API（`crates/lizen-server/src/admin_risk.rs`，注册到 `build_router` 的 `admin_routes`）**：
   全部接口要求有效 `AdminContext` + `ensure_app(&state, workspace_id, app_id)` 租户校验 + 写操作审计：
   - `GET /api/v1/admin/apps/{app_id}/risk-rules`
     - 返回 `{ "rules": [RiskRuleDto, ...], "max_rules": 64, "geoip_loaded": bool }`
   - `POST /api/v1/admin/apps/{app_id}/risk-rules`
     - 请求体：`{ "name": "...", "rule_type": "rapid_unbind" | "geo_impossible_travel" | "shared_account" | "brute_force", "threshold": { ... }, "action": "alert" | "freeze" | "ban", "enabled": true }`
     - 严格校验 `name`（trim 后 `1..=128` 字符）与 `threshold`（按 `rule_type` 精确匹配），审计 `risk_rule.created`，返回 `{ "rule": RiskRuleDto }`。
   - `PATCH /api/v1/admin/apps/{app_id}/risk-rules/{rule_id}`
     - 请求体：`{ "name"?: "...", "threshold"?: { ... }, "action"?: "...", "enabled"?: bool }`（不接受修改 `rule_type`）
     - 审计 `risk_rule.updated`，返回 `{ "rule": RiskRuleDto }`。
   - `DELETE /api/v1/admin/apps/{app_id}/risk-rules/{rule_id}`
     - 不存在或跨工作区返回 `404 NOT_FOUND`，审计 `risk_rule.deleted`，返回 `{ "deleted": true }`。
   - `GET /api/v1/admin/apps/{app_id}/risk-events`
     - Query 参数：`rule_type`（可选）、`action`（可选）、`subject_id`（可选 UUID）、`limit`（默认 `50`，范围 `1..=200`）、`offset`（默认 `0`）；
     - 返回 `{ "events": [RiskEventDto, ...], "limit": limit, "offset": offset }`（其中 `evidence` 直接反序列化为 JSON 对象字段返回，而非二次转义字符串）。

---

## 4. 必须包含的自动化测试清单

1. **风控数学与纯领域单测（`lizen-domain`）**：
   - `haversine_km` 精度与边界测试（同点 `0.0`、北京↔纽约、跨 180° 经线、对跖点）；
   - `RiskThreshold` 校验测试（覆盖 4 种规则合法值、超范围、`NaN`/`Infinity`、`SharedAccount` 两项皆空、非法 `ban_ttl_sec`）；
   - `GeoLocation::region_code` / `region_label` UTF-8 截断与 `StaticGeoIp` IPv4-mapped IPv6 规范化测试；
   - 追踪器有界淘汰测试（写入超过上限条目不 OOM、按 `now_ms` 精确窗口滑出）。
2. **离线 MMDB 单测（`lizen-server/src/geoip.rs`）**：
   - 纯 Rust 构造最小合规 MMDB v2 二进制，覆盖 `MmdbGeoIp::from_bytes` / `from_file` 正常解析（国家 + 城市 + 坐标）、未命中返回 `None`、损坏文件返回 `Err`。
3. **存储与三库契约测试（`crates/lizen-storage/tests/t03_storage.rs`）**：
   - 扩展 `run_external_backend_contract`（CI 将在 SQLite、PostgreSQL 16、MySQL 8.4 上全量实跑）：
     - `risk_rules` 创建 / 查询 / 按类型过滤 / 更新 / 删除 / 跨 `workspace_id` 隔离；
     - `risk_rules` 并发创建配额压测（`Barrier` 多并发写 `max_rules = 2`，严格 1 成功其余返回 `RiskRuleLimitExceeded`）；
     - `risk_events` 追加 / 过滤分页 / 删除对应 `risk_rule` 后历史 `risk_events.rule_id` 变为 `None` 且记录保留（验证 `ON DELETE SET NULL` 三库一致！）。
4. **领域服务风控全场景测试（`crates/lizen-storage/tests/t04_domain_services.rs`）**：
   - `rapid_unbind`：`Alert` 放行 + `Freeze` 冻结主体并阻断新会话；
   - `geo_impossible_travel`：北京登录后 10 分钟内从纽约登录或发心跳触发 `Ban`（冻结/封禁主体 + 踢出在线会话 + 广播 WS `Kick` + 自动加 IP 黑名单）；20 小时后从纽约登录正常放行；未配置 GeoIP（`NoopGeoIp`）零误报；
   - `shared_account`：超过 `max_distinct_ips` / `max_distinct_devices` 触发 `Freeze` 并踢出会话；
   - `brute_force`：连续失败超过 `max_failures` 触发 `Ban`（自动将攻击 IP 加入应用黑名单），**必须断言受害者合法 `subject` 状态仍为 `Active`（未被定向锁死）且合法 IP 仍可正常登录！**；
   - 多规则优先级测试：同一类型同时存在低阈值 `Alert` 与高阈值 `Ban`，验证先仅告警、超过高阈值后执行 `Ban`；
   - 伪造错误 `session_token` 的心跳绝不触发 `geo_impossible_travel` 或 `shared_account`（防未认证 DoS 回归测试！）。
5. **端到端 HTTP + Wire + CLI 测试（`crates/lizen-server/tests/t12_risk_e2e.rs`）**：
   - Admin REST `risk-rules` 完整 CRUD + 跨工作区 `404` 隔离 + CSRF 校验 + `geoip_loaded` 状态检查；
   - 注入真实临时 `.mmdb` 文件启动服务端：
     - `lizen doctor --json` 在未配 `--geoip-db` 时 `geoip_db` 为 `ok: true`；配置有效 `.mmdb` 时 `ok: true`；配置不存在/损坏文件时 `ok: false`；
     - Wire v1 激活后验证 `active_sessions.region_code` 与 `audit_logs.region` 均已真实写入地理信息；
     - Wire v1 触发 `geo_impossible_travel` / `brute_force` 后验证 `RISK_BLOCKED` 返回、后续请求被黑名单拦截（`BLACKLISTED`）、`GET /api/v1/admin/apps/{app_id}/risk-events` 返回结构化 `evidence` 与正确分页。

---

## 5. 验收命令（每条必须退出码为 0，完整输出写入 `docs/tasks/T12-report.md`）

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo +1.90.0 fmt --all -- --check
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 tree -p lizen-proto -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|sqlx|reqwest|hyper|axum|sea-orm|rustls|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-proto boundary OK"
cargo +1.90.0 tree -p lizen-sdk-core -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-sdk-core boundary OK"
cargo +1.90.0 tree -p lizen-domain -e normal --prefix none | grep -Eiq '(^|[[:space:]])(sea-orm|axum|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-domain boundary OK"
cargo +1.90.0 test --workspace
python3 deploy/verify-deploy.py
python3 sdks/verify_abi_parity.py
git diff --name-only main
```

---

## 6. 交付报告要求（`docs/tasks/T12-report.md`）

请将以下内容写入 `docs/tasks/T12-report.md` 并随 `feat/t12-risk-engine` 分支提交：
1. 改动文件清单（核对 100% 在 `Allowed Paths` 内，且零触碰 `web/**`、零提交真实 MaxMind `.mmdb` 文件）；
2. 4 类风控规则触发阈值、多规则优先级、有界滑窗策略与 `brute_force` 防定向锁死设计摘要；
3. `MmdbGeoIp` 离线解析实现说明（确认 `maxminddb` 零 `unsafe` 特性）与单二进制体积变化对比（可选）；
4. §5 全部 9 条验收命令的完整原始输出与退出码确认。
