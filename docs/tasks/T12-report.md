# T12 交付报告：规则风控引擎（Risk Engine）与离线 IP 地理库（Offline GeoIP）

- 目标分支：`feat/t12-risk-engine`（基于 `main` 切出）
- 实现范围：v0.2 风控三库迁移（`risk_rules` / `risk_events`）、`GeoIpPort` / `MmdbGeoIp` 离线解析、4 类规则引擎及安全挂载、`active_sessions.region_code` 与 `audit_logs.region` 自动填充、`lizen doctor geoip_db` 诊断、Admin REST API、全部单测/三库契约/E2E 回归。
- 所有编译、格式/lint、测试与验收命令均在局域网测试机 `28426@192.168.5.8` 的 WSL2 `Ubuntu`（用户 `tezzy`，工作目录 `~/lizen-test`）执行；Mac 本地仅做代码编辑、报告编写、`git diff` 与提交。

---

## 1. 改动文件清单（100% 在 Allowed Paths 内）

### 1.1 修改文件（24 个）

| 文件 | 改动摘要 |
|---|---|
| `Cargo.toml` | 工作区新增 `maxminddb = "0.35.0"`（默认无特性） |
| `Cargo.lock` | 由 WSL 解析生成并拉回：新增 `maxminddb 0.35.0`、其必需传递依赖 `ipnetwork 0.21.1` 及 `lizen-server` 依赖链接（共 +19 行） |
| `.github/workflows/ci.yml` | 仅在 `lizen-proto` 与 `lizen-sdk-core` 依赖边界守卫正则追加 `maxminddb` |
| `crates/lizen-domain/src/lib.rs` | 注册 `risk` 模块并 re-export 风控/GeoIP 类型与 `RiskService`、`haversine_km`、`EARTH_RADIUS_KM` |
| `crates/lizen-domain/src/error.rs` | 新增 `RiskBlocked`、`RiskRuleLimitExceeded` 变体 |
| `crates/lizen-domain/src/ports.rs` | 新增 `RiskRepo` Trait（全部方法租户隔离 `(workspace_id, app_id)`） |
| `crates/lizen-domain/src/services/mod.rs` | 注册 `services::risk` 并导出 |
| `crates/lizen-domain/src/services/licensing.rs` | `with_geoip` / `with_risk` builder；激活/登录/充值全部 `InvalidCredentials` 路径接入 `on_auth_failure` |
| `crates/lizen-domain/src/services/session.rs` | `with_geoip` / `with_risk`；换绑后触发 `rapid_unbind`；签发前评估 `geo_impossible_travel` / `shared_account`；`heartbeat` 轮换成功后评估风控；`region_code` 落库 |
| `crates/lizen-domain/src/services/wire_gateway.rs` | `RISK_BLOCKED` / `RISK_RULE_LIMIT_EXCEEDED` 稳定错误码映射 |
| `crates/lizen-storage/src/entities.rs` | 新增 `risk_rules` / `risk_events` SeaORM 实体及别名 |
| `crates/lizen-storage/src/migrations/mod.rs` | 注册 `m20261231_000003_create_v02_risk_schema`（排在 cloudfn 迁移之后） |
| `crates/lizen-storage/src/store/mod.rs` | 注册 `risk` 仓储模块 |
| `crates/lizen-storage/src/store/convert.rs` | 新增 `risk_rule_from_model` / `risk_event_from_model` |
| `crates/lizen-storage/tests/t03_storage.rs` | 新增 SQLite 风控契约测试，并扩展 `run_external_backend_contract`（PG/MySQL 实跑） |
| `crates/lizen-storage/tests/t04_domain_services.rs` | 接入共享 `RiskService`/`GeoIpPort`，新增 6 个风控集成场景测试 |
| `crates/lizen-server/Cargo.toml` | 仅新增 `maxminddb.workspace = true` |
| `crates/lizen-server/src/lib.rs` | 注册 `admin_risk` / `geoip` 模块 |
| `crates/lizen-server/src/config.rs` | `ServerConfig` 新增 `geoip_db: Option<PathBuf>`（默认 `None`） |
| `crates/lizen-server/src/cli.rs` | `GlobalArgs` 新增 `--geoip-db` / `LIZEN_GEOIP_DB`；`doctor` 新增 `geoip_db` 检查 |
| `crates/lizen-server/src/error.rs` | `RiskBlocked` / `RiskRuleLimitExceeded` → HTTP 403 |
| `crates/lizen-server/src/state.rs` | `AppState::new` fail-fast 加载 `.mmdb`；新增 `new_with_geoip`；共享 `RiskService`；`NetworkEnrichingSecurityRepo` 自动填充 `audit_logs.region`；注册风控路由 |
| `crates/lizen-server/tests/t05_server_e2e.rs` | 仅在 2 处 `ServerConfig` 字面量补 `geoip_db: None` |
| `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` | 仅在 `start_server()` 的 `ServerConfig` 字面量补 `geoip_db: None` 一行 |

### 1.2 新增文件（8 个，其中 7 个代码文件 + 本报告）

| 文件 | 说明 |
|---|---|
| `crates/lizen-domain/src/risk.rs` | `GeoLocation`、`GeoIpPort`、`NoopGeoIp`、`StaticGeoIp`、`RiskRuleType`、`RiskAction`、`RiskThreshold`、规则/事件模型、常量及单测 |
| `crates/lizen-domain/src/services/risk.rs` | `RiskService`、Haversine、有界滑窗追踪器、4 类规则评估、优先级处置与防定向锁死逻辑、单测 |
| `crates/lizen-storage/src/migrations/m20261231_000003_create_v02_risk_schema.rs` | `risk_rules` / `risk_events` 跨三库迁移 |
| `crates/lizen-storage/src/store/risk.rs` | `RiskRepo` SeaORM 实现（配额串行化、CRUD、事件查询） |
| `crates/lizen-server/src/geoip.rs` | `MmdbGeoIp` 离线适配器 + 纯 Rust 最小合规 MMDB v2 构造单测 |
| `crates/lizen-server/src/admin_risk.rs` | Admin REST 风控规则/事件接口与 DTO |
| `crates/lizen-server/tests/t12_risk_e2e.rs` | 风控全链路 + GeoIP + `doctor` + Wire v1 E2E（纯 Rust 构造临时 `.mmdb`） |
| `docs/tasks/T12-report.md` | 本交付报告 |

### 1.3 边界核验

- `git diff --name-only main`（Mac 本地，退出码 0）仅列出以下 24 个已跟踪文件，另有上述 7 个新增代码文件处于未跟踪待提交状态，全部位于任务书 Allowed Paths：
  - `.github/workflows/ci.yml`、`Cargo.lock`、`Cargo.toml`
  - `crates/lizen-domain/src/{error,lib,ports}.rs`、`crates/lizen-domain/src/services/{licensing,mod,session,wire_gateway}.rs`
  - `crates/lizen-storage/src/{entities.rs,store/convert.rs,store/mod.rs,migrations/mod.rs}`、`crates/lizen-storage/tests/{t03_storage,t04_domain_services}.rs`
  - `crates/lizen-server/Cargo.toml`、`crates/lizen-server/src/{cli,config,error,lib,state}.rs`、`crates/lizen-server/tests/t05_server_e2e.rs`
  - `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs`
- 零触碰 `web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/src/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`、`sdks/**`、`deploy/**`、`AGENTS.md`、`SECURITY.md`、`clippy.toml`、README/协议/架构/数据模型/features 文档、`.github/workflows/release.yml`。
- 未提交任何真实 MaxMind `.mmdb` 二进制：所有单测/E2E 使用的 `.mmdb` 均在测试运行时由纯 Rust 构造到系统临时目录并在结束时清理。
- `maxminddb` 仅出现在 `crates/lizen-server/Cargo.toml`（经 workspace 继承）；`lizen-server` 依赖树中仅启用 `maxminddb feature "default"`，工作区未开启任何 `mmap` / `unsafe-str-decode` 特性；`lizen-proto`、`lizen-sdk-core`、`lizen-domain` 依赖树守卫均输出边界 OK。
- `Cargo.lock` 差异仅包含 `maxminddb 0.35.0`、其默认特性所需的传递依赖 `ipnetwork 0.21.1` 以及 `lizen-server` 依赖项 `maxminddb`；无其他新增第三方直接依赖。

---

## 2. 风控引擎设计摘要

### 2.1 四类规则统一不等式（`observed > max_*` 才触发）

| 规则 | 观测键 | 观测指标 | 触发条件 |
|---|---|---|---|
| `rapid_unbind` | `(app_id, entitlement_id)` | `window_sec` 内成功换绑次数 | `count > max_unbinds`（`max_unbinds=2` 时第 3 次触发） |
| `geo_impossible_travel` | `(app_id, subject_id)` | 相邻两次有效坐标的 Haversine 距离与估算速度 | `0 <= dt_ms <= window_sec*1000` 且 `distance_km >= min_distance_km` 且 `speed_kmh > max_speed_kmh` |
| `shared_account` | `(app_id, subject_id)` | `window_sec` 内去重 `client_ip` 数 / 去重 `device_id` 数 | `distinct_ips > max_distinct_ips` 或 `distinct_devices > max_distinct_devices` |
| `brute_force` | `(app_id, client_ip)` | `window_sec` 内 `InvalidCredentials` 认证失败次数 | `failures > max_failures`（`max_failures=5` 时第 6 次触发） |

阈值校验：`window_sec`、`max_unbinds`/`max_failures`、`max_speed_kmh`/`min_distance_km`（均要求 `is_finite()`）、`SharedAccount` 至少一项去重上限非空、`ban_ttl_sec ∈ 60..=31_536_000` 均按任务书范围严格校验；`RiskThreshold::from_json_for` 使用 `deny_unknown_fields` 按 `rule_type` 精确反序列化，拒绝跨类型字段混传。

Haversine 使用 `EARTH_RADIUS_KM = 6_371.008_8`；`effective_secs = (dt_ms as f64 / 1000.0).max(1.0)` 保证 `speed_kmh` 始终有限，证据 JSON 绝不出现 `NaN`/`Infinity`；`dt_ms < 0` 或 `> window_ms` 不误报；`NoopGeoIp`、私有/未收录 IP、缺失坐标安静跳过。Geo 规则在观测到有效坐标后更新最近位置快照，避免用户合法切换地区/VPN 后 `Alert` 规则每次心跳重复告警。

### 2.2 多规则优先级与动作执行

- 同一类型可配置多条阶梯规则（如低阈值 `Alert` + 高阈值 `Ban`）；每次评估先收集所有命中规则。
- 按严重度 `Ban > Freeze > Alert` 选出最强动作；对**每条命中规则**各写入一条 `risk_events` 与一条 `audit_logs`（`actor_type=System`、`event_type="risk.triggered"`、`ip=client_ip`、`region=地理标签`、`detail_json` 含 `risk_event_id`/`rule_id`/`action_taken`/`evidence`，不含明文密码/卡密/Token）。
- 仅执行一次最强处置动作，避免重复写库或重复踢人：
  - 主体级 `Alert`：记录后 `Ok(())` 放行。
  - 主体级 `Freeze`：`update_subject_status(Frozen)` → 遍历该 subject 全部 entitlements，`kick_sessions_by_entitlement` 踢出 DB 会话，清理 `StateStore` 在线缓存并广播 `SessionPushEvent::kick` → 返回 `Err(RiskBlocked)`。
  - 主体级 `Ban`：同上但状态为 `Banned`；若 `client_ip` 非空且应用/工作区作用域不存在活跃 IP 黑名单条目，则自动插入 `BlacklistTargetType::Ip` 条目（`expires_at_ms = now_ms + ban_ttl_sec*1000`，未设 TTL 则永久）。
- 挂载顺序（安全红线）：
  - `rapid_unbind`：仅在 `apply_rebind_atomic` 成功之后、新会话创建之前评估；若 `RiskBlocked` 立即返回错误，不签发新会话。
  - `issue_session`：换绑检查通过后、创建新会话前评估 `geo_impossible_travel` / `shared_account`；命中 `Freeze/Ban` 不创建会话。
  - `heartbeat`：**仅在 `rotate_session_token` 成功后**才评估风控；伪造/过期 `session_token` 永远不进入风控；命中 `Freeze/Ban` 时 `RiskService` 已踢出刚轮换的会话，心跳直接返回 `RiskBlocked`，**绝不返回新 `session_token`**；保留原有 `session.token_clone_detected` 检测。
  - `active_sessions.region_code` 在签发新会话时由 `geoip.lookup_str(client_ip).and_then(region_code)` 真实落库。

### 2.3 有界内存滑窗（防 OOM）

- 全部追踪器仅使用请求传入 `now_ms`（不依赖 `Instant::now()`），窗口语义为半开区间 `now - window < timestamp <= now`。
- 四类追踪器：`WindowTracker<(app,entitlement)>`（换绑）、`WindowTracker<(app,client_ip)>`（认证失败）、`ActivityTracker<(app,subject)>`（去重 IP/设备事件）、`GeoTracker<(app,subject)>`（最近有效坐标快照）。
- 上限：`MAX_TRACKED_KEYS = 50_000`、`MAX_EVENTS_PER_KEY = 1_024`；新键写入前先回收 `latest <= now - 7天` 的过期键，仍超限则淘汰 `latest`/`observed_at_ms` 最旧条目；单键队列超上限从队首丢弃最旧时间戳。攻击者轮换大量 IP/设备或高频失败无法使服务端内存无界增长。
- 单测覆盖：超过键上限不 OOM、按键最旧淘汰、单键超过事件上限只保留最新 4 条、窗口精确滑出、时钟回拨不计数。

### 2.4 `brute_force` 防定向锁死（极其关键）

- `brute_force` 的 `RiskEvent` 与 `AuditLog` 始终 `subject_id = None`、`entitlement_id = None`，证据仅含 `observed_failures`/`max_failures`/`failure_reason`/`client_ip` 等，不含用户名/密码。
- 命中 `Freeze`：仅将攻击 `client_ip` 写入应用级临时 IP 黑名单，TTL 取 `ban_ttl_sec.unwrap_or(window_sec)`，已存在活跃条目则跳过重复插入，返回 `RiskBlocked { rule_type: BruteForce, action: Freeze }`。
- 命中 `Ban`：仅将攻击 `client_ip` 写入应用级 IP 黑名单，TTL 取 `ban_ttl_sec`（`None` 为永久），返回 `RiskBlocked { rule_type: BruteForce, action: Ban }`。
- **绝不调用 `update_subject_status` 冻结或封禁被攻击的 `subject_id`**；集成测试对受害者账号断言：6 次定向错误密码后受害者状态仍 `Active`、`ban_reason=None`、受害者合法 IP 使用正确密码仍可正常登录；攻击 IP 即使提供正确密码也被 `BLACKLISTED` 拦截。

---

## 3. `MmdbGeoIp` 离线解析实现说明

- 依赖：`maxminddb = "0.35.0"`，工作区声明无 `features`，`lizen-server/Cargo.toml` 仅 `maxminddb.workspace = true`；`cargo tree -p lizen-server -e features -i maxminddb` 仅显示 `maxminddb feature "default"`，未启用 `mmap` 或 `unsafe-str-decode`，全部 `unsafe_code = "deny"` 约束保持。
- `MmdbGeoIp` 内部持有 `Reader<Vec<u8>>`（`Reader::open_readfile(path)` / `Reader::from_source(bytes)`），天然 `Send + Sync` 且 100% safe Rust。
- `lookup(ip)` 先 `ip.to_canonical()`（IPv4-mapped IPv6 → IPv4），`reader.lookup(...).ok()?` → `decode::<maxminddb::geoip2::City<'_>>().ok()??`，提取 `country.iso_code`（大写规范化）、`city.names.english`、`location.latitude`、`location.longitude`，四项全空返回 `None`；`is_loaded() == true`。
- 未配置 `--geoip-db` / `LIZEN_GEOIP_DB` 时 `AppState` 使用 `Arc::new(NoopGeoIp)`，`geoip_loaded=false`，`doctor` 的 `geoip_db` 项为 `ok:true, detail:"not configured (GeoIP disabled)"`，零配置开箱即用不受影响；配置有效 `.mmdb` 时 `AppState::new` 加载并在损坏/缺失时 fail-fast 返回 `DomainError::InvalidInput`；`doctor` 对有效库输出 `loaded (<database_type>)`，对缺失/损坏输出 `ok:false` 及错误原因。
- `NetworkEnrichingSecurityRepo` 注入 `Arc<dyn GeoIpPort>`，`append_audit_log` 在 `region` 为空且 `ip` 非空时自动填充 `geoip.lookup_str(ip).and_then(region_label)`，全站审计日志自动带地理位置；测试验证 Wire 激活后 `active_sessions.region_code = "CN"` 且 `key.redeemed` 审计 `region = "CN/Beijing"`。
- 单测使用纯 Rust 构造的最小合规 MaxMind DB v2.0 字节流（IPv4 `/24` 二叉搜索树、16 字节分隔区、数据区 Map、metadata 标记、uint16/uint32/uint64/double/array/map 编码），覆盖 `from_bytes`/`from_file`、国家/城市/经纬度解析、未收录/私有 IP 返回 `None`、空/损坏/缺失文件返回 `Err`。E2E 另行用纯 Rust 多记录 `/24` Trie 构造器生成临时 `.mmdb` 文件。
- 单二进制体积变化为可选实测项，本次未单独记录 release 二进制前后对比。

---

## 4. §5 全部验收命令原始输出与退出码

> 执行环境：`28426@192.168.5.8` → WSL2 `Ubuntu`（用户 `tezzy`，工作目录 `~/lizen-test/src`），`CARGO_BUILD_JOBS=3`、`CFLAGS="-std=gnu17"`。以下输出均为测试机实跑原始日志；`fmt` 无输出即无差异。

### 4.1 `cargo +1.90.0 fmt --all -- --check` — 退出码 0

```text

```

### 4.2 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings` — 退出码 0

```text
    Checking lizen-server v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-server)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.44s
```

### 4.3 `lizen-proto` 依赖边界守卫 — 退出码 0

命令：

```bash
cargo +1.90.0 tree -p lizen-proto -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|sqlx|reqwest|hyper|axum|sea-orm|rustls|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-proto boundary OK"
```

输出：

```text
lizen-proto boundary OK
```

### 4.4 `lizen-sdk-core` 依赖边界守卫 — 退出码 0

命令：

```bash
cargo +1.90.0 tree -p lizen-sdk-core -e normal --prefix none | grep -Eiq '(^|[[:space:]])(tokio|openssl|openssl-sys|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-sdk-core boundary OK"
```

输出：

```text
lizen-sdk-core boundary OK
```

### 4.5 `lizen-domain` 依赖边界守卫 — 退出码 0

命令：

```bash
cargo +1.90.0 tree -p lizen-domain -e normal --prefix none | grep -Eiq '(^|[[:space:]])(sea-orm|axum|rquickjs|maxminddb)([[:space:]]|$)' && exit 1 || echo "lizen-domain boundary OK"
```

输出：

```text
lizen-domain boundary OK
```

### 4.6 `cargo +1.90.0 test --workspace` — 退出码 0

```text
   Compiling lizen-domain v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-domain)
   Compiling lizen-storage v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-storage)
   Compiling lizen-cloudfn v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-cloudfn)
   Compiling lizen-payments v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-payments)
   Compiling lizen-server v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-server)
   Compiling lizen-sdk-core v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-sdk-core)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1m 52s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-c462f094ccf4ab72)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cloudfn_security.rs (target/debug/deps/cloudfn_security-088b46c85c8261b6)

running 13 tests
test perf_probe_quickjs_single_execution_latency ... ignored, performance probe: run explicitly with --ignored --nocapture
test test_cross_call_prototype_pollution_is_isolated ... ok
test test_console_log_shared_large_string_args_are_bounded ... ok
test test_async_main_and_thenable_are_rejected ... ok
test test_infinite_recursion_returns_runtime_error_and_process_survives ... ok
test test_kv_operation_limit_value_size_dry_run_and_quota ... ok
test test_cpu_infinite_loop_is_killed_before_300ms ... ok
test test_memory_bomb_is_contained_and_process_survives ... ok
test test_zero_host_permissions_exposed ... ok
test test_exception_classification_regressions ... ok
test test_backpressure_rejects_excess_in_flight_immediately ... ok
test test_aborted_request_holds_slot_until_worker_finishes ... ok
test test_normal_execution_env_ctx_kv_logs_and_ttl ... ok

test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.13s

     Running unittests src/lib.rs (target/debug/deps/lizen_domain-423353a7a27d4b03)

running 19 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test risk::tests::geo_location_coordinates_require_finite_in_range_values ... ok
test risk::tests::risk_action_severity_is_alert_freeze_ban ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test risk::tests::static_geoip_canonicalizes_ipv4_mapped_ipv6 ... ok
test risk::tests::geo_location_region_code_uppercases_and_truncates_utf8_safely ... ok
test risk::tests::thresholds_validate_all_rule_types_and_reject_out_of_range_values ... ok
test risk::tests::threshold_json_parsing_is_strict_per_rule_type ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::risk::tests::activity_and_geo_trackers_are_bounded_and_windowed ... ok
test services::risk::tests::haversine_same_point_beijing_new_york_cross_antimeridian_and_antipode ... ok
test services::risk::tests::trackers_enforce_key_and_event_bounds_with_oldest_eviction ... ok
test services::risk::tests::window_tracker_slides_out_events_precisely_by_now_ms ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 19 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_payments-43a1a49a07a17131)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_proto-39eef5d451a2e3c4)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/deps/protocol_tests-858293022639cf03)

running 20 tests
test hwid_custom_weights_and_mode_serde ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-5758e481fa464d9d)

running 23 tests
test config::tests::base_url_requires_http_or_https_without_query ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-0e4f33dd9e911173)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 13.31s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-4e70ffe05c70295e)

running 25 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::task_local_network_context_is_scoped ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test geoip::tests::noop_geoip_is_never_loaded ... ok
test geoip::tests::corrupt_empty_and_missing_files_return_clear_errors ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test geoip::tests::from_bytes_and_from_file_decode_country_city_and_coordinates ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok

test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-6e9df546ab577036)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-7eabeaf97216a187)

running 15 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_t11_eval_fn_session_rate_limit_returns_rate_limited ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.48s

     Running tests/t12_risk_e2e.rs (target/debug/deps/t12_risk_e2e-13ba2bdbbc9e003a)

running 3 tests
test test_admin_risk_rules_crud_validation_csrf_and_isolation ... ok
test test_wire_risk_geoip_region_enrichment_geo_ban_brute_force_and_events ... ok
test test_doctor_geoip_db_not_configured_loaded_missing_and_corrupt ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.47s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-d71b8a9170cd4583)

running 7 tests
test store::tests::leaves_non_windows_and_non_sqlite_urls_unchanged ... ok
test tests::links_against_domain ... ok
test store::tests::normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options ... ok
test store::tests::normalizes_windows_drive_sqlite_urls_without_touching_query ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test store::tests::normalized_windows_url_passes_sea_orm_url_parse_gate ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-e0900d11866408f1)

running 20 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_v02_cloud_functions_revision_history_rollback_and_isolation ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_v02_cloud_kv_ttl_quota_overwrite_and_ordering ... ok
test test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant ... ok
test test_v02_risk_rules_and_events_crud_quota_and_set_null ... ok
test test_workspace_isolation_enforced ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.66s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-29cd4b77b442591a)

running 21 tests
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_risk_forged_heartbeat_token_never_triggers_geo_or_shared_rules ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_risk_brute_force_blacklists_attacker_without_locking_victim ... ok
test test_risk_multi_rule_priority_alert_then_ban ... ok
test test_risk_rapid_unbind_alert_then_freeze_blocks_new_session ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_risk_geo_impossible_travel_ban_heartbeat_and_slow_travel_allowed ... ok
test test_risk_shared_account_distinct_ips_and_devices_freeze ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.05s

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

### 4.7 `python3 deploy/verify-deploy.py` — 退出码 0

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

### 4.8 `python3 sdks/verify_abi_parity.py` — 退出码 0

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

### 4.9 `git diff --name-only main`（Mac 本地执行）— 退出码 0

```text
.github/workflows/ci.yml
Cargo.lock
Cargo.toml
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/risk.rs
crates/lizen-domain/src/services/licensing.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/risk.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
crates/lizen-server/Cargo.toml
crates/lizen-server/src/admin_risk.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/geoip.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/state.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-server/tests/t12_risk_e2e.rs
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/migrations/m20261231_000003_create_v02_risk_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/store/convert.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/src/store/risk.rs
crates/lizen-storage/tests/t03_storage.rs
crates/lizen-storage/tests/t04_domain_services.rs
docs/tasks/T12-report.md
```

以上为提交后完整输出（含全部新增代码路径与 `docs/tasks/T12-report.md`）。

---

## 5. 额外实测：PostgreSQL 16 三库契约（WSL Docker 临时容器）

测试机 WSL 使用本地预缓存 `postgres:16.15-alpine` 启动临时容器（`127.0.0.1:15432`，`trap 'docker rm -f lizen-t12-pg' EXIT` 自动清理），实跑：

```bash
LIZEN_TEST_POSTGRES_URL="postgres://lizen:lizen_test_pw@127.0.0.1:15432/lizen" \
  cargo +1.90.0 test -p lizen-storage --test t03_storage \
  test_external_database_backends_when_configured -- --nocapture --test-threads=1
```

退出码 0；原始输出：

```text
   Compiling lizen-domain v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-domain)
   Compiling lizen-storage v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-storage)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 29.94s
     Running tests/t03_storage.rs (target/debug/deps/t03_storage-3798c3519f2e89c9)

running 1 test
test test_external_database_backends_when_configured ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 12.76s
```

该契约覆盖 `risk_rules` 创建/查询/按类型过滤/更新/删除/跨租户隔离、`max_rules=2` 下 6 并发 `Barrier` 写入严格仅 2 成功其余 `RiskRuleLimitExceeded`、`risk_events` 追加/按类型/动作/主体过滤/分页排序，以及删除规则后历史事件 `rule_id = NULL` 且记录保留（三库一致 `ON DELETE SET NULL`）。SQLite 同名风控契约单测（`test_v02_risk_rules_and_events_crud_quota_and_set_null`）亦在 `cargo test --workspace` 中通过。

---

## 6. 测试覆盖清单补充

- `lizen-domain`：`risk.rs` 单测（GeoLocation 区域截断、坐标合法性、StaticGeoIp IPv4-mapped 规范化、4 类阈值合法/越界/NaN/Infinity、严格 JSON 解析、动作严重度）+ `services/risk.rs` 单测（Haversine 同点/北京↔纽约/跨 180° 经线/对跖点、滑窗精确定界、有界键/事件淘汰、Activity/Geo 追踪器有界）共 19 项 pass。
- `lizen-server`：`geoip.rs` 3 项单测 pass。
- `t03_storage`：新增 1 项 SQLite 风控契约 pass；`t12` PG16 外部契约实跑 1 项 pass。
- `t04_domain_services`：新增 6 项风控场景 pass（`rapid_unbind` Alert→Freeze、`geo_impossible_travel` 心跳 Ban+广播+黑名单与 20h 放行与 Noop 零误报、`shared_account` 去重 IP/设备双路径 Freeze、`brute_force` 仅封攻击 IP 且受害者 Active/合法登录成功、多规则 Alert→Ban 阶梯优先级、伪造 `session_token` 心跳不触发 geo/shared）。
- `t12_risk_e2e`：3 项 pass（Admin REST CRUD/严格校验/CSRF/跨租户 404/审计、`doctor --json` 未配置/有效/缺失/损坏四态、真实临时 `.mmdb` 启动服务 Wire v1 激活 region 落库 + 地理封禁 + `RISK_BLOCKED` + 黑名单 `BLACKLISTED` + 证据对象与分页过滤）。
- 全量 `cargo test --workspace` 退出码 0，无失败用例（仅既有 1 项性能探针保持 `ignored`）。

---

## 7. Round 1 验收返工修复（Architect Audit Fixes）

按 `docs/tasks/T12-fixes.md`（临时返工单，修复完成后已删除）完成全部 5 项修复（P1-1、P1-2、P2-3、P2-4、P2-5）及对应回归测试。本轮未引入任何新依赖，`Cargo.lock` 与 `87d59cf` 完全一致；全套 `--locked` 编译、clippy、全量测试与 PostgreSQL 16 契约全部退出码 0。

### 7.1 Round 1 修复摘要

#### P1-1：`ActivityTracker` 去重映射，心跳洪泛无法绕过 `shared_account`
- 每键状态改为 `SubjectActivity { latest_ms: i64, ips: HashMap<String, i64>, devices: HashMap<String, i64> }`；同一 IP / 设备的重复心跳只执行 `entry = entry.max(now_ms)` 的 O(1) 刷新，绝不挤掉其他活跃 IP/设备，乱序旧时间戳也不会倒退 `latest_seen_ms` / `latest_ms`。
- 仅当内部去重 Map 达到 `MAX_EVENTS_PER_KEY = 1_024` 且插入新键时，先清理 `seen_ms <= now_ms - MAX_WINDOW_MS` 的过期项，再淘汰 `seen_ms` 最旧的项；`distinct_counts` 统计满足半开滑窗 `in_window(seen_ms, now_ms, window_ms)` 的去重 IP 与设备数。
- 回归覆盖：`services::risk::tests::activity_tracker_dedups_heartbeat_flood_without_evicting_distinct_ips` 验证 1,200 次同 IP 心跳后仍保留 IP-B/Device-B 且乱序时间戳不回退、内部 Map 上限淘汰；`t04` 新增 `test_risk_shared_account_heartbeat_flood_does_not_bypass_detection`：IP-A 激活 → IP-B 心跳 → IP-A 连续 1,200 次真实 `SessionService::heartbeat` 轮换 → IP-C 使用同一卡密/设备激活，断言 `distinct_ips = 3 > 2` 并准确触发 `shared_account Freeze`、主体 `Frozen`。

#### P1-2：`brute_tracker` 合并计数有界队列 + 全局桶总数硬上限
- 新增 `BruteForceTracker`（`VecDeque<(i64 /* at_ms */, u32 /* count */)>`）：同毫秒失败直接对队尾 `count.saturating_add(1)`，保持毫秒级精确滑窗；`count()` 以 `u64` 饱和求和返回窗口内总失败次数。
- 单键桶上限 `MAX_BRUTE_BUCKETS_PER_KEY = 10_001`，完整覆盖合法 `max_failures <= 10_000`；新增 `MAX_GLOBAL_BRUTE_BUCKETS = 200_000` 与 `BruteTrackerState.total_buckets` 计数器：超限时先回收 `latest_ms <= now_ms - MAX_WINDOW_MS` 的过期键并扣减其桶数，再按最旧键逐个整键淘汰并同步扣减 `total_buckets`，多 IP 轮换攻击下内存严格有界。
- 回归覆盖：`services::risk::tests::brute_force_tracker_merges_same_ms_counts_and_caps_global_buckets` 验证同毫秒合并、全局桶总数在多键写入中严格 `<= 5`（测试用小上限）且不超标、单键 10,001 桶上限；`t04` 新增 `test_risk_brute_force_threshold_above_1024_is_reachable`：配置 `max_failures = 2_000`，在 2,001 个不同 `now_ms` 依次失败，前 2,000 次全部放行，第 2,001 次准确触发 `RISK_BLOCKED/Ban` 且证据 `observed_failures = 2_001`。

#### P2-3：`on_authenticated_activity` 跨规则联合裁决 + `GeoTracker` 乱序覆盖保护
- `evaluate_geo_travel` 与 `evaluate_shared_account` 改为各自返回 `DomainResult<Vec<RuleHit>>`，`on_authenticated_activity` 合并两类命中列表后统一调用一次 `record_and_enforce_subject`：所有命中规则均落库 `risk_events` 与 `audit_logs`，并按 `Ban > Freeze > Alert` 仅执行一次最强处置。
- `GeoTracker::last_and_update` 仅在 `previous.is_none_or(|prev| current.observed_at_ms >= prev.observed_at_ms)` 时更新快照；乱序/时钟回拨的旧位置只返回旧快照供判定 `dt_ms < 0` 跳过，不再覆盖更新位置。
- 回归覆盖：`services::risk::tests::geo_tracker_does_not_overwrite_newer_snapshot_with_older_observation`；`t04` 新增 `test_risk_joint_geo_freeze_and_shared_ban_executes_strongest`：同一次纽约心跳同时命中 `geo_impossible_travel(Freeze)` 与 `shared_account(Ban)`，断言两条 `risk_events`（一条 Freeze、一条 Ban）均落库、主体最终 `Banned`、返回 `RiskBlocked(SharedAccount, Ban)`、纽约 IP 被共享 Ban 规则 TTL 拉黑、`risk.triggered` 审计 2 条。

#### P2-4：短期临时黑名单不再吞掉更长或永久 `Ban`
- `ensure_ip_blacklisted` 改为查询该应用（含工作区全局）全部活跃 `BlacklistTargetType::Ip` 条目；仅当已存在条目为永久（`expires_at_ms.is_none()`）或「本次请求为 `Some(new_exp)` 且已存在 `Some(old_exp)` 满足 `old_exp >= new_exp`」时才跳过，否则写入新的更长/永久黑名单条目。
- 回归覆盖：`t04` 新增 `test_risk_longer_or_permanent_ban_replaces_short_lived_ip_blacklist`：预置 60s 临时 IP 黑名单后由 `brute_force` 永久 `Ban` 触发写入，断言两条黑名单并存且存在 `expires_at_ms = None` 的新条目，在 60s 后（`base + 61_000`）与 30 天后仍可匹配拦截该 IP。

#### P2-5：并发删规则事件重试 + `update_risk_rule` 事务行锁
- `RiskService::record_hit_events` 调用 `append_risk_event` 返回 `Err(DomainError::NotFound { entity: "risk_rule" })` 时，克隆事件并将 `rule_id = None` 重试写入一次（与外键 `ON DELETE SET NULL` 语义一致），不中断正常客户端登录/心跳流程。
- `SeaOrmStore::update_risk_rule` 将查询、校验、`update_many` 纳入同一事务；非 SQLite 后端查询加 `.lock_exclusive()` 行锁，完成后 `txn.commit()`，杜绝并发 PATCH 不同字段丢失更新。
- 回归覆盖：`t04` 新增 `RacingRiskRepo` 包装器与 `test_risk_event_survives_concurrent_rule_deletion_with_null_rule_id`：在规则列表读取之后、事件写入之前并发删除该规则，断言 `Alert` 流程不向客户端报错、事件成功落库且 `rule_id = None`、审计照常记录；PostgreSQL 16 外部契约同步验证事务化更新路径。

### 7.2 Round 1 改动文件

- `crates/lizen-domain/src/services/risk.rs`（P1-1/P1-2/P2-3/P2-4/P2-5 实现 + 3 项新单测）
- `crates/lizen-storage/src/store/risk.rs`（P2-5 `update_risk_rule` 事务行锁）
- `crates/lizen-storage/tests/t04_domain_services.rs`（5 项新集成回归 + `RacingRiskRepo`）
- `docs/tasks/T12-report.md`（追加本节与最新验收输出）
- 删除临时返工单 `docs/tasks/T12-fixes.md`（该文件未纳入版本跟踪）

### 7.3 Round 1 最新全量验收原始输出（WSL2 `~/lizen-test/src`，均退出码 0）

#### 7.3.1 `cargo +1.90.0 fmt --all -- --check` — 退出码 0

```text

```

#### 7.3.2 `cargo +1.90.0 clippy --workspace --all-targets --locked -- -D warnings` — 退出码 0

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.18s
```

#### 7.3.3 `lizen-proto` 依赖边界守卫 — 退出码 0

```text
lizen-proto boundary OK
```

#### 7.3.4 `lizen-sdk-core` 依赖边界守卫 — 退出码 0

```text
lizen-sdk-core boundary OK
```

#### 7.3.5 `lizen-domain` 依赖边界守卫 — 退出码 0

```text
lizen-domain boundary OK
```

#### 7.3.6 `cargo +1.90.0 test --workspace --locked` — 退出码 0

```text
   Compiling lizen-proto v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-proto)
   Compiling lizen-domain v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-domain)
   Compiling lizen-sdk-core v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-sdk-core)
   Compiling lizen-storage v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-storage)
   Compiling lizen-cloudfn v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-cloudfn)
   Compiling lizen-payments v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-payments)
   Compiling lizen-server v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-server)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1m 57s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-c462f094ccf4ab72)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cloudfn_security.rs (target/debug/deps/cloudfn_security-088b46c85c8261b6)

running 13 tests
test perf_probe_quickjs_single_execution_latency ... ignored, performance probe: run explicitly with --ignored --nocapture
test test_cross_call_prototype_pollution_is_isolated ... ok
test test_async_main_and_thenable_are_rejected ... ok
test test_infinite_recursion_returns_runtime_error_and_process_survives ... ok
test test_console_log_shared_large_string_args_are_bounded ... ok
test test_kv_operation_limit_value_size_dry_run_and_quota ... ok
test test_cpu_infinite_loop_is_killed_before_300ms ... ok
test test_zero_host_permissions_exposed ... ok
test test_memory_bomb_is_contained_and_process_survives ... ok
test test_exception_classification_regressions ... ok
test test_backpressure_rejects_excess_in_flight_immediately ... ok
test test_aborted_request_holds_slot_until_worker_finishes ... ok
test test_normal_execution_env_ctx_kv_logs_and_ttl ... ok

test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.15s

     Running unittests src/lib.rs (target/debug/deps/lizen_domain-423353a7a27d4b03)

running 22 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test risk::tests::geo_location_coordinates_require_finite_in_range_values ... ok
test risk::tests::geo_location_region_code_uppercases_and_truncates_utf8_safely ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test risk::tests::risk_action_severity_is_alert_freeze_ban ... ok
test risk::tests::static_geoip_canonicalizes_ipv4_mapped_ipv6 ... ok
test risk::tests::thresholds_validate_all_rule_types_and_reject_out_of_range_values ... ok
test risk::tests::threshold_json_parsing_is_strict_per_rule_type ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::risk::tests::activity_tracker_dedups_heartbeat_flood_without_evicting_distinct_ips ... ok
test services::risk::tests::activity_and_geo_trackers_are_bounded_and_windowed ... ok
test services::risk::tests::geo_tracker_does_not_overwrite_newer_snapshot_with_older_observation ... ok
test services::risk::tests::haversine_same_point_beijing_new_york_cross_antimeridian_and_antipode ... ok
test services::risk::tests::brute_force_tracker_merges_same_ms_counts_and_caps_global_buckets ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test services::risk::tests::trackers_enforce_key_and_event_bounds_with_oldest_eviction ... ok
test services::risk::tests::window_tracker_slides_out_events_precisely_by_now_ms ... ok
test tests::supports_proto_v1 ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.64s

     Running unittests src/lib.rs (target/debug/deps/lizen_payments-43a1a49a07a17131)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_proto-39eef5d451a2e3c4)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/deps/protocol_tests-858293022639cf03)

running 20 tests
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_custom_weights_and_mode_serde ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test license_key_and_token_hashing_and_ct_eq ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-5758e481fa464d9d)

running 23 tests
test config::tests::invalid_pin_formats_are_rejected ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-0e4f33dd9e911173)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.20s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-4e70ffe05c70295e)

running 25 tests
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::task_local_network_context_is_scoped ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test geoip::tests::noop_geoip_is_never_loaded ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test geoip::tests::corrupt_empty_and_missing_files_return_clear_errors ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test geoip::tests::from_bytes_and_from_file_decode_country_city_and_coordinates ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok

test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-6e9df546ab577036)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-7eabeaf97216a187)

running 15 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_t11_cloudfn_admin_wire_vars_eval_fn_and_key_rotation_e2e ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_t11_eval_fn_session_rate_limit_returns_rate_limited ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.98s

     Running tests/t12_risk_e2e.rs (target/debug/deps/t12_risk_e2e-13ba2bdbbc9e003a)

running 3 tests
test test_admin_risk_rules_crud_validation_csrf_and_isolation ... ok
test test_wire_risk_geoip_region_enrichment_geo_ban_brute_force_and_events ... ok
test test_doctor_geoip_db_not_configured_loaded_missing_and_corrupt ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.80s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-d71b8a9170cd4583)

running 7 tests
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test tests::links_against_domain ... ok
test store::tests::normalizes_windows_drive_sqlite_urls_without_touching_query ... ok
test store::tests::normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options ... ok
test store::tests::leaves_non_windows_and_non_sqlite_urls_unchanged ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok
test store::tests::normalized_windows_url_passes_sea_orm_url_parse_gate ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-e0900d11866408f1)

running 20 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_reencrypt_all_vault_fields_rotates_secret_remote_vars_idempotently ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_token_rotation_and_kick ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_v02_cloud_kv_ttl_quota_overwrite_and_ordering ... ok
test test_v02_cloud_functions_revision_history_rollback_and_isolation ... ok
test test_v02_remote_vars_encryption_isolation_and_secret_auth_invariant ... ok
test test_workspace_isolation_enforced ... ok
test test_v02_risk_rules_and_events_crud_quota_and_set_null ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.84s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-29cd4b77b442591a)

running 26 tests
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_risk_event_survives_concurrent_rule_deletion_with_null_rule_id ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_risk_forged_heartbeat_token_never_triggers_geo_or_shared_rules ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_risk_brute_force_blacklists_attacker_without_locking_victim ... ok
test test_risk_joint_geo_freeze_and_shared_ban_executes_strongest ... ok
test test_risk_longer_or_permanent_ban_replaces_short_lived_ip_blacklist ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok
test test_risk_multi_rule_priority_alert_then_ban ... ok
test test_risk_geo_impossible_travel_ban_heartbeat_and_slow_travel_allowed ... ok
test test_risk_rapid_unbind_alert_then_freeze_blocks_new_session ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_risk_brute_force_threshold_above_1024_is_reachable ... ok
test test_risk_shared_account_distinct_ips_and_devices_freeze ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_risk_shared_account_heartbeat_flood_does_not_bypass_detection ... ok

test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.45s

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

#### 7.3.7 `python3 deploy/verify-deploy.py` — 退出码 0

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

#### 7.3.8 `python3 sdks/verify_abi_parity.py` — 退出码 0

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

#### 7.3.9 PostgreSQL 16 Docker 临时容器外部契约 — 退出码 0

```text
   Compiling lizen-proto v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-proto)
   Compiling lizen-domain v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-domain)
   Compiling lizen-storage v0.1.0 (/home/tezzy/lizen-test/src/crates/lizen-storage)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 19.08s
     Running tests/t03_storage.rs (target/debug/deps/t03_storage-3798c3519f2e89c9)

running 1 test
test test_external_database_backends_when_configured ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 14.79s
```

#### 7.3.10 Mac 本地 `git diff --name-only main` — 退出码 0

```text
.github/workflows/ci.yml
Cargo.lock
Cargo.toml
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/risk.rs
crates/lizen-domain/src/services/licensing.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/risk.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
crates/lizen-server/Cargo.toml
crates/lizen-server/src/admin_risk.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/geoip.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/state.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-server/tests/t12_risk_e2e.rs
crates/lizen-storage/src/entities.rs
crates/lizen-storage/src/migrations/m20261231_000003_create_v02_risk_schema.rs
crates/lizen-storage/src/migrations/mod.rs
crates/lizen-storage/src/store/convert.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/src/store/risk.rs
crates/lizen-storage/tests/t03_storage.rs
crates/lizen-storage/tests/t04_domain_services.rs
docs/tasks/T12-report.md
```

以上为 Round 1 提交后的完整改变文件清单（含本次修复的 3 个代码/测试文件与本报告；`docs/tasks/T12-fixes.md` 已删除且未进入版本库）。
