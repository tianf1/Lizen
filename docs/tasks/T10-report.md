# T10 交付报告：代理可信链加固、防管理员定向锁死 DoS、审计网络取证与 CI 全绿修复

- **分支**：`feat/t10-security-hardening`（基于最新 `main` `e95dd0e` 切出，未在 `main` 上修改）
- **状态**：完成（含 Architect Audit Round-1 / Round-2 返工修复）。§6 / §7 全部验收命令退出码 `0`；额外验证临时移开 `web/dist` 后 CLI doctor 回归测试仍通过
- **修改范围**：仅任务书 Allowed Paths 内文件；`web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`sdks/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`README*.md`、其他文档零改动
- **本机工具链**：`cargo +1.90.0`（rustc 1.90.0、rustfmt 1.8.0、clippy 0.1.90）可用，全部验收均使用该工具链；默认 stable 为 rustc 1.100.1

---

## 1. 改动清单（22 个文件，均在 Allowed Paths 内；含 Round-1 定向放行 t07 单行字段与 Round-2 定向放行 SDK Python 脚本 UTF-8 修复）

| 路径 | 类型 | 说明 |
|---|---|---|
| `crates/lizen-domain/src/ports.rs` | 修改 | `StateStore` 新增只读 `peek_rate_limit`、`reset_rate_limit` 与原子归还 `release_rate_limit` 原语 |
| `crates/lizen-domain/src/services/auth.rs` | 修改 | 管理员登录重构为 L1–L4 四层防爆破/防定向锁死机制；Round-2 改为 Argon2id 前原子预扣 + 成功归还 / 异常回滚，消除 L2/L3 并发 TOCTOU；失败与锁死告警去重审计；可信登录 IP 有界缓存（4096 条 / 7 天） |
| `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` | 修改（Round-1 定向放行） | 仅在 `ServerConfig` 字面量中补充 `trusted_proxies: lizen_server::config::default_trusted_proxies()` 一行，未改动 `lizen-sdk-core/src/**` 或该测试其他行 |
| `crates/lizen-storage/src/state/memory.rs` | 修改 | 实现 `peek_rate_limit`（只读、不改计数）、`reset_rate_limit` 与分片锁内原子 `release_rate_limit`；校验 `max_requests > 0` 与非零窗口 |
| `crates/lizen-storage/tests/t03_storage.rs` | 修改 | 新增 peek 只读不递增、reset 清除、Round-2 `release_rate_limit` 递减/归零移除/不存在/过期 no-op/恢复 1 配额、窗口过期与非法参数契约测试 |
| `crates/lizen-storage/tests/t04_domain_services.rs` | 修改 | 新增单 IP 5 次失败截断、其他 IP 正常登录、6 个外部 IP 分布式 30 次触发告警去重、可信 IP 免疫 L3 但仍受 L2 约束测试；Round-2 新增 Barrier 并发 L2（12→5/7）、L3（40→30/10）与合法登录只归还自身 L3 槽位测试 |
| `crates/lizen-server/src/config.rs` | 修改 | `TrustedCidr` 零依赖解析/规范化/前缀匹配、拒绝 `/0` 与非法掩码；可信代理列表解析与默认环回白名单；启动 fail-fast 校验；`ServerConfig` 原生 `trusted_proxies` 值字段（Round-1 移除 Deref/全局表/Box::leak） |
| `crates/lizen-server/src/cli.rs` | 修改 | 新增 `--trusted-proxies` / `LIZEN_TRUSTED_PROXIES`（默认 `127.0.0.0/8,::1/128`）；`serve` 启动 fail-fast；`doctor` 新增 `proxy_trust` 体检项；Round-1 起无论 trust_proxy 开关均拦截非法列表 |
| `crates/lizen-server/src/extract.rs` | 修改 | `ClientNetworkInfo`、任务局部网络上下文、受信 peer 白名单校验、从右往左剥离受信代理 XFF、畸形/非 UTF-8/冲突头 fail-closed、审计 XFF 快照清洗与尾部保留 256 字符；Round-1 起空/纯逗号 XFF 也直接 fail-closed 且不降级 X-Real-IP |
| `crates/lizen-server/src/state.rs` | 修改 | 全局 `attach_request_network` 中间件、`NetworkEnrichingSecurityRepo` 装饰器写入 `detail_json.network`、注入全部领域服务与审计路径、`AppState::new` 代理配置兜底校验 |
| `crates/lizen-server/src/wire.rs` | 修改 | WebSocket 升级后 `handle_socket` 使用 `scope_request_network` 包裹，长连接期间审计同样携带真实 TCP peer 与代理链快照 |
| `crates/lizen-server/tests/t05_server_e2e.rs` | 修改 | CLI doctor 测试改用临时 `ui-dist/index.html`（移除 `web/dist` 硬编码依赖）并断言 `proxy_trust`；新增攻击 #1/#2/#3 的 HTTP/Wire E2E 回归测试与 AppState fail-fast 测试 |
| `deploy/nginx-baota.conf` | 修改 | 5 处 `X-Forwarded-For` 全部改为 `$remote_addr` 覆盖，顶部与各 location 注释说明可信代理 CIDR、Docker 具体容器 IP 与 CDN 前置处理 |
| `deploy/.env.example` | 修改 | 新增 `LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128` 与最小权限注释 |
| `deploy/docker-compose.yml` | 修改 | 透传 `LIZEN_TRUSTED_PROXIES`（默认环回） |
| `deploy/README.md` | 修改 | 补充可信代理 CIDR 配置与防 XFF 伪造安全说明（Docker 跨容器具体 IP、绝不宽泛网段、CDN `set_real_ip_from`/`real_ip_header`） |
| `deploy/verify-deploy.py` | 修改 | 断言 Nginx 使用 `$remote_addr` 覆盖并反向正则禁止 `$proxy_add_x_forwarded_for`；断言 `LIZEN_TRUSTED_PROXIES` 出现在模板/Compose/README；断言两工作流 Windows `python3.exe` 存在性 `Test-Path` 守卫；Round-2 新增 UTF-8 标准流防崩溃配置与两工作流 `PYTHONUTF8` / `PYTHONIOENCODING` 断言 |
| `.github/workflows/ci.yml` | 修改 | Windows `python3` 别名步骤改为 `Test-Path $py3` 幂等守卫；Round-2 顶层 env 新增 `PYTHONUTF8: "1"` 与 `PYTHONIOENCODING: "utf-8"` |
| `.github/workflows/release.yml` | 修改 | 同上修复 Windows release 打包步骤，并新增 `PYTHONUTF8` / `PYTHONIOENCODING` 顶层 env |
| `docs/tasks/T10-report.md` | 新增 | 本报告与 Round-0 / Round-1 / Round-2 完整验收输出 |
| `sdks/verify_abi_parity.py` | 修改（Round-2 定向放行） | 顶部统一将 stdout/stderr `reconfigure(encoding="utf-8", errors="replace")`，消除 Windows cp1252 下输出易语言中文提示的 `UnicodeEncodeError` |
| `sdks/run_e2e.py` | 修改（Round-2 定向放行） | 顶部统一 UTF-8 标准流配置；唯一 `subprocess.run(..., text=True)` 显式补充 `encoding="utf-8", errors="replace"` |

未修改任何 Forbidden Paths，也未引入任何新依赖（`Cargo.toml` / `Cargo.lock` 零改动）。

---

## 2. 关键安全修复设计与边界证明

### 2.1 受信代理 CIDR 与从右往左 XFF 解析（关闭攻击 #1 & #2）

- `TrustedCidr::parse` 支持 IPv4/IPv6 标准 CIDR 与裸 IP（自动 `/32` 或 `/128`），网络地址按掩码归零；`IpAddr::to_canonical()` 将 `::ffff:a.b.c.d` 规范化为 IPv4，原 IPv6 前缀 `96..=128` 同步换算为 IPv4 `0..=32`，`96` 换算为 `/0` 后仍被通配前缀红线拒绝；拒绝 `0.0.0.0/0`、`::/0`、越界前缀、空段、多斜杠与非法 IP。
- 默认白名单 `default_trusted_proxies()` 只包含 `127.0.0.0/8` 与 `::1/128`；`--trusted-proxies` / `LIZEN_TRUSTED_PROXIES` 默认 `"127.0.0.0/8,::1/128"`，解析时去空、去重。
- 启动 fail-fast 双向兜底：`server_config()` 在 `trust_proxy=true` 且白名单为空（或配置非法）时返回配置错误并退出；`AppState::new()` 同样调用 `validate_trust_proxy_config`，即使绕过 CLI 直接构造状态也会拒绝启动。E2E 已覆盖 `serve` 失败与 `AppState::new` Err。
- `lizen doctor` 新增 `proxy_trust`：关闭时 `disabled (direct TCP peer)`；开启且合法时 `enabled (<cidr_list>)`；开启但为空或非法时 `ok:false` 并给出清晰 detail，且不改变原有 7 项检查名称。
- `extract_client_network` 严格 fail-closed：
  1. 先规范化直接 TCP peer，并独立采集清洗后的 XFF 审计快照；
  2. `trust_proxy=false` 或 peer 不在白名单时，完全忽略 `X-Forwarded-For` 与 `X-Real-IP`，`via_trusted_proxy=false`；
  3. 仅受信 peer 才解析全部 XFF 头行；从右往左逐个解析，遇到受信代理继续向左剥离，遇到首个非受信合法 IP 立即作为权威客户端 IP 返回，左侧客户端伪造项全部丢弃；
  4. 任一段非 UTF-8 / 畸形 / 非法 IP 立即回退 TCP peer，绝不跳过畸形段继续读取左侧值，也绝不降级到 `X-Real-IP`；
  5. 无 XFF 时仅接受恰好一个合法 `X-Real-IP` 头；多头冲突或非法值回退 TCP peer。
- 单元测试覆盖：trust_proxy=false 忽略、非受信 peer 忽略、追加 XFF 取最右非受信、多层受信代理剥离、多行 XFF 合并、右侧畸形 fail-closed、全受信取最左、X-Real-IP 单/多/非法、IPv4-mapped peer 规范化与白名单命中、非 UTF-8 头、超长快照保留右侧证据并清理控制字符。

**Round-1 架构收敛**：首轮为避开冻结的 `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` 字面量而采用的 `Deref<Target = TrustedProxySettings>` + 全局 `OnceLock<RwLock<HashMap<...>>>` + `Box::leak` 兼容层已被彻底移除（不再存在配置键失配、同键互相覆盖、堆内存永久泄漏与 `Debug` 缺失问题）。Round-1 经 Architect 定向放行，仅在 t07 测试的 `ServerConfig` 字面量补充一行 `trusted_proxies: lizen_server::config::default_trusted_proxies()`，`ServerConfig` 现已恢复为原生 `pub trusted_proxies: Vec<TrustedCidr>` 值字段，`Default` 直接填充环回白名单，`cli.rs` / `extract.rs` 单测 / `t05` E2E 全部直接读写该字段。

### 2.2 全链路审计网络取证

- `extract.rs` 定义 `ClientNetworkInfo` 与 `tokio::task_local! CURRENT_NETWORK`，提供 `scope_request_network` 与 `current_request_network`。
- `state.rs` 全局中间件 `attach_request_network` 从 `ConnectInfo<SocketAddr>` 与请求头计算网络信息，写入 request extensions 并在任务局部作用域内执行后续路由；中间件位于安全响应头/CORS 外层。
- `NetworkEnrichingSecurityRepo` 包裹底层 `Arc<dyn SecurityRepo>` 并注入 `AppState.security`、`LicensingService`、`SessionService`、`WireGateway`、`AdminAuthService` 与 `append_admin_audit`。`append_audit_log` 仅在请求任务内追加 `network` 对象：`{ "peer_ip", "via_trusted_proxy", 可选 "forwarded_for" }`；原有 `detail_json` 字段全部保留，已有 `"network"` 键绝不覆盖，非 Object 详情包装为 `{"detail": <orig>, "network": ...}`，`None` 直接新建。
- `audit_logs.ip` 仍保存权威 `client_ip`（不再可被伪造 XFF 覆盖），真实 TCP peer 与代理链固化在 `detail_json.network`；v0.1 数据库 Schema 零变更，`web/` 现有审计展示零改动兼容。
- `wire.rs` 的 WebSocket `on_upgrade` 闭包内用 `scope_request_network(network_info, handle_socket(...))` 包裹，长连接期间 session/wire 审计事件同样携带完整网络取证。
- E2E 已验证：黑名单 `.55` 拒绝时携带的伪造左缀无效；白名单 `.56` 注册成功，`audit_logs.ip == "198.51.100.56"`，`detail_json.network.peer_ip == "127.0.0.1"`、`via_trusted_proxy == true`、`forwarded_for` 保留完整代理链，且原有 `username` 等字段仍存在。

### 2.3 防管理员定向锁死 DoS 的 L1–L4 限流

| 层级 | 桶键 | 阈值 / 窗口 | 行为 |
|---|---|---|---|
| L1 | `admin:login:ip:{client_ip}` | 30 / 60s | 每次请求在 Argon2id 前计数，防单 IP 滥用与邮箱枚举 |
| L2 | `admin:login:pair_fail:{client_ip}:{email}` | 5 失败 / 60s | Argon2id 前 `peek`；未知邮箱/错误密码/非 Active 失败递增；密码成功 `reset`；单攻击源 5 次后第 6 次直接 429，不消耗其他 IP 配额 |
| L3 | `admin:login:account_fail:{email}` | 30 失败 / 300s | 仅非可信 IP `peek` 拦截；失败递增；阈值触发 `admin.login_lockout_alert`，通过 `admin:login:lockout_alert:{email}`（1 / 300s）去重，detail 含 `email`/`threshold:30`/`window_secs:300` |
| L4 | `trusted_login_ips` 有界缓存 | 4096 条 / 7 天 | 仅在 `confirm_totp_enrollment` 或 `verify_admin_totp` 完整通过后记录 `(email, client_ip)`；命中时豁免 L3，但仍受 L1 与 L2 约束；插入前清理过期，满额淘汰最早过期项 |

- 零账号枚举：未知邮箱、错误密码、非 Active 状态统一返回 `DomainError::InvalidCredentials`；未知邮箱仍执行 `verify_dummy_async` 并消耗 L1/L2/L3，但不写审计表，避免垃圾邮箱审计洪水。
- 已存在管理员的密码错误/非 Active 写 `admin.login_failed`（detail reason 为 `invalid_credentials` / `inactive_account`）；分布式阈值触发高危 `admin.login_lockout_alert`，去重不刷屏。
- 测试证明：攻击 IP A 5 次错误后第 6 次 `RateLimited`，另一 IP B 正确密码仍可登录并完成 2FA；6 个外部 IP 各失败 5 次达到 30 后新外部 IP 正确密码亦被 L3 拦截，告警审计仅 1 条；已完整 2FA 的可信 IP 在 L3 锁死期间仍可正确登录并完成 TOTP；可信 IP 连续 5 次错误密码仍被 L2 第 6 次拦截。

### 2.4 部署模板、文档与 CI 修复

- `deploy/nginx-baota.conf` 全部 5 个 location 改用 `proxy_set_header X-Forwarded-For $remote_addr;`（覆盖而非追加）；顶部注释与每个 location 注释明确单层反代覆盖原则、`LIZEN_TRUST_PROXY=true` + `LIZEN_TRUSTED_PROXIES`、Docker 跨容器使用具体反代 IP、禁止宽泛网段、CDN 场景 `set_real_ip_from`/`real_ip_header` 或 CDN CIDR 说明。
- `.env.example` / Compose 透传 `LIZEN_TRUSTED_PROXIES`；`deploy/README.md` 补充配置与安全说明；`deploy/verify-deploy.py` 增加正向/反向正则和变量存在性、`Test-Path` 守卫断言，检查数 43 → 44 项全部通过。
- CI/Release Windows `python3` 别名步骤改为 `Test-Path $py3` 幂等判断，避免 `actions/setup-python@v5` 下 `python3.exe` 指向自身时的 `Cannot overwrite the item ... with itself` 失败。
- `test_cli_init_migrate_keygen_reencrypt_and_doctor` 不再读取 `web/dist`，改为在测试临时目录创建最小 `ui-dist/index.html` 并传给 `--ui-dir`；额外实测临时移开 `web/dist` 后该测试通过。

---

## 3. 自动化测试覆盖

- **单元/契约测试**：`TrustedCidr` 解析/规范化/拒绝非法、`extract_client_network` 完整矩阵、任务局部上下文、`merge_network_detail` 合并语义、可信 IP 缓存有界淘汰、`peek/reset_rate_limit` 只读与重置。
- **域服务测试**：L2 截断、跨 IP 正常登录、L3 分布式阈值与告警去重、可信 IP 免疫 L3 与 L2 约束、未知邮箱无审计。
- **HTTP/Wire E2E**：攻击 #1 轮换 XFF 绕过失效、攻击 #2 黑名单拒绝 + 白名单注册 + 审计 `network` 取证、攻击 #3 定向锁死期间可信 IP 正常登录并完成 TOTP、`AppState::new` 无白名单 fail-fast。
- **全量结果**：20 个 test target（含 doc-tests）/ **130 项测试全部通过**（Round-1 新增空/纯逗号 XFF 单元测试与 doctor 非法代理列表断言；Round-2 新增 `release_rate_limit` 契约测试、L2 12 并发 5/7、L3 40 并发 30/10、合法登录只归还自身 L3 槽位测试）。

---

## 4. 验收命令完整输出

### 4.1 `git diff --name-only main`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/auth.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/extract.rs
crates/lizen-server/src/state.rs
crates/lizen-server/src/wire.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/state/memory.rs
crates/lizen-storage/tests/t03_storage.rs
crates/lizen-storage/tests/t04_domain_services.rs
deploy/.env.example
deploy/README.md
deploy/docker-compose.yml
deploy/nginx-baota.conf
deploy/verify-deploy.py
docs/tasks/T10-report.md
```

### 4.2 `cargo +1.90.0 fmt --all -- --check`（exit 0，无输出）

```text

```

### 4.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`（exit 0）

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.65s
```

### 4.4 `cargo +1.90.0 test --workspace`（exit 0）

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.28s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-848a2484370eedfe)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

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

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.38s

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
test offline_lease_issue_verify_and_perpetual_drift ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-11136962f0ce5e83)

running 23 tests
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.21s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-f32606b030472ba7)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.02s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-ccafe18c54bb029b)

running 21 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test extract::tests::task_local_network_context_is_scoped ... ok

test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-a587aefa78013beb)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-54647e3e7bf0d7b1)

running 13 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.80s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-4759f1006043af52)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-29bb3cc862a7c13b)

running 14 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_workspace_isolation_enforced ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.54s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2491ee82f1748f82)

running 12 tests
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.02s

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

### 4.5 `python3 deploy/verify-deploy.py`（exit 0）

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
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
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

verify-deploy: 44 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

### 4.6 `python3 sdks/verify_abi_parity.py`（exit 0）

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

### 4.7 额外验证：临时移开 `web/dist` 后 CLI doctor 回归测试（exit 0）

命令：临时 `mv web/dist /tmp/lizen-web-dist-t10-backup`，确认 `web/dist` 不存在后执行：

```bash
cargo +1.90.0 test -p lizen-server --test t05_server_e2e test_cli_init_migrate_keygen_reencrypt_and_doctor -- --nocapture
```

输出：

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.62s
     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-54647e3e7bf0d7b1)

running 1 test
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 5.49s
```

测试结束后 `web/dist` 已恢复原状。

---

## 5. 残留与边界自检

- `git status` 仅包含本报告列出的 Allowed Paths；`git diff --name-only main` 无 `web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`sdks/**`、`Cargo.toml`、`Cargo.lock` 及其他禁止路径。
- 未新增依赖、未修改数据库迁移/表结构、未修改 REST/Wire 既有字段契约；仅 `detail_json` 增量结构变化与新增配置项/体检项。
- `web/dist` 在临时移开验证后已恢复；工作树无临时构建/打包产物进入 Git。

---

## 6. Architect Audit Round-1 返工修复与完整复验

### 6.1 返工修复说明

| 项 | 级别 | 修复内容 |
|---|---|---|
| 1 | P0 | **移除 `Deref` + 全局表 + `Box::leak`**：`crates/lizen-server/src/config.rs` 删除 `TrustedProxySettings`、`ConfigKey`、`trusted_proxy_registry`、`default_trusted_proxy_settings`、`impl Deref for ServerConfig`、`ServerConfig::set_trusted_proxies` 与全部 `Box::leak`；`ServerConfig` 新增原生 `pub trusted_proxies: Vec<TrustedCidr>`，`Default` 填充 `default_trusted_proxies()`，`Debug` 可正常展示。`cli.rs` 构造时直接写入字段；`extract.rs` 单测与 `t05_server_e2e.rs` 全部改为直接赋值 `config.trusted_proxies = ...`。定向放行的 `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` 仅新增一行 `trusted_proxies: lizen_server::config::default_trusted_proxies(),`，未改动其他行或 `lizen-sdk-core/src/**`。 |
| 2 | P1 | **`doctor` 对非法可信代理列表一视同仁**：`cli.rs` 中 `proxy_trust` 检查先匹配 `Err(error)`，无论 `trust_proxy` 为 true 或 false 都返回 `ok:false` 与 `detail: "invalid LIZEN_TRUSTED_PROXIES: ..."`，与 `serve` 的 `server_config()` 判定一致。`t05_server_e2e.rs` 补充断言：不传 `--trust-proxy`、传入 `--trusted-proxies 0.0.0.0/0` 时 `doctor --json` 退出码非零且 `proxy_trust.ok == false`。 |
| 3 | P1 | **空/纯逗号 XFF 直接 fail-closed**：`extract.rs` 在 `xff_present == true` 时进入唯一分支，若 `tokens.is_empty()` 立即返回 `fail_closed_network(peer_addr, forwarded_for)`，不再降级采信 `X-Real-IP`；仅当请求完全不存在 `x-forwarded-for` 头时才检查唯一合法 `x-real-ip`。新增单元测试覆盖 `X-Forwarded-For: " , "` + `X-Real-IP: "203.0.113.77"` 返回 TCP peer 且 `via_trusted_proxy == false`。 |

本轮允许修改的文件（全部在白名单内）：`crates/lizen-server/src/config.rs`、`crates/lizen-server/src/cli.rs`、`crates/lizen-server/src/extract.rs`、`crates/lizen-server/tests/t05_server_e2e.rs`、`crates/lizen-sdk-core/tests/t07_sdk_e2e.rs`（仅字段一行）、`docs/tasks/T10-report.md`。未提交 `docs/tasks/T10-fixes.md`。

### 6.2 Round-1 复验命令完整输出

#### 6.2.1 `git diff --name-only main`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/auth.rs
crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/extract.rs
crates/lizen-server/src/state.rs
crates/lizen-server/src/wire.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/state/memory.rs
crates/lizen-storage/tests/t03_storage.rs
crates/lizen-storage/tests/t04_domain_services.rs
deploy/.env.example
deploy/README.md
deploy/docker-compose.yml
deploy/nginx-baota.conf
deploy/verify-deploy.py
docs/tasks/T10-report.md
```

#### 6.2.2 `cargo +1.90.0 fmt --all -- --check`（exit 0，无输出）

```text

```

#### 6.2.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`（exit 0）

```text
    Checking lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Checking lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.23s
```

#### 6.2.4 `cargo +1.90.0 test --workspace`（exit 0，126 项测试全部通过）

```text
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
   Compiling lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.85s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-848a2484370eedfe)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/deps/lizen_domain-8e4ad448f1ba0821)

running 9 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::trusted_login_ip_cache_prunes_expired_and_evicts_oldest ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.51s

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
test key_encoding_roundtrips_and_ring_validation ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-11136962f0ce5e83)

running 23 tests
test config::tests::invalid_pin_formats_are_rejected ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.30s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-f32606b030472ba7)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.04s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-ccafe18c54bb029b)

running 22 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test extract::tests::task_local_network_context_is_scoped ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-a587aefa78013beb)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-54647e3e7bf0d7b1)

running 13 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.98s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-4759f1006043af52)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-29bb3cc862a7c13b)

running 14 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_session_token_rotation_and_kick ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_workspace_isolation_enforced ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.53s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2491ee82f1748f82)

running 12 tests
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.93s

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

#### 6.2.5 `python3 deploy/verify-deploy.py`（exit 0）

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
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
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

verify-deploy: 44 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

#### 6.2.6 `python3 sdks/verify_abi_parity.py`（exit 0）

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

### 6.3 Round-1 t07 定向放行 diff 证明

```diff
diff --git a/crates/lizen-sdk-core/tests/t07_sdk_e2e.rs b/crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
index e951623..add3a45 100644
--- a/crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
+++ b/crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
@@ -108,6 +108,7 @@ async fn start_server(name: &str) -> TestServer {
         bind: "127.0.0.1:0".to_owned(),
         mode: ServerMode::SelfHosted,
         trust_proxy: false,
+        trusted_proxies: lizen_server::config::default_trusted_proxies(),
         cookie_secure: false,
         cors_origins: Vec::new(),
         ui_dir: None,
```

---

## 7. Architect Audit Round-2 返工修复与完整复验

### 7.1 返工修复说明

| 项 | 级别 | 修复内容 |
|---|---|---|
| 1 | P1（并发安全） | **L2/L3 改为 Argon2id 前原子预扣 + 成功归还 / 异常回滚**：`StateStore` 新增 `release_rate_limit`，`InMemoryStateStore` 通过 `DashMap::entry` 在分片锁内原子递减、归零/过期移除、缺失/过期 no-op；`start_admin_login` 在进入 Argon2id 前分别以 `check_rate_limit` 原子预扣 L2（5/60s）与 L3（30/300s，仅非可信 IP）。L3 拒绝时先 `release_rate_limit` 退还 L2；DB/Argon2 内部错误回滚本请求预扣槽位；未知邮箱/密码错误/非 Active 直接使用已预扣结果且不重复扣减；密码正确且 Active 时 `reset_rate_limit` 清除 L2，非可信 IP 仅 `release_rate_limit` 精确归还本请求占用的 1 个 L3 槽位（绝不 reset L3，保留其他攻击 IP 计数）；可信 IP 输错密码时再调用一次 L3 `check_rate_limit` 记录失败并据其判断阈值告警。 |
| 1（测试） | P1 | `t03_storage.rs` 新增 `release_rate_limit` 递减、归零移除、耗尽后恢复 1 配额、不存在/过期 no-op 测试；`t04_domain_services.rs` 新增 Barrier 并发测试：同 IP/账号 12 并发恰好 5 次 `InvalidCredentials` + 7 次 `RateLimited`；40 个不同外部 IP 对同一账号并发恰好 30 次 `InvalidCredentials` + 10 次 `RateLimited` 且 `admin.login_lockout_alert` 仅 1 条；非可信 IP 正确密码登录后 `account_fail` remaining 保持未减少且不清理其他攻击 IP 的失败计数。 |
| 2 | P0（Windows CI） | `.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 顶层 env 增加 `PYTHONUTF8: "1"`、`PYTHONIOENCODING: "utf-8"`；`sdks/verify_abi_parity.py`、`sdks/run_e2e.py`、`deploy/verify-deploy.py` 顶部统一 `sys.stdout` / `sys.stderr` 的 `reconfigure(encoding="utf-8", errors="replace")`；`sdks/run_e2e.py` 的 `subprocess.run(..., text=True)` 显式补充 `encoding="utf-8", errors="replace"`。`deploy/verify-deploy.py` 新增两工作流上述两项 env 的静态断言。 |

本轮允许修改的文件（全部在白名单内）：`crates/lizen-domain/src/ports.rs`、`crates/lizen-domain/src/services/auth.rs`、`crates/lizen-storage/src/state/memory.rs`、`crates/lizen-storage/tests/t03_storage.rs`、`crates/lizen-storage/tests/t04_domain_services.rs`、`sdks/verify_abi_parity.py`、`sdks/run_e2e.py`、`deploy/verify-deploy.py`、`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`docs/tasks/T10-report.md`。未触及 `web/**`、`Cargo.toml`、`Cargo.lock`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**` 及未列路径；未提交 `docs/tasks/T10-fixes-r2.md`。

### 7.2 Round-2 复验命令完整输出

#### 7.2.1 `git diff --name-only main`

```text
.github/workflows/ci.yml
.github/workflows/release.yml
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/auth.rs
crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/extract.rs
crates/lizen-server/src/state.rs
crates/lizen-server/src/wire.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/state/memory.rs
crates/lizen-storage/tests/t03_storage.rs
crates/lizen-storage/tests/t04_domain_services.rs
deploy/.env.example
deploy/README.md
deploy/docker-compose.yml
deploy/nginx-baota.conf
deploy/verify-deploy.py
docs/tasks/T10-report.md
sdks/run_e2e.py
sdks/verify_abi_parity.py
```

#### 7.2.2 `cargo +1.90.0 fmt --all -- --check`（exit 0，无输出）

```text

```

#### 7.2.3 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`（exit 0）

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.80s
```

#### 7.2.4 `cargo +1.90.0 test --workspace`（exit 0，130 项测试全部通过）

```text
   Compiling lizen-domain v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-domain)
   Compiling lizen-storage v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-storage)
   Compiling lizen-cloudfn v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-cloudfn)
   Compiling lizen-payments v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-payments)
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
   Compiling lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 36.84s
     Running unittests src/lib.rs (target/debug/deps/lizen_cloudfn-848a2484370eedfe)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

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

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.52s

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
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_deterministic_test_vector ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/deps/lizen_sdk_core-11136962f0ce5e83)

running 23 tests
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.30s

     Running tests/t07_sdk_e2e.rs (target/debug/deps/t07_sdk_e2e-f32606b030472ba7)

running 8 tests
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.01s

     Running unittests src/lib.rs (target/debug/deps/lizen_server-ccafe18c54bb029b)

running 22 tests
test config::tests::proxy_trust_requires_non_empty_allowlist_when_enabled ... ok
test config::tests::trusted_proxy_list_dedups_and_defaults_to_loopback ... ok
test config::tests::trusted_cidr_canonicalizes_ipv4_mapped_ipv6 ... ok
test config::tests::trusted_cidr_rejects_wildcard_and_malformed_masks ... ok
test config::tests::trusted_cidr_supports_ipv4_ipv6_bare_and_network_masking ... ok
test extract::tests::all_trusted_xff_entries_return_leftmost_trusted_address ... ok
test extract::tests::empty_xff_header_fails_closed_without_x_real_ip_fallback ... ok
test extract::tests::ipv4_mapped_peer_is_canonicalized_before_allowlist_check ... ok
test extract::tests::malformed_rightmost_xff_token_fails_closed_to_peer ... ok
test extract::tests::multi_hop_trusted_chain_is_peeled_from_right_to_left ... ok
test extract::tests::multiple_xff_header_lines_are_combined_in_order ... ok
test extract::tests::non_utf8_xff_header_fails_closed ... ok
test extract::tests::trust_proxy_false_ignores_xff_and_x_real_ip ... ok
test extract::tests::trusted_proxy_uses_rightmost_untrusted_xff_entry ... ok
test extract::tests::untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled ... ok
test extract::tests::x_real_ip_requires_exactly_one_valid_header ... ok
test extract::tests::oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls ... ok
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok
test state::tests::omitted_forwarded_for_is_absent_from_network_object ... ok
test state::tests::network_detail_is_added_to_empty_and_object_details ... ok
test state::tests::existing_network_key_and_non_object_details_are_preserved ... ok
test extract::tests::task_local_network_context_is_scoped ... ok

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/deps/lizen-a587aefa78013beb)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/deps/t05_server_e2e-54647e3e7bf0d7b1)

running 13 tests
test test_app_state_rejects_trust_proxy_without_trusted_cidrs ... ok
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_trusted_proxy_blacklist_and_network_audit_forensics ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_admin_login_lockout_resilience_and_trusted_ip_e2e ... ok
test test_trusted_proxy_blocks_xff_rate_limit_bypass ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.93s

     Running unittests src/lib.rs (target/debug/deps/lizen_storage-4759f1006043af52)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/deps/t03_storage-29bb3cc862a7c13b)

running 15 tests
test test_external_database_backends_when_configured ... ok
test test_in_memory_state_store_peek_and_reset_rate_limit ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_release_rate_limit ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_session_token_rotation_and_kick ... ok
test test_workspace_isolation_enforced ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.52s

     Running tests/t04_domain_services.rs (target/debug/deps/t04_domain_services-2491ee82f1748f82)

running 15 tests
test test_admin_login_l2_reservation_is_atomic_under_concurrency ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_admin_login_success_releases_only_its_reserved_l3_slot ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_admin_login_l3_reservation_is_atomic_under_concurrency ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok
test test_admin_login_pair_lockout_and_trusted_ip_immunity ... ok

test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.51s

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

#### 7.2.5 `python3 deploy/verify-deploy.py`（exit 0）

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
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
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

verify-deploy: 44 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

#### 7.2.6 `python3 sdks/verify_abi_parity.py`（exit 0）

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
