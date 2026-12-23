# Task T10：代理可信链加固、防管理员定向锁死 DoS、审计网络取证与 CI 全绿修复

- **目标分支**：`feat/t10-security-hardening`（基于最新 `main` 切出）
- **前置依赖**：`T01`–`T09` 均已验收合并入 `main`
- **里程碑定位**：本任务是 **`v0.1.1` 安全加固与 CI 收口补丁**，用于彻底封堵白盒审计与真实 Docker + Nginx 渗透测试中复现的 **3 条可利用攻击链**，并同步修复 GitHub Actions CI/Release 中已暴露的 **2 个跨平台失败点**。本任务验收合入并确认 GitHub Actions 8/8 全绿后，即可发布正式 `v0.1` Release 并启动 `v0.2`（`T11` QuickJS 云函数）。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `SECURITY.md`
  - `crates/lizen-server/src/extract.rs`
  - `crates/lizen-server/src/config.rs`
  - `crates/lizen-server/src/cli.rs`
  - `crates/lizen-server/src/state.rs`
  - `crates/lizen-domain/src/services/auth.rs`
  - `deploy/nginx-baota.conf`
  - `deploy/verify-deploy.py`
  - `.github/workflows/ci.yml` & `.github/workflows/release.yml`

---

## 1. 背景与待关闭问题清单

### 1.1 白盒审计与 Docker + Nginx 实测确认的 3 条可利用链路
1. **高危 — `X-Forwarded-For` 伪造绕过 IP 限流**：
   - `crates/lizen-server/src/extract.rs` 在 `trust_proxy=true` 时取 `X-Forwarded-For` **最左侧** IP；而 `deploy/nginx-baota.conf` 使用 `$proxy_add_x_forwarded_for` 将攻击者自带头保留在最左侧。轮换 `X-Forwarded-For` 可直接绕过所有按 IP 维度的限流桶（admin 登录 IP 桶 30/min、2FA 挑战 IP 桶 60/min、Wire RPC IP 桶 600/min、注册 IP 桶 20/5min），并可借未知邮箱触发 64 MiB Argon2id dummy 校验放大资源消耗。
2. **高/中危 — `X-Forwarded-For` 伪造绕过 IP 黑名单 + 审计 IP 污染**：
   - 同根因。即使真实观测 IP 已加入工作区全局黑名单，攻击者在客户端注入 `X-Forwarded-For: 203.0.113.77` 即可成功完成 Wire `register` / `login` / `activate_key` / `heartbeat`，且 `audit_logs.ip` 被覆盖为伪造 IP，丢失真实 TCP peer 与代理链取证信息。
3. **低/中危 — 管理员账号定向锁死（DoS）**：
   - `crates/lizen-domain/src/services/auth.rs` 中 `ADMIN_LOGIN_ACCOUNT_MAX = 10 / 60s` 对所有来源 IP 共享一个全局总次数桶，攻击者仅需 10 次/分钟错误密码即可持续令合法管理员收到 `429 RATE_LIMITED` 而无法登录。

### 1.2 GitHub Actions CI 已暴露的 2 个失败点
4. **`Rust core` CI 失败（`crates/lizen-server/tests/t05_server_e2e.rs:1987`）**：
   - `test_cli_init_migrate_keygen_reencrypt_and_doctor` 硬编码指向 `../../web/dist`；干净 CI 检出环境尚未构建 `web/`（且 `web/dist` 被 `.gitignore`），导致 `lizen doctor --ui-dir ...` 报 `No such file or directory`。
5. **`SDK matrix (windows-latest)` 与 `release.yml` Windows 失败**：
   - `.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 的 `Ensure python3 alias (Windows)` 步骤无条件执行 `Copy-Item python.exe python3.exe -Force`；在 `actions/setup-python@v5` 上 `python3.exe` 已指向 `python.exe` 本身，PowerShell 直接报错 `Cannot overwrite the item ... with itself`。

---

## 2. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `crates/lizen-domain/src/ports.rs`
- `crates/lizen-domain/src/services/auth.rs`
- `crates/lizen-storage/src/state/memory.rs`
- `crates/lizen-storage/tests/t03_storage.rs`
- `crates/lizen-storage/tests/t04_domain_services.rs`
- `crates/lizen-server/src/config.rs`
- `crates/lizen-server/src/cli.rs`
- `crates/lizen-server/src/extract.rs`
- `crates/lizen-server/src/state.rs`
- `crates/lizen-server/src/auth.rs`
- `crates/lizen-server/src/admin.rs`
- `crates/lizen-server/src/wire.rs`
- `crates/lizen-server/tests/t05_server_e2e.rs`
- `deploy/nginx-baota.conf`
- `deploy/docker-compose.yml`
- `deploy/.env.example`
- `deploy/README.md`
- `deploy/verify-deploy.py`
- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `docs/tasks/T10-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端源码或配置！）**
- **`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`**
- **`sdks/**`**
- **`Cargo.toml`、`Cargo.lock`**（本任务全部采用 `std::net` 与已有依赖实现，**禁止引入任何新 Crate**！）
- `AGENTS.md`、`SECURITY.md`、`clippy.toml`、`README.md`、`README.zh-CN.md`、`docs/protocol.md`、`docs/architecture.md`、`docs/data-model.md`、`docs/client-hardening.md`、`docs/features.md`、`docs/features.zh-CN.md`

---

## 3. 本机工具链与核心工程红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

- 严格遵守工作区 lint：`unsafe_code = "deny"`、`unwrap_used = "deny"`、`clippy --workspace --all-targets -- -D warnings`、`cargo +1.90.0 fmt --all -- --check`（注意本机若默认 `rustc` 与 `1.90.0` 存在差异，务必保证 `1.90.0` 下 `fmt`、`clippy`、`test` 零错误零警告）。
- **Fail-Closed 原则**：代理头解析、CIDR 校验、缺失/畸形/冲突头一律回退到可信 TCP peer，**绝不放宽校验或跳过畸形段去信任客户端左侧输入**。
- **不破坏数据库表结构与已有 REST/Wire 契约**：`audit_logs` 保持 v0.1 Schema 零变更，网络取证信息通过 `detail_json` 增量结构化记录，确保 `web/` 现有管理端零改动完全兼容。

---

## 4. 交付物详细规格

### 4.1 受信代理 CIDR 配置与从右往左 XFF 解析（关闭攻击 #1 & #2）

#### A. `TrustedCidr` 与配置项（`crates/lizen-server/src/config.rs` & `cli.rs`）
1. 在 `crates/lizen-server/src/config.rs` 实现零外部依赖的 `TrustedCidr`（基于 `std::net::{IpAddr, Ipv4Addr, Ipv6Addr}`）：
   - `pub fn parse(raw: &str) -> Result<Self, String>`：
     - 支持标准 CIDR（如 `127.0.0.0/8`、`::1/128`、`172.18.0.2/32`、`10.0.0.0/8`）以及裸单 IP（如 `127.0.0.1` 自动等价 `/32`，`::1` 自动等价 `/128`）；
     - 统一对网络地址调用 `IpAddr::to_canonical()`（将 IPv4-mapped IPv6 如 `::ffff:127.0.0.1` 规范化为 IPv4 `127.0.0.1`，注意前缀长度若原为 IPv6 `/96..=128` 同步换算为 IPv4 `/0..=32`）；
     - **安全红线**：无条件拒绝通配前缀 `0`（`0.0.0.0/0`、`::/0`）以及越界/非法掩码，返回明确错误信息（与拒绝 `CORS=*` 保持同等严格基线）；
   - `pub fn contains(&self, ip: IpAddr) -> bool`：先对 `ip` 调用 `ip.to_canonical()`，再做按位前缀匹配；
   - `pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<TrustedCidr>, String>`：按逗号拆分、去空、去重、逐项解析；
   - `pub fn default_trusted_proxies() -> Vec<TrustedCidr>`：默认返回 `[127.0.0.0/8, ::1/128]`（最小权限默认：仅信任本机环回反代）。
2. 扩展 `ServerConfig` 与 `GlobalArgs`：
   - `ServerConfig` 新增 `pub trusted_proxies: Vec<TrustedCidr>`（`Default` 填充 `default_trusted_proxies()`）；
   - `GlobalArgs` 新增 `--trusted-proxies`（环境变量 `LIZEN_TRUSTED_PROXIES`，默认值 `"127.0.0.0/8,::1/128"`）；
   - 启动校验红线（在 `server_config()` 与 `AppState::new()` 双向兜底）：若 `trust_proxy == true` 且 `trusted_proxies.is_empty()`，**直接 fail-fast 报错退出**，严禁在无白名单时启用代理头信任！
3. 增强 `lizen doctor`（`crates/lizen-server/src/cli.rs`）：
   - 新增名为 `"proxy_trust"` 的体检项：
     - `trust_proxy == false` → `ok: true`, `detail: "disabled (direct TCP peer)"`；
     - `trust_proxy == true` 且 `trusted_proxies` 非空合法 → `ok: true`, `detail: "enabled (<cidr_list>)"`；
     - `trust_proxy == true` 但 `trusted_proxies` 为空或配置非法 → `ok: false`（输出清晰错误）。
   - 注意保持 `test_cli_init_migrate_keygen_reencrypt_and_doctor` 中已有 7 项检查名称不变，仅新增 `"proxy_trust"`。

#### B. 从右往左受信代理链解析（`crates/lizen-server/src/extract.rs`）
1. 新增请求级网络上下文结构：
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub(crate) struct ClientNetworkInfo {
       /// 经受信代理链解析后的权威客户端 IP（用于限流、黑名单与 `audit_logs.ip`）。
       pub client_ip: String,
       /// 套接字直接观测到的 TCP peer IP（规范化后，绝不受 HTTP 头影响）。
       pub peer_ip: String,
       /// 本次请求是否来自受信代理且采信了转发头（`trust_proxy && peer in trusted_proxies`）。
       pub via_trusted_proxy: bool,
       /// 经清洗与长度截断后的原始 `X-Forwarded-For` 快照（仅用于审计取证，最大 256 字符；无该头时为 `None`）。
       pub forwarded_for: Option<String>,
   }
   ```
2. 实现 `pub(crate) fn extract_client_network(config: &ServerConfig, headers: &HeaderMap, peer: SocketAddr) -> ClientNetworkInfo`（原有 `client_ip(...)` 可保留为薄包装调用 `extract_client_network(...).client_ip`）：
   - **Step 1 — 规范化直接 TCP peer**：`let peer_addr = peer.ip().to_canonical();`
   - **Step 2 — 采集审计用 `forwarded_for` 快照**：读取**所有** `x-forwarded-for` 头行（`headers.get_all("x-forwarded-for")`），按到达顺序用 `", "` 拼接，过滤掉所有控制字符（`char::is_control`），去除首尾空白；若非空则按字符数截断至最多 `256` 字符（超长时保留尾端或截断并避免破坏 UTF-8 边界；推荐在多段伪造场景保留最右侧有取证价值的片段或截断前 256 字符并注明——**硬要求**：若超长，保留最后 256 字符加 `"..."` 前缀，确保攻击者往左侧填充 10 KB 垃圾时仍能看到最右侧真实代理追加段！）。
   - **Step 3 — 校验 `trust_proxy` 与直接 peer 白名单**：
     - 若 `!config.trust_proxy` 或 `peer_addr` **不在** `config.trusted_proxies` 中：
       - **立即 fail-closed**：返回 `client_ip = peer_addr.to_string()`、`peer_ip = peer_addr.to_string()`、`via_trusted_proxy = false`、`forwarded_for`；完全忽略所有 `X-Forwarded-For` 与 `X-Real-IP`！
   - **Step 4 — 解析 `X-Forwarded-For`（从右往左消费受信代理跳）**：
     - 合并所有 `x-forwarded-for` 头行，按 `,` 拆分为 `tokens`（逐项 `trim()`，忽略纯空项；注意若存在 `x-forwarded-for` 头行但包含非 UTF-8 字节，直接 fail-closed 返回 `peer_addr`）。
     - 若存在任意 `x-forwarded-for` 头且 `tokens` 非空：
       - 从右往左遍历 `tokens.iter().rev()`：
         - 尝试解析 `token.parse::<IpAddr>().map(IpAddr::to_canonical)`；
         - **若解析失败（畸形/注入垃圾）**：**立即中止遍历并 fail-closed 返回 `peer_addr`**！绝不跳过畸形项继续读取左侧客户端输入，也绝不降级读取 `X-Real-IP`！
         - **若解析成功且该 IP 不属于 `config.trusted_proxies`**：此 IP 即为离受信代理边界最近的真实外部客户端 IP，**立即返回它**！左侧任何客户端伪造项全部丢弃。
         - **若解析成功且该 IP 属于 `config.trusted_proxies`**：记录 `last_trusted = Some(addr)`，继续向左剥离多层受信代理。
       - 若全部项均为合法且全部属于 `config.trusted_proxies`（例如本机环回客户端经本机 Nginx 访问，或全链路内部受信调用），返回最左侧的 `last_trusted`。
     - 若请求中完全没有 `x-forwarded-for` 头（或全部为空白）：
       - 读取 `headers.get_all("x-real-ip")`：仅当**恰好只有 1 个**有效 `X-Real-IP` 头且能解析为合法 `IpAddr` 时返回其 `to_canonical().to_string()`；若有多个冲突 `X-Real-IP` 头或非法值，**fail-closed 返回 `peer_addr`**。

---

### 4.2 全链路审计网络取证（TCP peer + 代理链防污染）

1. 在 `crates/lizen-server/src/extract.rs` 定义任务局部上下文（零 `unsafe`）：
   ```rust
   tokio::task_local! {
       static CURRENT_NETWORK: ClientNetworkInfo;
   }
   ```
   并提供辅助函数 `scope_request_network(info: ClientNetworkInfo, fut: F)` 与 `current_request_network() -> Option<ClientNetworkInfo>`。
2. 在 `crates/lizen-server/src/state.rs`：
   - 新增 Axum 中间件 `attach_request_network`（挂载在 `build_router` 的全局层）：从 `request.extensions().get::<ConnectInfo<SocketAddr>>()` 与 `request.headers()` 计算 `ClientNetworkInfo`，同时写入 `request.extensions_mut().insert(info.clone())` 并在 `scope_request_network(info, next.run(request))` 中执行后续路由；
   - 实现装饰器 `NetworkEnrichingSecurityRepo`（包裹底层 `Arc<dyn SecurityRepo>`，注入到 `AppState` 的 `security`、`LicensingService`、`SessionService`、`WireGateway`、`AdminAuthService` 以及 `append_admin_audit`）：
     - 除 `append_audit_log` 外其余方法透传；
     - 在 `append_audit_log` 中：若 `current_request_network()` 返回 `Some(net)`，将网络取证对象合并写入 `entry.detail_json` 的 `"network"` 字段：
       ```json
       {
         "peer_ip": "172.18.0.2",
         "via_trusted_proxy": true,
         "forwarded_for": "203.0.113.77, 172.18.0.1"
       }
       ```
       - 当 `net.forwarded_for` 为 `None` 时省略 `"forwarded_for"` 字段（保持日常直连日志精简）；
       - 合并时严格保留原有 `detail_json` 中的所有字段（若原有为 `None` 则新建 `{"network": ...}`；若原有为 JSON Object 则仅在不覆盖已有 `"network"` 键的前提下插入 `"network"`；若原有为非 Object JSON 则包装为 `{"detail": <orig>, "network": ...}`）。
3. 在 `crates/lizen-server/src/wire.rs`：
   - WebSocket 升级后异步执行的 `handle_socket(...)` 必须用 `scope_request_network(network_info, handle_socket(...))` 包裹，确保长连接期间产生的 `session.*` / `wire.*` 审计事件同样携带完整的真实 TCP `peer_ip` 与代理链取证信息。

---

### 4.3 防管理员账号定向锁死 DoS 限流重构（关闭攻击 #3）

#### A. `StateStore` 最小扩展（`crates/lizen-domain/src/ports.rs` & `crates/lizen-storage/src/state/memory.rs`）
在 `StateStore` Trait 新增两个与未来 `RedisStateStore` 天然兼容的最小原语：
1. `async fn peek_rate_limit(&self, bucket_key: &str, max_requests: u64, window: Duration) -> DomainResult<RateLimitDecision>;`
   - 只读检查当前窗口状态，**绝不递增计数**；
   - 校验 `max_requests > 0`、`!window.is_zero()`（与 `check_rate_limit` 一致）；
   - 桶不存在或窗口已过期时返回 `RateLimitDecision { allowed: true, remaining: max_requests, reset_after_ms: window_ms }`；
   - 窗口仍活跃时返回 `allowed: count < max_requests`、`remaining: max_requests.saturating_sub(count)` 与实际 `reset_after_ms`。
2. `async fn reset_rate_limit(&self, bucket_key: &str) -> DomainResult<()>;`
   - 清除指定 `bucket_key`（不存在时静默成功）。

在 `InMemoryStateStore` 实现上述两方法，并在 `crates/lizen-storage/tests/t03_storage.rs` 补齐契约单测。

#### B. 多层防锁死登录限流与可信 IP 免疫（`crates/lizen-domain/src/services/auth.rs`）
将 `AdminAuthService::start_admin_login` 从旧的单层 `10/60s` 总请求账号桶升级为 **4 层纵深防爆破 + 防定向锁死机制**：

| 防护层 | 桶键 / 状态 | 阈值与窗口 | 计数时机 | 作用 |
|---|---|---|---|---|
| **L1：单 IP 总速率桶** | `admin:login:ip:{client_ip}` | `30 / 60s` | 每次请求（Argon2id 前） | 防止单 IP 滥用 64 MiB Argon2id dummy 校验或枚举邮箱 |
| **L2：`(IP, 账号)` 失败桶** | `admin:login:pair_fail:{client_ip}:{email}` | `5 次失败 / 60s` | `peek` 拦截于 Argon2id 前；仅密码/状态失败时递增；密码成功时 `reset` | 单攻击源失败 5 次即截断，**不再消耗全局账号桶**，且不影响任何其他 IP 上的管理员 |
| **L3：跨 IP 分布式失败保护** | `admin:login:account_fail:{email}` | `30 次失败 / 300s` | 仅对**非可信 IP** `peek` 拦截于 Argon2id 前；仅在 L1/L2 放行后密码/状态失败时递增 | 阻断僵尸网络分布式密码爆破 |
| **L4：已 2FA 认证可信 IP 免疫 + 告警审计** | `AdminAuthService` 内部有界 `trusted_login_ips` 缓存（上限 `4_096` 条，TTL `7 天`） | 仅在 `confirm_totp_enrollment` 或 `verify_admin_totp` **完整通过 2FA 后**记录 `(normalized_email, client_ip)` | 命中未过期记录时豁免 L3（仍严格受 L1 `30/60s` 与 L2 `5/60s` 约束） | 即使遭遇分布式僵尸网络打满 L3 锁死外部攻击源，管理员仍可从常用已认证 IP 正常登录，彻底消除定向锁死 DoS |

**安全细节红线（必须严格执行）**：
1. **零账号枚举泄露**：无论邮箱是否存在，密码校验前后的返回错误码均为 `DomainError::InvalidCredentials`（未知邮箱仍受 L1/L2/L3 约束并执行 `verify_dummy_async` 计时均衡）。
2. **失败审计与防洪告警**：
   - 当邮箱对应**已存在**的管理员记录且密码错误或账号非 Active 时，追加一条 `admin.login_failed` 审计日志（`detail: {"reason": "invalid_credentials" | "inactive_account"}`）；未知邮箱**不写**审计表，避免垃圾邮箱撑爆审计日志；
   - 当某存在管理员的 L3 `account_fail` 桶达到或超过阈值（`!acct_decision.allowed || acct_decision.remaining == 0`）时，通过限流键 `admin:login:lockout_alert:{email}`（`1 / 300s`）去重，写入一条 `admin.login_lockout_alert` 高危审计告警（`detail: {"email": ..., "threshold": 30, "window_secs": 300}`），提醒管理员正在遭受定向/分布式凭据攻击且不会刷屏审计表。
3. **有界内存**：`trusted_login_ips` 在插入时先清理过期条目；若仍达到上限 `4_096`，淘汰最早过期的条目，严禁无界增长。

---

### 4.4 部署模板、文档与静态守卫更新

1. **`deploy/nginx-baota.conf`**：
   - 将全部 5 个 `location` 中的：
     ```nginx
     proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
     ```
     统一替换为：
     ```nginx
     proxy_set_header X-Forwarded-For $remote_addr;
     ```
   - 在顶部注释与相关 `location` 注释中清晰说明：
     - 单层 Nginx/宝塔反代必须用 `$remote_addr` **覆盖**客户端输入，彻底杜绝 XFF 伪造；
     - 配套配置 `LIZEN_TRUST_PROXY=true` 与 `LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128`（Docker 跨容器反代时填写具体反代容器 IP 如 `172.18.0.2/32`，切勿填写覆盖不可信客户端的宽泛网段）；
     - 若前置还有 CDN / 云 LB，说明如何在 Nginx 配置 `set_real_ip_from` / `real_ip_header` 或将 CDN CIDR 加入 `LIZEN_TRUSTED_PROXIES`。
2. **`deploy/.env.example`、`deploy/docker-compose.yml`、`deploy/README.md`**：
   - 新增并透传 `LIZEN_TRUSTED_PROXIES`（默认值 `127.0.0.0/8,::1/128`）；
   - 在 `deploy/README.md` 补充可信代理 CIDR 配置与防 XFF 伪造安全说明。
3. **`deploy/verify-deploy.py`**：
   - 更新 Nginx 模板断言：要求包含 `proxy_set_header X-Forwarded-For $remote_addr;`，并新增**反向正则红线校验**，禁止 `deploy/nginx-baota.conf` 中再出现 `proxy_set_header\s+X-Forwarded-For\s+\$proxy_add_x_forwarded_for`；
   - 新增断言检查 `LIZEN_TRUSTED_PROXIES` 出现在 `deploy/.env.example`、`deploy/docker-compose.yml`、`deploy/README.md`；
   - 新增断言检查 `.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 中的 Windows `python3.exe` 存在性守卫（`Test-Path`）。

---

### 4.5 修复 2 个 GitHub Actions CI & Release 失败点

1. **`crates/lizen-server/tests/t05_server_e2e.rs`（`test_cli_init_migrate_keygen_reencrypt_and_doctor`）**：
   - 不再依赖未提交的 `../../web/dist`；改为在测试自身的临时目录中创建 `ui-dist/index.html`（最小合法 HTML），并把该临时目录传给 `--ui-dir`，确保在干净的 `git clone` CI 环境（未跑 `npm run build`）下 100% 稳定通过！
2. **`.github/workflows/ci.yml` & `.github/workflows/release.yml`**：
   - 将两处 Windows `Ensure python3 alias (Windows)` 步骤修复为幂等写法：
     ```powershell
     $pyDir = Split-Path (Get-Command python).Source
     $py3 = Join-Path $pyDir "python3.exe"
     if (-not (Test-Path $py3)) {
       Copy-Item (Join-Path $pyDir "python.exe") $py3 -Force
     }
     ```

---

## 5. 必须补齐的自动化安全回归测试

1. **`crates/lizen-server/src/config.rs` & `extract.rs` 单元测试**：
   - `TrustedCidr`：IPv4/IPv6 CIDR、裸 IP、IPv4-mapped IPv6（`::ffff:127.0.0.1`）规范化、拒绝 `0.0.0.0/0` 与 `::/0`、拒绝非法掩码、`trust_proxy=true` 且 `trusted_proxies=[]` 启动失败；
   - `extract_client_network` 完整矩阵：
     - `trust_proxy=false` 完全忽略 `XFF` 与 `X-Real-IP`；
     - `trust_proxy=true` 但 `peer` 不在 `trusted_proxies` 时完全忽略 `XFF` 与 `X-Real-IP`（`via_trusted_proxy=false`）；
     - `trust_proxy=true` 且 `peer=127.0.0.1` 收到被前置代理追加的 `XFF: 203.0.113.77, 198.51.100.9` → **必须返回 `198.51.100.9`**（忽略伪造 `203.0.113.77`）；
     - 多跳受信代理（`trusted_proxies=[127.0.0.1/32, 10.0.0.0/8]`）收到 `XFF: 203.0.113.77, 198.51.100.9, 10.0.1.5` → 剥离 `10.0.1.5` 后**返回 `198.51.100.9`**；
     - 多行 `X-Forwarded-For` 头拼接走私测试 → 仍准确取最右非受信 IP；
     - 畸形最右段（如 `XFF: 1.2.3.4, bogus`）→ **fail-closed 返回 `peer_ip`**（绝不回退到 `1.2.3.4` 或 `X-Real-IP`）；
     - 无 XFF 但存在多个冲突 `X-Real-IP` → **fail-closed 返回 `peer_ip`**；
     - 超长/含控制字符的 XFF 头 → `forwarded_for` 快照控制字符清洗且长度受限并保留尾段。
2. **`crates/lizen-storage/tests/t03_storage.rs` & `t04_domain_services.rs` 测试**：
   - `peek_rate_limit` 只读不递增与 `reset_rate_limit` 清除行为；
   - 防定向锁死 DoS 场景：
     - 攻击者 IP `A` 连续 5 次错误密码后第 6 次立即被 `RateLimited`，但另一 IP `B` 的合法管理员用正确密码仍一次成功；
     - 分布式多 IP（≥6 个外部 IP 各失败 5 次触发 30 次阈值）使新外部 IP 被 `RateLimited` 并写出限流去重后的 `admin.login_lockout_alert` 审计事件；而**曾通过完整 2FA 登录过的可信 IP** 依然可用正确密码正常登录；
     - 可信 IP 输入错误密码 5 次仍被 L2 `pair_fail` 截断（不存在爆破绕过）。
3. **`crates/lizen-server/tests/t05_server_e2e.rs` HTTP/Wire 端到端回归测试**：
   - 开启 `trust_proxy=true` + `trusted_proxies=[127.0.0.1/32]`：
     - 模拟攻击 #1：每次轮换 `X-Forwarded-For: 203.0.113.x, 198.51.100.40` 冲击 admin login，确认第 6 次针对同一邮箱即返回 `429`（单对桶拦截），对不同邮箱冲击到第 31 次仍触发 IP 桶 `429`（轮换伪造前缀 0 绕过）；
     - 模拟攻击 #2：将 `198.51.100.55` 加入全局黑名单，携带 `X-Forwarded-For: 203.0.113.77, 198.51.100.55` 调用 Wire `register`，确认被返回 `BLACKLISTED`；放行白名单 IP 后注册成功，查询 `/api/v1/admin/audit-logs` 断言 `subject.registered` 记录的 `ip == "198.51.100.56"` 且 `detail.network.peer_ip == "127.0.0.1"`、`detail.network.via_trusted_proxy == true`、`detail.network.forwarded_for` 包含原始代理链；
     - 模拟攻击 #3：单攻击 IP 连续错误登录 `admin@example.com` 被 `429` 后，另一 IP（经受信代理转发）用正确密码立即成功进入 2FA；完整 2FA 后分布式多 IP 打满 30 次失败触发 `admin.login_lockout_alert`，该已认证可信 IP 仍可正常登录。

---

## 6. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo +1.90.0 fmt --all -- --check
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 test --workspace
python3 deploy/verify-deploy.py
python3 sdks/verify_abi_parity.py
```

（若本机未安装 `+1.90.0` toolchain，请在报告中注明实际使用的 `rustc --version` 并同样确保 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 零错误零警告；同时额外确认即使删掉或临时移开 `web/dist`，`cargo test -p lizen-server --test t05_server_e2e test_cli_init_migrate_keygen_reencrypt_and_doctor` 依然 100% 通过！）

完成后将改动清单、每项安全修复的设计要点与边界证明，以及上述全部验收命令的完整输出写入 `docs/tasks/T10-report.md`，提交至分支 `feat/t10-security-hardening` 后汇报完成。
