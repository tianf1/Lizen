# Task T05：`lizen-server` CLI、Wire v1 HTTP/WS 网关、强制 2FA Admin REST API 与静态前端托管

- **目标分支**：`feat/t05-server`（基于已合并 T04 的 `main` 切出）
- **前置依赖**：`T01`（Workspace）、`T02`（`lizen-proto`）、`T03`（`lizen-storage`）、`T04`（`lizen-domain` 核心服务与 `WireGateway`，均已合入 `main`）
- **下游衔接**：本任务完成后，下一步 **T06** 将把 `web/`（`satnaing/shadcn-admin`）正式接入本任务暴露的 `/api/v1/admin/**` 接口，因此本任务书第 6 节定义的 REST 路径、鉴权 Cookie/Header 协议与 DTO 字段为硬契约，不得擅自偏离。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`
  - `docs/protocol.md`
  - `docs/data-model.md`
  - `SECURITY.md`
  - `crates/lizen-domain/src/services/{auth,licensing,session,wire_gateway}.rs`

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`（仅允许在 `[workspace.dependencies]` 增加本任务必需依赖，如 `axum`、`tower`、`tower-http`、`clap`、`tracing-subscriber`、`rust-embed`、`mime_guess`、`futures-util`、`http`，以及测试期 `tokio-tungstenite` / `reqwest` 等轻量依赖；**严禁引入任何依赖进 `lizen-proto`**）
- `Cargo.lock`
- `crates/lizen-server/**`（主体交付物，拆分为 `lib.rs` + `main.rs` 以便集成测试直接装配 `Router`）
- `crates/lizen-domain/**`（仅限第 3 节列出的 4 项 T04 验收备忘小幅加固 + `WireGateway` 增补 `"ws_ticket"` 票据签发接口或端口）
- `crates/lizen-storage/**`（仅限第 3.2 节列出的 3 个极小仓储能力：`ping`/`sqlite_wal_enabled`、`reencrypt_all_vault_fields`、`workspace_overview_counts`）
- `docs/tasks/T05-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端文件与配置！）**
- **`crates/lizen-proto/**`（维持零改动、零 IO、零 async 运行时）**
- `crates/lizen-sdk-core/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`
- `docs/protocol.md`、`docs/architecture.md`、`SECURITY.md`、`AGENTS.md`、`clippy.toml`

---

## 2. 本机工具链与代码红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

- 必须全部零错误、零警告通过：
  - `cargo test --workspace`
  - `cargo check -p lizen-server --features embed-ui`（验证内嵌 `web/dist` 编译通过）
  - `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.90.0 clippy -p lizen-server --all-targets --features embed-ui -- -D warnings`
  - `cargo +1.90.0 fmt --all -- --check`
  - `cargo tree -p lizen-proto -e normal`（严格零 IO / 零 async）
  - `cargo tree -p lizen-domain -e normal`（严格零 `sea-orm`/`sqlx`/`axum`/`lizen-storage`）
- 保持 `unsafe_code = "deny"`、`unwrap_used = "deny"`，生产代码零 `unwrap()` / `expect()` / `panic!()`。
- **单二进制轻量原则**：避免拉入笨重无关依赖（不引 `actix`、`rocket`、`diesel`、`openssl`；TLS 统一使用 `rustls`）。

---

## 3. T04 验收遗留加固与极小仓储补齐

### 3.1 `crates/lizen-domain` 四项小幅加固
1. **`recharge_account_with_key` 密码模式限流**：当调用方通过 `password` 证明账号归属时，必须先执行与 `login_with_account` 同等级的 IP + 账号限流（如 `recharge:ip:{app_id}:{ip}`、`recharge:account:{app_id}:{subject_id}`），防止攻击者绕过登录限流利用 `recharge_key` 以 600 次/分钟放大触发 `Argon2id`。
2. **`activate_with_license_key` 提前校验 `hwid_factors`**：在调用 `redeem_license_key_atomic` 核销 `Unused` 卡密**之前**校验 `!input.hwid_factors.is_empty()`，防止畸形空硬件因子请求提前消耗未核销卡密并开始计时。
3. **`issue_session` 持锁后刷新最新权益**：获取 `_entitlement_guard` 后通过 `self.licensing.get_entitlement(workspace_id, app.id, entitlement.id)` 重读最新 `Entitlement`，消除并发换绑/扣次瞬间的陈旧快照。
4. **`PasswordHasher` 有界异步池防卡死**：在 `PasswordHasher` 保留现有同步方法兼容单测的同时，增加异步方法 `hash_password_async` / `verify_password_async` / `verify_dummy_async`，内部通过 `tokio::sync::Semaphore`（并发上限 `min(available_parallelism, 8)`）+ `tokio::task::spawn_blocking` 执行 `Argon2id`，并在 `AdminAuthService` 与 `LicensingService` 的异步流程中切换为调用异步方法，确保高并发登录绝不阻塞 Tokio 网络/WS 工作线程（`crates/lizen-domain/Cargo.toml` 仅允许为 `tokio` 增开 `rt` feature，严禁引入 `net`/`fs`/`macros` 或任何数据库/HTTP 依赖）。

### 3.2 `crates/lizen-storage` 三项极小补齐
1. **健康与 WAL 诊断**：在 `SeaOrmStore` 提供 `pub async fn ping(&self) -> DomainResult<()>`（执行 `SELECT 1`）与 `pub async fn sqlite_wal_enabled(&self) -> DomainResult<Option<bool>>`（SQLite 下查询 `PRAGMA journal_mode`，Postgres/MySQL 返回 `Ok(None)`）。
2. **主密钥在线轮换重加密**：在 `SeaOrmStore` 提供 `pub async fn reencrypt_all_vault_fields(&self) -> DomainResult<ReencryptReport>`，使用 `lizen_proto::vault_reencrypt` 在事务中将全部 `applications.{sign_priv_key_enc, kex_priv_key_enc}` 与 `admin_users.totp_secret_enc` 平滑重加密为当前 `MasterKeyRing` 的激活主密钥，幂等跳过已使用当前 `key_id` 的行，返回各表扫描/重加密行数统计。
3. **工作区概览统计聚合**：在 `SeaOrmStore`（或 `LicensingRepo`）提供 `workspace_overview_counts(&self, workspace_id: Uuid) -> DomainResult<WorkspaceOverviewCounts>`，通过 SQL `COUNT(*)` 高效返回 `total_apps`、`active_apps`、`total_subjects`、`unused_keys`、`redeemed_keys`、`online_sessions`（避免全表拉取计数）。

---

## 4. 配置系统与五大 CLI 子命令（`crates/lizen-server`）

使用 `clap`（`derive` + `env`）实现 12-Factor 配置与单二进制 CLI（二进制名 `lizen`）：

### 4.1 统一环境变量与参数

| 参数 / 环境变量 | 默认值 | 安全语义 |
|---|---|---|
| `--database-url` / `LIZEN_DATABASE_URL` | `sqlite://./lizen.db?mode=rwc` | 支持 SQLite / PostgreSQL / MySQL |
| `--master-key` / `LIZEN_MASTER_KEY` | 无（必填） | 格式 `<key_id>:<base64url_32B>`，绝不打印到日志 |
| `--previous-master-keys` / `LIZEN_PREVIOUS_MASTER_KEYS` | 空 | 逗号分隔的旧主密钥，用于 `MasterKeyRing` 解密与轮换 |
| `--bind` / `LIZEN_BIND` | `127.0.0.1:8080` | 监听地址 |
| `--mode` / `LIZEN_MODE` | `self_hosted` | `self_hosted` 或 `platform` |
| `--trust-proxy` / `LIZEN_TRUST_PROXY` | `false` | **默认关闭**：仅当为 `true` 时采信 `X-Forwarded-For`（最左侧非空 IP）/ `X-Real-IP`；为 `false` 时强制使用 TCP `ConnectInfo<SocketAddr>` 对端 IP，严防客户端伪造请求头绕过限流与黑名单 |
| `--cookie-secure` / `LIZEN_COOKIE_SECURE` | `true` | 本地纯 HTTP 调试可显式设为 `false` |
| `--cors-origins` / `LIZEN_CORS_ORIGINS` | 空（同源） | 逗号分隔的允许 Origin 列表（如开发期 `http://localhost:5173`）；**严禁**对带凭据请求配置通配符 `*` |
| `--ui-dir` / `LIZEN_UI_DIR` | 无 | 运行时静态前端目录覆盖（优先于内嵌资源） |

> **Session 签名密钥派生**：`LIZEN_COOKIE_SECRET` 若未单独配置，须通过 `HKDF-SHA256` 从当前激活 `MASTER_KEY` 进行域分离派生（`salt = "lizen-server-v1"`, `info = "lizen-admin-session-hmac-v1"`），零额外配置且与 Vault DEK 严格隔离。

### 4.2 五大子命令
1. **`lizen serve`**：校验 `MASTER_KEY`（缺失时输出清晰错误并提示运行 `lizen init` 或 `lizen keygen`，绝不静默使用硬编码弱密钥）→ 连接数据库并自动执行迁移 → 装配 `AppState` 与 Axum `Router` → 监听端口并处理 `SIGINT`/`SIGTERM` 优雅停机。
2. **`lizen init`**：支持 `--email`、`--password`（或 `LIZEN_INIT_PASSWORD` 环境变量）、`--workspace-slug`、`--workspace-name`、`--write-env <path>`；若未提供 `MASTER_KEY` 自动生成 256-bit `MasterKey`（`k1:...`），运行迁移并调用 `AdminAuthService::bootstrap_admin` 创建超级管理员；若传入 `--write-env`，将 `LIZEN_MASTER_KEY` 与 `LIZEN_DATABASE_URL` 写入目标 `.env` 文件（Unix 下设置 `0600` 权限），严禁把密码写入文件或日志。
3. **`lizen migrate`**：连接数据库执行 SeaORM `Migrator::up`（支持 `--status` 仅查看迁移状态）。
4. **`lizen keygen`**：
   - 默认模式：使用 CSPRNG 生成新的 `<key_id>:<base64url_32B>`（`--key-id`，默认 `k1`）输出到标准输出。
   - `--reencrypt` 模式：读取 `LIZEN_MASTER_KEY`（新激活密钥）+ `LIZEN_PREVIOUS_MASTER_KEYS`（旧密钥），连接数据库调用 `reencrypt_all_vault_fields` 完成全库信封重加密并输出轮换统计。
5. **`lizen doctor`**：支持 `--json` 输出，依次检查并报告：数据库连通性、SQLite WAL 状态（若为 SQLite）、迁移状态、`MASTER_KEY` 格式与解密自检、管理员是否已初始化、系统时钟（非负且合理 Unix 时间戳）、前端资源可用状态（`embed-ui` / `--ui-dir`）；存在硬故障时以非零状态码退出。

---

## 5. 客户端 Wire Protocol v1 入口（HTTP + WebSocket）

### 5.1 `POST /v1/rpc`
- 请求体上限严格限制为 **64 KiB**（超限返回 `413 Payload Too Large`）。
- 安全提取 `client_ip`（遵循 `trust_proxy` 策略）与服务端当前 `now_secs`。
- 解析 `lizen_proto::RequestEnvelope` → 交由 `WireGateway::handle_request_envelope(&envelope, &client_ip, now_secs)` 处理。
- 所有加密/签名 `ResponseEnvelope`（含 `OK`、`CLOCK_SKEW`、`REPLAY_DETECTED`、`RATE_LIMITED` 及所有业务错误码）均以 HTTP `200 OK` + `application/json` + `Cache-Control: no-store` 返回。
- 仅在 JSON 信封本身无法解析（`400`）或 `app_id` 不存在无可用签名密钥（`404`）或无密钥限流（`429`）时返回纯 JSON 错误响应。

### 5.2 WebSocket 一次性升级票据与秒级推送（`GET /v1/ws?ticket=...`）
严格对齐 `docs/protocol.md` §4.2：
1. **签发短期一次性票据**：
   - 客户端先通过加密 `POST /v1/rpc` 调用 `op = "ws_ticket"`，载荷 `{ session_id, session_token }`。
   - 校验该会话在当前 `(workspace_id, app_id)` 下处于 `Online`、未过期且 `ct_eq_str(hash_token(session_token), session.token_hash)` 匹配。
   - 签发 32-byte CSPRNG `Base64URL` 一次性票据，存入服务端有界票据存储（`Moka` 或 `DashMap` + 过期淘汰，**TTL = 15 秒**），绑定 `(workspace_id, app_id, session_id, entitlement_id, device_id)`，返回 `{ ticket, expires_in_sec: 15, ws_path: "/v1/ws" }`。
2. **建立与维持 WebSocket 连接（`GET /v1/ws?ticket=...`）**：
   - 升级前**原子消费（remove）**该 `ticket`：不存在、已过期或重复使用一律拒绝（`401 Unauthorized`），确保票据严格一次性使用。
   - 升级后立即先订阅 `StateStore::subscribe_session_commands(app_id)`，**再**复查一次数据库会话状态仍为 `Online`（防止建连瞬间与踢人操作竞态漏收 `Kick`）。
   - 主循环使用 `tokio::select!` 双向并发处理：
     - **上行消息**：接收客户端发来的 `RequestEnvelope`（Text 或 Binary UTF-8 JSON，单帧上限 64 KiB），复用 `WireGateway::handle_request_envelope` 处理（支持 `heartbeat` / `consume_usage` / `logout` 等），返回对应的签名 `ResponseEnvelope`。
     - **下行实时推送**：监听 `StateStore` 广播事件：当 `event.session_id == Some(session_id)`（定向踢人/指令）或 `event.session_id.is_none()`（应用级公告广播）时，构造服务端签名推送帧：
       ```json
       {
         "v": 1,
         "type": "push",
         "app_id": "<uuid>",
         "session_id": "<uuid|null>",
         "command": "kick | announcement | update_required | ok",
         "ts": 1764720000,
         "payload": {},
         "sig": "<base64url Ed25519 signature>"
       }
       ```
       其中 `sig` 由该应用的 `app_sign_priv` 对域分离输入 `b"lizen-v1-ws-push:" || app_id_bytes || be64(ts) || command_str_bytes || canonical_payload_json_bytes` 签名（客户端可用硬编码 `app_sign_pub` 校验，防止中间人伪造假踢人帧或假公告）；
     - 若指令为 `HeartbeatCommand::Kick`，发送签名推送帧后立即优雅发送 WebSocket Close 帧并断开连接。

---

## 6. 管理员强制 2FA 鉴权与 Admin REST API（T06 后台硬契约）

### 6.1 管理员会话与强制 2FA 两段式状态机（绝不允许跳步）

> **核心安全红线**：密码验证通过后**绝不签发完整管理会话**；`challenge_token`（5 分钟 TTL，HMAC-SHA256 签名，绑定 `admin_id`、`stage`、`exp`、`jti`，服务端一次性消费）与正式 `AdminSession` 严格隔离，任何业务 `/api/v1/admin/*` 接口收到 `challenge_token` 必须返回 `401 Unauthorized`。

- **正式会话传递**：支持 `HttpOnly; SameSite=Lax; Path=/`（按 `cookie_secure` 加 `Secure`）Cookie `lizen_admin_session`，同时兼容 `Authorization: Bearer <session_token>`（便于自动化测试与 CLI/脚本调用）。
- **会话服务端可吊销**：服务端维护有界会话表（如 `Moka` TTL 12 小时，存 `hash_token(session_token)` → `{ admin_id, workspace_id, role, created_at_ms }`），登出或管理员被停用立即失效。
- **Cookie 写接口 CSRF 防护**：所有 `POST` / `PATCH` / `PUT` / `DELETE` 管理接口若通过 Cookie 鉴权，当请求带 `Origin` 头时必须校验其与当前 `Host` 或 `cors_origins` 匹配（不匹配返回 `403 Forbidden`）。

#### 认证端点清单
| 方法与路径 | 鉴权 | 请求体 | 响应体 |
|---|---|---|---|
| `POST /api/v1/admin/auth/login` | 公开 | `{ email, password }` | 未绑定 2FA：`{ status: "requires_2fa_enrollment", challenge_token, totp_secret, otpauth_uri }`；已绑定：`{ status: "requires_2fa_verification", challenge_token, has_totp, has_passkey }` |
| `POST /api/v1/admin/auth/2fa/enroll` | `challenge_token` (`enroll`) | `{ challenge_token, totp_secret, code }` | 校验成功落盘 TOTP + 设置 `lizen_admin_session` Cookie + 返回 `{ admin, session_token }` |
| `POST /api/v1/admin/auth/2fa/verify` | `challenge_token` (`verify`) | `{ challenge_token, code }` | 校验成功 + 设置 `lizen_admin_session` Cookie + 返回 `{ admin, session_token }` |
| `POST /api/v1/admin/auth/logout` | 完整会话 | 无 | 吊销服务端会话 + 清除 Cookie + `{ logged_out: true }` |
| `GET /api/v1/admin/auth/me` | 完整会话 | 无 | `{ admin, workspace, server_mode }` |

> **脱敏红线**：所有响应中的 `admin` DTO **绝不允许**包含 `password_hash` 或 `totp_secret_enc`，仅暴露 `id`、`workspace_id`、`email`、`role`、`status`、`has_totp`、`has_passkey`、`created_at_ms`。

### 6.2 业务管理 REST API（全部强制完整会话 + 自动注入会话 `workspace_id` 租户隔离）

统一响应格式：
- 成功：直接返回明确语义的 JSON 对象（或 `{ data: ... }`，请保持全接口风格统一并在 `T05-report.md` 附完整契约表供 T06 消费）；
- 失败：`{ "error": { "code": "<STABLE_CODE>", "message": "<safe message>" } }`，内部 `Storage`/`Crypto` 错误一律映射为 `500 INTERNAL_ERROR` + `"internal error"`，严禁泄露 SQL 或密钥细节。

| 模块 | 方法与路径 | 说明与安全约束 |
|---|---|---|
| **健康** | `GET /healthz` | 公开存活探针：`{ status: "ok", version, protocol_version: 1 }` |
| **就绪** | `GET /readyz` | 公开就绪探针：执行 `store.ping()`，正常 `200`，数据库异常 `503` |
| **概览** | `GET /api/v1/admin/overview` | 返回 `counts`（`total_apps`/`active_apps`/`total_subjects`/`unused_keys`/`redeemed_keys`/`online_sessions`）+ `recent_audit_logs`（最近 10 条） |
| **应用** | `GET /api/v1/admin/apps` | 列出当前 Workspace 全部应用（含 `sign_pub_key`/`kex_pub_key`，**绝不返回私钥**） |
| **应用** | `POST /api/v1/admin/apps` | 创建应用，自动生成 Ed25519 + X25519 密钥对并写 `app.created` 审计 |
| **应用** | `GET /api/v1/admin/apps/{app_id}` | 应用详情 + 当前在线会话数 |
| **应用** | `PATCH /api/v1/admin/apps/{app_id}/policy` | 更新认证模式/心跳模式/HWID策略/并发策略/换绑策略/离线租约上限/版本与公告，写 `app.policy_updated` 审计 |
| **卡密** | `GET /api/v1/admin/apps/{app_id}/keys` | 支持 `batch_id`、`status`、`limit`（最大 200）、`offset`；返回脱敏 DTO（**剥离 `key_hash`**） |
| **卡密** | `POST /api/v1/admin/apps/{app_id}/keys/batch` | 调用 `LicensingService::mint_license_key_batch`，一次性返回 `{ batch_id, keys, plaintext_keys }`，响应强制 `Cache-Control: no-store` |
| **卡密** | `PATCH /api/v1/admin/apps/{app_id}/keys/{key_id}/status` | 请求体 `{ status, revoke_entitlement }`，调用 `LicensingService::update_license_key_status` |
| **主体** | `GET /api/v1/admin/apps/{app_id}/subjects` | 支持 `limit`（最大 200）、`offset`；返回脱敏 DTO（**剥离 `password_hash`**）及关联权益列表 |
| **主体** | `PATCH /api/v1/admin/apps/{app_id}/subjects/{subject_id}/status` | 请求体 `{ status, ban_reason, kick_sessions }`；更新状态，若 `status != Active` 且 `kick_sessions` 为 true，同步踢出其全部权益下的在线会话并写审计 |
| **离线租约** | `POST /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/offline-lease` | 调用 `SessionService::issue_offline_lease`，返回 `{ lease }`（`Cache-Control: no-store`） |
| **在线会话** | `GET /api/v1/admin/apps/{app_id}/sessions` | 列出应用当前在线会话（**剥离 `token_hash`**） |
| **在线会话** | `POST /api/v1/admin/apps/{app_id}/sessions/{session_id}/kick` | 调用 `SessionService::kick_session`（DB + `StateStore` + 毫秒级 WS `Kick` 推送） |
| **设备绑定** | `GET /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices` | 列出权益下活跃设备绑定 |
| **设备绑定** | `POST /api/v1/admin/apps/{app_id}/devices/{device_id}/unbind` | 解绑设备并写 `device.unbound_by_admin` 审计 |
| **黑名单** | `GET /api/v1/admin/blacklist` | 支持 `app_id`（可选）、`include_global`（默认 `true`） |
| **黑名单** | `POST /api/v1/admin/blacklist` | 新增黑名单条目并写 `blacklist.added` 审计 |
| **黑名单** | `DELETE /api/v1/admin/blacklist/{entry_id}` | 删除黑名单条目并写 `blacklist.removed` 审计 |
| **审计日志** | `GET /api/v1/admin/audit-logs` | 支持 `app_id`（可选）、`limit`（最大 200）、`offset`，按时间倒序分页返回 |

---

## 7. 安全响应头、请求限制与单文件静态 UI 托管（`rust-embed`）

1. **全局安全响应头中间件**：
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
   - 所有 `/api/v1/admin/*` 与 `/v1/rpc` 响应统一追加 `Cache-Control: no-store`
2. **请求体上限**：`/v1/rpc` `64 KiB`；`/api/v1/admin/*` `256 KiB`。
3. **静态前端托管（`crates/lizen-server/src/static_ui.rs`）**：
   - 在 `crates/lizen-server/Cargo.toml` 定义可选 feature `embed-ui`（默认关闭，确保无 Node.js 的纯 Rust CI 也能通过 `cargo test --workspace`；开启 `--features embed-ui` 时通过 `rust-embed` 内嵌 `../../web/dist`）。
   - 同时支持运行时 `--ui-dir <path>` 挂载外部构建目录，必须校验规范化路径防止目录穿越（`..`）。
   - **路由隔离红线**：任何未命中的 `/api/*`、`/v1/*`、`/healthz`、`/readyz` 请求**绝不能**回退到 SPA `index.html`，必须返回标准 JSON `404`。
   - 缓存策略：`/assets/*` 带 `Cache-Control: public, max-age=31536000, immutable`；`index.html` 带 `Cache-Control: no-cache`。

---

## 8. 必须通过的集成测试清单（`crates/lizen-server/tests/t05_server_e2e.rs`）

全部基于真实 `SeaOrmStore`（SQLite 临时库）+ `InMemoryStateStore` + 绑定到 `127.0.0.1:0` 的真实 Axum TCP Server：

1. **`test_health_ready_security_headers_and_api_404_isolation`**：验证 `/healthz`、`/readyz`、全局安全响应头、以及不存在的 `/api/v1/admin/does-not-exist` 返回 JSON `404`（不返回 HTML）。
2. **`test_admin_mandatory_2fa_full_http_lifecycle`**：
   - `bootstrap_admin` → `POST /api/v1/admin/auth/login` 返回 `requires_2fa_enrollment` + `challenge_token`，且响应中无会话 Cookie；
   - 使用 `challenge_token` 访问 `GET /api/v1/admin/apps` 被拒（`401`）；
   - `POST /api/v1/admin/auth/2fa/enroll` 完成首次强制绑定 → 拿到 `HttpOnly` Cookie → `GET /api/v1/admin/auth/me` 成功且不含 `password_hash` / `totp_secret_enc`；
   - `POST /api/v1/admin/auth/logout` 吊销会话 → 旧 Cookie 访问被拒（`401`）；
   - 再次登录返回 `requires_2fa_verification` → `2fa/verify` 成功一次，重放同一 `challenge_token` 或同一 TOTP 码均被拒。
3. **`test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization`**：
   - 应用创建/列表/策略更新（不含私钥）→ 批量铸造卡密（一次性返回明文 + `Cache-Control: no-store`）→ 列表查卡密（不含 `key_hash` 与明文）→ 冻结/作废卡密 → 查主体（不含 `password_hash`）与封禁踢人 → 签发离线租约并本地 `lizen_proto::verify_offline_lease` 验证 → 黑名单增删查 → 概览统计计数核对 → 审计日志核对。
4. **`test_wire_v1_http_rpc_end_to_end_and_body_limit`**：
   - 真实 HTTP `POST /v1/rpc` 跑通 `activate_key` → `heartbeat`（令牌轮换）→ `consume_usage` → `logout`；
   - 验证偏移时间戳收到带签名的 `CLOCK_SKEW`，重放信封收到带签名的 `REPLAY_DETECTED`；
   - 验证超过 64 KiB 的畸形大请求体被 `413` 拦截。
5. **`test_websocket_ticket_and_millisecond_kick_push`**：
   - 通过 `/v1/rpc` 激活卡密并换取一次性 `ws_ticket` → 真实 WebSocket 客户端连入 `ws://127.0.0.1:<port>/v1/ws?ticket=...`；
   - 验证同一 `ticket` 第二次连接被 `401` 拒绝；
   - 管理员调用 `POST /api/v1/admin/apps/{app_id}/sessions/{session_id}/kick` → WebSocket 客户端在 **300ms 内**收到推送帧，使用 `app_sign_pub` 验签通过且 `command == "kick"`，随后连接关闭。
6. **`test_trust_proxy_blocks_spoofed_forwarded_ip`**：
   - 默认 `trust_proxy = false` 时，拉黑 `127.0.0.1` 后客户端伪造 `X-Forwarded-For: 1.2.3.4` 仍被精准拦截，无法绕过黑名单。
7. **`test_cli_init_migrate_keygen_reencrypt_and_doctor`**：
   - 覆盖 `init`、`migrate`、`keygen`（生成密钥 + `k1` → `k2` 全库信封重加密，重加密后移除旧密钥 `k1` 仍能正常解密应用私钥与管理员 TOTP 密钥）及 `doctor` 健康诊断。
8. **`test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn`**：
   - 覆盖 `recharge_account_with_key` 密码模式触发独立限流；
   - 覆盖 `activate_with_license_key` 传入空 `hwid_factors` 返回 `InvalidInput` 且不消耗 `Unused` 卡密。

---

## 9. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo test --workspace
cargo check -p lizen-server --features embed-ui
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 clippy -p lizen-server --all-targets --features embed-ui -- -D warnings
cargo +1.90.0 fmt --all -- --check
cargo tree -p lizen-proto -e normal
cargo tree -p lizen-domain -e normal
```

完成后将变更清单、完整 Admin REST API 契约速查表（供下一步 T06 前端对接）、关键安全设计说明与上述命令的完整输出写入 `docs/tasks/T05-report.md`，提交至分支 `feat/t05-server` 后汇报完成。
