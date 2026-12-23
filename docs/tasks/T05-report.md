# T05 交付报告：`lizen-server` CLI、Wire v1 HTTP/WS、强制 2FA Admin REST API 与静态前端托管

- **分支**：`feat/t05-server`（基于 `main` `ded991c` 切出）
- **任务书**：`docs/tasks/T05-lizen-server.md`
- **状态**：实现、任务书 8 组端到端测试 + 1 组审计回归测试与第 9 节全部验收命令均已完成，退出码均为 `0`。

---

## 1. 变更清单

仅修改任务书 `Allowed Paths` 内文件；`web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`、`docs/protocol.md`、`docs/architecture.md`、`SECURITY.md`、`AGENTS.md`、`clippy.toml` 零改动。

### 1.1 Workspace 清单

| 文件 | 变更 |
|---|---|
| `Cargo.toml` | `[workspace.dependencies]` 新增 `axum`、`tower-http`、`clap`、`tracing-subscriber`、`rust-embed`、`mime_guess`、`futures-util`、`tokio-tungstenite`、`reqwest`（测试用）；未向 `lizen-proto` 增加任何依赖 |
| `Cargo.lock` | 对应依赖锁定 |

### 1.2 `crates/lizen-domain/**`（仅 T04 四项加固 + `ws_ticket` 端口）

| 文件 | 变更 |
|---|---|
| `crates/lizen-domain/Cargo.toml` | `tokio` 仅增开 `rt` feature（维持 `default-features = false`，无 `net`/`fs`/`macros`） |
| `crates/lizen-domain/src/services/auth.rs` | `PasswordHasher` 新增 `hash_password_async` / `verify_password_async` / `verify_dummy_async`，通过 `min(available_parallelism, 8)` 信号量 + `spawn_blocking` 执行 Argon2id；`AdminAuthService` 异步流程切换至异步方法 |
| `crates/lizen-domain/src/services/licensing.rs` | `recharge_account_with_key` 密码模式增加与登录同等级的独立 IP/账号/组合限流；`activate_with_license_key` 在核销前校验空 `hwid_factors`；`LicensingService` 异步流程切换至异步 hasher |
| `crates/lizen-domain/src/services/session.rs` | `issue_session` 获取按权益互斥锁后重读最新 `Entitlement`，消除陈旧快照 |
| `crates/lizen-domain/src/services/wire_gateway.rs` | 新增 `WsTicketPort`、`WsTicketRequest`、`WsTicketOutput`，`WireGateway::with_ws_ticket_port` 与 `op = "ws_ticket"` 调度；保留 `WireGateway::new` 向后兼容（默认禁用端口） |
| `crates/lizen-domain/src/services/mod.rs`、`src/lib.rs` | 重导出新增端口/DTO |

### 1.3 `crates/lizen-storage/**`（三项极小仓储补齐）

| 文件 | 变更 |
|---|---|
| `crates/lizen-storage/src/store/maintenance.rs` | `SeaOrmStore::ping`、`sqlite_wal_enabled`、`reencrypt_all_vault_fields` 与 `ReencryptReport`（事务内全库信封重加密，按激活 `key_id` 幂等跳过） |
| `crates/lizen-storage/src/store/overview.rs` | `SeaOrmStore::workspace_overview_counts` 与 `WorkspaceOverviewCounts`（全部使用 `COUNT(*)` 聚合） |
| `crates/lizen-storage/src/store/mod.rs`、`src/lib.rs` | 注册并导出新增类型 |

### 1.4 `crates/lizen-server/**`（主体交付物）

| 文件 | 说明 |
|---|---|
| `crates/lizen-server/Cargo.toml` | 新增 Axum/Tower/Clap/Moka/rust-embed（可选 `embed-ui` feature）/测试依赖；二进制名 `lizen` |
| `crates/lizen-server/src/lib.rs` | 库入口与模块导出 |
| `crates/lizen-server/src/main.rs` | `#[tokio::main]` 入口，各 crate 协议版本一致性断言，错误输出到 stderr 并以非零退出 |
| `crates/lizen-server/src/config.rs` | `ServerMode`、`ServerConfig`、主密钥解析/格式化、`MasterKeyRing` 构建、CORS Origin 校验（拒绝 `*`） |
| `crates/lizen-server/src/error.rs` | 统一 `{ "error": { "code", "message" } }` JSON 错误；`Storage`/`Crypto` 统一映射 `500 INTERNAL_ERROR` + `"internal error"` |
| `crates/lizen-server/src/extract.rs` | `ApiJson`/`ApiQuery`/`ApiPath` 统一 JSON 校验错误、`trust_proxy` 客户端 IP、Cookie/Bearer 提权顺序、Origin CSRF 校验 |
| `crates/lizen-server/src/auth.rs` | HKDF 派生 HMAC 密钥、5 分钟一次性 challenge token、12 小时有界会话表、强制 2FA 登录/注册/校验/登出/me 处理器、`AdminContext` 提取器 |
| `crates/lizen-server/src/admin.rs` | 全部 Admin REST 业务端点、脱敏 DTO、审计写入、分页、workspace 租户隔离 |
| `crates/lizen-server/src/wire.rs` | `/v1/rpc`、15 秒一次性 WS 票据存储与签发端口、`/v1/ws` 双向 `select!`、Ed25519 签名推送帧 |
| `crates/lizen-server/src/static_ui.rs` | 可选 `embed-ui` 内嵌资源、`--ui-dir` 规范化目录防穿越、SPA 回退、缓存策略、非保留路由隔离 |
| `crates/lizen-server/src/state.rs` | `AppState` 装配、路由表、请求体限制、全局安全响应头、CORS、fallback/405、健康/就绪探针 |
| `crates/lizen-server/src/cli.rs` | `serve` / `init` / `migrate` / `keygen` / `doctor` 五大子命令、`.env` 0600 写入、优雅停机 |
| `crates/lizen-server/tests/t05_server_e2e.rs` | 任务书要求的 8 组端到端集成测试 + 1 组审计修复回归测试（真实 `SeaOrmStore` + `InMemoryStateStore` + 真实 TCP Axum Server） |

### 1.5 交付报告

| 文件 | 变更 |
|---|---|
| `docs/tasks/T05-report.md` | 本报告 |

---

## 2. 实现要点与 T04 验收遗留加固

### 2.1 T04 四项加固

1. **Recharge 密码模式限流**：`recharge_account_with_key` 使用 `password` 证明账号归属时，在读取主体与执行 Argon2id 前先过 `recharge:ip:{app_id}:{ip}`（100/60s）、`recharge:account:{app_id}:{subject_id}`（10/300s）与 `recharge:{app_id}:{ip}:{subject_id}`（20/60s）三个独立桶，与登录桶（`login:*`）互不消耗。
2. **空 HWID 不烧卡**：`activate_with_license_key` 在 `find_license_key_by_hash` / `redeem_license_key_atomic` 之前校验 `!input.hwid_factors.is_empty()`，返回 `InvalidInput` 且不创建 subject/entitlement、不改变卡密状态。
3. **持锁刷新权益**：`issue_session` 按 `entitlement.id` 获取进程内异步锁后调用 `LicensingRepo::get_entitlement` 重读最新权益，再执行状态、到期、设备/并发与换绑逻辑。
4. **Argon2id 有界异步池**：`PasswordHasher` 保留同步方法；新增 `hash_password_async` / `verify_password_async` / `verify_dummy_async`，信号量许可上限 `min(available_parallelism, 8)`，许可随闭包移入 `tokio::task::spawn_blocking` 并在整个 Argon2id 计算期间持有；明文密码以 `Zeroizing<String>` 传递；`AdminAuthService` 与 `LicensingService` 的异步流程均已切换。

### 2.2 存储补齐

- `ping()`：执行跨库 `SELECT 1`，校验返回值为 `1`。
- `sqlite_wal_enabled()`：SQLite 查询 `PRAGMA journal_mode` 返回 `Some(mode.eq_ignore_ascii_case("wal"))`；PostgreSQL/MySQL 返回 `Ok(None)`。
- `reencrypt_all_vault_fields()`：单事务扫描 `applications.{sign_priv_key_enc,kex_priv_key_enc}` 与 `admin_users.totp_secret_enc`；使用 `inspect_key_id` 跳过已处于激活 `key_id` 的字段；其余字段以对应 `VaultContext` 执行 `vault_reencrypt` 并更新；返回 `{ active_key_id, applications_scanned, applications_reencrypted, admin_users_scanned, admin_users_reencrypted }`。
- `workspace_overview_counts(workspace_id)`：返回 `{ total_apps, active_apps, total_subjects, unused_keys, redeemed_keys, online_sessions }`；`online_sessions` 统计 `state = online AND expires_at_ms > now_ms` 的会话；全部通过 SeaORM `PaginatorTrait::count` 发出 `COUNT(*)`。

### 2.3 配置与 CLI

- 全局参数/环境变量：`--database-url`/`LIZEN_DATABASE_URL`（默认 `sqlite://./lizen.db?mode=rwc`）、`--master-key`/`LIZEN_MASTER_KEY`、`--previous-master-keys`/`LIZEN_PREVIOUS_MASTER_KEYS`、`--bind`/`LIZEN_BIND`（默认 `127.0.0.1:8080`）、`--mode`/`LIZEN_MODE`（`self_hosted`/`platform`）、`--trust-proxy`/`LIZEN_TRUST_PROXY`（默认 `false`）、`--cookie-secure`/`LIZEN_COOKIE_SECURE`（默认 `true`，支持 `--cookie-secure=false` 或 `--cookie-secure false`）、`--cors-origins`/`LIZEN_CORS_ORIGINS`（默认空，拒绝 `*`）、`--ui-dir`/`LIZEN_UI_DIR`、`--cookie-secret`/`LIZEN_COOKIE_SECRET`。
- `serve`：缺主密钥时明确提示运行 `lizen init` 或 `lizen keygen`；连接后自动迁移；`SIGINT`/`SIGTERM` 优雅停机。
- `init`：缺省生成 `k1:<base64url_32B>` 256-bit 主密钥；迁移并调用 `AdminAuthService::bootstrap_admin`；`--write-env` 仅写入 `LIZEN_MASTER_KEY` 与 `LIZEN_DATABASE_URL`，不写密码，Unix 权限 `0600`。
- `migrate`：`Migrator::up`；`--status` 输出各迁移 `Applied`/`Pending`。
- `keygen`：默认输出新主密钥到 stdout；`--reencrypt` 使用 `MASTER_KEY` + `PREVIOUS_MASTER_KEYS` 完成全库信封重加密并输出 JSON 报告。
- `doctor --json`：依次输出 `database`、`sqlite_wal`、`migrations`、`master_key`、`admin_initialized`、`system_clock`、`frontend` 检查项；任一失败退出码非零。

### 2.4 审计修复记录

| 审计项 | 修复 |
|---|---|
| 保留路径可被百分号编码绕过 | `fallback` 使用严格 percent-decode 后路径判定保留前缀；解码失败直接 JSON 404；回归测试覆盖 `/api%2F...`、`/%61pi/...`、`/v1%2F...`、`/%68ealthz`。 |
| 在线重加密并发丢失更新 | 应用密文 UPDATE 增加旧密文条件，管理员 TOTP UPDATE 增加旧 `totp_secret_enc` 条件；`rows_affected != 1` 返回 `ConcurrentModification` 并回滚事务。 |
| Admin 请求输入校验不足 | 创建/更新应用增加名称、slug、心跳间隔 `15..=300`、阈值、非负策略值及字段长度校验；批量铸卡 `plan_code`、主体 `ban_reason`、黑名单 IP/CIDR/Subject 值与 reason 均在服务层校验并返回 `400 INVALID_INPUT`。 |
| `lease.issued` 审计 actor 可被伪造 | Admin 租赁端点先移除客户端传入的 `custom_meta.actor_id`，再强制写入已认证管理员 id；回归测试验证租约 `custom_meta.actor_id` 与审计 `actor_id` 均等于管理员 id。 |
| WS 不主动感知会话自然过期/主体停用 | 新增 5 秒周期复验，同时校验 DB 会话 Online 未过期、权益 Active 未过期且用量未耗尽、Subject Active；失效时发送 Close；升级检查与 `Lagged` 路径复用同一判定。 |
| 批量铸卡每请求 runtime 无并发上限 | Admin handler 增加进程内信号量（最多 4 个并发隔离执行器），避免阻塞线程池被无界占用；领域层 RNG 非 `Send` 根因受 T05 域层路径限制仍保留隔离执行方式。 |
| `migrate --status` / `doctor` 写迁移表 | 改为直接只读查询 `seaql_migrations`（表不存在视为全部 Pending），不再通过会调用 `Migrator::install` 的接口；CLI 回归测试验证全新库 status 后无 `seaql_migrations` 表。 |
| Origin 校验 scheme 未限制 | CORS 配置与 `origin_allowed` 仅接受 `http` / `https`，且拒绝带路径/查询/片段的 Origin。 |
| 主密钥与派生密钥内存清理 | `serve` 在完成密钥环与 AppState 初始化后对主密钥、历史密钥、cookie secret 字符串执行 `zeroize`；`ServerCrypto` 实现 `Drop` 清零 challenge key，HKDF 中间 `session_key` 使用 `Zeroizing`。 |
| 2FA challenge 端点无限流 / 超大 token | `2fa/enroll`、`2fa/verify` 在挑战校验前增加 IP 限流（60/60s），并拒绝长度 > 4096 的 challenge token。 |

> 未变更项：管理员角色 RBAC 策略任务书未定义，当前保持“所有 Active 管理员具备完整管理权限”；如 T06 开放 `agent`/`developer` 登录，应由架构另行给出权限矩阵。

---

## 3. Admin REST API 契约速查表（供 T06 前端对接）

### 3.1 全局约定

- **统一成功格式**：直接返回具名 JSON 对象（不使用 `{ "data": ... }` 包装）；除特别说明外成功状态均为 `200 OK`。
- **统一失败格式**：`{ "error": { "code": "<STABLE_CODE>", "message": "<safe message>" } }`。`Storage`/`Crypto` 一律 `500 INTERNAL_ERROR` + `"internal error"`。
- **鉴权**：支持 `Authorization: Bearer <session_token>`，或 `Set-Cookie: lizen_admin_session=<token>; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200`（`cookie_secure=true` 时追加 `Secure`）。`challenge_token` 不能用于任何完整会话接口（返回 `401`）。
- **CSRF**：Cookie 鉴权的 `POST`/`PATCH`/`PUT`/`DELETE` 请求若带 `Origin`，其 authority 必须匹配 `Host` 或命中 `cors_origins`，否则 `403 CSRF_ORIGIN_MISMATCH`。Bearer 鉴权不触发 Cookie CSRF 检查。
- **Cache-Control**：所有 `/api/v1/admin/**` 与 `/v1/rpc` 响应（含错误）强制 `Cache-Control: no-store`。
- **租户隔离**：业务接口从会话自动取 `workspace_id`，所有查询/更新均按 workspace 限定；不接收客户端传入的 workspace。
- **分页**：`limit` 默认 `50`，钳制范围 `1..=200`；`offset` 默认 `0`；列表响应回显实际 `limit` / `offset`。
- **全局安全头**：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin`、`Permissions-Policy: camera=(), microphone=(), geolocation=()`。

### 3.2 公共 DTO

```json
// AdminDto（永不含 password_hash / totp_secret_enc）
{
  "id": "uuid", "workspace_id": "uuid|null", "email": "admin@example.com",
  "role": "platform_admin|owner|developer|agent",
  "status": "active|paused|suspended",
  "has_totp": true, "has_passkey": false, "created_at_ms": 1764720000000
}

// Workspace（/auth/me 中为对象或 null）
{
  "id": "uuid", "slug": "default", "name": "Default Workspace",
  "plan_tier": "self_hosted|free|pro|enterprise", "quota_json": "{}",
  "status": "active|paused|suspended", "created_at_ms": 1764720000000
}

// Application（绝不返回 sign_priv_key_enc / kex_priv_key_enc）
{
  "id": "uuid", "workspace_id": "uuid", "name": "App", "slug": "app",
  "status": "active|paused|suspended",
  "auth_mode": "license_key|account|hybrid|offline_lease",
  "heartbeat_mode": "http_heartbeat|websocket|hybrid",
  "heartbeat_interval_sec": 45,
  "hwid_match_mode": "strict" | "fuzzy" | {"mode":"fuzzy","threshold_pct":70},
  "hwid_fuzzy_threshold": 70,
  "concurrency_policy": "reject_new|evict_oldest",
  "unbind_max_count": 3, "unbind_deduct_sec": 0, "offline_lease_max_sec": 0,
  "sign_pub_key": "base64url32", "kex_pub_key": "base64url32",
  "latest_version": "1.2.3|null", "min_supported_version": "1.0.0|null",
  "download_url": "https://...|null", "announcement_md": "markdown|null",
  "created_at_ms": 1764720000000, "updated_at_ms": 1764720000000
}

// LicenseKeyDto（剥离 key_hash；列表绝不返回明文）
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid",
  "key_prefix": "LZN-A9F2-****", "batch_id": "uuid",
  "kind": "duration|permanent|usage_count|subscription",
  "grant_duration_sec": 3600, "grant_uses": 0, "plan_code": "pro",
  "max_devices": 1, "max_concurrent": 1, "agent_id": "uuid|null",
  "status": "unused|redeemed|frozen|revoked",
  "redeemed_by_subject_id": "uuid|null", "redeemed_at_ms": null,
  "created_at_ms": 1764720000000
}

// SubjectDto（剥离 password_hash）；列表项内联 entitlements
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid",
  "subject_type": "anonymous_key|registered_user",
  "username": "user|null", "email": "user@example.com|null",
  "status": "active|frozen|banned", "ban_reason": "reason|null",
  "created_at_ms": 1764720000000, "last_login_at_ms": null,
  "entitlements": [/* Entitlement：id/workspace_id/app_id/subject_id/plan_code/kind/
                      expires_at_ms/remaining_uses/max_devices/max_concurrent/
                      unbind_used_count/status/custom_meta_json/created_at_ms/updated_at_ms */]
}

// ActiveSessionDto（剥离 token_hash）
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid",
  "entitlement_id": "uuid", "device_id": "uuid",
  "transport": "http_heartbeat|websocket|hybrid", "rotation_seq": 0,
  "client_ip": "127.0.0.1|null", "client_version": "1.0.0|null",
  "region_code": null, "state": "online|kicked|expired",
  "last_heartbeat_at_ms": 1764720000000, "expires_at_ms": 1764720135000
}

// DeviceBinding
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid",
  "entitlement_id": "uuid", "factor_hashes": {"board_uuid":"base64url..."},
  "device_label": "Windows 11 · x86_64|null",
  "status": "active|unbound|blacklisted",
  "first_seen_at_ms": 1764720000000, "last_seen_at_ms": 1764720000000,
  "last_ip": "127.0.0.1|null"
}

// BlacklistEntry
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid|null",
  "target_type": "ip|cidr|hwid_factor|subject", "target_value": "198.51.100.7",
  "reason": "reason|null", "expires_at_ms": null, "created_at_ms": 1764720000000
}

// AuditLog（按 created_at_ms DESC, id DESC）
{
  "id": "uuid", "workspace_id": "uuid", "app_id": "uuid|null",
  "actor_type": "admin|agent|client|system", "actor_id": "uuid|null",
  "event_type": "app.created", "ip": "127.0.0.1|null", "region": null,
  "detail_json": "{\"...\":...}|null", "created_at_ms": 1764720000000
}
```

枚举字符串统一使用 `snake_case`：`auth_mode` 为 `license_key|account|hybrid|offline_lease`；`transport` 为 `http_heartbeat|websocket|hybrid`；`entitlement.kind` 为 `duration|permanent|usage_count|subscription`；状态值见各 DTO。

### 3.3 认证端点（强制 2FA）

| 方法与路径 | 鉴权 | 请求体 | 成功响应 |
|---|---|---|---|
| `POST /api/v1/admin/auth/login` | 公开 | `{ "email": "...", "password": "..." }` | 未绑定：`{ "status": "requires_2fa_enrollment", "challenge_token": "...", "totp_secret": "BASE32", "otpauth_uri": "otpauth://..." }`；已绑定：`{ "status": "requires_2fa_verification", "challenge_token": "...", "has_totp": true, "has_passkey": false }`。**绝不设置会话 Cookie** |
| `POST /api/v1/admin/auth/2fa/enroll` | `challenge_token`（stage=`enroll`） | `{ "challenge_token": "...", "totp_secret": "BASE32", "code": "123456" }` | `{ "admin": AdminDto, "session_token": "..." }` + `Set-Cookie: lizen_admin_session=...` |
| `POST /api/v1/admin/auth/2fa/verify` | `challenge_token`（stage=`verify`） | `{ "challenge_token": "...", "code": "123456" }` | `{ "admin": AdminDto, "session_token": "..." }` + `Set-Cookie` |
| `POST /api/v1/admin/auth/logout` | 完整会话（Cookie 或 Bearer） | 无 | `{ "logged_out": true }` + 清除 Cookie（`Max-Age=0`），服务端立即吊销会话 |
| `GET /api/v1/admin/auth/me` | 完整会话 | 无 | `{ "admin": AdminDto, "workspace": Workspace|null, "server_mode": "self_hosted|platform" }` |

> `challenge_token` 为 HMAC-SHA256 签名、5 分钟 TTL、服务端一次性消费：重复使用返回 `401 INVALID_CHALLENGE`；stage 不符返回 `401 INVALID_CHALLENGE_STAGE`；失败尝试同样消耗 challenge。TOTP 同一时间步重放返回 `409 REPLAY_DETECTED`；错误 TOTP 返回 `401 INVALID_TWO_FACTOR_CODE`。

### 3.4 健康与业务端点

| 方法与路径 | 鉴权 | 请求 / 查询 | 成功响应 | 备注 |
|---|---|---|---|---|
| `GET /healthz` | 公开 | 无 | `{ "status": "ok", "version": "0.1.0", "protocol_version": 1 }` | 存活探针 |
| `GET /readyz` | 公开 | 无 | `{ "status": "ok" }` | 执行 `store.ping()`；异常 `503 { "error": { "code": "NOT_READY", ... } }` |
| `GET /api/v1/admin/overview` | 完整会话 | 无 | `{ "counts": { "total_apps", "active_apps", "total_subjects", "unused_keys", "redeemed_keys", "online_sessions" }, "recent_audit_logs": [AuditLog ×≤10] }` | 聚合计数均为 workspace 范围 |
| `GET /api/v1/admin/apps` | 完整会话 | 无 | `{ "apps": [Application] }` | 含公钥，绝无 `priv_key` |
| `POST /api/v1/admin/apps` | 完整会话 | `{ "name": "...", "slug": "...", 可选 auth_mode/heartbeat_mode/heartbeat_interval_sec/hwid_match_mode/hwid_fuzzy_threshold/concurrency_policy/unbind_max_count/unbind_deduct_sec/offline_lease_max_sec/latest_version/min_supported_version/download_url/announcement_md }` | `{ "app": Application }` | 自动生成 Ed25519 + X25519；写 `app.created` 审计。缺省策略同 `NewApplication::new`（`license_key`/`http_heartbeat`/45s/`strict`/70/`reject_new`/3/0/0） |
| `GET /api/v1/admin/apps/{app_id}` | 完整会话 | 无 | `{ "app": Application, "online_sessions": 3 }` | 在线会话数来自当前未过期 `online` 会话 |
| `PATCH /api/v1/admin/apps/{app_id}/policy` | 完整会话 | `ApplicationPolicyUpdate`：上述策略字段均为可选，仅更新出现的字段 | `{ "app": Application }` | 写 `app.policy_updated` 审计。`hwid_match_mode` 推荐传 `{"mode":"fuzzy","threshold_pct":80}`；更新策略时显式 `hwid_fuzzy_threshold` 优先于内嵌值 |
| `GET /api/v1/admin/apps/{app_id}/keys` | 完整会话 | `?batch_id={uuid}&status=unused|redeemed|frozen|revoked&limit=50&offset=0` | `{ "keys": [LicenseKeyDto], "limit": 50, "offset": 0 }` | 剥离 `key_hash` 与明文 |
| `POST /api/v1/admin/apps/{app_id}/keys/batch` | 完整会话 | `{ "prefix": "LZN", "quantity": 10, "kind": "duration|permanent|usage_count|subscription", "grant_duration_sec": 3600, "grant_uses": 0, "plan_code": "pro", "max_devices": 1, "max_concurrent": 1, "agent_id": null }`（后五项有默认） | `{ "batch_id": "uuid", "keys": [LicenseKeyDto], "plaintext_keys": ["LZN-..."] }` | 明文仅此一次返回；响应 `Cache-Control: no-store`；写 `keys.batch_created` |
| `PATCH /api/v1/admin/apps/{app_id}/keys/{key_id}/status` | 完整会话 | `{ "status": "unused|frozen|revoked", "revoke_entitlement": false }` | `{ "key": LicenseKeyDto }` | 调用 `LicensingService::update_license_key_status`；写 `key.status_changed`，撤销已核销卡密且 `revoke_entitlement=true` 时再撤销对应权益并踢会话 |
| `GET /api/v1/admin/apps/{app_id}/subjects` | 完整会话 | `?limit=50&offset=0` | `{ "subjects": [SubjectDto + entitlements], "limit": 50, "offset": 0 }` | 剥离 `password_hash` |
| `PATCH /api/v1/admin/apps/{app_id}/subjects/{subject_id}/status` | 完整会话 | `{ "status": "active|frozen|banned", "ban_reason": "..."|null, "kick_sessions": true }` | `{ "subject": SubjectDto }` | 非 `active` 且 `kick_sessions=true` 时踢出全部权益在线会话；写 `subject.status_updated` 及 `session.kicked` |
| `POST /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/offline-lease` | 完整会话 | `{ "hwid_factors": {"board_uuid":"..."}, "duration_sec": 600|null, "allow_perpetual": false, "features": ["pro"], "custom_meta": {} }` | `{ "lease": "LIZEN-LEASE-V1...." }` | 调用 `SessionService::issue_offline_lease`；服务端强制以当前管理员 id 覆盖 `custom_meta.actor_id` 用于审计；`Cache-Control: no-store`；写 `lease.issued` |
| `GET /api/v1/admin/apps/{app_id}/sessions` | 完整会话 | 无 | `{ "sessions": [ActiveSessionDto] }` | 仅未过期在线会话；剥离 `token_hash` |
| `POST /api/v1/admin/apps/{app_id}/sessions/{session_id}/kick` | 完整会话 | 无 | `{ "kicked": true, "session_id": "uuid" }` | DB 置 `kicked` + StateStore 清理 + 广播毫秒级 `Kick`；写 `session.kicked` |
| `GET /api/v1/admin/apps/{app_id}/entitlements/{entitlement_id}/devices` | 完整会话 | 无 | `{ "devices": [DeviceBinding] }` | 仅 `active` 绑定 |
| `POST /api/v1/admin/apps/{app_id}/devices/{device_id}/unbind` | 完整会话 | 无 | `{ "device": DeviceBinding }` | 置 `unbound`、踢该设备在线会话、写 `device.unbound_by_admin` |
| `GET /api/v1/admin/blacklist` | 完整会话 | `?app_id={uuid}&include_global=true`（`include_global` 缺省 `true`） | `{ "entries": [BlacklistEntry] }` | `app_id` 省略时返回 workspace 全部；`include_global=false` 仅全局 |
| `POST /api/v1/admin/blacklist` | 完整会话 | `{ "app_id": "uuid"|null, "target_type": "ip|cidr|hwid_factor|subject", "target_value": "...", "reason": "...", "expires_at_ms": null }` | `{ "entry": BlacklistEntry }` | 写 `blacklist.added` |
| `DELETE /api/v1/admin/blacklist/{entry_id}` | 完整会话 | 无 | `{ "removed": true, "entry_id": "uuid" }` | 写 `blacklist.removed`；不存在 `404` |
| `GET /api/v1/admin/audit-logs` | 完整会话 | `?app_id={uuid}&limit=50&offset=0` | `{ "audit_logs": [AuditLog], "limit": 50, "offset": 0 }` | 时间倒序；workspace 范围 |

### 3.5 稳定错误码 / HTTP 状态映射

| HTTP | 典型 `error.code` |
|---|---|
| `400` | `INVALID_JSON`、`INVALID_QUERY`、`INVALID_PATH`、`INVALID_INPUT`、Wire `INVALID_REQUEST` |
| `401` | `UNAUTHORIZED`、`INVALID_CREDENTIALS`、`INVALID_CHALLENGE`、`INVALID_CHALLENGE_STAGE`、`INVALID_TWO_FACTOR_CODE`、`TWO_FACTOR_REQUIRED` |
| `403` | `CSRF_ORIGIN_MISMATCH`、`WORKSPACE_REQUIRED`、`FORBIDDEN`、`SUBJECT_SUSPENDED`、`ENTITLEMENT_INACTIVE`、`ENTITLEMENT_EXPIRED`、`BLACKLISTED`、`OFFLINE_LEASE_DISABLED`、`AUTH_MODE_NOT_ALLOWED` |
| `404` | `NOT_FOUND`、`UI_NOT_AVAILABLE` |
| `405` | `METHOD_NOT_ALLOWED` |
| `409` | `ALREADY_EXISTS`、`REPLAY_DETECTED`、`CONCURRENT_MODIFICATION`、`INVALID_STATUS_TRANSITION`、`KEY_ALREADY_REDEEMED`、`KEY_NOT_REDEEMABLE`、`DEVICE_LIMIT_REACHED`、`REBIND_LIMIT_EXCEEDED`、`CONCURRENCY_LIMIT_REACHED`、`INSUFFICIENT_USAGE_QUOTA`、`TWO_FACTOR_ENROLLMENT_REQUIRED` |
| `413` | `PAYLOAD_TOO_LARGE`（Admin `256 KiB`；`/v1/rpc` `64 KiB`） |
| `429` | `RATE_LIMITED` |
| `500` | `INTERNAL_ERROR`（message 恒为 `internal error`） |
| `503` | `NOT_READY` |

### 3.6 客户端 Wire API 速查

| 方法与路径 | 说明 |
|---|---|
| `POST /v1/rpc` | 加密 `RequestEnvelope`；业务成功/失败均为签名 `ResponseEnvelope`（HTTP `200`，`Cache-Control: no-store`）。纯 JSON 错误仅用于 JSON 解析失败 `400`、`app_id` 不存在 `404`、无签名密钥的限流 `429`、内部错误 `500`。 |
| `GET /v1/ws?ticket=...` | 先通过加密 RPC `op="ws_ticket"`（payload `{session_id,session_token}`）获取 15 秒一次性 32-byte Base64URL 票据；升级时原子消费。支持 Text/Binary UTF-8 JSON `RequestEnvelope` 上行，单帧上限 64 KiB；下行签名 push 帧字段 `{v:1,type:"push",app_id,session_id,command,ts,payload,sig}`。 |
| WS push 签名 | `sig = Ed25519_sign(app_sign_priv, "lizen-v1-ws-push:" || app_id_bytes(16) || be64(ts) || command_ascii || canonical_payload_json_bytes)`；`payload` 为 `{}` 或 `{"message":"..."}`（serde_json 确定性直方序列化）；客户端用 `app_sign_pub.verify_strict` 验签。`command="kick"` 推送后服务端发送 Close 并断开。 |

---

## 4. 关键安全设计说明

1. **强制两段式 2FA 与票据隔离**：
   - 密码通过后仅返回 `challenge_token`，不写会话 Cookie；challenge 使用 HMAC-SHA256 签名，claims 绑定 `admin_id`、`stage`（`enroll`/`verify`）、`exp`、`jti`，服务端 `ChallengeStore`（Moka，容量 4096，TTL 300s）以 `jti` 原子 `remove` 一次性消费；同时校验签名（常量时间）、到期与缓存条目一致性。
   - 任何业务接口只认 `hash_token(session_token)` 在 12 小时有界会话表中的命中结果；challenge token 的哈希不在会话表，因此 Bearer 或 Cookie 形式均返回 `401`。
   - 登录 enroll/verify 受 TOTP IP（20/300s）与账号（10/300s）限流，TOTP 时间步在 StateStore 中原子消费，防重放。

2. **会话吊销与管理员停用即时生效**：
   - 正式会话 token 为 32-byte CSPRNG，服务端只存 `hash_token(token)`；Moka 会话表容量 10,000、TTL 12h。
   - 每次请求从 `AdminRepo::find_admin_by_id` 重读管理员并校验 `status == Active` 与 workspace 绑定；停用/删除管理员立即失效并清除缓存；`/auth/logout` 立即移除服务端会话并下发 `Max-Age=0` 清除 Cookie。

3. **Cookie CSRF 与 CORS**：
   - Cookie 鉴权的变更方法在存在 `Origin` 时，要求 Origin authority 等于 `Host`（忽略默认端口差异）或命中显式 `cors_origins`，否则 `403 CSRF_ORIGIN_MISMATCH`。
   - Tower-HTTP CORS 仅对显式 HTTP(S) Origin 列表启用 `allow_credentials(true)`；配置解析与 `AppState::new` 均拒绝任何含 `*` 的 Origin。

4. **Session HMAC 密钥域分离**：
   - 未配置 `LIZEN_COOKIE_SECRET` 时，以激活主密钥为 IKM 执行 `HKDF-SHA256(salt="lizen-server-v1", info="lizen-admin-session-hmac-v1")` 派生 32-byte 会话 HMAC 密钥；challenge 签名子密钥再以 `HKDF-SHA256(salt="lizen-server-v1", info="lizen-admin-challenge-hmac-v1")` 分离，避免与 Vault DEK 或彼此复用。

5. **密码与账号枚举防护**：
   - 管理员/终端密码 Argon2id 使用配置参数（生产 `m=65536,t=3,p=1`），未知账号执行等价 dummy 验证；所有异步认证路径使用有界 `spawn_blocking` 池，避免高并发登录阻塞 Tokio 网络/WS 线程。
   - `recharge_account_with_key` 密码模式拥有独立限流桶，不能借 wire 600/min 上限放大 Argon2id；空 `hwid_factors` 提前拒绝，未核销卡密不被消耗。

6. **Wire v1 与 WebSocket**：
   - `/v1/rpc` 严格 64 KiB 请求体上限；`trust_proxy=false` 时完全忽略 `X-Forwarded-For`/`X-Real-IP`，仅使用 TCP `ConnectInfo` 对端 IP。
   - WS 票据为 32-byte CSPRNG Base64URL，Moka 容量 4096、TTL 15s 加 epoch 双到期校验；升级前 `remove` 原子消费，重用/过期/缺失返回 `401`。
   - 升级前先订阅应用广播，再复查 DB 会话 `Online` 且未过期；升级后再次复查。任何订阅后发生的踢人事件要么已被 DB 检查观察，要么已缓冲在 broadcast receiver，避免建连竞态漏收 `Kick`。
     - 推送帧 covers app_id、ts、command、payload 的域分离 Ed25519 签名；客户端以硬编码 `app_sign_pub` `verify_strict` 验签即可防伪造踢人/公告。`Kick` 推送后立即发送 Close。
     - 连接存续期间每 5 秒复查会话、权益与主体状态，自然过期或停用后主动 Close。

7. **静态前端与路由隔离**：
   - `--ui-dir` 启动时 `canonicalize`，每次读取候选文件后再 canonicalize 并校验仍位于根目录内；请求路径先 percent-decode，再拒绝空段、`.`、`..`、`\`、NUL，防目录穿越与符号链接逃逸。
   - 未命中的 `/api/*`、`/v1/*`、`/healthz`、`/readyz` 永不回退 SPA，统一 JSON `404`；非保留路径才回退 `index.html`。
   - `/assets/*` 使用 `public, max-age=31536000, immutable`；`index.html` 使用 `no-cache`。

8. **存储运维安全**：
   - `reencrypt_all_vault_fields` 单事务执行，任一字段解密/重加密失败整体回滚；已处于激活 `key_id` 的字段跳过，可重复执行。测试以仅保留 `k2` 的密钥环重新打开应用私钥与管理员 TOTP，证明移除 `k1` 后仍可解密。
   - 重加密 UPDATE 以旧密文作为乐观锁条件，行已被并发修改时返回 `ConcurrentModification` 并回滚，避免覆盖并发写入的新 TOTP/密钥密文。
   - `ping` / `sqlite_wal_enabled` / `workspace_overview_counts` 全部走数据库聚合，不把全表行加载到内存；`doctor` 任一硬检查失败返回非零。
   - 说明：`mint_license_key_batch` 为既有 T04 领域方法，其内部 thread-local RNG 跨越数据库 await，不能直接在 Axum `Send` handler 中 await；T05 按“不改动域层约定范围外逻辑”的限制，在独立阻塞 worker（自带 current-thread runtime）中隔离执行，并以信号量限制最多 4 个并发隔离执行器，对外行为与审计不变。

9. **单节点状态边界**：
   - 管理员会话、challenge 一次性消费、WS 票据、权益签发锁与扣次幂等缓存均位于单进程内存（Moka / 进程内互斥锁）。当前 T05 单二进制形态满足要求；未来多实例集群需将这些临时状态迁移到共享 `StateStore`/数据库原子端口。

---

## 5. 集成测试

`crates/lizen-server/tests/t05_server_e2e.rs` 包含任务书要求的 8 组端到端测试 + 1 组审计修复回归测试，全部通过：

1. `test_health_ready_security_headers_and_api_404_isolation`：健康/就绪探针、全局安全头、Admin/Wire 未命中 JSON 404、百分号编码保留路径仍返回 JSON 404、运行时 UI 目录 SPA 回退与缓存头、穿越路径拒绝、Admin 256 KiB 上限。
2. `test_admin_mandatory_2fa_full_http_lifecycle`：密码步不设 Cookie、challenge 不可当会话、注册强制 TOTP、HttpOnly Cookie、`/auth/me` 脱敏、登出吊销旧 Cookie、二次登录验证、challenge/TOTP 重放被拒。
3. `test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization`：应用/策略/批量卡密/冻结撤销/主体/设备/离线租约签名验证/会话/封禁踢人/解绑/黑名单/概览/审计全链路、脱敏检查、Cookie CSRF 校验、非法输入 400 校验、租约审计 actor 绑定校验。
4. `test_wire_v1_http_rpc_end_to_end_and_body_limit`：真实 HTTP 加密 RPC `activate_key` → `heartbeat` 轮换 → `consume_usage` → `logout`；签名 `CLOCK_SKEW`、`REPLAY_DETECTED`；64 KiB `413`。
5. `test_websocket_ticket_and_millisecond_kick_push`：`ws_ticket` → 真实 WS 升级 → 重用票据 `401` → 管理员踢人后 **300ms 内**收到验签通过的 `command="kick"` 推送并断开。
6. `test_trust_proxy_blocks_spoofed_forwarded_ip`：`trust_proxy=false` 时伪造 `X-Forwarded-For`/`X-Real-IP` 无法绕过 `127.0.0.1` 黑名单，返回签名 `BLACKLISTED`，卡密保持未核销。
7. `test_cli_init_migrate_keygen_reencrypt_and_doctor`：真实子进程覆盖 `init`（`.env` 0600、无密码泄漏、自动迁移/管理员）、`migrate --status`（全新库只读无迁移表副作用）、`migrate`、`keygen`、`k1→k2` 全库信封重加密（仅 `k2` 密钥环验证应用私钥与管理员 TOTP 解密）、幂等重跑、`doctor --json`（含缺主密钥非零退出）。
8. `test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn`：登录限流耗尽后 recharge 密码模式仍走独立桶并可成功；连续失败触发 recharge 独立 `RateLimited`；空 `hwid_factors` 返回 `InvalidInput` 且 `Unused` 卡密保持未核销。
9. `test_websocket_revalidation_closes_banned_subject_without_kick`：主体被 `banned` 且 `kick_sessions=false` 时，WS 周期复验主动发送 Close 并结束连接。

---

## 6. 完整验收命令输出

> 执行环境：`export PATH="$HOME/.cargo/bin:$PATH"`，沙箱内另设 `CARGO_HOME=/tmp/lizen-cargo-home`；全部命令退出码为 `0`。

### 6.1 `git diff --name-only main`

```text
Cargo.lock
Cargo.toml
crates/lizen-domain/Cargo.toml
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/services/auth.rs
crates/lizen-domain/src/services/licensing.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-server/Cargo.toml
crates/lizen-server/src/admin.rs
crates/lizen-server/src/auth.rs
crates/lizen-server/src/cli.rs
crates/lizen-server/src/config.rs
crates/lizen-server/src/error.rs
crates/lizen-server/src/extract.rs
crates/lizen-server/src/lib.rs
crates/lizen-server/src/main.rs
crates/lizen-server/src/state.rs
crates/lizen-server/src/static_ui.rs
crates/lizen-server/src/wire.rs
crates/lizen-server/tests/t05_server_e2e.rs
crates/lizen-storage/src/lib.rs
crates/lizen-storage/src/store/maintenance.rs
crates/lizen-storage/src/store/mod.rs
crates/lizen-storage/src/store/overview.rs
docs/tasks/T05-report.md
```

### 6.2 `cargo test --workspace`

```text
   Compiling lizen-storage v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-storage)
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 13.40s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/7906f587c362c6b1/out/lizen_cloudfn-7906f587c362c6b1)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/2d13142a1bfbf391/out/lizen_domain-2d13142a1bfbf391)

running 8 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.24s

     Running unittests src/lib.rs (target/debug/build/lizen-payments/682d49e47ff0a21f/out/lizen_payments-682d49e47ff0a21f)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-proto/aa820ff29ab3937f/out/lizen_proto-aa820ff29ab3937f)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/build/lizen-proto/fb7d3c2f465f28fa/out/protocol_tests-fb7d3c2f465f28fa)

running 20 tests
test hwid_normalization_and_hmac_digest_determinism ... ok
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_custom_weights_and_mode_serde ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/build/lizen-sdk-core/f4dacfb504b32038/out/lizen_sdk_core-f4dacfb504b32038)

running 1 test
test tests::sdk_uses_proto_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-server/49061435a763b9ba/out/lizen_server-49061435a763b9ba)

running 1 test
test static_ui::tests::rejects_traversal_and_normalizes_spa_paths ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/build/lizen-server/2d92473e1db06f13/out/lizen-2d92473e1db06f13)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/t05_server_e2e.rs (target/debug/build/lizen-server/369402c68f80d72a/out/t05_server_e2e-369402c68f80d72a)

running 9 tests
test test_health_ready_security_headers_and_api_404_isolation ... ok
test test_trust_proxy_blocks_spoofed_forwarded_ip ... ok
test test_admin_crud_apps_keys_subjects_blacklist_audit_and_sanitization ... ok
test test_admin_mandatory_2fa_full_http_lifecycle ... ok
test test_websocket_ticket_and_millisecond_kick_push ... ok
test test_wire_v1_http_rpc_end_to_end_and_body_limit ... ok
test test_t04_hardening_recharge_ratelimit_and_empty_hwid_no_burn ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.60s

     Running unittests src/lib.rs (target/debug/build/lizen-storage/3e8250ea673ae9c3/out/lizen_storage-3e8250ea673ae9c3)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/t03_storage.rs (target/debug/build/lizen-storage/0e3c662a53371ae9/out/t03_storage-0e3c662a53371ae9)

running 13 tests
test test_external_database_backends_when_configured ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_workspace_isolation_enforced ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s

     Running tests/t04_domain_services.rs (target/debug/build/lizen-storage/39a21ac4fcab7cb3/out/t04_domain_services-39a21ac4fcab7cb3)

running 11 tests
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.20s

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

### 6.3 `cargo check -p lizen-server --features embed-ui`

```text
    Checking lizen-storage v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-storage)
    Checking lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.15s
```

### 6.4 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.43s
```

### 6.5 `cargo +1.90.0 clippy -p lizen-server --all-targets --features embed-ui -- -D warnings`

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.14s
```

### 6.6 `cargo +1.90.0 fmt --all -- --check`

```text

```

### 6.7 `cargo tree -p lizen-proto -e normal`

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

### 6.8 `cargo tree -p lizen-domain -e normal`

```text
lizen-domain v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-domain)
├── argon2 v0.6.0
│   ├── base64ct v1.8.3
│   ├── blake2 v0.11.0
│   │   └── digest v0.11.3
│   │       ├── block-buffer v0.12.1
│   │       │   ├── hybrid-array v0.4.15
│   │       │   │   └── typenum v1.20.1
│   │       │   └── zeroize v1.9.2
│   │       │       └── zeroize_derive v1.5.0 (proc-macro)
│   │       │           ├── proc-macro2 v1.0.107
│   │       │           │   └── unicode-ident v1.0.27
│   │       │           ├── quote v1.0.47
│   │       │           │   └── proc-macro2 v1.0.107 (*)
│   │       │           └── syn v2.0.119
│   │       │               ├── proc-macro2 v1.0.107 (*)
│   │       │               ├── quote v1.0.47 (*)
│   │       │               └── unicode-ident v1.0.27
│   │       ├── const-oid v0.10.3
│   │       ├── crypto-common v0.2.2
│   │       │   ├── getrandom v0.4.3
│   │       │   │   ├── cfg-if v1.0.5
│   │       │   │   ├── libc v0.2.191
│   │       │   │   └── rand_core v0.10.1
│   │       │   ├── hybrid-array v0.4.15 (*)
│   │       │   └── rand_core v0.10.1
│   │       ├── ctutils v0.4.8
│   │       │   └── cmov v0.5.4
│   │       └── zeroize v1.9.2 (*)
│   └── password-hash v0.6.1
│       ├── getrandom v0.4.3 (*)
│       └── phc v0.6.1
│           ├── base64ct v1.8.3
│           ├── ctutils v0.4.8 (*)
│           └── getrandom v0.4.3 (*)
├── async-trait v0.1.92 (proc-macro)
│   ├── proc-macro2 v1.0.107 (*)
│   ├── quote v1.0.47 (*)
│   └── syn v3.0.10
│       ├── proc-macro2 v1.0.107 (*)
│       ├── quote v1.0.47 (*)
│       └── unicode-ident v1.0.27
├── hmac v0.13.0
│   └── digest v0.11.3 (*)
├── lizen-proto v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-proto)
│   ├── base64 v0.23.1
│   ├── chacha20poly1305 v0.11.0
│   │   ├── aead v0.6.1
│   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   └── inout v0.2.6
│   │   │       └── hybrid-array v0.4.15 (*)
│   │   ├── chacha20 v0.10.2
│   │   │   ├── cfg-if v1.0.5
│   │   │   ├── cipher v0.5.2
│   │   │   │   ├── block-buffer v0.12.1 (*)
│   │   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   │   └── inout v0.2.6 (*)
│   │   │   ├── rand_core v0.10.1
│   │   │   └── zeroize v1.9.2 (*)
│   │   ├── cipher v0.5.2 (*)
│   │   ├── poly1305 v0.9.1
│   │   │   └── universal-hash v0.6.1
│   │   │       ├── crypto-common v0.2.2 (*)
│   │   │       └── ctutils v0.4.8 (*)
│   │   └── zeroize v1.9.2 (*)
│   ├── ed25519-dalek v3.0.0
│   │   ├── curve25519-dalek v5.1.0
│   │   │   ├── cfg-if v1.0.5
│   │   │   ├── digest v0.11.3 (*)
│   │   │   ├── rand_core v0.10.1
│   │   │   ├── subtle v2.6.1
│   │   │   └── zeroize v1.9.2 (*)
│   │   ├── ed25519 v3.0.0
│   │   │   └── signature v3.0.0
│   │   │       └── rand_core v0.10.1
│   │   ├── rand_core v0.10.1
│   │   ├── sha2 v0.11.3
│   │   │   ├── cfg-if v1.0.5
│   │   │   ├── cpufeatures v0.3.1
│   │   │   │   └── libc v0.2.191
│   │   │   └── digest v0.11.3 (*)
│   │   ├── signature v3.0.0 (*)
│   │   ├── subtle v2.6.1
│   │   └── zeroize v1.9.2 (*)
│   ├── hkdf v0.13.0
│   │   └── hmac v0.13.0 (*)
│   ├── hmac v0.13.0 (*)
│   ├── rand v0.10.4
│   │   ├── chacha20 v0.10.2 (*)
│   │   ├── getrandom v0.4.3 (*)
│   │   └── rand_core v0.10.1
│   ├── rand_core v0.10.1
│   ├── serde v1.0.229
│   │   ├── serde_core v1.0.229
│   │   └── serde_derive v1.0.229 (proc-macro)
│   │       ├── proc-macro2 v1.0.107 (*)
│   │       ├── quote v1.0.47 (*)
│   │       └── syn v3.0.10 (*)
│   ├── serde_json v1.0.154
│   │   ├── itoa v1.0.19
│   │   ├── memchr v2.8.3
│   │   ├── serde_core v1.0.229
│   │   └── zmij v1.0.23
│   ├── sha2 v0.11.3 (*)
│   ├── subtle v2.6.1
│   ├── thiserror v2.0.21
│   │   └── thiserror-impl v2.0.21 (proc-macro)
│   │       ├── proc-macro2 v1.0.107 (*)
│   │       ├── quote v1.0.47 (*)
│   │       └── syn v3.0.10 (*)
│   ├── uuid v1.29.3
│   │   ├── getrandom v0.4.3 (*)
│   │   └── serde_core v1.0.229
│   ├── x25519-dalek v3.0.0
│   │   ├── curve25519-dalek v5.1.0 (*)
│   │   ├── getrandom v0.4.3 (*)
│   │   ├── rand_core v0.10.1
│   │   └── zeroize v1.9.2 (*)
│   └── zeroize v1.9.2 (*)
├── rand v0.10.4 (*)
├── serde v1.0.229 (*)
├── serde_json v1.0.154 (*)
├── sha1 v0.11.0
│   ├── cfg-if v1.0.5
│   ├── cpufeatures v0.3.1 (*)
│   └── digest v0.11.3 (*)
├── thiserror v2.0.21 (*)
├── tokio v1.55.0
│   └── pin-project-lite v0.2.19
├── uuid v1.29.3 (*)
└── zeroize v1.9.2 (*)
```

- `lizen-proto` 依赖树确认仅含协议/密码学/序列化库，无 Tokio、HTTP、数据库或 async 运行时依赖。
- `lizen-domain` 依赖树确认无 `sea-orm`、`sqlx`、`axum`、`lizen-storage`、HTTP 或数据库驱动依赖。
