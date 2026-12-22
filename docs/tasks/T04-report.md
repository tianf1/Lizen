# T04 交付报告：`lizen-domain` 核心业务服务与 Wire v1 网关编排

- **任务书**：`docs/tasks/T04-lizen-domain.md`
- **分支**：`feat/t04-domain`（基于最新 `main` `f7d03e0` 切出，未在 `main` 上直接修改）
- **状态**：已完成并通过四路独立子代理审计后的安全加固修复轮（首轮交付 `58ac336`；本报告对应审计修复提交）
- **边界**：仅修改 `Allowed Paths`；`web/**`、`crates/lizen-proto/**` 及其他 `Forbidden Paths` 零改动
- **架构纯净**：`lizen-domain` 不依赖 `sea-orm`/`sqlx`/`axum`/`lizen-storage`，仅通过端口 Trait 编排业务；`lizen-proto` 依赖树保持零 IO / 零 async 运行时

---

## 1. 改动清单

| 路径 | 说明 |
|---|---|
| `Cargo.toml` | 仅在 `[workspace.dependencies]` 增加 `argon2 = "0.6"`（`Argon2id` + PHC 字符串）与 `sha1 = "0.11"`（RFC 6238 TOTP 的 HMAC-SHA1）；`lizen-proto` 未新增任何依赖 |
| `Cargo.lock` | 依赖锁定更新 |
| `crates/lizen-domain/Cargo.toml` | 增加 `argon2`、`hmac`、`sha1`、`rand`、`zeroize`、`serde_json` 依赖（均已在根 workspace 声明，不引入数据库/HTTP 依赖） |
| `crates/lizen-domain/src/error.rs` | 新增业务错误变体：`AuthModeNotAllowed`、`InvalidCredentials`、`SubjectSuspended`、`EntitlementInactive`、`EntitlementExpired`、`InsufficientUsageQuota`、`DeviceLimitReached`、`RebindLimitExceeded`、`ConcurrencyLimitReached`、`Blacklisted`、`RateLimited`、`ReplayDetected`、`OfflineLeaseDisabled`、`TwoFactorRequired`、`TwoFactorEnrollmentRequired`、`InvalidTwoFactorCode` |
| `crates/lizen-domain/src/models.rs` | 新增 `ApplyRebindRequest` / `ApplyRebindResult`（原子换绑事务输入/输出值对象） |
| `crates/lizen-domain/src/ports.rs` | 修正 `SessionRepo::update_session_state` 过期注释（去掉 `(or back to online)`）；按任务书 §3 补齐 `ApplicationRepo::{find_application_by_id, list_applications}`、`AdminRepo::{find_admin_by_id, update_admin_passkeys}`、`LicensingRepo::{find_license_key_by_hash, list_subjects, update_subject_last_login, consume_entitlement_usage, apply_rebind_atomic}`、`SessionRepo::{list_active_sessions_by_entitlement, update_device_last_seen, kick_sessions_by_entitlement}`；审计修复新增 `AdminRepo::count_admins`（一次性 bootstrap 守卫） |
| `crates/lizen-domain/src/lib.rs` | 暴露 `pub mod services` 并重导出全部服务、输入输出结构体、`error_code`、`compare_semver`、`WireGateway` 等 |
| `crates/lizen-domain/src/services/mod.rs` | 服务模块导出；共享辅助：`record_audit`、`check_ip_and_hwid_blacklist`（IP 精确匹配 + CIDR 区间匹配 + 每个 HWID 因子摘要）、`random_base64url` |
| `crates/lizen-domain/src/services/auth.rs` | `PasswordHasher`（Argon2id PHC、生产 `m=65536,t=3,p=1` / 测试轻量参数、dummy hash 防枚举）；`TotpService`（160-bit Base32、6 位/30 秒/HMAC-SHA1、URI、±1 容错、常量时间比对、`(admin_id,time_step)` 90 秒防重放）；`AdminAuthService`（`bootstrap_admin` 含单实例守卫/密码长度/邮箱校验、`start_admin_login`、`confirm_totp_enrollment`、`verify_admin_totp`）。审计加固：服务端 pending enrollment/verification challenge（`Arc<Mutex<HashMap>>`，5 分钟 TTL，一次性）；`confirm_totp_enrollment` 仅接受服务端下发且未绑定的 pending secret；已绑定 TOTP 拒绝覆盖；`verify_admin_totp` 必须存在密码步骤签发的 verification challenge；TOTP 端点 IP/账号双桶限流与 `admin.totp_failed` 失败审计；`AdminLoginStep::Debug` 同时打码 `totp_secret` 与 `otpauth_uri` |
| `crates/lizen-domain/src/services/licensing.rs` | `LicensingService`：`mint_license_key_batch`（80-bit 去歧义字符集、仅哈希落库、`Zeroizing` 一次性明文、前缀展示不超过 16 列且保留 `-XXXX-****` 掩码）、`update_license_key_status`（仅作废与卡密套餐/类型关联的权益、幂等支持先封卡后补作废、踢会话错误不再吞掉）、`register_account`、`activate_with_license_key`、`login_with_account`（IP/账号/组合三桶限流）、`recharge_account_with_key`（必须提供有效会话 token 或账号密码的所有权证明，裸 `subject_id` 一律 `InvalidCredentials`；session 认证时以会话主体覆盖；密码认证经 Argon2id 校验；兼容叠加/新建权益）及全部输入输出结构体（敏感字段 Debug 脱敏） |
| `crates/lizen-domain/src/services/session.rs` | `SessionService`：按 entitlement 的进程内异步互斥锁串行化签发；`issue_session` 先做只读黑名单/状态/设备资格（DeviceLimit/RebindLimit/EntitlementExpired）与并发预检（扣除将被换绑踢出的旧设备会话）再写入，`RejectNew` 拒绝零副作用，`EvictOldest` 仅在确认旧会话仍在线时驱逐并传播错误；统一 HWID 匹配/绑定/换绑、并发策略、会话签发；`heartbeat` 校验应用 Active、设备绑定仍 Active、次数耗尽拒绝，令牌克隆自毁仅对旧代 `rotation_seq < 当前` + 在线 + 未过期生效（随机错误 token 只返回普通冲突，不踢人），自毁状态更新/清理/广播/审计错误全部传播；`consume_usage` 支持可选 `request_id` 幂等缓存、校验应用 Active；`logout_session`/`kick_session` 终态幂等且审计 `actor_id` 使用 subject id；`issue_offline_lease` 校验应用 Active、永久租约要求 Permanent 且无到期时间；`compare_semver` 对不可解析/空客户端版本 fail-closed 为 `Less` |
| `crates/lizen-domain/src/services/wire_gateway.rs` | `WireGateway` 与 `error_code`：限流 → 解析应用/密钥 → `validate_timestamp` 签名 `CLOCK_SKEW` → 原子 Nonce 防重放 + 签名 `REPLAY_DETECTED` + 审计 `proto.replay_blocked` → `open_request` 解密 → `RpcRequest<Value>` 按 `op` 路由 7 个操作 → 成功/业务错误统一 `RpcResponse` → `seal_json_response` 签名响应；不可信字段 `workspace_id/app_id/client_ip/now_ms`（含 heartbeat 的 client_ip）全部强制覆盖；`register`/`recharge_key` 返回脱敏 DTO（不含 `password_hash`/`key_hash` 内部字段）；`Crypto`/`Storage` 错误对外仅返回通用 `"internal error"` |
| `crates/lizen-storage/src/store/admin.rs` | 实现 `find_admin_by_id`、`update_admin_passkeys`、`count_admins`（`PaginatorTrait::count`） |
| `crates/lizen-storage/src/store/application.rs` | 实现 `find_application_by_id`、`list_applications` |
| `crates/lizen-storage/src/store/licensing.rs` | 实现 `find_license_key_by_hash`、`list_subjects`、`update_subject_last_login`、`consume_entitlement_usage`（条件 UPDATE 新增到期时间谓词；仅对瞬态忙错误重试；诊断区分过期/次数不足）、`apply_rebind_atomic`（条件递增新增 `expires_at_ms IS NULL OR expires_at_ms > now`；负 `deduct_sec` 拒绝；扣时超过剩余寿命返回 `EntitlementExpired` 并整事务回滚而非夹到 `now`；被踢会话 UPDATE 限定到查出的 ID 集合） |
| `crates/lizen-storage/src/store/session.rs` | 实现 `list_active_sessions_by_entitlement`（按 UUIDv7 `id` 升序）、`update_device_last_seen`、`kick_sessions_by_entitlement`（事务内选出在线会话并仅按这些 ID 置 `kicked`） |
| `crates/lizen-storage/tests/t04_domain_services.rs` | 任务书 §5.2 全部 9 项端到端集成测试 + 2 项审计回归测试（共 11 项），真实驱动 SQLite `SeaOrmStore` + `InMemoryStateStore` + `WireGateway` |
| `docs/tasks/T04-report.md` | 本交付报告 |

---

## 2. 核心安全设计说明

### 2.1 管理员强制 2FA、绑定/校验状态机与 TOTP 防重放
- **Argon2id**：`PasswordHasher` 生产参数严格对齐 `docs/protocol.md` §1（`m = 65536 KiB`、`t = 3`、`p = 1`，`Version::V0x13`、`Algorithm::Argon2id`），输出标准 PHC 字符串（新增单测直接断言 `$argon2id$v=19$m=65536,t=3,p=1$` 头）；`verify_password` 对非法 PHC 返回 `Ok(false)` 不泄露解析细节。
- **防时序枚举（dummy hash）**：构造时预计算同参数 dummy PHC；`start_admin_login` 邮箱不存在时执行完整 `verify_dummy` 再返回统一 `InvalidCredentials`；账号登录同理；密码错误、管理员停用统一 `InvalidCredentials`；客户端账号封禁在密码通过后返回 `SubjectSuspended`。
- **管理员登录限流**：`admin:login:ip:<ip>`（30/60 秒）与 `admin:login:account:<lowercase_email>`（10/60 秒）双桶；超限 `RateLimited { reset_after_ms }`。账号注册 20/300 秒；账号登录新增 IP 桶（100/60 秒）、账号桶（10/300 秒）、组合桶（20/60 秒）三桶；Wire 网关 600/60 秒。
- **bootstrap 一次性守卫**：`bootstrap_admin` 先检查 `AdminRepo::count_admins() == 0`，否则 `AlreadyExists { entity: "admin_user", field: "bootstrap" }`；校验密码长度 8..=256、邮箱含 `@`；创建默认 `self_hosted` Workspace（缺省 `slug = "default"`）与 `PlatformAdmin`，写 `admin.bootstrap` 审计。
- **强制 2FA 状态机（修复 Critical：无密码覆盖 TOTP）**：
  - `start_admin_login` 密码通过后：若管理员未绑定 TOTP（包括仅 passkey 的情形，因 T04 未实现 passkey 断言验证，统一引导绑定 TOTP，避免死路），生成 160-bit CSPRNG secret 与 `otpauth://totp/Lizen:<URL编码邮箱>?secret=<BASE32>&issuer=Lizen&digits=6&period=30`，在服务端 `PendingChallenges.enrollments` 记录 `(admin_id → secret, expires_at_ms = now + 5 分钟)`，返回 `RequiresTwoFactorEnrollment { admin_id, totp_secret, otpauth_uri }`（不签发任何会话/凭证）；若已绑定 TOTP，在 `PendingChallenges.verifications` 记录 `(admin_id → expires_at_ms)`，返回 `RequiresTwoFactorVerification { admin_id, has_totp, has_passkey }`。
  - `confirm_totp_enrollment(admin_id, pending_totp_secret, code, now_secs, client_ip)`：先过 TOTP 限流 → 管理员存在/Active → `totp_secret_enc.is_some()` 直接 `TwoFactorRequired` → 必须命中服务端未过期的 pending enrollment 且传入 secret 与保存 secret 常量时间相等（否则 `TwoFactorEnrollmentRequired`）→ `TotpService::verify_and_consume` 校验 code（±1 步、常量时间）→ `update_admin_totp_secret` 以 `vault_seal` 上下文 (`admin_users`, admin_id, `totp_secret_enc`) 信封加密落库 → 移除 pending enrollment → 写 `admin.totp_enrolled` 审计。失败时写 `admin.totp_failed` 审计不落库。
  - `verify_admin_totp(admin_id, code, now_secs, client_ip)`：先过 TOTP 限流 → 管理员存在/Active → 读取解密 TOTP secret（无则 `TwoFactorEnrollmentRequired`）→ 必须存在未过期的 pending verification challenge（否则 `TwoFactorRequired`，即必须先通过密码步骤）→ `verify_and_consume` → 成功后一次性移除 verification challenge → 写 `admin.login_success` 审计 → 返回 `AdminUser`。失败写 `admin.totp_failed`。
  - **TOTP 防重放**：命中后把 `(admin_id, time_step)` 映射为 `app_id = admin_id`、16 字节 big-endian `time_step` nonce，调用 `StateStore::check_and_record_nonce`（TTL 90 秒，覆盖 ±1 步窗口）；`false` → `ReplayDetected`。绑定与登录共享同一 `(admin_id, step)` 消耗空间。同一码在验证成功后重放会先通过新密码步骤拿到新 challenge，再在 `verify_and_consume` 被 `ReplayDetected` 拒绝（回归测试覆盖）；无新密码步骤直接重放被 `TwoFactorRequired` 拒绝。
  - **TOTP 端点限流**：`admin:totp:ip:<ip>` 20 次/300 秒、`admin:totp:account:<admin_id>` 10 次/300 秒，防止 6 位码在线爆破（回归测试提交 20 次错误码断言出现 `RateLimited`）。
  - **Debug 脱敏**：`AdminLoginStep` 的 `Debug` 对 `totp_secret` 与 `otpauth_uri` 均输出 `[REDACTED]`，回归测试断言 Debug 文本既不含 secret 也不含 `secret=`。
- 其余敏感输入/输出（`BootstrapAdminInput`、`ClientAuthOutput`、`HeartbeatInput/Output`、`RegisterAccountInput`、`LoginAccountInput`、`ActivateKeyInput`、`RechargeKeyInput`、`ConsumeUsageInput`、`MintKeyBatchOutput`）手写 `Debug` 对密码、卡密明文、session token 等做 `[REDACTED]`。

### 2.2 心跳令牌轮换与令牌克隆自毁
- 会话 token 为 32 字节 CSPRNG（无填充 Base64URL），数据库仅存 `hash_token(token)`，`StateStore` 只保存在线快照；TTL = `max(heartbeat_interval_sec * 3, 90)` 秒。
- `heartbeat` 校验应用存在且 `status == Active`、IP 黑名单、会话存在/`online`/未过期、Subject Active、Entitlement Active 且未过期、次数权益未耗尽、会话所绑设备仍为 Active，随后生成新 token 并调用 `SessionRepo::rotate_session_token`（单条条件 UPDATE：`id + workspace_id + app_id + token_hash + rotation_seq + state='online' + expires_at_ms > now_ms`，成功 `rotation_seq + 1`）；成功后刷新 `StateStore` 快照并返回命令：`Ok`、版本过低时 `UpdateRequired`（`compare_semver` 对空/畸形客户端版本返回 `Less`，fail-closed）、公告非空时 `Announcement`。
- **令牌克隆自毁（修复误杀/吞错）**：轮换返回 `SessionRotationConflict` 时，仅当重新读取数据库确认 `state == Online && expires_at_ms > now_ms && input.rotation_seq < current.rotation_seq`（出示的是旧一代序号）才判定克隆：`update_session_state(Kicked)`、`remove_online_session`、`publish_session_command(Kick)`、`record_audit("session.token_clone_detected")` 均使用 `?` 传播错误（仅 DB 成功标记后才写成功审计）；随机/未知 token 在当前序号或自然过期会话只返回普通 `SessionRotationConflict`，不会未认证踢人或误报审计。回归测试验证随机 token 不踢会话、旧 token 触发自毁。

### 2.3 原子换绑、时长扣减与签发并发安全
`LicensingRepo::apply_rebind_atomic` 单数据库事务（SQLite WAL 忙重试；PostgreSQL/MySQL 条件 UPDATE 行锁串行化）：
1. `deduct_sec < 0` → `InvalidInput`。
2. **条件递增**：`UPDATE entitlements SET unbind_used_count = unbind_used_count + 1, updated_at_ms = ? WHERE id + workspace_id + app_id AND status = 'active' AND unbind_used_count < max_unbind_count AND (expires_at_ms IS NULL OR expires_at_ms > now_ms)`；未命中时回滚并诊断 `NotFound`/`EntitlementInactive`/`EntitlementExpired`/`RebindLimitExceeded`/`ConcurrentModification`。
3. 重载权益；对 `Duration`/`Subscription` 且 `expires_at_ms = Some` 扣 `deduct_sec * 1000` 毫秒：若扣后到期时间 `<= now_ms`，返回 `EntitlementExpired` 并整体回滚（不再夹到 `now_ms` 提交）；`deduct_sec == 0` 跳过更新；`Permanent`/`UsageCount` 不扣时。
4. 旧设备条件更新 `status = 'unbound'`（`WHERE id + workspace_id + app_id + entitlement_id + status='active'`，`rows_affected != 1` 回滚返回 `ConcurrentModification`）。
5. 插入新 `DeviceBinding`（Active）。
6. 将旧设备关联的全部 `online` 会话置为 `kicked`（UPDATE 限定到事务内查出的 ID 集合），返回被踢 `session_id` 列表；提交后服务层对每个被踢会话 `remove_online_session`、广播 `Kick`、写 `device.rebound` 审计（错误传播）。
- **`issue_session` 并发与副作用修复**：持有按 `entitlement.id` 的进程内异步互斥锁串行化同一权益的签发；在任何写操作前完成只读校验：黑名单、Subject/Entitlement 状态、过期/次数、设备匹配与设备资格（不匹配且已达 `max_devices`：`allow_rebind=false` → `DeviceLimitReached`；超出 `unbind_max_count` → `RebindLimitExceeded`；扣时会致过期/负扣时 → `EntitlementExpired`/`InvalidInput`），随后做并发预检（`max_concurrent <= 0` 或 `RejectNew` 且在线会话数已达上限 → `ConcurrencyLimitReached`，不产生任何写入；计算在线数时排除将被换绑踢出的旧设备会话）；写设备/换绑后再确认扣时后未过期，最后执行 `EvictOldest`（逐个检查会话仍 Online 才踢出并传播错误）并创建会话。回归测试：8 路并发同账号/同设备在 `RejectNew + max_concurrent=1` 下严格 1 成功 7 `ConcurrencyLimitReached`、活跃设备 1、在线会话 1；被拒绝的新设备登录不留下绑定；8 路并发不同设备在 `max_devices=2` 下严格 2 成功 6 `DeviceLimitReached`、活跃设备 2、在线会话 2。
- `apply_rebind_atomic` 直接调用边界回归测试：无在线会话时 `deduct_sec=600` 超出 500 秒剩余寿命 → `EntitlementExpired`，`unbind_used_count` 仍 0、到期时间不变、旧设备仍为唯一 Active；`deduct_sec=-1` → `InvalidInput`。

### 2.4 次数原子扣减、幂等与黑名单
- `consume_entitlement_usage` 单条条件 UPDATE：`remaining_uses = remaining_uses - amount WHERE id + workspace_id + app_id AND status='active' AND kind='usage_count' AND remaining_uses >= amount AND (expires_at_ms IS NULL OR expires_at_ms > now_ms)`；`amount <= 0` → `InvalidInput`；仅对瞬态 `locked/busy/deadlock/serialization/lock timeout/try again` 错误在 10 秒预算内指数退避重试（语句未生效才重试，不重复扣减）；诊断区分 `NotFound`/`EntitlementInactive`/`EntitlementExpired`/`InvalidInput`（非次数权益）/`InsufficientUsageQuota`。
- `ConsumeUsageInput` 新增可选 `request_id`：服务层在成功扣减后、写审计前把结果写入按 `session_id:request_id` 索引的内存幂等缓存（10 分钟 TTL 清理）；同一 `request_id` 的重试直接返回首次结果，不会因审计/回读失败导致重复扣次。未提供 `request_id` 时保持原有语义。
- 测试 9：10 次额度被 20 协程 `Barrier` 并发各扣 1 次，严格 10 成功、10 `InsufficientUsageQuota { remaining: 0, requested: 1 }`，剩余 0，审计恰 10 条。
- **黑名单**：`check_ip_and_hwid_blacklist` 校验 IP 精确匹配、CIDR 区间匹配（应用列表中的非过期 `Cidr` 条目，进程内解析 IPv4/IPv6 前缀）、每个 HWID 因子摘要；激活/登录校验 IP+全部 HWID；心跳/注册/充值校验 IP；签发管线另查 Subject 黑名单。回归测试：CIDR `203.0.113.0/24` 拦截 `203.0.113.77` 注册返回 `Blacklisted { Cidr }`。

### 2.5 Wire Protocol v1 网关编排
`WireGateway::handle_request_envelope(&self, envelope, client_ip, now_secs) -> DomainResult<ResponseEnvelope>`：
1. 解析信封头 `c_pub`/`nonce`；`wire:<app_id>:<client_ip>` 限流 600/60 秒；超限尽量返回带签名的 `RATE_LIMITED` RpcResponse，否则 `Err(RateLimited)`。
2. `find_application_by_id(envelope.app_id)` 解析应用与 workspace；`load_app_keypairs` 加载签名/密钥交换密钥对；应用非 Active 返回签名 `APP_INACTIVE`。
3. `validate_timestamp(envelope.ts, now_secs, MAX_CLOCK_SKEW_SECS)`：`ClockSkew` 时用 `seal_response_parts` 返回带签名的 `RpcResponse::error("CLOCK_SKEW", ..., now_secs)`（不消耗 nonce）。
4. `StateStore::check_and_record_nonce(app_id, nonce, 180s)` 原子防重放；失败写 `proto.replay_blocked` 审计并返回签名 `REPLAY_DETECTED`。
5. `open_request(envelope, &kex_keypair, now_secs)` 解密 → `RpcRequest<Value>`；失败返回签名 `INVALID_REQUEST`/`BAD_REQUEST`。
6. 按 `op` 分发并强制以网关观测的 `app.workspace_id`/`app.id`/传输层 `client_ip`/`now_secs*1000` 覆盖 payload 不可信字段：`activate_key`、`register`、`login`、`recharge_key`、`heartbeat`（始终使用传输层 IP）、`consume_usage`、`logout`。
7. 成功 `RpcResponse::success(now_secs, data)`；业务错误 `RpcResponse::error(error_code, message, now_secs)`；`Crypto`/`Storage` 仅回通用 `"internal error"`；响应经 `seal_json_response` 前向保密 + Ed25519 签名。
- **响应脱敏（修复 Critical 泄露）**：`register` 返回 `sanitized_subject` JSON（不含 `password_hash` 等敏感字段）；`recharge_key` 返回 `{license_key:{id,key_prefix,kind,plan_code,status,redeemed_by_subject_id,redeemed_at_ms}, subject: sanitized_subject, entitlement}`，不包含 `password_hash`/`key_hash`；回归测试断言 Wire 响应 JSON 不含 `password_hash` 或 `$argon2`、`key_hash`。
- **`recharge_key` 所有权证明（修复 Critical 未认证充值）**：`RechargeKeyInput` 新增可选 `session_id`/`session_token`/`password`。服务端优先用会话认证（会话存在、`Online`、未过期、`hash_token(token)` 常量时间等于 `token_hash`、由会话权益解析 Subject，且若载荷 `subject_id` 非 nil 必须与会话 Subject 一致）；否则用 `password` 对 `subject_id` 的 Argon2id 哈希校验（未知主体/非注册/无密码走 dummy 校验后统一 `InvalidCredentials`）；两者都缺失直接 `InvalidCredentials`。认证通过后仍要求 `RegisteredUser`+`Active`；测试验证裸 `subject_id`、错误密码均拒绝且卡密保持 `Unused`，密码正确可充值，Wire 无认证请求返回 `INVALID_CREDENTIALS`。

### 2.6 卡密铸造/激活/账号/离线租约/审计修复要点
- **卡密铸造**：`quantity ∈ 1..=10_000`；前缀仅大写字母/数字/`-` 且 ≤12；`Duration`/`Subscription` 要求 `grant_duration_sec > 0`，`UsageCount` 要求 `grant_uses > 0`，全部授权参数非负；字符集 `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`（无 `0/O/1/I`），16 字符 = 80-bit CSPRNG（掩码无偏），格式 `<PREFIX>-XXXX-XXXX-XXXX-XXXX`；仅 `hash_license_key(app_id, plaintext)` 与展示前缀落库；展示前缀保留 `-XXXX-****` 掩码并截断可见前缀到 6 字符使总长 ≤ 16（单测覆盖 12 字符前缀、`PREFIX-XXXX-****` 掩码、1000 次唯一性）；明文仅在 `Zeroizing<Vec<String>>` 一次性返回；写 `keys.batch_created` 审计。
- **新卡直登/老卡重登/账号注册登录**：`AuthMode` 守卫（激活仅 `LicenseKey|Hybrid`；注册/登录/充值仅 `Account|Hybrid`；`OfflineLease` 全拒）；黑名单先于卡密查询；`Unused` 原子核销并创建匿名 Subject+Entitlement（`key.redeemed` 审计）；`Redeemed` 校验 `AnonymousKey`+`Active`+有效 Entitlement（`RegisteredUser` 卡密直登返回 `LicenseKeyAlreadyRedeemed`）；`Frozen/Revoked` → `LicenseKeyNotRedeemable`。账号注册校验用户名/密码/邮箱、Argon2id、`subject.registered` 审计；登录校验密码/dummy/状态/有效 Entitlement、更新 `last_login_at_ms`，错误密码/未知账号统一 `InvalidCredentials`，封禁返回 `SubjectSuspended { Banned }`。
- **卡密作废联动（修复 High）**：`update_license_key_status(..., Revoked, revoke_entitlement=true)` 对任何已核销卡密（无论当前是 `Redeemed` 还是已经 `Revoked`，支持幂等补作废）按 `redeemed_by_subject_id` 查主体：匿名单卡主体仅其唯一 Entitlement；注册账号仅处理 `plan_code` 相同且权益类型兼容的 Entitlement（不误杀其他套餐），跳过已 `Revoked` 的权益以保持幂等；对本次作废的权益通知 `kick_sessions_by_entitlement`（事务内仅按查出的 ID 置 `kicked`）、清理 StateStore、广播 `Kick`、写 `session.kicked`/`entitlement.revoked`/`key.status_changed` 审计，错误均传播。回归测试验证 `wire` 与 `basic` 两套餐仅作废对应套餐，二次调用幂等不误伤。
- **离线租约**：校验应用 Active、`offline_lease_max_sec > 0`、权益/主体 Active、次数未耗尽、HWID 非空、未过期；指定时长 >0 且 ≤ 应用上限，实际取 `min(requested, app.offline_lease_max_sec, entitlement_remaining)`；永久租约需 `allow_perpetual = true` 且 `kind == Permanent` 并且 `expires_at_ms.is_none()`；`issue_offline_lease` 签名后本地 `verify_offline_lease` 自检；写 `lease.issued` 审计。
- **会话登出/踢人**：`logout_session` 校验 token 哈希，`Online → Expired`，终态幂等，移除 StateStore 快照，审计 `actor_id` 改为 subject id；`kick_session` 终态幂等，`Online → Kicked` 并广播 `Kick`、移除快照、审计 `session.kicked`。回归测试验证 logout 两次幂等且审计 `actor_id == subject_id`。
- **已知单节点取舍**：管理员 pending challenge、按权益签发锁与扣次幂等缓存保存在服务进程内（T04 单节点范围）；多实例/集群部署前应迁移到共享 `StateStore`/数据库原子端口或分布式锁。Passkey 断言验证未在 T04 实现，仅 passkey 的管理员会被引导补绑 TOTP；CIDR 匹配为进程内 IPv4/IPv6 前缀解析。

### 2.7 四路审计发现与修复对照

| 审计发现（合并去重） | 级别 | 处理 |
|---|---|---|
| 2FA 绑定接受调用方 secret、不校验未绑定/密码步骤，可覆盖任意 Active 管理员 TOTP | Critical | 服务端 pending enrollment/verification challenge（5 分钟 TTL、一次性、绑定 admin_id 与密码步骤）；`confirm_totp_enrollment` 只接受服务端下发 secret 且拒绝已绑定 TOTP；`verify_admin_totp` 必须存在 verification challenge；回归测试覆盖无密码覆盖失败、密文不变、无 challenge 拒绝 |
| Wire `recharge_key` 未认证任意 `subject_id` 充值并回传 `password_hash` | Critical | 必须提供有效会话 token 或账号密码所有权证明，session 认证以会话主体覆盖；Wire `register`/`recharge_key` 返回脱敏 DTO，不含 `password_hash`/`key_hash`；回归测试覆盖无认证/错密码拒绝、卡密保持 Unused、响应 JSON 脱敏 |
| `max_devices`/`max_concurrent` 先查后写可并发绕过 | High | 按 entitlement 进程内异步锁串行化 `issue_session`；先只读资格/并发预检、`RejectNew` 零副作用；Barrier 并发回归测试（8 路同设备/同账号严格 1 成功；8 路不同设备 `max_devices=2` 严格 2 成功） |
| `AdminLoginStep::Debug` 打印含 secret 的 `otpauth_uri` | High | Debug 对 `otpauth_uri` 输出 `[REDACTED]`，回归测试断言不含 secret 与 `secret=` |
| 卡密作废吊销主体全部权益、二次补作废无效、非事务/吞错 | High | 按匿名主体/套餐+类型关联范围作废、跳过已撤销权益幂等、错误传播、会话 UPDATE 限定 ID；回归测试覆盖双套餐与幂等 |
| `RejectNew` 拒绝前已建绑/换绑扣时踢人；`max_concurrent=0` 仍创建 | High | 设备资格/并发预检前移到任何写操作之前；在线数排除将被换绑踢出的旧设备会话；`max_concurrent<=0` 直接拒绝；回归测试验证拒绝后无设备槽位消耗；换绑后再次确认未过期 |
| TOTP 绑定/验证无限流、无失败审计 | Medium | TOTP IP 桶 20/300s + 账号桶 10/300s；失败写 `admin.totp_failed`；回归测试 20 次错误码出现 `RateLimited` |
| 令牌克隆自毁误杀任意错误 token、过期误报、吞错误 | Medium | 仅旧代 `rotation_seq < current` 且 Online 未过期才自毁；所有 DB/StateStore/广播/审计错误传播；错误 token 在当前序号仅普通冲突（回归测试）；心跳校验设备仍 Active、次数耗尽拒绝 |
| Passkey 分支死路 | Medium | 无 TOTP 时统一走 TOTP enrollment（含仅 passkey 账号），不再返回无法完成验证的 `has_totp:false` 死路；passkey 断言验证留待后续 |
| 账号登录限流仅组合桶 | Medium | 新增 IP 桶（100/60s）与账号桶（10/300s） |
| `consume_usage` 无幂等，后置失败重试重复扣次 | Medium | 新增可选 `request_id` 幂等缓存（10 分钟 TTL）；扣减后先写缓存再写审计，重试返回首次结果 |
| `apply_rebind_atomic` 不校验过期、超额扣时夹到 now、负扣时静默 | Medium | 条件递增加到期谓词；扣后过期返回 `EntitlementExpired` 回滚；负 `deduct_sec` 拒绝；回归测试断言无状态副作用 |
| `bootstrap_admin` 无初始化守卫/密码强度 | Medium | `count_admins()==0` 守卫、密码 8..=256、邮箱校验；回归测试第二次 bootstrap 被拒 |
| 离线租约永久忽略到期时间；心跳/扣次/租约不校验应用 Active | Medium | 永久租约要求 Permanent 且 `expires_at_ms=none`；三处统一校验 `status == Active` |
| `kick_sessions_by_entitlement`/换绑踢会话未限定 ID | Medium | UPDATE 使用 `Id.is_in(ids)`；换绑与踢会话返回的 ID 一致 |
| 注销审计 `actor_id` 误填 entitlement_id、logout/kick 终态不幂等 | Low | logout 加载 subject 使用 subject.id；logout/kick 终态幂等；回归测试覆盖 |
| 12 字符前缀展示掩码破坏 | Low | 可见前缀最多 6 字符，保留 `-XXXX-****` 且总长 ≤16；单测覆盖 |
| `compare_semver` 空/畸形版本返回 Equal 绕过更新 | Low | 客户端版本不可解析返回 `Less`（fail-closed）；单测更新 |
| `consume_entitlement_usage` UPDATE 未含到期条件 | Low | 条件 UPDATE 增加 `expires_at_ms IS NULL OR expires_at_ms > now_ms`，诊断区分 `EntitlementExpired` |
| `Cidr` 黑名单惰性 | Low | `check_ip_and_hwid_blacklist` 增加 IPv4/IPv6 CIDR 区间匹配；回归测试覆盖 |
| 网关错误原文泄露、`recharge_key`/`register` 输出泄露敏感字段 | Low/Critical | 内部错误统一 `"internal error"`；脱敏 DTO；报告敏感输出清单已更新 |
| 报告不实：AdminLoginStep 脱敏、账号停用错误码、HWID 黑名单范围、旧设备 Unbound 断言 | Info | 已逐项修正报告；测试直接查询旧设备 `status='unbound'`、错误 TOTP 后断言 DB 未绑定、广播/审计断言增强 |
| 测试稳定性 | — | 11 项集成测试连续 12 次重复运行全部通过；T03 13 项、T04 既有/新增全部通过 |

---

## 3. 测试清单

### 3.1 `lizen-domain` 单元测试（8 项）
- `services::auth::tests::argon2id_hash_and_verify_round_trip` — 测试参数 Argon2id PHC 往返、错误密码、随机盐、非法 PHC 返回 false、dummy 校验。
- `services::auth::tests::production_argon2id_params_match_protocol` — 生产参数 PHC 头精确为 `$argon2id$v=19$m=65536,t=3,p=1$` 并往返验证。
- `services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step` — 密钥长度/字符集、URI、6 位码、±1 步精确返回 `Some(step-1/step/step+1)`、2 步外/非法码拒绝、RFC 6238 SHA1 向量（step=1 → `287082`）。
- `services::licensing::tests::license_generator_format_charset_and_uniqueness` — 32 字符表、无 `0/O/1/I`、16 位随机体、1000 次唯一、长前缀掩码 `ABCDEF-2345-****` 长度 ≤16。
- `services::session::tests::semver_comparator_handles_prefixes_and_missing_components` — 精确比较、前缀/预发布、空/非法客户端版本返回 `Less`。
- 既有领域枚举/编解码/协议版本测试 3 项。

### 3.2 端到端集成测试（`crates/lizen-storage/tests/t04_domain_services.rs`，11 项）
1. `test_wire_v1_end_to_end_key_activation_and_relogin`
2. `test_hwid_device_limit_and_atomic_rebind_deduction`（新增直接查询旧设备 `status = unbound` 断言）
3. `test_concurrency_reject_new_and_evict_oldest_broadcast`
4. `test_account_register_login_recharge_and_auth_mode_guards`（使用密码所有权证明充值）
5. `test_heartbeat_rotation_version_update_and_token_clone_autokill`（新增随机错误 token 当前序号不踢会话断言）
6. `test_wire_gateway_replay_and_clock_skew_signed_responses`
7. `test_mandatory_admin_2fa_enrollment_and_totp_anti_replay`（新增 Debug 脱敏、错误 TOTP 不落库、无密码步骤 verification 拒绝、新密码步骤后旧码 `ReplayDetected`）
8. `test_offline_lease_issuance_and_local_proto_verify`
9. `test_blacklist_enforcement_and_atomic_usage_consumption`
10. `test_audit_hardening_admin_2fa_overwrite_and_rate_limit`（新增：第二次 bootstrap 拒绝、无密码/无 pending 的 TOTP 覆盖拒绝、已绑定 TOTP 密文不变、验证需密码挑战、TOTP 爆破限流与 `admin.totp_failed` 审计）
11. `test_audit_hardening_recharge_auth_and_concurrency_limits`（新增：裸 `subject_id`/错密码充值拒绝且卡密 `Unused`、Wire `register`/`recharge_key` 脱敏与 `INVALID_CREDENTIALS`、8 路并发同设备 RejectNew 严格 1 成功且无多余设备绑定、8 路并发不同设备 `max_devices=2` 严格 2 成功、`apply_rebind_atomic` 扣时边界/负扣时回滚、logout 幂等与审计 actor subject id、CIDR 黑名单、卡密作废按套餐范围与幂等）

**稳定性**：修复后 11 项 T04 集成测试连续 12 次重复运行全部通过（0.9–1.1s/次），无 flaky。

---

## 4. 验收命令与完整输出

> 环境说明：本会话沙箱对 `~/.cargo/registry` 写入受限，执行 Cargo 命令前额外导出 `CARGO_HOME=/tmp/lizen-cargo-home`（仅改变 Cargo 缓存位置，不改变命令语义与仓库内容）；`PATH="$HOME/.cargo/bin:$PATH"` 按任务书导出。以下为修复后重新执行的真实完整输出，所有命令退出码均为 `0`。

### 4.1 `git diff --name-only main`

```text
Cargo.lock
Cargo.toml
crates/lizen-domain/Cargo.toml
crates/lizen-domain/src/error.rs
crates/lizen-domain/src/lib.rs
crates/lizen-domain/src/models.rs
crates/lizen-domain/src/ports.rs
crates/lizen-domain/src/services/auth.rs
crates/lizen-domain/src/services/licensing.rs
crates/lizen-domain/src/services/mod.rs
crates/lizen-domain/src/services/session.rs
crates/lizen-domain/src/services/wire_gateway.rs
crates/lizen-storage/src/store/admin.rs
crates/lizen-storage/src/store/application.rs
crates/lizen-storage/src/store/licensing.rs
crates/lizen-storage/src/store/session.rs
crates/lizen-storage/tests/t04_domain_services.rs
docs/tasks/T04-report.md
```

核对：全部 18 个文件位于 Allowed Paths；不含 `web/`、`crates/lizen-proto/` 或任何 Forbidden Paths。

### 4.2 `cargo test --workspace`（退出码 0）

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.16s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/e8bae5e58866fd7c/out/lizen_cloudfn-e8bae5e58866fd7c)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/16f21c72324d94ce/out/lizen_domain-16f21c72324d94ce)

running 8 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test tests::supports_proto_v1 ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.84s

     Running unittests src/lib.rs (target/debug/build/lizen-payments/d3454c2a3ec50e0e/out/lizen_payments-d3454c2a3ec50e0e)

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
test hwid_custom_weights_and_mode_serde ... ok
test hwid_strict_fuzzy_and_empty_sets ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running unittests src/lib.rs (target/debug/build/lizen-sdk-core/31c32f99970a259d/out/lizen_sdk_core-31c32f99970a259d)

running 1 test
test tests::sdk_uses_proto_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/build/lizen-server/1a489f49b8d6d196/out/lizen-1a489f49b8d6d196)

running 1 test
test tests::banner_reports_protocol_v1 ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-storage/f21551f41a3fdc12/out/lizen_storage-f21551f41a3fdc12)

running 3 tests
test tests::links_against_domain ... ok
test state::memory::tests::nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels ... ok
test state::memory::tests::expired_rate_limit_buckets_are_swept ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running tests/t03_storage.rs (target/debug/build/lizen-storage/c3a4260defd68539/out/t03_storage-c3a4260defd68539)

running 13 tests
test test_external_database_backends_when_configured ... ok
test test_application_keys_envelope_encrypted_at_rest ... ok
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_session_token_rotation_and_kick ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_workspace_isolation_enforced ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s

     Running tests/t04_domain_services.rs (target/debug/build/lizen-storage/5efeb6bd39905dd9/out/t04_domain_services-5efeb6bd39905dd9)

running 11 tests
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.93s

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
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.36s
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

核对：`lizen-proto` 依赖树中无任何 IO 或 async 运行时依赖（无 `tokio`、`sqlx`、`sea-orm`、`axum`、`reqwest`、`hyper`、`async-std`、`moka`、`dashmap`、`tracing`、`futures`、`async-trait`、`argon2`、`sha1`）。`cargo tree -p lizen-domain -e normal` 不含 `sea-orm`/`sqlx`/`axum`/`lizen-storage`，仅保留 `tokio` 的 `sync` 最小特性。

---

## 5. 任务书核对清单

- [x] 当前位于基于最新 `main`（`f7d03e0`）切出的 `feat/t04-domain`，`main` 未直接修改
- [x] `git diff --name-only main` 仅含 Allowed Paths，未触碰 `web/`、`crates/lizen-proto/` 及其他 Forbidden Paths
- [x] §3 端口补齐全部完成（含 `update_session_state` 注释修正、16 个 `DomainError` 变体、所有新增方法 `SeaOrmStore` 实现与 workspace/app 过滤）
- [x] §4 五大核心服务全部落地（auth/licensing/session/wire_gateway），通过 `Arc<dyn Repo>` 与 `Arc<dyn StateStore>` 注入；`lizen-domain` 不依赖 `sea-orm`/`sqlx`/`axum`/`lizen-storage`
- [x] §5.1 单元测试：8 项全部通过
- [x] §5.2 端到端集成测试：9 项任务书测试 + 2 项审计回归测试全部通过
- [x] 四路子代理审计发现的 Critical/High/Medium/Low/报告不实项已逐项修复或记录为单节点设计取舍（§2.7）
- [x] §6 验收命令全部退出码 0、零错误零警告
- [x] 生产代码零 `unwrap()` / `expect()` / `panic!()` / `unsafe`
- [x] 本报告已写入 `docs/tasks/T04-report.md` 并提交至 `feat/t04-domain`
