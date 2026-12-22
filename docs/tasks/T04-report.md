# T04 交付报告：`lizen-domain` 核心业务服务与 Wire v1 网关编排

- **任务书**：`docs/tasks/T04-lizen-domain.md`
- **分支**：`feat/t04-domain`（基于最新 `main` `f7d03e0` 切出，未在 `main` 上直接修改）
- **状态**：已完成，全部验收命令退出码 `0`、零错误零警告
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
| `crates/lizen-domain/src/ports.rs` | 修正 `SessionRepo::update_session_state` 过期注释（去掉 `(or back to online)`）；按任务书 §3 补齐 `ApplicationRepo::{find_application_by_id, list_applications}`、`AdminRepo::{find_admin_by_id, update_admin_passkeys}`、`LicensingRepo::{find_license_key_by_hash, list_subjects, update_subject_last_login, consume_entitlement_usage, apply_rebind_atomic}`、`SessionRepo::{list_active_sessions_by_entitlement, update_device_last_seen, kick_sessions_by_entitlement}` |
| `crates/lizen-domain/src/lib.rs` | 暴露 `pub mod services` 并重导出全部服务、输入输出结构体、`error_code`、`compare_semver`、`WireGateway` 等 |
| `crates/lizen-domain/src/services/mod.rs` | 服务模块导出；共享辅助：`record_audit` 审计写入、`check_ip_and_hwid_blacklist` IP/HWID 黑名单校验、`random_base64url` CSPRNG 随机串 |
| `crates/lizen-domain/src/services/auth.rs` | `PasswordHasher`（Argon2id PHC、生产 `m=65536,t=3,p=1` / 测试轻量参数、预计算 dummy hash 与 `verify_dummy` 防枚举）；`TotpService`（160-bit Base32 密钥、6 位/30 秒/HMAC-SHA1、`otpauth://` URI、±1 步容错、常量时间比对、`(admin_id, time_step)` 90 秒防重放）；`AdminAuthService`（`bootstrap_admin`、`start_admin_login`、`confirm_totp_enrollment`、`verify_admin_totp`）与 `AdminLoginStep` |
| `crates/lizen-domain/src/services/licensing.rs` | `LicensingService`：`mint_license_key_batch`（80-bit 去歧义字符集卡密、仅哈希落库、一次性 `Zeroizing` 明文返回）、`update_license_key_status`（作废已核销卡密时同步作废权益并踢出全部会话）、`register_account`、`activate_with_license_key`（新卡核销 / 已核销匿名卡重登 / 账号充值卡拒绝直登 / 冻结作废拒绝）、`login_with_account`、`recharge_account_with_key`（同套餐同类型权益叠加或新建）及全部输入输出结构体 |
| `crates/lizen-domain/src/services/session.rs` | `SessionService`：统一 HWID 匹配/新绑/换绑、并发策略（RejectNew / EvictOldest 广播）、会话签发（32-byte CSPRNG token 仅存哈希、StateStore 快照、可选离线宽限租约）、`heartbeat`（轮换 + 版本升级/公告指令 + 令牌克隆自毁）、`consume_usage`、`logout_session`、`kick_session`、`issue_offline_lease`、`compare_semver`；`ClientAuthOutput`、`HeartbeatInput/Output` 等 |
| `crates/lizen-domain/src/services/wire_gateway.rs` | `WireGateway` 与 `error_code`：限流 → 解析应用/密钥 → `validate_timestamp` 签名 `CLOCK_SKEW` → 原子 Nonce 防重放 + 签名 `REPLAY_DETECTED` + 审计 `proto.replay_blocked` → `open_request` 解密 → `RpcRequest<Value>` 按 `op` 路由 7 个操作 → 成功/业务错误统一 `RpcResponse`（稳定机器码）→ `seal_json_response` 前向保密 + Ed25519 签名响应 |
| `crates/lizen-storage/src/store/admin.rs` | 实现 `find_admin_by_id`、`update_admin_passkeys` |
| `crates/lizen-storage/src/store/application.rs` | 实现 `find_application_by_id`、`list_applications` |
| `crates/lizen-storage/src/store/licensing.rs` | 实现 `find_license_key_by_hash`、`list_subjects`、`update_subject_last_login`、`consume_entitlement_usage`（单语句条件原子扣减 + 瞬态忙重试）、`apply_rebind_atomic`（单事务条件递增换绑计数 + 时长扣减 + 旧设备解绑 + 新绑定插入 + 踢出旧设备会话 + SQLite WAL 忙重试） |
| `crates/lizen-storage/src/store/session.rs` | 实现 `list_active_sessions_by_entitlement`（按 UUIDv7 `id` 升序）、`update_device_last_seen`、`kick_sessions_by_entitlement`（事务内选出在线会话并置 `kicked` 返回 ID 列表） |
| `crates/lizen-storage/tests/t04_domain_services.rs` | 任务书 §5.2 全部 9 项端到端集成测试（真实 SQLite `SeaOrmStore` + `InMemoryStateStore` + `WireGateway`） |
| `docs/tasks/T04-report.md` | 本交付报告 |

---

## 2. 核心安全设计说明

### 2.1 管理员强制 2FA 与 TOTP 防重放
- **Argon2id**：`PasswordHasher` 默认生产参数严格对齐 `docs/protocol.md` §1（`m = 65536 KiB`、`t = 3`、`p = 1`，`Version::V0x13`、`Algorithm::Argon2id`），输出标准 PHC 字符串；`verify_password` 对非法 PHC 返回 `Ok(false)` 不泄露解析细节。
- **防时序枚举（dummy hash）**：`PasswordHasher` 构造时预计算一条同参数 dummy PHC 哈希；`start_admin_login` 在邮箱不存在时执行 `verify_dummy(password)`（完整一次 Argon2id 校验）再返回统一的 `InvalidCredentials`；`login_with_account` 对不存在用户名/无密码哈希主体同样执行 dummy 校验；密码错误、账号停用统一返回 `InvalidCredentials`。
- **登录限流**：`admin:login:ip:<ip>`（30 次/60 秒）与 `admin:login:account:<email>`（10 次/60 秒）双桶限流；超限返回 `RateLimited { reset_after_ms }`。账号注册（20 次/300 秒）、账号登录（20 次/60 秒）、Wire 网关（600 次/60 秒）同样按桶限流。
- **强制注册 2FA**：`bootstrap_admin` 创建默认 `self_hosted` Workspace（缺省 `slug = "default"`）与 `PlatformAdmin`（初始无 2FA，写 `admin.bootstrap` 审计）。首次 `start_admin_login` 密码通过后若 `totp_secret_enc` 与 `passkey_creds_json` 均未绑定，返回 `AdminLoginStep::RequiresTwoFactorEnrollment { admin_id, totp_secret, otpauth_uri }`（**不签发任何会话/凭证**）；已绑定则返回 `RequiresTwoFactorVerification { admin_id, has_totp, has_passkey }`。
- **RFC 6238 TOTP**：160-bit CSPRNG 密钥 → 无填充大写 Base32；6 位数字、30 秒周期、HMAC-SHA1；`otpauth://totp/Lizen:<URL编码邮箱>?secret=<BASE32>&issuer=Lizen&digits=6&period=30`；校验 `step - 1 / step / step + 1` 三步，使用 `lizen_proto::ct_eq_str` 常量时间比对，返回命中 `time_step`；非法长度/非数字直接拒绝。
- **TOTP 防重放**：命中后把 `(admin_id, time_step)` 映射为 `app_id = admin_id`、16 字节 big-endian `time_step` nonce，调用 `StateStore::check_and_record_nonce`（TTL 90 秒）；返回 `false` 时返回 `ReplayDetected`。绑定码与登录码共享同一 Time-step 消耗空间，同一 6 位码（含绑定阶段用过的码）在有效窗口内只能用一次。绑定前用正确码确认后经 `AdminRepo::update_admin_totp_secret` 以 `vault_seal` 上下文 (`admin_users`, admin_id, `totp_secret_enc`) 信封加密落库，并写 `admin.totp_enrolled`；验证成功写 `admin.login_success`。
- 敏感输入/输出（`BootstrapAdminInput`、`AdminLoginStep`、`ClientAuthOutput`、`HeartbeatInput/Output`、`RegisterAccountInput`、`LoginAccountInput`、`ActivateKeyInput`、`RechargeKeyInput`、`ConsumeUsageInput`、`MintKeyBatchOutput`）均手写 `Debug` 对密码、TOTP 临时密钥、卡密明文、session token 等做 `[REDACTED]` 脱敏。

### 2.2 心跳令牌轮换与令牌克隆自毁
- 每次签发会话生成 32 字节 CSPRNG 随机 `session_token`（无填充 Base64URL），数据库仅存 `hash_token(token)`（SHA-256 域分离摘要）；`StateStore` 只保存在线快照。TTL 为 `max(heartbeat_interval_sec * 3, 90)` 秒。
- 正常心跳 `heartbeat`:
  1. 校验应用、(source IP) 黑名单、会话存在/`online`/未过期、Subject `Active`、Entitlement `Active` 且未过期；
  2. 生成新 32 字节 token 及其哈希，调用 `SessionRepo::rotate_session_token`（单条条件 `UPDATE`：`id + workspace_id + app_id + expected token_hash + expected rotation_seq + state='online' + expires_at_ms > now_ms`；成功 `rotation_seq = old + 1`）；
  3. 刷新 `StateStore` 在线快照，计算 `Vec<HeartbeatCommand>`：`Ok`，若 `compare_semver(client_version, min_supported_version) == Less` 加入 `UpdateRequired`，若 `announcement_md` 非空加入 `Announcement`（`compare_semver` 支持 `v` 前缀、`1.2` 缺省补 0、`lizen-sdk-rust/0.1.0` 前缀、忽略预发布后缀）。
- **令牌克隆自毁**：若轮换返回 `SessionRotationConflict`，且重新读取数据库发现该会话仍处于 `Online`（说明有人拿旧 token 或错误序号重复心跳，可能令牌被复制多开），立即将数据库会话标记 `Kicked`、从 `StateStore` 移除在线快照、广播 `SessionPushEvent::kick`、写严重审计 `session.token_clone_detected`，然后返回 `SessionRotationConflict`。被自毁的会话之后即使持最新 token 也无法再心跳。

### 2.3 原子换绑与时长扣减
`LicensingRepo::apply_rebind_atomic` 在单个数据库事务（SQLite WAL 写冲突带有限重试；PostgreSQL/MySQL 由条件更新行锁串行化）内完成：
1. **条件递增换绑计数**：`UPDATE entitlements SET unbind_used_count = unbind_used_count + 1, updated_at_ms = ? WHERE id = ? AND workspace_id = ? AND app_id = ? AND status = 'active' AND unbind_used_count < max_unbind_count`；`rows_affected != 1` 时回滚并诊断：权益不存在 → `NotFound`，非 active → `EntitlementInactive`，达到上限 → `RebindLimitExceeded { max_unbinds }`，否则 `ConcurrentModification`。并发换绑无法绕过次数上限。
2. 重新读取已递增计数的权益；对 `Duration`/`Subscription` 且存在 `expires_at_ms` 的权益按 `deduct_sec * 1000` 原子扣除并 `max(new_expires, now_ms)` 兜底（`Permanent` / `UsageCount` 不扣时）；更新 `updated_at_ms`。
3. 旧设备条件更新 `status = 'unbound'`（`WHERE id + workspace_id + app_id + entitlement_id + status='active'`；`rows_affected != 1` 回滚并返回 `ConcurrentModification`）。
4. 插入新 `DeviceBinding`（Active，新的硬件因子哈希、标签、IP、首末时间）。
5. 将旧设备关联的全部 `online` 会话置为 `kicked` 并返回被踢 `session_id` 列表。
6. 提交事务后，服务层对这些 `session_id` 逐一 `remove_online_session`、广播 `SessionPushEvent::kick`，并写 `device.rebound` 审计（含旧/新设备 ID、`unbind_used_count`、被踢会话列表）。
- 服务层在调用前预检扣时不会令时长权益立即过期（否则返回 `EntitlementExpired`，不触发换绑）。测试 2 验证：旧设备变 `Unbound`、旧会话 DB `kicked` + `StateStore` 清除 + 订阅端收到 `Kick`、`unbind_used_count` 恰 +1、到期时间精确减少 `600_000 ms`；再次换绑因 `unbind_max_count = 1` 返回 `RebindLimitExceeded` 且权益与计数不变。

### 2.4 次数原子扣减与防超扣
- `consume_entitlement_usage(workspace_id, app_id, entitlement_id, amount, now_ms)` 执行单条条件 `UPDATE entitlements SET remaining_uses = remaining_uses - amount, updated_at_ms = ? WHERE id = ? AND workspace_id = ? AND app_id = ? AND status = 'active' AND kind = 'usage_count' AND remaining_uses >= amount`；`amount <= 0` 直接 `InvalidInput`；SQLite 高并发下仅对瞬态 `locked/busy/deadlock/serialization` 错误做 10 秒预算内指数退避重试，语句本身始终是原子闸门。
- `rows_affected != 1` 时重新读取诊断：不存在 → `NotFound`；状态非 Active → `EntitlementInactive`；非次数权益 → `InvalidInput`；余额不足 → `InsufficientUsageQuota { remaining, requested }`。
- 测试 9：10 次额度被 20 个协程 `Barrier` 并发各扣 1 次，严格 10 次成功、10 次 `InsufficientUsageQuota { remaining: 0, requested: 1 }`，最终 `remaining_uses = 0`，审计 `entitlement.usage_consumed` 恰 10 条。

### 2.5 Wire Protocol v1 网关编排
`WireGateway::handle_request_envelope(&self, envelope, client_ip, now_secs) -> DomainResult<ResponseEnvelope>` 处理顺序：
1. 解析信封头 `c_pub`/`nonce`；按 `wire:<app_id>:<client_ip>` 做 600 次/60 秒限流；超限时若可加载应用签名密钥则返回**带签名的 `RATE_LIMITED` RpcResponse**，否则返回 `RateLimited`。
2. `ApplicationRepo::find_application_by_id(envelope.app_id)` 解析应用与 `workspace_id`，`load_app_keypairs(app_id)` 加载签名/密钥交换密钥对（信封解密用）；应用非 Active 返回签名 `APP_INACTIVE`。
3. `validate_timestamp(envelope.ts, now_secs, MAX_CLOCK_SKEW_SECS)`：若 `ClockSkew`，用信封中的 `c_pub`/`nonce` + 应用 Ed25519 私钥经 `seal_response_parts` 返回带签名的 `RpcResponse::error("CLOCK_SKEW", ..., now_secs)`（包含权威 `server_ts`），客户端 `open_response` 验签后可安全校时；此阶段不消耗 nonce。
4. `StateStore::check_and_record_nonce(app_id, &client_nonce, 180s)`：原子防重放；若返回 `false`，写审计 `proto.replay_blocked`，经 `seal_response_parts` 返回带签名的 `REPLAY_DETECTED` 错误信封。
5. `open_request(envelope, &kex_keypair, now_secs)` 前向保密解密 → `RpcRequest<serde_json::Value>` 解析；失败时返回签名 `INVALID_REQUEST` / `BAD_REQUEST`。
6. 按 `op` 分发并**强制以网关观测到的 `app.workspace_id`/`app.id`/`client_ip` 与 `now_secs * 1000` 覆盖 payload 中不可信对应字段**：`activate_key` → `activate_with_license_key`；`register` → `register_account`；`login` → `login_with_account`；`recharge_key` → `recharge_account_with_key`；`heartbeat` → `heartbeat`；`consume_usage` → `consume_usage`；`logout` → `logout_session`。
7. 成功 → `RpcResponse::success(now_secs, data)`（`code = "OK"`）；业务错误 → `RpcResponse::error(error_code(&err), message, now_secs)`，机器码映射：`INVALID_CREDENTIALS`、`KEY_ALREADY_REDEEMED`、`KEY_NOT_REDEEMABLE`、`DEVICE_LIMIT_REACHED`、`REBIND_LIMIT_EXCEEDED`、`CONCURRENCY_LIMIT_REACHED`、`TOKEN_ROTATION_CONFLICT`、`BLACKLISTED`、`RATE_LIMITED`、`REPLAY_DETECTED`、`AUTH_MODE_NOT_ALLOWED`、`SUBJECT_SUSPENDED`、`ENTITLEMENT_INACTIVE`、`ENTITLEMENT_EXPIRED`、`INSUFFICIENT_USAGE_QUOTA` 等；经 `seal_json_response(&opened, &sign_pair, now_secs, &response)` 输出前向保密 + Ed25519 签名响应信封。

### 2.6 统一激活/账号/黑名单/离线租约关键规则
- **卡密批量铸造**：`quantity ∈ 1..=10_000`；前缀仅大写字母/数字/`-` 且 ≤12；授权参数非负，`Duration`/`Subscription` 要求 `grant_duration_sec > 0`，`UsageCount` 要求 `grant_uses > 0`；字符集 `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`（去掉 `0/O/1/I`），每张卡 16 位随机字符 = 80-bit 熵，格式 `<PREFIX>-XXXX-XXXX-XXXX-XXXX`；仅 `hash_license_key(app_id, plaintext)` 与截断展示前缀 `<PREFIX>-XXXX-****`（≤16 列宽）落库，明文仅在 `Zeroizing<Vec<String>>` 中一次性返回；写 `keys.batch_created` 审计。
- **新卡直登**：`LicenseKey`/`Hybrid` 模式校验应用 Active + IP/全部 HWID 摘要黑名单 → 按卡密哈希查库 → `Unused` 走 `redeem_license_key_atomic` 原子创建匿名 Subject + Entitlement，写 `key.redeemed` 审计。
- **老卡密重登**：`Redeemed` 时确认 `redeemed_by_subject_id` 为 `AnonymousKey` 且 `Active`，查找其有效 Entitlement（Active、未过期、次数未耗尽）后走统一管线；若卡密用于给 `RegisteredUser` 充值则拒绝返回 `LicenseKeyAlreadyRedeemed`；`Frozen`/`Revoked` 返回 `LicenseKeyNotRedeemable`。
- **账号注册/登录/充值**：`LicenseKey` 模式下注册与登录均返回 `AuthModeNotAllowed { mode: LicenseKey }`；切换 `Hybrid` 后可注册（用户名 3..=64 非空白、密码 8..=256、Argon2id 落库、`subject.registered` 审计）、登录（错误密码 `InvalidCredentials`、封禁 `SubjectSuspended { Banned }`、更新 `last_login_at_ms`）、卡密充值（仅 `RegisteredUser` 且 Active；同套餐同权益类型叠加或新建权益，`key.recharged` 审计；已核销/冻结/作废卡密拒绝）。
- **HWID 绑定/容错**：对活跃设备逐个 `match_hwid(bound, candidate, app.hwid_match_mode, &HwidWeights::default())`：命中已有设备则更新 `last_seen_at_ms`/`last_ip`，若容错模式存在变更/缺失因子写 `hwid.fuzzy_drift` 审计；未命中且未达 `max_devices` 直接新建绑定；已达上限时 `allow_rebind=false` 返回 `DeviceLimitReached`，`true` 走原子换绑。测试 1 验证 3/4 因子一致（75% ≥ 70%）重登成功且 `hwid.fuzzy_drift` 审计存在。
- **并发策略**：`list_active_sessions_by_entitlement` 按 UUIDv7 `id` 升序返回在线会话（过滤时间过期后计数）；达到 `max_concurrent` 时 `RejectNew` 返回 `ConcurrencyLimitReached`，`EvictOldest` 依次将最早超额会话标记 `Kicked`、移出 `StateStore`、广播 `Kick`、写 `session.evicted` 审计。
- **离线租约**：`issue_offline_lease` 校验应用归属、`offline_lease_max_sec > 0`（否则 `OfflineLeaseDisabled`）、权益 Active/主体 Active/HWID 非空、未过期；指定时长必须 >0 且 ≤ 应用上限，并与权益剩余时长取最小值；永久租约需显式 `allow_perpetual` 且权益 `kind == Permanent`；用应用 Ed25519 私钥 `issue_offline_lease` 签名并本地 `verify_offline_lease` 自检，写 `lease.issued` 审计。测试 8 用 `lizen_proto::verify_offline_lease` 零联网验签、HWID 校验、特性/到期字段验证通过，异机与篡改均失败。
- **黑名单**：IP 与每个 HWID 因子摘要（及 Subject、服务层）在激活、登录、心跳、注册、充值时查询应用作用域 + 全局作用域的非过期黑名单；命中返回 `Blacklisted { target_type }`。
- **会话登出/管理员踢人**：`logout_session` 校验 token 哈希后置 `Expired`、移除快照并写 `session.logout`；`kick_session` 置 `Kicked`、移除快照、广播 `Kick`、写 `session.kicked`；`update_license_key_status(..., Revoked, revoke_entitlement=true, ...)` 对已核销卡密同步作废核销主体全部权益、踢出其全部在线会话并审计。

---

## 3. 测试清单

### 3.1 `lizen-domain` 单元测试（7 项）
- `services::auth::tests::argon2id_hash_and_verify_round_trip` — Argon2id PHC 往返、错误密码拒绝、随机盐、非法 PHC 返回 false、dummy 校验。
- `services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step` — 密钥长度/字符集、`otpauth://` URI 格式、6 位码、±1 时间步容错、2 步外拒绝、非法码拒绝、RFC 6238 SHA1 测试向量（step=1 → `287082`）。
- `services::licensing::tests::license_generator_format_charset_and_uniqueness` — 32 字符表、不含 `0/O/1/I`、16 位随机体格式、1000 次生成唯一性。
- `services::session::tests::semver_comparator_handles_prefixes_and_missing_components` — `2.4.1 > 2.4.0`、`v1.9.0 < 1.10.0`、`2.0 == 2.0.0`、SDK 前缀/预发布后缀。
- 既有领域枚举/编解码/协议版本测试 3 项。

### 3.2 端到端集成测试（`crates/lizen-storage/tests/t04_domain_services.rs`，9 项）
1. `test_wire_v1_end_to_end_key_activation_and_relogin` — 批量铸造卡密（格式/字符集/仅哈希落库）→ `seal_json_request(activate_key)` → `WireGateway::handle_request_envelope` → `open_json_response` 验签解密拿到 `ClientAuthOutput`（session_token、entitlement）；同一单卡密在 3/4 容错 HWID 变化下再次登录成功，审计含 `hwid.fuzzy_drift`、`key.redeemed` 仅 1 次、`keys.batch_created`。
2. `test_hwid_device_limit_and_atomic_rebind_deduction` — 新设备超 `max_devices` 且 `allow_rebind=false` 收到 `DEVICE_LIMIT_REACHED`；`allow_rebind=true` 成功：旧设备 `Unbound`、旧会话 DB `Kicked` + StateStore 移除 + 订阅端收到 `Kick`、`unbind_used_count` +1、时长权益精确扣除 `unbind_deduct_sec`；超过 `unbind_max_count` 返回 `REBIND_LIMIT_EXCEEDED` 且状态/到期时间不变。
3. `test_concurrency_reject_new_and_evict_oldest_broadcast` — `RejectNew` 拦截第 2 台并发会话（`CONCURRENCY_LIMIT_REACHED`）；切换 `EvictOldest` 后新会话挤掉最早会话，订阅端毫秒级收到针对旧会话的 `Kick`，旧会话 DB `Kicked`、新会话 `Online`、审计含 `session.evicted`。
4. `test_account_register_login_recharge_and_auth_mode_guards` — `LicenseKey` 模式拒绝注册/登录（`AuthModeNotAllowed`）；切 `Hybrid` 后注册（Argon2id 哈希落库）、错误密码拒绝（`InvalidCredentials`）、卡密充值（两次续期叠加到同一权益）、旧卡密重放拒绝（`LicenseKeyAlreadyRedeemed`）、正确登录并更新 `last_login_at_ms`、账号充值卡不可直登、封禁主体拒绝（`SubjectSuspended`）、审计 `subject.registered`/`key.recharged`。
5. `test_heartbeat_rotation_version_update_and_token_clone_autokill` — 心跳轮换 `seq 0 → 1 → 2`；旧客户端版本返回 `UpdateRequired` + `Announcement` + `Ok`，新版本不再返回 `UpdateRequired`；重放旧 token `token_0` → 会话立刻 DB `Kicked` + StateStore 清除 + 订阅端收到 `Kick` + 审计 `session.token_clone_detected`；被踢后最新 token 也无法心跳。
6. `test_wire_gateway_replay_and_clock_skew_signed_responses` — 同一 `RequestEnvelope` 提交两次：第二次通过客户端 `open_json_response` 验签解密得到合法签名的 `REPLAY_DETECTED`（`ok=false`、`server_ts` 一致）且审计 `proto.replay_blocked`；偏移 120 秒的请求收到合法签名的 `CLOCK_SKEW` 响应并包含权威 `server_ts`。
7. `test_mandatory_admin_2fa_enrollment_and_totp_anti_replay` — `bootstrap_admin` 创建默认 `self_hosted` Workspace + 超级管理员；错误密码/未知邮箱统一 `InvalidCredentials`；首次密码步骤返回 `RequiresTwoFactorEnrollment`（未绑定前无任何会话）；错误 TOTP 码不能绑定；正确码确认绑定后 TOTP 密文以 `v1:k1:` 信封加密落库；再次登录进入 `RequiresTwoFactorVerification { has_totp: true, has_passkey: false }`；下一时间步新码首次验证通过，立即重放被拒（`ReplayDetected`），绑定阶段已消费的码同样不可重放；审计含 `admin.bootstrap`、`admin.totp_enrolled`、`admin.login_success`。
8. `test_offline_lease_issuance_and_local_proto_verify` — 指定超过 `offline_lease_max_sec` 的时长被拒；服务签发 `LIZEN-LEASE-V1...` 租约；客户端离线调用 `lizen_proto::verify_offline_lease` 验签与 HWID 校验全部通过并核对 `entitlement_id`/`features`/`expires_at`/模糊模式；异机 HWID 失败；篡改签名失败；审计 `lease.issued`。
9. `test_blacklist_enforcement_and_atomic_usage_consumption` — IP 黑名单拦截激活；已登录会话的 IP 被拉黑后心跳被拒（`Blacklisted { Ip }`）；HWID 因子黑名单拦截激活（`Blacklisted { HwidFactor }`）；次数卡 10 次额度在 20 并发各扣 1 次下严格 10 成功 / 10 `InsufficientUsageQuota`，剩余 0，审计 `entitlement.usage_consumed` 恰 10 条。

**稳定性**：`cargo test -p lizen-storage --test t04_domain_services` 连续 10 次重复运行全部 9/9 通过，无 flaky。

---

## 4. 验收命令与完整输出

> 环境说明：本会话沙箱对 `~/.cargo/registry` 写入受限，执行 Cargo 命令前额外导出 `CARGO_HOME=/tmp/lizen-cargo-home`（仅改变 Cargo 缓存位置，不改变命令语义与仓库内容）；`PATH="$HOME/.cargo/bin:$PATH"` 按任务书导出。以下为真实完整输出，所有命令退出码均为 `0`。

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

核对：全部文件位于 Allowed Paths；不含 `web/`、`crates/lizen-proto/` 或任何 Forbidden Paths。

### 4.2 `cargo test --workspace`（退出码 0）

```text
   Compiling lizen-domain v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-domain)
   Compiling lizen-storage v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-storage)
   Compiling lizen-payments v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-payments)
   Compiling lizen-cloudfn v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-cloudfn)
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 5.47s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/e8bae5e58866fd7c/out/lizen_cloudfn-e8bae5e58866fd7c)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/16f21c72324d94ce/out/lizen_domain-16f21c72324d94ce)

running 7 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test tests::supports_proto_v1 ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s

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
test hwid_strict_fuzzy_and_empty_sets ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok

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
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_workspace_isolation_enforced ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s

     Running tests/t04_domain_services.rs (target/debug/build/lizen-storage/5efeb6bd39905dd9/out/t04_domain_services-5efeb6bd39905dd9)

running 9 tests
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.51s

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
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.54s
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

核对：`lizen-proto` 依赖树中无任何 IO 或 async 运行时依赖（无 `tokio`、`sqlx`、`sea-orm`、`axum`、`reqwest`、`hyper`、`async-std`、`moka`、`dashmap`、`tracing`、`futures`、`async-trait`、`argon2`、`sha1`）。另核对 `cargo tree -p lizen-domain -e normal` 不含 `sea-orm`/`sqlx`/`axum`/`lizen-storage`，仅保留原有 `tokio` 的 `sync` 最小特性用于 `broadcast::Receiver` 端口签名。

---

## 5. 任务书核对清单

- [x] 当前位于基于最新 `main`（`f7d03e0`）切出的 `feat/t04-domain`，`main` 未直接修改
- [x] `git diff --name-only main` 仅含 Allowed Paths，未触碰 `web/`、`crates/lizen-proto/` 及其他 Forbidden Paths
- [x] §3 端口补齐全部完成：`update_session_state` 注释修正；`ApplicationRepo`/`AdminRepo`/`LicensingRepo`/`SessionRepo` 全部新增方法在 `SeaOrmStore` 实现；`DomainError` 业务错误变体全部补齐
- [x] §4 五大核心服务全部落地：`auth.rs`、`licensing.rs`、`session.rs`、`wire_gateway.rs`，全部通过 `Arc<dyn Repo>` 与 `Arc<dyn StateStore>` 注入，`lizen-domain` 不依赖 `sea-orm`/`sqlx`/`axum`/`lizen-storage`
- [x] §5.1 单元测试：Argon2id 往返/错误密码、RFC 6238 TOTP 生成/URI/±1/非法码、卡密格式/字符集/熵唯一性、Semver 比较器
- [x] §5.2 端到端集成测试：`crates/lizen-storage/tests/t04_domain_services.rs` 全部 9 项通过
- [x] §6 验收命令：`cargo test --workspace`、`cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`、`cargo +1.90.0 fmt --all -- --check`、`cargo tree -p lizen-proto -e normal` 全部退出码 0、零错误零警告
- [x] 生产代码零 `unwrap()` / `expect()` / `panic!()` / `unsafe`（测试代码按 `clippy.toml` 允许）
- [x] 本报告已写入 `docs/tasks/T04-report.md` 并提交至 `feat/t04-domain`
