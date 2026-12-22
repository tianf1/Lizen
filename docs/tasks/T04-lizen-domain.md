# Task T04：`lizen-domain` 核心业务服务与 Wire v1 网关编排

- **目标分支**：`feat/t04-domain`（基于已合并 T03 的 `main` 切出）
- **前置依赖**：`T01`（Workspace）、`T02`（`lizen-proto`）、`T03`（`lizen-domain` 端口与 `lizen-storage`，已合入 `main`）
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`
  - `docs/protocol.md`
  - `docs/data-model.md`
  - `SECURITY.md`
  - `crates/lizen-proto/src/lib.rs`
  - `crates/lizen-domain/src/{models,ports,error,enums,state}.rs`

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`（仅允许在 `[workspace.dependencies]` 增加本任务必需依赖，如 `argon2`、`hmac`/`sha1` 或 RFC 6238 TOTP 工具，**严禁引入任何依赖进 `lizen-proto`**）
- `Cargo.lock`
- `crates/lizen-domain/**`
- `crates/lizen-storage/**`（仅允许补齐本任务第 3 节列出的少量缺失仓储查询/原子方法，及在 `crates/lizen-storage/tests/t04_domain_services.rs` 编写真实 SQLite + 内存 StateStore 驱动的端到端业务集成测试）
- `docs/tasks/T04-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- `web/**`（**严禁修改任何 UI 文件**）
- `crates/lizen-proto/**`（维持零改动、零 IO、零 async 运行时）
- `crates/lizen-server/**`、`crates/lizen-sdk-core/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`
- `docs/protocol.md`、`docs/architecture.md`、`SECURITY.md`、`AGENTS.md`、`clippy.toml`

---

## 2. 本机工具链与代码红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```
- 必须全部零错误、零警告通过：
  - `cargo test --workspace`
  - `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.90.0 fmt --all -- --check`
  - `cargo tree -p lizen-proto -e normal`（严格零 IO / 零 async）
- 保持 `unsafe_code = "deny"`、`unwrap_used = "deny"`，生产代码零 `unwrap()` / `expect()` / `panic!()`。
- **架构纯净约束**：`crates/lizen-domain` 绝不依赖 `sea-orm`、`sqlx`、`axum`、`lizen-storage`，只通过端口 Trait 编排业务，确保可单测且与具体数据库解耦。

---

## 3. `lizen-domain` 端口补齐与 `lizen-storage` 配套实现

先完成以下极小增量（并顺手修正 T03 遗留的一行过期注释）：

1. 修正 `crates/lizen-domain/src/ports.rs` 中 `SessionRepo::update_session_state` 的注释（去掉 `(or back to online)`，与实际禁止复活的语义对齐）。
2. **`ApplicationRepo`** 补充：
   - `async fn find_application_by_id(&self, app_id: Uuid) -> DomainResult<Option<Application>>`（仅供 Wire v1 公开客户端入口通过 `envelope.app_id` 解析应用与所属 `workspace_id`）
   - `async fn list_applications(&self, workspace_id: Uuid) -> DomainResult<Vec<Application>>`（供后续 T05 Admin API / 后台使用）
3. **`AdminRepo`** 补充：
   - `async fn find_admin_by_id(&self, admin_id: Uuid) -> DomainResult<Option<AdminUser>>`
   - `async fn update_admin_passkeys(&self, admin_id: Uuid, passkey_creds_json: Option<&str>) -> DomainResult<()>`
4. **`LicensingRepo`** 补充：
   - `async fn find_license_key_by_hash(&self, workspace_id: Uuid, app_id: Uuid, key_hash: &str) -> DomainResult<Option<LicenseKey>>`
   - `async fn list_subjects(&self, workspace_id: Uuid, app_id: Uuid, limit: u64, offset: u64) -> DomainResult<Vec<Subject>>`
   - `async fn update_subject_last_login(&self, workspace_id: Uuid, app_id: Uuid, subject_id: Uuid, now_ms: i64) -> DomainResult<()>`
   - `async fn consume_entitlement_usage(&self, workspace_id: Uuid, app_id: Uuid, entitlement_id: Uuid, amount: i64, now_ms: i64) -> DomainResult<Entitlement>`（单语句条件原子扣减 `WHERE remaining_uses >= amount AND status = 'active'`，防止并发超扣成负数）
   - `async fn apply_rebind_atomic(&self, req: &ApplyRebindRequest) -> DomainResult<ApplyRebindResult>`（单数据库事务内原子完成：校验并递增 `entitlements.unbind_used_count < max_unbind_count`、对时长类权益扣除 `deduct_sec`、将旧设备标记为 `Unbound`、插入新 `DeviceBinding`、将该旧设备关联的在线会话置为 `Kicked` 并返回被踢会话 ID 列表，防止并发换绑绕过次数上限）
5. **`SessionRepo`** 补充：
   - `async fn list_active_sessions_by_entitlement(&self, workspace_id: Uuid, app_id: Uuid, entitlement_id: Uuid) -> DomainResult<Vec<ActiveSession>>`（按创建时间/ID 升序返回，供 `EvictOldest` 精准定位最早在线会话）
   - `async fn update_device_last_seen(&self, workspace_id: Uuid, app_id: Uuid, device_id: Uuid, last_ip: Option<&str>, now_ms: i64) -> DomainResult<()>`
   - `async fn kick_sessions_by_entitlement(&self, workspace_id: Uuid, app_id: Uuid, entitlement_id: Uuid) -> DomainResult<Vec<Uuid>>`（返回所有被强制下线的 `session_id`，供服务层同步清理 `StateStore` 并广播 `Kick`）

### `DomainError` 补充清晰业务错误变体
在 `crates/lizen-domain/src/error.rs` 按需补充明确变体（避免滥用模糊字符串）：
- `AuthModeNotAllowed { mode: AuthMode }`
- `InvalidCredentials`
- `SubjectSuspended { status: SubjectStatus }`
- `EntitlementInactive { status: EntitlementStatus }`
- `EntitlementExpired`
- `InsufficientUsageQuota { remaining: i64, requested: i64 }`
- `DeviceLimitReached { max_devices: i32 }`
- `RebindLimitExceeded { max_unbinds: i32 }`
- `ConcurrencyLimitReached { max_concurrent: i32 }`
- `Blacklisted { target_type: BlacklistTargetType }`
- `RateLimited { reset_after_ms: u64 }`
- `ReplayDetected`
- `OfflineLeaseDisabled`
- `TwoFactorRequired`
- `TwoFactorEnrollmentRequired`
- `InvalidTwoFactorCode`

---

## 4. `lizen-domain` 五大核心服务规格（`crates/lizen-domain/src/services/`）

所有服务均通过 `Arc<dyn ...Repo>` 与 `Arc<dyn StateStore>`（或统一的 `Arc<S>` 泛型/对象组合）注入，完全独立于具体 HTTP 框架。

### 4.1 密码学认证辅助与管理员强制 2FA 服务（`auth.rs`）

> **已锁定产品决策**：超级管理员与后台管理员首次登录**必须强制绑定 TOTP 或 Passkey 2FA**，未完成 2FA 绑定前禁止进入控制台。

1. **Argon2id 密码哈希（`PasswordHasher`）**：
   - 生产默认参数严格对齐 `docs/protocol.md` §1：`Argon2id`、`m = 65536 KiB`、`t = 3`、`p = 1`，输出标准 PHC 字符串（测试环境可注入轻量参数如 `m = 4096, t = 1, p = 1` 加速单测）。
   - 提供 `hash_password(&self, plaintext: &str)` 与 `verify_password(&self, plaintext: &str, phc_hash: &str) -> DomainResult<bool>`；另提供预计算的 dummy hash，当邮箱/用户名不存在时仍执行一次密码验证以缓解时序枚举攻击。
2. **RFC 6238 TOTP（`TotpService`）**：
   - 标准 6 位数字、30 秒周期、HMAC-SHA1（兼容 Google Authenticator / 1Password / Apple Passwords / Bitwarden），Base32 编码 160-bit 随机密钥。
   - 生成 `otpauth://totp/Lizen:<url_encoded_email>?secret=<BASE32>&issuer=Lizen&digits=6&period=30`。
   - 校验支持 `±1` 时间步容错（`step - 1`, `step`, `step + 1`），使用常量时间比对（`lizen_proto::ct_eq_str`），且返回命中的具体 `time_step: u64` 供防重放去重。
   - **TOTP 防重放**：校验通过后，将 `(admin_id, time_step)` 映射为 16-byte 标识调用 `StateStore::check_and_record_nonce`（TTL 90 秒），同一 6 位验证码在有效窗口内**只允许使用一次**。
3. **`AdminAuthService` 核心方法**：
   - `bootstrap_admin(BootstrapAdminInput)`：用于 `lizen init`——若自托管默认 Workspace 不存在则创建，生成 Argon2id 哈希创建超级管理员（初始无 2FA，待首次登录强制绑定），写入审计日志。
   - `start_admin_login(email, password, client_ip) -> AdminLoginStep`：
     - 先做 IP/账号限流检查；
     - 校验密码（账号不存在时走 dummy Argon2id 校验，统一返回 `InvalidCredentials`）；
     - 检查管理员状态是否 `Active`；
     - 若 `totp_secret_enc.is_none() && passkey_creds_json.is_none()`：生成临时 TOTP 绑定密钥与 `otpauth_uri`，返回 `AdminLoginStep::RequiresTwoFactorEnrollment { admin_id, totp_secret, otpauth_uri }`；
     - 否则返回 `AdminLoginStep::RequiresTwoFactorVerification { admin_id, has_totp, has_passkey }`。
   - `confirm_totp_enrollment(admin_id, pending_totp_secret, code, now_secs, client_ip) -> AdminUser`：校验 `code`（含防重放）后调用 `AdminRepo::update_admin_totp_secret` 信封加密落盘，写入 `admin.totp_enrolled` 审计日志。
   - `verify_admin_totp(admin_id, code, now_secs, client_ip) -> AdminUser`：从 `AdminRepo::load_admin_totp_secret` 解密密钥，校验 `code` + 防重放，写入 `admin.login_success` 审计日志。

### 4.2 卡密发行、账号注册与统一激活服务（`licensing.rs`）

1. **`mint_license_key_batch(MintKeyBatchInput) -> MintKeyBatchOutput`**：
   - 校验 `quantity` 在 `1..=10_000`，前缀仅允许大写字母/数字/连字符（最长 12 字符），授权参数非负且与 `kind` 匹配（`Duration`/`Subscription` 必须 `grant_duration_sec > 0`；`UsageCount` 必须 `grant_uses > 0`）。
   - 使用 CSPRNG 生成易读无歧义字符集（去掉 `0/O/1/I`）卡密：`<PREFIX>-XXXX-XXXX-XXXX-XXXX`（16 位高熵随机字符 = 80-bit 熵）。
   - 对每张明文卡密调用 `lizen_proto::hash_license_key(app_id, &plaintext)` 生成 `key_hash`，截断展示前缀 `<PREFIX>-XXXX-****`，批量写入 `LicensingRepo::create_license_keys_batch`。
   - 返回 `batch_id`、`Vec<LicenseKey>` 与一次性明文 `Zeroizing<Vec<String>>`（不落库），追加 `keys.batch_created` 审计日志。
2. **`update_license_key_status(...)`**：
   - 冻结/解冻/作废卡密；若对已核销卡密执行 `Revoked` 且调用方勾选 `revoke_entitlement = true`，同步作废其关联权益并踢出其全部在线会话（DB + StateStore + 广播 `Kick`），追加审计日志。
3. **`register_account(RegisterAccountInput) -> Subject`**：
   - 校验应用 `Active` 且 `auth_mode` 允许账号模式（`Account` 或 `Hybrid`）；
   - 校验 IP 黑名单与限流；
   - 校验用户名/密码基本长度规范，使用 `PasswordHasher` 生成 Argon2id 哈希创建 `SubjectType::RegisteredUser`，追加 `subject.registered` 审计日志。
4. **`activate_with_license_key(ActivateKeyInput) -> ClientAuthOutput`**（单卡密直登 + 老卡密重登）：
   - 校验应用 `Active`、`auth_mode` 允许卡密直登（`LicenseKey` 或 `Hybrid`）、IP 与全部提交 `HwidFactors` 均未命中黑名单；
   - 计算 `key_hash = hash_license_key(app.id, &input.license_key)` 并查 `find_license_key_by_hash`；
   - 分支一（`status == Unused`）：调用 `redeem_license_key_atomic` 原子创建匿名 `Subject` + 新 `Entitlement`，写入 `key.redeemed` 审计日志；
   - 分支二（`status == Redeemed`）：**支持单卡密再次登录**！确认 `redeemed_by_subject_id` 对应 `SubjectType::AnonymousKey` 且状态 `Active`，查找其关联 `Entitlement`（校验状态 `Active`、未过期、次数未耗尽）；若该卡密是给注册账号充值用的（`RegisteredUser`），拒绝单卡密直登并返回 `LicenseKeyAlreadyRedeemed`；
   - 分支三（`Frozen` / `Revoked`）：返回 `LicenseKeyNotRedeemable`。
   - 通过凭证校验后，统一走 **HWID 绑定/换绑 + 并发控制 + 签发会话令牌** 管线（见 4.3）。
5. **`login_with_account(LoginAccountInput) -> ClientAuthOutput`** & **`recharge_account_with_key(RechargeKeyInput) -> RedeemLicenseKeyResult`**：
   - `login_with_account`：校验 `auth_mode`（`Account` / `Hybrid`）、黑名单、Argon2id 密码（防枚举）、Subject 状态 `Active`；定位有效 `Entitlement`（支持按 `plan_code` 或选择首个有效权益），校验未过期/未耗尽，更新 `last_login_at_ms`，走统一 HWID + 并发 + 会话签发管线。
   - `recharge_account_with_key`：校验已认证 `RegisteredUser` 归属后，按 `hash_license_key` 查找卡密并调用 `redeem_license_key_atomic` 原子叠加续期或新建权益，追加 `key.recharged` 审计日志。

### 4.3 多因子 HWID 绑定/换绑、并发控制、心跳与离线租约服务（`session.rs`）

1. **统一设备匹配与会话签发管线（供单卡密与账号登录共用）**：
   - 检查 `Subject`、`Ip` 与每一项 `HwidFactors` 摘要黑名单；
   - 校验 `Entitlement` 状态为 `Active`，且若存在 `expires_at_ms` 须 `> now_ms`，若是 `UsageCount` 须 `remaining_uses > 0`；
   - 查询 `list_active_devices` 并逐个调用 `lizen_proto::match_hwid(&device.factor_hashes, &input.hwid_factors, effective_hwid_mode, &HwidWeights::default())`：
     - **命中已有设备**：更新 `last_seen_at_ms` / `last_ip`；若为容错模式且存在变更/缺失因子（`!res.changed_factors.is_empty() || !res.missing_factors.is_empty()`），追加 `hwid.fuzzy_drift` 审计日志；
     - **未命中已有设备**：
       - 若 `active_devices.len() < entitlement.max_devices`：直接创建新 `DeviceBinding`；
       - 若已达 `max_devices`：
         - 若 `input.allow_rebind == false`：返回 `DeviceLimitReached`；
         - 若 `input.allow_rebind == true`：调用原子 `apply_rebind_atomic`（校验 `unbind_used_count < app.unbind_max_count`、扣减 `app.unbind_deduct_sec`、解绑最早设备、绑定新设备、踢出旧设备会话），对返回的被踢会话同步移除 `StateStore` 并广播 `SessionPushEvent::kick`，追加 `device.rebound` 审计日志。
   - **并发控制**：查询 `list_active_sessions_by_entitlement`：
     - 若 `online.len() >= entitlement.max_concurrent`：
       - `ConcurrencyPolicy::RejectNew` → 返回 `ConcurrencyLimitReached`；
       - `ConcurrencyPolicy::EvictOldest` → 依次将最早超额会话标记 `Kicked`、移出 `StateStore`、广播 `SessionPushEvent::kick`、追加 `session.evicted` 审计日志。
   - **签发会话与可选离线宽限租约**：
     - 生成 32-byte CSPRNG `session_token`（Base64URL 无填充），入库仅存 `lizen_proto::hash_token(&token)`；
     - 写入 `StateStore::upsert_online_session`（TTL 设为 `max(heartbeat_interval_sec * 3, 90)` 秒）；
     - 若 `app.offline_lease_max_sec > 0` 且请求携带 `request_offline_lease`，签发短期宽限离线租约（上限不超过 `min(entitlement_remaining, app.offline_lease_max_sec)`）。

2. **心跳轮换与令牌克隆自毁（`heartbeat(HeartbeatInput) -> HeartbeatOutput`）**：
   - 校验 IP 黑名单；读取 `ActiveSession` 与对应 `Entitlement` / `Subject`；
   - 校验 Subject 仍 `Active`、Entitlement 仍 `Active` 且未过期；
   - 生成新的 32-byte CSPRNG `new_session_token`，调用 `SessionRepo::rotate_session_token`：
     - **安全核心（防令牌复制多开）**：如果返回 `SessionRotationConflict`，且数据库查得该会话当时仍处于 `Online` 状态（说明有人拿旧令牌或错序号重复心跳），**立即将该会话标记 `Kicked`、移出 `StateStore`、广播 `SessionPushEvent::kick`、写入 `session.token_clone_detected` 严重审计日志**，再返回 `SessionRotationConflict`！
   - 刷新 `StateStore` 在线快照；
   - 计算指令列表 `Vec<HeartbeatCommand>`：
     - 若 `app.min_supported_version` 与 `client_version` 满足 `client < min`（提供简单稳健的语义化版本比较器 `compare_semver`，兼容 `v1.2.3` / `1.2`），加入 `HeartbeatCommand::UpdateRequired`；
     - 若 `app.announcement_md` 非空，加入 `HeartbeatCommand::Announcement`；
     - 正常则包含 `HeartbeatCommand::Ok`。
   - 返回新令牌、新 `rotation_seq`、`commands`、版本/公告信息。

3. **消费次数（`consume_usage`）、主动登出（`logout_session`）与管理员踢人（`kick_session`）**：
   - `consume_usage`：校验活跃会话后调用 `LicensingRepo::consume_entitlement_usage` 原子扣次并写审计。
   - `kick_session`：将目标会话置为 `Kicked`、移除 `StateStore` 快照、广播 `SessionPushEvent::kick`、追加 `session.kicked` 审计日志。

4. **离线租约签发（`issue_offline_lease`）**：
   - 校验应用存在、归属 `workspace_id`、`offline_lease_max_sec > 0`（管理端签发纯离线 `.lic` 时若指定有效期须校验 `<= offline_lease_max_sec`，永久租约需显式标记 `allow_perpetual` 且 `entitlement.kind == Permanent`）；
   - 通过 `ApplicationRepo::load_app_keypairs` 加载应用 Ed25519 私钥，构造 `OfflineLeasePayload` 并调用 `lizen_proto::issue_offline_lease` 签名；
   - 写入 `lease.issued` 审计日志并返回 `LIZEN-LEASE-V1.<payload>.<sig>`。

### 4.4 Wire Protocol v1 统一加密 RPC 调度器（`wire_gateway.rs`）

为 `T05` (`lizen-server`) 提供零 HTTP 耦合的纯协议调度入口：
- `pub struct WireGateway { ... }`
- `async fn handle_request_envelope(&self, envelope: &RequestEnvelope, client_ip: &str, now_secs: i64) -> DomainResult<ResponseEnvelope>`：
  1. 速率限制：`StateStore::check_rate_limit(&format!("wire:{}:{}", envelope.app_id, client_ip), ...)`；
  2. 解析应用与密钥对：`find_application_by_id(envelope.app_id)` + `load_app_keypairs(envelope.app_id)`；
  3. 校验时间戳偏移 `lizen_proto::validate_timestamp(envelope.ts, now_secs, MAX_CLOCK_SKEW_SECS)`：
     - 若触发 `ClockSkew`，解析信封中的 `c_pub` 与 `nonce`，通过 `lizen_proto::seal_response_parts` 返回**带 Ed25519 签名的 `RpcResponse::error("CLOCK_SKEW", ..., now_secs)`**，供客户端安全校时；
  4. 原子防重放：`StateStore::check_and_record_nonce(envelope.app_id, &client_nonce, Duration::from_secs(180))`：
     - 若返回 `false`，追加 `proto.replay_blocked` 审计日志，通过 `seal_response_parts` 返回**带签名的 `REPLAY_DETECTED` 错误信封**；
  5. 调用 `lizen_proto::open_request` 解密 `RpcRequest<serde_json::Value>`，按 `op` 路由分发：
     - `"activate_key"` → `activate_with_license_key`
     - `"register"` → `register_account`
     - `"login"` → `login_with_account`
     - `"recharge_key"` → `recharge_account_with_key`
     - `"heartbeat"` → `heartbeat`
     - `"consume_usage"` → `consume_usage`
     - `"logout"` → `logout_session`
  6. 将成功或业务错误统一包装为 `RpcResponse`（携带稳定机器错误码如 `OK`、`INVALID_CREDENTIALS`、`KEY_ALREADY_REDEEMED`、`DEVICE_LIMIT_REACHED`、`CONCURRENCY_LIMIT_REACHED`、`TOKEN_ROTATION_CONFLICT`、`BLACKLISTED`、`RATE_LIMITED` 等），通过 `lizen_proto::seal_json_response` 生成前向保密 + Ed25519 签名响应信封。

---

## 5. 必须通过的测试清单

### 5.1 `crates/lizen-domain` 单元测试
- Argon2id 哈希/校验往返与错误密码拒绝；
- RFC 6238 TOTP 生成、`otpauth://` URI 格式、`±1` 时间步容错与非法 6 位码拒绝；
- 卡密生成器格式/字符集（无 `0/O/1/I`）/高熵唯一性验证；
- Semver 比较器（`2.4.1 > 2.4.0`、`v1.9.0 < 1.10.0`、`2.0 == 2.0.0`）。

### 5.2 端到端集成测试（`crates/lizen-storage/tests/t04_domain_services.rs`，基于真实 SQLite `SeaOrmStore` + `InMemoryStateStore`）
1. **`test_wire_v1_end_to_end_key_activation_and_relogin`**：
   - 批量铸造卡密 → 客户端用 `lizen_proto::seal_json_request` 加密 `activate_key` → `WireGateway::handle_request_envelope` 处理 → 客户端 `open_json_response` 验签解密拿到 `session_token` 与 `entitlement`；
   - 同一单卡密在 3/4 容错 HWID 变化下再次登录成功，验证审计日志记录 `hwid.fuzzy_drift`。
2. **`test_hwid_device_limit_and_atomic_rebind_deduction`**：
   - 新设备超 `max_devices` 在 `allow_rebind=false` 时返回 `DEVICE_LIMIT_REACHED`；
   - `allow_rebind=true` 时成功换绑：旧设备变 `Unbound`、旧会话被踢并广播 `Kick`、`unbind_used_count` 加 1、时长权益准确扣除 `unbind_deduct_sec`；超过 `unbind_max_count` 后被拒。
3. **`test_concurrency_reject_new_and_evict_oldest_broadcast`**：
   - 验证 `RejectNew` 拦截第 2 台并发会话；
   - 切换为 `EvictOldest` 后，新会话挤掉最早会话，且订阅了 `StateStore::subscribe_session_commands` 的接收端毫秒级收到针对旧会话的 `Kick` 推送。
4. **`test_account_register_login_recharge_and_auth_mode_guards`**：
   - 校验 `LicenseKey` 模式下拒绝账号注册/登录；切换为 `Hybrid` 后完成注册、登录、卡密充值叠加、错误密码拒绝、封禁主体拒绝。
5. **`test_heartbeat_rotation_version_update_and_token_clone_autokill`**：
   - 正常心跳轮换 `seq 0 → 1 → 2`，并验证 `client_version < min_supported_version` 返回 `HeartbeatCommand::UpdateRequired` 且带公告时返回 `Announcement`；
   - 重放旧令牌 `token_0` → 断言会话立刻被自动踢下线（DB `kicked` + 广播 `Kick` + 审计 `session.token_clone_detected`）。
6. **`test_wire_gateway_replay_and_clock_skew_signed_responses`**：
   - 同一 `RequestEnvelope` 提交两次，第二次收到合法 Ed25519 签名的 `REPLAY_DETECTED` 且审计写入 `proto.replay_blocked`；
   - 偏移 120 秒的请求收到合法签名的 `CLOCK_SKEW` 响应且包含权威 `server_ts`。
7. **`test_mandatory_admin_2fa_enrollment_and_totp_anti_replay`**：
   - `bootstrap_admin` 创建超级管理员 → 首次登录返回 `RequiresTwoFactorEnrollment`（未绑定前拒绝直接通关）→ 用合法 TOTP 码完成绑定 → 再次登录进入 `RequiresTwoFactorVerification` → 同一 6 位 TOTP 码第一次通过，30 秒内立即重放第二次被拒绝！
8. **`test_offline_lease_issuance_and_local_proto_verify`**：
   - 通过服务签发离线租约，客户端零联网调用 `lizen_proto::verify_offline_lease` 验签与 HWID 校验全部通过。
9. **`test_blacklist_enforcement_and_atomic_usage_consumption`**：
   - IP 与硬件因子黑名单拦截激活/心跳；次数卡并发扣减严格不超扣（例如 10 次额度被 20 并发各扣 1 次，严格 10 次成功、10 次 `InsufficientUsageQuota`，剩余 0）。

---

## 6. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo test --workspace
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 fmt --all -- --check
cargo tree -p lizen-proto -e normal
```

完成后将变更清单、核心安全设计说明（强制 2FA、令牌克隆自毁、原子换绑扣时、防枚举）与上述命令的完整输出写入 `docs/tasks/T04-report.md`，提交至分支 `feat/t04-domain` 后汇报完成。
