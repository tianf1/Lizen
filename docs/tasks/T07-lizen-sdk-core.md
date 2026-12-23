# Task T07：`lizen-sdk-core` 跨平台客户端核心与标准 C ABI

- **目标分支**：`feat/t07-sdk-core`（基于已合并 T05 的 `main` 切出）
- **前置依赖**：`T02`（`lizen-proto`）、`T05`（`lizen-server` Wire v1 `/v1/rpc` 与 `/v1/ws`，均已合入 `main`）
- **下游衔接**：本任务完成后，**T08** 将基于本任务产出的 `liblizen_sdk_core`（`staticlib` / `cdylib`）与 C 头文件 `include/lizen_core.h` 编写 C/C++、C#/.NET、Python、易语言四大薄封装 SDK。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/protocol.md`
  - `docs/client-hardening.md`
  - `SECURITY.md`
  - `crates/lizen-proto/src/lib.rs`
  - `crates/lizen-server/src/wire.rs`

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `Cargo.toml`（仅允许在 `[workspace.dependencies]` 增加 `lizen-sdk-core` 必需的轻量客户端依赖，如 `ureq` 或纯同步 `rustls` 客户端依赖、`rustls`、`rustls-webpki`、`webpki-roots`、`tungstenite`、`x509-parser` 或轻量 ASN.1 SPKI 提取；**严禁向 `lizen-proto` 或 `lizen-domain` 引入任何依赖**）
- `Cargo.lock`
- `crates/lizen-sdk-core/**`（包含 `include/lizen_core.h` 与集成测试）
- `docs/tasks/T07-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端文件！）**
- **`crates/lizen-proto/**`（维持零改动、零 IO、零 async 运行时）**
- `crates/lizen-domain/**`、`crates/lizen-storage/**`、`crates/lizen-server/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`
- `docs/protocol.md`、`docs/architecture.md`、`docs/client-hardening.md`、`SECURITY.md`、`AGENTS.md`、`clippy.toml`

---

## 2. 本机工具链与核心架构红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

- **零 `tokio` 异步运行时污染（关键红线）**：
  - `crates/lizen-sdk-core` 的 `[dependencies]` **严禁依赖 `tokio`**（仅 `[dev-dependencies]` 可引入 `tokio` / `lizen-server` / `lizen-storage` 跑真实 E2E 测试）！
  - 所有 HTTP/HTTPS 与 WebSocket 通信采用**纯同步阻塞实现**（配合轻量 `std::thread` 承接可选后台 WebSocket 推送循环），避免把百万行异步运行时拖进 C/C++/易语言 DLL 并彻底杜绝 Windows `DllMain` 卸载死锁。
- **纯 Rust TLS（零 OpenSSL）**：
  - HTTPS/WSS 必须使用 `rustls`（`ring` 后端与 `webpki-roots`），严禁引入 `openssl` / `native-tls`。
- **最小化 `unsafe` 隔离**：
  - `crates/lizen-sdk-core/src/` 中除 `ffi.rs` 外保持 `#![forbid(unsafe_code)]`；
  - 仅 `src/ffi.rs` 允许 `#![allow(unsafe_code)]` 处理 C 指针解引用与释放，且**每一处 `unsafe` 块必须写明 `// SAFETY:` 注释**；
  - 所有 `extern "C"` 导出函数必须包裹 `std::panic::catch_unwind`，严禁任何 panic 跨越 FFI 边界触发 UB！
- 生产代码零 `unwrap()` / `expect()` / `panic!()`。
- 必须全部零错误、零警告通过：
  - `cargo test --workspace`
  - `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.90.0 fmt --all -- --check`
  - `cargo tree -p lizen-proto -e normal`（零 IO / 零 async）
  - `cargo tree -p lizen-sdk-core -e normal`（**严格零 `tokio`、`sea-orm`、`sqlx`、`axum`、`openssl`**）

---

## 3. 核心模块规格（`crates/lizen-sdk-core/src/`）

### 3.1 客户端配置与安全内存状态（`config.rs`、`client.rs`）
- `SdkConfig`（支持 JSON 反序列化，供 Rust 与 C ABI 共用）：
  - `base_url: String`（`http://` 或 `https://`，去尾斜杠）
  - `app_id: Uuid`
  - `sign_pub_key: String`（Base64URL Ed25519 公钥，启动即解析校验）
  - `kex_pub_key: String`（Base64URL X25519 公钥，启动即解析校验）
  - `client_version: String`（默认 `lizen-sdk-core/0.1.0`）
  - `spki_pins: Vec<String>`（可选，支持主/备双 Pin，格式 `sha256/<base64>` 或 64 位小写 hex SHA-256；非空时对 HTTPS/WSS 强制启用 SPKI 证书锁定）
  - `timeout_ms: u64`（默认 `15_000`）
  - `device_label: Option<String>`
  - `custom_hwid_factors: BTreeMap<String, String>`（可选作者自定义业务硬件/环境因子）
- `LizenClient` 内部线程安全（`Mutex` 保护会话状态，支持多线程并发读取与状态更新）：
  - 持有当前活跃会话 `session_id: Option<Uuid>`、`session_token: Zeroizing<String>`、`rotation_seq: i32`、`clock_offset_secs: AtomicI64`、`last_entitlement: Option<Value>`、`offline_lease: Option<String>`。
  - `Drop` 时停止后台 WebSocket 线程并自动 `zeroize` 会话令牌等敏感内存。

### 3.2 TLS SPKI 证书锁定传输层（`transport.rs`）
- 封装同步 HTTP `POST {base_url}/v1/rpc` 与同步 WebSocket `ws(s)://{host}/v1/ws?ticket=...`。
- **真实 TLS SPKI Pinning（符合 `docs/protocol.md` §2）**：
  - 当 `spki_pins` 非空时，构造自定义 `rustls::client::danger::ServerCertVerifier`：
    1. 先委托标准 `WebPkiServerVerifier` 执行完整 CA 链与主机名校验（绝不跳过常规 TLS 校验！）；
    2. 再从服务端证书链（叶子证书或链中任一证书）提取 DER 编码的 `SubjectPublicKeyInfo`（SPKI），计算 `SHA-256(spki_der)`；
    3. 使用 `lizen_proto::ct_eq_bytes` 与 `spki_pins` 中任一主/备 Pin 比对；全部不匹配时返回专用错误 `SdkError::TlsPinMismatch` 并中止连接。
  - 提供独立单元测试覆盖：**匹配主 Pin 通过、匹配备 Pin 通过、错误 Pin 拒绝返回 `TlsPinMismatch`**（可用自签名/测试证书 DER 验证 SPKI 提取与校验逻辑，无需访问外网）。

### 3.3 跨平台多因子 HWID 采集器（`hwid.rs`）
严格对齐 `docs/protocol.md` §5：
- 采集多维稳定硬件因子，全部先在本地做标准化与 `lizen_proto::build_hwid_factors(app_id, ...)` 加盐 HMAC-SHA256 哈希，**绝不向上游或日志暴露原始硬件序列号**，原始临时字符串用完即清理：
  - **macOS**：读取 `IOPlatformUUID`（`board_uuid`）、`IOPlatformSerialNumber`（`os_machine_id`）、CPU 品牌/型号签名（`cpu_sig`，`sysctl`）、系统卷/启动盘标识（`disk_serial`，排除可移动 USB）。
  - **Linux**：读取 `/sys/class/dmi/id/product_uuid`（`board_uuid`）、`/etc/machine-id` 或 `/var/lib/dbus/machine-id`（`os_machine_id`）、`/proc/cpuinfo` 摘要（`cpu_sig`）、根块设备序列号/UUID（`disk_serial`）。
  - **Windows**：读取注册表 `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`（`os_machine_id`）、SMBIOS/WMI 主板 UUID（`board_uuid`）、处理器标识（`cpu_sig`）、系统盘非 USB 序列号（`disk_serial`）。
  - 合并作者注入的 `custom_hwid_factors`（前缀 `custom:` 或原名，避免覆盖系统核心因子）。
  - 容错原则：单个探针因沙箱权限失败时静默降级跳过，不 panic；只要至少采集到 1 项有效因子即可正常生成非空 `HwidFactors`（全空时兜底结合主机名+架构+OS 特征生成 `fallback_host` 因子，确保 CI 容器与无特权沙箱也能稳定工作，同时明确标记其来源）。
  - 支持测试钩子 `with_hwid_factors(HwidFactors)` 以便确定性集成测试模拟设备变更与换绑。

### 3.4 协议 RPC、时钟自动纠偏与离线租约校验（`client.rs`）
实现与 T05 `lizen-server` 100% 互通的全部客户端方法：
1. **统一加密 RPC 通道（含安全 `CLOCK_SKEW` 自动纠偏）**：
   - 使用 `lizen_proto::seal_json_request` 加密请求，时间戳取 `local_unix_secs + clock_offset_secs`；
   - 发送 `POST /v1/rpc`，收到 `ResponseEnvelope` 后严格按 `lizen_proto::ClientRequestSession::open_json_response` 先验 `nonce` + `Ed25519 verify_strict` 签名再解密；
   - **安全校时**：若收到**验签通过**的 `code == "CLOCK_SKEW"` 且携带 `server_ts`，立即更新 `clock_offset_secs = server_ts - local_unix_secs`，并**自动透明重试 1 次**（最多重试 1 次防死循环）；未验签通过的响应绝不采信其时间戳！
2. **业务方法**：
   - `activate_key(license_key, allow_rebind, request_offline_lease)` → 激活/单卡密重登，自动保存 `session_id`、`session_token`、`rotation_seq = 0`、`offline_lease`；
   - `register_account(username, email, password)`；
   - `login_account(username, password, plan_code, allow_rebind, request_offline_lease)` → 登录并保存会话；
   - `recharge_key(subject_id_opt, license_key, password_opt)` → 若已有活跃会话自动附带 `(session_id, session_token)`，否则使用 `(subject_id, password)`；
   - `heartbeat()` → 使用当前 `(session_id, session_token, rotation_seq)` 发送心跳；成功后原子更新内部 `session_token` 与 `rotation_seq`；若返回 `TOKEN_ROTATION_CONFLICT` 或指令含 `Kick`，立即清零并清空本地活跃会话；
   - `consume_usage(amount, request_id_opt)` → 附带当前会话令牌消费次数；
   - `logout()` → 调用远端登出并立即清零本地会话状态；
   - `verify_offline_lease(lease_str, high_water_ts, max_rollback_jitter_secs)` → 零联网调用 `lizen_proto::verify_offline_lease`（自动传入本机采集的 `HwidFactors` 与 `app_sign_pub`），返回已验签的租约载荷与 HWID 匹配详情；
   - `ws_connect(callback)` / `ws_disconnect()`：
     - 先通过加密 `/v1/rpc` 调用 `op = "ws_ticket"` 获取 15 秒一次性票据；
     - 在独立后台 `std::thread` 中通过 `tungstenite`（同步 + 支持 `rustls` 与 SPKI Pinning）连接 `GET /v1/ws?ticket=...`；
     - 收到下行推送帧 `{ v, type: "push", app_id, session_id, command, ts, payload, sig }` 时，**必须先按 `docs/tasks/T05-report.md` §3.6 规则构造转录本并用内置 `app_sign_pub.verify_strict` 验签**（验签失败立即丢弃帧且绝不触发业务回调！）；
     - 验签通过后若 `command == "kick"`，立即清零本地活跃会话并回调通知宿主程序，随后退出连接线程。

### 3.5 标准 C ABI 与头文件（`src/ffi.rs` + `include/lizen_core.h`）
为 T08 的 C/C++、C#/.NET、Python、易语言提供稳定、零结构体对齐陷阱的 C ABI：
- 统一错误码 `#[repr(i32)] pub enum LizenStatus`：
  - `LIZEN_OK = 0`
  - `LIZEN_ERR_INVALID_ARG = -1`
  - `LIZEN_ERR_NETWORK = -2`
  - `LIZEN_ERR_TLS_PIN_MISMATCH = -3`
  - `LIZEN_ERR_CRYPTO_VERIFY = -4`
  - `LIZEN_ERR_SERVER = -5`
  - `LIZEN_ERR_SESSION_KICKED = -6`
  - `LIZEN_ERR_LEASE_INVALID = -7`
  - `LIZEN_ERR_LEASE_EXPIRED = -8`
  - `LIZEN_ERR_HWID_MISMATCH = -9`
  - `LIZEN_ERR_CLOCK_ROLLBACK = -10`
  - `LIZEN_ERR_NO_SESSION = -11`
  - `LIZEN_ERR_INTERNAL_PANIC = -99`
- 导出函数（全部 `#[no_mangle] pub extern "C"` + `catch_unwind` + 空指针防护）：
  - `uint8_t lizen_protocol_version(void);`
  - `const char* lizen_sdk_version(void);`（静态 NUL 结尾字符串，不可释放）
  - `void lizen_string_free(char* ptr);`（安全忽略 `NULL`）
  - `int32_t lizen_client_create(const char* config_json, LizenClient** out_client, char** out_err_json);`
  - `void lizen_client_free(LizenClient* client);`（安全忽略 `NULL`）
  - `int32_t lizen_collect_hwid_json(const LizenClient* client, char** out_json, char** out_err_json);`
  - `int32_t lizen_activate_key(LizenClient* client, const char* license_key, bool allow_rebind, bool request_offline_lease, char** out_json, char** out_err_json);`
  - `int32_t lizen_register_account(LizenClient* client, const char* username, const char* email_nullable, const char* password, char** out_json, char** out_err_json);`
  - `int32_t lizen_login_account(LizenClient* client, const char* username, const char* password, const char* plan_code_nullable, bool allow_rebind, bool request_offline_lease, char** out_json, char** out_err_json);`
  - `int32_t lizen_recharge_key(LizenClient* client, const char* subject_id_nullable, const char* license_key, const char* password_nullable, char** out_json, char** out_err_json);`
  - `int32_t lizen_heartbeat(LizenClient* client, char** out_json, char** out_err_json);`
  - `int32_t lizen_consume_usage(LizenClient* client, int64_t amount, const char* request_id_nullable, char** out_json, char** out_err_json);`
  - `int32_t lizen_logout(LizenClient* client, char** out_json, char** out_err_json);`
  - `int32_t lizen_verify_offline_lease(const LizenClient* client, const char* lease_str, int64_t high_water_ts, int64_t max_rollback_jitter_secs, char** out_json, char** out_err_json);`
  - `typedef void (*LizenPushCallback)(const char* event_json, void* user_data);`
  - `int32_t lizen_ws_connect(LizenClient* client, LizenPushCallback callback, void* user_data, char** out_err_json);`
  - `int32_t lizen_ws_disconnect(LizenClient* client);`
- 在 `crates/lizen-sdk-core/include/lizen_core.h` 提供完整、标准 C99/C11 兼容（含 `#ifdef __cplusplus extern "C"` 保护）的头文件，与 `src/ffi.rs` 每个导出符号 100% 精确一致。

---

## 4. 必须通过的测试清单

### 4.1 单元测试（`crates/lizen-sdk-core/src/`）
1. **HWID 采集与脱敏**：验证当前宿主机采集返回非空 `HwidFactors`、每个摘要均为合法 Base64URL 32-byte HMAC 且不包含原始输入明文、`custom_hwid_factors` 正常合入；
2. **TLS SPKI Pinning**：验证 SPKI DER 提取与主 Pin 匹配、备 Pin 匹配、不匹配返回 `TlsPinMismatch`、非法 Pin 格式拒绝；
3. **WS 推送帧 Ed25519 验签**：合法签名通过，篡改 `command`/`ts`/`payload` 或错误公钥严格拒绝；
4. **FFI 边界安全**：空指针参数、`NULL` 释放、非法 UTF-8 / 非法 JSON 均返回明确错误码与错误 JSON，绝不 panic 或崩进程。

### 4.2 真实服务端端到端集成测试（`crates/lizen-sdk-core/tests/t07_sdk_e2e.rs`）
启动真实 `lizen-server` TCP 实例（SQLite 临时库 + `InMemoryStateStore`），分别通过 Rust API 与 **直接调用 `extern "C"` C ABI** 跑通：
1. **`test_sdk_activate_heartbeat_consume_logout_e2e`**：`activate_key` → 连续两次 `heartbeat`（验证内部令牌与 `rotation_seq` 自动滚动）→ `consume_usage` → `logout`；
2. **`test_sdk_auto_clock_skew_recovery`**：给客户端注入 `-180` 秒初始时钟偏移，发起 `activate_key`，断言 SDK 自动解析带签名的 `CLOCK_SKEW` 校准时钟并透明重试成功；
3. **`test_sdk_account_register_recharge_and_login_e2e`**：`Hybrid` 模式下完整走通注册 → 密码充值 → 登录 → 会话充值 → 登出；
4. **`test_sdk_websocket_signed_kick_callback_e2e`**：`ws_connect` 建连后，服务端管理员调用 `POST /api/v1/admin/apps/{app_id}/sessions/{session_id}/kick`，断言 C 回调在 **500ms 内**收到验签通过的 `kick` JSON 事件且本地会话自动清空；
5. **`test_sdk_offline_lease_verify_and_rollback_detection`**：服务端签发离线租约 → SDK 零联网验签通过 → 模拟系统时钟回拨超出 `max_rollback_jitter_secs` 返回 `LIZEN_ERR_CLOCK_ROLLBACK` → 更换设备 HWID 返回 `LIZEN_ERR_HWID_MISMATCH`；
6. **`test_sdk_c_abi_full_lifecycle_and_header_compile`**：通过 `extern "C"` 函数完成 `lizen_client_create` → `lizen_collect_hwid_json` → `lizen_activate_key` → `lizen_heartbeat` → `lizen_logout` → `lizen_client_free` 全流程，并验证 `include/lizen_core.h` 可被本机 C 编译器（`cc -fsyntax-only -std=c11 -Wall -Wextra -Werror`）零警告解析！

---

## 5. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo test --workspace
cargo +1.90.0 clippy --workspace --all-targets -- -D warnings
cargo +1.90.0 fmt --all -- --check
cargo tree -p lizen-proto -e normal
cargo tree -p lizen-sdk-core -e normal
cc -fsyntax-only -std=c11 -Wall -Wextra -Werror crates/lizen-sdk-core/include/lizen_core.h
```

完成后将变更清单、C ABI 导出清单、零-tokio 依赖体积说明、跨平台 HWID 与 SPKI Pinning 设计说明以及上述命令完整输出写入 `docs/tasks/T07-report.md`，提交至分支 `feat/t07-sdk-core` 后汇报完成。
