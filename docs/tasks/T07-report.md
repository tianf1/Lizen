# T07 交付报告：`lizen-sdk-core` 跨平台客户端核心与标准 C ABI

- 分支：`feat/t07-sdk-core`（从 `main` 的 `6977d8c` 切出）
- 状态：实现、单元测试、真实 `lizen-server` 端到端测试与全部验收命令已完成
- 修改范围：仅 `Cargo.toml`、`Cargo.lock`、`crates/lizen-sdk-core/**`、`docs/tasks/T07-report.md`

## 1. 变更清单

| 路径 | 类型 | 说明 |
|---|---|---|
| `Cargo.toml` | 修改 | `[workspace.dependencies]` 新增纯同步客户端所需 `rustls`（ring/std/tls12）、`webpki-roots`、`tungstenite`（仅 handshake）、`url`；未改动任何既有 crate 依赖 |
| `Cargo.lock` | 修改 | 仅更新 `lizen-sdk-core` 的依赖集合，无新增外部版本解析 |
| `crates/lizen-sdk-core/Cargo.toml` | 修改 | normal 依赖仅同步客户端与协议 crate；`tokio`、`lizen-server`、`lizen-storage`、`reqwest`、`axum`、`lizen-domain` 全部限定在 `[dev-dependencies]` 供真实 E2E |
| `crates/lizen-sdk-core/src/lib.rs` | 修改 | 模块装配、公共 Rust API 导出；crate 级 `deny(unsafe_code)` |
| `crates/lizen-sdk-core/src/error.rs` | 新增 | `SdkError` 统一错误分类、稳定错误码、协议/租约错误映射 |
| `crates/lizen-sdk-core/src/config.rs` | 新增 | `SdkConfig` JSON 反序列化/校验/URL 归一化、Base64/Base64URL/hex SPKI Pin 解析 |
| `crates/lizen-sdk-core/src/transport.rs` | 新增 | 同步 HTTP/HTTPS、WebSocket/WSS、完整 WebPKI 验证后 SPKI Pin 检查、DER SPKI 提取、HTTP 解析 |
| `crates/lizen-sdk-core/src/hwid.rs` | 新增 | macOS/Linux/Windows 多因子原始探针、零化临时字符串、HMAC 摘要、自定义因子与 `fallback_host` |
| `crates/lizen-sdk-core/src/push.rs` | 新增 | WS push 帧解析与 Ed25519 `verify_strict` 转录本验签 |
| `crates/lizen-sdk-core/src/client.rs` | 新增 | `LizenClient` 线程安全会话、加密 RPC、时钟纠偏、心跳轮换、离线租约、WS 后台线程、零化与 Drop |
| `crates/lizen-sdk-core/src/ffi.rs` | 新增 | 16 个 `extern "C"` 导出、状态码、空指针/UTF-8/JSON 防护、每处 `unsafe` 的 `SAFETY` 注释、全量 `catch_unwind` |
| `crates/lizen-sdk-core/include/lizen_core.h` | 新增 | C99/C11 兼容 opaque handle、状态码、回调与全部函数声明，含 C++ `extern "C"` 保护 |
| `crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` | 新增 | 8 组真实 TCP `lizen-server` + SQLite + `InMemoryStateStore` E2E，覆盖 Rust API、直接 C ABI、并发 WebSocket 生命周期与外部 `ws_disconnect` 等待回调完成回归 |
| `docs/tasks/T07-report.md` | 新增 | 本交付报告与完整验收输出 |

未修改 `web/**`、`crates/lizen-proto/**`、`crates/lizen-domain/**`、`crates/lizen-storage/**`、`crates/lizen-server/**`、`crates/lizen-cloudfn/**`、`crates/lizen-payments/**`、协议/架构/硬化文档、`SECURITY.md`、`AGENTS.md` 或 `clippy.toml`。

## 2. 实现要点

### 2.1 零 Tokio 的同步客户端与依赖边界

- 生产代码不使用 `tokio`、`futures` 或任何 async runtime；`cargo tree -p lizen-sdk-core -e normal` 不含 `tokio`、`hyper`、`sea-orm`、`sqlx`、`axum`、`openssl`。
- HTTP/HTTPS 使用 `std::net::TcpStream` + `rustls`（`ring` 后端 + `webpki-roots`）同步阻塞实现；客户端自行构造 HTTP/1.1 请求，并支持 `Content-Length` 与 `chunked` 响应解析。
- WebSocket 使用 `tungstenite` 同步 `Read + Write` 接口承载在自定义 `TransportStream` 上；TLS 由同一 `rustls` 配置完成，后台读取线程仅依赖 `std::thread`。
- `tokio`、`lizen-server`、`lizen-storage`、`reqwest`、`axum`、`lizen-domain` 仅存在于 `[dev-dependencies]`，不进入 `staticlib`/`cdylib` 生产依赖图。
- 选择不引入 `ureq`/`reqwest` 同步客户端，避免额外异步运行时或 HTTP 依赖进入 normal 图。直接 normal 依赖为 `lizen-proto`、`rustls`、`serde`、`serde_json`、`sha2`、`thiserror`、`tungstenite`、`url`、`uuid`、`webpki-roots`、`zeroize`。
- HTTP RPC 使用整体 `timeout_ms` deadline 动态约束每次写/读；DNS 解析放入受 `timeout_ms` 有界等待的专用线程，IP 字面量直接构造地址，避免解析器卡死拖住 RPC 或 WS 超时回收。
- RPC 与 WebSocket URL 共用 `join_endpoint_path` 路径拼接 helper：`base_url` 的路径前缀（例如 `/license`）同时保留为 `/license/v1/rpc` 与 `/license/v1/ws`；WebSocket 票据通过 `Url::query_pairs_mut().append_pair("ticket", ticket)` 标准 query 编码。

### 2.2 TLS（SPKI Pinning）

- `spki_pins` 非空时，为每次 TLS 连接构建独立的 `PinnedServerVerifier` 与不匹配标志，避免并发请求之间误判错误类型。
- 校验顺序严格执行：
  1. 委托 `WebPkiServerVerifier` 完成标准 CA 链、有效期与主机名校验；任何标准校验失败直接中止，不进入 Pin 判断。
  2. 从服务端发送的叶子证书及中间证书提取 DER 编码 `SubjectPublicKeyInfo`（轻量 ASN.1/DER 解析，不依赖 OpenSSL）。
  3. 计算 `SHA-256(SPKI DER)`，以 `lizen_proto::ct_eq_bytes` 与主/备 Pin 任一匹配。
  4. 全部不匹配时记录 Pin 不匹配状态并返回独占错误 `SdkError::TlsPinMismatch`；传输层统一映射为 `LIZEN_ERR_TLS_PIN_MISMATCH (-3)`。
- Pin 支持 `sha256/<base64>`（兼容标准 Base64 与无填充 Base64URL）和 64 位小写 hex；非法格式、错误长度、大写 hex 在配置阶段拒绝。
- 单元测试覆盖主 Pin 匹配、备 Pin 匹配、中间证书 Pin 匹配、错误 Pin 返回 `TlsPinMismatch`、非法 Pin 格式拒绝、SPKI DER 精确提取。

### 2.3 跨平台多因子 HWID

- 原始值绝不上报或写入日志；全部探针直接返回 `Option<Zeroizing<String>>`，仅用于本地 `lizen_proto::build_hwid_factors` 的加盐 HMAC-SHA256 摘要，随后清零。命令的 `stdout`/`stderr`、解析中间副本、自定义因子克隆与 `fallback_host` 主机名均纳入 `Zeroizing`，不再只清零裁剪副本。
- macOS：`ioreg -rd1 -c IOPlatformExpertDevice` 提取 `IOPlatformUUID` / `IOPlatformSerialNumber`，`sysctl` 提取 CPU 品牌，`diskutil info /` 先把输出整体小写副本也纳入 `Zeroizing`，排除 `Removable Media: yes` 与 `Internal: no` 后提取卷 UUID。
- Linux：`/sys/class/dmi/id/product_uuid`、`/etc/machine-id`（回退 `/var/lib/dbus/machine-id`）、`/proc/cpuinfo` 型号与 flags 摘要、根挂载点的非 USB block 设备 serial/wwid/dm UUID；对 `dm-*` 额外检查 `slaves` 底层设备路径是否位于 USB 总线。
- Windows：`HKLM\SOFTWARE\Microsoft\Cryptography` 的 `MachineGuid`、PowerShell/CIM SMBIOS UUID、`PROCESSOR_IDENTIFIER` + 逻辑处理器数、通过 `Win32_LogicalDiskToPartition` / `Win32_DiskDriveToDiskPartition` 关联 C: 的系统盘物理序列号并排除 `InterfaceType=USB`。
- 所有探针失败时静默跳过；至少一项有效。全部为空时使用带 OS/架构/主机名域分离特征的 `fallback_host` 因子。
- 作者自定义因子统一加 `custom:` 前缀，避免覆盖四个系统核心因子；`with_hwid_factors` 支持测试注入确定性设备指纹。

### 2.4 加密 RPC、时钟纠偏、会话与零化

- 请求载荷使用借用调用方凭据的 typed Serialize 结构，序列化到 `Zeroizing<Vec<u8>>` 后调用底层等价接口 `lizen_proto::seal_request`；响应使用 `ClientRequestSession::open_response` 得到零化明文再解析，保持 nonce → Ed25519 `verify_strict` → AEAD 的不可颠倒顺序。这样避免 `serde_json::Value`/proto helper 产生不可控的令牌、密码、卡密普通明文副本。
- 仅当验签并解密后的 `RpcResponse` 为 `code == "CLOCK_SKEW"` 且带 `server_ts` 时更新偏移量 `server_ts - local_unix_secs`，并最多自动重试 1 次；未验签响应绝不采信时间戳。
- `activate_key` / `login_account` 保存会话、令牌（`Zeroizing<String>`）、`rotation_seq`、签名权益快照与离线租约；`session_state` 互斥锁只在短快照/更新临界区持有，独立的 `session_ops` 锁串行化心跳/消费/会话充值/WS 票据的令牌使用，避免普通 RPC 网络阻塞 WS `kick` 清空。
- `heartbeat` 成功后仅在本地 `session_id` 与 `rotation_seq` 仍与请求快照一致时更新令牌；收到 `TOKEN_ROTATION_CONFLICT` 或 `commands` 含 `kick` 时只清理匹配会话并返回 `SessionKicked`，防止旧请求覆盖新会话。`logout` 先清空本地会话再发送远端登出请求，网络失败也不会残留本地令牌。
- `SdkError` 精确映射租约过期、HWID 不匹配、时钟回拨、无会话、网络、Pin 等状态；FFI 对应 `LizenStatus`。
- 会话令牌使用 `Zeroizing`，客户端 Drop 停止并 join WS 线程后释放 session；C ABI 成功 JSON 中可能包含服务器签发的明文 `session_token`，其生命周期归调用者并由头文件明确提示及时零化/释放。

### 2.5 WebSocket 推送与 C 回调

- `ws_connect` / `ws_disconnect` 由 `ws_lifecycle` 互斥锁串行化；每次 `ws_connect` 先完整停止并 join 旧运行时，再在加密 RPC 操作锁内取得 15 秒票据。TCP 连接建立后、TLS/HTTP Upgrade 之前就登记取消句柄；超时/错误路径设置停止标志、shutdown 套接字并 join 线程，不再 detach `JoinHandle`。回调执行期间在 `ws_callback_thread: Mutex<Option<thread::ThreadId>>` 中登记当前线程，并通过 RAII `WsCallbackGuard` 在正常返回或 panic 时清空为 `None`。仅当 `thread::current().id()` 等于该回调线程 ID 时，`ws_disconnect` 才只发送停止/shutdown 信号并立即返回、`ws_connect` 才返回 `InvalidArgument`；任何外部线程（包括 `Drop`/`lizen_client_free`）调用 `ws_disconnect` 必须等待 `ws_lifecycle` 锁并完整 `join` 后台线程后返回。
- 成功路径才把 `WsRuntime` 发布到 `Option`；并发 `ws_connect` 不会覆盖旧运行时，`ws_disconnect`/`Drop` 总能停止并 join 当前线程。
- 读取帧后严格解析 `{v, type, app_id, session_id, command, ts, payload, sig}`，按 T05 `docs/tasks/T05-report.md` §3.6 构造转录本并 `verify_strict`；失败帧直接丢弃。补充客户端缓解：`kick` 必须携带非空 `session_id`、推送 `ts` 必须在本地校准时钟 ±300 秒内、按 ±300 秒时间窗保留全部已接受签名做 TTL 去重（非固定条数 FIFO），且帧会话必须匹配本地活跃会话。
- 验签通过且通过新鲜度/会话/重放检查后，`command == "kick"` 先清空本地会话再序列化事件并回调宿主，随后退出线程。
- `ws_disconnect` 通过停止标志 + 克隆的 TCP shutdown 句柄唤醒阻塞读取并 join 线程；重复调用与空客户端安全。回调在后台线程执行，头文件明确 `event_json` 仅回调期有效、`user_data` 生命周期与禁止回调内同步重入 SDK 生命周期 API。
- 说明：T05 协议签名转录本本身不包含 `session_id`，T07 Allowed Paths 无法修改 `lizen-server`/`lizen-proto`；上述客户端缓解可阻止缺省会话 `kick`、陈旧/重复帧和跨会话误匹配，协议级将 `session_id` 纳入签名需后续 T05/protocol 变更。

### 2.6 测试覆盖

- **单元测试 23 项**：HWID 宿主机非空/摘要长度/自定义因子合入与不泄露明文；SPKI 主/备/链证书/错误 Pin/非法格式；WS 合法签名、篡改 command/ts/payload、错误公钥、`kick` 显式会话与时间窗新鲜度；RPC/WS 子路径与 query 编码 URL 构造；FFI 版本、空指针、NULL 释放、非法 UTF-8、非法 JSON、非法 UUID、超大输入、空输出槽、panic 注入转 `-99`、有效创建与释放；配置归一化、默认值、CRLF 头注入拒绝、HTTP+Pin 拒绝、Pin 数量上限。
- **真实服务端 E2E 8 项**：见 §4 `cargo test --workspace` 输出，全部通过：
  - `test_sdk_activate_heartbeat_consume_logout_e2e`
  - `test_sdk_auto_clock_skew_recovery`
  - `test_sdk_account_register_recharge_and_login_e2e`
  - `test_sdk_websocket_signed_kick_callback_e2e`（500ms 内 C 回调 + 验签 `kick` + 本地会话清空）
  - `test_sdk_offline_lease_verify_and_rollback_detection`（成功、回拨 `-10`、换 HWID `-9`）
  - `test_sdk_c_abi_full_lifecycle_and_header_compile`（C ABI 全流程 + C99/C11/C++11 头文件语法检查）
  - `test_sdk_websocket_concurrent_connect_lifecycle`（并发 `ws_connect` 串行化、旧连接不重复回调、disconnect 后无残留回调）
  - `test_sdk_ws_disconnect_waits_for_callback_completion_e2e`（回调进入 `Barrier` 后阻塞 300ms，主线程并发 `ws_disconnect` 必须等待回调完成并 join 后才返回）

### 2.7 C ABI 接口摘要

统一状态码：`0 OK`；`-1 INVALID_ARG`；`-2 NETWORK`；`-3 TLS_PIN_MISMATCH`；`-4 CRYPTO_VERIFY`；`-5 SERVER`；`-6 SESSION_KICKED`；`-7 LEASE_INVALID`；`-8 LEASE_EXPIRED`；`-9 HWID_MISMATCH`；`-10 CLOCK_ROLLBACK`；`-11 NO_SESSION`；`-99 INTERNAL_PANIC`。错误通过 `out_err_json` 返回 `{status, code, message}` JSON。

| 导出符号 | 说明 |
|---|---|
| `uint8_t lizen_protocol_version(void)` | 返回 Wire 协议版本 `1` |
| `const char* lizen_sdk_version(void)` | 返回静态 NUL 结尾 `lizen-sdk-core/0.1.0`，不可释放 |
| `void lizen_string_free(char* ptr)` | 释放所有 `lizen_*` 输出字符串，忽略 `NULL` |
| `int32_t lizen_client_create(const char*, LizenClient**, char**)` | JSON 配置创建不透明客户端；失败返回错误 JSON |
| `void lizen_client_free(LizenClient*)` | 销毁客户端、停止 WS、忽略 `NULL` |
| `int32_t lizen_collect_hwid_json(const LizenClient*, char**, char**)` | 输出已哈希 HWID 因子 JSON |
| `int32_t lizen_activate_key(LizenClient*, const char*, bool, bool, char**, char**)` | 卡密激活/重登，可选离线租约 |
| `int32_t lizen_register_account(LizenClient*, const char*, const char*, const char*, char**, char**)` | 账号注册（email 可空） |
| `int32_t lizen_login_account(LizenClient*, const char*, const char*, const char*, bool, bool, char**, char**)` | 账号登录，plan 可空 |
| `int32_t lizen_recharge_key(LizenClient*, const char*, const char*, const char*, char**, char**)` | 会话内或密码模式充值 |
| `int32_t lizen_heartbeat(LizenClient*, char**, char**)` | 心跳与令牌轮换 |
| `int32_t lizen_consume_usage(LizenClient*, int64_t, const char*, char**, char**)` | 扣减用量，request_id 可空 |
| `int32_t lizen_logout(LizenClient*, char**, char**)` | 远端登出并清空本地会话 |
| `int32_t lizen_verify_offline_lease(const LizenClient*, const char*, int64_t, int64_t, char**, char**)` | 零联网租约验签、HWID 与回拨检测；`high_water_ts <= 0` 表示不做高水位回拨检查，`> 0` 按该高水位检查 |
| `int32_t lizen_ws_connect(LizenClient*, LizenPushCallback, void*, char**)` | 启动 WS 并等待建连，回调接收已验签 `event_json` |
| `int32_t lizen_ws_disconnect(LizenClient*)` | 停止并 join WS 线程，可重复调用 |

- 所有导出函数整个执行体（参数/输出槽预检、业务调用、JSON 序列化、错误写入）均包裹 `catch_unwind`，包括版本查询函数；panic 返回 `-99` 与 `INTERNAL_PANIC` 错误 JSON。普通 `SdkError::Internal` 不再伪装为 panic，映射为通用稳定错误 `-5` 且 JSON `code="INTERNAL"`。
- 所有非 nullable 输入/输出空指针均返回 `-1`/错误 JSON（`out_err_json` 本身为空时至少返回 `-1`）；非法 UTF-8、非法 JSON、非法 UUID 均不崩溃；FFI 字符串输入统一限制 1 MiB，且所有 FFI 自有字符串副本（含卡密、密码）使用 `Zeroizing<String>` 并在返回前清零。
- 头文件明确 `lizen_sdk_version()` 静态不可释放、回调 `event_json` 仅回调期只读不可释放、输出字符串 exactly-once `lizen_string_free`、client exactly-once `lizen_client_free`、回调线程与 `user_data` 生命周期、禁止 C++ 异常/longjmp 与禁止回调内同步重入生命周期 API。
- 每处 `unsafe` 块（包括 FFI 单元测试）均附 `// SAFETY:` 说明；`src/` 中除 `ffi.rs` 外的所有模块均 `#![forbid(unsafe_code)]`，crate 根 `#![deny(unsafe_code)]` 且 `ffi.rs` 才有 `#![allow(unsafe_code)]`。
- 生产代码无 `unwrap()`、`expect()`、`panic!()`；单元测试内的这类断言仅位于 `#[cfg(test)]`。
- `crates/lizen-sdk-core/include/lizen_core.h` 与 `src/ffi.rs` 的 16 个导出符号精确一致，C99/C11 与 C++ 可用；头文件已注释 `high_water_ts <= 0` 禁用高水位回拨检查。

### 2.8 独立子代理审计修复记录

| 审计项 | 修复 |
|---|---|
| P1 WebSocket 并发覆盖/超时 detach/callback UAF | `ws_lifecycle` 串行化 full lifecycle；旧运行时先 stop/shutdown/join；取消句柄在握手前登记；超时/错误路径 join；新增并发 `ws_connect` E2E 回归。 |
| P1 HWID 原始字符串未清零/报告不实 | 探针与命令输出直接返回/包装 `Zeroizing`，覆盖 stdout/stderr、中间裁剪副本、自定义克隆、fallback hostname；报告同步修正。 |
| P2 `SdkConfig::from_json` 丢弃归一化 | `from_json` 返回 `validate()` 的归一化结果；Pin 数量上限移入 `validate()`；增加默认值/尾斜杠/拒绝用例测试。 |
| P2 WS 推送未校验会话/新鲜度/重放 | `kick` 强制显式 `session_id`，增加 ±300s 时间窗、按时间窗 TTL 的签名重放去重、严格会话匹配；协议级签名覆盖 `session_id` 的后续事项已在 §2.5 说明。 |
| P2 RPC 持有会话锁阻塞 kick | 拆分 `session_state` 短锁与 `session_ops` 操作锁；心跳更新校验 session/rotation 防旧响应复活。 |
| P2 凭据临时明文未零化 | typed borrowed 请求 + `Zeroizing<Vec<u8>>` 明文 + `seal_request`；响应明文 `Zeroizing` 后解析；返回 JSON 明文令牌生命周期在头文件/报告说明。 |
| P2/P3 FFI catch 范围、所有权、输入边界、状态码语义 | `guard_json`/`guard_error_only`/`guard_status`/`guard_client_create` 外层捕获完整函数体；新增 panic 注入测试、NULL 输出槽/非法 UUID/超大输入测试；`Internal` 映射 `-5`；字符串 1 MiB 上限；头文件补充完整所有权/线程契约。 |
| P3 `client_version` CRLF 头注入 / HTTP+Pin 静默降级 | `client_version` 限可见 ASCII；非空 `spki_pins` 要求 `https://`。 |
| P3 磁盘探针语义 | macOS 排除 `Internal: no`；Linux 检查 dm `slaves` 的 USB 路径；Windows 改用 C: 关联物理磁盘序列号并排除 USB。 |
| P3 测试缺口 | 单元 23、E2E 8；C99/C11/C++11 头文件编译；并发 WS、外部 disconnect 等待回调完成、panic 注入、非法参数与配置拒绝回归。 |
| 复核残留修复 | 回调内 `ws_disconnect` 的停止信号路径消除 lifecycle/join 互等；FFI 输入副本统一 `Zeroizing`；重放缓存改为时间窗 TTL；macOS 小写扫描副本零化；DNS 有界等待；HTTP 整体 deadline；报告 E2E 数量同步为 7。 |

### 2.9 总架构师独立审计 3 项修复

| 序号 | 修复 |
|---|---|
| P1 回调线程识别 | 移除全局 `in_ws_callback: AtomicBool`，改为 `ws_callback_thread: Mutex<Option<thread::ThreadId>>` + RAII `WsCallbackGuard`（panic 也清空 `None`）；`ws_connect`/`ws_disconnect` 仅按当前线程 ID 判定回调内重入；外部线程 `ws_disconnect`/`Drop`/`lizen_client_free` 必须取得 `ws_lifecycle` 并完整 `join` 后台线程后返回。新增 `test_sdk_ws_disconnect_waits_for_callback_completion_e2e`。 |
| P2 子路径与票据编码 | `join_endpoint_path` 共用路径拼接，`base_url=/license` 生成 `/license/v1/rpc` 与 `/license/v1/ws`；WebSocket 票据使用 `query_pairs_mut().append_pair("ticket", ticket)` 标准编码；新增带子路径 RPC/WS URL 单测。 |
| P3 离线租约高水位语义 | FFI `lizen_verify_offline_lease` 将 `high_water_ts > 0` 映射为 `Some(v)`、`<= 0` 映射为 `None`；`lizen_core.h` 注释明确 `<= 0` 不做高水位回拨检查。 |

## 3. 分支与文件范围确认

`git diff --name-only main` 完整清单（14 个允许路径文件）：

```
Cargo.lock
Cargo.toml
crates/lizen-sdk-core/Cargo.toml
crates/lizen-sdk-core/include/lizen_core.h
crates/lizen-sdk-core/src/client.rs
crates/lizen-sdk-core/src/config.rs
crates/lizen-sdk-core/src/error.rs
crates/lizen-sdk-core/src/ffi.rs
crates/lizen-sdk-core/src/hwid.rs
crates/lizen-sdk-core/src/lib.rs
crates/lizen-sdk-core/src/push.rs
crates/lizen-sdk-core/src/transport.rs
crates/lizen-sdk-core/tests/t07_sdk_e2e.rs
docs/tasks/T07-report.md
```

## 4. 验收命令完整输出

所有命令在总架构师审计 3 项修复完成后重新执行，退出码均为 `0`。

### 4.1 `cargo test --workspace`

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.82s
     Running unittests src/lib.rs (target/debug/build/lizen-cloudfn/7906f587c362c6b1/out/lizen_cloudfn-7906f587c362c6b1)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-domain/2d13142a1bfbf391/out/lizen_domain-2d13142a1bfbf391)

running 8 tests
test codec::tests::protocol_enum_codecs_round_trip ... ok
test services::auth::tests::totp_generates_uri_and_verifies_with_plus_minus_one_step ... ok
test services::session::tests::semver_comparator_handles_prefixes_and_missing_components ... ok
test enums::tests::round_trips_every_enum_through_its_stable_string ... ok
test tests::supports_proto_v1 ... ok
test services::licensing::tests::license_generator_format_charset_and_uniqueness ... ok
test services::auth::tests::argon2id_hash_and_verify_round_trip ... ok
test services::auth::tests::production_argon2id_params_match_protocol ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.98s

     Running unittests src/lib.rs (target/debug/build/lizen-payments/682d49e47ff0a21f/out/lizen_payments-682d49e47ff0a21f)

running 1 test
test tests::links_against_domain ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/lib.rs (target/debug/build/lizen-proto/aa820ff29ab3937f/out/lizen_proto-aa820ff29ab3937f)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/protocol_tests.rs (target/debug/build/lizen-proto/fb7d3c2f465f28fa/out/protocol_tests-fb7d3c2f465f28fa)

running 20 tests
test hwid_strict_fuzzy_and_empty_sets ... ok
test license_key_and_token_hashing_and_ct_eq ... ok
test hwid_normalization_and_hmac_digest_determinism ... ok
test hwid_custom_weights_and_mode_serde ... ok
test debug_redaction_and_zeroize_prevent_secret_leaks ... ok
test key_encoding_roundtrips_and_ring_validation ... ok
test vault_deterministic_seal_and_reencrypt ... ok
test vault_roundtrip_rotation_and_substitution_attacks ... ok
test offline_lease_issue_verify_and_perpetual_drift ... ok
test offline_lease_rejects_tampering_wrong_key_app_and_format ... ok
test wire_v1_clock_skew_boundaries_and_signed_skew_response ... ok
test offline_lease_time_rollback_and_hwid_checks ... ok
test wire_v1_full_roundtrip_and_typed_rpc_frames ... ok
test wire_v1_rejects_ciphertext_bitflip_and_header_tampering ... ok
test wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks ... ok
test wire_v1_deterministic_test_vector ... ok
test wire_v1_rejects_low_order_curve_keys ... ok
test wire_v1_rejects_nonce_mismatch_before_signature_check ... ok
test wire_v1_rejects_bad_signature_before_decryption ... ok
test wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s

     Running unittests src/lib.rs (target/debug/build/lizen-sdk-core/79ee69114160d196/out/lizen_sdk_core-79ee69114160d196)

running 23 tests
test config::tests::pin_parsing_supports_base64url_and_lowercase_hex ... ok
test config::tests::invalid_pin_formats_are_rejected ... ok
test ffi::tests::ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking ... ok
test ffi::tests::ffi_invalid_json_and_null_client_are_rejected ... ok
test ffi::tests::ffi_version_and_null_free_are_safe ... ok
test ffi::tests::ffi_guard_converts_panics_into_internal_panic_status ... ok
test config::tests::base_url_requires_http_or_https_without_query ... ok
test config::tests::from_json_returns_normalized_defaults_and_rejects_unsafe_configs ... ok
test push::tests::websocket_push_kick_requires_session_and_fresh_timestamp ... ok
test push::tests::websocket_push_tampered_command_ts_or_payload_is_rejected ... ok
test push::tests::websocket_push_valid_signature_passes ... ok
test tests::sdk_uses_proto_v1 ... ok
test transport::tests::extracts_exact_spki_der_from_certificate ... ok
test push::tests::websocket_push_wrong_public_key_is_rejected ... ok
test transport::tests::rpc_and_ws_urls_preserve_base_path_and_encode_ticket ... ok
test ffi::tests::ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs ... ok
test transport::tests::tls_spki_backup_pin_matches ... ok
test transport::tests::tls_spki_matches_intermediate_chain_certificate ... ok
test transport::tests::tls_spki_wrong_pin_returns_mismatch ... ok
test transport::tests::tls_spki_primary_pin_matches ... ok
test hwid::tests::custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext ... ok
test hwid::tests::host_collection_is_nonempty_and_digests_are_32_byte_hmacs ... ok
test ffi::tests::ffi_create_collect_hwid_and_free ... ok

test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.38s

     Running tests/t07_sdk_e2e.rs (target/debug/build/lizen-sdk-core/a58c7fdc9b6c722c/out/t07_sdk_e2e-a58c7fdc9b6c722c)

running 8 tests
test test_sdk_activate_heartbeat_consume_logout_e2e ... ok
test test_sdk_auto_clock_skew_recovery ... ok
test test_sdk_websocket_concurrent_connect_lifecycle ... ok
test test_sdk_account_register_recharge_and_login_e2e ... ok
test test_sdk_websocket_signed_kick_callback_e2e ... ok
test test_sdk_ws_disconnect_waits_for_callback_completion_e2e ... ok
test test_sdk_c_abi_full_lifecycle_and_header_compile ... ok
test test_sdk_offline_lease_verify_and_rollback_detection ... ok

test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.54s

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
test test_websocket_revalidation_closes_banned_subject_without_kick ... ok
test test_cli_init_migrate_keygen_reencrypt_and_doctor ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.13s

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
test test_entitlement_stacking_rules_and_grant_validation ... ok
test test_blacklist_and_append_only_audit_logs ... ok
test test_in_memory_state_store_concurrent_nonce_replay ... ok
test test_migrations_idempotent_and_sqlite_wal ... ok
test test_concurrent_stacking_of_distinct_keys_is_atomic ... ok
test test_sqlite_memory_mode_connects_without_wal_error ... ok
test test_session_token_rotation_and_kick ... ok
test test_license_key_concurrent_redemption_prevents_double_spend ... ok
test test_in_memory_state_store_rate_limit_and_pubsub_kick ... ok
test test_session_expiry_and_concurrent_rotation ... ok
test test_workspace_isolation_enforced ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s

     Running tests/t04_domain_services.rs (target/debug/build/lizen-storage/39a21ac4fcab7cb3/out/t04_domain_services-39a21ac4fcab7cb3)

running 11 tests
test test_heartbeat_rotation_version_update_and_token_clone_autokill ... ok
test test_concurrency_reject_new_and_evict_oldest_broadcast ... ok
test test_blacklist_enforcement_and_atomic_usage_consumption ... ok
test test_audit_hardening_admin_2fa_overwrite_and_rate_limit ... ok
test test_offline_lease_issuance_and_local_proto_verify ... ok
test test_hwid_device_limit_and_atomic_rebind_deduction ... ok
test test_wire_v1_end_to_end_key_activation_and_relogin ... ok
test test_wire_gateway_replay_and_clock_skew_signed_responses ... ok
test test_account_register_login_recharge_and_auth_mode_guards ... ok
test test_mandatory_admin_2fa_enrollment_and_totp_anti_replay ... ok
test test_audit_hardening_recharge_auth_and_concurrency_limits ... ok

test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.82s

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

### 4.2 `cargo +1.90.0 clippy --workspace --all-targets -- -D warnings`

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.75s
```

### 4.3 `cargo +1.90.0 fmt --all -- --check`

```text
```
（无输出，退出码 0）

### 4.4 `cargo tree -p lizen-proto -e normal`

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

### 4.5 `cargo tree -p lizen-sdk-core -e normal`

```text
lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
├── lizen-proto v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-proto)
│   ├── base64 v0.23.1
│   ├── chacha20poly1305 v0.11.0
│   │   ├── aead v0.6.1
│   │   │   ├── crypto-common v0.2.2
│   │   │   │   ├── getrandom v0.4.3
│   │   │   │   │   ├── cfg-if v1.0.5
│   │   │   │   │   ├── libc v0.2.191
│   │   │   │   │   └── rand_core v0.10.1
│   │   │   │   ├── hybrid-array v0.4.15
│   │   │   │   │   └── typenum v1.20.1
│   │   │   │   └── rand_core v0.10.1
│   │   │   └── inout v0.2.6
│   │   │       └── hybrid-array v0.4.15 (*)
│   │   ├── chacha20 v0.10.2
│   │   │   ├── cfg-if v1.0.5
│   │   │   ├── cipher v0.5.2
│   │   │   │   ├── block-buffer v0.12.1
│   │   │   │   │   ├── hybrid-array v0.4.15 (*)
│   │   │   │   │   └── zeroize v1.9.2
│   │   │   │   │       └── zeroize_derive v1.5.0 (proc-macro)
│   │   │   │   │           ├── proc-macro2 v1.0.107
│   │   │   │   │           │   └── unicode-ident v1.0.27
│   │   │   │   │           ├── quote v1.0.47
│   │   │   │   │           │   └── proc-macro2 v1.0.107 (*)
│   │   │   │   │           └── syn v2.0.119
│   │   │   │   │               ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │               ├── quote v1.0.47 (*)
│   │   │   │   │               └── unicode-ident v1.0.27
│   │   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   │   └── inout v0.2.6 (*)
│   │   │   ├── rand_core v0.10.1
│   │   │   └── zeroize v1.9.2 (*)
│   │   ├── cipher v0.5.2 (*)
│   │   ├── poly1305 v0.9.1
│   │   │   └── universal-hash v0.6.1
│   │   │       ├── crypto-common v0.2.2 (*)
│   │   │       └── ctutils v0.4.8
│   │   │           └── cmov v0.5.4
│   │   └── zeroize v1.9.2 (*)
│   ├── ed25519-dalek v3.0.0
│   │   ├── curve25519-dalek v5.1.0
│   │   │   ├── cfg-if v1.0.5
│   │   │   ├── digest v0.11.3
│   │   │   │   ├── block-buffer v0.12.1 (*)
│   │   │   │   ├── const-oid v0.10.3
│   │   │   │   ├── crypto-common v0.2.2 (*)
│   │   │   │   ├── ctutils v0.4.8 (*)
│   │   │   │   └── zeroize v1.9.2 (*)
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
│   │   └── hmac v0.13.0
│   │       └── digest v0.11.3 (*)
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
│   │       └── syn v3.0.10
│   │           ├── proc-macro2 v1.0.107 (*)
│   │           ├── quote v1.0.47 (*)
│   │           └── unicode-ident v1.0.27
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
├── rustls v0.23.49
│   ├── once_cell v1.21.4
│   ├── ring v0.17.14
│   │   ├── cfg-if v1.0.5
│   │   ├── getrandom v0.2.17
│   │   │   ├── cfg-if v1.0.5
│   │   │   └── libc v0.2.191
│   │   ├── libc v0.2.191
│   │   └── untrusted v0.9.0
│   ├── rustls-pki-types v1.16.0
│   │   └── zeroize v1.9.2 (*)
│   ├── rustls-webpki v0.103.17
│   │   ├── ring v0.17.14 (*)
│   │   ├── rustls-pki-types v1.16.0 (*)
│   │   └── untrusted v0.9.0
│   ├── subtle v2.6.1
│   └── zeroize v1.9.2 (*)
├── serde v1.0.229 (*)
├── serde_json v1.0.154 (*)
├── sha2 v0.11.3 (*)
├── thiserror v2.0.21 (*)
├── tungstenite v0.28.0
│   ├── bytes v1.12.2
│   ├── data-encoding v2.11.1
│   ├── http v1.6.0
│   │   ├── bytes v1.12.2
│   │   └── itoa v1.0.19
│   ├── httparse v1.10.1
│   ├── log v0.4.35
│   ├── rand v0.9.5
│   │   ├── rand_chacha v0.9.0
│   │   │   ├── ppv-lite86 v0.2.21
│   │   │   │   └── zerocopy v0.8.66
│   │   │   └── rand_core v0.9.5
│   │   │       └── getrandom v0.3.4
│   │   │           ├── cfg-if v1.0.5
│   │   │           └── libc v0.2.191
│   │   └── rand_core v0.9.5 (*)
│   ├── sha1 v0.10.7
│   │   ├── cfg-if v1.0.5
│   │   ├── cpufeatures v0.2.17
│   │   │   └── libc v0.2.191
│   │   └── digest v0.10.7
│   │       ├── block-buffer v0.10.4
│   │       │   └── generic-array v0.14.7
│   │       │       └── typenum v1.20.1
│   │       └── crypto-common v0.1.7
│   │           ├── generic-array v0.14.7 (*)
│   │           └── typenum v1.20.1
│   ├── thiserror v2.0.21 (*)
│   └── utf-8 v0.7.6
├── url v2.5.9
│   ├── form_urlencoded v1.2.3
│   │   └── percent-encoding v2.3.2
│   ├── idna v1.1.0
│   │   ├── idna_adapter v1.2.2
│   │   │   ├── icu_normalizer v2.4.0
│   │   │   │   ├── icu_collections v2.4.0
│   │   │   │   │   ├── displaydoc v0.2.7 (proc-macro)
│   │   │   │   │   │   ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │   │   ├── quote v1.0.47 (*)
│   │   │   │   │   │   └── syn v3.0.10 (*)
│   │   │   │   │   ├── potential_utf v0.1.6
│   │   │   │   │   │   └── zerovec v0.11.9
│   │   │   │   │   │       ├── yoke v0.8.4
│   │   │   │   │   │       │   ├── stable_deref_trait v1.2.1
│   │   │   │   │   │       │   ├── yoke-derive v0.8.4 (proc-macro)
│   │   │   │   │   │       │   │   ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │   │       │   │   ├── quote v1.0.47 (*)
│   │   │   │   │   │       │   │   ├── syn v3.0.10 (*)
│   │   │   │   │   │       │   │   └── synstructure v0.14.0
│   │   │   │   │   │       │   │       ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │   │       │   │       ├── quote v1.0.47 (*)
│   │   │   │   │   │       │   │       └── syn v3.0.10 (*)
│   │   │   │   │   │       │   └── zerofrom v0.1.8
│   │   │   │   │   │       │       └── zerofrom-derive v0.1.8 (proc-macro)
│   │   │   │   │   │       │           ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │   │       │           ├── quote v1.0.47 (*)
│   │   │   │   │   │       │           ├── syn v3.0.10 (*)
│   │   │   │   │   │       │           └── synstructure v0.14.0 (*)
│   │   │   │   │   │       ├── zerofrom v0.1.8 (*)
│   │   │   │   │   │       └── zerovec-derive v0.11.7 (proc-macro)
│   │   │   │   │   │           ├── proc-macro2 v1.0.107 (*)
│   │   │   │   │   │           ├── quote v1.0.47 (*)
│   │   │   │   │   │           └── syn v3.0.10 (*)
│   │   │   │   │   ├── utf8_iter v1.1.0
│   │   │   │   │   │   └── utf_types v1.0.0
│   │   │   │   │   ├── yoke v0.8.4 (*)
│   │   │   │   │   ├── zerofrom v0.1.8 (*)
│   │   │   │   │   └── zerovec v0.11.9 (*)
│   │   │   │   ├── icu_normalizer_data v2.4.0
│   │   │   │   ├── icu_provider v2.4.0
│   │   │   │   │   ├── displaydoc v0.2.7 (proc-macro) (*)
│   │   │   │   │   ├── icu_locale_core v2.4.0
│   │   │   │   │   │   ├── displaydoc v0.2.7 (proc-macro) (*)
│   │   │   │   │   │   ├── litemap v0.8.3
│   │   │   │   │   │   ├── tinystr v0.8.5
│   │   │   │   │   │   │   ├── displaydoc v0.2.7 (proc-macro) (*)
│   │   │   │   │   │   │   └── zerovec v0.11.9 (*)
│   │   │   │   │   │   ├── writeable v0.6.4
│   │   │   │   │   │   └── zerovec v0.11.9 (*)
│   │   │   │   │   ├── writeable v0.6.4
│   │   │   │   │   ├── yoke v0.8.4 (*)
│   │   │   │   │   ├── zerofrom v0.1.8 (*)
│   │   │   │   │   ├── zerotrie v0.2.5
│   │   │   │   │   │   ├── displaydoc v0.2.7 (proc-macro) (*)
│   │   │   │   │   │   ├── yoke v0.8.4 (*)
│   │   │   │   │   │   └── zerofrom v0.1.8 (*)
│   │   │   │   │   └── zerovec v0.11.9 (*)
│   │   │   │   ├── smallvec v1.16.7
│   │   │   │   └── zerovec v0.11.9 (*)
│   │   │   └── icu_properties v2.4.0
│   │   │       ├── displaydoc v0.2.7 (proc-macro) (*)
│   │   │       ├── icu_collections v2.4.0 (*)
│   │   │       ├── icu_locale_core v2.4.0 (*)
│   │   │       ├── icu_properties_data v2.4.0
│   │   │       ├── icu_provider v2.4.0 (*)
│   │   │       ├── zerotrie v0.2.5 (*)
│   │   │       └── zerovec v0.11.9 (*)
│   │   ├── smallvec v1.16.7
│   │   └── utf8_iter v1.1.0 (*)
│   └── percent-encoding v2.3.2
├── uuid v1.29.3 (*)
├── webpki-roots v1.0.12
│   └── rustls-pki-types v1.16.0 (*)
└── zeroize v1.9.2 (*)
```

### 4.6 `cc -fsyntax-only -std=c11 -Wall -Wextra -Werror crates/lizen-sdk-core/include/lizen_core.h`

```text
```
（无输出，退出码 0）

### 4.7 `cc -fsyntax-only -std=c99 -Wall -Wextra -Werror crates/lizen-sdk-core/include/lizen_core.h`

```text
```
（无输出，退出码 0）

### 4.8 `c++ -x c++ -fsyntax-only -std=c++11 -Wall -Wextra -Werror crates/lizen-sdk-core/include/lizen_core.h`

```text
```
（无输出，退出码 0）

## 5. 依赖红线与构建产物说明

- `cargo test --workspace`：全部通过，共 98 项测试（含 SDK 单元 23 项、T07 E2E 8 项）及全部 doc tests。
- `cargo tree -p lizen-proto -e normal`：103 行，保持零 IO/零 async，无 `tokio`、`hyper`、`axum`、`sea-orm`、`sqlx`、`openssl`、`reqwest`。
- `cargo tree -p lizen-sdk-core -e normal`：230 行，严格无 `tokio`、`sea-orm`、`sqlx`、`axum`、`openssl`、`reqwest`、`hyper`；生产 TLS 仅 `rustls` + `ring` + `rustls-webpki` + `webpki-roots`。
- `[dev-dependencies]` 中的 `tokio`、`lizen-server`、`lizen-storage`、`lizen-domain`、`reqwest`、`axum` 仅参与 E2E 测试目标，不进入 normal 依赖图与 `liblizen_sdk_core` 生产构建。
- 本机 `cargo build -p lizen-sdk-core` 同时产出 `rlib` / `staticlib` / `cdylib`；`nm -gU target/debug/liblizen_sdk_core.dylib` 可见 16 个导出符号，与头文件一致。
