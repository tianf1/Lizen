# Lizen 易语言 SDK（32 位 x86 Windows）

本目录提供可直接导入易语言 IDE 的纯文本模块源码 `LizenSDK.e.txt` 与接入示范 `example_main.e.txt`。封装 100% 委托 `lizen_sdk_core.dll` 的 16 个 C ABI 导出函数，不在易语言侧重复实现任何加密、验签、SPKI Pinning、HWID 摘要或离线租约逻辑。

## 1. 解决的两个高频痛点

### 1.1 cdecl 调用约定必须写 `@` 前缀

Rust `extern "C"` 在 32 位 Windows 上使用 **cdecl**；易语言 `.DLL命令` 默认使用 stdcall，且 stdcall 会在函数返回时清理栈，调用 cdecl 函数会导致栈失衡/崩溃。易语言约定：在导出函数名前面加 `@` 即声明为 cdecl。例如：

```epl
.DLL命令 lizen_activate_key, "lizen_sdk_core.dll", "@lizen_activate_key", 整数型, 公开
```

`LizenSDK.e.txt` 中全部 16 个 `lizen_*` `.DLL命令` 都带 `@` 前缀；`kernel32.dll` 的 `MultiByteToWideChar` / `WideCharToMultiByte` / `lstrcpynA` 是 stdcall，**不加** `@`。`sdks/verify_abi_parity.py` 会静态校验这 16 个 `@` 前缀、函数名与 13 个状态码常量。

### 1.2 GBK ↔ UTF-8 转码

C ABI 的 `const char*` 和返回 JSON 一律是 **UTF-8**，而易语言 `文本型` 在本机是 **GBK(936)**。直接把易语言文本传给 DLL 会导致中文乱码/非法 UTF-8 报错。模块内提供三个子程序：

| 子程序 | 作用 |
|---|---|
| `Lizen_Ansi转Utf8字节集(源文本)` | GBK 文本 → UTF-16（`MultiByteToWideChar(936,...)`）→ UTF-8 字节集（`WideCharToMultiByte(65001,...)`），并额外留 1 字节 0 作为 NUL 结尾，直接传 `取变量数据地址(...)` 给 `const char*` 参数 |
| `Lizen_Utf8指针转Ansi文本(utf8指针)` | UTF-8 只读指针 → UTF-16 → GBK `文本型`；只读，不释放 |
| `Lizen_读并释放Utf8指针(utf8指针)` | 先转成 GBK 文本，**立刻**调用 `@lizen_string_free(指针)`，防止每次调用泄漏堆内存；空指针安全返回空文本 |

调用 `Lizen_读并释放Utf8指针` 的对象只能是 `out_json` / `out_err_json`。两类指针**绝对不能**传给它：

- `lizen_sdk_version()` 返回静态只读版本字符串；
- WebSocket 回调的 `event_json` 仅在本次回调内有效，只能 `Lizen_Utf8指针转Ansi文本` 拷贝，不能释放。

### 1.3 32 位 x86 回调调用约定与栈平衡（重要）

32 位 Windows 下有两套不同的调用约定，平栈方不同：

- Rust 侧 `LizenPushCallback`（`extern "C"`）是 **cdecl**：由**调用方（Rust SDK 后台线程）负责平栈**。
- 普通易语言 `.子程序` 默认是 **stdcall**：由**被调用方（该子程序自身）负责平栈**。

因此**绝不能**把普通易语言子程序指针直接传给回调 API（例如直接写 `g_客户端.连接推送回调 (&推送事件回调)` 或直接调用 `lizen_ws_connect(句柄, &推送事件回调, ...)`）：C 侧按 cdecl 调用后 `ret` 不平栈，而子程序自身又按 stdcall 平栈，会造成栈指针失衡并崩溃。

- **默认推荐**：易语言 32 位工程使用 **HTTP 心跳轮询模式**（`心跳()` + `扣减次数()` 等），`heartbeat_mode` 配置为 `http_heartbeat`/`hybrid`，不启用 `连接推送回调`。
- **如确需 WebSocket 推送**：必须由 32 位 **`cdecl→stdcall` 桥接跳板子程序**转发（独立 C/汇编桥接 DLL 导出的 cdecl 跳板：保存寄存器后以 cdecl 调用易语言回调，返回前由跳板（调用方）清理参数栈），再把桥接器返回的 **cdecl 跳板函数地址**传给 `连接推送回调(桥接回调指针)`。`example_main.e.txt` 中的 `推送事件回调` 仅展示处理逻辑与 `(event_json 整数型, user_data 整数型)` 签名，示范中 `桥接回调指针 ＝ 0` 默认不启用推送回调，避免直接传 `&推送事件回调`。
- 即便桥接后，回调里仍只允许拷贝 `event_json`（用 `Lizen_Utf8指针转Ansi文本` 或桥接层转换），**严禁释放** `event_json`，也不要在回调线程中同步重入 `连接推送回调`/`断开推送回调`/`销毁`；只设置标志，由界面线程或时钟周期事件安全销毁并降级业务。

## 2. 构建 32 位 `lizen_sdk_core.dll`

易语言是 32 位 x86 进程，必须配套 32 位 x86 的 DLL（64 位 DLL 无法加载）：

```powershell
rustup target add i686-pc-windows-msvc
cargo build -p lizen-sdk-core --release --target i686-pc-windows-msvc
```

产物位于：

```text
target\i686-pc-windows-msvc\release\lizen_sdk_core.dll
```

把 `lizen_sdk_core.dll` 复制到易语言工程目录（或生成的 `.exe` 同目录）。如果还需要静态库/导入库，同一目录的 `lizen_sdk_core.lib` 为对应静态库（由 `staticlib` crate type 生成）。

> 交叉编译需要 Visual Studio Build Tools（MSVC）及 Windows SDK。构建可用 `cargo build` 验证 16 个导出名：`dumpbin /exports lizen_sdk_core.dll | findstr lizen_`。

## 3. 导入易语言 IDE（保姆步骤）

1. 用易语言新建/打开你的工程，确保编译目标是 **Windows / 32 位**。
2. 打开 `LizenSDK.e.txt`（UTF-8）。在易语言中新建“模块”，把全部内容粘贴进去（或按 IDE 的“导入文本源码”功能导入），另存为 `LizenSDK.ec`。若你的易语言版本要求 ANSI 源文件，可在粘贴前用记事本另存为 ANSI/GBK；代码中的中文标识符和字符串会随系统代码页正确显示。
3. 在你的主程序/窗口程序集中加入 `LizenSDK` 模块（菜单：插入 → 模块引用，选择保存的 `.ec`）。
4. 把 `example_main.e.txt` 的内容粘贴到窗口源码中作为参考；修改 `服务器地址`、`应用ID`、`签名公钥`、`交换公钥`、`卡密`。配置 JSON 中的字符串建议使用受控来源或做好 RFC 8259 转义（示范里用 `#引号` 拼接固定模板）。
5. 把 `lizen_sdk_core.dll`（32 位）放到与你编译出的 `.exe` 同一目录。
6. 按 F5 运行。首次应看到 `协议版本＝1，SDK＝lizen-sdk-core/0.1.0`、激活结果 JSON 与（若服务端为 websocket/hybrid 且已调用 WS 连接）推送事件。

## 4. `Lizen客户端` 封装类方法

| 方法 | 对应 C ABI | 说明 |
|---|---|---|
| `初始化(config文本)` | `lizen_client_create` | 传入完整配置 JSON 文本；返回逻辑型，失败看 `取最后状态()`/`取最后错误()` |
| `取硬件指纹()` | `lizen_collect_hwid_json` | 返回已哈希 HWID 因子 JSON 文本 |
| `卡密激活(卡密, 允许换绑, 请求离线租约)` | `lizen_activate_key` | 返回含签名 `entitlement`（plan_code/expires_at_ms/remaining_uses/status）及可选 `offline_lease` 的 JSON |
| `账号注册(用户名, 邮箱, 密码)` | `lizen_register_account` | 邮箱留空传 NULL |
| `账号登录(用户名, 密码, 计划代码, 允许换绑, 请求离线租约)` | `lizen_login_account` | 登录成功后客户端自动保存会话 |
| `卡密充值(卡密, 用户ID, 密码)` | `lizen_recharge_key` | 有活跃会话时只需卡密；否则提供用户ID+密码 |
| `心跳()` | `lizen_heartbeat` | 轮换会话令牌；返回 JSON 含 `rotation_seq`、`commands`、`expires_at_ms` 等 |
| `扣减次数(次数, 请求ID)` | `lizen_consume_usage` | `次数` 为长整数型；`请求ID` 可空 |
| `登出()` | `lizen_logout` | 远端登出并清空本地会话 |
| `校验离线租约(租约文本, 高水位时间, 最大回拨抖动秒数)` | `lizen_verify_offline_lease` | 零联网验签；高水位时间 ≤0 关闭回拨检查 |
| `连接推送回调(回调子程序指针)` | `lizen_ws_connect` | **必须传入 32 位 `cdecl→stdcall` 桥接跳板返回的 cdecl 函数指针**（32 位易语言默认推荐 HTTP 心跳轮询，不启用回调）；先自动停旧连接再替换，失败返回假 |
| `断开推送回调()` | `lizen_ws_disconnect` | 等待后台 WS 线程 join 后返回，并清空回调指针 |
| `销毁()` | `lizen_client_free` | 严格先 `lizen_ws_disconnect`、清回调、再 `lizen_client_free`；`_销毁` 析构自动调用 |
| `取最后状态()` / `取最后错误()` | — | 最近一次调用的状态码（整数型）与错误 JSON 文本 |

模块级函数：`Lizen_取协议版本()`（字节型，应为 1）、`Lizen_取SDK版本()`（文本型，静态只读不释放）。

### 回调注意事项

```epl
.子程序 推送事件回调, , 公开
.参数 event_json, 整数型
.参数 user_data, 整数型
```

- 回调在 SDK 的后台 WebSocket 线程执行，**不是**易语言主线程；禁止在回调里直接操作窗口/控件。
- 32 位 x86 下不可把 `&推送事件回调` 这类普通易语言子程序指针直接传给 `连接推送回调`：易语言子程序是 stdcall（被调用方平栈），而 Rust `LizenPushCallback` 是 cdecl（调用方平栈），直接传会栈失衡崩溃；必须经 32 位 `cdecl→stdcall` 桥接跳板转发（详见 §1.3）。32 位易语言默认推荐 HTTP 心跳轮询模式。
- 回调里只允许拷贝 `event_json`（用 `Lizen_Utf8指针转Ansi文本`），**严禁调用 `lizen_string_free`**。
- 不要在回调内同步重入 `连接推送回调` / `断开推送回调` / `销毁`，否则会阻塞或使正在执行的回调对象被提前释放。示范中只设置 `g_已踢下线 ＝ 真`，由界面线程的时钟周期事件安全销毁并降级业务。
- `收到 "command":"kick"` 时应立即让核心业务降级/清空会话上下文，而不是只弹一个可被拦截的提示框。

### 错误码处理

13 个 `.常量`（值为字符串，配合 `#LIZEN_OK` 等使用）：`#LIZEN_OK (0)`、`#LIZEN_ERR_INVALID_ARG (-1)`、`#LIZEN_ERR_NETWORK (-2)`、`#LIZEN_ERR_TLS_PIN_MISMATCH (-3)`、`#LIZEN_ERR_CRYPTO_VERIFY (-4)`、`#LIZEN_ERR_SERVER (-5)`、`#LIZEN_ERR_SESSION_KICKED (-6)`、`#LIZEN_ERR_LEASE_INVALID (-7)`、`#LIZEN_ERR_LEASE_EXPIRED (-8)`、`#LIZEN_ERR_HWID_MISMATCH (-9)`、`#LIZEN_ERR_CLOCK_ROLLBACK (-10)`、`#LIZEN_ERR_NO_SESSION (-11)`、`#LIZEN_ERR_INTERNAL_PANIC (-99)`。示范 `Lizen_处理错误` 按状态码分层处理；核心业务必须消费激活/心跳返回的签名权益载荷，禁止只判断 `状态＝0` 后就不管。

## 5. 防通用 DLL 替换与导出重命名建议（对齐 docs/client-hardening.md）

1. **不要原样分发通用 DLL**：官方未改名的 `lizen_sdk_core.dll` 一旦被同名假 DLL 替换，所有调用都会直接返回成功。高价值软件应自建 DLL：
   - 从源码构建 `lizen-sdk-core`（crate 已有 `staticlib`/`cdylib`），修改导出符号名/去符号/启用 LTO，或把核心静态链接进你自己的 32 位壳 DLL；
   - 在易语言侧只保留自定义导出名（不要保留官方 16 个通用导出名），并用 `verify_abi_parity.py` 验证修改前的 ABI 映射；
   - 对加载的 DLL 做 SHA-256/自身签名校验，并配合商业加壳/代码签名（Authenticode）。
2. **内置公钥保护**：`sign_pub_key`/`kex_pub_key` 若直接明文十六进制躺在易语言源码/常量里，攻击者可替换成自建服务器的公钥。建议拆片存储、运行时还原，并对 EXE 做完整性/签名检查。
3. **多点数据耦合校验**：业务代码直接消费服务端签名的 `entitlement`（到期时间、计划、剩余次数、状态）、`custom_meta` 或云端返回的数据；在关键功能触发前结合心跳/离线租约复核；收到 `kick` 立即降级业务。
4. **生产环境**：使用 HTTPS/WSS；高价值场景在配置 JSON 的 `spki_pins` 配置主备 TLS SPKI Pin；核心参数/算法尽量放入服务端 QuickJS 云函数或加密远程变量。

## 6. 静态验收

```bash
python3 sdks/verify_abi_parity.py
```

校验 `LizenSDK.e.txt` 中 16 个 `.DLL命令` 全部使用 `lizen_sdk_core.dll` 且带 `@` cdecl 前缀，13 个 `.常量` 数值与 `crates/lizen-sdk-core/include/lizen_core.h` 完全一致；同时校验 C++/Python/C# 封装。
