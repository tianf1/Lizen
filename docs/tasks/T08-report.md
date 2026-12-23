# T08 交付报告：多语言薄封装 SDK（C/C++、C#/.NET、Python、易语言）与跨语言真实联调

- **分支**：`feat/t08-sdks`（基于 `main` 切出）
- **状态**：实现完成；本机可执行的验收命令全部退出码 `0`、零错误、零警告、无残留服务进程或临时目录
- **修改范围**：仅 `sdks/**` 与 `docs/tasks/T08-report.md`；未修改 `web/**`、`crates/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md`、任何文档或任何未授权文件
- **本机限制**：未安装 `dotnet` 与易语言 IDE，因此 C# 与易语言按任务书要求做 ABI 静态一致性校验（`verify_abi_parity.py` 全部通过）与人工语法复核；C# `dotnet test` 由 `run_e2e.py` 明确打印 skipped

---

## 1. 改动清单（31 个文件，均在 Allowed Paths 内）

| 路径 | 类型 | 说明 |
|---|---|---|
| `sdks/README.md` | 新增 | 四大语言 SDK 总览、平台/构建命令、快速对照表、统一 ABI 契约 |
| `sdks/verify_abi_parity.py` | 新增 | 解析 `lizen_core.h`，跨 4 语言校验 16 函数 + 13 状态码、C# `Cdecl`/`UnmanagedType.I1`、易语言 `@` cdecl、Python `c_void_p` 释放安全 |
| `sdks/run_e2e.py` | 新增 | 零依赖一键真实联调器：临时 SQLite + 随机端口 `lizen serve --cookie-secure=false` + `urllib`/RFC 6238 TOTP 管理员登录与强制 2FA + 建应用/卡密 + 6 阶段断言 + `finally` 回收 |
| `sdks/cpp/include/lizen.hpp` | 新增 | Header-only C++17 RAII 封装：`Status`/`Error`/`Exception`/`Config`（严格 RFC 8259 转义）/`OwnedCString`（volatile 清零）/`Client`（移动语义、16 能力、回调槽生命周期） |
| `sdks/cpp/CMakeLists.txt` | 新增 | `lizen::cpp` INTERFACE target；优先静态库 `liblizen_sdk_core.a`/`lizen_sdk_core.lib`，兼容动态库；导出示例目标 |
| `sdks/cpp/examples/c_basic.c` | 新增 | 纯 C11 示例：create → collect_hwid → activate（消费权益字段）→ heartbeat → logout → free |
| `sdks/cpp/examples/cpp_lifecycle.cpp` | 新增 | C++17 示例：Config、激活权益载荷、心跳、`kick` 回调、登出 |
| `sdks/cpp/tests/cpp_e2e.cpp` | 新增 | 真实服务端 E2E：全部 16 个 C ABI 能力、WS `kick` ≤500ms、离线租约回拨 `-10`/换设备 `-9`、账号注册/充值/登录/登出 |
| `sdks/cpp/README.md` | 新增 | 编译/静态链接/`strip` 硬化建议与 10 行快速上手 |
| `sdks/python/pyproject.toml` | 新增 | PEP 621 包定义，`requires-python = ">=3.9"`，`dependencies = []` |
| `sdks/python/lizen/errors.py` | 新增 | `LizenStatus(IntEnum)` 13 个状态码、`LizenError` 及细分子类、错误 JSON 到类型化异常映射 |
| `sdks/python/lizen/_ffi.py` | 新增 | 标准库 ctypes 绑定：动态库发现、16 个 `argtypes`/`restype`、`c_void_p` 输出槽 + `string_at` + `finally: lizen_string_free` |
| `sdks/python/lizen/client.py` | 新增 | `LizenConfig` dataclass + `to_json()`；`LizenClient` 上下文管理器/幂等 `close()`/`__del__`；全部业务方法返回 `dict`；WS 回调强引用与 `BaseException` 兜底 |
| `sdks/python/lizen/__init__.py` | 新增 | 公共符号、异常类与 `protocol_version()`/`sdk_version()` 导出及版本号 |
| `sdks/python/tests/test_unit.py` | 新增 | 9 项离线单测：版本、13 状态映射、异常类映射、空库/非法配置、配置转义、离线 HWID、上下文管理器幂等释放、非法业务参数 |
| `sdks/python/tests/test_e2e.py` | 新增 | 真实 `lizen-server` Python 全量 E2E（含 WS 500ms 踢下线、租约回拨/HWID 不匹配、账号生命周期） |
| `sdks/python/README.md` | 新增 | 快速上手、ctypes 内存/GC 安全说明、Nuitka/Cython 硬化接入提示 |
| `sdks/csharp/Lizen.Sdk/Lizen.Sdk.csproj` | 新增 | `net8.0`、Nullable/ImplicitUsings、`IsAotCompatible=true`、`AllowUnsafeBlocks=false`、零第三方 NuGet |
| `sdks/csharp/Lizen.Sdk/LizenStatus.cs` | 新增 | 13 个枚举值与 C ABI 精确一致 |
| `sdks/csharp/Lizen.Sdk/LizenException.cs` | 新增 | `Status`/`ErrorCode`/`Message`；`JsonDocument`（AOT 安全）解析错误 JSON；`FromNative` |
| `sdks/csharp/Lizen.Sdk/LizenConfig.cs` | 新增 | 强类型配置；`Utf8JsonWriter`/`ArrayBufferWriter` 无反射序列化 |
| `sdks/csharp/Lizen.Sdk/NativeMethods.cs` | 新增 | 全部 16 个 `[DllImport(..., CallingConvention.Cdecl, ExactSpelling = true)]`；所有 `bool` 显式 `[MarshalAs(UnmanagedType.I1)]`；UTF-8 `byte[]+\0`；`TakeString` finally 释放；`VerifyNativeLibrarySha256` 固定时间比对 |
| `sdks/csharp/Lizen.Sdk/LizenClientHandle.cs` | 新增 | `SafeHandle` 子类；`ReleaseHandle()` 调用 `lizen_client_free(handle)` |
| `sdks/csharp/Lizen.Sdk/LizenClient.cs` | 新增 | `IDisposable`；全部能力；`DangerousAddRef/Release` 防并发释放；回调委托强字段；`try/catch` 吞宿主异常；密钥/密码字节数组清零 |
| `sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj` | 新增 | 零 NuGet 控制台测试运行器；自定义 `VSTest` MSBuild target 使 `dotnet test` 直接执行并透传退出码 |
| `sdks/csharp/Lizen.Sdk.Tests/LizenSdkTests.cs` | 新增 | 状态值、JSON 转义、库 SHA-256 校验、存在原生库时的 P/Invoke 冒烟测试 |
| `sdks/csharp/README.md` | 新增 | 快速上手、NativeAOT、DLL 完整性校验、封送与生命周期规则 |
| `sdks/epl/LizenSDK.e.txt` | 新增 | 易语言模块源码：`.版本 2` + 13 `.常量` + 16 个带 `@` cdecl 的 `.DLL命令` + Win32 转码封装 + `Lizen客户端` 类 |
| `sdks/epl/example_main.e.txt` | 新增 | 易语言完整接入示范：配置构造、激活、时钟心跳、WS 回调子程序指针、错误码处理 |
| `sdks/epl/README.md` | 新增 | 中文保姆级说明：`rustup target add i686-pc-windows-msvc`、32 位 DLL 构建、IDE 导入、cdecl `@`、防 DLL 替换与重命名导出建议 |
| `docs/tasks/T08-report.md` | 新增 | 本交付报告与完整验收输出 |

未修改 `web/**`、`crates/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`clippy.toml` 及 `docs/` 下其他任何文件。

---

## 2. 各语言安全封装设计要点

### 2.1 C / C++17（Header-only RAII + 严格 JSON 转义 + 敏感缓冲区清零）

- **薄封装**：`lizen.hpp` 仅 `#include "lizen_core.h"` 和 C++17 标准头，不包含任何密码学/网络/HWID 实现；所有 16 个导出函数都经由类型化方法调用。
- **状态与错误**：`enum class Status : int32_t` 与 13 个 `LizenStatus` 数值一一对应；`struct Error { Status, code, message }`；`class Exception : public std::runtime_error` 携带 `status()/code()/message()`，从 C ABI `{status,code,message}` 错误 JSON 解析（支持 JSON 字符串转义与 `\uXXXX`/代理对）。
- **严格 RFC 8259 序列化**：`Config::to_json()` 通过 `detail::append_json_string` 转义 `"`、`\`、`\b\f\n\r\t`，将其余 C0 控制字符输出为 `\u00xx`；逐序列校验 UTF-8（拒绝过长编码/代理区/越界码点），非法字节替换为 `\ufffd`，不做裸字符串拼接。`cpp_e2e.cpp` 对引号/反斜杠/换行/控制字符做了往返断言。
- **内存清零与 exactly-once 释放**：`detail::OwnedCString` 持有 `out_json`/`out_err_json`，析构时先将缓冲区（含 NUL）通过 `volatile unsigned char*` 清零，再调用一次 `lizen_string_free`；移动语义保证不双重释放。`lizen_sdk_version()` 静态指针与 WS 回调 `event_json` 临时只读指针绝不构造 `OwnedCString`。成功/失败路径统一走 `detail::finish_json`，两个输出槽无论是否为空都会各自释放一次。
- **回调安全与析构顺序**：`ws_connect` 先调用 `lizen_ws_disconnect`（等待旧线程 join）再释放旧槽；新回调槽在堆上分配并以 `user_data` 传入，`extern "C"` trampoline 内 `try { ... } catch (...) {}` 吞掉所有宿主异常。`ws_disconnect()` 与 `~Client()` 严格按 **`lizen_ws_disconnect`（join 返回）→ 释放回调槽 → `lizen_client_free`** 执行，避免 UAF。`Client` 不可拷贝、支持移动（移动 `unique_ptr` 槽保持堆地址不变，活动回调的 `user_data` 仍有效）。
- **安全接入示范**：`c_basic.c`、`cpp_lifecycle.cpp`、`cpp_e2e.cpp` 都读取并打印/断言激活结果中的签名权益字段（`plan_code`、`status`、`remaining_uses`、`expires_at_ms`）并处理 `kick` 回调/心跳失败降级，而不是单一布尔判断。
- **构建与硬化**：`CMakeLists.txt` 声明 `lizen::cpp` INTERFACE target，优先探测静态库（`.a`/`.lib`）再回退动态库，自动附带 macOS `Security`/`CoreFoundation` 与 Linux `pthread/dl/m`；README 给出静态链接、LTO、`strip`、公钥拆片与签名校验建议。

### 2.2 Python 3.9+（纯标准库 ctypes、`c_void_p` 释放指针、回调强引用防 GC）

- **零依赖与版本兼容**：`pyproject.toml` 为 PEP 621，`requires-python = ">=3.9"`、`dependencies = []`；全部 Python 文件使用 `from __future__ import annotations` 与 `typing.List/Dict/Optional`，实测环境为 Python 3.9.6，未使用 3.10+ 语法或第三方包。
- **动态库发现**：`_ffi.find_library()` 顺序为 `LIZEN_SDK_CORE_LIB`（**权威覆盖，不静默回退**，路径不存在直接抛 `OSError`）→ 包内 `lizen/lib/` → 仓库 `target/release` → `target/debug`，按平台匹配 `.dylib`/`.so`/`.dll`。
- **16 个导出严格原型**：`_configure(lib)` 为全部 16 个函数显式设置 `argtypes`/`restype`；所有输出槽与 `lizen_string_free` 使用 `ctypes.c_void_p`/`POINTER(ctypes.c_void_p)`，需释放的返回/输出指针**没有任何 `c_char_p` 声明**（`verify_abi_parity.py` 已断言 `lizen_string_free.argtypes = [ctypes.c_void_p]`、无 `POINTER(ctypes.c_char_p)`、无 `.restype = ctypes.c_char_p`、`c_void_p` 输出槽 ≥16）。
- **指针释放**：`read_and_free(lib, ptr)` 在 `try` 中用 `ctypes.string_at(ptr).decode("utf-8")` 读取，`finally` 中调用一次 `lizen_string_free(ctypes.c_void_p(ptr))`；`read_static(ptr)` 只读不释放（用于 `lizen_sdk_version` 与回调 `event_json`）。`call_json` 每次分配两个 `c_void_p` 输出槽，成功/失败/异常路径都会释放两者。
- **异常体系**：`LizenStatus(IntEnum)` 13 项精确映射；`LizenError(status, code, message)` + `InvalidArgumentError`、`NetworkError`、`TlsPinMismatchError`、`CryptoVerifyError`、`ServerError`、`SessionKickedError`、`LeaseInvalidError`、`LeaseExpiredError`、`HwidMismatchError`、`ClockRollbackError`、`NoSessionError`、`InternalPanicError`；`error_from_json` 自动构造具体子类。
- **客户端生命周期与 GC 保护**：`LizenConfig.to_json()` 使用标准库 `json.dumps`（严格转义、无拼接）；`LizenClient` 支持 `with`、幂等 `close()`、`__del__` 兜底；`close()` 顺序严格为 **`lizen_ws_disconnect`（外线程 join 返回）→ 清空 `_ws_callback`/`_ws_user_callback` 强引用 → `lizen_client_free`**。`ws_connect` 将 `CFUNCTYPE` 实例与用户回调保存在实例字段中防止 GC 提前回收；trampoline 在 `try/except BaseException` 中调用并吞掉所有异常，避免异常逃逸到 C/Rust 后台线程，异常记录在 `_callback_errors` 供诊断；回调内不捕获 `self` 以减少循环引用。
- **业务方法完整性**：`collect_hwid_json`、`activate_key`、`register_account`、`login_account`、`recharge_key`、`heartbeat`、`consume_usage`、`logout`、`verify_offline_lease`、`ws_connect`、`ws_disconnect`、`protocol_version`、`sdk_version` 全部暴露并返回解析后的 `dict`。
- **测试**：`test_unit.py` 9 项离线单测全部通过；`test_e2e.py` 在真实服务端上断言激活权益载荷消费、两次心跳轮换、扣次、WS `kick` 500ms 内回调、踢后心跳 `-11 NO_SESSION`、`ws_disconnect` 幂等与引用清空、离线租约验签、回拨 `-10 CLOCK_ROLLBACK`、换设备 `-9 HWID_MISMATCH`、账号注册/充值/登录/会话充值/登出。

### 2.3 C# / .NET 8（SafeHandle、CallingConvention.Cdecl、UnmanagedType.I1、NativeAOT 无反射序列化、库 SHA-256 校验）

- **项目配置**：`Lizen.Sdk.csproj` 为 `net8.0`、`<Nullable>enable</Nullable>`、`<ImplicitUsings>enable</ImplicitUsings>`、`<IsAotCompatible>true</IsAotCompatible>`、`<AllowUnsafeBlocks>false</AllowUnsafeBlocks>`；零第三方 NuGet 依赖；仅对必须使用的经典 `[DllImport]` 抑制 `SYSLIB1054` 分析器建议（任务书明确要求 `DllImport` 签名）。
- **P/Invoke 对齐**：`NativeMethods.cs` 对 16 个导出全部声明 `[DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]`；**所有 `bool` 参数均显式 `[MarshalAs(UnmanagedType.I1)]`**（1 字节 C99 `_Bool`，而不是默认 4 字节 Win32 `BOOL`）；所有字符串入参经 `Utf8Z` 生成 `byte[] + \0`，可空参数用 `byte[]?` 传 NULL。
- **输出所有权**：所有输出槽为 `out IntPtr`，`TakeString(IntPtr)` 用 `Marshal.PtrToStringUTF8` 读取并在 `finally` 中调用一次 `lizen_string_free`；静态 `lizen_sdk_version()` 指针与 WS 回调 `event_json` 不经过 `TakeString`，绝不释放。密钥/密码输入字节数组在 `finally` 中用 `CryptographicOperations.ZeroMemory` 清零。
- **SafeHandle 与并发释放保护**：`LizenClientHandle : SafeHandle` 在 `ReleaseHandle()` 中调用 `lizen_client_free(handle)`，保证 exactly-once；`LizenClient.CallJson` 使用 `DangerousAddRef`/`DangerousRelease` 包裹每次 RPC，使并发 `Dispose` 不会在调用途释放句柄。`Dispose()` 幂等，严格先 `lizen_ws_disconnect`（join）→ 清空回调字段 → `_handle.Dispose()`。
- **回调委托强引用**：`WsConnect` 将 `NativePushCallback` 委托存入 `_callback` 字段并 `GC.KeepAlive` 显式读取，直到 `WsDisconnect()`/`Dispose()` 的 `lizen_ws_disconnect` 返回（外线程 join 完成）后才置 `null`；回调内部 `try/catch` 吞掉所有托管异常，边界内不抛到 P/Invoke。`WsConnect` 替换旧监听时先 disconnect/join 再清旧委托。
- **NativeAOT 无反射序列化**：`LizenConfig.ToJson()` 使用 `Utf8JsonWriter` + `ArrayBufferWriter<byte>` 直接输出 JSON（转义由 `Utf8JsonWriter` 保证，不依赖反射或 JSON 源生成器）；错误解析使用 `JsonDocument`；未使用 `JsonSerializer` 反射序列化。
- **库完整性校验**：`NativeMethods.VerifyNativeLibrarySha256(string libraryPath, string expectedLowerHex)` 仅接受 64 位小写 hex，手动解析为 32 字节后用 `CryptographicOperations.FixedTimeEquals(actual, expected)` 固定时间比对；文件缺失/权限错误/格式错误均返回 `false`。README 给出在首次 P/Invoke 前校验原生库的示例。
- **测试项目**：为坚持零第三方 NuGet 依赖，`Lizen.Sdk.Tests` 是控制台测试运行器（覆盖状态数值、`Utf8JsonWriter` 转义往返、SHA-256 对已知文件/错误/大写/畸形/缺失/原生库校验、以及存在原生库时的 `protocol_version`/`sdk_version`/`collect_hwid_json`/幂等 `Dispose`/非法配置冒烟），并通过自定义 `VSTest` MSBuild target 让 `dotnet test` 直接构建并执行、透传非零退出码。
- **说明**：本机未安装 `dotnet` CLI，无法在本机实际编译运行 C#；`run_e2e.py` 按任务书准确打印 `C# dotnet test skipped (dotnet CLI not installed on this host)`；ABI/属性/封送签名已通过 `verify_abi_parity.py` 静态校验，供 T09 CI 执行 `dotnet test`。

### 2.4 易语言（16 个 `@` 前缀 cdecl `.DLL命令` + Win32 GBK↔UTF-8 转码封装）

- **标准文本源码**：`LizenSDK.e.txt` 为 UTF-8 文本，`.版本 2`，含全部 **13 个 `.常量`** 与全部 **16 个 `.DLL命令`**；每条 `lizen_*` 声明统一 `"lizen_sdk_core.dll"` 且导出名带 `@` 前缀（cdecl），例如 `"@lizen_activate_key"`、`"@lizen_string_free"`；kernel32 的 stdcall 命令不加 `@`。
- **32 位类型准确**：指针/句柄/输出槽用 `整数型`（输出槽 `参考`），`bool` 用 `逻辑型`，`int64_t` 用 `长整数型`，返回 `uint8_t` 用 `字节型`，`void` 用 `无返回值`；`Lizen_Ansi转Utf8字节集` 等封装子程序输入输出使用 `字节集`/`文本型`。
- **GBK ↔ UTF-8 转码**：`Lizen_Ansi转Utf8字节集` 用 `MultiByteToWideChar(936,...)` → `WideCharToMultiByte(65001,...)` 并分配额外 NUL 字节；`Lizen_Utf8指针转Ansi文本` 用 `MultiByteToWideChar(65001,...)` → `WideCharToMultiByte(936,...)` 转回 GBK 文本（只读，不释放）；`Lizen_读并释放Utf8指针` 先转文本再立即调用一次 `@lizen_string_free` 防泄漏。明确注释 `lizen_sdk_version()` 静态指针与 WS 回调 `event_json` 只读不可释放。
- **封装类 `Lizen客户端`**：提供 `初始化`、`取硬件指纹`、`卡密激活`、`账号注册`、`账号登录`、`卡密充值`、`心跳`、`扣减次数`、`登出`、`校验离线租约`、`连接推送回调`、`断开推送回调`、`销毁`、`取最后状态`、`取最后错误`；`_销毁` 与 `销毁` 严格先 `lizen_ws_disconnect`（等待线程 join）→ 清空回调指针 → `lizen_client_free`；所有失败路径都读取并释放 `out_err_json`，成功路径读取并释放 `out_json`，无泄漏、无双释放。
- **WS 回调纪律**：示范 `推送事件回调(event_json, user_data)` 只把 `event_json` 拷贝为 EPL 文本，不释放；只设置 `g_已踢下线` 标志，由界面线程的时钟周期事件安全销毁并降级业务，不在回调线程重入生命周期 API。
- **示范与错误处理**：`example_main.e.txt` 展示 `#引号` 构造配置 JSON、初始化、HWID、卡密激活并消费权益载荷、WS 回调子程序指针 `&推送事件回调`、时钟周期心跳以及按全部状态码分层的 `Lizen_处理错误`（含 `-6` 踢下线、`-10` 回拨、`-9` HWID、`-11` 无会话等）。
- **README**：给出 `rustup target add i686-pc-windows-msvc` 与 `cargo build -p lizen-sdk-core --release --target i686-pc-windows-msvc` 构建 32 位 DLL、复制到工程目录、EasyLanguage IDE 导入步骤、cdecl `@` 说明，以及防通用 DLL 替换（自编译/重命名导出/去符号/LTO/哈希与 Authenticode 校验、公钥拆片、服务端云函数/远程变量多点数据耦合）建议。

### 2.5 自动化验收工具

- **`verify_abi_parity.py`**：解析 `lizen_core.h` 得到 16 个函数名与 13 个状态码整数值；校验 C++ `lizen.hpp` 函数与枚举值；Python `_ffi.py` 全部 16 个 `argtypes`/`restype` 存在、`lizen_string_free` 使用 `c_void_p`、无 `POINTER(c_char_p)`/`restype = c_char_p`、`c_void_p` 输出槽数量达标，且 `errors.py` 13 值一致；C# `NativeMethods.cs` 16 个 `DllImport` 均含 `CallingConvention.Cdecl`、所有含 `bool` 的声明行均有 `UnmanagedType.I1` 且无 `UnmanagedType.Bool`，`LizenStatus.cs` 13 值一致；易语言 16 个 `.DLL命令` 均使用 `lizen_sdk_core.dll` 与 `@` 前缀，13 个 `.常量` 数值一致。任一失败即打印原因并非零退出。
- **`run_e2e.py`**：检查（缺失时自动 `cargo build -p lizen-server -p lizen-sdk-core`）并使用 `target/debug/lizen` 与 `target/debug/liblizen_sdk_core.{dylib,so,dll}`；`tempfile.mkdtemp` 中执行 `lizen init --write-env` 初始化独立 SQLite 并读取主密钥；取随机空闲本地端口启动 `lizen serve --cookie-secure=false`；`urllib` 管理员登录拿 challenge + TOTP secret，标准库实现 RFC 6238（HMAC-SHA1/30s/6 位）完成 `/api/v1/admin/auth/2fa/enroll`；创建 hybrid + websocket + strict HWID 应用并批量签发 8 个 usage_count 卡密；随后依次执行：1) ABI parity；2) Python 单元测试；3) Python 真实 E2E；4) `cc -std=c11 -Wall -Wextra -Werror` 编译运行 `c_basic.c`；5) `c++ -std=c++17 -Wall -Wextra -Werror` 编译运行 `cpp_e2e.cpp` 与 `cpp_lifecycle.cpp`；6) 存在 `dotnet` 时执行 `dotnet test sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj`，否则精确打印 `C# dotnet test skipped (dotnet CLI not installed on this host)`。子进程环境以 `LIZEN_SDK_CORE_LIB` 指向该原生库；`finally` 中 `terminate`→必要时 `kill` 回收服务进程并 `shutil.rmtree` 删除临时目录。
- **残留检查**：验收后确认无 `lizen serve` 进程、无 `lizen-t08-e2e-*` 临时目录、`sdks/` 下无 `__pycache__`/`.pyc`。

---

## 3. 交付前验收命令与完整输出

以下命令均在仓库根目录执行；`python3` 为本机 Python 3.9.6，`cc`/`c++` 为 Apple Clang。所有命令退出码均为 `0`。

### 3.1 `export PATH="$HOME/.cargo/bin:$PATH" && git diff --name-only main`

> 说明：以下列表为将 `sdks/**` 与本报告 `docs/tasks/T08-report.md` 全部加入暂存区后执行 `git diff --name-only main` 的输出（覆盖全部 31 个改动文件）。

```text
docs/tasks/T08-report.md
sdks/README.md
sdks/cpp/CMakeLists.txt
sdks/cpp/README.md
sdks/cpp/examples/c_basic.c
sdks/cpp/examples/cpp_lifecycle.cpp
sdks/cpp/include/lizen.hpp
sdks/cpp/tests/cpp_e2e.cpp
sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj
sdks/csharp/Lizen.Sdk.Tests/LizenSdkTests.cs
sdks/csharp/Lizen.Sdk/Lizen.Sdk.csproj
sdks/csharp/Lizen.Sdk/LizenClient.cs
sdks/csharp/Lizen.Sdk/LizenClientHandle.cs
sdks/csharp/Lizen.Sdk/LizenConfig.cs
sdks/csharp/Lizen.Sdk/LizenException.cs
sdks/csharp/Lizen.Sdk/LizenStatus.cs
sdks/csharp/Lizen.Sdk/NativeMethods.cs
sdks/csharp/README.md
sdks/epl/LizenSDK.e.txt
sdks/epl/README.md
sdks/epl/example_main.e.txt
sdks/python/README.md
sdks/python/lizen/__init__.py
sdks/python/lizen/_ffi.py
sdks/python/lizen/client.py
sdks/python/lizen/errors.py
sdks/python/pyproject.toml
sdks/python/tests/test_e2e.py
sdks/python/tests/test_unit.py
sdks/run_e2e.py
sdks/verify_abi_parity.py
```

### 3.2 `cargo build -p lizen-server -p lizen-sdk-core`

```text
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
   Compiling lizen-sdk-core v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 29.59s
```

### 3.3 `python3 sdks/verify_abi_parity.py`

```text
[OK] parsed lizen_core.h: 16 exported functions, 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: 16 prototypes + 13 status values + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: 16 DllImports + Cdecl + UnmanagedType.I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: 16 @cdecl DLL commands + 13 constants
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, C# bool marshalling + EPL @cdecl + Python pointer release verified
```

### 3.4 `python3 sdks/run_e2e.py`

```text
[setup] lizen binary: /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/lizen
[setup] sdk core lib: /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/liblizen_sdk_core.dylib
[setup] temp dir: /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg
$ lizen init --email admin@example.com --password <redacted> --database-url sqlite:///var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/lizen.sqlite?mode=rwc --write-env /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/lizen.env
initialized admin@example.com and wrote /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/lizen.env
$ /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/lizen serve --database-url sqlite:///var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/lizen.sqlite?mode=rwc --master-key <redacted> --bind 127.0.0.1:55742 --cookie-secure=false
[setup] server pid 98120 listening on http://127.0.0.1:55742
[setup] /healthz OK
[setup] admin login + RFC 6238 TOTP 2FA enrollment OK
[setup] created app 01a2a2eb-bdf6-7742-a0e2-8b3e8e99d7c6 (hybrid, websocket, strict HWID)
[setup] minted 8 test license keys (plan=quota, grant_uses=10)

=== [1/6] ABI parity (verify_abi_parity.py) ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/verify_abi_parity.py
[OK] parsed lizen_core.h: 16 exported functions, 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: 16 prototypes + 13 status values + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: 16 DllImports + Cdecl + UnmanagedType.I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: 16 @cdecl DLL commands + 13 constants
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, C# bool marshalling + EPL @cdecl + Python pointer release verified

=== [2/6] Python offline unit tests ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 -m unittest discover -s sdks/python/tests -p test_unit.py
.........
----------------------------------------------------------------------
Ran 9 tests in 1.255s

OK

=== [3/6] Python SDK real-server E2E ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/python/tests/test_e2e.py
[PASS] protocol_version=1, sdk_version=lizen-sdk-core/0.1.0
[PASS] collect_hwid_json returned 5 hashed factors
[PASS] activate_key -> plan=quota status=active remaining_uses=10 offline_lease=974 bytes
[PASS] heartbeat x2 rotated rotation_seq 0 -> 1 -> 2
[PASS] consume_usage(2) -> remaining_uses=8
[PASS] WebSocket kick callback fired in 14.8ms (<500ms)
[PASS] post-kick heartbeat -> NoSessionError(-11, NO_SESSION)
[PASS] ws_disconnect returned after join; callback refs released; idempotent
[PASS] verify_offline_lease ok (HWID matched)
[PASS] verify_offline_lease rollback -> ClockRollbackError(-10, CLOCK_ROLLBACK)
[PASS] verify_offline_lease on other device -> HwidMismatchError(-9, HWID_MISMATCH)
[PASS] register_account -> subject 01a2a2eb-d4fe-750d-90ef-506ce02703eb
[PASS] recharge_key (password mode) ok
[PASS] login_account -> session issued (rotation_seq=0)
[PASS] recharge_key (session mode) ok
[PASS] logout ok; post-logout heartbeat -> NoSessionError(-11)
[PASS] context manager released handle; close() idempotent
Python SDK E2E PASSED

=== [4/6] C11 example compile (-Wall -Wextra -Werror) + real run ===
$ /usr/bin/cc -std=c11 -Wall -Wextra -Werror -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/examples/c_basic.c -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/c_basic
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/c_basic
[c_basic] protocol_version=1 sdk_version=lizen-sdk-core/0.1.0
[c_basic] hwid_json_bytes=300
[c_basic] entitlement plan=quota status=active expires_at_ms=null remaining_uses=10
[c_basic] heartbeat rotation_seq=1
[c_basic] logout ok: {"logged_out":true}
[c_basic] C11 example PASSED

=== [5/6] C++17 E2E compile (-Wall -Wextra -Werror) + real run ===
$ /usr/bin/c++ -std=c++17 -Wall -Wextra -Werror -pthread -I /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/include -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/tests/cpp_e2e.cpp -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/cpp_e2e
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/cpp_e2e
[PASS] protocol_version=1, sdk_version=lizen-sdk-core/0.1.0
[PASS] Config::to_json strict escaping round-trip (quotes/backslash/newline/control)
[PASS] collect_hwid_json returned hashed factors including custom:device
[PASS] activate_key -> plan=quota status=active remaining_uses=10 offline_lease=974 bytes
[PASS] heartbeat x2 rotated rotation_seq 0 -> 1 -> 2
[PASS] consume_usage(2) -> remaining_uses=8
[PASS] WebSocket kick callback fired in 9ms (<500ms)
[PASS] post-kick heartbeat -> Exception(LIZEN_ERR_NO_SESSION=-11, NO_SESSION)
[PASS] ws_disconnect joined background thread and is idempotent
[PASS] verify_offline_lease ok (HWID matched)
[PASS] verify_offline_lease rollback -> Exception(LIZEN_ERR_CLOCK_ROLLBACK=-10)
[PASS] verify_offline_lease on other device -> Exception(LIZEN_ERR_HWID_MISMATCH=-9)
[PASS] register_account -> subject 01a2a2ec-17a1-766d-8c72-daad51a7761a
[PASS] recharge_key (password mode) ok
[PASS] login_account -> session issued (rotation_seq=0)
[PASS] recharge_key (session mode) ok
[PASS] logout ok; post-logout heartbeat -> NO_SESSION (-11)
C++17 SDK E2E PASSED (all 16 C ABI exports exercised)
$ /usr/bin/c++ -std=c++17 -Wall -Wextra -Werror -pthread -I /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/include -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/examples/cpp_lifecycle.cpp -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/cpp_lifecycle
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg/cpp_lifecycle
activated: plan=quota status=active remaining_uses=10 expires_at_ms=0
heartbeat rotation_seq=1
logout logged_out=true
C++17 lifecycle example finished

=== [6/6] C#/.NET 8 tests ===
C# dotnet test skipped (dotnet CLI not installed on this host)

ALL T08 E2E STAGES PASSED
[teardown] terminating lizen-server pid 98120
[teardown] lizen-server exit code: 0
[teardown] temp dir removed: /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-k1z9qfrg
[teardown] platform=Darwin python=3.9.6 no residual server or temp files
```

### 3.5 `cargo test --workspace --quiet`

```text
running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 11.78s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 20 tests
....................
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s


running 23 tests
.......................
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.63s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.54s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 9 tests
.........
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 9.13s


running 3 tests
...
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s


running 13 tests
.............
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.54s


running 11 tests
...........
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.33s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 3.6 额外残留与质量检查输出

```text
$ pgrep -fl 'lizen serve' || echo 'NO_LIZEN_SERVE_PROCESS'
NO_LIZEN_SERVE_PROCESS

$ python3 - <<'PY'  # 检查系统临时目录中的 lizen-t08-e2e-* 残留
...
RESIDUAL_T08_TEMP_DIRS=[]

$ find sdks -name '__pycache__' -o -name '*.pyc'
（无输出）

$ git diff --check main
（无输出）
```

- `cargo build`、C11/C++17 严格编译（`-Wall -Wextra -Werror`）均零警告、零错误。
- Python 单元测试 9 项、Python 真实 E2E、C11 示例、C++17 E2E、C++17 生命周期示例全部通过；Python 真实 E2E 的 WebSocket `kick` 回调在 **14.8ms** 内触发，C++17 E2E 在 **9ms** 内触发，均满足 **<500ms** 断言；离线租约回拨准确返回 `-10 CLOCK_ROLLBACK`、换设备准确返回 `-9 HWID_MISMATCH`。
- `run_e2e.py` 退出码 `0`，`[teardown]` 明确显示服务进程退出码 0、临时目录已删除；额外检查确认无残留 `lizen serve` 进程与 `lizen-t08-e2e-*` 临时目录。
- C#（本机无 dotnet）与易语言（本机无 IDE）未做本地运行编译；两者已通过 `verify_abi_parity.py` 的 ABI/封送/cdecl/常量静态一致性检查，并保留供 T09 CI 执行 `dotnet test` 的完整零 NuGet 测试工程与易语言 32 位构建/导入说明。
