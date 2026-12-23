# T08 交付报告：多语言薄封装 SDK（C/C++、C#/.NET、Python、易语言）与跨语言真实联调

- **分支**：`feat/t08-sdks`（基于 `main` 切出；包含初版提交 `00af6ae`、独立子代理审计修复提交 `25cfc5e` 与总架构师复审 3 项修复提交）
- **状态**：完成。三大子代理审计发现与总架构师复审 3 项问题均已修复；本机可执行验收命令全部退出码 `0`、零错误、零警告、无残留服务进程或临时目录
- **修改范围**：仅 `sdks/**` 与 `docs/tasks/T08-report.md`；未修改 `web/**`、`crates/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md` 或任何未授权文件
- **本机环境**：macOS arm64、Apple Clang、Python 3.9.6；未安装易语言 IDE。系统 PATH 无 `dotnet`，因此主验收脚本按任务书打印 skip；另使用便携 .NET SDK **8.0.100** 在临时副本中实际完成 C# `dotnet build -warnaserror`、`dotnet test` 与 `run_e2e.py` 第 6 阶段验证（见 §3.6）

---

## 1. 改动清单（32 个文件，均在 Allowed Paths 内）

| 路径 | 类型 | 说明 |
|---|---|---|
| `sdks/README.md` | 新增/更新 | 四大语言 SDK 总览、平台/构建命令、快速对照表、统一 ABI 契约、支持 MSVC 的 E2E 说明 |
| `sdks/verify_abi_parity.py` | 新增/更新 | 解析 `lizen_core.h` 完整签名；按 AST/结构化校验 4 语言 16 函数与 13 状态码的精确类型；新增易语言基础语法检查（禁止 `如果真 ... 否则`、单变量名 `.判断开始/.判断`）；内置 12 个负向变异自测，全部必须被拒绝 |
| `sdks/run_e2e.py` | 新增/更新 | 零依赖一键真实联调：临时 SQLite + 随机端口 `lizen serve --cookie-secure=false` + `urllib`/RFC 6238 TOTP 2FA；密钥仅走环境变量；端口竞争重试；`PYTHONDONTWRITEBYTECODE=1`；Windows MSVC 编译分支；`finally` 回收进程和临时目录 |
| `sdks/cpp/include/lizen.hpp` | 新增/更新 | Header-only C++17 RAII：`Status`/`Error`/`Exception`/`Config`（严格 RFC 8259 转义）/`OwnedCString`（volatile 清零）/`Client`；回调线程 `thread_local` 重入防护；`ws_disconnect()` 仅在 `LIZEN_OK` 时释放回调槽 |
| `sdks/cpp/CMakeLists.txt` | 新增/更新 | `lizen::cpp` INTERFACE target；优先静态库（`.a`/`.lib`），兼容动态库/Windows import lib；按平台附带 macOS/Linux/Windows 系统库 |
| `sdks/cpp/examples/c_basic.c` | 新增/更新 | 纯 C11 示例：create → collect_hwid → activate（消费权益字段）→ heartbeat → logout → free；可选 env 独立拼接 + UTF-8 校验 |
| `sdks/cpp/examples/cpp_lifecycle.cpp` | 新增/更新 | C++17 示例：Config、激活权益载荷、心跳、`kick` 回调、登出；捕获状态声明顺序保证析构安全 |
| `sdks/cpp/tests/cpp_e2e.cpp` | 新增/更新 | 真实服务端 E2E：全部 16 个 C ABI 能力、WS `kick` ≤500ms、回拨 `-10`/换设备 `-9`、账号全流程；`WsDisconnectGuard` 防异常路径 UAF；回调内验证重入返回 `LIZEN_ERR_INVALID_ARG`；`found` 标志断言；按回调时间戳判 500ms |
| `sdks/cpp/README.md` | 新增/更新 | 编译/静态链接/`strip` 硬化建议、平台系统库与 MSVC E2E 说明、10 行快速上手 |
| `sdks/python/pyproject.toml` | 新增 | PEP 621 包定义，`requires-python = ">=3.9"`，`dependencies = []` |
| `sdks/python/lizen/errors.py` | 新增 | `LizenStatus(IntEnum)` 13 个状态码、`LizenError` 细分子类、`error_from_json` |
| `sdks/python/lizen/_ffi.py` | 新增/更新 | 标准库 ctypes：动态库发现、16 个精确原型、`c_void_p` 输出槽；`call_json` 先对两槽读取字节并在 `finally` 双释放后再解码/解析 |
| `sdks/python/lizen/client.py` | 新增/更新 | `LizenConfig` dataclass；`LizenClient` 上下文管理器/幂等 `close()`/`__del__`；关闭不持业务锁跨 join（`_inflight` 计数等待在途 RPC）；回调线程重入 `close/ws_connect/ws_disconnect` 抛 `REENTRANT`；int64 范围校验；WS 回调强引用与 `BaseException` 兜底 |
| `sdks/python/lizen/__init__.py` | 新增 | 公共符号、异常类与 `protocol_version()`/`sdk_version()` 导出及版本号 |
| `sdks/python/tests/test_unit.py` | 新增/更新 | 10 项离线单测：版本、13 状态映射、异常映射、空库/非法配置、配置转义、离线 HWID、上下文管理器幂等释放、int64 越界拒绝、回调线程重入拒绝；缺少原生库直接失败而非跳过 |
| `sdks/python/tests/test_e2e.py` | 新增/更新 | 真实 `lizen-server` Python 全量 E2E（含 WS 500ms 踢下线、租约回拨/HWID 不匹配、账号生命周期），新增 `close()` 与回调内业务调用并发无死锁回归 |
| `sdks/python/README.md` | 新增/更新 | 快速上手、ctypes 内存/GC/重入/死锁修复说明、Nuitka/Cython 硬化接入提示 |
| `sdks/csharp/Lizen.Sdk/Lizen.Sdk.csproj` | 新增 | `net8.0`、Nullable/ImplicitUsings、`IsAotCompatible=true`、`AllowUnsafeBlocks=false`、零第三方 NuGet |
| `sdks/csharp/Lizen.Sdk/LizenStatus.cs` | 新增 | 13 个枚举值与 C ABI 精确一致 |
| `sdks/csharp/Lizen.Sdk/LizenException.cs` | 新增/更新 | `Status`/`ErrorCode`/`Message`；`JsonDocument`（AOT 安全）解析错误 JSON；`FromNative` |
| `sdks/csharp/Lizen.Sdk/LizenConfig.cs` | 新增 | 强类型配置；`Utf8JsonWriter`/`ArrayBufferWriter` 无反射序列化 |
| `sdks/csharp/Lizen.Sdk/NativeMethods.cs` | 新增 | 16 个 `[DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]`；每个 `bool` 参数独立 `[MarshalAs(UnmanagedType.I1)]`；UTF-8 `byte[]+\0`；`TakeString` finally 释放；`VerifyNativeLibrarySha256` 固定时间比对 |
| `sdks/csharp/Lizen.Sdk/LizenClientHandle.cs` | 新增 | `SafeHandle` 子类；`ReleaseHandle()` 调用 `lizen_client_free(handle)` |
| `sdks/csharp/Lizen.Sdk/LizenClient.cs` | 新增/更新 | `IDisposable` + 终结器；全部能力；`DangerousAddRef/Release`；回调委托强字段保持到 `lizen_ws_disconnect` 与 `_handle.Dispose()`（含 `lizen_client_free`）都返回之后；`ws_disconnect` 非零时保留委托；新增 `[ThreadStatic] _wsCallbackDepth` 回调线程重入防护（生命周期 API 抛 `REENTRANT`，`DisposeCore` 直接返回）；`try/catch` 吞宿主异常；密钥/密码字节数组清零 |
| `sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj` | 新增/更新 | 零 NuGet 控制台测试运行器；设置 `<VSTestTargets>$(MSBuildProjectDirectory)/VSTest.targets</VSTestTargets>` |
| `sdks/csharp/Lizen.Sdk.Tests/VSTest.targets` | 新增 | 在 SDK 内置 `Microsoft.TestPlatform.targets` 之后导入的自定义 `VSTest` target，使用 `$(DOTNET_HOST_PATH)` 执行控制台运行器并透传退出码 |
| `sdks/csharp/Lizen.Sdk.Tests/LizenSdkTests.cs` | 新增 | 状态值、JSON 转义、库 SHA-256 校验、P/Invoke 冒烟测试（14 项 PASS） |
| `sdks/csharp/README.md` | 新增/更新 | 快速上手、NativeAOT、DLL 完整性校验、封送/生命周期/终结器说明、`VSTestTargets` 测试说明 |
| `sdks/epl/LizenSDK.e.txt` | 新增/更新 | 易语言模块源码：`.版本 2` + 13 `.常量` + 16 个带 `@` cdecl 的 `.DLL命令` + Win32 转码封装 + `Lizen客户端` 类；带 `否则` 的分支修正为合法 `如果 (...) ... 否则 ... 如果结束`；明确 32 位 cdecl→stdcall 回调栈平衡差异与桥接要求 |
| `sdks/epl/example_main.e.txt` | 新增/更新 | 易语言完整接入示范：配置构造、激活、时钟心跳（32 位默认推荐 HTTP 心跳轮询）、全部错误码处理；`.判断开始 (状态码 ＝ #LIZEN_ERR_INVALID_ARG)` / `.判断 (状态码 ＝ #LIZEN_ERR_...)` 合法逻辑条件；`kick` 按 JSON 字段文本精确匹配；WS 回调改为经 32 位 `cdecl→stdcall` 桥接跳板指针的可选示例（不再直接传 `&推送事件回调`） |
| `sdks/epl/README.md` | 新增/更新 | 中文保姆级说明：`rustup target add i686-pc-windows-msvc`、32 位 DLL 构建、IDE 导入、cdecl `@`、防 DLL 替换与重命名导出建议；新增 §1.3 32 位 cdecl/stdcall 回调栈平衡与默认 HTTP 轮询/桥接跳板说明 |
| `docs/tasks/T08-report.md` | 新增/更新 | 本报告与完整验收输出 |

未修改 `web/**`、`crates/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`clippy.toml` 及 `docs/` 下其他任何文件。

---

## 2. 各语言安全封装设计要点

### 2.1 C / C++17（Header-only RAII + 严格 JSON 转义 + 敏感缓冲区清零）

- **薄封装**：`lizen.hpp` 仅 `#include "lizen_core.h"` 和 C++17 标准头，不包含任何密码学/网络/HWID 实现；全部 16 个导出函数都经由类型化方法调用。
- **状态与错误**：`enum class Status : int32_t` 与 13 个 `LizenStatus` 数值一一对应；`struct Error { Status, code, message }`；`class Exception : public std::runtime_error` 携带 `status()/code()/message()`，从 C ABI `{status,code,message}` 错误 JSON 解析（支持 JSON 字符串转义与 `\uXXXX`/代理对）。
- **严格 RFC 8259 序列化**：`Config::to_json()` 转义 `"`、`\`、`\b\f\n\r\t`，其余 C0 控制字符输出 `\u00xx`；逐序列校验 UTF-8（拒绝过长编码/代理区/越界码点），非法字节替换为 `\ufffd`，不做裸字符串拼接。子代理额外用 Python `json.loads(strict=True)` 验证了合法多字节/控制字符、孤立续字节、截断、过长编码、代理区与越界序列均生成合法 JSON。
- **内存清零与 exactly-once 释放**：`detail::OwnedCString` 持有 `out_json`/`out_err_json`，析构时先将缓冲区（含 NUL）通过 `volatile unsigned char*` 清零，再调用一次 `lizen_string_free`；移动语义保证不双重释放。`lizen_sdk_version()` 静态指针与 WS 回调 `event_json` 临时只读指针绝不构造 `OwnedCString`。成功/失败路径统一走 `detail::finish_json`，两个输出槽无论是否为空都会各自释放一次。
- **回调安全与析构顺序**：`ws_connect` 先调用 `lizen_ws_disconnect`（等待旧线程 join）再释放旧槽；新回调槽在堆上分配并以 `user_data` 传入，`extern "C"` trampoline 内 `try { ... } catch (...)` 吞掉所有宿主异常。`ws_disconnect()` 与 `~Client()` 严格按 **`lizen_ws_disconnect`（join 返回）→ 释放回调槽 → `lizen_client_free`** 执行，避免 UAF。`ws_disconnect()` 仅当 `lizen_ws_disconnect` 返回 `LIZEN_OK` 时才 `callback_slot_.reset()`，非零状态保留回调槽直到析构阶段 `lizen_client_free` 完成。`Client` 不可拷贝、支持移动（移动 `unique_ptr` 槽保持堆地址不变）。
- **回调重入防护（审计修复）**：trampoline 用 `thread_local` 标记当前线程处于回调；回调线程调用 `ws_connect` 抛 `Exception(code="REENTRANT")`，调用 `ws_disconnect()` 返回 `LIZEN_ERR_INVALID_ARG` 且不释放回调槽；从回调内销毁 `Client` 时选择泄漏而非销毁正在执行的 `std::function`。`cpp_e2e.cpp` 打开旧监听时用 RAII `WsDisconnectGuard` 并把捕获状态声明在 guard 之前，任何异常路径都先 join 再析构捕获对象；`cpp_lifecycle.cpp` 把 `kicked` 声明移到 `client` 之前。
- **测试强度改进（审计修复）**：`cpp_e2e.cpp` 在回调内按 `command=="kick"` 过滤并用 `steady_clock` 记录回调到达时刻，仅在回调时间戳差 <500ms 时通过（避免 HTTP/调度延迟造成误报）；`rotation_seq`/`remaining_uses` 使用带 `found` 标志的断言；新增 `expires_at_ms` 字段存在断言；`c_basic.c` 两个可选环境变量独立拼接并校验 UTF-8。
- **构建与硬化**：`CMakeLists.txt` 声明 `lizen::cpp` INTERFACE target，优先探测静态库（`.a`/`.lib`）再回退动态库/Windows import lib（`lizen_sdk_core.dll.lib`/`liblizen_sdk_core.dll.a`）；macOS 附带 `Security`/`CoreFoundation`，Linux 附带 `pthread/dl/m`，Windows 附带 `ws2_32/bcrypt/userenv/advapi32/ntdll/crypt32/secur32`。`run_e2e.py` 在 Windows 优先使用 MSVC `cl.exe`（`/std:c11`、`/std:c++17`、`/W4 /WX`、显式 `.lib` 与系统库），否则走 GNU 参数并附加 Winsock/系统库。README 给出静态链接、LTO、`strip`、公钥拆片与签名校验建议。

### 2.2 Python 3.9+（纯标准库 ctypes、`c_void_p` 释放指针、回调强引用防 GC）

- **零依赖与版本兼容**：`pyproject.toml` 为 PEP 621，`requires-python = ">=3.9"`、`dependencies = []`；全部 Python 文件使用 `from __future__ import annotations` 与 `typing.List/Dict/Optional`，实测环境为 Python 3.9.6；无第三方包。
- **动态库发现**：`LIZEN_SDK_CORE_LIB`（权威覆盖，不静默回退）→ 包内 `lizen/lib/` → 仓库 `target/release` → `target/debug`，按平台匹配 `.dylib`/`.so`/`.dll`。
- **16 个精确原型**：`_configure(lib)` 为全部 16 个函数显式设置 `argtypes`/`restype`；所有输出槽与 `lizen_string_free` 使用 `ctypes.c_void_p`/`POINTER(ctypes.c_void_p)`，需释放的返回/输出指针没有任何 `c_char_p`。`verify_abi_parity.py` 用 `ast` 精确比对由头文件推导出的每个参数与返回类型（包括 `LizenClient**`、`char**`、`c_bool`、`c_int64`、回调类型与 `uint8_t`）。
- **指针释放（审计修复）**：`call_json` 先快照两个输出指针，`try` 中分别 `ctypes.string_at` 读取原始字节，`finally` 中只要非空就分别调用一次 `lizen_string_free`，之后才解码/解析 JSON；即使首个槽解码异常或 native 损坏，两个槽也都已释放。`read_static` 只读不释放（用于 `lizen_sdk_version` 与回调 `event_json`）。
- **异常体系**：`LizenStatus(IntEnum)` 13 项精确映射；`LizenError(status, code, message)` 与 12 个非 OK 具体子类（`InvalidArgumentError`、`NetworkError`、`TlsPinMismatchError`、`CryptoVerifyError`、`ServerError`、`SessionKickedError`、`LeaseInvalidError`、`LeaseExpiredError`、`HwidMismatchError`、`ClockRollbackError`、`NoSessionError`、`InternalPanicError`）；`error_from_json` 自动构造具体子类。
- **死锁修复与生命周期（审计修复）**：`close()` 不再持有业务调用锁等待 WS join。它先在状态条件变量下设置 `_closing=True`、取出句柄，释放锁后调用 `lizen_ws_disconnect` 等待 join，再等待已进入的 `_inflight` 业务 RPC 归零，最后清空回调强引用并 `lizen_client_free`；`_call_json` 在 `_closing` 后立即以 `CLOSED` 失败而不是阻塞。回调线程的普通业务调用在正常期间可用，关闭期间快速失败，不再与 `close()` 形成确定性死锁。`test_e2e.py` 新增真实服务端回归：回调线程在 `kick` 后延迟 150ms 调用 `collect_hwid_json()`，主线程并发 `close()` 必须在 2s 内完成且回调结束。
- **回调重入与 GC 保护**：trampoline 在 `try/except BaseException` 中调用用户回调并在共享 `_WsCallbackState.active` 计数当前回调线程；从回调线程调用 `close()/ws_connect()/ws_disconnect()` 在触碰锁/强引用前抛 `InvalidArgumentError(code="REENTRANT")`，不会清空正在执行的 `CFUNCTYPE` 或释放句柄。回调期间 `_ws_callback`/`_ws_user_callback` 保持强引用，只有 `lizen_ws_disconnect` 返回且状态为 0 后才清空；失败时保留引用待后续 `client_free/dispose` join。
- **int64 范围校验（审计修复）**：`consume_usage(amount)`、`verify_offline_lease(high_water_ts, max_rollback_jitter_secs)` 统一检查 `[-2^63, 2^63-1]`，越界抛 `OverflowError`，防止 `ctypes.c_int64` 静默回绕（尤其 `high_water_ts=2**63` 回绕为负数从而关闭回拨检测）。
- **测试**：`test_unit.py` 10 项离线单测（缺少原生库直接 `AssertionError` 失败，不再整类 skip）；`test_e2e.py` 覆盖激活权益载荷、两次心跳轮换、扣次、WS `kick` <500ms、踢后 `-11`、`ws_disconnect` 幂等与引用清空、离线租约验签、回拨 `-10`、换设备 `-9`、账号注册/密码充值/登录/会话充值/登出、`close()` 并发回调业务调用无死锁回归。

### 2.3 C# / .NET 8（SafeHandle、CallingConvention.Cdecl、UnmanagedType.I1、NativeAOT 无反射序列化、库 SHA-256 校验）

- **项目配置**：`Lizen.Sdk.csproj` 为 `net8.0`、`<Nullable>enable</Nullable>`、`<ImplicitUsings>enable</ImplicitUsings>`、`<IsAotCompatible>true</IsAotCompatible>`、`<AllowUnsafeBlocks>false</AllowUnsafeBlocks>`；零第三方 NuGet 依赖；仅对必须使用的经典 `[DllImport]` 抑制 `SYSLIB1054` 分析器建议。实际用便携 .NET SDK 8.0.100 执行 `dotnet build -c Release -warnaserror`：**0 警告、0 错误**。
- **P/Invoke 对齐**：`NativeMethods.cs` 对 16 个导出全部声明 `[DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]`；每个 `bool` 参数独立 `[MarshalAs(UnmanagedType.I1)]`（1 字节 C99 `_Bool`）；`NativePushCallback` 为 `[UnmanagedFunctionPointer(CallingConvention.Cdecl)]` 的 `void(IntPtr, IntPtr)`。`verify_abi_parity.py` 逐参数校验库名、`ExactSpelling`、返回类型、参数数量/顺序/类型与每个 `bool` 的独立 `I1` 标记。
- **输出所有权**：所有输出槽为 `out IntPtr`，`TakeString(IntPtr)` 用 `Marshal.PtrToStringUTF8` 读取并在 `finally` 中调用一次 `lizen_string_free`；静态 `lizen_sdk_version()` 与 WS 回调 `eventJson` 不经过 `TakeString`。密钥/密码输入字节数组在 `finally` 中用 `CryptographicOperations.ZeroMemory` 清零。
- **SafeHandle、终结与委托生命周期（审计修复）**：`LizenClientHandle : SafeHandle` 在 `ReleaseHandle()` 中调用 `lizen_client_free(handle)`；`CallJson` 使用 `DangerousAddRef`/`DangerousRelease`。`LizenClient` 新增终结器，`Dispose()`/终结器统一走 `DisposeCore()`：在 `_wsLock` 下先 `lizen_ws_disconnect`，再在 `finally` 中 `_handle.Dispose()`（同步执行 `lizen_client_free`/join 剩余 WS 线程），**最后**才把 `_callback` 置 `null`；`WsConnect`/`WsDisconnect` 在 `lizen_ws_disconnect` 返回非零时保留旧/新委托而不是提前丢弃。回调内部 `try/catch` 吞掉所有托管异常。
- **回调线程重入防护（总架构师复审修复）**：`LizenClient` 增加 `[ThreadStatic] private static int _wsCallbackDepth;`，回调 trampoline 首次进入时 `_wsCallbackDepth++`、在 `finally` 中 `_wsCallbackDepth--`。回调线程上调用 `WsConnect`/`WsDisconnect` 在拿锁前即抛出 `new LizenException(LizenStatus.LIZEN_ERR_INVALID_ARG, "REENTRANT", ...)`；`DisposeCore()` 检测到 `_wsCallbackDepth > 0` 直接返回，避免在回调执行中销毁句柄与委托（`Dispose()` 仅在真正 dispose 后 `GC.SuppressFinalize`）。
- **NativeAOT 无反射序列化**：`LizenConfig.ToJson()` 使用 `Utf8JsonWriter` + `ArrayBufferWriter<byte>` 直接输出 JSON；错误解析使用 `JsonDocument`；无 `JsonSerializer` 反射使用；实测构建的 trim/AOT 分析器无警告（`PublishAot` 发布流程未在本机执行）。
- **库完整性校验**：`NativeMethods.VerifyNativeLibrarySha256` 仅接受 64 位小写 hex，解析为 32 字节后使用 `CryptographicOperations.FixedTimeEquals`；错误/大写/畸形摘要、缺失文件、空路径均返回 `false`。
- **测试项目（审计修复）**：保持零第三方 NuGet 依赖的零依赖控制台测试运行器。csproj 设置 `<VSTestTargets>$(MSBuildProjectDirectory)/VSTest.targets</VSTestTargets>`；`VSTest.targets` 在 .NET SDK 的 `Microsoft.TestPlatform.targets` 之后导入并定义 `VSTest` target（用 `$(DOTNET_HOST_PATH)` 或 `dotnet` 执行 `$(TargetPath)`），因此 `dotnet test` 真正构建并运行测试运行器且透传退出码。实测 `dotnet test` 输出 14 项 `[PASS]`、`C# SDK tests PASSED`、退出码 0；在临时副本故意破坏一个断言后 `dotnet test` 退出码 1。

### 2.4 易语言（16 个 `@` 前缀 cdecl `.DLL命令` + Win32 GBK↔UTF-8 转码封装）

- **标准文本源码**：`LizenSDK.e.txt` 为 UTF-8 文本，`.版本 2`，含 13 个 `.常量` 与 16 个 `.DLL命令`；每条 `lizen_*` 声明统一 `"lizen_sdk_core.dll"` 且导出名带 `@` 前缀（cdecl）；kernel32 的 stdcall 命令不加 `@`。`verify_abi_parity.py` 精确校验 DLL 名大小写、`@` 前缀、命令名/导出名一致、每个函数的参数数量/顺序/类型及输出槽 `参考` 标记、重复声明与 13 个常量，并新增基础语法检查：禁止 `如果真 ... 否则`、禁止单变量名 `.判断开始/.判断`，同时校验 `example_main.e.txt`。
- **32 位类型准确**：指针/句柄/输出槽用 `整数型`，输出槽 `参考`，`bool` 用 `逻辑型`，`int64_t` 用 `长整数型`，`uint8_t` 返回 `字节型`，`void` 用 `无返回值`；转码子程序使用 `字节集`/`文本型`。
- **GBK ↔ UTF-8 转码**：`Lizen_Ansi转Utf8字节集` 用 `MultiByteToWideChar(936,...)` → `WideCharToMultiByte(65001,...)` 并留 NUL；`Lizen_Utf8指针转Ansi文本` 反向转回 GBK 文本（只读，不释放）；`Lizen_读并释放Utf8指针` 先转文本再立即调用一次 `lizen_string_free` 防泄漏。`lizen_sdk_version()` 静态指针与 WS 回调 `event_json` 绝不释放。
- **合法易语言语法（总架构师复审修复）**：`LizenSDK.e.txt` 含 `否则` 的 5 处分支全部改为 `如果 (...) ... 否则 ... 如果结束`（不再混用 `如果真结束`）；`example_main.e.txt` 的 `.判断开始 (状态码)` 与 `.判断 (#LIZEN_ERR_...)` 全部改为 `.判断开始 (状态码 ＝ #LIZEN_ERR_INVALID_ARG)` / `.判断 (状态码 ＝ #LIZEN_ERR_NETWORK)` 等逻辑比较条件。
- **32 位 x86 回调调用约定（总架构师复审修复）**：`LizenSDK.e.txt`、`example_main.e.txt` 与 README §1.3 明确说明：Rust `LizenPushCallback` 为 **cdecl（调用方平栈）**，而易语言普通 `.子程序` 为 **stdcall（被调用方平栈）**，直接传 `&推送事件回调` 到 `lizen_ws_connect` 会栈失衡崩溃。32 位易语言默认推荐 HTTP 心跳轮询模式；若确需 WS 推送，必须经 32 位 `cdecl→stdcall` 桥接跳板子程序（C/汇编桥接 DLL）转发，传入桥接器返回的 cdecl 跳板函数地址。示范中 `桥接回调指针 ＝ 0` 默认不启用 WS 回调，仅保留 `推送事件回调` 签名/逻辑示例。
- **封装类与析构**：`Lizen客户端` 提供 `初始化`、`取硬件指纹`、`卡密激活`、`账号注册`、`账号登录`、`卡密充值`、`心跳`、`扣减次数`、`登出`、`校验离线租约`、`连接推送回调`、`断开推送回调`、`销毁`、`取最后状态`、`取最后错误`；`销毁` 严格先 `lizen_ws_disconnect`（等待线程 join）→ 清空回调指针 → `lizen_client_free`；成功路径读取并释放 `out_json`，失败路径读取并释放 `out_err_json`。
- **示例（复审修复）**：`example_main.e.txt` 保留 `#LIZEN_ERR_SERVER (-5)` 分支、心跳失败传 `g_客户端.取最后错误 ()`、`kick` 判定改为检查 JSON 字段文本 `"command":"kick"`（兼容空格变体）而非全文子串匹配；回调只拷贝 `event_json` 并设置标志，不在回调线程内重入生命周期 API。
- **README**：给出 `rustup target add i686-pc-windows-msvc` 与 `cargo build -p lizen-sdk-core --release --target i686-pc-windows-msvc`、32 位 DLL 复制、IDE 导入步骤、cdecl `@` 说明、§1.3 回调栈平衡与桥接跳板说明，以及防通用 DLL 替换（自编译/重命名导出/去符号/LTO/哈希与 Authenticode 校验、公钥拆片、云函数/远程变量）建议。

### 2.5 自动化验收工具

- **`verify_abi_parity.py`**：解析头文件全部函数声明为 `(return, [(param_name, param_type)])` 并由其推导各语言期望类型；C++ 校验 `enum class Status` 13 值与 16 函数引用；Python 用 `ast.parse` 提取 `lib.<fn>.argtypes/restype` 赋值并逐类型比对（支持 `POINTER(ctypes.c_void_p)`、`PushCallbackType` 等，禁裸 `c_char_p` 输出/返回，重复赋值报错）；C# 逐 DllImport block 校验精确 DLL 名、`Cdecl`、`ExactSpelling`、返回/参数类型、每个 `bool` 自身属性、委托 Cdecl 特性、重复/缺失/多余导出；EPL 逐 `.DLL命令` block 校验参数列表/类型/`参考`/重复与 `.常量`；新增易语言基础语法检查（禁止 `如果真 ... 否则`、单变量名 `.判断开始/.判断`，同时校验 `example_main.e.txt`）。内置 12 个负向变异自测（Python 输出槽改 `c_char_p`、返回类型改 `c_int`、注释 `argtypes`、C# 同行第二个 bool 去 `I1`、错误库名、去 `ExactSpelling`、委托改 StdCall、EPL 重复命令、去 `@`、C++ 状态值改动、EPL `如果真...否则` 非法语法、EPL 单变量 `.判断开始`）全部被拒绝，否则脚本非零退出。
- **`run_e2e.py`（审计修复）**：临时目录 `0700`；`lizen init` 的管理员密码仅通过 `LIZEN_INIT_PASSWORD` 环境变量传递，`lizen serve` 的主密钥仅通过 `LIZEN_MASTER_KEY` 环境变量传递，**argv 与日志均不含明文密钥/密码**；随机端口启动失败自动换端口重试最多 5 次；管理员登录+TOTP enroll 仍全程标准库 `urllib`；创建 hybrid/websocket/strict 应用并签发 8 个卡密；子进程环境设置 `PYTHONDONTWRITEBYTECODE=1`；Windows 优先 MSVC `cl.exe` 编译分支（`/std:c11`、`/std:c++17`、显式 `.lib` + 系统库），POSIX 保持 `cc/c++ -Wall -Wextra -Werror`；`finally` 中终止/必要时强杀服务进程并 `shutil.rmtree` 清理临时目录；第 6 阶段按是否存在 `dotnet` 执行或精确打印 skip 文案。
- **残留检查**：验收后确认无 `lizen serve` 进程、无 `lizen-t08-e2e-*` 临时目录、`sdks/` 下无 `__pycache__`/`.pyc`/`bin`/`obj`、`git diff --check main` 无输出。

### 2.6 独立子代理审计与修复记录

| 审计发现 | 严重度 | 修复与验证 |
|---|---|---|
| Python `close()` 持业务锁跨 WS join 与回调业务调用形成确定性死锁 | P1 | 重构为 `_state_cond` + `_closing` + `_inflight` 计数与回调线程 active 集合；close 不持业务锁 join；新增 `test_e2e.py` 真实服务端 close 并发回归通过；`test_unit.py` 重入测试通过 |
| `verify_abi_parity.py` 多项假阴性（Python c_char_p/restype/注释、C# 同行 bool、EPL 重复等） | P1 | 改为头文件签名推导 + Python AST 精确校验 + C# 参数级解析 + EPL 完整参数/重复校验 + 12 个负向变异自测全部拒绝 |
| C# 自定义 `VSTest` target 被 SDK 内置覆盖，`dotnet test` 不执行运行器 | P1 | 新增 `<VSTestTargets>` + `VSTest.targets` after-import 覆盖；用便携 .NET SDK 8.0.100 实测 `dotnet test` 执行运行器 14 项 PASS/exit 0，故意破坏断言后 exit 1；`run_e2e.py` 第 6 阶段实测通过 |
| C++ Windows CMake/run_e2e 缺少系统库与 MSVC 分支 | P1/P2 | CMake 增加 WIN32 系统库与 import lib 候选；`run_e2e.py` 增加 `cl.exe` `/W4 /WX` 编译/链接路径及 GNU Windows 回退；本机无 Windows 工具链未实机链接 |
| C++ cpp_e2e/cpp_lifecycle 回调捕获对象在异常路径下先于 WS join 析构 | P2 | 新增 `WsDisconnectGuard` RAII 并调整 `kicked` 声明顺序，确保 join 先于捕获对象析构 |
| C# 终结路径委托未强持有、`ws_disconnect` 失败时提前清空 `_callback` | P2 | 新增终结器与 `DisposeCore` 顺序（disconnect → handle.Dispose/free → 清 `_callback`）；`WsConnect`/`WsDisconnect` 在非零状态保留委托；`dotnet build -warnaserror` 0 警告 0 错误、测试通过 |
| Python 回调重入 `close/ws_disconnect` UAF、`c_int64` 回绕、`call_json` 第二槽泄漏、单测 skip、端口 TOCTOU、argv 密钥、pycache | P2/P3 | 分别以 `REENTRANT` 守卫、int64 范围校验、双槽先释放后解码、缺库即失败、5 次端口重试、`LIZEN_INIT_PASSWORD`/`LIZEN_MASTER_KEY` 环境变量、`PYTHONDONTWRITEBYTECODE=1` 修复 |
| 易语言示例漏 `-5` 分支、心跳失败错误为空、`kick` 全文子串误判 | P3 | 补齐 `#LIZEN_ERR_SERVER` 分支、传入 `取最后错误()`、改为匹配 JSON 字段文本 |
| 总架构师复审 P1：易语言 `如果真 ... 否则` 与单变量 `.判断开始 (状态码)` 语法不合法；32 位 x86 cdecl/stdcall 回调平栈差异未说明 | P1 | `LizenSDK.e.txt` 5 处与 `example_main.e.txt` 1 处改为合法 `如果/否则/如果结束`；`.判断开始/.判断` 改为 `状态码 ＝ #LIZEN_ERR_...` 逻辑条件；三处文档明确默认推荐 HTTP 心跳，启用 `连接推送回调` 必须经 32 位 `cdecl→stdcall` 桥接跳板转发，示例改为 `桥接回调指针 ＝ 0` 的可选分支；`verify_abi_parity.py` 新增语法检查与 2 个负向自测（自测总数 12） |
| 总架构师复审 P2：C# 回调线程重入缺少防护 | P2 | 增加 `[ThreadStatic] private static int _wsCallbackDepth`，trampoline `try/finally` 增减；`WsConnect`/`WsDisconnect` 在回调线程抛 `LizenException(INVALID_ARG, "REENTRANT", ...)`；`DisposeCore()` 在 `_wsCallbackDepth > 0` 时直接返回；便携 .NET SDK 8.0.100 复验 `dotnet build -c Release -warnaserror` 0 警告 0 错误、`dotnet test` 14 项 PASS |
| 总架构师复审 P3：C++ `ws_disconnect()` 非零状态仍重置回调槽 | P3 | 改为仅当 `status == static_cast<std::int32_t>(Status::LIZEN_OK)` 时 `callback_slot_.reset()`，失败时保留槽至析构阶段 `lizen_client_free` join 完成后释放 |
| 报告/README 与代码不符（C# VSTest 生效、全部状态码、expires 断言等） | P3 | 更新 README 与本报告；`cpp_e2e.cpp` 增加 `expires_at_ms` 存在断言、`found` 标志和回调时间戳断言 |

---

## 3. 交付前验收命令与完整输出

所有命令均在仓库根目录执行；`python3` 为本机 Python 3.9.6，`cc`/`c++` 为 Apple Clang。以下 5 条验收命令退出码均为 `0`。

### 3.1 `export PATH="$HOME/.cargo/bin:$PATH" && git diff --name-only main`

> 说明：以下为 `sdks/**` 与 `docs/tasks/T08-report.md` 全部纳入版本差异后执行 `git diff --name-only main` 的输出（共 32 个改动文件）。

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
sdks/csharp/Lizen.Sdk.Tests/VSTest.targets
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
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.81s
```

### 3.3 `python3 sdks/verify_abi_parity.py`

```text
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
```

### 3.4 `python3 sdks/run_e2e.py`

```text
[setup] lizen binary: /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/lizen
[setup] sdk core lib: /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/liblizen_sdk_core.dylib
[setup] temp dir: /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz
$ lizen init --email admin@example.com --password <redacted via LIZEN_INIT_PASSWORD> --database-url sqlite:///var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/lizen.sqlite?mode=rwc --write-env /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/lizen.env
initialized admin@example.com and wrote /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/lizen.env
$ /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/lizen serve --database-url sqlite:///var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/lizen.sqlite?mode=rwc --bind 127.0.0.1:63760 --cookie-secure=false  # master key via LIZEN_MASTER_KEY
[setup] server pid 17515 listening on http://127.0.0.1:63760 (attempt 1/5)
[setup] /healthz OK
[setup] admin login + RFC 6238 TOTP 2FA enrollment OK
[setup] created app 01a2a39f-abf7-735c-8efe-f278f2643028 (hybrid, websocket, strict HWID)
[setup] minted 8 test license keys (plan=quota, grant_uses=10)

=== [1/6] ABI parity (verify_abi_parity.py) ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/verify_abi_parity.py
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified

=== [2/6] Python offline unit tests ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 -m unittest discover -s sdks/python/tests -p test_unit.py
..........
----------------------------------------------------------------------
Ran 10 tests in 0.520s

OK

=== [3/6] Python SDK real-server E2E ===
$ /Applications/Xcode.app/Contents/Developer/usr/bin/python3 /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/python/tests/test_e2e.py
[PASS] protocol_version=1, sdk_version=lizen-sdk-core/0.1.0
[PASS] collect_hwid_json returned 5 hashed factors
[PASS] activate_key -> plan=quota status=active remaining_uses=10 offline_lease=974 bytes
[PASS] heartbeat x2 rotated rotation_seq 0 -> 1 -> 2
[PASS] consume_usage(2) -> remaining_uses=8
[PASS] WebSocket kick callback fired in 15.0ms (<500ms)
[PASS] post-kick heartbeat -> NoSessionError(-11, NO_SESSION)
[PASS] ws_disconnect returned after join; callback refs released; idempotent
[PASS] verify_offline_lease ok (HWID matched)
[PASS] verify_offline_lease rollback -> ClockRollbackError(-10, CLOCK_ROLLBACK)
[PASS] verify_offline_lease on other device -> HwidMismatchError(-9, HWID_MISMATCH)
[PASS] register_account -> subject 01a2a39f-bd4f-7352-9844-263fb5b04c0d
[PASS] recharge_key (password mode) ok
[PASS] login_account -> session issued (rotation_seq=0)
[PASS] recharge_key (session mode) ok
[PASS] logout ok; post-logout heartbeat -> NoSessionError(-11)
[PASS] close() during callback business call completed without deadlock
[PASS] context manager released handle; close() idempotent
Python SDK E2E PASSED

=== [4/6] C11 example compile (-Wall -Wextra -Werror) + real run ===
$ /usr/bin/cc -std=c11 -Wall -Wextra -Werror -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/examples/c_basic.c -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/c_basic
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/c_basic
[c_basic] protocol_version=1 sdk_version=lizen-sdk-core/0.1.0
[c_basic] hwid_json_bytes=300
[c_basic] entitlement plan=quota status=active expires_at_ms=null remaining_uses=10
[c_basic] heartbeat rotation_seq=1
[c_basic] logout ok: {"logged_out":true}
[c_basic] C11 example PASSED

=== [5/6] C++17 E2E compile (-Wall -Wextra -Werror) + real run ===
$ /usr/bin/c++ -std=c++17 -Wall -Wextra -Werror -pthread -I /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/include -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/tests/cpp_e2e.cpp -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/cpp_e2e
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/cpp_e2e
[PASS] protocol_version=1, sdk_version=lizen-sdk-core/0.1.0
[PASS] Config::to_json strict escaping round-trip (quotes/backslash/newline/control)
[PASS] collect_hwid_json returned hashed factors including custom:device
[PASS] activate_key -> plan=quota status=active remaining_uses=10 offline_lease=974 bytes
[PASS] heartbeat x2 rotated rotation_seq 0 -> 1 -> 2
[PASS] consume_usage(2) -> remaining_uses=8
[PASS] WebSocket kick callback fired in 13ms (<500ms)
[PASS] post-kick heartbeat -> Exception(LIZEN_ERR_NO_SESSION=-11, NO_SESSION)
[PASS] ws_disconnect joined background thread and is idempotent
[PASS] verify_offline_lease ok (HWID matched)
[PASS] verify_offline_lease rollback -> Exception(LIZEN_ERR_CLOCK_ROLLBACK=-10)
[PASS] verify_offline_lease on other device -> Exception(LIZEN_ERR_HWID_MISMATCH=-9)
[PASS] register_account -> subject 01a2a39f-fcae-71ee-aae3-11e58cdc1fa0
[PASS] recharge_key (password mode) ok
[PASS] login_account -> session issued (rotation_seq=0)
[PASS] recharge_key (session mode) ok
[PASS] logout ok; post-logout heartbeat -> NO_SESSION (-11)
C++17 SDK E2E PASSED (all 16 C ABI exports exercised)
$ /usr/bin/c++ -std=c++17 -Wall -Wextra -Werror -pthread -I /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/include -I /Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-sdk-core/include /Users/tfone/.gemini/antigravity/scratch/lizen/sdks/cpp/examples/cpp_lifecycle.cpp -L /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -llizen_sdk_core -Wl,-rpath,/Users/tfone/.gemini/antigravity/scratch/lizen/target/debug -o /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/cpp_lifecycle
$ /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz/cpp_lifecycle
activated: plan=quota status=active remaining_uses=10 expires_at_ms=0
heartbeat rotation_seq=1
logout logged_out=true
C++17 lifecycle example finished

=== [6/6] C#/.NET 8 tests ===
C# dotnet test skipped (dotnet CLI not installed on this host)

ALL T08 E2E STAGES PASSED
[teardown] terminating lizen-server pid 17515
[teardown] lizen-server exit code: 0
[teardown] temp dir removed: /var/folders/0v/5d17rv_s3p52x6sd366s5cj80000gn/T/lizen-t08-e2e-j3gac6dz
[teardown] platform=Darwin python=3.9.6 no residual server or temp files
```

### 3.5 `cargo test --workspace --quiet`

```text

running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.74s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 20 tests
....................
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s


running 23 tests
.......................
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.61s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 9 tests
.........
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.13s


running 3 tests
...
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s


running 13 tests
.............
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s


running 11 tests
...........
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.72s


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


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 3.6 便携 .NET SDK 8.0.100 额外验证（系统无 dotnet CLI，使用临时副本，不污染仓库）

```text
$ dotnet build Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj -c Release -warnaserror

歡迎使用 .NET 8.0!
---------------------
SDK 版本: 8.0.100

----------------
安裝 ASP.NET 核心 HTTPS 開發憑證。
若要信任憑證，請執行 'dotnet dev-certs https --trust'
了解 HTTPS: https://aka.ms/dotnet-https

----------------
編寫您的第一個應用程式: https://aka.ms/dotnet-hello-world
了解新功能: https://aka.ms/dotnet-whats-new
探索文件: https://aka.ms/dotnet-docs
在 GitHub 上報告問題和尋找來源: https://github.com/dotnet/core
使用 'dotnet --help' 查看可用的命令或瀏覽: https://aka.ms/dotnet-cli
--------------------------------------------------------------------------------------
.NET 的 MSBuild 版本 17.8.3+195e7f5a3
  正在判斷要還原的專案...
  已還原 /private/tmp/lizen-csharp-r4/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj (8.65 sec 內)。
  已還原 /private/tmp/lizen-csharp-r4/Lizen.Sdk/Lizen.Sdk.csproj (9.98 sec 內)。
  Lizen.Sdk -> /private/tmp/lizen-csharp-r4/Lizen.Sdk/bin/Release/net8.0/Lizen.Sdk.dll
  Lizen.Sdk.Tests -> /private/tmp/lizen-csharp-r4/Lizen.Sdk.Tests/bin/Release/net8.0/Lizen.Sdk.Tests.dll

建置成功。
    0 個警告
    0 個錯誤

經過時間 00:00:14.04

$ dotnet test Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj
  正在判斷要還原的專案...
  所有專案都在最新狀態，可進行還原。
  Lizen.Sdk -> /private/tmp/lizen-csharp-r4/Lizen.Sdk/bin/Debug/net8.0/Lizen.Sdk.dll
  Lizen.Sdk.Tests -> /private/tmp/lizen-csharp-r4/Lizen.Sdk.Tests/bin/Debug/net8.0/Lizen.Sdk.Tests.dll
  == Lizen.Sdk.Tests (zero-NuGet console runner) ==
  [PASS] 13 LizenStatus numeric values match the C ABI
  [PASS] Utf8JsonWriter (NativeAOT-safe) escaping round-trip
  [PASS] optional device_label omitted and custom_hwid_factors defaults to {}
  [PASS] SHA-256 verification accepts matching lowercase hex
  [PASS] SHA-256 verification rejects a wrong digest
  [PASS] SHA-256 verification requires lowercase hex
  [PASS] SHA-256 verification rejects malformed digest
  [PASS] SHA-256 verification rejects missing file
  [PASS] SHA-256 verification rejects empty path
  native library: /Users/tfone/.gemini/antigravity/scratch/lizen/target/debug/liblizen_sdk_core.dylib
  [PASS] actual native library SHA-256 verifies via constant-time comparison
  [PASS] protocol_version=1 and sdk_version static string
  [PASS] collect_hwid_json returns hashed factors with custom: prefix
  [PASS] post-Dispose calls throw ObjectDisposedException
  [PASS] invalid config raises LizenException(INVALID_ARG, INVALID_ARG)
  C# SDK tests PASSED
```

### 3.7 额外残留与质量检查输出

```text
$ pgrep -fl 'lizen serve' || echo 'NO_LIZEN_SERVE_PROCESS'
NO_LIZEN_SERVE_PROCESS

$ python3 - <<'PY'  # 检查系统临时目录中的 lizen-t08-e2e-* 残留
...
RESIDUAL_T08_TEMP_DIRS=[]

$ find sdks -name '__pycache__' -o -name '*.pyc' -o -name 'bin' -o -name 'obj'
（无输出）

$ git diff --check main
（无输出）
```

- `cargo build`、C11/C++17 严格编译（`-Wall -Wextra -Werror`，并另通过 `-Wpedantic -Wshadow`）均零警告、零错误。
- Python 单元测试 10 项、Python 真实 E2E、C11 示例、C++17 E2E、C++17 生命周期示例全部通过；Python 真实 E2E 的 WebSocket `kick` 回调在 **15.0ms** 内触发，C++17 E2E 在 **13ms** 内触发，均满足 **<500ms** 断言；离线租约回拨返回 `-10 CLOCK_ROLLBACK`、换设备返回 `-9 HWID_MISMATCH`。
- `verify_abi_parity.py` 新增 EPL 语法检查与 2 个负向自测，自测总数 12 个全部拒绝；`example_main.e.txt` 与 `LizenSDK.e.txt` 均通过语法检查。
- `run_e2e.py` 退出码 `0`，`[teardown]` 显示服务进程退出码 0、临时目录已删除；额外检查确认无残留 `lizen serve` 进程与 `lizen-t08-e2e-*` 临时目录。
- 总架构师复审 3 项问题（易语言语法与 32 位回调栈平衡说明、C# 回调线程重入防护、C++ `ws_disconnect` 非零状态保留回调槽）已修复；Windows 实机链接与易语言 IDE 编译仍受本机工具链限制，未在本机实机验证。
