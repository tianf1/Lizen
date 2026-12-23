# Task T08：多语言薄封装 SDK（C/C++、C#/.NET、Python、易语言）与跨语言真实联调

- **目标分支**：`feat/t08-sdks`（基于已合并 T07 的 `main` 切出）
- **前置依赖**：`T05`（`lizen-server`）、`T07`（`lizen-sdk-core` C ABI 与 `crates/lizen-sdk-core/include/lizen_core.h`，均已合入 `main`）
- **下游衔接**：本任务完成后，**T09** 将接入 GitHub Actions 多平台 CI 矩阵（自动构建 Linux/macOS/Windows 原生库、运行 C/C++/Python/C# 全量测试并打包发布 Docker / 宝塔一键脚本）。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/client-hardening.md`
  - `crates/lizen-sdk-core/include/lizen_core.h`
  - `crates/lizen-sdk-core/src/ffi.rs`
  - `docs/tasks/T07-report.md`

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `sdks/**`（包含 `sdks/cpp/**`、`sdks/csharp/**`、`sdks/python/**`、`sdks/epl/**`、`sdks/README.md`、`sdks/verify_abi_parity.py`、`sdks/run_e2e.py`）
- `docs/tasks/T08-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端文件！）**
- **`crates/**`（T07 Rust 核心已验收冻结，本任务严禁修改任何 Rust crate 或 `include/lizen_core.h`！）**
- `Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`clippy.toml`、`docs/protocol.md`、`docs/architecture.md`、`docs/client-hardening.md`

---

## 2. 本机工具链环境与核心设计红线

本机（macOS arm64）已安装并可用于实测的工具链：
- `export PATH="$HOME/.cargo/bin:$PATH"`（Rust `cargo`、`lizen`、`liblizen_sdk_core.dylib` / `.a`）
- `cc` / `c++` / `clang`（Apple Clang，可直接编译 C11 与 C++17 并链接 `liblizen_sdk_core` 实跑）
- `python3`（**Python 3.9.6**——Python SDK 与测试脚本必须兼容 **Python 3.9+**，严禁使用未开启 `from __future__ import annotations` 的 3.10+ 语法，且**严禁依赖任何第三方 pip 包**）
- 本机未安装 `dotnet` / `cmake` / 易语言 IDE：C# 项目须严格保证语法、P/Invoke 签名、MSBuild `.csproj` 完整可编（供 T09 CI 自动 `dotnet test`），易语言须提供可直接导入 IDE 的标准文本源码与 ABI 静态一致性校验。

### 四大语言共用红线
1. **薄封装原则（零重复造密码学）**：全部 Wire v1 加密、签名验签、SPKI Pinning、HWID 采集、离线租约验签与 WebSocket 签名校验 **100% 委托 `lizen-sdk-core` C ABI**；严禁在任何包装语言里自行实现加解密或伪造返回。
2. **100% ABI 对齐**：每种语言必须完整覆盖 `crates/lizen-sdk-core/include/lizen_core.h` 的全部 **16 个导出函数**与全部 **13 个 `LizenStatus` 状态码**：
   - 状态码：`LIZEN_OK (0)`、`LIZEN_ERR_INVALID_ARG (-1)`、`LIZEN_ERR_NETWORK (-2)`、`LIZEN_ERR_TLS_PIN_MISMATCH (-3)`、`LIZEN_ERR_CRYPTO_VERIFY (-4)`、`LIZEN_ERR_SERVER (-5)`、`LIZEN_ERR_SESSION_KICKED (-6)`、`LIZEN_ERR_LEASE_INVALID (-7)`、`LIZEN_ERR_LEASE_EXPIRED (-8)`、`LIZEN_ERR_HWID_MISMATCH (-9)`、`LIZEN_ERR_CLOCK_ROLLBACK (-10)`、`LIZEN_ERR_NO_SESSION (-11)`、`LIZEN_ERR_INTERNAL_PANIC (-99)`。
   - 导出函数：`lizen_protocol_version`、`lizen_sdk_version`、`lizen_string_free`、`lizen_client_create`、`lizen_client_free`、`lizen_collect_hwid_json`、`lizen_activate_key`、`lizen_register_account`、`lizen_login_account`、`lizen_recharge_key`、`lizen_heartbeat`、`lizen_consume_usage`、`lizen_logout`、`lizen_verify_offline_lease`、`lizen_ws_connect`、`lizen_ws_disconnect`。
3. **内存与回调生命周期绝对安全**：
   - 每次成功的 `out_json` 与失败的 `out_err_json` 均必须确保 `lizen_string_free` 释放**且仅释放一次**；
   - `lizen_sdk_version()` 返回静态只读指针、WebSocket 回调的 `event_json` 为临时只读指针，**绝不可传给 `lizen_string_free`**；
   - WebSocket 回调上下文/闭包/委托对象必须保持强引用直至 `lizen_ws_disconnect`（或释放客户端）**返回之后**才释放，绝不提前销毁导致 UAF 或 GC 崩进程；
   - 宿主回调内部必须吞掉所有宿主语言异常，严禁将 C++/Python/C# 异常抛过 `extern "C"` 边界。
4. **安全接入示范（对齐 `docs/client-hardening.md`）**：示例程序展示消费返回 JSON 里的权益载荷（到期时间、计划、剩余次数、状态）并响应 `kick` 回调，而非只写无意义的 `if (ok) return;`。

---

## 3. 各语言 SDK 交付规格

### 3.1 C / C++17 SDK（`sdks/cpp/`）
- **核心文件**：
  - `sdks/cpp/include/lizen.hpp`：Header-only、零第三方依赖的 C++17 RAII 封装（直接 `#include "lizen_core.h"`）：
    - `enum class Status : int32_t`（与 13 个 `LizenStatus` 精确对应）；
    - `struct Error { Status status; std::string code; std::string message; }` 及 `class Exception : public std::runtime_error`（或显式 `Result<T>` 风格 + 清晰异常类，二选一或提供 `Status` + `Error` 结构体并保持零歧义）；
    - `struct Config`（`base_url`, `app_id`, `sign_pub_key`, `kex_pub_key`, `client_version`, `spki_pins`, `timeout_ms`, `device_label`, `custom_hwid_factors`）内置严格的 RFC 8259 JSON 转义序列化器 `to_json()`（正确转义 `"`、`\`、控制字符 `\u00xx`，绝不做脆弱的字符串裸拼！）；
    - 内部 `OwnedCString` RAII 包装：读取字符串后在析构前以 `volatile unsigned char*` 清零敏感输出缓冲区再调用 `lizen_string_free`；
    - `class Client`（不可拷贝 `= delete`，支持移动构造/移动赋值）：
      - 暴露全部业务方法：`protocol_version()`、`sdk_version()`、`collect_hwid_json()`、`activate_key(...)`、`register_account(...)`、`login_account(...)`、`recharge_key(...)`、`heartbeat()`、`consume_usage(...)`、`logout()`、`verify_offline_lease(...)`、`ws_connect(std::function<void(std::string_view)>)`、`ws_disconnect()`；
      - `ws_connect` 堆分配回调槽并在 `extern "C"` trampoline 内用 `try { ... } catch (...) {}` 兜底；`ws_disconnect()` 与 `~Client()` 先调用 `lizen_ws_disconnect(handle_)` 等后台线程 join 返回后，再释放旧回调槽，再于 `~Client()` 调用 `lizen_client_free(handle_)`。
  - `sdks/cpp/CMakeLists.txt`：声明 `lizen::cpp` INTERFACE target，优先支持链接静态库（`liblizen_sdk_core.a` / `lizen_sdk_core.lib`）并兼容动态库。
  - `sdks/cpp/examples/c_basic.c`：纯 C11 最小接入示例（使用 `lizen_core.h`，可传入环境变量/命令行参数连接真实服务端跑通 `create → collect_hwid → activate → heartbeat → logout → free`）。
  - `sdks/cpp/examples/cpp_lifecycle.cpp`：C++17 示例程序（展示 `Config`、激活、心跳与 `kick` 回调）。
  - `sdks/cpp/tests/cpp_e2e.cpp`：真实 E2E 测试可执行程序（读取环境变量配置的实时服务端地址、App 公钥、测试卡密与管理员 token/kick 触发信号，跑通全部 16 个 C ABI 能力：HWID、卡密激活、连续两次心跳、扣次、WebSocket 回调踢下线 500ms 断言、离线租约验签+回拨 `-10`+换设备 `-9`、账号注册+充值+登录+登出）。
  - `sdks/cpp/README.md`：编译/静态链接/`strip` 硬化建议与 10 行快速上手代码。

### 3.2 Python 3.9+ SDK（`sdks/python/`）
- **核心文件**（100% 标准库，零外部依赖，兼容 Python 3.9+）：
  - `sdks/python/pyproject.toml`（标准 PEP 621 包定义，`requires-python = ">=3.9"`，`dependencies = []`）。
  - `sdks/python/lizen/errors.py`：`LizenStatus(IntEnum)`（13 个状态码）、`LizenError(Exception)` 及细分子类（`TlsPinMismatchError`、`SessionKickedError`、`LeaseExpiredError`、`HwidMismatchError`、`ClockRollbackError`、`NoSessionError` 等，便于业务 `except` 精准捕获）。
  - `sdks/python/lizen/_ffi.py`：
    - 动态库发现器：优先环境变量 `LIZEN_SDK_CORE_LIB`，次选包内 `lib/`，次选仓库 `target/release` 与 `target/debug`（自动匹配 macOS `.dylib`、Linux `.so`、Windows `.dll`）；
    - 为全部 16 个导出函数严格配置 `argtypes` / `restype`；
    - 输出参数使用 `ctypes.c_void_p()` 接收堆指针 → `ctypes.string_at(ptr).decode("utf-8")` → `finally` 块强制 `lizen_string_free(ptr)`，**严禁将需释放的返回/输出指针声明为 `c_char_p`**！
  - `sdks/python/lizen/client.py`：
    - `LizenConfig` `@dataclass`（带字段默认值与 `to_json()`）；
    - `LizenClient`（支持 `with LizenClient(config) as client:` 与幂等 `close()`，`__del__` 兜底安全释放）：
      - 完整暴露全部业务方法并返回解析后的 `dict`；
      - `ws_connect(callback: Callable[[dict], None])`：强引用保存 `CFUNCTYPE` 实例直到 `ws_disconnect()` / `close()` 返回之后才清掉；trampoline 中捕获所有 `BaseException` 不让异常逃逸回 C 线程。
  - `sdks/python/lizen/__init__.py`：干净导出公共符号与版本号。
  - `sdks/python/tests/test_unit.py`：离线单元测试（使用 `unittest`，验证版本、错误码完整映射、空库/非法配置、离线 HWID 采集、上下文管理器幂等释放）。
  - `sdks/python/tests/test_e2e.py`：连接真实 `lizen-server` 的全生命周期 E2E 测试（含 WebSocket 踢下线 500ms 回调 + 离线租约回拨/HWID 不匹配 + 账号注册/充值/登录/登出）。
  - `sdks/python/README.md`：快速上手与 Nuitka/Cython 硬化接入提示。

### 3.3 C# / .NET 8 SDK（`sdks/csharp/`）
- **核心文件**（零第三方 NuGet 依赖，NativeAOT 友好，`<AllowUnsafeBlocks>false</AllowUnsafeBlocks>`）：
  - `sdks/csharp/Lizen.Sdk/Lizen.Sdk.csproj`（`net8.0`，`<Nullable>enable</Nullable>`，`<ImplicitUsings>enable</ImplicitUsings>`，`<IsAotCompatible>true</IsAotCompatible>`）。
  - `sdks/csharp/Lizen.Sdk/LizenStatus.cs`：13 个枚举值与 C ABI 精确一致。
  - `sdks/csharp/Lizen.Sdk/LizenException.cs`：含 `Status`、`ErrorCode`、`Message` 属性。
  - `sdks/csharp/Lizen.Sdk/LizenConfig.cs`：强类型配置类与 `System.Text.Json` 序列化（使用 `Utf8JsonWriter` 实现 100% NativeAOT 无反射序列化！）。
  - `sdks/csharp/Lizen.Sdk/NativeMethods.cs`：
    - 全部 16 个导出函数的 `[DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]` 声明；
    - **所有 `bool` 参数必须显式标注 `[MarshalAs(UnmanagedType.I1)]`**，确保与 C99 `bool`（1 字节）严格对齐；
    - 所有字符串入参使用 UTF-8 字节数组（`byte[]` + `\0`）传入，所有 `out IntPtr` 输出参数通过 `Marshal.PtrToStringUTF8` 读取并在 `finally` 中调用 `lizen_string_free(ptr)`；
    - 提供静态辅助 `VerifyNativeLibrarySha256(string libraryPath, string expectedLowerHex)`（固定时间比对 `CryptographicOperations.FixedTimeEquals`，支持防假 DLL 替换校验）。
  - `sdks/csharp/Lizen.Sdk/LizenClientHandle.cs`：继承 `SafeHandle`，`ReleaseHandle()` 调用 `lizen_client_free(handle)`。
  - `sdks/csharp/Lizen.Sdk/LizenClient.cs`：实现 `IDisposable`，暴露全部方法；`WsConnect(Action<string> callback)` 在字段强持有 `NativePushCallback` 委托直至 `WsDisconnect()` / `Dispose()` 返回后才置空，回调内 `try/catch` 兜底不抛异常跨越 P/Invoke。
  - `sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj` + `LizenSdkTests.cs`（覆盖 `LizenStatus` 数值、UTF-8 JSON 序列化、库完整性校验及在存在原生库时的 P/Invoke 冒烟测试）。
  - `sdks/csharp/README.md`：快速上手、NativeAOT 与 DLL 完整性校验说明。

### 3.4 易语言 SDK（`sdks/epl/`）
面向国内易语言（32 位 x86 Windows）开发者，直接解决易语言接 Rust C ABI 的两大高频痛点（**cdecl 调用约定 `@` 前缀**与 **GBK ↔ UTF-8 编码转换**）：
- `sdks/epl/LizenSDK.e.txt`（UTF-8 编码纯文本易语言代码，可直接复制粘贴进易语言 IDE 编译为 `.ec` 模块）：
  - `.版本 2` + 全部 13 个 `.常量` 状态码；
  - 全部 16 个 `.DLL命令` 声明，统一使用 `lizen_sdk_core.dll` 与 **`@` 前缀**声明 `cdecl` 导出名（例如 `@lizen_activate_key`、`@lizen_string_free` 等），参数指针类型准确匹配 32 位 `整数型` / `逻辑型` / `长整数型` / `字节集`；
  - 内置 Win32 `kernel32.dll` `MultiByteToWideChar` / `WideCharToMultiByte` 封装子程序：`Lizen_Ansi转Utf8字节集`、`Lizen_Utf8指针转Ansi文本`、`Lizen_读并释放Utf8指针`（读出后立刻调 `@lizen_string_free` 防泄漏）；
  - 封装类 `Lizen客户端`：初始化、取硬件指纹、卡密激活、账号注册、账号登录、卡密充值、心跳、扣减次数、登出、校验离线租约、连接推送回调、断开推送回调、销毁（析构自动先断开 WS 再释放客户端句柄）。
- `sdks/epl/example_main.e.txt`：完整接入示范代码（含配置构造、激活、时钟周期心跳、WebSocket 回调子程序指针示例、错误码处理）。
- `sdks/epl/README.md`：中文保姆级使用说明（含 `rustup target add i686-pc-windows-msvc` 构建 32 位 DLL 命令、导入易语言步骤、cdecl `@` 说明、防通用 DLL 替换与重命名导出安全建议）。

### 3.5 根目录说明与自动化验收工具（`sdks/`）
- `sdks/README.md`：总览 4 种语言 SDK 目录、支持平台、构建原生库命令与快速对照表。
- `sdks/verify_abi_parity.py`（Python 3.9+ 零依赖）：
  - 自动解析 `crates/lizen-sdk-core/include/lizen_core.h`，提取全部 16 个导出函数名与 13 个 `LizenStatus` 枚举名和整数值；
  - 自动核验：
    1. C++ (`sdks/cpp/include/lizen.hpp`)、Python (`sdks/python/lizen/_ffi.py`, `errors.py`)、C# (`sdks/csharp/Lizen.Sdk/NativeMethods.cs`, `LizenStatus.cs`)、易语言 (`sdks/epl/LizenSDK.e.txt`) **全部 100% 覆盖 16 个函数与 13 个状态码且数值无一偏差**；
    2. C# `NativeMethods.cs` 所有 `bool` 参数均含 `UnmanagedType.I1` 且使用 `CallingConvention.Cdecl`；
    3. 易语言 `LizenSDK.e.txt` 全部 16 个 `.DLL命令` 均使用 `@` cdecl 前缀；
    4. Python `_ffi.py` 的 `lizen_string_free` 与需释放输出槽未误用 `c_char_p`。
  - 任一检查失败必须打印清晰原因并以非零状态退出！
- `sdks/run_e2e.py`（Python 3.9+ 零依赖一键真实联调器）：
  - 若尚未编译，自动检查/使用 `target/debug/lizen` 与 `target/debug/liblizen_sdk_core.{dylib,so,dll}`；
  - 在临时目录初始化独立 SQLite DB（`lizen init`），在随机空闲本地端口启动真实 `lizen serve --cookie-secure=false`（`try/finally` 保证必然回收进程并删除临时目录，绝不残留僵尸进程或临时文件！）；
  - 用纯标准库 `urllib` + RFC 6238 TOTP 算法完成管理员登录与 2FA 绑定，创建测试应用与卡密；
  - 依次执行并断言全部通过：
    1. `python3 sdks/verify_abi_parity.py`
    2. `python3 -m unittest discover -s sdks/python/tests -p "test_unit.py"`
    3. `python3 sdks/python/tests/test_e2e.py`（连真实 `lizen-server` 跑完 Python 全量 E2E + WS 500ms 踢下线 + 离线租约回拨/HWID 不匹配）
    4. `cc -std=c11 -Wall -Wextra -Werror` 编译 `sdks/cpp/examples/c_basic.c` 链接 `liblizen_sdk_core` 并真实运行通过
    5. `c++ -std=c++17 -Wall -Wextra -Werror` 编译 `sdks/cpp/tests/cpp_e2e.cpp` 链接 `liblizen_sdk_core` 并真实运行通过（含 WS 500ms 踢下线 + 离线租约回拨/HWID 不匹配）
    6. 若系统存在 `dotnet`，则执行 `dotnet test sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj`；否则明确打印 `C# dotnet test skipped (dotnet CLI not installed on this host)`。

---

## 4. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
cargo build -p lizen-server -p lizen-sdk-core
python3 sdks/verify_abi_parity.py
python3 sdks/run_e2e.py
cargo test --workspace --quiet
```

完成后将改动清单、四大语言封装设计要点（含 C++ 内存清零/回调安全、Python 3.9+ ctypes 指针释放与 GC 保护、C# SafeHandle + NativeAOT + `UnmanagedType.I1`、易语言 `@` cdecl 与 GBK↔UTF-8 转码说明）以及上述全部命令完整输出写入 `docs/tasks/T08-report.md`，提交至分支 `feat/t08-sdks` 后汇报完成。
