# Lizen Multi-Language Thin SDKs

Four thin wrappers over the stable C ABI of `lizen-sdk-core` (`crates/lizen-sdk-core/include/lizen_core.h`). **No wrapper reimplements cryptography, signing, TLS SPKI pinning, HWID collection, offline-lease verification or WebSocket signature checks** — every call delegates to the Rust core. Each language exposes **all 16 exported functions** and **all 13 `LizenStatus` codes** with exact numeric parity.

## Directory overview

| Language / target | Directory | Runtime requirement | Native artifact |
|---|---|---|---|
| C11 + C++17 header-only RAII | `sdks/cpp/` | C11 / C++17 compiler; zero deps | `liblizen_sdk_core.a` / `.dylib` / `.so` / `lizen_sdk_core.dll` |
| Python 3.9+ | `sdks/python/` | Python >= 3.9, **ctypes only (stdlib)**, `dependencies = []` | same native core (`liblizen_sdk_core.*`) |
| C# / .NET 8 | `sdks/csharp/` | .NET 8 SDK, zero third-party NuGet deps, NativeAOT friendly | `liblizen_sdk_core.dylib` / `.so` / `lizen_sdk_core.dll` |
| 易语言 (32-bit x86 Windows) | `sdks/epl/` | 易语言 IDE, 32-bit target | 32-bit `lizen_sdk_core.dll` built for `i686-pc-windows-msvc` |

Automation tools are also here:

| File | Purpose |
|---|---|
| `verify_abi_parity.py` | Parses `lizen_core.h` full signatures and verifies exact 16 prototypes + 13 status codes in C++/Python/C#/EPL: Python AST-level `argtypes`/`restype` types, C# exact DLL name/`Cdecl`/`ExactSpelling`/per-parameter `UnmanagedType.I1`/delegate attribute, EPL exact parameter count/types/`参考` markers/duplicates + legal 易语言 `如果/否则/如果结束` and logical `.判断` syntax, Python `c_void_p` pointer release safety. Runs built-in mutation self-tests (12 negative ABI/syntax drifts must be rejected). Non-zero exit on any drift. |
| `run_e2e.py` | One-command real-server E2E: temp SQLite + `lizen init` (password via `LIZEN_INIT_PASSWORD`), random local port `lizen serve --cookie-secure=false` (master key via `LIZEN_MASTER_KEY`, startup retry on port race), stdlib `urllib` admin login + RFC 6238 TOTP 2FA, app/key creation, then runs ABI parity, Python unit tests, Python real E2E, C11 example, C++17 E2E, and `dotnet test` when installed. Always reclaims the server process and temp dir; disables bytecode caches. |

## Build the native core

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -p lizen-sdk-core --release
# outputs: target/release/liblizen_sdk_core.{a,dylib,so} (platform-dependent), or lizen_sdk_core.{dll,lib} on Windows
```

For 32-bit 易语言 on Windows:

```powershell
rustup target add i686-pc-windows-msvc
cargo build -p lizen-sdk-core --release --target i686-pc-windows-msvc
# use target\i686-pc-windows-msvc\release\lizen_sdk_core.dll
```

## Quick language comparison

| Capability | C++17 (`lizen::Client`) | Python (`LizenClient`) | C# (`LizenClient`) | 易语言 (`Lizen客户端`) |
|---|---|---|---|---|
| Status codes | `enum class Status` (13) | `LizenStatus(IntEnum)` (13) + typed exceptions | `LizenStatus` enum (13) + `LizenException` | 13 个 `.常量` |
| Ownership | `OwnedCString` RAII + volatile zeroize before `lizen_string_free` | `ctypes.c_void_p` + `string_at` + `finally: lizen_string_free` | `out IntPtr` + `Marshal.PtrToStringUTF8` + `finally: lizen_string_free` | `Lizen_读并释放Utf8指针` 读取后立即释放 |
| Client handle | move-only `Client`, destructor joins WS then frees | idempotent `close()` / context manager / `__del__` fallback | `SafeHandle` (`ReleaseHandle` → `lizen_client_free`) | `销毁()` + `_销毁` 析构兜底 |
| Config JSON | `Config::to_json()` strict RFC 8259 escaping, UTF-8 validation | `LizenConfig.to_json()` via `json.dumps` | `Utf8JsonWriter` (NativeAOT, reflection-free) | UTF-8 配置文本 + GBK↔UTF-8 Win32 转码 |
| Bool marshalling | native C99 `bool` | `ctypes.c_bool` | `[MarshalAs(UnmanagedType.I1)]` | 逻辑型 |
| WebSocket callback | heap slot + `try/catch` trampoline; freed after join | strong `CFUNCTYPE` ref; `BaseException` swallowed | strong `NativePushCallback` field; `try/catch`; freed after join | 回调子程序指针 + 只拷贝不释放 `event_json` |
| Extra hardening | static-link + strip guidance | Nuitka/Cython guidance | `VerifyNativeLibrarySha256` constant-time check + NativeAOT | `@` cdecl + 防通用 DLL 替换/重命名导出建议 |

## Common C ABI contract (16 exports × 13 statuses)

- **Statuses**: `LIZEN_OK(0)`, `LIZEN_ERR_INVALID_ARG(-1)`, `LIZEN_ERR_NETWORK(-2)`, `LIZEN_ERR_TLS_PIN_MISMATCH(-3)`, `LIZEN_ERR_CRYPTO_VERIFY(-4)`, `LIZEN_ERR_SERVER(-5)`, `LIZEN_ERR_SESSION_KICKED(-6)`, `LIZEN_ERR_LEASE_INVALID(-7)`, `LIZEN_ERR_LEASE_EXPIRED(-8)`, `LIZEN_ERR_HWID_MISMATCH(-9)`, `LIZEN_ERR_CLOCK_ROLLBACK(-10)`, `LIZEN_ERR_NO_SESSION(-11)`, `LIZEN_ERR_INTERNAL_PANIC(-99)`.
- **Functions**: `lizen_protocol_version`, `lizen_sdk_version`, `lizen_string_free`, `lizen_client_create`, `lizen_client_free`, `lizen_collect_hwid_json`, `lizen_activate_key`, `lizen_register_account`, `lizen_login_account`, `lizen_recharge_key`, `lizen_heartbeat`, `lizen_consume_usage`, `lizen_logout`, `lizen_verify_offline_lease`, `lizen_ws_connect`, `lizen_ws_disconnect`.
- **Ownership**: every non-NULL `out_json` and `out_err_json` is released with `lizen_string_free` exactly once. `lizen_sdk_version()` returns a static read-only pointer and WebSocket `event_json` is a temporary read-only pointer — **never free either one**.
- **Callbacks**: `user_data` / callback delegates must stay alive and synchronized until `lizen_ws_disconnect` (or client free) has **returned**. Host exceptions must never unwind across the C boundary. Never call `ws_connect`/`ws_disconnect`/`client_free` synchronously from the callback.

## Acceptance / verification

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo build -p lizen-server -p lizen-sdk-core
python3 sdks/verify_abi_parity.py
python3 sdks/run_e2e.py
cargo test --workspace --quiet
```

`run_e2e.py` starts a real `lizen-server` and asserts: Python unit tests, Python E2E, C11 example, C++17 E2E with WebSocket kick within **500 ms**, post-kick `-11 NO_SESSION`, offline lease verification, clock rollback `-10 CLOCK_ROLLBACK`, other-device HWID mismatch `-9 HWID_MISMATCH`, and account register/recharge/login/logout. The C# stage runs `dotnet test` when the dotnet CLI is present and otherwise prints:

```text
C# dotnet test skipped (dotnet CLI not installed on this host)
```

Per-language details and hardening checklists live in `sdks/cpp/README.md`, `sdks/python/README.md`, `sdks/csharp/README.md`, and `sdks/epl/README.md`.
