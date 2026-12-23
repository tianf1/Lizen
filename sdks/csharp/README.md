# Lizen C# / .NET 8 SDK

Zero-NuGet, NativeAOT-friendly thin wrapper over the 16 `lizen_*` C ABI exports. `<AllowUnsafeBlocks>false</AllowUnsafeBlocks>`; all crypto, networking, SPKI pinning, HWID hashing, offline lease verification and WS verification stay inside `lizen-sdk-core`.

## Layout

| Path | Description |
|---|---|
| `Lizen.Sdk/Lizen.Sdk.csproj` | `net8.0`, nullable enabled, implicit usings, `IsAotCompatible=true`, `AllowUnsafeBlocks=false` |
| `Lizen.Sdk/LizenStatus.cs` | 13 enum members matching the C ABI values exactly |
| `Lizen.Sdk/LizenException.cs` | `Status`, `ErrorCode`, `Message`; parses error JSON with `JsonDocument` (AOT-safe) |
| `Lizen.Sdk/LizenConfig.cs` | Strongly typed config; `ToJson()` via `Utf8JsonWriter` (reflection-free serialization) |
| `Lizen.Sdk/NativeMethods.cs` | 16 `[DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]` declarations, `[MarshalAs(UnmanagedType.I1)]` on every `bool`, `TakeString`, `VerifyNativeLibrarySha256` |
| `Lizen.Sdk/LizenClientHandle.cs` | `SafeHandle`; `ReleaseHandle()` calls `lizen_client_free(handle)` exactly once |
| `Lizen.Sdk/LizenClient.cs` | `IDisposable`; all 16 capabilities; strong `NativePushCallback` field; zeroizes key/password byte arrays after calls |
| `Lizen.Sdk.Tests/` | Zero-NuGet console test runner; `VSTestTargets` points at `VSTest.targets`, imported after the SDK targets so `dotnet test` executes it and propagates its exit code |

## Build native core

```bash
cargo build -p lizen-sdk-core --release
```

The runtime resolves `lizen_sdk_core` as `liblizen_sdk_core.dylib` (macOS), `liblizen_sdk_core.so` (Linux) or `lizen_sdk_core.dll` (Windows). Place it next to the app (or set `LIZEN_SDK_CORE_LIB` when running the tests, which installs a `NativeLibrary.SetDllImportResolver`).

## Quick start

```csharp
using Lizen.Sdk;

var config = new LizenConfig
{
    BaseUrl = "https://license.example.com",
    AppId = APP_ID,
    SignPubKey = SIGN_PUB,
    KexPubKey = KEX_PUB,
    DeviceLabel = "my-desktop-app",
    CustomHwidFactors = new Dictionary<string, string> { ["device"] = "workstation-01" }
};

using var client = new LizenClient(config);
string activation = client.ActivateKey(licenseKey, allowRebind: false, requestOfflineLease: true);
// Parse activation with System.Text.Json and consume the signed entitlement:
// plan_code / expires_at_ms / remaining_uses / status.

client.WsConnect(json =>
{
    using var doc = System.Text.Json.JsonDocument.Parse(json);
    if (doc.RootElement.TryGetProperty("command", out var cmd) && cmd.GetString() == "kick")
    {
        // Immediately downgrade/clear business context.
    }
});

string heartbeat = client.Heartbeat();   // rotates the session token
client.WsDisconnect();                   // joins WS, then drops the delegate reference
```

All methods return the raw signed JSON string; parse it with `JsonDocument`/`Utf8JsonWriter` (both AOT-safe). Real access gating should depend on the signed entitlement payload, not a local boolean.

## Native library integrity verification

`NativeMethods.VerifyNativeLibrarySha256(string libraryPath, string expectedLowerHex)` computes SHA-256 over the library file and compares it with `CryptographicOperations.FixedTimeEquals` against a 64-character lowercase hex digest. It rejects wrong digests, uppercase/malformed hex, missing files and unreadable paths. Verify **before** the first P/Invoke:

```csharp
string nativePath = Path.Combine(AppContext.BaseDirectory, "liblizen_sdk_core.dylib");
const string expected = "0123...cdef"; // 64 lowercase hex chars, pinned at build time
if (!NativeMethods.VerifyNativeLibrarySha256(nativePath, expected))
    throw new InvalidOperationException("native SDK core integrity check failed");
```

For fake-DLL substitution and binary-patching guidance, see `docs/client-hardening.md`.

## Marshalling / lifecycle rules

- **`bool` = 1 byte**: C99 `_Bool` is 1 byte, while .NET's default `bool` P/Invoke marshalling is a 4-byte Win32 `BOOL`. Every `bool` parameter carries `[MarshalAs(UnmanagedType.I1)]`.
- **cdecl**: every `[DllImport]` uses `CallingConvention.Cdecl` and `ExactSpelling = true`.
- **UTF-8 NUL-terminated byte arrays**: all string inputs are `byte[]` with a trailing `0`; nullable inputs are `byte[]?` marshalled as `NULL`. License keys/passwords are zeroized with `CryptographicOperations.ZeroMemory` in `finally`.
- **Output ownership**: `out IntPtr` slots are read with `Marshal.PtrToStringUTF8` and freed exactly once via `lizen_string_free` in `TakeString`'s `finally`. `lizen_sdk_version()` and WS `event_json` are never freed.
- **SafeHandle**: `LizenClientHandle` owns the opaque pointer; `ReleaseHandle()` calls `lizen_client_free`. RPC calls use `DangerousAddRef`/`DangerousRelease` so a concurrent dispose cannot free a handle mid-call.
- **Delegate lifetime**: `_callback` strongly holds the `NativePushCallback` delegate until `lizen_ws_disconnect` and `_handle.Dispose()` (which invokes `lizen_client_free` and joins any remaining WS thread) have returned; only then is it set to `null`. `LizenClient` also has a finalizer so the delegate stays rooted across the SafeHandle finalization path if the caller never calls `Dispose()`. If `lizen_ws_disconnect` returns non-zero, the old delegate is retained until client teardown rather than dropped early. The callback wraps the user callback in `try/catch` so no managed exception crosses P/Invoke. Never call lifecycle APIs synchronously from inside the callback.
- **Callback re-entrancy guard**: the callback trampoline increments a `[ThreadStatic]` `_wsCallbackDepth` counter and decrements it in `finally`. Calling `WsConnect` or `WsDisconnect` on the callback thread throws `LizenException` with `Status = LizenStatus.LIZEN_ERR_INVALID_ARG` and `ErrorCode = "REENTRANT"`; `DisposeCore()` returns immediately when `_wsCallbackDepth > 0` instead of destroying the handle/delegate that is currently executing (and `Dispose()` only suppresses finalization when it actually disposed).

## NativeAOT

The SDK project sets `IsAotCompatible=true`; config serialization uses `Utf8JsonWriter` directly, error parsing uses `JsonDocument`, and no reflection-based JSON/IL trimming patterns are used.

```bash
dotnet publish -c Release -r osx-arm64 --self-contained -p:PublishAot=true
# or linux-x64 / win-x64
```

Copy the matching `lizen_sdk_core` native library next to the published executable and verify its pinned SHA-256 before first use.

## Tests

```bash
dotnet test sdks/csharp/Lizen.Sdk.Tests/Lizen.Sdk.Tests.csproj
```

The test project intentionally has **no third-party NuGet dependencies** (no xUnit/NUnit/MSTest): it is a console test runner. The csproj sets `<VSTestTargets>$(MSBuildProjectDirectory)/VSTest.targets</VSTestTargets>`; that targets file is imported **after** the .NET SDK's `Microsoft.TestPlatform.targets` and overrides `VSTest` so `dotnet test` builds and executes the runner (via `$(DOTNET_HOST_PATH)` or `dotnet`) and propagates its non-zero exit code. It covers the 13 status values, `Utf8JsonWriter` escaping round-trips, SHA-256 integrity verification (known payload, wrong/uppercase/malformed digest, missing file, and the real native library when present), and P/Invoke smoke tests (`protocol_version`, `sdk_version`, `collect_hwid_json`, idempotent `Dispose`, typed invalid-config error) whenever the native library is available.
