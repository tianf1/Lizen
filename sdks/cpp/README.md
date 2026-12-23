# Lizen C / C++17 SDK

Header-only C++17 RAII wrapper (`include/lizen.hpp`) plus a pure C11 example. Zero third-party dependencies; `lizen.hpp` includes `lizen_core.h` directly and delegates all cryptography, networking, SPKI pinning, HWID collection and offline lease verification to `lizen-sdk-core`.

## Layout

| Path | Description |
|---|---|
| `include/lizen.hpp` | `lizen::Status` (13 codes), `lizen::Error`, `lizen::Exception`, `lizen::Config` (strict RFC 8259 JSON escaping), `lizen::Client` (non-copyable, movable), 16 C ABI exports exposed through typed helpers |
| `CMakeLists.txt` | `lizen::cpp` INTERFACE target; prefers `liblizen_sdk_core.a` / `lizen_sdk_core.lib`, falls back to shared libraries |
| `examples/c_basic.c` | Pure C11 `create -> collect_hwid -> activate -> heartbeat -> logout -> free` example |
| `examples/cpp_lifecycle.cpp` | C++17 `Config`, activation, heartbeat, signed `kick` callback demo |
| `tests/cpp_e2e.cpp` | Real-server E2E covering all 16 exports, WS kick within 500 ms, offline lease rollback `-10` and HWID mismatch `-9`, account register/recharge/login/logout |

## Build the native core

```bash
cargo build -p lizen-sdk-core --release
```

Outputs: macOS `target/release/liblizen_sdk_core.dylib` and `.a`; Linux `liblizen_sdk_core.so` and `.a`; Windows `lizen_sdk_core.dll` and `lizen_sdk_core.lib` (MSVC target).

## Compile the examples / E2E

```bash
# Pure C11 (strict warnings)
cc -std=c11 -Wall -Wextra -Werror \
  -I crates/lizen-sdk-core/include \
  sdks/cpp/examples/c_basic.c \
  -L target/release -llizen_sdk_core \
  -Wl,-rpath,"$PWD/target/release" -o /tmp/c_basic

# C++17 (strict warnings)
c++ -std=c++17 -Wall -Wextra -Werror -pthread \
  -I sdks/cpp/include -I crates/lizen-sdk-core/include \
  sdks/cpp/tests/cpp_e2e.cpp \
  -L target/release -llizen_sdk_core \
  -Wl,-rpath,"$PWD/target/release" -o /tmp/cpp_e2e
```

CMake integration:

```cmake
add_subdirectory(sdks/cpp)
target_link_libraries(my_app PRIVATE lizen::cpp)
```

CMake prefers the static library (`liblizen_sdk_core.a` / `lizen_sdk_core.lib`) when present and automatically falls back to the shared library/import library (`liblizen_sdk_core.dylib/.so`, `lizen_sdk_core.dll.lib`, `liblizen_sdk_core.dll.a`). Override explicitly with `-DLIZEN_SDK_CORE_LIBRARY=/abs/path/to/liblizen_sdk_core.a`. The INTERFACE target adds `Security`/`CoreFoundation` frameworks on macOS, `pthread/dl/m` on Linux, and `ws2_32/bcrypt/userenv/advapi32/ntdll/crypt32/secur32` on Windows for the Rust staticlib/import library. `sdks/run_e2e.py` has a dedicated MSVC (`cl.exe`) compile/link path for Windows and GNU fallback flags.

## 10-line quick start

```cpp
#include "lizen.hpp"
#include <string_view>

lizen::Config cfg;
cfg.base_url = "https://license.example.com";
cfg.app_id = APP_ID; cfg.sign_pub_key = SIGN_PUB; cfg.kex_pub_key = KEX_PUB;
lizen::Client client(cfg);
const std::string activation = client.activate_key(license_key, false, true);
// Business logic consumes the signed payload: plan_code / expires_at_ms / remaining_uses / status.
const std::string hb = client.heartbeat(); // rotates the session token atomically
client.ws_connect([](std::string_view e) { if (lizen::detail::json_string(e, "command") == "kick") { /* downgrade/clear business context */ } });
const std::string lease_ok = client.verify_offline_lease(lizen::detail::json_string(activation, "offline_lease"));
(void)client.ws_disconnect(); // joins WS thread, then releases the callback slot
```

Configure `base_url`, `app_id`, the application's `sign_pub_key` and `kex_pub_key`, and consume the returned signed entitlement instead of a single boolean. All errors throw `lizen::Exception` carrying `Status`, `code` and `message`.

## Security and memory-lifecycle notes

- **RAII output strings**: every `out_json`/`out_err_json` is wrapped in `detail::OwnedCString`; before `lizen_string_free`, the buffer is overwritten through a `volatile unsigned char*` so session tokens, keys and server errors are zeroized. `lizen_sdk_version()` (static) and the WS callback `event_json` (temporary read-only) are never wrapped or freed.
- **Callback lifetime**: `ws_connect` heap-allocates a callback slot and passes it as `user_data`. The `extern "C"` trampoline catches all C++ exceptions. `ws_disconnect()` and `~Client()` call `lizen_ws_disconnect`, wait for the background thread to join, then destroy the slot, and only afterwards call `lizen_client_free`. `ws_disconnect()` releases the slot only when `lizen_ws_disconnect` returns `LIZEN_OK`; on a failure status the slot stays rooted until client teardown joins/frees the listener. Replacing a listener always joins the old one first.
- **Callback re-entrancy guard**: the trampoline marks the current thread as a callback thread (`thread_local` flag). Calling `ws_connect` from that thread throws `Exception` with code `REENTRANT`; `ws_disconnect()` returns `LIZEN_ERR_INVALID_ARG` without releasing the callback slot. Destroying a `Client` from its own callback leaks instead of destroying the executing `std::function`.
- **Non-copyable, movable**: copies are deleted; moving transfers the opaque handle and callback slot without changing the slot address, so an active listener's `user_data` stays valid.
- **Strict JSON**: `Config::to_json()` escapes `"`, `\`, all C0 control characters as `\u00xx`/short escapes, validates UTF-8 sequences and replaces malformed bytes with `\ufffd`; never uses raw string concatenation for dynamic values.
- **No cryptographic reimplementation**: no crypto code exists in the wrapper; TLS pinning, Ed25519 verification, AEAD envelopes, HWID hashing and offline lease verification all happen in the Rust core.

## Release hardening

1. Prefer **static linking** (`liblizen_sdk_core.a` / `lizen_sdk_core.lib`) into the final executable; enable LTO and strip symbols (`strip -x app` on macOS, `strip --strip-all app` on Linux, `/DEBUG:NONE` + linker `/OPT:REF` on MSVC). Avoid shipping an unmodified standalone `lizen_sdk_core.dll` beside the application.
2. Keep `sign_pub_key`/`kex_pub_key` protected (split constants, restore at runtime, code signing/notarization, optional commercial packer) as described in `docs/client-hardening.md`.
3. Bind core business features to the signed entitlement payload and cloud functions/remote variables; treat a `kick` push as an immediate business downgrade, not a dismissible popup.
4. Use HTTPS/WSS in production; configure primary/backup `spki_pins` for high-value deployments.

See `docs/client-hardening.md` for the full four-layer hardening checklist.
