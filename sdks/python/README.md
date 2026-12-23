# Lizen Python SDK (Python 3.9+)

Pure standard-library `ctypes` thin wrapper over the 16 `lizen_*` C ABI exports. Zero pip dependencies; all Wire v1 cryptography, TLS SPKI pinning, HWID hashing, offline lease verification and WebSocket signature checking are delegated to `lizen-sdk-core`.

## Install / use

```bash
# Build the native core first (produces target/{debug,release}/liblizen_sdk_core.{dylib,so} or lizen_sdk_core.dll)
cargo build -p lizen-sdk-core --release
export LIZEN_SDK_CORE_LIB="$PWD/target/release/liblizen_sdk_core.dylib"  # optional explicit path
PYTHONPATH=sdks/python python3 -c "import lizen; print(lizen.sdk_version())"
```

Library discovery order: `LIZEN_SDK_CORE_LIB` (authoritative; no silent fallback) → `lizen/lib/` inside the installed package → repository `target/release` → repository `target/debug`.

`pyproject.toml` is a standard PEP 621 definition with `requires-python = ">=3.9"` and `dependencies = []`.

## Quick start

```python
from lizen import LizenClient, LizenConfig, LizenError, LizenStatus

config = LizenConfig(
    base_url="https://license.example.com",
    app_id=APP_ID,
    sign_pub_key=SIGN_PUB_KEY,
    kex_pub_key=KEX_PUB_KEY,
    device_label="my-desktop-app",
    custom_hwid_factors={"device": "workstation-01"},
)

with LizenClient(config) as client:
    activation = client.activate_key(license_key, request_offline_lease=True)
    entitlement = activation["entitlement"]
    print(entitlement["plan_code"], entitlement["expires_at_ms"],
          entitlement["remaining_uses"], entitlement["status"])

    lease = activation["offline_lease"]
    verified = client.verify_offline_lease(lease, high_water_ts=0, max_rollback_jitter_secs=60)

    def on_push(event):
        if event.get("command") == "kick":
            ...  # immediately downgrade/clear business context

    client.ws_connect(on_push)          # callback strongly referenced until disconnect returns
    client.heartbeat()                  # rotates the session token atomically
    client.ws_disconnect()
```

Every business method returns the parsed `dict` from the SDK's signed JSON response. Non-OK statuses raise a typed `LizenError` subclass so business code can catch precisely:

```python
from lizen import ClockRollbackError, HwidMismatchError, NoSessionError, SessionKickedError

try:
    client.verify_offline_lease(lease, high_water_ts=now + 600, max_rollback_jitter_secs=60)
except ClockRollbackError as exc:       # status LIZEN_ERR_CLOCK_ROLLBACK (-10)
    ...
except HwidMismatchError as exc:        # status LIZEN_ERR_HWID_MISMATCH (-9)
    ...
```

Subclasses: `InvalidArgumentError`, `NetworkError`, `TlsPinMismatchError`, `CryptoVerifyError`, `ServerError`, `SessionKickedError`, `LeaseInvalidError`, `LeaseExpiredError`, `HwidMismatchError`, `ClockRollbackError`, `NoSessionError`, `InternalPanicError` (all carry `status`, `code`, `message`).

## ctypes memory & GC safety

- All output slots are `ctypes.c_void_p()`; heap pointers are read via `ctypes.string_at` and passed to `lizen_string_free` **exactly once in a `finally` block**. Need-to-free return values are never declared as `c_char_p` (`lizen_string_free.argtypes = [ctypes.c_void_p]`).
- `lizen_sdk_version()` is a static pointer and is read with `string_at` without freeing. The WS callback `event_json` pointer is temporary and read-only; Python never frees it.
- `ws_connect` stores the `CFUNCTYPE` instance and user callback in strong instance fields. They are cleared only after `lizen_ws_disconnect()` returns (which joins the background thread on external callers). The trampoline catches all `BaseException` so no Python exception unwinds into the C/Rust thread; captured callback exceptions are kept in `_callback_errors` for diagnostics.
- `LizenClient` supports the context manager and idempotent `close()`; `__del__` is a safe fallback. Closing order is always: disconnect WS (join) → wait for already-started business RPCs to drain → drop callback references → `lizen_client_free`. `close()` never holds the business-call state lock across the WS join, so a callback thread finishing a normal SDK call cannot deadlock against it.
- Re-entering `close()`, `ws_connect()` or `ws_disconnect()` from inside the WebSocket callback thread is rejected with `InvalidArgumentError(code="REENTRANT")` instead of clearing the executing trampoline/handle (the C ABI forbids lifecycle re-entry). Ordinary business calls from a callback are safe while the client is open and fail fast with `LizenError(code="CLOSED")` once closing starts.
- `int64` parameters (`amount`, `high_water_ts`, `max_rollback_jitter_secs`) are range-checked in Python; out-of-range integers raise `OverflowError` instead of silently wrapping through `ctypes.c_int64` (e.g. a wrapped negative `high_water_ts` could otherwise disable rollback checks).
- `call_json` snapshots both output pointers, frees both in a `finally` block, and only then decodes/parses, so even a malformed native output cannot leak the second slot.
- Input strings are UTF-8 encoded; embedded NUL bytes are rejected in Python before calling C.

## Tests

```bash
python3 -m unittest discover -s sdks/python/tests -p "test_unit.py"
# Real server E2E is orchestrated by sdks/run_e2e.py, or run directly with the env vars it exports:
python3 sdks/python/tests/test_e2e.py
```

`test_unit.py` covers version queries, all 13 status mappings, exception mapping, strict config JSON escaping, missing-library failure, invalid/empty config, offline HWID collection, idempotent context-manager release, int64 range rejection and callback-thread re-entrancy rejection. It fails (rather than skipping) if the native library is unavailable. `test_e2e.py` covers activation, entitlement payload consumption, two heartbeats, usage consumption, WS `kick` within 500 ms, post-kick `-11`, offline lease verification, clock rollback `-10`, cross-device HWID `-9`, account register/password recharge/login/session recharge/logout, and a regression where `close()` runs concurrently with a callback thread's business RPC and must complete without deadlocking.

## Packaging / hardening tips (Nuitka / Cython)

The pure Python wrapper is transparent to reverse engineers by nature. Follow `docs/client-hardening.md`:

1. **Nuitka**: compile the entry point and SDK usage into a native binary/module, e.g. `python -m nuitka --standalone --enable-plugin=no-qt your_app.py`, then strip and code-sign the result. Ship the native core library with a hash check and/or link it statically into your own loader.
2. **Cython**: compile a small typed extension that imports/holds `LizenClient`, or use `cython --embed` to compile your business entry point so there is no plain `if verify():` branch in readable `.py`.
3. Do not rely on a single local boolean: consume `activation["entitlement"]` (plan, expiry, remaining uses, status), keep checking heartbeats/WS `kick`, and put core value in encrypted remote vars or QuickJS cloud functions (server-authoritative).
4. Protect built-in public keys via split-at-rest reconstruction/code signing; use HTTPS/WSS and SPKI pins in production.

## Public API mapping (16 C ABI exports)

| C ABI export | Python surface |
|---|---|
| `lizen_protocol_version` | `LizenClient.protocol_version()` / `lizen.protocol_version()` |
| `lizen_sdk_version` | `LizenClient.sdk_version()` / `lizen.sdk_version()` |
| `lizen_string_free` | internal `_ffi.read_and_free` (called exactly once per non-NULL output) |
| `lizen_client_create` / `lizen_client_free` | `LizenClient(...)` / `close()` / context manager |
| `lizen_collect_hwid_json` | `collect_hwid_json()` |
| `lizen_activate_key` | `activate_key()` |
| `lizen_register_account` | `register_account()` |
| `lizen_login_account` | `login_account()` |
| `lizen_recharge_key` | `recharge_key()` |
| `lizen_heartbeat` | `heartbeat()` |
| `lizen_consume_usage` | `consume_usage()` |
| `lizen_logout` | `logout()` |
| `lizen_verify_offline_lease` | `verify_offline_lease()` |
| `lizen_ws_connect` / `lizen_ws_disconnect` | `ws_connect()` / `ws_disconnect()` |
