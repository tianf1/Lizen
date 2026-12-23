"""Low-level ctypes binding for the 16 ``lizen_*`` C ABI exports.

Design rules enforced here:

* every output slot is a ``ctypes.c_void_p``; heap pointers are read with
  ``ctypes.string_at`` and released exactly once through ``lizen_string_free``
  inside ``read_and_free``'s ``finally`` block;
* ``lizen_sdk_version()`` is a static pointer and is never passed to the
  deallocator;
* the callback ``event_json`` pointer is only read with ``string_at`` during the
  callback and is never freed by Python.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from .errors import LizenError, error_from_json, status_name

PushCallbackType = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)


def _library_filename() -> str:
    if sys.platform == "darwin":
        return "liblizen_sdk_core.dylib"
    if os.name == "nt":
        return "lizen_sdk_core.dll"
    return "liblizen_sdk_core.so"


def _candidate_paths() -> Any:
    filename = _library_filename()
    override = os.environ.get("LIZEN_SDK_CORE_LIB")
    if override:
        # An explicit override is authoritative: never silently fall back so a
        # mistyped hardening path fails closed and is visible to the caller.
        yield Path(override)
        return
    package_lib = Path(__file__).resolve().parent / "lib"
    yield package_lib / filename
    repo_root = Path(__file__).resolve().parents[3]
    yield repo_root / "target" / "release" / filename
    yield repo_root / "target" / "debug" / filename


def find_library() -> str:
    """Locates the native SDK core library.

    Search order: ``LIZEN_SDK_CORE_LIB`` -> package ``lib/`` -> repository
    ``target/release`` -> repository ``target/debug``.
    """

    tried = []
    for candidate in _candidate_paths():
        tried.append(str(candidate))
        if candidate.is_file():
            return str(candidate)
    raise OSError(
        "lizen-sdk-core native library not found (tried: {}). "
        "Build it with `cargo build -p lizen-sdk-core` or set LIZEN_SDK_CORE_LIB.".format(
            ", ".join(tried)
        )
    )


def _configure(lib: ctypes.CDLL) -> None:
    # 1. protocol version
    lib.lizen_protocol_version.argtypes = []
    lib.lizen_protocol_version.restype = ctypes.c_uint8

    # 2. static SDK version pointer (never freed)
    lib.lizen_sdk_version.argtypes = []
    lib.lizen_sdk_version.restype = ctypes.c_void_p

    # 3. deallocator for every heap-allocated output string
    lib.lizen_string_free.argtypes = [ctypes.c_void_p]
    lib.lizen_string_free.restype = None

    # 4. client lifecycle
    lib.lizen_client_create.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_client_create.restype = ctypes.c_int32

    lib.lizen_client_free.argtypes = [ctypes.c_void_p]
    lib.lizen_client_free.restype = None

    # 5. HWID
    lib.lizen_collect_hwid_json.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_collect_hwid_json.restype = ctypes.c_int32

    # 6. key activation
    lib.lizen_activate_key.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_bool,
        ctypes.c_bool,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_activate_key.restype = ctypes.c_int32

    # 7. account registration
    lib.lizen_register_account.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_register_account.restype = ctypes.c_int32

    # 8. account login
    lib.lizen_login_account.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_bool,
        ctypes.c_bool,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_login_account.restype = ctypes.c_int32

    # 9. key recharge
    lib.lizen_recharge_key.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_recharge_key.restype = ctypes.c_int32

    # 10. heartbeat
    lib.lizen_heartbeat.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_heartbeat.restype = ctypes.c_int32

    # 11. usage consumption
    lib.lizen_consume_usage.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int64,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_consume_usage.restype = ctypes.c_int32

    # 12. logout
    lib.lizen_logout.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_logout.restype = ctypes.c_int32

    # 13. offline lease verification
    lib.lizen_verify_offline_lease.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_verify_offline_lease.restype = ctypes.c_int32

    # 14. WebSocket push callback registration
    lib.lizen_ws_connect.argtypes = [
        ctypes.c_void_p,
        PushCallbackType,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.lizen_ws_connect.restype = ctypes.c_int32

    # 15. WebSocket push listener shutdown
    lib.lizen_ws_disconnect.argtypes = [ctypes.c_void_p]
    lib.lizen_ws_disconnect.restype = ctypes.c_int32

    # Note: lizen_client_free, lizen_string_free and the two version functions
    # complete the 16-export surface above together with the 12 JSON/RPC calls.


_LIB_CACHE: Dict[str, ctypes.CDLL] = {}
_LIB_LOCK = threading.Lock()


def load_library() -> ctypes.CDLL:
    """Loads and configures the native library for the current path."""

    path = find_library()
    with _LIB_LOCK:
        lib = _LIB_CACHE.get(path)
        if lib is None:
            lib = ctypes.CDLL(path)
            _configure(lib)
            _LIB_CACHE[path] = lib
        return lib


def read_and_free(lib: ctypes.CDLL, pointer: Any) -> str:
    """Reads a NUL-terminated UTF-8 heap string and frees it exactly once."""

    if not pointer:
        return ""
    try:
        return ctypes.string_at(pointer).decode("utf-8")
    finally:
        lib.lizen_string_free(ctypes.c_void_p(pointer))


def read_static(pointer: Any) -> str:
    """Reads a static read-only C string without ever freeing it."""

    if not pointer:
        return ""
    return ctypes.string_at(pointer).decode("utf-8")


def utf8_arg(value: str, name: str) -> bytes:
    """Encodes a required string for a ``const char*`` input parameter."""

    if not isinstance(value, str):
        raise TypeError("{} must be str".format(name))
    if "\x00" in value:
        raise ValueError("{} must not contain NUL bytes".format(name))
    return value.encode("utf-8")


def optional_utf8_arg(value: Optional[str], name: str) -> Optional[bytes]:
    """Encodes an optional string; ``None`` is marshalled as a NULL pointer."""

    if value is None:
        return None
    return utf8_arg(value, name)


def call_json(lib: ctypes.CDLL, function: Any, *args: Any) -> Dict[str, Any]:
    """Calls a JSON-output C ABI function, freeing both output slots exactly once."""

    out_json = ctypes.c_void_p()
    out_err = ctypes.c_void_p()
    status = int(function(*args, ctypes.byref(out_json), ctypes.byref(out_err)))
    out_ptr = out_json.value
    err_ptr = out_err.value
    out_bytes = b""
    err_bytes = b""
    try:
        if out_ptr:
            out_bytes = ctypes.string_at(out_ptr)
        if err_ptr:
            err_bytes = ctypes.string_at(err_ptr)
    finally:
        # Free both slots even if reading/decoding one of them raises, and
        # decode only after both allocations have been released.
        if out_ptr:
            lib.lizen_string_free(ctypes.c_void_p(out_ptr))
        if err_ptr:
            lib.lizen_string_free(ctypes.c_void_p(err_ptr))
    out_text = out_bytes.decode("utf-8", "replace") if out_bytes else ""
    err_text = err_bytes.decode("utf-8", "replace") if err_bytes else ""
    if status != 0:
        raise error_from_json(status, err_text)
    if not out_text:
        return {}
    try:
        parsed = json.loads(out_text)
    except ValueError as exc:
        raise LizenError(status, "MALFORMED_JSON", "SDK returned invalid JSON: {}".format(exc))
    if not isinstance(parsed, dict):
        raise LizenError(status, "MALFORMED_JSON", "SDK output JSON is not an object")
    return parsed


def status_error(status: int) -> LizenError:
    """Builds a typed exception for an error-only status call."""

    return error_from_json(status, "")


def raise_status_error(status: int) -> None:
    if status != 0:
        err = error_from_json(status, "")
        err.code = status_name(status)
        err.args = ("{}: {}".format(err.code, err.message),)
        raise err
