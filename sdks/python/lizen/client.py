"""High-level thin Python wrapper around the Lizen C ABI."""

from __future__ import annotations

import ctypes
import json
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

from . import _ffi
from .errors import (  # re-exported for convenience
    ClockRollbackError,
    CryptoVerifyError,
    HwidMismatchError,
    InternalPanicError,
    InvalidArgumentError,
    LeaseExpiredError,
    LeaseInvalidError,
    LizenError,
    LizenStatus,
    NetworkError,
    NoSessionError,
    ServerError,
    SessionKickedError,
    TlsPinMismatchError,
    error_from_json,
)

DEFAULT_CLIENT_VERSION = "lizen-sdk-core/0.1.0"
DEFAULT_TIMEOUT_MS = 15000


@dataclass
class LizenConfig:
    """Configuration serialized into the JSON accepted by ``lizen_client_create``."""

    base_url: str
    app_id: str
    sign_pub_key: str
    kex_pub_key: str
    client_version: str = DEFAULT_CLIENT_VERSION
    spki_pins: List[str] = field(default_factory=list)
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    device_label: Optional[str] = None
    custom_hwid_factors: Dict[str, str] = field(default_factory=dict)

    def to_json(self) -> str:
        """RFC 8259 JSON via the standard library encoder (no string concatenation)."""

        payload: Dict[str, Any] = {
            "base_url": self.base_url,
            "app_id": self.app_id,
            "sign_pub_key": self.sign_pub_key,
            "kex_pub_key": self.kex_pub_key,
            "client_version": self.client_version,
            "spki_pins": list(self.spki_pins),
            "timeout_ms": int(self.timeout_ms),
        }
        if self.device_label is not None:
            payload["device_label"] = self.device_label
        payload["custom_hwid_factors"] = dict(self.custom_hwid_factors)
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class LizenClient:
    """RAII wrapper around an opaque ``LizenClient`` handle.

    Use ``with LizenClient(config) as client:`` or call :meth:`close` when done;
    ``close`` is idempotent and ``__del__`` is a best-effort safety net.
    """

    def __init__(self, config: Union[LizenConfig, Mapping[str, Any], str]) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        self._handle: Optional[int] = None
        self._ws_callback: Optional[Any] = None
        self._ws_user_callback: Optional[Callable[[Dict[str, Any]], None]] = None
        self._callback_errors: List[BaseException] = []
        self._ws_lock = threading.Lock()
        self._lifecycle_lock = threading.RLock()

        if isinstance(config, LizenConfig):
            config_text = config.to_json()
        elif isinstance(config, str):
            config_text = config
        elif isinstance(config, Mapping):
            config_text = json.dumps(dict(config), ensure_ascii=False, separators=(",", ":"))
        else:
            raise TypeError("config must be LizenConfig, a mapping, or a JSON string")
        if "\x00" in config_text:
            raise ValueError("config JSON must not contain NUL bytes")
        config_bytes = config_text.encode("utf-8")

        lib = _ffi.load_library()
        handle = ctypes.c_void_p()
        err = ctypes.c_void_p()
        status = int(
            lib.lizen_client_create(config_bytes, ctypes.byref(handle), ctypes.byref(err))
        )
        err_text = _ffi.read_and_free(lib, err.value)
        if status != 0:
            raise error_from_json(status, err_text)
        if not handle.value:
            raise LizenError(
                LizenStatus.LIZEN_ERR_INVALID_ARG,
                "INVALID_ARG",
                "native client handle is NULL after successful create",
            )
        self._lib = lib
        self._handle = int(handle.value)

    # ------------------------------------------------------------------ version
    @staticmethod
    def protocol_version() -> int:
        """Returns the supported Wire protocol version without creating a client."""

        return int(_ffi.load_library().lizen_protocol_version())

    @staticmethod
    def sdk_version() -> str:
        """Returns the static SDK version string (never freed)."""

        lib = _ffi.load_library()
        return _ffi.read_static(lib.lizen_sdk_version())

    # -------------------------------------------------------------- lifecycle
    def _ensure_open(self) -> int:
        if self._lib is None or self._handle is None:
            raise LizenError(
                LizenStatus.LIZEN_ERR_INVALID_ARG, "CLOSED", "LizenClient is closed"
            )
        return self._handle

    def _call_json(self, function_name: str, *args: Any) -> Dict[str, Any]:
        with self._lifecycle_lock:
            handle = self._ensure_open()
            lib = self._lib
            assert lib is not None
            function = getattr(lib, function_name)
            return _ffi.call_json(lib, function, ctypes.c_void_p(handle), *args)

    # ---------------------------------------------------------------- business
    def collect_hwid_json(self) -> Dict[str, Any]:
        """Collects locally hashed HWID factors as a JSON object."""

        return self._call_json("lizen_collect_hwid_json")

    def activate_key(
        self,
        license_key: str,
        allow_rebind: bool = False,
        request_offline_lease: bool = False,
    ) -> Dict[str, Any]:
        """Activates a license key; consumes the signed entitlement in the result."""

        return self._call_json(
            "lizen_activate_key",
            _ffi.utf8_arg(license_key, "license_key"),
            ctypes.c_bool(allow_rebind),
            ctypes.c_bool(request_offline_lease),
        )

    def register_account(
        self, username: str, email: Optional[str], password: str
    ) -> Dict[str, Any]:
        """Registers a new end-user account (email is optional)."""

        return self._call_json(
            "lizen_register_account",
            _ffi.utf8_arg(username, "username"),
            _ffi.optional_utf8_arg(email, "email"),
            _ffi.utf8_arg(password, "password"),
        )

    def login_account(
        self,
        username: str,
        password: str,
        plan_code: Optional[str] = None,
        allow_rebind: bool = False,
        request_offline_lease: bool = False,
    ) -> Dict[str, Any]:
        """Logs in an end-user account and stores the resulting session."""

        return self._call_json(
            "lizen_login_account",
            _ffi.utf8_arg(username, "username"),
            _ffi.utf8_arg(password, "password"),
            _ffi.optional_utf8_arg(plan_code, "plan_code"),
            ctypes.c_bool(allow_rebind),
            ctypes.c_bool(request_offline_lease),
        )

    def recharge_key(
        self,
        license_key: str,
        subject_id: Optional[str] = None,
        password: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Recharges an account by password mode or by the active session."""

        return self._call_json(
            "lizen_recharge_key",
            _ffi.optional_utf8_arg(subject_id, "subject_id"),
            _ffi.utf8_arg(license_key, "license_key"),
            _ffi.optional_utf8_arg(password, "password"),
        )

    def heartbeat(self) -> Dict[str, Any]:
        """Sends a heartbeat and atomically rotates the local session token."""

        return self._call_json("lizen_heartbeat")

    def consume_usage(self, amount: int, request_id: Optional[str] = None) -> Dict[str, Any]:
        """Atomically consumes *amount* uses from the active entitlement."""

        if not isinstance(amount, int) or isinstance(amount, bool):
            raise TypeError("amount must be int")
        return self._call_json(
            "lizen_consume_usage",
            ctypes.c_int64(amount),
            _ffi.optional_utf8_arg(request_id, "request_id"),
        )

    def logout(self) -> Dict[str, Any]:
        """Logs out remotely and clears all local session state."""

        return self._call_json("lizen_logout")

    def verify_offline_lease(
        self,
        lease_str: str,
        high_water_ts: int = 0,
        max_rollback_jitter_secs: int = 0,
    ) -> Dict[str, Any]:
        """Verifies a signed offline lease with zero network access."""

        if not isinstance(high_water_ts, int) or isinstance(high_water_ts, bool):
            raise TypeError("high_water_ts must be int")
        if not isinstance(max_rollback_jitter_secs, int) or isinstance(
            max_rollback_jitter_secs, bool
        ):
            raise TypeError("max_rollback_jitter_secs must be int")
        return self._call_json(
            "lizen_verify_offline_lease",
            _ffi.utf8_arg(lease_str, "lease_str"),
            ctypes.c_int64(high_water_ts),
            ctypes.c_int64(max_rollback_jitter_secs),
        )

    # -------------------------------------------------------------- WebSocket
    def ws_connect(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """Starts the signed WebSocket push listener.

        The CFUNCTYPE trampoline and user callback are stored in strong fields
        on this instance until ``ws_disconnect()``/``close()`` has returned;
        all host exceptions are swallowed inside the trampoline so nothing can
        propagate across the C thread boundary.
        """

        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._ws_lock:
            handle = self._ensure_open()
            lib = self._lib
            assert lib is not None
            # Always tear down an older listener and join it before dropping
            # the old callback references.
            lib.lizen_ws_disconnect(ctypes.c_void_p(handle))
            self._ws_callback = None
            self._ws_user_callback = None
            callback_errors = self._callback_errors

            def _trampoline(
                event_ptr: Any,
                _user_data: Any,
                _callback: Callable[[Dict[str, Any]], None] = callback,
                _errors: List[BaseException] = callback_errors,
            ) -> None:
                try:
                    if not event_ptr:
                        return
                    text = ctypes.string_at(event_ptr).decode("utf-8")
                    event = json.loads(text)
                    if isinstance(event, dict):
                        _callback(event)
                except BaseException as exc:  # never unwind into Rust/C
                    try:
                        _errors.append(exc)
                    except BaseException:
                        pass

            native_callback = _ffi.PushCallbackType(_trampoline)
            self._ws_callback = native_callback
            self._ws_user_callback = callback
            err = ctypes.c_void_p()
            status = int(
                lib.lizen_ws_connect(
                    ctypes.c_void_p(handle),
                    native_callback,
                    ctypes.c_void_p(0),
                    ctypes.byref(err),
                )
            )
            err_text = _ffi.read_and_free(lib, err.value)
            if status != 0:
                # No listener may remain on a failure path; join defensively
                # before releasing the callback references.
                try:
                    lib.lizen_ws_disconnect(ctypes.c_void_p(handle))
                finally:
                    self._ws_callback = None
                    self._ws_user_callback = None
                raise error_from_json(status, err_text)

    def ws_disconnect(self) -> None:
        """Stops the push listener; safe to call repeatedly.

        On an external thread the C ABI waits for the background thread to
        join before this function returns, so clearing the strong callback
        references afterwards cannot race with an in-flight callback.
        """

        with self._ws_lock:
            if self._lib is None or self._handle is None:
                return
            status = int(self._lib.lizen_ws_disconnect(ctypes.c_void_p(self._handle)))
            self._ws_callback = None
            self._ws_user_callback = None
            if status != 0:
                raise _ffi.status_error(status)

    # -------------------------------------------------------------- RAII close
    def close(self) -> None:
        """Disconnects WS, drops callbacks, and frees the native client once."""

        with self._ws_lock:
            with self._lifecycle_lock:
                lib = self._lib
                handle = self._handle
                if lib is None or handle is None:
                    self._ws_callback = None
                    self._ws_user_callback = None
                    return
                try:
                    lib.lizen_ws_disconnect(ctypes.c_void_p(handle))
                finally:
                    # lizen_ws_disconnect returns after the background thread
                    # has joined (external caller), so the callback objects can
                    # now be released safely; client free follows afterwards.
                    self._ws_callback = None
                    self._ws_user_callback = None
                    self._handle = None
                    lib.lizen_client_free(ctypes.c_void_p(handle))

    def __enter__(self) -> "LizenClient":
        self._ensure_open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:
            pass
