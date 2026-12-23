"""Status codes and typed exceptions for the Lizen Python SDK.

All status values mirror ``crates/lizen-sdk-core/include/lizen_core.h`` exactly.
"""

from __future__ import annotations

import json
from enum import IntEnum
from typing import Dict, Type


class LizenStatus(IntEnum):
    """Unified C ABI status codes (13 values)."""

    LIZEN_OK = 0
    LIZEN_ERR_INVALID_ARG = -1
    LIZEN_ERR_NETWORK = -2
    LIZEN_ERR_TLS_PIN_MISMATCH = -3
    LIZEN_ERR_CRYPTO_VERIFY = -4
    LIZEN_ERR_SERVER = -5
    LIZEN_ERR_SESSION_KICKED = -6
    LIZEN_ERR_LEASE_INVALID = -7
    LIZEN_ERR_LEASE_EXPIRED = -8
    LIZEN_ERR_HWID_MISMATCH = -9
    LIZEN_ERR_CLOCK_ROLLBACK = -10
    LIZEN_ERR_NO_SESSION = -11
    LIZEN_ERR_INTERNAL_PANIC = -99


class LizenError(Exception):
    """Base exception for every non-OK C ABI status."""

    def __init__(self, status: int, code: str, message: str) -> None:
        self.status = LizenStatus(status) if status in LizenStatus._value2member_map_ else int(status)
        self.code = code
        self.message = message
        super().__init__("{}: {}".format(code, message))


class InvalidArgumentError(LizenError):
    """LIZEN_ERR_INVALID_ARG (-1)."""


class NetworkError(LizenError):
    """LIZEN_ERR_NETWORK (-2)."""


class TlsPinMismatchError(LizenError):
    """LIZEN_ERR_TLS_PIN_MISMATCH (-3)."""


class CryptoVerifyError(LizenError):
    """LIZEN_ERR_CRYPTO_VERIFY (-4)."""


class ServerError(LizenError):
    """LIZEN_ERR_SERVER (-5)."""


class SessionKickedError(LizenError):
    """LIZEN_ERR_SESSION_KICKED (-6)."""


class LeaseInvalidError(LizenError):
    """LIZEN_ERR_LEASE_INVALID (-7)."""


class LeaseExpiredError(LizenError):
    """LIZEN_ERR_LEASE_EXPIRED (-8)."""


class HwidMismatchError(LizenError):
    """LIZEN_ERR_HWID_MISMATCH (-9)."""


class ClockRollbackError(LizenError):
    """LIZEN_ERR_CLOCK_ROLLBACK (-10)."""


class NoSessionError(LizenError):
    """LIZEN_ERR_NO_SESSION (-11)."""


class InternalPanicError(LizenError):
    """LIZEN_ERR_INTERNAL_PANIC (-99)."""


_STATUS_ERROR_CLASSES: Dict[int, Type[LizenError]] = {
    LizenStatus.LIZEN_OK: LizenError,
    LizenStatus.LIZEN_ERR_INVALID_ARG: InvalidArgumentError,
    LizenStatus.LIZEN_ERR_NETWORK: NetworkError,
    LizenStatus.LIZEN_ERR_TLS_PIN_MISMATCH: TlsPinMismatchError,
    LizenStatus.LIZEN_ERR_CRYPTO_VERIFY: CryptoVerifyError,
    LizenStatus.LIZEN_ERR_SERVER: ServerError,
    LizenStatus.LIZEN_ERR_SESSION_KICKED: SessionKickedError,
    LizenStatus.LIZEN_ERR_LEASE_INVALID: LeaseInvalidError,
    LizenStatus.LIZEN_ERR_LEASE_EXPIRED: LeaseExpiredError,
    LizenStatus.LIZEN_ERR_HWID_MISMATCH: HwidMismatchError,
    LizenStatus.LIZEN_ERR_CLOCK_ROLLBACK: ClockRollbackError,
    LizenStatus.LIZEN_ERR_NO_SESSION: NoSessionError,
    LizenStatus.LIZEN_ERR_INTERNAL_PANIC: InternalPanicError,
}


def error_class_for_status(status: int) -> Type[LizenError]:
    """Returns the concrete exception subclass mapped to *status*."""

    return _STATUS_ERROR_CLASSES.get(int(status), LizenError)


def status_name(status: int) -> str:
    """Returns the C enum name for *status*, or ``UNKNOWN``."""

    try:
        return LizenStatus(int(status)).name
    except ValueError:
        return "UNKNOWN"


def error_from_json(status: int, error_json: str) -> LizenError:
    """Builds the precise exception subclass from a C ABI status and error JSON."""

    code = status_name(status)
    message = error_json or ""
    if error_json:
        try:
            body = json.loads(error_json)
        except (ValueError, TypeError):
            body = None
        if isinstance(body, dict):
            raw_code = body.get("code")
            raw_message = body.get("message")
            if isinstance(raw_code, str) and raw_code:
                code = raw_code
            if isinstance(raw_message, str) and raw_message:
                message = raw_message
    cls = error_class_for_status(status)
    return cls(int(status), code, message)
