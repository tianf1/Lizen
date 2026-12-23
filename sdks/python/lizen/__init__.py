"""Lizen Python SDK (Python 3.9+, standard library only)."""

from __future__ import annotations

from . import _ffi
from .client import DEFAULT_CLIENT_VERSION, DEFAULT_TIMEOUT_MS, LizenClient, LizenConfig
from .errors import (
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
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_CLIENT_VERSION",
    "DEFAULT_TIMEOUT_MS",
    "LizenClient",
    "LizenConfig",
    "LizenStatus",
    "LizenError",
    "InvalidArgumentError",
    "NetworkError",
    "TlsPinMismatchError",
    "CryptoVerifyError",
    "ServerError",
    "SessionKickedError",
    "LeaseInvalidError",
    "LeaseExpiredError",
    "HwidMismatchError",
    "ClockRollbackError",
    "NoSessionError",
    "InternalPanicError",
    "protocol_version",
    "sdk_version",
]


def protocol_version() -> int:
    """Returns the native core protocol version."""

    return LizenClient.protocol_version()


def sdk_version() -> str:
    """Returns the native core SDK version string."""

    return LizenClient.sdk_version()
