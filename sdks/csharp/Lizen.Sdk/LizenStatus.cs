namespace Lizen.Sdk;

/// <summary>
/// Unified C ABI status codes. Values mirror
/// <c>crates/lizen-sdk-core/include/lizen_core.h</c> exactly (13 values).
/// </summary>
public enum LizenStatus : int
{
    LIZEN_OK = 0,
    LIZEN_ERR_INVALID_ARG = -1,
    LIZEN_ERR_NETWORK = -2,
    LIZEN_ERR_TLS_PIN_MISMATCH = -3,
    LIZEN_ERR_CRYPTO_VERIFY = -4,
    LIZEN_ERR_SERVER = -5,
    LIZEN_ERR_SESSION_KICKED = -6,
    LIZEN_ERR_LEASE_INVALID = -7,
    LIZEN_ERR_LEASE_EXPIRED = -8,
    LIZEN_ERR_HWID_MISMATCH = -9,
    LIZEN_ERR_CLOCK_ROLLBACK = -10,
    LIZEN_ERR_NO_SESSION = -11,
    LIZEN_ERR_INTERNAL_PANIC = -99
}
