using System.Text.Json;

namespace Lizen.Sdk;

/// <summary>Typed exception for every non-OK Lizen C ABI status.</summary>
public sealed class LizenException : Exception
{
    /// <summary>Typed status code returned by the native core.</summary>
    public LizenStatus Status { get; }

    /// <summary>Stable machine-readable error code parsed from the error JSON.</summary>
    public string ErrorCode { get; }

    /// <summary>Human-readable message (explicitly exposed alongside Status/ErrorCode).</summary>
    public override string Message => base.Message;

    public LizenException(LizenStatus status, string errorCode, string message)
        : base(message)
    {
        Status = status;
        ErrorCode = errorCode;
    }

    /// <summary>
    /// Builds a typed exception from a native status and the optional
    /// <c>{status,code,message}</c> JSON. Uses <see cref="JsonDocument"/> only,
    /// so it is fully NativeAOT / reflection-free compatible.
    /// </summary>
    public static LizenException FromNative(int status, string? errorJson)
    {
        var typed = (LizenStatus)status;
        string code = StatusName(typed);
        string message = errorJson ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(errorJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(errorJson);
                JsonElement root = document.RootElement;
                if (root.ValueKind == JsonValueKind.Object)
                {
                    if (root.TryGetProperty("code", out JsonElement codeElement) &&
                        codeElement.ValueKind == JsonValueKind.String)
                    {
                        code = codeElement.GetString() ?? code;
                    }
                    if (root.TryGetProperty("message", out JsonElement messageElement) &&
                        messageElement.ValueKind == JsonValueKind.String)
                    {
                        message = messageElement.GetString() ?? message;
                    }
                }
            }
            catch (JsonException)
            {
                message = errorJson;
            }
        }
        return new LizenException(typed, code, message);
    }

    private static string StatusName(LizenStatus status)
    {
        return status switch
        {
            LizenStatus.LIZEN_OK => "LIZEN_OK",
            LizenStatus.LIZEN_ERR_INVALID_ARG => "LIZEN_ERR_INVALID_ARG",
            LizenStatus.LIZEN_ERR_NETWORK => "LIZEN_ERR_NETWORK",
            LizenStatus.LIZEN_ERR_TLS_PIN_MISMATCH => "LIZEN_ERR_TLS_PIN_MISMATCH",
            LizenStatus.LIZEN_ERR_CRYPTO_VERIFY => "LIZEN_ERR_CRYPTO_VERIFY",
            LizenStatus.LIZEN_ERR_SERVER => "LIZEN_ERR_SERVER",
            LizenStatus.LIZEN_ERR_SESSION_KICKED => "LIZEN_ERR_SESSION_KICKED",
            LizenStatus.LIZEN_ERR_LEASE_INVALID => "LIZEN_ERR_LEASE_INVALID",
            LizenStatus.LIZEN_ERR_LEASE_EXPIRED => "LIZEN_ERR_LEASE_EXPIRED",
            LizenStatus.LIZEN_ERR_HWID_MISMATCH => "LIZEN_ERR_HWID_MISMATCH",
            LizenStatus.LIZEN_ERR_CLOCK_ROLLBACK => "LIZEN_ERR_CLOCK_ROLLBACK",
            LizenStatus.LIZEN_ERR_NO_SESSION => "LIZEN_ERR_NO_SESSION",
            LizenStatus.LIZEN_ERR_INTERNAL_PANIC => "LIZEN_ERR_INTERNAL_PANIC",
            _ => "UNKNOWN"
        };
    }
}
