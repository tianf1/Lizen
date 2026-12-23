using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Lizen.Sdk;

/// <summary>
/// Raw P/Invoke declarations for the 16 <c>lizen_*</c> C ABI exports plus
/// marshalling and native-library integrity helpers.
/// </summary>
public static class NativeMethods
{
    /// <summary>
    /// C callback invoked on the SDK background WebSocket thread with a
    /// temporary read-only <c>event_json</c> pointer. Never free it.
    /// </summary>
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate void NativePushCallback(IntPtr eventJson, IntPtr userData);

    // 1. protocol version
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern byte lizen_protocol_version();

    // 2. static version string (never free)
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr lizen_sdk_version();

    // 3. deallocator for every heap-allocated output string
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void lizen_string_free(IntPtr pointer);

    // 4. client create / 5. client free
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_client_create(byte[] configJson, out IntPtr outClient, out IntPtr outErrJson);

    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void lizen_client_free(IntPtr client);

    // 6. HWID collection
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_collect_hwid_json(IntPtr client, out IntPtr outJson, out IntPtr outErrJson);

    // 7. key activation (C99 bool is 1 byte -> explicit UnmanagedType.I1)
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_activate_key(IntPtr client, byte[] licenseKey, [MarshalAs(UnmanagedType.I1)] bool allowRebind, [MarshalAs(UnmanagedType.I1)] bool requestOfflineLease, out IntPtr outJson, out IntPtr outErrJson);

    // 8. account registration
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_register_account(IntPtr client, byte[] username, byte[]? emailNullable, byte[] password, out IntPtr outJson, out IntPtr outErrJson);

    // 9. account login (config b)
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_login_account(IntPtr client, byte[] username, byte[] password, byte[]? planCodeNullable, [MarshalAs(UnmanagedType.I1)] bool allowRebind, [MarshalAs(UnmanagedType.I1)] bool requestOfflineLease, out IntPtr outJson, out IntPtr outErrJson);

    // 10. license recharge
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_recharge_key(IntPtr client, byte[]? subjectIdNullable, byte[] licenseKey, byte[]? passwordNullable, out IntPtr outJson, out IntPtr outErrJson);

    // 11. heartbeat
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_heartbeat(IntPtr client, out IntPtr outJson, out IntPtr outErrJson);

    // 12. usage consumption
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_consume_usage(IntPtr client, long amount, byte[]? requestIdNullable, out IntPtr outJson, out IntPtr outErrJson);

    // 13. logout
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_logout(IntPtr client, out IntPtr outJson, out IntPtr outErrJson);

    // 14. offline lease verification
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_verify_offline_lease(IntPtr client, byte[] leaseStr, long highWaterTs, long maxRollbackJitterSecs, out IntPtr outJson, out IntPtr outErrJson);

    // 15. WebSocket push callback registration
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_ws_connect(IntPtr client, NativePushCallback callback, IntPtr userData, out IntPtr outErrJson);

    // 16. WebSocket push listener shutdown
    [DllImport("lizen_sdk_core", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int lizen_ws_disconnect(IntPtr client);

    /// <summary>Creates a NUL-terminated UTF-8 byte array for a <c>const char*</c> argument.</summary>
    internal static byte[] Utf8Z(string value)
    {
        int byteCount = Encoding.UTF8.GetByteCount(value);
        byte[] buffer = new byte[byteCount + 1];
        Encoding.UTF8.GetBytes(value, 0, value.Length, buffer, 0);
        buffer[byteCount] = 0;
        return buffer;
    }

    internal static byte[]? Utf8ZOrNull(string? value)
    {
        return value is null ? null : Utf8Z(value);
    }

    /// <summary>
    /// Reads a heap-allocated UTF-8 output string and releases it exactly once
    /// with <c>lizen_string_free</c> in a <c>finally</c> block. Never pass the
    /// static <c>lizen_sdk_version()</c> pointer or a callback event pointer.
    /// </summary>
    internal static string TakeString(IntPtr pointer)
    {
        if (pointer == IntPtr.Zero)
        {
            return string.Empty;
        }
        try
        {
            return Marshal.PtrToStringUTF8(pointer) ?? string.Empty;
        }
        finally
        {
            lizen_string_free(pointer);
        }
    }

    /// <summary>
    /// Verifies a native library's SHA-256 against a 64-character lowercase hex
    /// digest using a constant-time comparison to resist fake-DLL substitution.
    /// </summary>
    public static bool VerifyNativeLibrarySha256(string libraryPath, string expectedLowerHex)
    {
        if (string.IsNullOrEmpty(libraryPath) || expectedLowerHex is null || expectedLowerHex.Length != 64)
        {
            return false;
        }
        byte[] expected = new byte[32];
        for (int index = 0; index < expected.Length; index++)
        {
            int high = LowerHexDigit(expectedLowerHex[index * 2]);
            int low = LowerHexDigit(expectedLowerHex[index * 2 + 1]);
            if (high < 0 || low < 0)
            {
                return false;
            }
            expected[index] = (byte)((high << 4) | low);
        }
        try
        {
            using FileStream stream = File.OpenRead(libraryPath);
            byte[] actual = SHA256.HashData(stream);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }

    private static int LowerHexDigit(char value)
    {
        if (value >= '0' && value <= '9')
        {
            return value - '0';
        }
        if (value >= 'a' && value <= 'f')
        {
            return value - 'a' + 10;
        }
        return -1;
    }
}
