using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Lizen.Sdk;

/// <summary>
/// Thin, SafeHandle-backed wrapper over the Lizen C ABI. All cryptography,
/// networking, HWID collection and lease verification are delegated to the
/// native core. Dispose is idempotent and disconnects WebSocket before freeing.
/// </summary>
public sealed class LizenClient : IDisposable
{
    private delegate int JsonCall(IntPtr client, out IntPtr outJson, out IntPtr outErrJson);

    private readonly LizenClientHandle _handle;
    private readonly object _wsLock = new();
    private NativeMethods.NativePushCallback? _callback;
    [ThreadStatic]
    private static int _wsCallbackDepth;
    private volatile bool _disposed;

    public LizenClient(LizenConfig config)
        : this(config is null ? throw new ArgumentNullException(nameof(config)) : config.ToJson())
    {
    }

    public LizenClient(string configJson)
    {
        if (configJson is null)
        {
            throw new ArgumentNullException(nameof(configJson));
        }
        byte[] configBytes = NativeMethods.Utf8Z(configJson);
        int status = NativeMethods.lizen_client_create(configBytes, out IntPtr nativeClient, out IntPtr outErr);
        string errorText = NativeMethods.TakeString(outErr);
        if (status != 0)
        {
            throw LizenException.FromNative(status, errorText);
        }
        if (nativeClient == IntPtr.Zero)
        {
            throw new LizenException(LizenStatus.LIZEN_ERR_INVALID_ARG, "INVALID_ARG", "native client handle is NULL");
        }
        _handle = new LizenClientHandle(nativeClient);
    }

    /// <summary>Supported Wire protocol version.</summary>
    public static int ProtocolVersion()
    {
        return NativeMethods.lizen_protocol_version();
    }

    /// <summary>Static SDK version string (read-only, never freed).</summary>
    public static string SdkVersion()
    {
        IntPtr pointer = NativeMethods.lizen_sdk_version();
        return pointer == IntPtr.Zero ? string.Empty : (Marshal.PtrToStringUTF8(pointer) ?? string.Empty);
    }

    public string CollectHwidJson()
    {
        return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
        {
            return NativeMethods.lizen_collect_hwid_json(client, out json, out err);
        });
    }

    public string ActivateKey(string licenseKey, bool allowRebind = false, bool requestOfflineLease = false)
    {
        byte[] keyBytes = NativeMethods.Utf8Z(licenseKey);
        try
        {
            return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
            {
                return NativeMethods.lizen_activate_key(client, keyBytes, allowRebind, requestOfflineLease, out json, out err);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    public string RegisterAccount(string username, string? email, string password)
    {
        byte[] usernameBytes = NativeMethods.Utf8Z(username);
        byte[]? emailBytes = NativeMethods.Utf8ZOrNull(email);
        byte[] passwordBytes = NativeMethods.Utf8Z(password);
        try
        {
            return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
            {
                return NativeMethods.lizen_register_account(client, usernameBytes, emailBytes, passwordBytes, out json, out err);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public string LoginAccount(
        string username,
        string password,
        string? planCode = null,
        bool allowRebind = false,
        bool requestOfflineLease = false)
    {
        byte[] usernameBytes = NativeMethods.Utf8Z(username);
        byte[] passwordBytes = NativeMethods.Utf8Z(password);
        byte[]? planBytes = NativeMethods.Utf8ZOrNull(planCode);
        try
        {
            return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
            {
                return NativeMethods.lizen_login_account(
                    client,
                    usernameBytes,
                    passwordBytes,
                    planBytes,
                    allowRebind,
                    requestOfflineLease,
                    out json,
                    out err);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public string RechargeKey(string licenseKey, string? subjectId = null, string? password = null)
    {
        byte[]? subjectBytes = NativeMethods.Utf8ZOrNull(subjectId);
        byte[] keyBytes = NativeMethods.Utf8Z(licenseKey);
        byte[]? passwordBytes = NativeMethods.Utf8ZOrNull(password);
        try
        {
            return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
            {
                return NativeMethods.lizen_recharge_key(client, subjectBytes, keyBytes, passwordBytes, out json, out err);
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
            if (passwordBytes is not null)
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
    }

    public string Heartbeat()
    {
        return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
        {
            return NativeMethods.lizen_heartbeat(client, out json, out err);
        });
    }

    public string ConsumeUsage(long amount, string? requestId = null)
    {
        byte[]? requestBytes = NativeMethods.Utf8ZOrNull(requestId);
        return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
        {
            return NativeMethods.lizen_consume_usage(client, amount, requestBytes, out json, out err);
        });
    }

    public string Logout()
    {
        return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
        {
            return NativeMethods.lizen_logout(client, out json, out err);
        });
    }

    public string VerifyOfflineLease(string leaseStr, long highWaterTs = 0, long maxRollbackJitterSecs = 0)
    {
        byte[] leaseBytes = NativeMethods.Utf8Z(leaseStr);
        return CallJson(delegate(IntPtr client, out IntPtr json, out IntPtr err)
        {
            return NativeMethods.lizen_verify_offline_lease(client, leaseBytes, highWaterTs, maxRollbackJitterSecs, out json, out err);
        });
    }

    /// <summary>
    /// Registers the signed WebSocket push callback. The delegate is strongly
    /// held in <see cref="_callback"/> until <see cref="WsDisconnect"/> or
    /// <see cref="Dispose"/> has returned (after the background thread joined).
    /// Host exceptions are swallowed so they never cross the P/Invoke boundary.
    /// </summary>
    public void WsConnect(Action<string> callback)
    {
        if (callback is null)
        {
            throw new ArgumentNullException(nameof(callback));
        }
        if (_wsCallbackDepth > 0)
        {
            throw new LizenException(
                LizenStatus.LIZEN_ERR_INVALID_ARG,
                "REENTRANT",
                "WsConnect cannot be called from inside the WebSocket callback thread");
        }
        lock (_wsLock)
        {
            EnsureOpen();
            IntPtr handle = _handle.DangerousGetHandle();
            // Stop and join an older listener before replacing the delegate.
            int stopStatus = NativeMethods.lizen_ws_disconnect(handle);
            if (stopStatus != 0)
            {
                // Keep the old delegate rooted if native shutdown failed.
                throw LizenException.FromNative(stopStatus, string.Empty);
            }
            _callback = null;

            var nativeCallback = new NativeMethods.NativePushCallback(delegate(IntPtr eventJson, IntPtr userData)
            {
                _wsCallbackDepth++;
                try
                {
                    string? text = Marshal.PtrToStringUTF8(eventJson);
                    if (text is not null)
                    {
                        callback(text);
                    }
                }
                catch
                {
                    // Never let a managed exception escape into the native WS thread.
                }
                finally
                {
                    _wsCallbackDepth--;
                }
            });
            _callback = nativeCallback;
            GC.KeepAlive(_callback);

            int status = NativeMethods.lizen_ws_connect(handle, nativeCallback, IntPtr.Zero, out IntPtr outErr);
            string errorText = NativeMethods.TakeString(outErr);
            if (status != 0)
            {
                int cleanupStatus = NativeMethods.lizen_ws_disconnect(handle);
                if (cleanupStatus == 0)
                {
                    _callback = null;
                }
                throw LizenException.FromNative(status, errorText);
            }
        }
    }

    /// <summary>Stops the WS listener and releases the callback delegates after join.</summary>
    public void WsDisconnect()
    {
        if (_wsCallbackDepth > 0)
        {
            throw new LizenException(
                LizenStatus.LIZEN_ERR_INVALID_ARG,
                "REENTRANT",
                "WsDisconnect cannot be called from inside the WebSocket callback thread");
        }
        lock (_wsLock)
        {
            if (_disposed)
            {
                return;
            }
            int status = NativeMethods.lizen_ws_disconnect(_handle.DangerousGetHandle());
            if (status != 0)
            {
                // Keep the delegate rooted until client_free/dispose joins later.
                throw LizenException.FromNative(status, string.Empty);
            }
            _callback = null;
        }
    }

    public void Dispose()
    {
        DisposeCore();
        if (_disposed)
        {
            GC.SuppressFinalize(this);
        }
    }

    ~LizenClient()
    {
        try
        {
            DisposeCore();
        }
        catch
        {
            // Never throw from a finalizer.
        }
    }

    private void DisposeCore()
    {
        if (_wsCallbackDepth > 0)
        {
            // Never tear down the handle/delegate from inside the callback that
            // is currently executing on this thread.
            return;
        }
        lock (_wsLock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            try
            {
                if (!_handle.IsClosed && !_handle.IsInvalid)
                {
                    // Join the WS thread before dropping delegates and freeing the client.
                    _ = NativeMethods.lizen_ws_disconnect(_handle.DangerousGetHandle());
                }
            }
            finally
            {
                try
                {
                    // lizen_client_free also stops/joins any remaining WS thread.
                    if (!_handle.IsClosed)
                    {
                        _handle.Dispose();
                    }
                }
                finally
                {
                    // Keep _callback strongly rooted until both native teardown
                    // calls above have returned.
                    _callback = null;
                }
            }
        }
    }

    private string CallJson(JsonCall call)
    {
        EnsureOpen();
        bool addedReference = false;
        _handle.DangerousAddRef(ref addedReference);
        try
        {
            int status = call(_handle.DangerousGetHandle(), out IntPtr outJson, out IntPtr outErr);
            string json = NativeMethods.TakeString(outJson);
            string errorText = NativeMethods.TakeString(outErr);
            if (status != 0)
            {
                throw LizenException.FromNative(status, errorText);
            }
            return json;
        }
        finally
        {
            if (addedReference)
            {
                _handle.DangerousRelease();
            }
        }
    }

    private void EnsureOpen()
    {
        if (_disposed || _handle.IsClosed || _handle.IsInvalid)
        {
            throw new ObjectDisposedException(nameof(LizenClient));
        }
    }
}
