using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lizen.Sdk;

namespace Lizen.Sdk.Tests;

internal static class Program
{
    private static int _failures;

    private static void Check(bool condition, string message)
    {
        if (!condition)
        {
            _failures++;
            Console.Error.WriteLine("[FAIL] " + message);
        }
        else
        {
            Console.WriteLine("[PASS] " + message);
        }
    }

    private static string FakePubKey(byte seed)
    {
        if (seed == 1)
        {
            // RFC 8032 Ed25519 test-vector public key (valid compressed point).
            return "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        }
        if (seed == 64)
        {
            // RFC 7748 X25519 test-vector public key.
            return "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
        }
        byte[] raw = new byte[32];
        for (int index = 0; index < raw.Length; index++)
        {
            raw[index] = (byte)((seed + index) % 256);
        }
        return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static void TestStatusCodes()
    {
        (LizenStatus Status, int Value)[] expected =
        {
            (LizenStatus.LIZEN_OK, 0),
            (LizenStatus.LIZEN_ERR_INVALID_ARG, -1),
            (LizenStatus.LIZEN_ERR_NETWORK, -2),
            (LizenStatus.LIZEN_ERR_TLS_PIN_MISMATCH, -3),
            (LizenStatus.LIZEN_ERR_CRYPTO_VERIFY, -4),
            (LizenStatus.LIZEN_ERR_SERVER, -5),
            (LizenStatus.LIZEN_ERR_SESSION_KICKED, -6),
            (LizenStatus.LIZEN_ERR_LEASE_INVALID, -7),
            (LizenStatus.LIZEN_ERR_LEASE_EXPIRED, -8),
            (LizenStatus.LIZEN_ERR_HWID_MISMATCH, -9),
            (LizenStatus.LIZEN_ERR_CLOCK_ROLLBACK, -10),
            (LizenStatus.LIZEN_ERR_NO_SESSION, -11),
            (LizenStatus.LIZEN_ERR_INTERNAL_PANIC, -99)
        };
        var distinct = new HashSet<LizenStatus>();
        bool allMatch = true;
        foreach (var entry in expected)
        {
            distinct.Add(entry.Status);
            if ((int)entry.Status != entry.Value)
            {
                allMatch = false;
                Console.Error.WriteLine("[FAIL] status value mismatch: " + entry.Status + " expected " + entry.Value);
            }
        }
        Check(allMatch && distinct.Count == 13, "13 LizenStatus numeric values match the C ABI");
    }

    private static void TestConfigSerialization()
    {
        var config = new LizenConfig
        {
            BaseUrl = "http://127.0.0.1:8080",
            AppId = "018f5e2a-7c3b-7f10-8a64-1f2b3c4d5e6f",
            SignPubKey = FakePubKey(1),
            KexPubKey = FakePubKey(64),
            SpkiPins = new List<string> { "sha256/abc", new string('0', 64) },
            TimeoutMs = 2500,
            DeviceLabel = "quote\" slash\\ newline\n tab\t control\u0001 中文",
            CustomHwidFactors = new Dictionary<string, string>
            {
                ["weird\"key\\"] = "line1\nline2\u001f"
            }
        };
        string json = config.ToJson();
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        bool ok =
            root.GetProperty("base_url").GetString() == config.BaseUrl &&
            root.GetProperty("app_id").GetString() == config.AppId &&
            root.GetProperty("sign_pub_key").GetString() == config.SignPubKey &&
            root.GetProperty("kex_pub_key").GetString() == config.KexPubKey &&
            root.GetProperty("client_version").GetString() == "lizen-sdk-core/0.1.0" &&
            root.GetProperty("timeout_ms").GetUInt64() == 2500 &&
            root.GetProperty("device_label").GetString() == config.DeviceLabel &&
            root.GetProperty("custom_hwid_factors").GetProperty("weird\"key\\").GetString() == "line1\nline2\u001f" &&
            root.GetProperty("spki_pins").GetArrayLength() == 2 &&
            root.GetProperty("spki_pins")[0].GetString() == "sha256/abc";
        Check(ok, "Utf8JsonWriter (NativeAOT-safe) escaping round-trip");

        var minimal = new LizenConfig
        {
            BaseUrl = "http://127.0.0.1:9",
            AppId = config.AppId,
            SignPubKey = config.SignPubKey,
            KexPubKey = config.KexPubKey
        };
        using JsonDocument minimalDocument = JsonDocument.Parse(minimal.ToJson());
        Check(
            !minimalDocument.RootElement.TryGetProperty("device_label", out _) &&
            minimalDocument.RootElement.GetProperty("custom_hwid_factors").ValueKind == JsonValueKind.Object,
            "optional device_label omitted and custom_hwid_factors defaults to {}");
    }

    private static void TestLibraryIntegrity()
    {
        string tempPath = Path.Combine(Path.GetTempPath(), "lizen-sdk-sha256-" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            byte[] payload = Encoding.UTF8.GetBytes("lizen native library integrity test payload");
            File.WriteAllBytes(tempPath, payload);
            string digest = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
            Check(NativeMethods.VerifyNativeLibrarySha256(tempPath, digest), "SHA-256 verification accepts matching lowercase hex");
            string wrong = new string('0', 64);
            Check(!NativeMethods.VerifyNativeLibrarySha256(tempPath, wrong), "SHA-256 verification rejects a wrong digest");
            Check(!NativeMethods.VerifyNativeLibrarySha256(tempPath, digest.ToUpperInvariant()), "SHA-256 verification requires lowercase hex");
            Check(!NativeMethods.VerifyNativeLibrarySha256(tempPath, "abc123"), "SHA-256 verification rejects malformed digest");
            Check(!NativeMethods.VerifyNativeLibrarySha256(tempPath + ".missing", digest), "SHA-256 verification rejects missing file");
            Check(!NativeMethods.VerifyNativeLibrarySha256("", digest), "SHA-256 verification rejects empty path");
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private static string? FindNativeLibrary()
    {
        string? explicitPath = Environment.GetEnvironmentVariable("LIZEN_SDK_CORE_LIB");
        if (!string.IsNullOrEmpty(explicitPath) && File.Exists(explicitPath))
        {
            return explicitPath;
        }
        string[] names = { "liblizen_sdk_core.dylib", "liblizen_sdk_core.so", "lizen_sdk_core.dll" };
        var roots = new List<string> { AppContext.BaseDirectory, Directory.GetCurrentDirectory() };
        DirectoryInfo? current = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && current is not null; depth++)
        {
            roots.Add(current.FullName);
            current = current.Parent;
        }
        foreach (string root in roots)
        {
            foreach (string name in names)
            {
                string direct = Path.Combine(root, name);
                if (File.Exists(direct))
                {
                    return direct;
                }
                string debug = Path.Combine(root, "target", "debug", name);
                if (File.Exists(debug))
                {
                    return debug;
                }
            }
        }
        return null;
    }

    private static void ConfigureResolver(string nativePath)
    {
        try
        {
            NativeLibrary.SetDllImportResolver(
                typeof(NativeMethods).Assembly,
                delegate(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
                {
                    return libraryName == "lizen_sdk_core" ? NativeLibrary.Load(nativePath) : IntPtr.Zero;
                });
        }
        catch (InvalidOperationException)
        {
            // A resolver is already registered (e.g. host-provided); keep it.
        }
    }

    private static void TestNativeSmoke(string? nativePath)
    {
        if (nativePath is null)
        {
            Console.WriteLine("P/Invoke smoke test skipped (native lizen-sdk-core library not found)");
            return;
        }
        byte[] libraryBytes = File.ReadAllBytes(nativePath);
        string libraryDigest = Convert.ToHexString(SHA256.HashData(libraryBytes)).ToLowerInvariant();
        Check(
            NativeMethods.VerifyNativeLibrarySha256(nativePath, libraryDigest),
            "actual native library SHA-256 verifies via constant-time comparison");
        ConfigureResolver(nativePath);

        bool versionOk;
        try
        {
            versionOk = LizenClient.ProtocolVersion() == 1 && LizenClient.SdkVersion().StartsWith("lizen-sdk-core/", StringComparison.Ordinal);
        }
        catch (DllNotFoundException)
        {
            Console.WriteLine("P/Invoke smoke test skipped (native library could not be loaded by the runtime)");
            return;
        }
        Check(versionOk, "protocol_version=1 and sdk_version static string");

        var config = new LizenConfig
        {
            BaseUrl = "http://127.0.0.1:9",
            AppId = "018f5e2a-7c3b-7f10-8a64-1f2b3c4d5e6f",
            SignPubKey = FakePubKey(1),
            KexPubKey = FakePubKey(64),
            DeviceLabel = "csharp-test",
            CustomHwidFactors = new Dictionary<string, string> { ["device"] = "cs-test-device" }
        };
        var client = new LizenClient(config);
        string hwid = client.CollectHwidJson();
        Check(hwid.Length > 2 && hwid.Contains("custom:", StringComparison.Ordinal), "collect_hwid_json returns hashed factors with custom: prefix");
        client.Dispose();
        client.Dispose(); // idempotent
        bool disposedThrew = false;
        try
        {
            _ = client.CollectHwidJson();
        }
        catch (ObjectDisposedException)
        {
            disposedThrew = true;
        }
        Check(disposedThrew, "post-Dispose calls throw ObjectDisposedException");

        bool invalidConfigThrew = false;
        try
        {
            using var bad = new LizenClient("{not-json");
        }
        catch (LizenException exception)
        {
            invalidConfigThrew = exception.Status == LizenStatus.LIZEN_ERR_INVALID_ARG && exception.ErrorCode == "INVALID_ARG";
        }
        Check(invalidConfigThrew, "invalid config raises LizenException(INVALID_ARG, INVALID_ARG)");
    }

    private static int Main()
    {
        Console.WriteLine("== Lizen.Sdk.Tests (zero-NuGet console runner) ==");
        TestStatusCodes();
        TestConfigSerialization();
        TestLibraryIntegrity();
        string? nativePath = FindNativeLibrary();
        Console.WriteLine("native library: " + (nativePath ?? "(not found)"));
        TestNativeSmoke(nativePath);
        if (_failures == 0)
        {
            Console.WriteLine("C# SDK tests PASSED");
            return 0;
        }
        Console.Error.WriteLine("C# SDK tests FAILED: " + _failures + " failure(s)");
        return 1;
    }
}
