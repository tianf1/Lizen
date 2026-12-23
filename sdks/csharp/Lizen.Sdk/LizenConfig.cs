using System.Buffers;
using System.Text;
using System.Text.Json;

namespace Lizen.Sdk;

/// <summary>
/// Strongly typed client configuration. Serialization uses
/// <see cref="Utf8JsonWriter"/> directly (no reflection, no source-generator
/// requirement), making it safe for NativeAOT trimming.
/// </summary>
public sealed class LizenConfig
{
    public string BaseUrl { get; set; } = string.Empty;
    public string AppId { get; set; } = string.Empty;
    public string SignPubKey { get; set; } = string.Empty;
    public string KexPubKey { get; set; } = string.Empty;
    public string ClientVersion { get; set; } = "lizen-sdk-core/0.1.0";
    public List<string> SpkiPins { get; set; } = new();
    public ulong TimeoutMs { get; set; } = 15000;
    public string? DeviceLabel { get; set; }
    public Dictionary<string, string> CustomHwidFactors { get; set; } = new();

    /// <summary>Serializes this configuration to strict UTF-8 RFC 8259 JSON.</summary>
    public string ToJson()
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("base_url", BaseUrl);
            writer.WriteString("app_id", AppId);
            writer.WriteString("sign_pub_key", SignPubKey);
            writer.WriteString("kex_pub_key", KexPubKey);
            writer.WriteString("client_version", ClientVersion);
            writer.WritePropertyName("spki_pins");
            writer.WriteStartArray();
            foreach (string pin in SpkiPins)
            {
                writer.WriteStringValue(pin);
            }
            writer.WriteEndArray();
            writer.WriteNumber("timeout_ms", TimeoutMs);
            if (DeviceLabel is not null)
            {
                writer.WriteString("device_label", DeviceLabel);
            }
            writer.WritePropertyName("custom_hwid_factors");
            writer.WriteStartObject();
            foreach (KeyValuePair<string, string> pair in CustomHwidFactors)
            {
                writer.WriteString(pair.Key, pair.Value);
            }
            writer.WriteEndObject();
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }
}
