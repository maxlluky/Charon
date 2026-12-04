using System.Text.Json;
using System.Text.Json.Serialization;

namespace Charon.Client;

// Messages of the Charon service, one JSON document per line. They mirror
// `charon-proto` in the Rust workspace; field names are snake_case there.

/// <summary>Sent by the service.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "t")]
[JsonDerivedType(typeof(Snapshot), "snapshot")]
[JsonDerivedType(typeof(TlsRecord), "tls")]
[JsonDerivedType(typeof(HttpRequest), "http")]
[JsonDerivedType(typeof(Alert), "alert")]
public abstract record ServiceEvent;

/// <summary>The complete current state, sent once per second and after each command.</summary>
public sealed record Snapshot : ServiceEvent
{
    public IReadOnlyList<ProcessInfo> Procs { get; init; } = [];
    public IReadOnlyList<ConnectionInfo> Conns { get; init; } = [];
    /// <summary>Blocked program paths.</summary>
    public IReadOnlyList<string> Rules { get; init; } = [];
    /// <summary>Optional features that could not be enabled at start.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];
    /// <summary>Number of TLS libraries whose plaintext is captured.</summary>
    public int TlsLibs { get; init; }
    public bool ShowLocal { get; init; }
    /// <summary>Packet captures, running ones first.</summary>
    public IReadOnlyList<CaptureInfo> Captures { get; init; } = [];
    /// <summary>Result of the last command, if any.</summary>
    public string? Status { get; init; }
}

public sealed record ProcessInfo
{
    public uint Pid { get; init; }
    public string Name { get; init; } = "";
    public string? Exe { get; init; }
    public long Tx { get; init; }
    public long Rx { get; init; }
    public double TxRate { get; init; }
    public double RxRate { get; init; }
    public long Dropped { get; init; }
    public int OpenConns { get; init; }
    public bool Blocked { get; init; }
    public bool Capturing { get; init; }
}

public sealed record ConnectionInfo
{
    public uint Pid { get; init; }
    /// <summary>IP protocol number.</summary>
    public int Proto { get; init; }
    public string Addr { get; init; } = "";
    public int Port { get; init; }
    public string? Host { get; init; }
    /// <summary>ISO 3166 country code.</summary>
    public string? Country { get; init; }
    public string? Place { get; init; }
    public string? Operator { get; init; }
    public long Tx { get; init; }
    public long Rx { get; init; }
    public double TxRate { get; init; }
    public double RxRate { get; init; }
    public long Dropped { get; init; }
    public bool Closed { get; init; }
}

public sealed record CaptureInfo
{
    public uint Pid { get; init; }
    public string Name { get; init; } = "";
    /// <summary>The pcapng file.</summary>
    public string Path { get; init; } = "";
    public long Packets { get; init; }
    public long Bytes { get; init; }
    /// <summary>TLS secrets from the program's key log; Wireshark decrypts with them.</summary>
    public long Keys { get; init; }
    public bool Active { get; init; }
}

/// <summary>Plaintext passed to or returned from a TLS library.</summary>
public sealed record TlsRecord : ServiceEvent
{
    public uint Pid { get; init; }
    /// <summary>Thread name.</summary>
    public string Comm { get; init; } = "";
    public bool Outgoing { get; init; }
    /// <summary>Size of the original buffer; <see cref="Data"/> may be shorter.</summary>
    public long Total { get; init; }
    /// <summary>Seconds since the Unix epoch.</summary>
    public long Time { get; init; }
    [JsonConverter(typeof(HexConverter))]
    public byte[] Data { get; init; } = [];
}

/// <summary>
/// A decoded HTTP request. Sent again with the same <see cref="Id"/> when more
/// of it is known, such as the response.
/// </summary>
public sealed record HttpRequest : ServiceEvent
{
    public ulong Id { get; init; }
    public uint Pid { get; init; }
    public string Comm { get; init; } = "";
    public long Time { get; init; }
    public string Version { get; init; } = "";
    public string Method { get; init; } = "";
    public string Host { get; init; } = "";
    public string Path { get; init; } = "";
    [JsonConverter(typeof(HeaderListConverter))]
    public IReadOnlyList<Header> Headers { get; init; } = [];
    /// <summary>Beginning of the request body, decompressed where possible.</summary>
    [JsonConverter(typeof(HexConverter))]
    public byte[] Body { get; init; } = [];
    public long BodySize { get; init; }
    public int? Status { get; init; }
    [JsonConverter(typeof(HeaderListConverter))]
    public IReadOnlyList<Header> ResponseHeaders { get; init; } = [];
    public long ResponseSize { get; init; }
    public IReadOnlyList<Finding> Findings { get; init; } = [];
    /// <summary>Some headers could not be decoded.</summary>
    public bool Incomplete { get; init; }

    /// <summary>Whether the request contains data that identifies the machine or user.</summary>
    public bool Identifies => Findings.Any(f => f.Kind.Identifies());
}

public sealed record Header(string Name, string Value);

/// <summary>
/// Behaviour of a process that matches a technique of MITRE ATT&amp;CK. A lead
/// to look into, not a verdict.
/// </summary>
public sealed record Alert : ServiceEvent
{
    public ulong Id { get; init; }
    /// <summary>Seconds since the Unix epoch.</summary>
    public long Time { get; init; }
    public uint Pid { get; init; }
    public string Process { get; init; } = "";
    public string? Exe { get; init; }
    /// <summary>Technique id, for example <c>T1567.004</c>.</summary>
    public string Technique { get; init; } = "";
    /// <summary>The technique's name in ATT&amp;CK, in English.</summary>
    public string Name { get; init; } = "";
    public string Tactic { get; init; } = "";
    public Severity Severity { get; init; }
    public string Summary { get; init; } = "";
    public string Evidence { get; init; } = "";

    /// <summary>The technique's page on attack.mitre.org.</summary>
    public string Url => $"https://attack.mitre.org/techniques/{Technique.Replace('.', '/')}/";
}

[JsonConverter(typeof(SnakeCaseEnumConverter<Severity>))]
public enum Severity
{
    Low,
    Medium,
    High,
}

/// <summary>Something in a request that identifies the machine or user, or grants access.</summary>
public sealed record Finding
{
    public FindingKind Kind { get; init; }
    /// <summary>Where it was found, for example <c>Header cookie</c>.</summary>
    public string Place { get; init; } = "";
    /// <summary>The matching text; secrets are shortened.</summary>
    public string Excerpt { get; init; } = "";
}

[JsonConverter(typeof(SnakeCaseEnumConverter<FindingKind>))]
public enum FindingKind
{
    Hostname,
    MachineId,
    Hardware,
    MacAddress,
    HomePath,
    Username,
    Email,
    Credential,
    Cookie,
}

public static class FindingKindExtensions
{
    /// <summary>
    /// Whether this identifies the machine or its user, as opposed to the
    /// credentials any logged-in session sends.
    /// </summary>
    public static bool Identifies(this FindingKind kind) =>
        kind is not (FindingKind.Credential or FindingKind.Cookie);

    public static string Label(this FindingKind kind) => kind switch
    {
        FindingKind.Hostname => "host name",
        FindingKind.MachineId => "machine ID",
        FindingKind.Hardware => "serial number",
        FindingKind.MacAddress => "MAC address",
        FindingKind.HomePath => "home path",
        FindingKind.Username => "user name",
        FindingKind.Email => "email address",
        FindingKind.Credential => "credentials",
        FindingKind.Cookie => "cookie",
        _ => kind.ToString(),
    };
}

/// <summary>Sent to the service.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "cmd")]
[JsonDerivedType(typeof(ToggleBlock), "toggle_block")]
[JsonDerivedType(typeof(ToggleCapture), "toggle_capture")]
[JsonDerivedType(typeof(ShowLocal), "show_local")]
[JsonDerivedType(typeof(DeleteCapture), "delete_capture")]
[JsonDerivedType(typeof(DeleteCaptures), "delete_captures")]
public abstract record ServiceCommand;

/// <summary>Blocks the program at <paramref name="Exe"/>, or unblocks it.</summary>
public sealed record ToggleBlock(string Exe) : ServiceCommand;

/// <summary>
/// Starts a packet capture of the process and its children, or ends it.
/// <paramref name="Name"/> names the file; the secrets in <paramref name="KeyLog"/>,
/// the program's <c>SSLKEYLOGFILE</c>, go into it.
/// </summary>
public sealed record ToggleCapture(uint Pid, string? Name = null, string? KeyLog = null) : ServiceCommand;

/// <summary>Whether loopback traffic is reported.</summary>
public sealed record ShowLocal(bool On) : ServiceCommand;

/// <summary>Deletes a finished capture file.</summary>
public sealed record DeleteCapture(string Path) : ServiceCommand;

/// <summary>Deletes these finished capture files: the ones a user confirmed.</summary>
public sealed record DeleteCaptures(IReadOnlyList<string> Paths) : ServiceCommand;

public static class Protocol
{
    /// <summary>Where the daemon listens by default.</summary>
    public const string SocketPath = "/run/charon/charon.sock";

    /// <summary>Parses one line from the service; <c>null</c> if it is not understood.</summary>
    public static ServiceEvent? Parse(string line)
    {
        try
        {
            return JsonSerializer.Deserialize(line, ProtocolJson.Default.ServiceEvent);
        }
        catch (Exception e) when (e is JsonException or NotSupportedException)
        {
            // A message type of a newer service, or garbage: skip it.
            return null;
        }
    }

    public static string Serialize(ServiceCommand command) =>
        JsonSerializer.Serialize(command, ProtocolJson.Default.ServiceCommand);
}

/// <summary>Serialization code generated at compile time: fast, and safe to trim.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    AllowOutOfOrderMetadataProperties = true)]
[JsonSerializable(typeof(ServiceEvent))]
[JsonSerializable(typeof(ServiceCommand))]
internal sealed partial class ProtocolJson : JsonSerializerContext;

internal sealed class SnakeCaseEnumConverter<T>() : JsonStringEnumConverter<T>(JsonNamingPolicy.SnakeCaseLower)
    where T : struct, Enum;

/// <summary>Bytes as a hex string.</summary>
internal sealed class HexConverter : JsonConverter<byte[]>
{
    public override byte[] Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
        Convert.FromHexString(reader.GetString() ?? "");

    public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Convert.ToHexStringLower(value));
}

/// <summary>Headers as a list of <c>[name, value]</c> pairs.</summary>
internal sealed class HeaderListConverter : JsonConverter<IReadOnlyList<Header>>
{
    public override IReadOnlyList<Header> Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        var headers = new List<Header>();
        Expect(ref reader, JsonTokenType.StartArray);
        while (reader.Read() && reader.TokenType == JsonTokenType.StartArray)
        {
            reader.Read();
            var name = reader.GetString() ?? "";
            reader.Read();
            var value = reader.GetString() ?? "";
            reader.Read();
            Expect(ref reader, JsonTokenType.EndArray);
            headers.Add(new Header(name, value));
        }
        Expect(ref reader, JsonTokenType.EndArray);
        return headers;
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<Header> value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (var header in value)
        {
            writer.WriteStartArray();
            writer.WriteStringValue(header.Name);
            writer.WriteStringValue(header.Value);
            writer.WriteEndArray();
        }
        writer.WriteEndArray();
    }

    private static void Expect(ref Utf8JsonReader reader, JsonTokenType token)
    {
        if (reader.TokenType != token)
            throw new JsonException($"{token} expected, found {reader.TokenType}");
    }
}
