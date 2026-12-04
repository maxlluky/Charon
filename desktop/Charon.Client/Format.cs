using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Charon.Client;

/// <summary>Display formatting, shared by every view.</summary>
public static class Format
{
    private static readonly string[] Units = ["B", "KB", "MB", "GB", "TB"];
    private static readonly CultureInfo Culture = CultureInfo.InvariantCulture;

    public static string Bytes(long n)
    {
        double value = n;
        var unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return unit == 0
            ? string.Create(Culture, $"{n} B")
            : string.Create(Culture, $"{value:0.0} {Units[unit]}");
    }

    public static string Rate(double perSecond) =>
        perSecond < 0.5 ? "–" : $"{Bytes((long)Math.Round(perSecond))}/s";

    /// <summary>A count, or a dash for none.</summary>
    public static string Count(long n) => n == 0 ? "–" : n.ToString(Culture);

    public static string Protocol(int number) => number switch
    {
        6 => "TCP",
        17 => "UDP",
        _ => number.ToString(Culture),
    };

    /// <summary>Local wall-clock time of a Unix timestamp.</summary>
    public static string Clock(long unixSeconds) =>
        DateTimeOffset.FromUnixTimeSeconds(unixSeconds).ToLocalTime().ToString("HH:mm:ss", Culture);

    /// <summary>Address and port; just the address if the port is unknown (0).</summary>
    public static string Endpoint(string addr, int port) =>
        port == 0 ? addr : addr.Contains(':') ? $"[{addr}]:{port}" : $"{addr}:{port}";

    // Directories that say nothing about which program lives in them.
    private static readonly string[] GenericDirectories = ["bin", "lib", "libexec", "versions", "current", "app"];

    /// <summary>
    /// The process name, with the program's directory in front if the name is
    /// only a version number: <c>tool 2.1.329</c> rather than <c>2.1.329</c>.
    /// </summary>
    public static string ProcessName(string name, string? exe)
    {
        if (name.Any(char.IsLetter) || exe is null)
            return name;
        var owner = exe.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .SkipLast(1)
            .LastOrDefault(dir => dir.Any(char.IsLetter) && !GenericDirectories.Contains(dir, StringComparer.OrdinalIgnoreCase));
        return owner is null ? name : $"{owner} {name}";
    }

    /// <summary>A program path with the user's home directory shortened to <c>~</c>.</summary>
    public static string Program(string? path) =>
        Program(path, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    public static string Program(string? path, string home)
    {
        if (path is null)
            return "program unknown";
        return home.Length > 1 && path.StartsWith(home + "/", StringComparison.Ordinal)
            ? "~" + path[home.Length..]
            : path;
    }

    /// <summary>Header line of a captured TLS read or write.</summary>
    public static string TlsHeader(TlsRecord record)
    {
        var arrow = record.Outgoing ? "→ sent" : "← received";
        var header = $"{Clock(record.Time)} {arrow} · {Bytes(record.Total)} · {record.Comm}";
        return record.Total > record.Data.Length
            ? $"{header} · first {Bytes(record.Data.Length)} captured"
            : header;
    }

    /// <summary>
    /// Payload as text if it is mostly printable, otherwise a hex dump of its
    /// beginning. At most <paramref name="maxLines"/> lines.
    /// </summary>
    public static string Payload(byte[] data, int maxLines = 200) =>
        Limit(IsText(data) ? TextLines(data) : HexLines(data), maxLines);

    /// <summary>
    /// A request or response body: indented if it is complete JSON, otherwise
    /// as <see cref="Payload"/>.
    /// </summary>
    public static string Body(byte[] data, int maxLines = 200) =>
        IndentedJson(data) is { } json ? Limit([.. json.Split('\n')], maxLines) : Payload(data, maxLines);

    private static string? IndentedJson(byte[] data)
    {
        var start = Array.FindIndex(data, b => !char.IsWhiteSpace((char)b));
        if (start < 0 || data[start] is not ((byte)'{' or (byte)'['))
            return null;
        try
        {
            using var document = JsonDocument.Parse(data);
            using var buffer = new MemoryStream();
            using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
            {
                Indented = true,
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // shown, not embedded anywhere
            }))
            {
                document.WriteTo(writer);
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }
        catch (JsonException)
        {
            return null; // cut off, or not JSON after all
        }
    }

    private static string Limit(List<string> lines, int maxLines) =>
        lines.Count <= maxLines
            ? string.Join('\n', lines)
            : string.Join('\n', lines.Take(maxLines)) + "\n… truncated";

    private static bool IsText(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        if (text.Length == 0)
            return true;
        var odd = text.Count(c => c == '�' || (char.IsControl(c) && c is not ('\r' or '\n' or '\t')));
        return odd * 100 / text.Length < 15;
    }

    private static List<string> TextLines(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        return [.. text.Split('\n').Select(line => new string([.. line.TrimEnd('\r').Select(Clean)]))];

        static char Clean(char c) => c switch
        {
            '\t' => ' ',
            '�' => '·',
            _ when char.IsControl(c) => '·',
            _ => c,
        };
    }

    /// <summary>Offset, 16 bytes in hex, and the same as text; at most <paramref name="maxBytes"/>.</summary>
    public static string HexDump(byte[] data, int maxBytes = 4096)
    {
        var lines = data.Take(maxBytes).Chunk(16).Select((chunk, row) =>
        {
            var hex = string.Join(' ', chunk.Select(b => b.ToString("x2", Culture)));
            var ascii = new string([.. chunk.Select(b => b is >= 0x20 and < 0x7f ? (char)b : '·')]);
            return string.Create(Culture, $"{row * 16:x4}  {hex,-47}  {ascii}");
        }).ToList();
        if (data.Length > maxBytes)
            lines.Add($"… {data.Length - maxBytes} more bytes");
        return string.Join('\n', lines);
    }

    private static List<string> HexLines(byte[] data)
    {
        const int shown = 64;
        var lines = data.Take(shown).Chunk(16).Select(chunk =>
        {
            var hex = string.Join(' ', chunk.Select(b => b.ToString("x2", Culture)));
            var ascii = new string([.. chunk.Select(b => b is >= 0x20 and < 0x7f ? (char)b : '·')]);
            return $"  {hex,-47}  {ascii}";
        }).ToList();
        if (data.Length > shown)
            lines.Add($"  … binary, {data.Length - shown} more bytes");
        return lines;
    }
}
