using System.Globalization;
using System.Text.Json;

namespace Charon.Client.Streams;

/// <summary>
/// Hands messages to the mitmproxy workbench, which sends them into a live
/// connection as if the program or the server had sent them.
/// </summary>
public static class Injector
{
    public const int MaxRepeat = 10_000;

    public static string Directory =>
        Path.Combine(System.Environment.GetEnvironmentVariable("XDG_CACHE_HOME") is { Length: > 0 } cache
            ? cache
            : Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".cache"),
            "charon", "inject");

    /// <summary>Queues <paramref name="data"/> for the connection <paramref name="flow"/>.</summary>
    /// <param name="toServer">Sent to the server as if from the program, else to the program.</param>
    /// <param name="interval">Pause between repetitions.</param>
    public static string Send(string flow, bool toServer, byte[] data, int repeat, TimeSpan interval, string? directory = null)
    {
        if (data.Length == 0)
            throw new ArgumentException("The message is empty.");
        if (repeat is < 1 or > MaxRepeat)
            throw new ArgumentException($"Repetitions: 1 to {MaxRepeat}.");
        directory ??= Directory;
        System.IO.Directory.CreateDirectory(directory);
        var request = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["flow"] = flow,
            ["to"] = toServer ? "server" : "client",
            ["data"] = Convert.ToHexStringLower(data),
            ["repeat"] = repeat,
            ["interval"] = interval.TotalSeconds,
        }, InjectJson.Default.DictionaryStringObject);
        // Written whole, then renamed: the workbench never reads half a request.
        var name = $"{DateTime.UtcNow.Ticks.ToString(CultureInfo.InvariantCulture)}-{Guid.NewGuid():N}";
        var path = Path.Combine(directory, name + ".json");
        File.WriteAllText(path + ".part", request);
        File.Move(path + ".part", path);
        return path;
    }

    /// <summary>Hex digits with any spacing, as typed or copied from a dump.</summary>
    public static byte[] ParseHex(string text)
    {
        var compact = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        try
        {
            return Convert.FromHexString(compact);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Hex digits only, in pairs.");
        }
    }
}

[System.Text.Json.Serialization.JsonSerializable(typeof(Dictionary<string, object>))]
[System.Text.Json.Serialization.JsonSerializable(typeof(int))]
[System.Text.Json.Serialization.JsonSerializable(typeof(double))]
[System.Text.Json.Serialization.JsonSerializable(typeof(string))]
internal sealed partial class InjectJson : System.Text.Json.Serialization.JsonSerializerContext;
