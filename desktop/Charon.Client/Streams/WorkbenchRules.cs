using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Charon.Client.Streams;

/// <summary>A rule of the mitmproxy workbench; see dist/workbench.py.</summary>
/// <param name="Direction"><c>client</c>, <c>server</c> or <c>both</c>.</param>
/// <param name="Match">Hex bytes; <c>??</c> matches any byte.</param>
/// <param name="Action"><c>drop</c> or <c>replace</c>.</param>
public sealed record WorkbenchRule(string Name, string Direction, string Match, string Action, string? Replace = null);

/// <summary>The workbench's rules file, which it re-reads whenever it changes.</summary>
public static class WorkbenchRules
{
    public static string DefaultPath =>
        Path.Combine(System.Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } config
            ? config
            : Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".config"),
            "charon", "workbench.json");

    /// <summary>Appends <paramref name="rule"/>; checks it as the workbench would.</summary>
    public static void Add(string path, WorkbenchRule rule)
    {
        Validate(rule);
        var rules = File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonArray ?? [] : [];
        var entry = new JsonObject
        {
            ["name"] = rule.Name,
            ["direction"] = rule.Direction,
            ["match"] = rule.Match,
            ["action"] = rule.Action,
        };
        if (rule.Replace is not null)
            entry["replace"] = rule.Replace;
        rules.Add(entry);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // Written whole, then renamed: the workbench never reads half a file.
        var partial = path + ".part";
        File.WriteAllText(partial, rules.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }));
        File.Move(partial, path, overwrite: true);
    }

    public static void Validate(WorkbenchRule rule)
    {
        if (rule.Direction is not ("client" or "server" or "both"))
            throw new ArgumentException("Direction must be client, server or both");
        if (rule.Action is not ("drop" or "replace"))
            throw new ArgumentException("Action must be drop or replace");
        if (Pattern(rule.Match, wildcards: true) == 0)
            throw new ArgumentException("The pattern is empty");
        if (rule.Action == "replace")
            Pattern(rule.Replace ?? "", wildcards: false);
    }

    /// <summary>Number of bytes in a hex pattern; throws if it is not one.</summary>
    private static int Pattern(string text, bool wildcards)
    {
        var compact = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        if (compact.Length % 2 != 0)
            throw new ArgumentException($"Odd number of hex digits: {text}");
        for (var i = 0; i < compact.Length; i += 2)
        {
            var pair = compact.AsSpan(i, 2);
            if (wildcards && pair is "??")
                continue;
            if (!Uri.IsHexDigit(pair[0]) || !Uri.IsHexDigit(pair[1]))
                throw new ArgumentException($"Not a hex byte: {pair}");
        }
        return compact.Length / 2;
    }
}
