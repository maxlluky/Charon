using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Charon.Client;

/// <summary>
/// Alerts as a layer for the MITRE ATT&amp;CK Navigator
/// (https://mitre-attack.github.io/attack-navigator/): every technique seen,
/// scored by how often, with the processes and evidence as comment.
/// </summary>
public static class AttackLayer
{
    private const int CommentLines = 8;

    public static string Build(IEnumerable<Alert> alerts, string name)
    {
        var byTechnique = alerts.GroupBy(a => a.Technique).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // a file for people, not a web page
        }))
        {
            json.WriteStartObject();
            json.WriteString("name", name);
            json.WriteStartObject("versions");
            json.WriteString("layer", "4.5");
            json.WriteString("navigator", "5.1.0");
            json.WriteEndObject();
            json.WriteString("domain", "enterprise-attack");
            json.WriteString("description", "Behaviour observed by Charon: leads, not verdicts.");

            json.WriteStartArray("techniques");
            // Parents of sub-techniques, unfolded so the sub-techniques show.
            foreach (var parent in byTechnique.Where(g => g.Key.Contains('.')).Select(g => g.Key.Split('.')[0]).Distinct())
            {
                json.WriteStartObject();
                json.WriteString("techniqueID", parent);
                json.WriteBoolean("showSubtechniques", true);
                json.WriteEndObject();
            }
            foreach (var group in byTechnique)
            {
                json.WriteStartObject();
                json.WriteString("techniqueID", group.Key);
                json.WriteNumber("score", group.Count());
                json.WriteString("comment", Comment(group));
                json.WriteBoolean("enabled", true);
                json.WriteEndObject();
            }
            json.WriteEndArray();

            json.WriteStartObject("gradient");
            json.WriteStartArray("colors");
            json.WriteStringValue("#ffe08a");
            json.WriteStringValue("#e5534b");
            json.WriteEndArray();
            json.WriteNumber("minValue", 0);
            json.WriteNumber("maxValue", byTechnique.Count == 0 ? 1 : byTechnique.Max(g => g.Count()));
            json.WriteEndObject();
            json.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static string Comment(IEnumerable<Alert> alerts)
    {
        var lines = alerts.Select(a => $"{a.Process} ({a.Pid}): {a.Evidence}").Distinct().ToList();
        var shown = lines.Take(CommentLines);
        return lines.Count > CommentLines
            ? string.Join('\n', shown) + $"\n… and {lines.Count - CommentLines} more"
            : string.Join('\n', shown);
    }
}
