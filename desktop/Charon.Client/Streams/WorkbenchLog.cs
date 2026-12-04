using System.Text.Json;

namespace Charon.Client.Streams;

/// <summary>Reads what Charon's mitmproxy workbench (workbench.py) recorded.</summary>
public static class WorkbenchLog
{
    public static IReadOnlyList<Conversation> Read(string path) => Parse(File.ReadLines(path));

    public static IReadOnlyList<Conversation> Parse(IEnumerable<string> lines)
    {
        var byFlow = new Dictionary<string, Conversation>();
        foreach (var line in lines)
        {
            JsonElement record;
            try
            {
                record = JsonDocument.Parse(line).RootElement;
            }
            catch (JsonException)
            {
                continue; // cut off while being written
            }
            var flow = record.GetProperty("flow").GetString() ?? "";
            switch (record.GetProperty("event").GetString())
            {
                case "open":
                    byFlow[flow] = new Conversation(byFlow.Count + 1, Text(record, "protocol"), Text(record, "client"),
                        record.TryGetProperty("sni", out var sni) && sni.ValueKind == JsonValueKind.String
                            ? $"{sni.GetString()} ({Text(record, "server")})"
                            : Text(record, "server"),
                        flow);
                    break;
                case "close" when byFlow.TryGetValue(flow, out var ended):
                    ended.Closed = true;
                    break;
                case "message" when byFlow.TryGetValue(flow, out var conversation):
                    var sent = record.GetProperty("sent");
                    conversation.Messages.Add(new StreamMessage(
                        conversation.Messages.Count,
                        record.GetProperty("from_client").GetBoolean(),
                        DateTimeOffset.FromUnixTimeMilliseconds((long)(record.GetProperty("time").GetDouble() * 1000)),
                        Convert.FromHexString(Text(record, "data")),
                        sent.ValueKind == JsonValueKind.String ? Convert.FromHexString(sent.GetString()!) : null,
                        record.TryGetProperty("rule", out var rule) && rule.ValueKind == JsonValueKind.String ? rule.GetString() : null,
                        Injected: record.TryGetProperty("injected", out var injected) && injected.ValueKind == JsonValueKind.True));
                    break;
            }
        }
        return [.. byFlow.Values];
    }

    private static string Text(JsonElement record, string name) =>
        record.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString()! : "";
}
