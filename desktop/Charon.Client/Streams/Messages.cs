namespace Charon.Client.Streams;

/// <summary>One connection between a client and a server.</summary>
/// <param name="Flow">mitmproxy's id of the connection, for injecting into it.</param>
public sealed record Conversation(int Id, string Protocol, string Client, string Server, string? Flow = null)
{
    /// <summary>Messages in the order they were seen.</summary>
    public List<StreamMessage> Messages { get; } = [];

    /// <summary>The connection ended; known for workbench recordings.</summary>
    public bool Closed { get; set; }
}

/// <summary>
/// A chunk of a stream as it was seen: a packet's payload, or what mitmproxy
/// read at once. Protocol messages may span chunks or share one.
/// </summary>
/// <param name="Sent">What was forwarded instead, if a workbench rule changed it.</param>
/// <param name="Body">Where the content starts, after the length field, once the stream is cut into messages.</param>
/// <param name="Injected">Sent by the workbench, not by the program.</param>
public sealed record StreamMessage(
    int Index, bool FromClient, DateTimeOffset Time, byte[] Data,
    byte[]? Sent = null, string? Rule = null, int Body = 0, bool Injected = false);

/// <summary>Conversations read from a capture or a workbench log.</summary>
public static class StreamFile
{
    public static IReadOnlyList<Conversation> Read(string path) =>
        path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) ? WorkbenchLog.Read(path) : PcapngReader.Read(path);
}
