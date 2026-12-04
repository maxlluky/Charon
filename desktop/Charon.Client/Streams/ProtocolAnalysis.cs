using System.Globalization;
using System.Text;

namespace Charon.Client.Streams;

/// <summary>How a byte position behaves across the messages of a group.</summary>
public enum ByteRole
{
    /// <summary>The same in every message: magic, version, type.</summary>
    Constant,
    /// <summary>Grows from message to message: a sequence number.</summary>
    Counter,
    Varying,
}

/// <summary>Messages of one direction that share the byte at the type offset.</summary>
/// <param name="Roles">Of the bytes after the length field.</param>
public sealed record MessageGroup(
    bool FromClient,
    byte Type,
    int Count,
    int MinLength,
    int MaxLength,
    IReadOnlyList<ByteRole> Roles,
    double Entropy);

/// <param name="Framing">The length field the stream was cut by, if one was found.</param>
public sealed record Analysis(
    double Entropy,
    string Verdict,
    LengthField? Framing,
    IReadOnlyList<MessageGroup> Groups,
    IReadOnlyList<string> Strings);

/// <summary>
/// First guesses about an unknown protocol, as an analyst would make them by
/// hand: is it encrypted, which byte is a message type, where is the length,
/// what is constant, what counts up, which text is readable.
/// </summary>
public static class ProtocolAnalysis
{
    /// <summary>Byte positions examined per message.</summary>
    public const int Positions = 32;
    private const int MinString = 4;
    private const int MaxStrings = 40;

    /// <summary>
    /// Analyzes <paramref name="messages"/>, already cut by <paramref name="framing"/>
    /// if given; <paramref name="typeOffset"/> counts from the end of the length
    /// field, negative for a type byte in front of it.
    /// </summary>
    public static Analysis Analyze(IReadOnlyList<StreamMessage> messages, int typeOffset, LengthField? framing = null)
    {
        var all = messages.SelectMany(m => m.Data).ToArray();
        var entropy = Entropy(all);
        // Random bytes have no structure to group by.
        var groups = Encrypted(entropy, all.Length) ? [] : messages
            .Where(m => m.Body + typeOffset >= 0 && m.Data.Length > m.Body + typeOffset)
            .GroupBy(m => (m.FromClient, Type: m.Data[m.Body + typeOffset]))
            .OrderByDescending(g => g.Key.FromClient).ThenByDescending(g => g.Count())
            .Select(g => Group(g.Key.FromClient, g.Key.Type, [.. g]))
            .ToList<MessageGroup>();
        var strings = messages.SelectMany(m => Strings(m.Data)).Distinct().Take(MaxStrings).ToList();
        return new Analysis(entropy, Verdict(entropy, all.Length), framing, groups, strings);
    }

    /// <summary>Shannon entropy in bits per byte: 8 for random data.</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
            counts[b]++;
        double sum = 0;
        foreach (var count in counts)
        {
            if (count == 0)
                continue;
            var p = (double)count / data.Length;
            sum -= p * Math.Log2(p);
        }
        return sum;
    }

    private static bool Encrypted(double entropy, int bytes) => bytes >= 256 && entropy >= 7.5;

    private static string Verdict(double entropy, int bytes) => bytes switch
    {
        < 256 => "Not enough data to tell.",
        _ when Encrypted(entropy, bytes) => "Nearly random: probably encrypted or compressed. The structure is in the client; look for its encryption there.",
        _ when entropy >= 6.5 => "Partly random: a plain header with encrypted or compressed content, or dense binary data.",
        _ => "Structured: fields can be read straight from the traffic.",
    };

    private static MessageGroup Group(bool fromClient, byte type, List<StreamMessage> messages)
    {
        var lengths = messages.Select(m => m.Data.Length).ToList();
        var bodies = messages.Select(m => m.Data.AsSpan(m.Body).ToArray()).ToList();
        var roles = new List<ByteRole>();
        // One message says nothing about which bytes change.
        for (var position = 0; messages.Count > 1 && position < Math.Min(Positions, bodies.Min(b => b.Length)); position++)
            roles.Add(Role(bodies.Select(b => b[position]).ToList()));
        return new MessageGroup(
            fromClient, type, messages.Count, lengths.Min(), lengths.Max(), roles,
            Entropy(messages.SelectMany(m => m.Data).ToArray()));
    }

    private static ByteRole Role(List<byte> values)
    {
        if (values.All(v => v == values[0]))
            return ByteRole.Constant;
        var rising = values.Count >= 3 && values.Zip(values.Skip(1)).All(p => p.Second == (byte)(p.First + 1) || p.Second > p.First);
        return rising ? ByteRole.Counter : ByteRole.Varying;
    }

    /// <summary>Runs of printable ASCII, as the `strings` tool finds them.</summary>
    public static IEnumerable<string> Strings(byte[] data)
    {
        var start = -1;
        for (var i = 0; i <= data.Length; i++)
        {
            var printable = i < data.Length && data[i] is >= 0x20 and < 0x7F;
            if (printable && start < 0)
                start = i;
            else if (!printable && start >= 0)
            {
                if (i - start >= MinString)
                    yield return Encoding.ASCII.GetString(data, start, i - start);
                start = -1;
            }
        }
    }

    /// <summary>Hex digits of <paramref name="data"/>, in groups of one byte.</summary>
    public static string Hex(ReadOnlySpan<byte> data, int max = int.MaxValue)
    {
        var builder = new StringBuilder();
        for (var i = 0; i < Math.Min(data.Length, max); i++)
        {
            if (i > 0)
                builder.Append(' ');
            builder.Append(data[i].ToString("x2", CultureInfo.InvariantCulture));
        }
        if (data.Length > max)
            builder.Append(" …");
        return builder.ToString();
    }
}
