using System.Buffers.Binary;
using System.Globalization;

namespace Charon.Client.Streams;

public enum FieldType
{
    Flag,
    U8,
    I16Le,
    I16Be,
    I32Le,
    I32Be,
    I64Le,
    I64Be,
    F32Le,
    F32Be,
    F64Le,
    F64Be,
    VarInt,
}

/// <summary>A field of a message: where it starts and how it is stored.</summary>
public sealed record ProbeField(int Offset, FieldType Type)
{
    public static IReadOnlyList<FieldType> Types { get; } = Enum.GetValues<FieldType>();

    private bool BigEndian => Type is FieldType.I16Be or FieldType.I32Be or FieldType.I64Be or FieldType.F32Be or FieldType.F64Be;

    private int Size => Type switch
    {
        FieldType.Flag or FieldType.U8 => 1,
        FieldType.I16Le or FieldType.I16Be => 2,
        FieldType.I32Le or FieldType.I32Be or FieldType.F32Le or FieldType.F32Be => 4,
        FieldType.VarInt => 0,
        _ => 8,
    };

    private bool IsFloat => Type is FieldType.F32Le or FieldType.F32Be or FieldType.F64Le or FieldType.F64Be;

    /// <summary>
    /// The message with other values in this field: next to the original,
    /// far from it, at the limits of the type, and values no program sends.
    /// </summary>
    public IReadOnlyList<ProbeStep> Mutations(byte[] message)
    {
        var steps = new List<ProbeStep>();
        if (IsFloat)
        {
            var original = ReadFloat(message);
            double[] values = [original + 1, original + 10, original * 10, original + 1000, -original, 0,
                double.NaN, double.PositiveInfinity, double.NegativeInfinity, Type is FieldType.F32Le or FieldType.F32Be ? float.MaxValue : double.MaxValue];
            foreach (var value in values.Distinct().Where(v => !v.Equals(original)))
                steps.Add(new ProbeStep(Text(value), WriteFloat(message, value)));
            return steps;
        }
        var number = ReadInteger(message);
        long[] candidates = Type switch
        {
            FieldType.Flag => [number == 0 ? 1 : 0, 2, 255],
            FieldType.U8 => [number + 1, number - 1, 0, 127, 128, 255],
            FieldType.VarInt => [number + 1, number - 1, number * 10, 0, int.MaxValue, uint.MaxValue],
            _ => [number + 1, number - 1, number * 10, 0, -1, -number, Min, Max],
        };
        foreach (var value in candidates.Distinct().Where(v => v != number && Fits(v)))
            steps.Add(new ProbeStep(value.ToString(CultureInfo.InvariantCulture), WriteInteger(message, value)));
        return steps;
    }

    /// <summary>The field's value in <paramref name="message"/>, as text.</summary>
    public string Read(byte[] message) =>
        IsFloat ? Text(ReadFloat(message)) : ReadInteger(message).ToString(CultureInfo.InvariantCulture);

    private long Min => Type switch
    {
        FieldType.I16Le or FieldType.I16Be => short.MinValue,
        FieldType.I32Le or FieldType.I32Be => int.MinValue,
        _ => long.MinValue,
    };

    private long Max => Type switch
    {
        FieldType.I16Le or FieldType.I16Be => short.MaxValue,
        FieldType.I32Le or FieldType.I32Be => int.MaxValue,
        _ => long.MaxValue,
    };

    private bool Fits(long value) => Type switch
    {
        FieldType.Flag or FieldType.U8 => value is >= 0 and <= 255,
        FieldType.VarInt => value is >= 0 and <= uint.MaxValue,
        _ => value >= Min && value <= Max,
    };

    private ReadOnlySpan<byte> At(byte[] message)
    {
        if (Offset < 0 || Offset + Math.Max(Size, 1) > message.Length)
            throw new ArgumentException($"The field lies outside the message ({message.Length} bytes).");
        return message.AsSpan(Offset);
    }

    private double ReadFloat(byte[] message)
    {
        var at = At(message);
        return Type switch
        {
            FieldType.F32Le => BinaryPrimitives.ReadSingleLittleEndian(at),
            FieldType.F32Be => BinaryPrimitives.ReadSingleBigEndian(at),
            FieldType.F64Le => BinaryPrimitives.ReadDoubleLittleEndian(at),
            _ => BinaryPrimitives.ReadDoubleBigEndian(at),
        };
    }

    private long ReadInteger(byte[] message)
    {
        var at = At(message);
        return Type switch
        {
            FieldType.Flag or FieldType.U8 => at[0],
            FieldType.I16Le => BinaryPrimitives.ReadInt16LittleEndian(at),
            FieldType.I16Be => BinaryPrimitives.ReadInt16BigEndian(at),
            FieldType.I32Le => BinaryPrimitives.ReadInt32LittleEndian(at),
            FieldType.I32Be => BinaryPrimitives.ReadInt32BigEndian(at),
            FieldType.I64Le => BinaryPrimitives.ReadInt64LittleEndian(at),
            FieldType.I64Be => BinaryPrimitives.ReadInt64BigEndian(at),
            _ => Streams.VarInt.TryRead(at, out var value, out _) ? value : throw new ArgumentException("No VarInt at this position."),
        };
    }

    private byte[] WriteFloat(byte[] message, double value)
    {
        var copy = (byte[])message.Clone();
        var at = copy.AsSpan(Offset);
        switch (Type)
        {
            case FieldType.F32Le: BinaryPrimitives.WriteSingleLittleEndian(at, (float)value); break;
            case FieldType.F32Be: BinaryPrimitives.WriteSingleBigEndian(at, (float)value); break;
            case FieldType.F64Le: BinaryPrimitives.WriteDoubleLittleEndian(at, value); break;
            default: BinaryPrimitives.WriteDoubleBigEndian(at, value); break;
        }
        return copy;
    }

    private byte[] WriteInteger(byte[] message, long value)
    {
        if (Type == FieldType.VarInt)
        {
            Streams.VarInt.TryRead(At(message), out _, out var size);
            return [.. message.AsSpan(0, Offset), .. Streams.VarInt.Write(value), .. message.AsSpan(Offset + size)];
        }
        var copy = (byte[])message.Clone();
        var at = copy.AsSpan(Offset);
        switch (Type)
        {
            case FieldType.Flag or FieldType.U8: at[0] = (byte)value; break;
            case FieldType.I16Le: BinaryPrimitives.WriteInt16LittleEndian(at, (short)value); break;
            case FieldType.I16Be: BinaryPrimitives.WriteInt16BigEndian(at, (short)value); break;
            case FieldType.I32Le: BinaryPrimitives.WriteInt32LittleEndian(at, (int)value); break;
            case FieldType.I32Be: BinaryPrimitives.WriteInt32BigEndian(at, (int)value); break;
            case FieldType.I64Le: BinaryPrimitives.WriteInt64LittleEndian(at, value); break;
            default: BinaryPrimitives.WriteInt64BigEndian(at, value); break;
        }
        return copy;
    }

    private static string Text(double value) => value.ToString("G6", CultureInfo.InvariantCulture);
}

/// <summary>One try: a message, sent <paramref name="Repeat"/> times.</summary>
public sealed record ProbeStep(string Label, byte[] Data, int Repeat = 1, TimeSpan Interval = default);

public enum ProbeVerdict
{
    /// <summary>No answer out of the ordinary: the server took it, or ignored it.</summary>
    Accepted,
    /// <summary>The server answered with messages it does not send otherwise: a correction or an error.</summary>
    Reacted,
    /// <summary>The server closed the connection.</summary>
    Disconnected,
    /// <summary>A server that talks regularly fell silent: gone, hung, or crashed.</summary>
    Silent,
}

public sealed record ProbeResult(string Label, ProbeVerdict Verdict, string Detail);

/// <summary>How the server behaves without a probe: its message types, and how often it speaks.</summary>
public sealed record ProbeBaseline(IReadOnlyDictionary<byte, int> Types, double MessagesPerSecond)
{
    /// <summary>From the server's messages of normal traffic.</summary>
    public static ProbeBaseline From(IReadOnlyList<StreamMessage> messages, Func<StreamMessage, byte?> typeOf)
    {
        var server = messages.Where(m => !m.FromClient).ToList();
        var types = server.Select(typeOf).OfType<byte>().GroupBy(t => t).ToDictionary(g => g.Key, g => g.Count());
        var seconds = server.Count < 2 ? 0 : (server[^1].Time - server[0].Time).TotalSeconds;
        return new ProbeBaseline(types, seconds > 0 ? (server.Count - 1) / seconds : 0);
    }
}

/// <summary>A live connection the probe sends into and watches.</summary>
public interface IProbeChannel
{
    Task SendAsync(ProbeStep attempt, CancellationToken cancel);

    /// <summary>Server messages since <paramref name="since"/>, and whether the connection closed.</summary>
    Task<(IReadOnlyList<StreamMessage> FromServer, bool Closed)> ObserveAsync(DateTimeOffset since, CancellationToken cancel);
}

/// <summary>
/// Finds out which values a server accepts from its client: sends variations
/// of a message and sorts the server's answers against its normal behaviour.
/// Accepted values that no honest client sends show where the server trusts
/// the client. Only for servers one runs oneself.
/// </summary>
public static class TrustProbe
{
    private static readonly int[] Rates = [5, 20, 100];

    /// <summary>The original once more, then at rising rates for a second each.</summary>
    public static IReadOnlyList<ProbeStep> ReplayAndRate(byte[] message) =>
    [
        new("repeated unchanged", message),
        .. Rates.Select(rate => new ProbeStep($"{rate}× per second", message, rate, TimeSpan.FromSeconds(1.0 / rate))),
    ];

    /// <param name="typeOf">Type of a message, as the analysis found it.</param>
    /// <param name="usual">The server's normal behaviour.</param>
    /// <param name="window">How long to watch for an answer after each step.</param>
    public static async Task<IReadOnlyList<ProbeResult>> RunAsync(
        IProbeChannel channel,
        IEnumerable<ProbeStep> steps,
        Func<StreamMessage, byte?> typeOf,
        ProbeBaseline usual,
        TimeSpan window,
        IProgress<ProbeResult>? progress = null,
        CancellationToken cancel = default)
    {
        var total = Math.Max(1, usual.Types.Values.Sum());
        var results = new List<ProbeResult>();
        foreach (var step in steps)
        {
            var since = DateTimeOffset.UtcNow;
            await channel.SendAsync(step, cancel).ConfigureAwait(false);
            var sending = step.Interval * Math.Max(0, step.Repeat - 1);
            await Task.Delay(sending + window, cancel).ConfigureAwait(false);
            var (answers, closed) = await channel.ObserveAsync(since, cancel).ConfigureAwait(false);

            // Types the server rarely or never sends otherwise.
            var unusual = answers
                .Where(m => typeOf(m) is { } type && usual.Types.GetValueOrDefault(type) * 50 < total)
                .ToList();
            // Expected at least two messages in this time, got none.
            var silent = answers.Count == 0 && usual.MessagesPerSecond * (sending + window).TotalSeconds >= 2;
            var result = closed
                ? new ProbeResult(step.Label, ProbeVerdict.Disconnected, "The server closed the connection.")
                : silent
                ? new ProbeResult(step.Label, ProbeVerdict.Silent,
                    "The server, which otherwise talks all the time, went silent: gone, hung or crashed." +
                    (results.Count > 0 ? $" Caused by this or the previous try ({results[^1].Label})." : ""))
                : unusual.Count > 0
                    ? new ProbeResult(step.Label, ProbeVerdict.Reacted, string.Join("; ", unusual.Take(3).Select(m =>
                        $"type 0x{typeOf(m):x2}: {ProtocolAnalysis.Hex(m.Data, 24)}")))
                    : new ProbeResult(step.Label, ProbeVerdict.Accepted, $"{answers.Count} usual answers");
            results.Add(result);
            progress?.Report(result);
            if (closed || silent)
                break; // nothing more to send into
        }
        return results;
    }

    /// <summary>The results as a Markdown report.</summary>
    public static string Report(string title, string field, IEnumerable<ProbeResult> results)
    {
        var lines = new List<string>
        {
            $"# Trust probe: {title}",
            "",
            $"Field: {field}. Made by Charon on {DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}.",
            "",
            "\"accepted\" for a value no honest client sends means: the server trusts this field.",
            "",
            "| Try | Outcome | Observed |",
            "|---|---|---|",
        };
        lines.AddRange(results.Select(r => $"| {r.Label} | {Label(r.Verdict)} | {r.Detail.Replace("|", "\\|", StringComparison.Ordinal)} |"));
        return string.Join('\n', lines) + "\n";
    }

    public static string Label(ProbeVerdict verdict) => verdict switch
    {
        ProbeVerdict.Accepted => "accepted",
        ProbeVerdict.Reacted => "reacted",
        ProbeVerdict.Silent => "silent",
        _ => "disconnected",
    };
}

/// <summary>A connection intercepted by the mitmproxy workbench.</summary>
public sealed class WorkbenchChannel(string log, string flow, LengthField? framing) : IProbeChannel
{
    public Task SendAsync(ProbeStep attempt, CancellationToken cancel)
    {
        Injector.Send(flow, toServer: true, attempt.Data, attempt.Repeat, attempt.Interval);
        return Task.CompletedTask;
    }

    public Task<(IReadOnlyList<StreamMessage> FromServer, bool Closed)> ObserveAsync(DateTimeOffset since, CancellationToken cancel)
    {
        var conversation = WorkbenchLog.Read(log).FirstOrDefault(c => c.Flow == flow);
        if (conversation is null)
            return Task.FromResult<(IReadOnlyList<StreamMessage>, bool)>(([], true));
        IReadOnlyList<StreamMessage> fresh = [.. conversation.Messages.Where(m => !m.FromClient && m.Time >= since)];
        if (framing is not null)
            fresh = Framing.Split(fresh, framing);
        return Task.FromResult((fresh, conversation.Closed));
    }
}
