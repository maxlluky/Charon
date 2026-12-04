using System.Buffers.Binary;

namespace Charon.Client.Streams;

public enum LengthEncoding
{
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
    /// <summary>7 bits per byte, low first, high bit set while more follow (Protobuf, Minecraft).</summary>
    VarInt,
}

/// <summary>
/// How a protocol marks where a message ends: a length field at
/// <paramref name="Offset"/>. A message is
/// <c>Offset + size of the field + value + Extra</c> bytes long; Extra is 0
/// when the value counts the bytes after the field, negative when it counts
/// the header too.
/// </summary>
public sealed record LengthField(int Offset, LengthEncoding Encoding, int Extra)
{
    /// <summary>Messages longer than this mean the guess is wrong.</summary>
    private const int MaxMessage = 1 << 22;

    public override string ToString()
    {
        var name = Encoding switch
        {
            LengthEncoding.U8 => "u8",
            LengthEncoding.U16Le => "u16 LE",
            LengthEncoding.U16Be => "u16 BE",
            LengthEncoding.U32Le => "u32 LE",
            LengthEncoding.U32Be => "u32 BE",
            _ => "VarInt",
        };
        var counts = Extra switch
        {
            0 => "counts the bytes after it",
            _ when Extra == -(Offset + FixedSize) => "counts the whole message",
            > 0 => $"bytes after it minus {Extra}",
            _ => $"bytes after it plus {-Extra}",
        };
        return $"Length as {name} at offset {Offset}, {counts}";
    }

    /// <summary>Size of the field, 0 for VarInt, whose size varies.</summary>
    public int FixedSize => Encoding switch
    {
        LengthEncoding.U8 => 1,
        LengthEncoding.U16Le or LengthEncoding.U16Be => 2,
        LengthEncoding.U32Le or LengthEncoding.U32Be => 4,
        _ => 0,
    };

    /// <summary>
    /// Length of the message at the start of <paramref name="data"/>, and of
    /// its header up to the end of the field. False if the header is not
    /// complete yet; -1 as length if it cannot be a message.
    /// </summary>
    public bool TryMeasure(ReadOnlySpan<byte> data, out int length, out int header)
    {
        length = -1;
        header = 0;
        long value;
        int size;
        if (Encoding == LengthEncoding.VarInt)
        {
            if (!VarInt.TryRead(data[Math.Min(Offset, data.Length)..], out value, out size))
                return size >= 0 ? false : Invalid(out length);
        }
        else
        {
            size = FixedSize;
            if (data.Length < Offset + size)
                return false;
            var field = data.Slice(Offset, size);
            value = Encoding switch
            {
                LengthEncoding.U8 => field[0],
                LengthEncoding.U16Le => BinaryPrimitives.ReadUInt16LittleEndian(field),
                LengthEncoding.U16Be => BinaryPrimitives.ReadUInt16BigEndian(field),
                LengthEncoding.U32Le => BinaryPrimitives.ReadUInt32LittleEndian(field),
                _ => BinaryPrimitives.ReadUInt32BigEndian(field),
            };
        }
        header = Offset + size;
        var total = header + value + Extra;
        length = total < Math.Max(header, 1) || total > MaxMessage ? -1 : (int)total;
        return true;
    }

    private static bool Invalid(out int length)
    {
        length = -1;
        return true;
    }

    /// <summary>
    /// <paramref name="message"/> with its length field set to match its
    /// content, for messages edited by hand.
    /// </summary>
    public byte[] FixLength(byte[] message)
    {
        if (!TryMeasure(message, out _, out var header) || message.Length < header)
            throw new ArgumentException("The message is shorter than its header.");
        var rest = message.AsSpan(header);
        var value = rest.Length - Extra;
        if (value < 0)
            throw new ArgumentException("The message is too short for this length field.");
        var field = Encoding == LengthEncoding.VarInt ? VarInt.Write(value) : new byte[FixedSize];
        switch (Encoding)
        {
            case LengthEncoding.U8 when value > byte.MaxValue:
            case LengthEncoding.U16Le or LengthEncoding.U16Be when value > ushort.MaxValue:
                throw new ArgumentException("The length does not fit the field.");
            case LengthEncoding.U8: field[0] = (byte)value; break;
            case LengthEncoding.U16Le: BinaryPrimitives.WriteUInt16LittleEndian(field, (ushort)value); break;
            case LengthEncoding.U16Be: BinaryPrimitives.WriteUInt16BigEndian(field, (ushort)value); break;
            case LengthEncoding.U32Le: BinaryPrimitives.WriteUInt32LittleEndian(field, (uint)value); break;
            case LengthEncoding.U32Be: BinaryPrimitives.WriteUInt32BigEndian(field, (uint)value); break;
        }
        return [.. message.AsSpan(0, Offset), .. field, .. rest];
    }
}

public static class VarInt
{
    /// <summary>False with size 0 if more bytes are needed, with size -1 if it is longer than 5 bytes.</summary>
    public static bool TryRead(ReadOnlySpan<byte> data, out long value, out int size)
    {
        value = 0;
        for (var i = 0; i < 5; i++)
        {
            if (i == data.Length)
            {
                size = 0;
                return false;
            }
            value |= (long)(data[i] & 0x7F) << (7 * i);
            if ((data[i] & 0x80) == 0)
            {
                size = i + 1;
                return true;
            }
        }
        size = -1;
        return false;
    }

    public static byte[] Write(long value)
    {
        var bytes = new List<byte>();
        do
        {
            var b = (byte)(value & 0x7F);
            value >>= 7;
            bytes.Add(value != 0 ? (byte)(b | 0x80) : b);
        }
        while (value != 0);
        return [.. bytes];
    }
}

/// <summary>
/// Cuts a conversation's byte streams into the protocol's own messages. TCP
/// delivers chunks; a length field tells where messages really end.
/// </summary>
public static class Framing
{
    /// <summary>Stream bytes examined per direction when guessing.</summary>
    private const int Sample = 1 << 20;
    private const int MinMessages = 3;
    /// <summary>Share of chunk ends that must fall on message ends.</summary>
    private const double MinAligned = 0.6;

    private static readonly bool[] Directions = [true, false];

    /// <summary>
    /// Wider fields first: where a narrower reading explains the stream just
    /// as well, the wider field's upper bytes are merely zero.
    /// </summary>
    private static readonly LengthEncoding[] Encodings =
        [LengthEncoding.U32Le, LengthEncoding.U32Be, LengthEncoding.U16Le, LengthEncoding.U16Be, LengthEncoding.U8, LengthEncoding.VarInt];

    /// <summary>The length field that explains both directions best, if any does.</summary>
    public static LengthField? Detect(IReadOnlyList<StreamMessage> chunks)
    {
        var directions = Directions
            .Select(fromClient => Stream(chunks.Where(m => m.FromClient == fromClient)))
            .Where(s => s.Data.Length > 0)
            .ToList();
        if (directions.Count == 0)
            return null;

        LengthField? best = null;
        (double Aligned, int Messages) bestScore = (0, 0);
        foreach (var candidate in Candidates())
        {
            var messages = 0;
            var aligned = 0;
            var ends = 0;
            var fits = true;
            foreach (var (data, chunkEnds) in directions)
            {
                var result = Walk(candidate, data, chunkEnds);
                if (result is null)
                {
                    fits = false;
                    break;
                }
                messages += result.Value.Messages;
                aligned += result.Value.Aligned;
                ends += chunkEnds.Count;
            }
            if (!fits || messages < MinMessages)
                continue;
            var score = ((double)aligned / ends, messages);
            if (score.Item1 >= MinAligned && (score.Item1 > bestScore.Aligned + 1e-9 ||
                (Math.Abs(score.Item1 - bestScore.Aligned) < 1e-9 && messages > bestScore.Messages)))
            {
                best = candidate;
                bestScore = score;
            }
        }
        return best;
    }

    /// <summary>The protocol's messages, each when its last byte arrived.</summary>
    public static IReadOnlyList<StreamMessage> Split(IReadOnlyList<StreamMessage> chunks, LengthField field)
    {
        var frames = new List<(DateTimeOffset Time, int Order, StreamMessage Message)>();
        foreach (var fromClient in Directions)
        {
            var pending = new List<byte>();
            foreach (var chunk in chunks.Where(m => m.FromClient == fromClient))
            {
                pending.AddRange(chunk.Data);
                while (true)
                {
                    var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(pending);
                    if (!field.TryMeasure(span, out var length, out var header))
                        break; // header incomplete
                    if (length < 0)
                    {
                        pending.Clear(); // out of step with the stream: give up on what is buffered
                        break;
                    }
                    if (length > span.Length)
                        break; // message incomplete
                    frames.Add((chunk.Time, chunk.Index, new StreamMessage(0, fromClient, chunk.Time, span[..length].ToArray(), Body: header)));
                    pending.RemoveRange(0, length);
                }
            }
        }
        return [.. frames.OrderBy(f => f.Time).ThenBy(f => f.Order)
            .Select((f, i) => f.Message with { Index = i })];
    }

    private static IEnumerable<LengthField> Candidates()
    {
        for (var offset = 0; offset <= 4; offset++)
        {
            foreach (var encoding in Encodings)
            {
                var size = new LengthField(offset, encoding, 0).FixedSize;
                // The value counts what follows, or the whole message, or something near
                // either. A VarInt changes size with its value, so it counts what follows.
                var extras = encoding == LengthEncoding.VarInt
                    ? [0]
                    : Enumerable.Range(-(offset + size), offset + size + 5);
                foreach (var extra in extras.OrderBy(e => e == 0 ? 0 : e == -(offset + size) ? 1 : 2))
                    yield return new LengthField(offset, encoding, extra);
            }
        }
    }

    private static (byte[] Data, HashSet<int> ChunkEnds) Stream(IEnumerable<StreamMessage> chunks)
    {
        var data = new List<byte>();
        var ends = new HashSet<int>();
        foreach (var chunk in chunks)
        {
            if (data.Count >= Sample)
                break;
            data.AddRange(chunk.Data);
            ends.Add(data.Count);
        }
        return ([.. data], ends);
    }

    /// <summary>Messages found and chunk ends hit; null if the field does not explain the stream.</summary>
    private static (int Messages, int Aligned)? Walk(LengthField field, byte[] data, HashSet<int> chunkEnds)
    {
        var position = 0;
        var messages = 0;
        var aligned = 0;
        while (position < data.Length)
        {
            if (!field.TryMeasure(data.AsSpan(position), out var length, out _))
                break; // a header cut off at the end
            if (length < 0)
                return null;
            if (position + length > data.Length)
                break; // the last message, not complete
            position += length;
            messages++;
            if (chunkEnds.Contains(position))
                aligned++;
        }
        return (messages, aligned);
    }
}
