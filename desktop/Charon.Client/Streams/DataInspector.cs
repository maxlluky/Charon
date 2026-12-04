using System.Buffers.Binary;
using System.Globalization;

namespace Charon.Client.Streams;

/// <summary>
/// The bytes at one position read as every common type, both byte orders.
/// Finding a known value (a coordinate, a hit point count) among them shows
/// where and how a field is stored.
/// </summary>
public static class DataInspector
{
    public static IReadOnlyList<(string Type, string Value)> Read(ReadOnlySpan<byte> data, int offset)
    {
        var c = CultureInfo.InvariantCulture;
        var result = new List<(string, string)>();
        if (offset < 0 || offset >= data.Length)
            return result;
        var at = data[offset..];
        result.Add(("u8 / i8", string.Create(c, $"{at[0]} / {(sbyte)at[0]}")));
        if (at.Length >= 2)
        {
            result.Add(("u16 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadUInt16LittleEndian(at)} / {BinaryPrimitives.ReadUInt16BigEndian(at)}")));
            result.Add(("i16 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadInt16LittleEndian(at)} / {BinaryPrimitives.ReadInt16BigEndian(at)}")));
        }
        if (at.Length >= 4)
        {
            result.Add(("u32 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadUInt32LittleEndian(at)} / {BinaryPrimitives.ReadUInt32BigEndian(at)}")));
            result.Add(("i32 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadInt32LittleEndian(at)} / {BinaryPrimitives.ReadInt32BigEndian(at)}")));
            result.Add(("f32 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadSingleLittleEndian(at):G7} / {BinaryPrimitives.ReadSingleBigEndian(at):G7}")));
        }
        if (at.Length >= 8)
        {
            result.Add(("i64 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadInt64LittleEndian(at)} / {BinaryPrimitives.ReadInt64BigEndian(at)}")));
            result.Add(("f64 LE / BE", string.Create(c, $"{BinaryPrimitives.ReadDoubleLittleEndian(at):G10} / {BinaryPrimitives.ReadDoubleBigEndian(at):G10}")));
        }
        if (VarInt.TryRead(at, out var value, out var size))
            result.Add(("VarInt", string.Create(c, $"{value} ({size} Bytes)")));
        return result;
    }
}
