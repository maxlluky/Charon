using System.Buffers.Binary;
using System.Net;

namespace Charon.Client.Streams;

/// <summary>
/// Reads the payloads of TCP and UDP packets from a Charon capture: pcapng,
/// packets starting at the IP header. Not a general pcapng reader.
/// </summary>
public static class PcapngReader
{
    private const uint SectionHeader = 0x0A0D0D0A;
    private const uint EnhancedPacket = 6;
    private const int Tcp = 6;
    private const int Udp = 17;

    public static IReadOnlyList<Conversation> Read(string path) => Parse(File.ReadAllBytes(path));

    public static IReadOnlyList<Conversation> Parse(byte[] file)
    {
        var conversations = new Dictionary<(string, string, int), Conversation>();
        var offset = 0;
        var little = true;
        while (offset + 12 <= file.Length)
        {
            var kind = Read32(file, offset, little);
            if (kind == SectionHeader)
                little = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(offset + 8)) == 0x1A2B3C4D;
            var length = (int)Read32(file, offset + 4, little);
            if (length < 12 || offset + length > file.Length)
                break; // cut off
            if (kind == EnhancedPacket)
            {
                var body = file.AsSpan(offset + 8, length - 12);
                var micros = ((ulong)Read32(body, 4, little) << 32) | Read32(body, 8, little);
                var captured = (int)Read32(body, 12, little);
                if (captured <= body.Length - 20)
                    Packet(conversations, DateTimeOffset.FromUnixTimeMilliseconds((long)(micros / 1000)), body.Slice(20, captured));
            }
            offset += length;
        }
        return [.. conversations.Values.OrderBy(c => c.Id)];
    }

    private static void Packet(Dictionary<(string, string, int), Conversation> conversations, DateTimeOffset time, ReadOnlySpan<byte> ip)
    {
        if (ip.Length < 20)
            return;
        int protocol, header;
        IPAddress source, destination;
        if (ip[0] >> 4 == 4)
        {
            header = (ip[0] & 0x0F) * 4;
            protocol = ip[9];
            source = new IPAddress(ip.Slice(12, 4));
            destination = new IPAddress(ip.Slice(16, 4));
        }
        else if (ip[0] >> 4 == 6 && ip.Length >= 40)
        {
            header = 40; // extension headers are not followed
            protocol = ip[6];
            source = new IPAddress(ip.Slice(8, 16));
            destination = new IPAddress(ip.Slice(24, 16));
        }
        else
        {
            return;
        }
        if (protocol is not (Tcp or Udp) || ip.Length < header + 8)
            return;
        var transport = ip[header..];
        var from = new IPEndPoint(source, BinaryPrimitives.ReadUInt16BigEndian(transport)).ToString();
        var to = new IPEndPoint(destination, BinaryPrimitives.ReadUInt16BigEndian(transport[2..])).ToString();
        ReadOnlySpan<byte> payload;
        var opening = false;
        if (protocol == Tcp)
        {
            var dataOffset = (transport[12] >> 4) * 4;
            if (transport.Length < dataOffset)
                return;
            var flags = transport[13];
            opening = (flags & 0x02) != 0 && (flags & 0x10) == 0; // SYN without ACK: from the client
            payload = transport[dataOffset..];
        }
        else
        {
            payload = transport[8..];
        }

        var key = string.CompareOrdinal(from, to) < 0 ? (from, to, protocol) : (to, from, protocol);
        if (!conversations.TryGetValue(key, out var conversation))
        {
            if (payload.IsEmpty && !opening)
                return;
            // The side that opened the connection, or, without its first packet, that sent first.
            conversation = new Conversation(conversations.Count + 1, protocol == Tcp ? "tcp" : "udp", from, to);
            conversations[key] = conversation;
        }
        if (!payload.IsEmpty)
            conversation.Messages.Add(new StreamMessage(conversation.Messages.Count, from == conversation.Client, time, payload.ToArray()));
    }

    private static uint Read32(ReadOnlySpan<byte> data, int at, bool little) =>
        little ? BinaryPrimitives.ReadUInt32LittleEndian(data[at..]) : BinaryPrimitives.ReadUInt32BigEndian(data[at..]);
}
