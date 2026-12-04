using System.Buffers.Binary;
using System.Text;
using Charon.Client.Streams;

namespace Charon.Client.Tests;

public sealed class WorkbenchTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("charon-workbench-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    /// <summary>A made-up game protocol: type, u16 LE length of the whole message, sequence, text.</summary>
    private static byte[] GameMessage(byte type, byte sequence, string text)
    {
        var payload = Encoding.ASCII.GetBytes(text);
        var message = new byte[4 + payload.Length];
        message[0] = type;
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(1), (ushort)message.Length);
        message[3] = sequence;
        payload.CopyTo(message, 4);
        return message;
    }

    private static readonly string[] Actions = ["move 10 20", "move 11 20", "chat hallo welt", "move 12 21", "pickup sword"];

    private static List<StreamMessage> Session() =>
    [
        .. Actions.Select((text, i) => new StreamMessage(i, true, DateTimeOffset.UnixEpoch, GameMessage(0x0a, (byte)(i + 1), text))),
        new StreamMessage(5, false, DateTimeOffset.UnixEpoch, GameMessage(0x0b, 1, "ok")),
    ];

    [Fact]
    public void Finds_type_length_sequence_and_text()
    {
        var framing = Framing.Detect(Session());
        Assert.Equal(new LengthField(1, LengthEncoding.U16Le, -3), framing);
        var messages = Framing.Split(Session(), framing!);
        var analysis = ProtocolAnalysis.Analyze(messages, typeOffset: -3, framing);
        var client = analysis.Groups[0];
        Assert.True(client.FromClient);
        Assert.Equal(0x0a, client.Type);
        Assert.Equal(5, client.Count);
        Assert.Equal(ByteRole.Counter, client.Roles[0]);
        Assert.Contains("pickup sword", analysis.Strings);
    }

    /// <summary>Minecraft-like: VarInt length of what follows, VarInt packet id, data.</summary>
    private static byte[] Packet(byte id, int size)
    {
        byte[] body = [id, .. Enumerable.Range(0, size).Select(i => (byte)(i * 7))];
        return [.. VarInt.Write(body.Length), .. body];
    }

    [Fact]
    public void Cuts_a_varint_framed_stream_into_its_messages()
    {
        // Several packets per chunk, one packet over two chunks, one longer than 127 bytes.
        byte[] stream = [.. Packet(0x00, 10), .. Packet(0x1a, 20), .. Packet(0x1a, 21), .. Packet(0x03, 200), .. Packet(0x1a, 22), .. Packet(0x1b, 5)];
        var cuts = new[] { 0, Packet(0x00, 10).Length + Packet(0x1a, 20).Length, stream.Length - 100, stream.Length };
        var chunks = cuts.Zip(cuts.Skip(1)).Select((c, i) => new StreamMessage(i, true, DateTimeOffset.UnixEpoch, stream[c.First..c.Second])).ToList();
        chunks.Add(new StreamMessage(3, false, DateTimeOffset.UnixEpoch, [.. Packet(0x26, 8), .. Packet(0x26, 9)]));

        var framing = Framing.Detect(chunks);
        Assert.Equal(new LengthField(0, LengthEncoding.VarInt, 0), framing);
        var messages = Framing.Split(chunks, framing!);
        Assert.Equal([0x00, 0x1a, 0x1a, 0x03, 0x1a, 0x1b, 0x26, 0x26], messages.Select(m => m.Data[m.Body]));
        Assert.Equal(203, messages[3].Data.Length); // two-byte length, id, 200 bytes
        var groups = ProtocolAnalysis.Analyze(messages, typeOffset: 0, framing).Groups;
        Assert.Equal(3, groups.Single(g => g.FromClient && g.Type == 0x1a).Count);
    }

    [Fact]
    public void Fixes_the_length_of_an_edited_message()
    {
        var field = new LengthField(0, LengthEncoding.VarInt, 0);
        byte[] edited = [0x02, 0x0f, .. Enumerable.Repeat((byte)'x', 200)]; // claims 2 bytes, has 201
        var fixedUp = field.FixLength(edited);
        Assert.True(field.TryMeasure(fixedUp, out var length, out var header));
        Assert.Equal((fixedUp.Length, 2), (length, header));
        Assert.Equal(0x0f, fixedUp[2]);

        var whole = new LengthField(1, LengthEncoding.U16Le, -3);
        var message = whole.FixLength([0x0a, 0x00, 0x00, 0x01, 0x41, 0x42]);
        Assert.Equal(6, BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(1)));
    }

    [Fact]
    public void Reads_a_position_as_every_type()
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteDoubleBigEndian(bytes, 12.5);
        var values = DataInspector.Read(bytes, 0).ToDictionary(v => v.Type, v => v.Value);
        Assert.EndsWith("/ 12.5", values["f64 LE / BE"], StringComparison.Ordinal);
        Assert.Equal("300 (2 Bytes)", DataInspector.Read([0xac, 0x02], 0).Single(v => v.Type == "VarInt").Value);
    }

    [Fact]
    public void Queues_messages_for_the_workbench()
    {
        var path = Injector.Send("flow-1", toServer: true, [0x01, 0xff], 3, TimeSpan.FromMilliseconds(250), _dir);
        var request = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path)).RootElement;
        Assert.Equal("flow-1", request.GetProperty("flow").GetString());
        Assert.Equal("server", request.GetProperty("to").GetString());
        Assert.Equal("01ff", request.GetProperty("data").GetString());
        Assert.Equal(0.25, request.GetProperty("interval").GetDouble());
        Assert.Equal([0xab, 0x01], Injector.ParseHex("ab 01"));
        Assert.Throws<ArgumentException>(() => Injector.ParseHex("zz"));
    }

    [Fact]
    public void Tells_random_data_from_structure()
    {
        var random = new byte[4096];
        new Random(1).NextBytes(random);
        Assert.True(ProtocolAnalysis.Entropy(random) > 7.9);
        var analysis = ProtocolAnalysis.Analyze([new StreamMessage(0, true, default, random)], 0);
        Assert.StartsWith("Nearly random", analysis.Verdict, StringComparison.Ordinal);
        Assert.Empty(analysis.Groups);
        Assert.True(ProtocolAnalysis.Entropy(Encoding.ASCII.GetBytes(new string('a', 100) + "bcd")) < 1);
    }

    [Fact]
    public void Reads_what_the_workbench_recorded()
    {
        var conversations = WorkbenchLog.Parse(
        [
            """{"event": "open", "flow": "f1", "protocol": "tcp", "time": 1.0, "client": "127.0.0.1:5000", "server": "10.0.0.2:7000", "sni": null}""",
            """{"event": "message", "flow": "f1", "time": 1.5, "from_client": true, "data": "50494e47", "sent": "", "rule": "Ping verwerfen"}""",
            """{"event": "message", "flow": "f1", "time": 1.6, "from_client": false, "data": "4f4b", "sent": null, "rule": null}""",
            """{"event": "message", "flow": "f1", "ti""",
        ]);
        var conversation = Assert.Single(conversations);
        Assert.Equal("10.0.0.2:7000", conversation.Server);
        Assert.Equal(2, conversation.Messages.Count);
        Assert.Equal("Ping verwerfen", conversation.Messages[0].Rule);
        Assert.Empty(conversation.Messages[0].Sent!);
        Assert.False(conversation.Messages[1].FromClient);
    }

    [Fact]
    public void Reads_payloads_from_a_charon_capture()
    {
        var file = new List<byte>();
        Block(file, 0x0A0D0D0A, [.. BitConverter.GetBytes(0x1A2B3C4D), 1, 0, 0, 0, .. BitConverter.GetBytes(-1L)]);
        Block(file, 1, [101, 0, 0, 0, 0, 0, 1, 0]);
        Packet(file, Ipv4Tcp([10, 0, 0, 1], 40000, [10, 0, 0, 2], 7000, syn: true, []));
        Packet(file, Ipv4Tcp([10, 0, 0, 2], 7000, [10, 0, 0, 1], 40000, syn: false, "WELCOME"u8.ToArray()));
        Packet(file, Ipv4Tcp([10, 0, 0, 1], 40000, [10, 0, 0, 2], 7000, syn: false, "LOGIN"u8.ToArray()));

        var conversation = Assert.Single(PcapngReader.Parse([.. file]));
        Assert.Equal("10.0.0.1:40000", conversation.Client);
        Assert.Equal("10.0.0.2:7000", conversation.Server);
        Assert.Equal(["WELCOME", "LOGIN"], conversation.Messages.Select(m => Encoding.ASCII.GetString(m.Data)));
        Assert.Equal([false, true], conversation.Messages.Select(m => m.FromClient));
    }

    [Fact]
    public void Writes_rules_the_workbench_accepts()
    {
        var path = Path.Combine(_dir, "charon", "workbench.json");
        WorkbenchRules.Add(path, new WorkbenchRule("Ping", "client", "0a ?? 00", "drop"));
        WorkbenchRules.Add(path, new WorkbenchRule("Café", "server", "48 45", "replace", "48 4f"));
        var text = File.ReadAllText(path);
        Assert.Contains("\"name\": \"Café\"", text, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => WorkbenchRules.Add(path, new WorkbenchRule("x", "client", "zz", "drop")));
        Assert.Throws<ArgumentException>(() => WorkbenchRules.Add(path, new WorkbenchRule("x", "up", "00", "drop")));
    }

    [Fact]
    public void Builds_a_dissector_that_reassembles_by_length()
    {
        var lua = DissectorTemplate.Build("Mein Spiel", "tcp", 7000, -3, new LengthField(1, LengthEncoding.U16Le, -3));
        Assert.Contains("local proto = Proto(\"meinspiel\", \"Mein Spiel\")", lua, StringComparison.Ordinal);
        Assert.Contains("return buffer(offset, 2):le_uint(), 2", lua, StringComparison.Ordinal);
        Assert.Contains("return 1 + size + value + (-3)", lua, StringComparison.Ordinal);
        Assert.Contains("dissect_tcp_pdus(buffer, tree, 2, message_length, dissect_one)", lua, StringComparison.Ordinal);
        Assert.Contains("DissectorTable.get(\"tcp.port\"):add(7000, proto)", lua, StringComparison.Ordinal);
    }

    private static void Block(List<byte> file, uint kind, byte[] body)
    {
        var total = 12 + body.Length + ((4 - body.Length % 4) % 4);
        file.AddRange(BitConverter.GetBytes(kind));
        file.AddRange(BitConverter.GetBytes(total));
        file.AddRange(body);
        file.AddRange(new byte[(4 - body.Length % 4) % 4]);
        file.AddRange(BitConverter.GetBytes(total));
    }

    private static void Packet(List<byte> file, byte[] data) =>
        Block(file, 6, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, .. BitConverter.GetBytes(data.Length), .. BitConverter.GetBytes(data.Length), .. data]);

    private static byte[] Ipv4Tcp(byte[] from, ushort fromPort, byte[] to, ushort toPort, bool syn, byte[] payload)
    {
        var packet = new byte[40 + payload.Length];
        packet[0] = 0x45;
        packet[9] = 6;
        from.CopyTo(packet, 12);
        to.CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), fromPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), toPort);
        packet[32] = 5 << 4;
        packet[33] = syn ? (byte)0x02 : (byte)0x18;
        payload.CopyTo(packet, 40);
        return packet;
    }
}
