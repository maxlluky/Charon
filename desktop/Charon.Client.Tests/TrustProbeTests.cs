using System.Buffers.Binary;
using Charon.Client.Streams;

namespace Charon.Client.Tests;

public class TrustProbeTests
{
    /// <summary>Movement: VarInt length, id 0x1a, x, y, z as f64 BE, onGround flag.</summary>
    private static byte[] Move(double x, bool onGround = false)
    {
        var body = new byte[26];
        body[0] = 0x1a;
        BinaryPrimitives.WriteDoubleBigEndian(body.AsSpan(1), x);
        BinaryPrimitives.WriteDoubleBigEndian(body.AsSpan(9), 64);
        body[25] = onGround ? (byte)1 : (byte)0;
        return [.. VarInt.Write(body.Length), .. body];
    }

    /// <summary>A server that checks how far a move goes, drops nonsense, and believes the flag.</summary>
    private sealed class FakeServer : IProbeChannel
    {
        private readonly List<StreamMessage> _answers = [];
        private double _x = 10;
        private bool _closed;

        public Task SendAsync(ProbeStep attempt, CancellationToken cancel)
        {
            var x = BinaryPrimitives.ReadDoubleBigEndian(attempt.Data.AsSpan(2));
            if (double.IsNaN(x) || double.IsInfinity(x))
                _closed = true;
            else if (Math.Abs(x - _x) > 8)
                Answer(0x3e); // "moved too quickly": back to where you were
            else
                _x = x;
            Answer(0x26); // keep-alive, as always
            return Task.CompletedTask;
        }

        public Task<(IReadOnlyList<StreamMessage> FromServer, bool Closed)> ObserveAsync(DateTimeOffset since, CancellationToken cancel)
        {
            IReadOnlyList<StreamMessage> fresh = [.. _answers];
            _answers.Clear();
            return Task.FromResult((fresh, _closed));
        }

        private void Answer(byte type) => _answers.Add(new StreamMessage(0, false, DateTimeOffset.UtcNow, [2, type, 0], Body: 1));
    }

    private static readonly ProbeBaseline Usual = new(new Dictionary<byte, int> { [0x26] = 100 }, 0);

    private static byte? TypeOf(StreamMessage m) => m.Data.Length > m.Body ? m.Data[m.Body] : null;

    [Fact]
    public async Task Sorts_a_servers_answers_into_trusted_corrected_and_refused()
    {
        var field = new ProbeField(2, FieldType.F64Be);
        Assert.Equal("10", field.Read(Move(10)));
        var results = (await TrustProbe.RunAsync(new FakeServer(), field.Mutations(Move(10)), TypeOf, Usual, TimeSpan.Zero))
            .ToDictionary(r => r.Label);

        Assert.Equal(ProbeVerdict.Accepted, results["11"].Verdict);
        Assert.Equal(ProbeVerdict.Reacted, results["1010"].Verdict);
        Assert.Contains("type 0x3e", results["1010"].Detail, StringComparison.Ordinal);
        Assert.Equal(ProbeVerdict.Disconnected, results["NaN"].Verdict);
        Assert.False(results.ContainsKey("Infinity"), "nothing is sent after the server hung up");
    }

    [Fact]
    public async Task Finds_a_flag_the_server_believes()
    {
        var results = await TrustProbe.RunAsync(new FakeServer(), new ProbeField(26, FieldType.Flag).Mutations(Move(10)), TypeOf, Usual, TimeSpan.Zero);
        Assert.All(results, r => Assert.Equal(ProbeVerdict.Accepted, r.Verdict));
        Assert.Equal(["1", "2", "255"], results.Select(r => r.Label));
    }

    [Fact]
    public void Mutates_integers_within_their_type_and_varints_by_size()
    {
        var labels = new ProbeField(0, FieldType.I16Le).Mutations([0x05, 0x00]).Select(s => s.Label).ToList();
        Assert.Equal(["6", "4", "50", "0", "-1", "-5", "-32768", "32767"], labels);

        var bigger = new ProbeField(1, FieldType.VarInt).Mutations([0xaa, 0x05, 0xbb]).Single(s => s.Label == "2147483647");
        Assert.Equal([0xaa, 0xff, 0xff, 0xff, 0xff, 0x07, 0xbb], bigger.Data);
        Assert.Throws<ArgumentException>(() => new ProbeField(9, FieldType.I32Le).Mutations([1, 2, 3]));
    }

    [Fact]
    public async Task A_server_falling_silent_ends_the_probe()
    {
        var talkative = new ProbeBaseline(new Dictionary<byte, int> { [0x26] = 100 }, MessagesPerSecond: 50);
        var results = await TrustProbe.RunAsync(new SilentServer(), [new ProbeStep("a", [1]), new ProbeStep("b", [2])],
            TypeOf, talkative, TimeSpan.FromMilliseconds(50));
        Assert.Equal(ProbeVerdict.Silent, Assert.Single(results).Verdict);
    }

    [Fact]
    public void Learns_how_often_the_server_speaks()
    {
        var start = DateTimeOffset.UnixEpoch;
        List<StreamMessage> messages = [.. Enumerable.Range(0, 11).Select(i => new StreamMessage(i, false, start.AddSeconds(i * 0.5), [2, 0x26, 0], Body: 1))];
        var baseline = ProbeBaseline.From(messages, TypeOf);
        Assert.Equal(2, baseline.MessagesPerSecond, precision: 6);
        Assert.Equal(11, baseline.Types[0x26]);
    }

    private sealed class SilentServer : IProbeChannel
    {
        public Task SendAsync(ProbeStep attempt, CancellationToken cancel) => Task.CompletedTask;

        public Task<(IReadOnlyList<StreamMessage> FromServer, bool Closed)> ObserveAsync(DateTimeOffset since, CancellationToken cancel) =>
            Task.FromResult<(IReadOnlyList<StreamMessage>, bool)>(([], false));
    }

    [Fact]
    public void Writes_a_report()
    {
        var report = TrustProbe.Report("Movement", "f64 BE at offset 2",
            [new ProbeResult("11", ProbeVerdict.Accepted, "2 usual answers"), new ProbeResult("NaN", ProbeVerdict.Disconnected, "a|b")]);
        Assert.Contains("| 11 | accepted | 2 usual answers |", report, StringComparison.Ordinal);
        Assert.Contains("| NaN | disconnected | a\\|b |", report, StringComparison.Ordinal);
    }
}
