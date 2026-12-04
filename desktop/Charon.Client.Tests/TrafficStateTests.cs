using Charon.Client;

namespace Charon.Client.Tests;

public class TrafficStateTests
{
    private static ProcessInfo Proc(uint pid, string name, long tx = 0) =>
        new() { Pid = pid, Name = name, Exe = $"/usr/bin/{name}", Tx = tx };

    private static HttpRequest Request(ulong id, uint pid, bool identifies = false) => new()
    {
        Id = id,
        Pid = pid,
        Findings = identifies ? [new Finding { Kind = FindingKind.Hostname }] : [],
    };

    private static TrafficState With(params ProcessInfo[] procs)
    {
        var state = new TrafficState();
        state.Apply(new Snapshot { Procs = procs });
        return state;
    }

    [Fact]
    public void Sorts_and_filters_processes()
    {
        var state = With(Proc(3, "curl", 10), Proc(1, "Firefox", 30), Proc(2, "git", 20));
        uint[] Pids(string filter, ProcessSort sort) => [.. state.Processes(filter, sort).Select(p => p.Pid)];

        Assert.Equal([1u, 2, 3], Pids("", ProcessSort.Sent));
        Assert.Equal([3u, 1, 2], Pids("", ProcessSort.Name));
        Assert.Equal([1u], Pids("FIRE", ProcessSort.Sent));
        Assert.Equal([2u], Pids("/usr/bin/g", ProcessSort.Sent));
    }

    [Fact]
    public void Lists_open_connections_first_and_their_countries()
    {
        var state = new TrafficState();
        state.Apply(new Snapshot
        {
            Conns =
            [
                new ConnectionInfo { Pid = 1, Port = 80, Tx = 900, Closed = true, Country = "CN" },
                new ConnectionInfo { Pid = 1, Port = 443, Tx = 5, Country = "US" },
                new ConnectionInfo { Pid = 1, Port = 8443, Country = "DE" },
                new ConnectionInfo { Pid = 1, Port = 993, Country = "US" },
                new ConnectionInfo { Pid = 2, Port = 22 },
            ],
        });
        Assert.Equal([443, 993, 8443, 80], state.ConnectionsOf(1).Select(c => c.Port));
        Assert.Equal("DE US", state.CountriesOf(1));
        Assert.Equal("", state.CountriesOf(2));
        Assert.Equal(4, state.Totals.OpenConnections);
    }

    [Fact]
    public void Keeps_requests_newest_first_and_replaces_updates()
    {
        var state = With(Proc(1, "curl"), Proc(2, "git"));
        foreach (var request in new[] { Request(1, 1), Request(3, 1, identifies: true), Request(2, 2, identifies: true) })
            state.Apply(request);
        state.Apply(Request(1, 1) with { Status = 200 });

        Assert.Equal([3ul, 1], state.Requests(1, onlyIdentifying: false).Select(r => r.Id));
        Assert.Equal([3ul, 2], state.Requests(null, onlyIdentifying: true).Select(r => r.Id));
        Assert.Equal(200, state.Request(1)?.Status);
        Assert.Null(state.Request(9));

        state.Apply(new Snapshot { Procs = [Proc(1, "curl")] });
        Assert.Equal(new RequestCounts(2, 1), state.CountsOf(1));
        Assert.Equal(default, state.CountsOf(9));
    }

    [Fact]
    public void Bounds_the_request_history()
    {
        var state = new TrafficState();
        for (ulong id = 1; id <= TrafficState.RequestHistory + 5; id++)
            state.Apply(Request(id, 1));
        var ids = state.Requests(null, false);
        Assert.Equal(TrafficState.RequestHistory, ids.Count);
        Assert.Equal(6ul, ids[^1].Id);
    }

    [Fact]
    public void Bounds_plaintext_per_process()
    {
        var state = With(Proc(1, "curl"));
        for (var i = 0; i < TrafficState.PlaintextPerProcess + 10; i++)
            state.Apply(new TlsRecord { Pid = 1, Data = [(byte)i] });
        Assert.Equal(TrafficState.PlaintextPerProcess, state.PlaintextOf(1).Count);
        Assert.Empty(state.PlaintextOf(2));
    }

    [Fact]
    public void Reset_forgets_everything()
    {
        var state = With(Proc(1, "curl"));
        state.Apply(Request(1, 1));
        state.Reset();
        Assert.Empty(state.Snapshot.Procs);
        Assert.Empty(state.Requests(null, false));
    }
}
