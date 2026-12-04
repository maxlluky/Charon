namespace Charon.Client;

public enum ProcessSort
{
    Pid,
    Name,
    Sent,
    Received,
    Rate,
}

/// <summary>What is known about the HTTP requests of one process.</summary>
public readonly record struct RequestCounts(int Requests, int Identifying);

public readonly record struct Totals(double TxRate, double RxRate, int OpenConnections);

/// <summary>
/// Everything the service has reported, kept as the front end needs it. Takes
/// in service messages; knows nothing about drawing.
/// </summary>
public sealed class TrafficState
{
    /// <summary>Plaintext records kept per process.</summary>
    public const int PlaintextPerProcess = 150;
    /// <summary>Requests kept, across all processes.</summary>
    public const int RequestHistory = 3000;
    /// <summary>ATT&amp;CK alerts kept; the service keeps as many.</summary>
    public const int AlertHistory = 1000;
    /// <summary>Plaintext of exited processes is dropped once this many have piled up.</summary>
    private const int StaleProcessesAllowed = 64;

    private readonly Dictionary<uint, Queue<TlsRecord>> _plaintext = [];
    // Ascending by id, which is the order the service assigns them in.
    private readonly List<HttpRequest> _requests = [];
    private Dictionary<uint, RequestCounts> _counts = [];
    private Dictionary<uint, string> _countries = [];
    // In the order raised.
    private readonly List<Alert> _alerts = [];

    public Snapshot Snapshot { get; private set; } = new();

    /// <summary>Changes whenever new plaintext arrives.</summary>
    public int PlaintextVersion { get; private set; }

    /// <summary>Changes whenever an ATT&amp;CK alert arrives.</summary>
    public int AlertsVersion { get; private set; }

    /// <summary>ATT&amp;CK alerts, newest first.</summary>
    public IReadOnlyList<Alert> Alerts => [.. Enumerable.Reverse(_alerts)];

    /// <summary>Alerts about <paramref name="pid"/>: how many, and the worst.</summary>
    public (int Count, Severity Worst) AlertsOf(uint pid)
    {
        var count = 0;
        var worst = Severity.Low;
        foreach (var alert in _alerts.Where(a => a.Pid == pid))
        {
            count++;
            worst = alert.Severity > worst ? alert.Severity : worst;
        }
        return (count, worst);
    }

    /// <summary>Changes whenever a request is added or updated.</summary>
    public int RequestsVersion { get; private set; }

    public void Apply(ServiceEvent message)
    {
        switch (message)
        {
            case Snapshot snapshot:
                Snapshot = snapshot;
                ForgetStalePlaintext();
                Summarize();
                break;
            case TlsRecord record:
                var records = _plaintext.TryGetValue(record.Pid, out var known)
                    ? known
                    : _plaintext[record.Pid] = new Queue<TlsRecord>();
                if (records.Count == PlaintextPerProcess)
                    records.Dequeue();
                records.Enqueue(record);
                PlaintextVersion++;
                break;
            case HttpRequest request:
                Remember(request);
                RequestsVersion++;
                break;
            case Alert alert:
                if (_alerts.Count == AlertHistory)
                    _alerts.RemoveAt(0);
                _alerts.Add(alert);
                AlertsVersion++;
                break;
        }
    }

    /// <summary>Forgets everything, for a new connection.</summary>
    public void Reset()
    {
        Snapshot = new Snapshot();
        _plaintext.Clear();
        _requests.Clear();
        _counts = [];
        _countries = [];
        _alerts.Clear();
        AlertsVersion++;
        PlaintextVersion++;
        RequestsVersion++;
    }

    public Totals Totals => new(
        Snapshot.Procs.Sum(p => p.TxRate),
        Snapshot.Procs.Sum(p => p.RxRate),
        Snapshot.Conns.Count(c => !c.Closed));

    /// <summary>Processes whose name, pid or program contains <paramref name="filter"/>, in display order.</summary>
    public IReadOnlyList<ProcessInfo> Processes(string filter, ProcessSort sort)
    {
        var matching = Snapshot.Procs.Where(p =>
            filter.Length == 0
            || p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || p.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture).Contains(filter, StringComparison.Ordinal)
            || (p.Exe?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false));
        var ordered = sort switch
        {
            ProcessSort.Pid => matching.OrderBy(p => p.Pid),
            ProcessSort.Name => matching.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
            ProcessSort.Received => matching.OrderByDescending(p => p.Rx),
            ProcessSort.Rate => matching.OrderByDescending(p => p.TxRate + p.RxRate).ThenByDescending(p => p.Tx),
            _ => matching.OrderByDescending(p => p.Tx),
        };
        return [.. ordered];
    }

    /// <summary>Connections of <paramref name="pid"/>: open ones first, then by bytes sent.</summary>
    public IReadOnlyList<ConnectionInfo> ConnectionsOf(uint pid) =>
        [.. Snapshot.Conns.Where(c => c.Pid == pid).OrderBy(c => c.Closed).ThenByDescending(c => c.Tx).ThenBy(c => c.Port)];

    /// <summary>Captured plaintext of <paramref name="pid"/>, oldest first.</summary>
    public IReadOnlyCollection<TlsRecord> PlaintextOf(uint pid) =>
        _plaintext.TryGetValue(pid, out var records) ? records : [];

    /// <summary>Requests, newest first: of <paramref name="pid"/>, or of all processes if it is <c>null</c>.</summary>
    public IReadOnlyList<HttpRequest> Requests(uint? pid, bool onlyIdentifying)
    {
        var list = new List<HttpRequest>();
        for (var i = _requests.Count - 1; i >= 0; i--)
        {
            var request = _requests[i];
            if ((pid is null || request.Pid == pid) && (!onlyIdentifying || request.Identifies))
                list.Add(request);
        }
        return list;
    }

    public HttpRequest? Request(ulong id)
    {
        var index = IndexOf(id);
        return index >= 0 ? _requests[index] : null;
    }

    /// <summary>As of the last snapshot.</summary>
    public RequestCounts CountsOf(uint pid) => _counts.GetValueOrDefault(pid);

    /// <summary>Country codes <paramref name="pid"/> has open connections to, as of the last snapshot.</summary>
    public string CountriesOf(uint pid) => _countries.GetValueOrDefault(pid, "");

    private void Remember(HttpRequest request)
    {
        var index = IndexOf(request.Id);
        if (index >= 0)
        {
            _requests[index] = request;
            return;
        }
        if (_requests.Count == RequestHistory)
            _requests.RemoveAt(0);
        _requests.Insert(~IndexOf(request.Id), request);
    }

    /// <summary>Binary search by id; the complement of the insert position if absent.</summary>
    private int IndexOf(ulong id)
    {
        int low = 0, high = _requests.Count - 1;
        while (low <= high)
        {
            var mid = (low + high) / 2;
            var current = _requests[mid].Id;
            if (current == id)
                return mid;
            if (current < id)
                low = mid + 1;
            else
                high = mid - 1;
        }
        return ~low;
    }

    private void Summarize()
    {
        _counts = _requests
            .GroupBy(r => r.Pid)
            .ToDictionary(g => g.Key, g => new RequestCounts(g.Count(), g.Count(r => r.Identifies)));
        _countries = Snapshot.Conns
            .Where(c => !c.Closed && c.Country is not null)
            .GroupBy(c => c.Pid)
            .ToDictionary(g => g.Key, g => string.Join(' ', g.Select(c => c.Country).Distinct().Order()));
    }

    private void ForgetStalePlaintext()
    {
        if (_plaintext.Count <= Snapshot.Procs.Count + StaleProcessesAllowed)
            return;
        var alive = Snapshot.Procs.Select(p => p.Pid).ToHashSet();
        foreach (var pid in _plaintext.Keys.Where(pid => !alive.Contains(pid)).ToList())
            _plaintext.Remove(pid);
        PlaintextVersion++;
    }
}
