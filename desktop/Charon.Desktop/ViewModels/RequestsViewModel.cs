using System.Collections.ObjectModel;
using Charon.Client;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Charon.Desktop.ViewModels;

/// <summary>A row of the request table.</summary>
public sealed partial class RequestItem : ObservableObject, IRow<ulong, HttpRequest>
{
    public RequestItem(HttpRequest request)
    {
        Key = request.Id;
        Time = Format.Clock(request.Time);
        Process = $"{request.Comm} ({request.Pid})";
        Method = OrUnknown(request.Method);
        Host = OrUnknown(request.Host);
        Path = OrUnknown(request.Path);
        Update(request);
    }

    public ulong Key { get; }
    public string Time { get; }
    public string Process { get; }
    public string Method { get; }
    public string Host { get; }
    public string Path { get; }

    [ObservableProperty] public partial string Status { get; private set; } = "";
    [ObservableProperty] public partial bool IsError { get; private set; }
    [ObservableProperty] public partial string Body { get; private set; } = "";
    [ObservableProperty] public partial string Contains { get; private set; } = "";
    [ObservableProperty] public partial bool Identifies { get; private set; }

    public void Update(HttpRequest source)
    {
        Status = source.Status?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "…";
        IsError = source.Status >= 400;
        Body = source.BodySize == 0 ? "–" : Format.Bytes(source.BodySize);
        Contains = string.Join(", ", source.Findings
            .Select(f => f.Kind).Distinct().Order().Select(k => k.Label()));
        Identifies = source.Identifies;
    }

    internal static string OrUnknown(string text) => text.Length == 0 ? "?" : text;
}

public sealed record FindingLine(string Label, string Place, string Excerpt, bool Identifies);

/// <summary>Everything about one request, ready to display.</summary>
public sealed record RequestDetail(
    string Title,
    string Subtitle,
    bool Incomplete,
    IReadOnlyList<FindingLine> Findings,
    IReadOnlyList<Header> Headers,
    string BodyTitle,
    string BodyText,
    string ResponseTitle,
    IReadOnlyList<Header> ResponseHeaders)
{
    public bool HasFindings => Findings.Count > 0;
    public bool HasBody => BodyText.Length > 0;
    public bool HasResponseHeaders => ResponseHeaders.Count > 0;

    public static RequestDetail From(HttpRequest r) => new(
        $"{RequestItem.OrUnknown(r.Method)} https://{RequestItem.OrUnknown(r.Host)}{r.Path}",
        $"{r.Version} · {r.Comm} ({r.Pid}) · {Format.Clock(r.Time)}",
        r.Incomplete,
        [.. r.Findings.Select(f => new FindingLine(f.Kind.Label(), f.Place, f.Excerpt, f.Kind.Identifies()))],
        r.Headers,
        r.Body.Length < r.BodySize
            ? $"Request body · {Format.Bytes(r.BodySize)} · beginning"
            : $"Request body · {Format.Bytes(r.BodySize)}",
        r.BodySize > 0 ? Format.Body(r.Body) : "",
        r.Status is { } status
            ? $"Response · {status} · {Format.Bytes(r.ResponseSize)}"
            : "Response · none seen yet",
        r.ResponseHeaders);
}

/// <summary>Decoded HTTP requests of the selected process, or of all processes.</summary>
public sealed partial class RequestsViewModel(TrafficState state, bool allProcesses) : ObservableObject, IDetailTab
{
    private ProcessInfo? _selected;
    private HttpRequest? _detailSource;
    private (int Version, uint? Pid) _shown = (-1, null);

    public ObservableCollection<RequestItem> Rows { get; } = [];

    /// <summary>Lists every process's requests, so each row names its process.</summary>
    public bool AllProcesses => allProcesses;

    [ObservableProperty] public partial bool OnlyIdentifying { get; set; }
    [ObservableProperty] public partial RequestItem? SelectedRow { get; set; }
    [ObservableProperty] public partial RequestDetail? Detail { get; private set; }
    [ObservableProperty] public partial bool IsEmpty { get; private set; } = true;

    public void Refresh(ProcessInfo? selected)
    {
        _selected = selected;
        // Without a selection, a pid no process has: an empty list.
        uint? pid = AllProcesses ? null : selected?.Pid ?? uint.MaxValue;
        if (_shown == (state.RequestsVersion, pid))
            return;
        if (_shown.Pid != pid)
            Rows.Clear(); // a different list: cheaper than syncing
        _shown = (state.RequestsVersion, pid);

        RowSync.ByKey(Rows, state.Requests(pid, OnlyIdentifying), r => r.Id, r => new RequestItem(r));
        IsEmpty = Rows.Count == 0;
        ShowDetail();
    }

    partial void OnOnlyIdentifyingChanged(bool value) => Reload();

    partial void OnSelectedRowChanged(RequestItem? value) => ShowDetail();

    private void Reload()
    {
        Rows.Clear();
        _shown = (-1, null);
        Refresh(_selected);
    }

    /// <summary>Rebuilds the detail only when its request changed, so its scroll position stays.</summary>
    private void ShowDetail()
    {
        var request = SelectedRow is { } row ? state.Request(row.Key) : null;
        if (ReferenceEquals(request, _detailSource))
            return;
        _detailSource = request;
        Detail = request is null ? null : RequestDetail.From(request);
    }
}
