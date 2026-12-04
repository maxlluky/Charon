using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using Charon.Client;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>
/// The window: connection to the service, process table and the tabs about
/// the selected process. <see cref="Poll"/> takes in what the service sent.
/// </summary>
public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    public const int ProcessesPage = 0;
    public const int WorkbenchPage = 4;
    public const int RulesPage = 5;
    private static readonly TimeSpan StatusLifetime = TimeSpan.FromSeconds(6);

    private readonly TrafficState _state = new();
    private readonly IDetailTab[] _tabs;
    // The selection to keep while the list is reordered.
    private uint? _selectedPid;
    private bool _syncing;
    private ServiceConnection? _connection;
    // The terminal running mitmproxy, and the process name it intercepts.
    private Process? _interceptor;
    private string? _interceptedName;
    private DateTime _statusUntil;
    // Set while applying the service's value, so it is not sent back.
    private bool _applyingSnapshot;

    public MainViewModel()
    {
        Connections = new ConnectionsViewModel(_state);
        Requests = new RequestsViewModel(_state, allProcesses: false);
        Plaintext = new PlaintextViewModel(_state);
        Attack = new AttackViewModel(_state, ShowProcess);
        AllRequests = new RequestsViewModel(_state, allProcesses: true);
        Workbench = new WorkbenchViewModel();
        Captures = new CapturesViewModel(_state, Send, OpenInWorkbench);
        Rules = new RulesViewModel(_state, Send);
        _tabs = [Connections, Requests, Plaintext, Attack, AllRequests, Captures, Rules];
    }

    // Pages about the selected process.
    public RequestsViewModel Requests { get; }
    public ConnectionsViewModel Connections { get; }
    public PlaintextViewModel Plaintext { get; }

    // Pages about everything.
    public AttackViewModel Attack { get; }
    public WorkbenchViewModel Workbench { get; }
    public RequestsViewModel AllRequests { get; }
    public CapturesViewModel Captures { get; }
    public RulesViewModel Rules { get; }

    public ObservableCollection<ProcessItem> Processes { get; } = [];

    public static IReadOnlyList<SortOption> SortOptions => SortOption.All;

    /// <summary>Connected, and the first data has arrived.</summary>
    [ObservableProperty] public partial bool IsConnected { get; private set; }
    /// <summary>Waiting for the first data, e.g. while the password is asked for.</summary>
    [ObservableProperty] public partial bool IsWaiting { get; private set; }
    [ObservableProperty] public partial string Failure { get; private set; } = "";
    [ObservableProperty] public partial string Summary { get; private set; } = "";
    [ObservableProperty] public partial string Status { get; private set; } = "";
    [ObservableProperty] public partial string WarningsText { get; private set; } = "";
    [ObservableProperty] public partial string Filter { get; set; } = "";
    [ObservableProperty] public partial SortOption Sort { get; set; } = SortOption.All[0];
    [ObservableProperty] public partial bool ShowLocal { get; set; }
    [ObservableProperty] public partial string Totals { get; private set; } = "";
    [ObservableProperty] public partial int SelectedPage { get; set; }
    [ObservableProperty] public partial int SelectedTab { get; set; }
    [ObservableProperty] public partial ProcessItem? SelectedProcess { get; set; }
    [ObservableProperty] public partial string CapturesHeader { get; private set; } = "Captures";
    [ObservableProperty] public partial string RulesHeader { get; private set; } = "Blocked";
    [ObservableProperty] public partial string AttackHeader { get; private set; } = "ATT&CK";
    [ObservableProperty] public partial string BlockLabel { get; private set; } = "Block";
    [ObservableProperty] public partial string CaptureLabel { get; private set; } = "Capture";
    [ObservableProperty] public partial string InterceptLabel { get; private set; } = "Intercept";

    /// <summary>Connects to the system daemon.</summary>
    [RelayCommand]
    public void Connect() => Open(ServiceConnection.ConnectToDaemon);

    /// <summary>Starts a service for this session only; asks for the password.</summary>
    [RelayCommand]
    private void StartOwnService() => Open(ServiceConnection.StartOwnService);

    [RelayCommand]
    private void ToggleBlock()
    {
        if (SelectedProcess?.Info.Exe is { } exe)
            Send(new ToggleBlock(exe));
        else
            SetStatus("Program path unknown, cannot block");
    }

    [RelayCommand]
    private void ToggleIntercept()
    {
        if (_interceptor is { HasExited: false } running)
        {
            // Closing the terminal ends mitmproxy with it.
            running.Kill();
            ForgetInterceptor();
            return;
        }
        if (SelectedProcess is not { Pid: not 0 } process)
            return;
        if (!Interceptor.IsInstalled)
        {
            SetStatus("mitmproxy is not installed: sudo pacman -S mitmproxy");
            return;
        }
        try
        {
            _interceptor = Interceptor.Start(process.Info.Name);
            _interceptedName = Interceptor.TargetName(process.Info.Name);
            SetStatus($"mitmproxy starts in a terminal for '{_interceptedName}'; enter your password there");
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            SetStatus($"Cannot intercept: {e.Message}");
        }
        DescribeSelection();
    }

    private void ForgetInterceptor()
    {
        _interceptor?.Dispose();
        _interceptor = null;
        _interceptedName = null;
        DescribeSelection();
    }

    [RelayCommand]
    private void ToggleCapture()
    {
        if (SelectedProcess is { } process)
            Send(new ToggleCapture(process.Pid));
    }

    private void OpenInWorkbench(string path)
    {
        Workbench.Open(path);
        SelectedPage = WorkbenchPage;
    }

    partial void OnSelectedPageChanged(int value)
    {
        // Captures may have come or gone since the page was last open.
        if (value == WorkbenchPage)
            Workbench.RefreshSources();
    }

    /// <summary>Selects the process <paramref name="pid"/> on the process page.</summary>
    private void ShowProcess(uint pid)
    {
        if (Processes.FirstOrDefault(p => p.Pid == pid) is not { } process)
        {
            SetStatus($"Process {pid} is no longer running");
            return;
        }
        Filter = "";
        SelectedProcess = process;
        SelectedPage = ProcessesPage;
    }

    [RelayCommand]
    private void ShowRules() => SelectedPage = RulesPage;

    /// <summary>Takes in everything the service sent since the last call.</summary>
    public void Poll()
    {
        if (_connection is null)
            return;
        // Read the reason first: it is set only after the last message was queued.
        var closed = _connection.ClosedReason;
        var received = false;
        Snapshot? snapshot = null;
        while (_connection.TryRead(out var message))
        {
            _state.Apply(message!);
            received = true;
            if (message is Snapshot s)
                snapshot = s;
        }

        if (received)
        {
            IsConnected = true;
            IsWaiting = false;
        }
        if (snapshot is not null)
            ShowSnapshot(snapshot);
        if (received)
            RefreshTabs();
        if (closed is not null)
            Disconnect(closed);
        Workbench.Tick();
        if (_interceptor is { HasExited: true })
            ForgetInterceptor();
        if (Status.Length > 0 && DateTime.UtcNow > _statusUntil)
            Status = "";
    }

    public void Dispose()
    {
        _connection?.Dispose();
        _interceptor?.Dispose();
    }

    private void Open(Func<ServiceConnection> connect)
    {
        _connection?.Dispose();
        _connection = null;
        _state.Reset();
        Processes.Clear();
        try
        {
            _connection = connect();
            IsWaiting = true;
            Failure = "";
        }
        catch (ConnectException e)
        {
            Disconnect(e.Message);
        }
    }

    private void Disconnect(string reason)
    {
        _connection?.Dispose();
        _connection = null;
        IsConnected = false;
        IsWaiting = false;
        Failure = reason;
    }

    private void Send(ServiceCommand command)
    {
        if (_connection?.Send(command) != true)
            SetStatus("Service not reachable");
    }

    private void SetStatus(string text)
    {
        Status = text;
        _statusUntil = DateTime.UtcNow + StatusLifetime;
    }

    private void ShowSnapshot(Snapshot snapshot)
    {
        if (snapshot.Status is { } status)
            SetStatus(status);
        _applyingSnapshot = true;
        ShowLocal = snapshot.ShowLocal;
        _applyingSnapshot = false;

        var totals = _state.Totals;
        Totals = $"↑ {Format.Rate(totals.TxRate)}   ↓ {Format.Rate(totals.RxRate)}";
        Summary = $"{snapshot.Procs.Count} processes · {totals.OpenConnections} open connections · " +
                  $"plaintext from {snapshot.TlsLibs} TLS libraries";
        WarningsText = snapshot.Warnings.Count switch
        {
            0 => "",
            1 => "One feature could not be enabled at startup",
            var n => $"{n} features could not be enabled at startup",
        };
        var running = snapshot.Captures.Count(c => c.Active);
        CapturesHeader = running > 0 ? $"Captures ● {running}" : "Captures";
        var alerts = _state.Alerts.Count;
        AttackHeader = alerts > 0 ? $"ATT&CK ({alerts})" : "ATT&CK";
        RulesHeader = snapshot.Rules.Count > 0 ? $"Blocked ({snapshot.Rules.Count})" : "Blocked";
        RefreshProcesses();
    }

    private void RefreshProcesses()
    {
        var summaries = _state.Processes(Filter, Sort.Sort)
            .Select(p => new ProcessSummary(p, _state.CountsOf(p.Pid), _state.CountriesOf(p.Pid), _state.AlertsOf(p.Pid)))
            .ToList();
        _syncing = true;
        RowSync.ByKey(Processes, summaries, s => s.Info.Pid, s => new ProcessItem(s));
        _syncing = false;
        // Moving a row can drop its selection in the list; put it back.
        SelectedProcess = Processes.FirstOrDefault(p => p.Pid == _selectedPid)
                          ?? Processes.FirstOrDefault(p => p.Pid != 0);
        DescribeSelection();
    }

    private void RefreshTabs()
    {
        var selected = SelectedProcess?.Info;
        foreach (var tab in _tabs)
            tab.Refresh(selected);
    }

    private void DescribeSelection()
    {
        var info = SelectedProcess?.Info;
        BlockLabel = info?.Blocked == true ? "Unblock" : "Block";
        CaptureLabel = info?.Capturing == true ? "Stop capture" : "Capture";
        InterceptLabel = _interceptedName is { } name
            ? $"Stop intercepting ({name})"
            : "Intercept with mitmproxy";
    }

    partial void OnFilterChanged(string value) => RefreshProcesses();

    partial void OnSortChanged(SortOption value) => RefreshProcesses();

    partial void OnShowLocalChanged(bool value)
    {
        if (!_applyingSnapshot)
            Send(new ShowLocal(value));
    }

    partial void OnSelectedProcessChanged(ProcessItem? value)
    {
        if (_syncing)
            return;
        _selectedPid = value?.Pid;
        DescribeSelection();
        RefreshTabs();
    }
}
