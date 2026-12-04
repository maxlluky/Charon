using System.Globalization;
using Charon.Client;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Charon.Desktop.ViewModels;

/// <summary>What the process list shows about one process.</summary>
public sealed record ProcessSummary(ProcessInfo Info, RequestCounts Counts, string Countries, (int Count, Severity Worst) Alerts);

/// <summary>A process in the list, and the head of its detail page.</summary>
public sealed partial class ProcessItem : ObservableObject, IRow<uint, ProcessSummary>
{
    public ProcessItem(ProcessSummary summary)
    {
        Info = summary.Info;
        Update(summary);
    }

    public uint Key => Info.Pid;

    public ProcessInfo Info { get; private set; }

    public uint Pid => Info.Pid;

    public string PidText => Pid == 0 ? "" : $"PID {Pid}";

    [ObservableProperty] public partial string Name { get; private set; } = "";
    [ObservableProperty] public partial string Program { get; private set; } = "";
    /// <summary>Sending or receiving right now.</summary>
    [ObservableProperty] public partial bool IsActive { get; private set; }
    [ObservableProperty] public partial string Rate { get; private set; } = "";
    [ObservableProperty] public partial string Traffic { get; private set; } = "";
    [ObservableProperty] public partial string Sent { get; private set; } = "";
    [ObservableProperty] public partial string Received { get; private set; } = "";
    [ObservableProperty] public partial string SentRate { get; private set; } = "";
    [ObservableProperty] public partial string ReceivedRate { get; private set; } = "";
    [ObservableProperty] public partial string Connections { get; private set; } = "";
    [ObservableProperty] public partial string Countries { get; private set; } = "";
    [ObservableProperty] public partial bool HasCountries { get; private set; }
    [ObservableProperty] public partial string Requests { get; private set; } = "";
    [ObservableProperty] public partial string Identifying { get; private set; } = "";
    [ObservableProperty] public partial bool HasIdentifying { get; private set; }
    [ObservableProperty] public partial bool IsBlocked { get; private set; }
    [ObservableProperty] public partial string Dropped { get; private set; } = "";
    [ObservableProperty] public partial bool IsCapturing { get; private set; }
    [ObservableProperty] public partial string Alerts { get; private set; } = "";
    [ObservableProperty] public partial bool HasAlerts { get; private set; }
    [ObservableProperty] public partial bool AlertsHigh { get; private set; }
    [ObservableProperty] public partial bool AlertsMedium { get; private set; }

    public void Update(ProcessSummary source)
    {
        var info = source.Info;
        Info = info;
        Name = info.Pid == 0 ? "No process" : Format.ProcessName(info.Name, info.Exe);
        Program = info.Pid == 0
            ? "Packets no longer tied to a process, e.g. after closing"
            : Format.Program(info.Exe);
        IsActive = info.TxRate + info.RxRate >= 0.5;
        Rate = IsActive ? $"↑ {Format.Rate(info.TxRate)}  ↓ {Format.Rate(info.RxRate)}" : "";
        Traffic = $"{Format.Bytes(info.Tx)} sent · {Format.Bytes(info.Rx)} received";
        Sent = Format.Bytes(info.Tx);
        Received = Format.Bytes(info.Rx);
        SentRate = Format.Rate(info.TxRate);
        ReceivedRate = Format.Rate(info.RxRate);
        Connections = info.OpenConns.ToString(CultureInfo.InvariantCulture);
        Countries = source.Countries;
        HasCountries = Countries.Length > 0;
        Requests = source.Counts.Requests.ToString(CultureInfo.InvariantCulture);
        Identifying = source.Counts.Identifying == 1 ? "1 identifier" : $"{source.Counts.Identifying} identifiers";
        HasIdentifying = source.Counts.Identifying > 0;
        IsBlocked = info.Blocked;
        Dropped = $"Blocked · {info.Dropped} dropped";
        IsCapturing = info.Capturing;
        var (alerts, worst) = source.Alerts;
        Alerts = $"ATT&CK {alerts}";
        HasAlerts = alerts > 0;
        AlertsHigh = worst == Severity.High;
        AlertsMedium = worst == Severity.Medium;
    }
}
