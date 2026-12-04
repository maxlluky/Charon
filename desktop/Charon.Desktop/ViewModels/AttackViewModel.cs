using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Charon.Client;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>An alert in the list. Alerts do not change once raised.</summary>
public sealed class AlertItem(Alert alert) : IRow<ulong, Alert>
{
    public ulong Key => Alert.Id;
    public Alert Alert { get; } = alert;
    public string Time { get; } = Format.Clock(alert.Time);
    public string Technique => $"{Alert.Technique}  {Alert.Name}";
    public string Process { get; } = $"{alert.Process} ({alert.Pid})";
    public string Severity { get; } = SeverityLabel(alert.Severity);
    public bool IsHigh => Alert.Severity == Client.Severity.High;
    public bool IsMedium => Alert.Severity == Client.Severity.Medium;

    public void Update(Alert source)
    {
        // Raised once, never updated.
    }

    public static string SeverityLabel(Severity severity) => severity switch
    {
        Client.Severity.High => "HIGH",
        Client.Severity.Medium => "MEDIUM",
        _ => "LOW",
    };
}

/// <summary>A tactic of the ATT&amp;CK matrix and how many alerts serve it.</summary>
public sealed record TacticCount(string Tactic, int Count)
{
    public bool Seen => Count > 0;
    public string CountText => Count.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Behaviour that matches MITRE ATT&amp;CK techniques, across all processes.</summary>
public sealed partial class AttackViewModel(TrafficState state, Action<uint> showProcess) : ObservableObject, IDetailTab
{
    /// <summary>The tactics of the Enterprise matrix, in its order.</summary>
    private static readonly string[] Tactics =
    [
        "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
        "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Command and Control", "Exfiltration", "Impact",
    ];

    private int _shownVersion = -1;

    public ObservableCollection<AlertItem> Rows { get; } = [];
    public ObservableCollection<TacticCount> Matrix { get; } = [];

    [ObservableProperty] public partial AlertItem? SelectedRow { get; set; }
    [ObservableProperty] public partial bool IsEmpty { get; private set; } = true;
    [ObservableProperty] public partial string Message { get; private set; } = "";

    public void Refresh(ProcessInfo? selected)
    {
        if (_shownVersion == state.AlertsVersion)
            return;
        _shownVersion = state.AlertsVersion;
        var alerts = state.Alerts;
        RowSync.ByKey(Rows, alerts, a => a.Id, a => new AlertItem(a));
        RowSync.ByPosition(Matrix, [.. Tactics.Select(t => new TacticCount(t, alerts.Count(a => a.Tactic == t)))]);
        IsEmpty = Rows.Count == 0;
        SelectedRow ??= Rows.FirstOrDefault();
    }

    [RelayCommand]
    private static void OpenTechnique(string url) => Open(url);

    [RelayCommand]
    private void ShowProcess(uint pid) => showProcess(pid);

    /// <summary>Saves the alerts as a layer for the ATT&amp;CK Navigator.</summary>
    [RelayCommand]
    private void ExportLayer()
    {
        var home = System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile);
        var downloads = Path.Combine(home, "Downloads");
        var directory = Directory.Exists(downloads) ? downloads : home;
        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var path = Path.Combine(directory, $"charon-attack-{stamp}.json");
        try
        {
            File.WriteAllText(path, AttackLayer.Build(state.Alerts, $"Charon {System.Environment.MachineName} {stamp}"));
            Message = $"Saved: {path}. In the ATT&CK Navigator choose \"Open Existing Layer\" → \"Upload from local\".";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = $"Could not save: {e.Message}";
        }
    }

    [RelayCommand]
    private static void OpenNavigator() => Open("https://mitre-attack.github.io/attack-navigator/");

    private static void Open(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo("xdg-open", [url]) { UseShellExecute = false })?.Dispose();
        }
        catch (Win32Exception)
        {
            // No desktop to open it with; the address is shown and selectable.
        }
    }
}
