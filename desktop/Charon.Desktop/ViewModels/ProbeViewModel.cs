using System.Collections.ObjectModel;
using System.Globalization;
using Charon.Client.Streams;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>What the probe needs from the workbench: the live connection and the chosen message.</summary>
public sealed record ProbeContext(
    string Log,
    Conversation Conversation,
    LengthField? Framing,
    IReadOnlyList<StreamMessage> Messages,
    StreamMessage Message,
    Func<StreamMessage, byte?> TypeOf);

public sealed record ProbeRow(string Label, ProbeVerdict Kind, string Verdict, string Detail, bool Accepted, bool Reacted, bool Gone);

/// <summary>
/// The trust probe in the workbench: varies a field of the chosen message, or
/// repeats it, and shows how the server answers.
/// </summary>
public sealed partial class ProbeViewModel(Func<ProbeContext?> context, Action<string> report) : ObservableObject, IDisposable
{
    private CancellationTokenSource? _running;
    private string _title = "";

    public static IReadOnlyList<FieldType> Types => ProbeField.Types;

    public ObservableCollection<ProbeRow> Results { get; } = [];

    [ObservableProperty] public partial int Offset { get; set; }
    [ObservableProperty] public partial FieldType Type { get; set; } = FieldType.F64Be;
    [ObservableProperty] public partial int WindowMs { get; set; } = 700;
    [ObservableProperty] public partial string Current { get; private set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckFieldCommand), nameof(CheckRepeatCommand), nameof(StopCommand))]
    public partial bool IsRunning { get; private set; }

    partial void OnOffsetChanged(int value) => ShowCurrent();

    partial void OnTypeChanged(FieldType value) => ShowCurrent();

    /// <summary>Shows the field's value in the chosen message.</summary>
    public void ShowCurrent()
    {
        try
        {
            Current = context()?.Message.Data is { } data ? $"Current value: {new ProbeField(Offset, Type).Read(data)}" : "";
        }
        catch (ArgumentException e)
        {
            Current = e.Message;
        }
    }

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task CheckField() => Run(c =>
    {
        var field = new ProbeField(Offset, Type);
        _title = $"{Type} at offset {Offset.ToString(CultureInfo.InvariantCulture)}";
        return [.. field.Mutations(c.Message.Data).Select(step => c.Framing is { } f ? step with { Data = Fix(f, step.Data) } : step)];
    });

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task CheckRepeat() => Run(c =>
    {
        _title = "Replay and rate";
        return TrustProbe.ReplayAndRate(c.Message.Data);
    });

    [RelayCommand(CanExecute = nameof(IsRunning))]
    private void Stop() => _running?.Cancel();

    [RelayCommand]
    private void SaveReport()
    {
        if (Results.Count == 0)
            return;
        var home = System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile);
        var directory = Directory.Exists(Path.Combine(home, "Downloads")) ? Path.Combine(home, "Downloads") : home;
        var path = Path.Combine(directory, $"charon-probe-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.md");
        var results = Results.Select(r => new ProbeResult(r.Label, Verdict(r), r.Detail));
        File.WriteAllText(path, TrustProbe.Report(context()?.Conversation.Server ?? "?", _title, results));
        report($"Report saved: {path}");
    }

    private bool CanStart() => !IsRunning;

    public void Dispose() => _running?.Dispose();

    private async Task Run(Func<ProbeContext, IReadOnlyList<ProbeStep>> plan)
    {
        if (context() is not { } c)
        {
            report("The probe needs a workbench recording of a connection mitmproxy intercepts right now, and a selected message of the program.");
            return;
        }
        if (c.Conversation.Flow is not { } flow || c.Conversation.Closed || !c.Message.FromClient)
        {
            report(c.Message.FromClient
                ? "This connection is closed or not intercepted by mitmproxy."
                : "The probe sends to the server: select a message of the program (→).");
            return;
        }
        IReadOnlyList<ProbeStep> steps;
        try
        {
            steps = plan(c);
        }
        catch (ArgumentException e)
        {
            report(e.Message);
            return;
        }
        Results.Clear();
        IsRunning = true;
        _running = new CancellationTokenSource();
        try
        {
            var progress = new Progress<ProbeResult>(r => Results.Add(Row(r)));
            await TrustProbe.RunAsync(new WorkbenchChannel(c.Log, flow, c.Framing), steps, c.TypeOf,
                ProbeBaseline.From(c.Messages, c.TypeOf), TimeSpan.FromMilliseconds(WindowMs), progress, _running.Token);
            report($"Probe done: {Results.Count(r => r.Accepted)} of {Results.Count} tries accepted.");
        }
        catch (OperationCanceledException)
        {
            report("Probe cancelled.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            report($"Probe stopped: {e.Message}");
        }
        finally
        {
            IsRunning = false;
            _running.Dispose();
            _running = null;
        }
    }

    /// <summary>A mutated field may change the message's size; its length field must follow.</summary>
    private static byte[] Fix(LengthField framing, byte[] message)
    {
        try
        {
            return framing.FixLength(message);
        }
        catch (ArgumentException)
        {
            return message;
        }
    }

    private static ProbeRow Row(ProbeResult r) => new(r.Label, r.Verdict, TrustProbe.Label(r.Verdict), r.Detail,
        r.Verdict == ProbeVerdict.Accepted, r.Verdict == ProbeVerdict.Reacted,
        r.Verdict is ProbeVerdict.Disconnected or ProbeVerdict.Silent);

    private static ProbeVerdict Verdict(ProbeRow row) => row.Kind;
}
