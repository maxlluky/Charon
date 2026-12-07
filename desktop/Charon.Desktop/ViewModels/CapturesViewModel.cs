using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using Charon.Client;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>
/// A capture in the list, kept by its path: when rows move, an open delete
/// question stays with its file.
/// </summary>
public sealed partial class CaptureRow : ObservableObject, IRow<string, CaptureInfo>
{
    public CaptureRow(CaptureInfo capture)
    {
        Path = capture.Path;
        Update(capture);
    }

    public string Key => Path;
    public string Path { get; }

    [ObservableProperty] public partial uint Pid { get; private set; }
    [ObservableProperty] public partial string Title { get; private set; } = "";
    [ObservableProperty] public partial string Stats { get; private set; } = "";
    [ObservableProperty] public partial bool Active { get; private set; }
    [ObservableProperty] public partial bool Decryptable { get; private set; }

    public void Update(CaptureInfo source)
    {
        Pid = source.Pid;
        // Captures of an earlier run come without a pid.
        Title = source.Pid == 0 ? source.Name : $"{source.Name} ({source.Pid})";
        Stats = CapturesViewModel.Stats(source);
        Active = source.Active;
        Decryptable = source.Keys > 0;
    }
}

/// <summary>
/// Packet captures of all processes, running ones first; and programs started
/// with a capture from their first packet on, TLS secrets included.
/// </summary>
public sealed partial class CapturesViewModel(TrafficState state, Action<ServiceCommand> send, Action<string> openInWorkbench)
    : ObservableObject, IDetailTab
{
    /// <summary>How long a started program waits for its capture.</summary>
    private static readonly TimeSpan CaptureTimeout = TimeSpan.FromSeconds(5);

    private LaunchedProgram? _waiting;

    public ObservableCollection<CaptureRow> Rows { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartProgramCommand))]
    public partial string CommandLine { get; set; } = "";

    [ObservableProperty] public partial string Message { get; private set; } = "";
    [ObservableProperty] public partial bool IsError { get; private set; }

    /// <summary>Without the preload library, plain OpenSSL programs write no key log.</summary>
    public static bool MissingPreload => Launcher.PreloadLibrary is null;

    public void Refresh(ProcessInfo? selected)
    {
        RowSync.ByKey(Rows, state.Snapshot.Captures, c => c.Path, c => new CaptureRow(c));
        ReleaseWhenCaptured();
    }

    [RelayCommand(CanExecute = nameof(CanStartProgram))]
    private void StartProgram()
    {
        try
        {
            _waiting = Launcher.Start(CommandLine);
        }
        catch (Exception e) when (e is Win32Exception or IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            Show($"Cannot start: {e.Message}", error: true);
            return;
        }
        send(new ToggleCapture(_waiting.Pid, _waiting.Plan.Name, _waiting.Plan.KeyLog));
        Show("Starting once the capture runs …", error: false);
        StartProgramCommand.NotifyCanExecuteChanged();
    }

    private bool CanStartProgram() => _waiting is null && CommandLine.Trim().Length > 0;

    [RelayCommand]
    private void Stop(uint pid) => send(new ToggleCapture(pid));

    [RelayCommand]
    private void OpenInWorkbench(string path) => openInWorkbench(path);

    [RelayCommand]
    private void Delete(string path) => send(new DeleteCapture(path));

    // The finished captures the open question is about; fixed when it opens.
    private IReadOnlyList<string> _toDelete = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(DeleteFinishedCommand))]
    public partial string FinishedText { get; private set; } = "";

    /// <summary>Fixes which captures the question is about, as it opens.</summary>
    public void AskToDeleteFinished()
    {
        _toDelete = [.. Rows.Where(r => !r.Active).Select(r => r.Path)];
        FinishedText = _toDelete.Count switch
        {
            0 => "No finished captures.",
            1 => "Delete the 1 listed finished capture for good?",
            var n => $"Delete the {n} listed finished captures for good?",
        };
        DeleteFinishedCommand.NotifyCanExecuteChanged(); // the text may read as before
    }

    [RelayCommand(CanExecute = nameof(CanDeleteFinished))]
    private void DeleteFinished()
    {
        // Exactly the captures the question counted, even if more finish meanwhile.
        send(new DeleteCaptures(_toDelete));
        _toDelete = [];
        DeleteFinishedCommand.NotifyCanExecuteChanged();
    }

    private bool CanDeleteFinished() => _toDelete.Count > 0;

    /// <summary>Packets are not known for captures of earlier runs, only the size.</summary>
    internal static string Stats(CaptureInfo c)
    {
        var size = Format.Bytes(c.Bytes);
        // Captures of earlier runs: only the file size is known.
        var packets = c.Packets > 0 || c.Active ? $"{c.Packets} packets · {size}" : $"{size} file";
        return c.Keys > 0 ? $"{packets} · {c.Keys} TLS keys" : packets;
    }

    [RelayCommand]
    private void OpenInWireshark(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo("wireshark", [path]) { UseShellExecute = false })?.Dispose();
        }
        catch (Win32Exception)
        {
            Show("Wireshark not found (package wireshark-qt)", error: true);
        }
    }

    /// <summary>The held program runs once the service reports its capture.</summary>
    private void ReleaseWhenCaptured()
    {
        if (_waiting is not { } program)
            return;
        if (state.Snapshot.Captures.Any(c => c.Active && c.Pid == program.Pid))
        {
            program.Release();
            Show($"{program.Plan.Name} is running and being captured.", error: false);
        }
        else if (DateTime.UtcNow - program.Started > CaptureTimeout)
        {
            program.Cancel();
            Show("The capture did not start, so the program was not run (reason in the status bar).", error: true);
        }
        else
        {
            return;
        }
        program.Dispose();
        _waiting = null;
        StartProgramCommand.NotifyCanExecuteChanged();
    }

    private void Show(string message, bool error)
    {
        Message = message;
        IsError = error;
    }
}
