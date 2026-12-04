using System.Collections.ObjectModel;
using Charon.Client;

namespace Charon.Desktop.ViewModels;

public sealed record PlaintextEntry(string Header, string Text, bool Outgoing);

/// <summary>Captured TLS plaintext of the selected process, newest first.</summary>
public sealed class PlaintextViewModel(TrafficState state) : IDetailTab
{
    private const int MaxLines = 40;

    private uint? _pid;
    private TlsRecord? _newest;

    public ObservableCollection<PlaintextEntry> Entries { get; } = [];

    public void Refresh(ProcessInfo? selected)
    {
        var records = selected is null ? [] : state.PlaintextOf(selected.Pid).ToList();
        if (_pid != selected?.Pid)
        {
            _pid = selected?.Pid;
            _newest = null;
            Entries.Clear();
        }
        if (records.Count > 0 && ReferenceEquals(records[^1], _newest))
            return;

        // Add what arrived since the last refresh, then drop what the state dropped.
        var start = records.FindLastIndex(r => ReferenceEquals(r, _newest)) + 1;
        if (start == 0 && _newest is not null)
            Entries.Clear(); // more arrived than is kept: start over
        foreach (var record in records.Skip(start))
            Entries.Insert(0, new PlaintextEntry(Format.TlsHeader(record), Format.Payload(record.Data, MaxLines), record.Outgoing));
        while (Entries.Count > records.Count)
            Entries.RemoveAt(Entries.Count - 1);
        _newest = records.Count > 0 ? records[^1] : null;
    }
}
