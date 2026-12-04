using System.Collections.ObjectModel;
using Charon.Client;

namespace Charon.Desktop.ViewModels;

/// <summary>A row of the connection table. Immutable: changed rows are replaced.</summary>
public sealed record ConnectionRow(
    string Target,
    string Address,
    string Place,
    string Operator,
    string Sent,
    string SentRate,
    string Received,
    string ReceivedRate,
    string State,
    bool IsDropped,
    bool IsClosed)
{
    public static ConnectionRow From(ConnectionInfo c)
    {
        var endpoint = Format.Endpoint(c.Addr, c.Port);
        return new(
            c.Host ?? endpoint,
            c.Host is null ? Format.Protocol(c.Proto) : $"{endpoint} · {Format.Protocol(c.Proto)}",
            c.Place ?? c.Country ?? "",
            c.Operator ?? "",
            Format.Bytes(c.Tx),
            Format.Rate(c.TxRate),
            Format.Bytes(c.Rx),
            Format.Rate(c.RxRate),
            c.Dropped > 0 ? $"{c.Dropped} dropped" : c.Closed ? "closed" : "open",
            c.Dropped > 0,
            c.Closed);
    }
}

/// <summary>Who the selected process talks to.</summary>
public sealed class ConnectionsViewModel(TrafficState state) : IDetailTab
{
    public ObservableCollection<ConnectionRow> Rows { get; } = [];

    public void Refresh(ProcessInfo? selected)
    {
        var conns = selected is null ? [] : state.ConnectionsOf(selected.Pid);
        RowSync.ByPosition(Rows, [.. conns.Select(ConnectionRow.From)]);
    }
}
