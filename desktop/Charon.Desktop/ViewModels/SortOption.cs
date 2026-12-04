using Charon.Client;

namespace Charon.Desktop.ViewModels;

public sealed record SortOption(string Label, ProcessSort Sort)
{
    public static IReadOnlyList<SortOption> All { get; } =
    [
        new("Sent", ProcessSort.Sent),
        new("Received", ProcessSort.Received),
        new("Current rate", ProcessSort.Rate),
        new("Name", ProcessSort.Name),
        new("PID", ProcessSort.Pid),
    ];

    public override string ToString() => Label;
}
