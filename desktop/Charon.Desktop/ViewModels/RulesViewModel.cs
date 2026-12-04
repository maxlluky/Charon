using System.Collections.ObjectModel;
using Charon.Client;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>Blocked programs and the warnings the service had at start.</summary>
public sealed partial class RulesViewModel(TrafficState state, Action<ServiceCommand> send) : IDetailTab
{
    public ObservableCollection<string> Rules { get; } = [];

    public ObservableCollection<string> Warnings { get; } = [];

    public void Refresh(ProcessInfo? selected)
    {
        RowSync.ByPosition(Rules, state.Snapshot.Rules);
        RowSync.ByPosition(Warnings, state.Snapshot.Warnings);
    }

    [RelayCommand]
    private void Unblock(string exe) => send(new ToggleBlock(exe));
}
