using Charon.Client;

namespace Charon.Desktop.ViewModels;

/// <summary>A tab of the lower pane. Shows something about the selected process.</summary>
public interface IDetailTab
{
    /// <summary>Called after new data arrived or the selection changed.</summary>
    void Refresh(ProcessInfo? selected);
}
