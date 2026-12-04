using Avalonia.Controls;
using Charon.Desktop.ViewModels;

namespace Charon.Desktop.Views;

public sealed partial class RequestsView : UserControl
{
    private const int ProcessColumn = 1;

    public RequestsView()
    {
        InitializeComponent();
        // Columns are not in the visual tree, so this cannot be a binding.
        DataContextChanged += (_, _) => Table.Columns[ProcessColumn].IsVisible = DataContext is RequestsViewModel { AllProcesses: true };
    }
}
