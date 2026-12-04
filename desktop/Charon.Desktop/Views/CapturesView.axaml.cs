using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using Avalonia.Threading;
using Charon.Desktop.ViewModels;

namespace Charon.Desktop.Views;

public sealed partial class CapturesView : UserControl
{
    public CapturesView() => InitializeComponent();

    private void AskToDeleteFinished(object? sender, EventArgs e) =>
        (DataContext as CapturesViewModel)?.AskToDeleteFinished();

    /// <summary>
    /// Closes the confirmation a button sits in. Click comes before the
    /// button runs its command, and closing detaches the button's bindings,
    /// so it closes only once the click is done.
    /// </summary>
    private void CloseFlyout(object? sender, RoutedEventArgs e)
    {
        if (sender is Control control && control.FindLogicalAncestorOfType<Popup>() is { } popup)
            Dispatcher.UIThread.Post(() => popup.IsOpen = false);
    }
}
