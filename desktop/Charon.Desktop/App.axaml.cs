using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Charon.Desktop.ViewModels;
using Charon.Desktop.Views;

namespace Charon.Desktop;

public sealed partial class App : Application
{
    /// <summary>How often messages from the service are taken in.</summary>
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(150);

    public override void Initialize()
    {
        // The interface is in English; numbers and dates follow it, not the system locale.
        System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
        System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;
        System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var main = new MainViewModel();
            var timer = new DispatcherTimer(PollInterval, DispatcherPriority.Background, (_, _) => main.Poll());
            timer.Start();
            desktop.MainWindow = new MainWindow { DataContext = main };
            desktop.ShutdownRequested += (_, _) => main.Dispose();
            main.Connect();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
