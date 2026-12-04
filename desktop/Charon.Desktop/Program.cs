using Avalonia;

namespace Charon.Desktop;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        NativeText.BindHarfBuzz();
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    // Also used by the XAML previewer.
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
