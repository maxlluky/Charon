using System.Runtime.InteropServices;

namespace Charon.Desktop;

/// <summary>
/// Keeps Avalonia's text shaping on its own HarfBuzz. Arch's FreeType loads
/// the system HarfBuzz into the process when it first hints a font; from then
/// on, calls inside Avalonia's bundled copy (libHarfBuzzSharp) that were not
/// yet bound could reach the system copy, and two versions of HarfBuzz mixing
/// their data corrupt memory. Loading the bundled copy first with every
/// symbol bound at once prevents that.
/// </summary>
public static partial class NativeText
{
    private const int BindNow = 2; // RTLD_NOW

    public static void BindHarfBuzz()
    {
        var path = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "libHarfBuzzSharp.so"),
            Path.Combine(AppContext.BaseDirectory, "runtimes", "linux-x64", "native", "libHarfBuzzSharp.so"),
        }.FirstOrDefault(File.Exists);
        if (path is not null)
            _ = Open(path, BindNow); // the handle stays loaded for the process's lifetime
    }

    [LibraryImport("libc", EntryPoint = "dlopen", StringMarshalling = StringMarshalling.Utf8)]
    private static partial IntPtr Open(string file, int flags);
}
