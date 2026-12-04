using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Charon.Client;

/// <summary>
/// How to start a program so that its TLS secrets end up in a capture: a
/// shell that waits for one line on stdin, then becomes the program. The
/// capture is started for the shell's pid in between, so nothing is missed.
/// </summary>
/// <param name="Name">Short name for the capture file.</param>
/// <param name="KeyLog">Where the program writes its TLS secrets.</param>
/// <param name="Script">Shell script that waits, then runs the program.</param>
/// <param name="Environment">Variables to add to the program's environment.</param>
public sealed record LaunchPlan(
    string Name,
    string KeyLog,
    string Script,
    IReadOnlyDictionary<string, string> Environment);

/// <summary>A started program, held until <see cref="Release"/>.</summary>
public sealed class LaunchedProgram(Process process, LaunchPlan plan) : IDisposable
{
    public uint Pid { get; } = (uint)process.Id;
    public LaunchPlan Plan { get; } = plan;
    public DateTime Started { get; } = DateTime.UtcNow;

    /// <summary>Lets the program run.</summary>
    public void Release()
    {
        try
        {
            process.StandardInput.WriteLine();
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // It is gone already.
        }
    }

    /// <summary>Ends the program before it ran.</summary>
    public void Cancel()
    {
        try
        {
            process.Kill();
        }
        catch (InvalidOperationException)
        {
            // It is gone already.
        }
    }

    public void Dispose() => process.Dispose();
}

public static partial class Launcher
{
    /// <summary>The library that makes OpenSSL programs write a key log, if installed.</summary>
    public static string? PreloadLibrary { get; } = new[]
    {
        System.Environment.GetEnvironmentVariable("CHARON_KEYLOG_LIB"),
        Path.Combine(AppContext.BaseDirectory, "libcharon_keylog.so"),
        "/usr/local/lib/charon/libcharon_keylog.so",
        "/usr/lib/charon/libcharon_keylog.so",
    }.FirstOrDefault(File.Exists);

    /// <summary>Starts <paramref name="commandLine"/> held; see <see cref="LaunchPlan"/>.</summary>
    public static LaunchedProgram Start(string commandLine)
    {
        var cache = System.Environment.GetEnvironmentVariable("XDG_CACHE_HOME") is { Length: > 0 } xdg
            ? xdg
            : Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".cache");
        var directory = Path.Combine(cache, "charon", "keylogs");
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        var plan = Plan(commandLine, directory, PreloadLibrary, DateTime.Now);
        var start = new ProcessStartInfo("/bin/sh") { RedirectStandardInput = true, UseShellExecute = false };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add(plan.Script);
        foreach (var (name, value) in plan.Environment)
            start.Environment[name] = value;
        var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the program");
        return new LaunchedProgram(process, plan);
    }

    public static LaunchPlan Plan(string commandLine, string keyLogDirectory, string? preload, DateTime now)
    {
        var command = commandLine.Trim();
        var flatpak = FlatpakRun().Match(command);
        string name;
        if (flatpak.Success)
        {
            name = flatpak.Groups["app"].Value;
        }
        else
        {
            var program = command.Split(' ', 2)[0];
            name = Path.GetFileName(program);
        }
        name = name.Length == 0 ? "program" : name;
        var keyLog = Path.Combine(keyLogDirectory, $"{name}-{now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.log");

        var environment = new Dictionary<string, string> { ["SSLKEYLOGFILE"] = keyLog };
        if (flatpak.Success)
        {
            // The sandbox gets neither the host's environment nor its files: pass
            // the variable in, and let the app write to the key log's directory.
            command = $"flatpak run --env=SSLKEYLOGFILE={Quote(keyLog)} --filesystem={Quote(keyLogDirectory)} "
                      + command[flatpak.Groups["rest"].Index..];
        }
        else if (preload is not null)
        {
            var existing = System.Environment.GetEnvironmentVariable("LD_PRELOAD");
            environment["LD_PRELOAD"] = string.IsNullOrEmpty(existing) ? preload : $"{preload}:{existing}";
        }
        var script = $"read -r _ || exit 1\nexec {command} </dev/null";
        return new LaunchPlan(name, keyLog, script, environment);
    }

    /// <summary>For the shell, in single quotes.</summary>
    private static string Quote(string text) => "'" + text.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    [GeneratedRegex(@"^flatpak\s+run\s+(?<rest>(?:-\S+\s+)*(?<app>[\w.-]+).*)$", RegexOptions.Singleline)]
    private static partial Regex FlatpakRun();
}
