using System.Diagnostics;

namespace Charon.Client;

/// <summary>
/// Hands a program's traffic to mitmproxy, which can stop, change and replay
/// its requests. mitmproxy redirects the program by itself (its local mode,
/// eBPF like Charon) and asks for the password with <c>sudo</c>; so it runs in
/// a terminal window. Its CA certificate is made trusted system-wide first:
/// on Arch, NSS reads the system store as well, so this covers curl, Python,
/// Firefox and Chromium alike.
/// </summary>
public static class Interceptor
{
    /// <summary>mitmproxy's CA, created at its first start.</summary>
    public const string CaCertificate = "$HOME/.mitmproxy/mitmproxy-ca-cert.pem";

    /// <summary>Terminal programs and how each runs a command.</summary>
    private static readonly (string Program, string[] Before)[] Terminals =
    [
        ("konsole", ["--nofork", "-e"]),
        ("gnome-terminal", ["--wait", "--"]),
        ("kitty", []),
        ("alacritty", ["-e"]),
        ("foot", []),
        ("xterm", ["-e"]),
    ];

    public static bool IsInstalled => FindProgram("mitmweb") is not null;

    /// <summary>Charon's mitmproxy addon, which records raw messages and applies rules.</summary>
    public static string? Workbench { get; } = new[]
    {
        System.Environment.GetEnvironmentVariable("CHARON_WORKBENCH"),
        "/usr/local/share/charon/workbench.py",
        "/usr/share/charon/workbench.py",
    }.FirstOrDefault(File.Exists);

    /// <summary>
    /// Opens a terminal running mitmweb for every process named
    /// <paramref name="processName"/>; its web interface opens in the browser.
    /// Closing the terminal, or <see cref="Process.Kill()"/> on the result, ends it.
    /// </summary>
    public static Process Start(string processName)
    {
        var terminal = Terminals.FirstOrDefault(t => FindProgram(t.Program) is not null);
        if (terminal.Program is null)
            throw new InvalidOperationException("No terminal found (konsole, gnome-terminal, kitty, alacritty, foot, xterm)");
        var start = new ProcessStartInfo(terminal.Program) { UseShellExecute = false };
        foreach (var argument in terminal.Before)
            start.ArgumentList.Add(argument);
        start.ArgumentList.Add("/bin/sh");
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add(Script);
        // An argument, never part of the script: processes choose their names.
        start.ArgumentList.Add("charon-mitm");
        start.ArgumentList.Add(TargetName(processName));
        start.ArgumentList.Add(Workbench ?? "");
        return Process.Start(start) ?? throw new InvalidOperationException("Could not start the terminal");
    }

    /// <summary>The kernel keeps 15 characters of a process name; mitmproxy compares those.</summary>
    public static string TargetName(string processName) =>
        processName.Length > 15 ? processName[..15] : processName;

    /// <summary>
    /// Takes the process name as <c>$1</c> and the workbench addon, if any, as
    /// <c>$2</c>. Asks for the password once (sudo
    /// remembers it, so mitmproxy does not ask again), starts mitmweb, trusts
    /// its CA once it exists, then waits.
    /// </summary>
    public const string Script = $$"""
            ca="{{CaCertificate}}"
            echo "Charon: mitmproxy intercepts the connections of '$1'."
            echo "New connections are intercepted; open ones stay direct."
            echo "The password lets mitmproxy redirect traffic and Charon trust its certificate."
            sudo -v || { echo "No password, no interception."; read -r _; exit 1; }
            if [ -n "$2" ]; then
                echo "Workbench on: raw messages to ~/.cache/charon/streams, rules from ~/.config/charon/workbench.json"
                mitmweb --mode "local:$1" -s "$2" &
            else
                mitmweb --mode "local:$1" &
            fi
            proxy=$!
            while [ ! -f "$ca" ]; do
                if ! kill -0 "$proxy" 2>/dev/null; then
                    echo "mitmproxy did not start, see above. Press Enter to close."
                    read -r _
                    exit 1
                fi
                sleep 0.2
            done
            if ! trust list --filter=ca-anchors | grep -q "label: mitmproxy"; then
                echo "Trusting the mitmproxy certificate …"
                sudo trust anchor --store "$ca"
                echo "To remove it later: sudo trust anchor --remove $ca"
            fi
            echo "To stop: close this window or press Ctrl+C."
            wait "$proxy"
            echo "mitmproxy has stopped. Press Enter to close."
            read -r _
            """;

    private static string? FindProgram(string name) =>
        (System.Environment.GetEnvironmentVariable("PATH") ?? "/usr/bin")
        .Split(':', StringSplitOptions.RemoveEmptyEntries)
        .Select(directory => Path.Combine(directory, name))
        .FirstOrDefault(File.Exists);
}
