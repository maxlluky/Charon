using System.Diagnostics;
using Charon.Client;

namespace Charon.Client.Tests;

public sealed class InterceptorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("charon-mitm-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Shortens_names_as_the_kernel_does() =>
        Assert.Equal("ThisIsALongName", Interceptor.TargetName("ThisIsALongNameIndeed"));

    [Fact]
    public void Starts_mitmweb_trusts_its_ca_and_never_runs_the_process_name()
    {
        // Stand-ins for sudo, mitmweb and trust that record how they were called.
        var bin = Directory.CreateDirectory(Path.Combine(_dir, "bin")).FullName;
        Fake(bin, "sudo", """[ "$1" = -v ] && exit 0; echo "sudo $*" >> "$HOME/calls"; "$@" """);
        Fake(bin, "mitmweb", """echo "mitmweb $*" >> "$HOME/calls"; mkdir -p "$HOME/.mitmproxy"; touch "$HOME/.mitmproxy/mitmproxy-ca-cert.pem"; sleep 0.3""");
        Fake(bin, "trust", """[ "$1" = list ] || echo "trust $1 $2" >> "$HOME/calls" """);

        var name = "$(touch PWNED)";
        var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = _dir, RedirectStandardInput = true, RedirectStandardOutput = true };
        foreach (var argument in new[] { "-c", Interceptor.Script, "charon-mitm", name, "/opt/werk bank.py" })
            start.ArgumentList.Add(argument);
        start.Environment["HOME"] = _dir;
        start.Environment["PATH"] = $"{bin}:/usr/bin:/bin";
        using var shell = Process.Start(start)!;
        shell.StandardInput.Close();
        Assert.True(shell.WaitForExit(10_000));

        var calls = File.ReadAllLines(Path.Combine(_dir, "calls"));
        Assert.Equal("mitmweb --mode local:$(touch PWNED) -s /opt/werk bank.py", calls[0]);
        Assert.StartsWith("sudo trust anchor --store", calls[1], StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(_dir, "PWNED")));
    }

    private static void Fake(string bin, string name, string body)
    {
        var path = Path.Combine(bin, name);
        File.WriteAllText(path, "#!/bin/sh\n" + body + "\n");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }
}
