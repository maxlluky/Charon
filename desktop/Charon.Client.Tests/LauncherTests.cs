using Charon.Client;

namespace Charon.Client.Tests;

public class LauncherTests
{
    private static readonly DateTime Now = new(2026, 12, 1, 18, 30, 5, DateTimeKind.Local);

    [Fact]
    public void Preloads_the_key_log_library_into_host_programs()
    {
        var plan = Launcher.Plan("  /usr/bin/curl https://example.org ", "/k", "/lib/kl.so", Now);
        Assert.Equal("curl", plan.Name);
        Assert.Equal("/k/curl-20261201-183005.log", plan.KeyLog);
        Assert.Equal(plan.KeyLog, plan.Environment["SSLKEYLOGFILE"]);
        Assert.StartsWith("/lib/kl.so", plan.Environment["LD_PRELOAD"], StringComparison.Ordinal);
        Assert.Equal("read -r _ || exit 1\nexec /usr/bin/curl https://example.org </dev/null", plan.Script);
    }

    [Fact]
    public void Passes_the_key_log_into_a_flatpak_sandbox()
    {
        var plan = Launcher.Plan("flatpak run --branch=stable com.brave.Browser --incognito", "/k", "/lib/kl.so", Now);
        Assert.Equal("com.brave.Browser", plan.Name);
        Assert.False(plan.Environment.ContainsKey("LD_PRELOAD"));
        Assert.Contains(
            "exec flatpak run --env=SSLKEYLOGFILE='/k/com.brave.Browser-20261201-183005.log' --filesystem='/k' --branch=stable com.brave.Browser --incognito",
            plan.Script, StringComparison.Ordinal);
    }

    [Fact]
    public void Works_without_the_library() =>
        Assert.False(Launcher.Plan("python3 x.py", "/k", null, Now).Environment.ContainsKey("LD_PRELOAD"));
}
