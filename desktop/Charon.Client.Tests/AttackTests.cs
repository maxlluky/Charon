using System.Text.Json;
using Charon.Client;

namespace Charon.Client.Tests;

public class AttackTests
{
    private static Alert Raised(string technique, uint pid = 1) => new()
    {
        Technique = technique, Pid = pid, Process = "nc", Evidence = $"evidence {pid}", Severity = Severity.High,
    };

    [Fact]
    public void Parses_alerts_from_the_service()
    {
        var alert = Assert.IsType<Alert>(Protocol.Parse(
            """{"t":"alert","id":3,"time":1,"pid":9,"process":"bash","exe":"/usr/bin/bash","technique":"T1059.004","name":"Unix Shell","tactic":"Execution","severity":"high","summary":"s","evidence":"e"}"""));
        Assert.Equal(Severity.High, alert.Severity);
        Assert.Equal("https://attack.mitre.org/techniques/T1059/004/", alert.Url);
    }

    [Fact]
    public void Keeps_alerts_newest_first_and_sums_them_per_process()
    {
        var state = new TrafficState();
        state.Apply(Raised("T1571") with { Severity = Severity.Medium });
        state.Apply(Raised("T1095"));
        state.Apply(Raised("T1082", pid: 2) with { Severity = Severity.Low });
        Assert.Equal(["T1082", "T1095", "T1571"], state.Alerts.Select(a => a.Technique));
        Assert.Equal((2, Severity.High), state.AlertsOf(1));
        Assert.Equal((0, Severity.Low), state.AlertsOf(3));
    }

    [Fact]
    public void Builds_a_navigator_layer_scored_by_count()
    {
        var layer = JsonDocument.Parse(AttackLayer.Build([Raised("T1571"), Raised("T1571", 2), Raised("T1567.004")], "Test")).RootElement;
        Assert.Equal("enterprise-attack", layer.GetProperty("domain").GetString());
        var techniques = layer.GetProperty("techniques").EnumerateArray()
            .ToDictionary(t => t.GetProperty("techniqueID").GetString()!);
        Assert.True(techniques["T1567"].GetProperty("showSubtechniques").GetBoolean());
        Assert.Equal(1, techniques["T1567.004"].GetProperty("score").GetInt32());
        Assert.Equal(2, techniques["T1571"].GetProperty("score").GetInt32());
        Assert.Contains("nc (2): evidence 2", techniques["T1571"].GetProperty("comment").GetString(), StringComparison.Ordinal);
        Assert.Equal(2, layer.GetProperty("gradient").GetProperty("maxValue").GetInt32());
    }
}
