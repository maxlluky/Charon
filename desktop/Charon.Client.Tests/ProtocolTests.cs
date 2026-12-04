using Charon.Client;

namespace Charon.Client.Tests;

public class ProtocolTests
{
    // Lines as the Rust service sends them (shortened).
    private const string SnapshotLine =
        """{"t":"snapshot","procs":[{"pid":1244,"name":"app","exe":"/usr/bin/app","tx":1536,"rx":40960,"tx_rate":512.0,"rx_rate":0.0,"dropped":0,"open_conns":2,"blocked":false,"capturing":true}],"conns":[{"pid":1244,"proto":6,"addr":"192.0.2.10","port":443,"host":"example.org","country":"US","place":"Springfield, United States","operator":"Example Networks (AS64500)","tx":0,"rx":52,"tx_rate":0.0,"rx_rate":0.0,"dropped":0,"closed":false}],"rules":["/usr/bin/curl"],"warnings":[],"tls_libs":4,"show_local":false,"captures":[{"pid":1244,"name":"app","path":"/var/lib/charon/captures/k.pcap","packets":3,"bytes":180,"active":true}],"status":null}""";

    private const string HttpLine =
        """{"t":"http","id":2853578,"pid":2784739,"comm":"worker","time":1795823638,"version":"HTTP/1.1","method":"POST","host":"localhost:46163","path":"/api/tasks","headers":[["host","localhost:46163"],["content-type","application/json"]],"body":"7b7d","body_size":2,"status":429,"response_headers":[["retry-after","10"]],"response_size":80,"findings":[{"kind":"machine_id","place":"Body","excerpt":"0123"},{"kind":"cookie","place":"Header cookie","excerpt":"sid=1"}],"incomplete":false}""";

    [Fact]
    public void Parses_a_snapshot()
    {
        var snapshot = Assert.IsType<Snapshot>(Protocol.Parse(SnapshotLine));
        var proc = Assert.Single(snapshot.Procs);
        Assert.Equal((1244u, "app", 512.0, 2, true), (proc.Pid, proc.Name, proc.TxRate, proc.OpenConns, proc.Capturing));
        var conn = Assert.Single(snapshot.Conns);
        Assert.Equal(("example.org", "US", "Example Networks (AS64500)"), (conn.Host, conn.Country, conn.Operator));
        Assert.Equal(["/usr/bin/curl"], snapshot.Rules);
        Assert.Equal(4, snapshot.TlsLibs);
        Assert.True(Assert.Single(snapshot.Captures).Active);
        Assert.Null(snapshot.Status);
    }

    [Fact]
    public void Parses_a_request_with_headers_body_and_findings()
    {
        var request = Assert.IsType<HttpRequest>(Protocol.Parse(HttpLine));
        Assert.Equal((2853578ul, "POST", 429), (request.Id, request.Method, request.Status));
        Assert.Equal(new Header("content-type", "application/json"), request.Headers[1]);
        Assert.Equal("{}"u8.ToArray(), request.Body);
        Assert.Equal([FindingKind.MachineId, FindingKind.Cookie], request.Findings.Select(f => f.Kind));
        Assert.True(request.Identifies);
    }

    [Fact]
    public void Parses_plaintext()
    {
        var record = Assert.IsType<TlsRecord>(Protocol.Parse(
            """{"t":"tls","pid":7,"comm":"curl","outgoing":true,"total":3,"time":0,"data":"007fff"}"""));
        Assert.Equal(new byte[] { 0x00, 0x7f, 0xff }, record.Data);
    }

    [Theory]
    [InlineData("""{"t":"something_new","x":1}""")]
    [InlineData("not json")]
    [InlineData("")]
    public void Skips_what_it_does_not_understand(string line) => Assert.Null(Protocol.Parse(line));

    [Fact]
    public void Serializes_commands_as_the_service_expects()
    {
        Assert.Equal("""{"cmd":"toggle_block","exe":"/usr/bin/curl"}""", Protocol.Serialize(new ToggleBlock("/usr/bin/curl")));
        Assert.Equal("""{"cmd":"toggle_capture","pid":42}""", Protocol.Serialize(new ToggleCapture(42)));
        Assert.Equal("""{"cmd":"toggle_capture","pid":7,"name":"curl","key_log":"/k.log"}""",
            Protocol.Serialize(new ToggleCapture(7, "curl", "/k.log")));
        Assert.Equal("""{"cmd":"show_local","on":true}""", Protocol.Serialize(new ShowLocal(true)));
    }
}
