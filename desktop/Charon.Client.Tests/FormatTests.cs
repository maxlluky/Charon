using Charon.Client;

namespace Charon.Client.Tests;

public class FormatTests
{
    [Theory]
    [InlineData(0, "0 B")]
    [InlineData(1023, "1023 B")]
    [InlineData(1536, "1.5 KB")]
    [InlineData(5 * 1024 * 1024, "5.0 MB")]
    public void Formats_sizes(long bytes, string expected) => Assert.Equal(expected, Format.Bytes(bytes));

    [Fact]
    public void Formats_rates()
    {
        Assert.Equal("–", Format.Rate(0));
        Assert.Equal("2.0 KB/s", Format.Rate(2048));
    }

    [Fact]
    public void Brackets_ipv6_endpoints()
    {
        Assert.Equal("[::1]:443", Format.Endpoint("::1", 443));
        Assert.Equal("10.0.0.1:53", Format.Endpoint("10.0.0.1", 53));
        Assert.Equal("::1", Format.Endpoint("::1", 0));
    }

    [Theory]
    [InlineData("2.1.329", "/home/ada/.local/share/tool/versions/2.1.329", "tool 2.1.329")]
    [InlineData("curl", "/usr/bin/curl", "curl")]
    [InlineData("1.0", null, "1.0")]
    [InlineData("1.0", "/opt/1.0", "opt 1.0")]
    public void Names_version_numbered_programs_after_their_directory(string name, string? exe, string expected) =>
        Assert.Equal(expected, Format.ProcessName(name, exe));

    [Fact]
    public void Shortens_the_home_directory()
    {
        Assert.Equal("~/.local/bin/x", Format.Program("/home/ada/.local/bin/x", "/home/ada"));
        Assert.Equal("/home/adam/x", Format.Program("/home/adam/x", "/home/ada"));
        Assert.Equal("program unknown", Format.Program(null, "/home/ada"));
    }

    [Fact]
    public void Indents_complete_json_and_keeps_the_rest()
    {
        Assert.Equal("{\n  \"a\": [\n    1\n  ],\n  \"é\": \"ñ\"\n}", Format.Body("{\"a\":[1],\"é\":\"ñ\"}"u8.ToArray()));
        Assert.Equal("{\"a\":[1", Format.Body("{\"a\":[1"u8.ToArray()));
    }

    [Fact]
    public void Shows_text_as_text_and_cleans_control_characters() =>
        Assert.Equal("GET / HTTP/1.1\n\nx·y", Format.Payload("GET / HTTP/1.1\r\n\r\nx\u0001y"u8.ToArray()));

    [Fact]
    public void Shows_binary_as_a_bounded_hex_dump()
    {
        var lines = Format.Payload([.. Enumerable.Repeat((byte)0xab, 100)]).Split('\n');
        Assert.Equal(5, lines.Length);
        Assert.StartsWith("ab ab", lines[0].TrimStart());
        Assert.Contains("36 more bytes", lines[4]);
    }

    [Fact]
    public void Cuts_long_text()
    {
        var text = string.Join('\n', Enumerable.Range(0, 10));
        Assert.EndsWith("… truncated", Format.Payload(System.Text.Encoding.UTF8.GetBytes(text), maxLines: 3));
    }
}
