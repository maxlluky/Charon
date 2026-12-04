using System.Globalization;

namespace Charon.Client.Streams;

/// <summary>
/// The skeleton of a Wireshark dissector in Lua for an unknown protocol, from
/// what the workbench found: the length field that frames messages, and the
/// byte after it that tells their type. The analyst names and adds the other
/// fields as they understand them.
/// </summary>
public static class DissectorTemplate
{
    /// <param name="typeOffset">Position of the type byte after the length field.</param>
    public static string Build(string name, string transport, int port, int typeOffset, LengthField? length)
    {
        var id = new string([.. name.ToLowerInvariant().Where(char.IsAsciiLetterOrDigit)]);
        id = id.Length == 0 || char.IsAsciiDigit(id[0]) ? "p" + id : id;
        var c = CultureInfo.InvariantCulture;
        var lines = new List<string>
        {
            $"-- Wireshark dissector for {name}, skeleton by Charon.",
            "-- Put it in ~/.local/lib/wireshark/plugins/ and restart Wireshark",
            "-- (or Analyze → Reload Lua Plugins). Add fields as you understand them.",
            "",
            $"local proto = Proto(\"{id}\", \"{name}\")",
            $"local f_length = ProtoField.uint32(\"{id}.length\", \"Length\", base.DEC)",
            $"local f_type = ProtoField.uint8(\"{id}.type\", \"Type\", base.HEX)",
            $"local f_payload = ProtoField.bytes(\"{id}.payload\", \"Payload\")",
            "proto.fields = { f_length, f_type, f_payload }",
            "",
        };

        // Reads the length field at `offset`: its value and size, or nil if incomplete.
        lines.Add("local function read_length(buffer, offset)");
        if (length is null)
        {
            lines.Add("  return nil, 0");
        }
        else if (length.Encoding == LengthEncoding.VarInt)
        {
            lines.Add("  local value, factor = 0, 1");
            lines.Add("  for i = 0, 4 do");
            lines.Add("    if offset + i >= buffer:len() then return nil, 0 end");
            lines.Add("    local b = buffer(offset + i, 1):uint()");
            lines.Add("    value = value + (b % 128) * factor");
            lines.Add("    if b < 128 then return value, i + 1 end");
            lines.Add("    factor = factor * 128");
            lines.Add("  end");
            lines.Add("  return nil, 5");
        }
        else
        {
            var size = length.FixedSize;
            var read = length.Encoding is LengthEncoding.U16Le or LengthEncoding.U32Le ? "le_uint" : "uint";
            lines.Add(string.Create(c, $"  if offset + {size} > buffer:len() then return nil, 0 end"));
            lines.Add(string.Create(c, $"  return buffer(offset, {size}):{read}(), {size}"));
        }
        lines.Add("end");
        lines.Add("");

        var lengthOffset = length?.Offset ?? 0;
        lines.Add("local function dissect_one(buffer, pinfo, tree)");
        lines.Add($"  pinfo.cols.protocol = \"{id.ToUpperInvariant()}\"");
        lines.Add($"  local subtree = tree:add(proto, buffer(), \"{name}\")");
        if (length is null)
        {
            lines.Add("  local header = 0");
        }
        else
        {
            lines.Add(string.Create(c, $"  local value, size = read_length(buffer, {lengthOffset})"));
            lines.Add("  if not value then return 0 end");
            lines.Add(string.Create(c, $"  subtree:add(f_length, buffer({lengthOffset}, size), value)"));
            lines.Add(string.Create(c, $"  local header = {lengthOffset} + size"));
        }
        lines.Add(string.Create(c, $"  if buffer:len() > header + {typeOffset} then subtree:add(f_type, buffer(header + {typeOffset}, 1)) end"));
        lines.Add("  if buffer:len() > header then subtree:add(f_payload, buffer(header)) end");
        lines.Add("  return buffer:len()");
        lines.Add("end");
        lines.Add("");

        if (length is not null && transport == "tcp")
        {
            // TCP is a stream: let Wireshark cut it into messages by the length field.
            lines.Add("local function message_length(buffer, pinfo, offset)");
            lines.Add(string.Create(c, $"  local value, size = read_length(buffer, offset + {lengthOffset})"));
            // 0 asks for more data; the length field may be cut by a segment boundary.
            lines.Add("  if not value then return 0 end");
            lines.Add(string.Create(c, $"  return {lengthOffset} + size + value + ({length.Extra})"));
            lines.Add("end");
            lines.Add("");
            lines.Add("function proto.dissector(buffer, pinfo, tree)");
            lines.Add(string.Create(c, $"  dissect_tcp_pdus(buffer, tree, {lengthOffset + 1}, message_length, dissect_one)"));
            lines.Add("end");
        }
        else
        {
            lines.Add("function proto.dissector(buffer, pinfo, tree)");
            lines.Add("  return dissect_one(buffer, pinfo, tree)");
            lines.Add("end");
        }
        lines.Add("");
        lines.Add(string.Create(c, $"DissectorTable.get(\"{transport}.port\"):add({port}, proto)"));
        return string.Join('\n', lines) + "\n";
    }
}
