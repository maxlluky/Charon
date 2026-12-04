using Charon.Client.Streams;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

/// <summary>
/// Sends a message, edited or written by hand, into a live connection through
/// the mitmproxy workbench: as if the program or the server had sent it.
/// </summary>
public sealed partial class SendViewModel(
    Func<Conversation?> conversation,
    Func<LengthField?> framing,
    Action<string> report) : ObservableObject
{
    public static IReadOnlyList<string> Targets { get; } = ["to the server", "to the program"];

    [ObservableProperty] public partial string Hex { get; set; } = "";
    [ObservableProperty] public partial string Target { get; set; } = Targets[0];
    /// <summary>Set the length field to match the edited message.</summary>
    [ObservableProperty] public partial bool FixLength { get; set; } = true;
    [ObservableProperty] public partial int Repeat { get; set; } = 1;
    [ObservableProperty] public partial int IntervalMs { get; set; } = 100;

    /// <summary>Takes <paramref name="message"/> as the starting point.</summary>
    public void Load(StreamMessage message)
    {
        Hex = ProtocolAnalysis.Hex(message.Data);
        Target = message.FromClient ? Targets[0] : Targets[1];
    }

    [RelayCommand]
    private void Send()
    {
        if (conversation()?.Flow is not { } flow)
        {
            report("Sending needs a connection intercepted by mitmproxy right now: intercept the process under Processes, then pick its workbench recording.");
            return;
        }
        try
        {
            var data = Injector.ParseHex(Hex);
            if (FixLength && framing() is { } field)
                data = field.FixLength(data);
            Injector.Send(flow, Target == Targets[0], data, Repeat, TimeSpan.FromMilliseconds(IntervalMs));
            report(Repeat == 1
                ? $"Sent {data.Length} bytes {Target}. The answer shows up in the list."
                : $"Sent {Repeat}× {data.Length} bytes {Target}, every {IntervalMs} ms.");
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException)
        {
            report($"Not sent: {e.Message}");
        }
    }
}
