using System.Collections.ObjectModel;
using System.Globalization;
using Charon.Client;
using Charon.Client.Streams;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Charon.Desktop.ViewModels;

public sealed record SourceItem(string Path, string Label)
{
    public override string ToString() => Label;
}

public sealed record ConversationItem(Conversation Conversation, string Title, string Details);

public sealed record MessageItem(StreamMessage Message, string Time, string Direction, string Length, string Preview, string Text, string Note)
{
    public bool FromClient => Message.FromClient;
}

/// <summary>A message group and what each of its first bytes does.</summary>
public sealed record GroupItem(string Title, string Layout);

public sealed record InspectorRow(string Type, string Value);

/// <summary>
/// Protocol reverse engineering: messages of a capture or of a workbench
/// recording, cut at the protocol's length field, first guesses about their
/// structure, and from there rules, injected messages and a Wireshark dissector.
/// </summary>
public sealed partial class WorkbenchViewModel : ObservableObject
{
    private const string Captures = "/var/lib/charon/captures";
    /// <summary>How often a live recording is read again.</summary>
    private static readonly TimeSpan ReloadInterval = TimeSpan.FromSeconds(1);

    private Analysis? _analysis;
    private LengthField? _framing;
    private DateTime _loadedWrite;
    private bool _refreshing;
    // Numbers loads, so that only the latest one shows its result.
    private int _loads;
    private Task _loading = Task.CompletedTask;
    private DateTime _nextCheck;

    public WorkbenchViewModel()
    {
        Send = new SendViewModel(() => SelectedConversation?.Conversation, () => _framing, text => Message = text);
        Probe = new ProbeViewModel(ProbeContext, text => Message = text);
    }

    public SendViewModel Send { get; }
    public ProbeViewModel Probe { get; }
    public ObservableCollection<SourceItem> Sources { get; } = [];
    public ObservableCollection<ConversationItem> Conversations { get; } = [];
    public ObservableCollection<MessageItem> Messages { get; } = [];
    public ObservableCollection<GroupItem> Groups { get; } = [];
    public ObservableCollection<string> Strings { get; } = [];
    public ObservableCollection<InspectorRow> Inspector { get; } = [];
    public static IReadOnlyList<string> RuleActions { get; } = ["Drop", "Replace"];

    [ObservableProperty] public partial SourceItem? SelectedSource { get; set; }
    [ObservableProperty] public partial ConversationItem? SelectedConversation { get; set; }
    [ObservableProperty] public partial MessageItem? SelectedMessage { get; set; }
    /// <summary>Position of the type byte after the length field; negative before it.</summary>
    [ObservableProperty] public partial int TypeOffset { get; set; }
    /// <summary>Cut the stream at the length field instead of showing chunks as they came.</summary>
    [ObservableProperty] public partial bool Split { get; set; } = true;
    [ObservableProperty] public partial int InspectOffset { get; set; }
    [ObservableProperty] public partial string Verdict { get; private set; } = "";
    [ObservableProperty] public partial string FramingText { get; private set; } = "";
    [ObservableProperty] public partial string HexDump { get; private set; } = "";
    [ObservableProperty] public partial string SentDump { get; private set; } = "";
    [ObservableProperty] public partial string Message { get; private set; } = "";

    [ObservableProperty] public partial string RuleName { get; set; } = "";
    [ObservableProperty] public partial string RuleMatch { get; set; } = "";
    [ObservableProperty] public partial string RuleAction { get; set; } = "Drop";
    [ObservableProperty] public partial string RuleReplace { get; set; } = "";

    public bool IsReplace => RuleAction == "Replace";

    /// <summary>Lists the sources again and reads the shown one again if it changed.</summary>
    [RelayCommand]
    private void Refresh()
    {
        RefreshSources();
        if (SelectedSource is { } source)
            ReloadIfChanged(source);
    }

    /// <summary>Lists captures and workbench recordings, newest first.</summary>
    public void RefreshSources()
    {
        var streams = Path.Combine(CacheHome(), "charon", "streams");
        var found = Files(Captures, "*.pcapng", "Capture").Concat(Files(streams, "*.jsonl", "Workbench"))
            .OrderByDescending(f => f.Time).Select(f => f.Item).ToList();
        // Replacing items would clear the selection; keep it by path.
        var selected = SelectedSource;
        _refreshing = true;
        try
        {
            RowSync.ByPosition(Sources, found);
            // A file opened from elsewhere is not in the list; it stays selected while it exists.
            if (selected is not null)
                SelectedSource = Sources.FirstOrDefault(s => s.Path == selected.Path) ?? (File.Exists(selected.Path) ? selected : null);
        }
        finally
        {
            _refreshing = false;
        }
        if (SelectedSource is null && selected is not null)
            Conversations.Clear(); // the file is gone
        if (found.Count == 0)
            Message = "No source yet: capture under Captures, or intercept a process with mitmproxy.";
    }

    /// <summary>Opens <paramref name="path"/>, e.g. a capture that just ended.</summary>
    public void Open(string path)
    {
        RefreshSources();
        var source = Sources.FirstOrDefault(s => s.Path == path) ?? new SourceItem(path, System.IO.Path.GetFileName(path));
        if (SelectedSource?.Path == path)
            ReloadIfChanged(source); // already shown: only if it changed, e.g. a capture that has ended since
        else
            SelectedSource = source;
    }

    /// <summary>Reads a live workbench recording again when it grew, so new and injected messages show.</summary>
    public void Tick()
    {
        if (SelectedSource is not { } source || DateTime.UtcNow < _nextCheck || !source.Path.EndsWith(".jsonl", StringComparison.Ordinal))
            return;
        _nextCheck = DateTime.UtcNow + ReloadInterval;
        // Never on top of a load still running: a file that grows faster than
        // it is read would otherwise keep any load from showing.
        if (_loading.IsCompleted)
            ReloadIfChanged(source);
    }

    /// <summary>Reads <paramref name="source"/> again if its file changed since it was read.</summary>
    private void ReloadIfChanged(SourceItem source)
    {
        if (File.GetLastWriteTimeUtc(source.Path) != _loadedWrite)
            _loading = Load(source, keepSelection: true);
    }

    partial void OnSelectedSourceChanged(SourceItem? value)
    {
        // A refreshed list re-selects the same file under a new label; RefreshSources decides.
        if (_refreshing)
            return;
        Conversations.Clear();
        _loadedWrite = default;
        if (value is not null)
            _loading = Load(value, keepSelection: false);
    }

    /// <summary>
    /// Reads <paramref name="source"/>. Loads may overlap; only the latest
    /// shows its result, and only a successful read counts as read.
    /// </summary>
    private async Task Load(SourceItem source, bool keepSelection)
    {
        var keep = (SelectedConversation?.Conversation.Id, SelectedMessage?.Message.Index);
        var load = ++_loads;
        try
        {
            var written = File.GetLastWriteTimeUtc(source.Path);
            var conversations = await Task.Run(() => StreamFile.Read(source.Path));
            if (load != _loads || SelectedSource?.Path != source.Path)
                return; // a newer load, or another source, came meanwhile
            _loadedWrite = written;
            Conversations.Clear();
            foreach (var c in conversations.Where(c => c.Messages.Count > 0).OrderByDescending(c => c.Messages.Sum(m => m.Data.Length)))
                Conversations.Add(Describe(c));
            if (!keepSelection)
                Message = Conversations.Count == 0 ? "No payload in this source." : "";
            SelectedConversation = (keepSelection ? Conversations.FirstOrDefault(c => c.Conversation.Id == keep.Item1) : null)
                                   ?? Conversations.FirstOrDefault();
            if (keepSelection && keep.Item2 is { } index)
                SelectedMessage = Messages.FirstOrDefault(m => m.Message.Index == index) ?? SelectedMessage;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (load == _loads)
                Message = $"Cannot read: {e.Message}"; // a newer load has its own outcome
        }
    }

    partial void OnSelectedConversationChanged(ConversationItem? value) => ShowMessages();

    partial void OnSplitChanged(bool value) => ShowMessages();

    partial void OnTypeOffsetChanged(int value) => Analyze();

    partial void OnInspectOffsetChanged(int value)
    {
        Inspect();
        Probe.Offset = value;
    }

    private ProbeContext? ProbeContext() =>
        SelectedSource is { } source && source.Path.EndsWith(".jsonl", StringComparison.Ordinal)
        && SelectedConversation?.Conversation is { } conversation && SelectedMessage?.Message is { } message
            ? new ProbeContext(source.Path, conversation, Split ? _framing : null,
                [.. Messages.Select(m => m.Message)], message,
                m => m.Body + TypeOffset >= 0 && m.Data.Length > m.Body + TypeOffset ? m.Data[m.Body + TypeOffset] : null)
            : null;

    private void ShowMessages()
    {
        Messages.Clear();
        _framing = null;
        if (SelectedConversation?.Conversation is { } conversation)
        {
            _framing = Framing.Detect(conversation.Messages);
            var messages = Split && _framing is { } field ? Framing.Split(conversation.Messages, field) : conversation.Messages;
            FramingText = _framing is null
                ? "No length field found: chunks as they arrived."
                : $"Framing: {_framing}.";
            var start = messages.Count > 0 ? messages[0].Time : default;
            foreach (var m in messages.Take(5000))
                Messages.Add(Item(m, start));
        }
        else
        {
            FramingText = "";
        }
        Analyze();
        SelectedMessage = Messages.FirstOrDefault();
    }

    partial void OnSelectedMessageChanged(MessageItem? value)
    {
        HexDump = value is null ? "" : Format.HexDump(value.Message.Data);
        SentDump = value?.Message.Sent is { } sent ? Format.HexDump(sent) : "";
        Inspect();
        if (value is null)
            return;
        var data = value.Message.Data;
        // A rule that matches messages starting like this one, and the message ready to send again.
        RuleMatch = ProtocolAnalysis.Hex(data.AsSpan(0, Math.Min(8, data.Length)));
        RuleReplace = RuleMatch;
        RuleName = $"{(value.FromClient ? "Client" : "Server")} {RuleMatch[..Math.Min(5, RuleMatch.Length)]}";
        Send.Load(value.Message);
        Probe.ShowCurrent();
    }

    partial void OnRuleActionChanged(string value) => OnPropertyChanged(nameof(IsReplace));

    [RelayCommand]
    private void SaveRule()
    {
        var direction = SelectedMessage?.FromClient switch { true => "client", false => "server", null => "both" };
        try
        {
            var replace = IsReplace;
            WorkbenchRules.Add(WorkbenchRules.DefaultPath,
                new WorkbenchRule(RuleName, direction, RuleMatch, replace ? "replace" : "drop", replace ? RuleReplace : null));
            Message = $"Rule saved to {WorkbenchRules.DefaultPath}. The workbench in mitmproxy applies it from the next message.";
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            Message = $"Rule not saved: {e.Message}";
        }
    }

    /// <summary>Writes a Lua dissector skeleton where Wireshark loads plugins.</summary>
    [RelayCommand]
    private void ExportDissector()
    {
        if (SelectedConversation?.Conversation is not { } conversation)
            return;
        var port = int.TryParse(conversation.Server.Split(':')[^1].TrimEnd(')'), CultureInfo.InvariantCulture, out var p) ? p : 0;
        var plugins = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".local", "lib", "wireshark", "plugins");
        var path = Path.Combine(plugins, $"charon-port{port}.lua");
        try
        {
            Directory.CreateDirectory(plugins);
            File.WriteAllText(path, DissectorTemplate.Build($"Protocol port {port}", conversation.Protocol == "udp" ? "udp" : "tcp", port, TypeOffset, _framing));
            Message = $"Dissector skeleton: {path}. In Wireshark, Analyze → Reload Lua Plugins, then add fields.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = $"Could not save: {e.Message}";
        }
    }

    private void Analyze()
    {
        Groups.Clear();
        Strings.Clear();
        var messages = Messages.Select(m => m.Message).ToList();
        if (messages.Count == 0)
        {
            Verdict = "";
            _analysis = null;
            return;
        }
        _analysis = ProtocolAnalysis.Analyze(messages, TypeOffset, Split ? _framing : null);
        Verdict = string.Create(CultureInfo.InvariantCulture, $"Entropy {_analysis.Entropy:0.00} bits per byte. {_analysis.Verdict}");
        foreach (var group in _analysis.Groups.Take(40))
        {
            Groups.Add(new GroupItem(
                $"{(group.FromClient ? "Client → Server" : "Server → Client")} · type 0x{group.Type:x2} · {group.Count}× · " +
                $"{group.MinLength}–{group.MaxLength} Bytes",
                group.Count < 2 ? "" : string.Concat(group.Roles.Select(role => role switch
                {
                    ByteRole.Constant => "C ",
                    ByteRole.Counter => "+ ",
                    _ => "· ",
                }))));
        }
        foreach (var text in _analysis.Strings)
            Strings.Add(text.Length > 60 ? text[..60] + " …" : text);
    }

    private void Inspect()
    {
        Inspector.Clear();
        if (SelectedMessage?.Message.Data is { } data)
        {
            foreach (var (type, value) in DataInspector.Read(data, InspectOffset))
                Inspector.Add(new InspectorRow(type, value));
        }
    }

    private static MessageItem Item(StreamMessage m, DateTimeOffset start) => new(
        m,
        (m.Time - start).TotalSeconds.ToString("0.000", CultureInfo.InvariantCulture),
        m.FromClient ? "→" : "←",
        m.Data.Length.ToString(CultureInfo.InvariantCulture),
        ProtocolAnalysis.Hex(m.Data, 16),
        new string([.. m.Data.Skip(m.Body).Take(32).Select(b => b is >= 0x20 and < 0x7f ? (char)b : '·')]),
        m.Injected ? "injected"
            : m.Rule is null ? ""
            : m.Sent is { Length: 0 } ? $"dropped ({m.Rule})" : $"changed ({m.Rule})");

    private static ConversationItem Describe(Conversation c)
    {
        var sent = c.Messages.Where(m => m.FromClient).Sum(m => m.Data.Length);
        var received = c.Messages.Where(m => !m.FromClient).Sum(m => m.Data.Length);
        var live = c.Flow is null ? "" : " · mitmproxy";
        return new ConversationItem(c,
            $"{c.Protocol.ToUpperInvariant()}  {c.Server}",
            $"from {c.Client} · {c.Messages.Count} packets · ↑ {Format.Bytes(sent)} ↓ {Format.Bytes(received)}{live}");
    }

    private static List<(DateTime Time, SourceItem Item)> Files(string directory, string pattern, string kind)
    {
        if (!Directory.Exists(directory))
            return [];
        try
        {
            return [.. new DirectoryInfo(directory).EnumerateFiles(pattern)
                .Select(f => (f.LastWriteTime, new SourceItem(f.FullName, $"{kind}: {f.Name} · {Format.Bytes(f.Length)}")))];
        }
        catch (UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static string CacheHome() =>
        System.Environment.GetEnvironmentVariable("XDG_CACHE_HOME") is { Length: > 0 } cache
            ? cache
            : Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".cache");
}
