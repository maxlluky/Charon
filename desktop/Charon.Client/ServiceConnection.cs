using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace Charon.Client;

/// <summary>Why no connection to the service could be made, worded for the user.</summary>
public sealed class ConnectException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// A line-based connection to the Charon service: either the system daemon's
/// Unix socket, or a service started for this session only.
/// </summary>
/// <remarks>
/// Messages are read on a background thread and queued; the owner takes them
/// with <see cref="TryRead"/> on its own thread, so no locking is needed there.
/// </remarks>
public sealed class ServiceConnection : IDisposable
{
    private readonly ConcurrentQueue<ServiceEvent> _incoming = new();
    private readonly StreamWriter _writer;
    private readonly IDisposable _owner;
    private volatile string? _closedReason;

    private ServiceConnection(Stream input, Stream output, IDisposable owner, Func<string> closedReason)
    {
        _writer = new StreamWriter(output, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
        _owner = owner;
        var reader = new Thread(() => Read(input, closedReason)) { IsBackground = true, Name = "charon-reader" };
        reader.Start();
    }

    /// <summary>Set once the service closed the connection.</summary>
    public string? ClosedReason => _closedReason;

    /// <summary>Connects to the daemon. <c>CHARON_SOCKET</c> overrides the socket path.</summary>
    public static ServiceConnection ConnectToDaemon()
    {
        var path = Environment.GetEnvironmentVariable("CHARON_SOCKET") ?? Protocol.SocketPath;
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Connect(new UnixDomainSocketEndPoint(path));
        }
        catch (SocketException e)
        {
            socket.Dispose();
            throw new ConnectException(e.SocketErrorCode == SocketError.AccessDenied
                ? $"No access to the Charon service ({path}).\n" +
                  "Your user must be in the group the service allows (default: wheel)."
                : "The Charon service is not running.\n" +
                  "To install it: sudo ./install.sh in the project folder.\n" +
                  "Or start Charon for this session only.", e);
        }
        var stream = new NetworkStream(socket, ownsSocket: true);
        return new ServiceConnection(stream, stream, stream, () => "The connection to the service was lost.");
    }

    /// <summary>
    /// Starts <c>charon serve</c> with administrator rights for this session; it
    /// ends with this connection. <c>CHARON_BIN</c> overrides the program path.
    /// </summary>
    public static ServiceConnection StartOwnService()
    {
        var service = FindService()
            ?? throw new ConnectException("The charon program was not found. Run sudo ./install.sh first.");
        var start = new ProcessStartInfo("pkexec")
        {
            ArgumentList = { service, "serve" },
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        Process child;
        try
        {
            child = Process.Start(start) ?? throw new InvalidOperationException("pkexec");
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            throw new ConnectException($"Could not start the service: {e.Message}", e);
        }
        // Read stderr now, so a full pipe cannot stall the service.
        var errors = child.StandardError.ReadToEndAsync();
        return new ServiceConnection(
            child.StandardOutput.BaseStream,
            child.StandardInput.BaseStream,
            new ChildProcess(child),
            () => ExitReason(child, errors));
    }

    /// <summary>Takes the next message, if one has arrived.</summary>
    public bool TryRead(out ServiceEvent? message) => _incoming.TryDequeue(out message);

    /// <summary>Sends a command. Returns <c>false</c> if the service is gone.</summary>
    public bool Send(ServiceCommand command)
    {
        try
        {
            _writer.WriteLine(Protocol.Serialize(command));
            return true;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        _writer.Dispose();
        _owner.Dispose();
    }

    private void Read(Stream input, Func<string> closedReason)
    {
        try
        {
            using var reader = new StreamReader(input, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                if (Protocol.Parse(line) is { } message)
                    _incoming.Enqueue(message);
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // Closed by us or the other side.
        }
        _closedReason = closedReason();
    }

    private static string? FindService()
    {
        string[] candidates =
        [
            Environment.GetEnvironmentVariable("CHARON_BIN") ?? "",
            Path.Combine(AppContext.BaseDirectory, "charon"),
            "/usr/local/bin/charon",
            "/usr/bin/charon",
        ];
        return candidates.FirstOrDefault(File.Exists);
    }

    private static string ExitReason(Process child, Task<string> errors)
    {
        child.WaitForExit(2000);
        var stderr = errors.Wait(500) ? errors.Result.Trim() : "";
        if (!child.HasExited)
            return "The connection to the service was lost.";
        // pkexec: 126 = authentication refused or cancelled.
        return child.ExitCode == 126
            ? "Authentication was cancelled."
            : $"The service stopped (code {child.ExitCode}).\n{stderr}".Trim();
    }

    /// <summary>Ends the session's own service together with the connection.</summary>
    private sealed class ChildProcess(Process process) : IDisposable
    {
        public void Dispose()
        {
            // Closing its stdin makes `charon serve` exit by itself.
            if (!process.WaitForExit(2000))
                process.Kill();
            process.Dispose();
        }
    }
}
