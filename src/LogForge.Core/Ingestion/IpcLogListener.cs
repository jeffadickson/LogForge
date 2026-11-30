using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Zero-dependency local IPC log listener:
/// - Windows: Named Pipe server (`\\.\pipe\<name>`)
/// - Linux / macOS: Unix Domain Socket server (`/tmp/logforge.sock` or custom path)
/// Avoids firewall prompts and localhost port contention while keeping full NDJSON/CLEF/logfmt/Syslog support.
/// </summary>
public sealed class IpcLogListener : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly string _endpoint;
    private readonly int _maxLineBytes;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private Socket? _unixSocket;

    public IpcLogListener(
        LogEventStore store,
        string? endpoint = null,
        int maxLineBytes = TcpNdjsonListener.DefaultMaxLineBytes)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _maxLineBytes = Math.Max(256, maxLineBytes);
        _endpoint = NormalizeEndpoint(endpoint);
    }

    public string Endpoint => _endpoint;
    public bool IsRunning => _acceptLoop is not null;

    public static string NormalizeEndpoint(string? endpoint)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            var name = string.IsNullOrWhiteSpace(endpoint) ? "logforge" : endpoint.Trim();
            if (name.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase))
                name = name[9..];
            return name;
        }
        else
        {
            return string.IsNullOrWhiteSpace(endpoint)
                ? Path.Combine(Path.GetTempPath(), "logforge.sock")
                : endpoint.Trim();
        }
    }

    public string DisplayEndpoint => RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
        ? $@"\\.\pipe\{_endpoint}"
        : _endpoint;

    public void Start()
    {
        if (_acceptLoop is not null) return;
        _cts = new CancellationTokenSource();
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            _acceptLoop = Task.Run(() => WindowsPipeAcceptLoopAsync(_cts.Token));
        }
        else
        {
            if (File.Exists(_endpoint))
                try { File.Delete(_endpoint); } catch { }
            _unixSocket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            _unixSocket.Bind(new UnixDomainSocketEndPoint(_endpoint));
            _unixSocket.Listen(64);
            _acceptLoop = Task.Run(() => UnixSocketAcceptLoopAsync(_cts.Token));
        }
    }

    private async Task WindowsPipeAcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = new NamedPipeServerStream(
                    _endpoint,
                    PipeDirection.In,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                var connected = pipe;
                pipe = null;
                _ = Task.Run(() => ReadStreamAsync(connected, ct), ct);
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                break;
            }
            catch
            {
                pipe?.Dispose();
                if (ct.IsCancellationRequested) break;
                try { await Task.Delay(50, ct).ConfigureAwait(false); } catch { break; }
            }
        }
    }

    private async Task UnixSocketAcceptLoopAsync(CancellationToken ct)
    {
        if (_unixSocket is null) return;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await _unixSocket.AcceptAsync(ct).ConfigureAwait(false);
                _ = Task.Run(async () =>
                {
                    using (client)
                    await using (var ns = new NetworkStream(client, ownsSocket: false))
                    {
                        await ReadStreamAsync(ns, ct).ConfigureAwait(false);
                    }
                }, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested) break;
            }
        }
    }

    private async Task ReadStreamAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            await using (stream)
            {
                var reader = new TcpNdjsonListener.BoundedStreamLineReader(stream, _maxLineBytes);
                while (!ct.IsCancellationRequested)
                {
                    var (eof, oversized, line) = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                    if (eof && line is null && !oversized) break;
                    if (oversized)
                    {
                        _store.IncrementDroppedOversized();
                        if (eof) break;
                        continue;
                    }
                    if (!string.IsNullOrWhiteSpace(line) && LogEventSerializer.TryParsePayload(line, out var events))
                    {
                        _store.AppendRange(events);
                    }
                    if (eof) break;
                }
            }
        }
        catch { }
    }

    /// <summary>
    /// Helper for .NET clients/tests to send a newline-delimited payload over Named Pipe or Unix Domain Socket.
    /// </summary>
    public static async Task SendAsync(string endpoint, string payload, CancellationToken ct = default)
    {
        var norm = NormalizeEndpoint(endpoint);
        var bytes = Encoding.UTF8.GetBytes(payload.EndsWith('\n') ? payload : payload + "\n");
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            await using var pipe = new NamedPipeClientStream(".", norm, PipeDirection.Out, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(3000, ct).ConfigureAwait(false);
            await pipe.WriteAsync(bytes, ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
        }
        else
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await sock.ConnectAsync(new UnixDomainSocketEndPoint(norm), ct).ConfigureAwait(false);
            await sock.SendAsync(bytes, SocketFlags.None, ct).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _cts.Dispose();
            _cts = null;
        }
        try { _unixSocket?.Dispose(); } catch { }
        _unixSocket = null;
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && File.Exists(_endpoint))
        {
            try { File.Delete(_endpoint); } catch { }
        }
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.ConfigureAwait(false); } catch { }
            _acceptLoop = null;
        }
    }
}
