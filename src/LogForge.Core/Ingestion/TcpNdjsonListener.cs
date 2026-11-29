using System.Net;
using System.Net.Sockets;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Concurrent TCP listener accepting NDJSON lines and Apache Chainsaw log4j:event XML frames.
/// </summary>
public sealed class TcpNdjsonListener : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly IPAddress _bindAddress;
    private readonly int _requestedPort;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    public TcpNdjsonListener(LogEventStore store, int port = 4560, IPAddress? bindAddress = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _requestedPort = port;
        _bindAddress = bindAddress ?? IPAddress.Loopback;
    }

    public int BoundPort { get; private set; }
    public bool IsRunning => _listener is not null;

    public void Start()
    {
        if (_listener is not null) return;
        _listener = new TcpListener(_bindAddress, _requestedPort);
        _listener.Start();
        BoundPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _cts = new CancellationTokenSource();
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        if (_listener is null) return;
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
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
                await Task.Delay(50, ct).ConfigureAwait(false);
                continue;
            }

            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                await using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 16384, leaveOpen: true);
                var xmlBuffer = new StringBuilder();
                bool insideXmlEvent = false;

                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                    if (line is null)
                        break;

                    var trimmed = line.Trim();
                    if (trimmed.Length == 0)
                        continue;

                    if (insideXmlEvent || trimmed.StartsWith("<log4j:event", StringComparison.OrdinalIgnoreCase))
                    {
                        xmlBuffer.AppendLine(line);
                        insideXmlEvent = true;
                        if (trimmed.Contains("</log4j:event>", StringComparison.OrdinalIgnoreCase))
                        {
                            var xml = xmlBuffer.ToString();
                            xmlBuffer.Clear();
                            insideXmlEvent = false;
                            if (LogEventSerializer.TryParsePayload(xml, out var xmlEvents))
                                _store.AppendRange(xmlEvents);
                        }
                        continue;
                    }

                    if (LogEventSerializer.TryParsePayload(trimmed, out var events))
                    {
                        _store.AppendRange(events);
                    }
                }

                if (xmlBuffer.Length > 0 && LogEventSerializer.TryParsePayload(xmlBuffer.ToString(), out var trailing))
                {
                    _store.AppendRange(trailing);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        try { _listener?.Stop(); } catch { }

        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.ConfigureAwait(false); } catch { }
        }

        _cts?.Dispose();
        _cts = null;
        _listener = null;
    }
}
