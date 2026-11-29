using System.Net;
using System.Net.Sockets;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// UDP listener receiving NDJSON or Apache Chainsaw XML datagrams.
/// </summary>
public sealed class UdpLogListener : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly IPAddress _bindAddress;
    private readonly int _requestedPort;
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _receiveLoop;

    public UdpLogListener(LogEventStore store, int port = 4561, IPAddress? bindAddress = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _requestedPort = port;
        _bindAddress = bindAddress ?? IPAddress.Loopback;
    }

    public int BoundPort { get; private set; }
    public bool IsRunning => _udp is not null;

    public void Start()
    {
        if (_udp is not null) return;
        _udp = new UdpClient(new IPEndPoint(_bindAddress, _requestedPort));
        BoundPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        _cts = new CancellationTokenSource();
        _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token));
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        if (_udp is null) return;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var datagram = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                var payload = Encoding.UTF8.GetString(datagram.Buffer);
                if (LogEventSerializer.TryParsePayload(payload, out var events))
                {
                    _store.AppendRange(events);
                }
                else if (!string.IsNullOrWhiteSpace(payload))
                {
                    _store.IncrementDroppedParseError();
                }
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
                await Task.Delay(25, ct).ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        try { _udp?.Close(); _udp?.Dispose(); } catch { }

        if (_receiveLoop is not null)
        {
            try { await _receiveLoop.ConfigureAwait(false); } catch { }
        }

        _cts?.Dispose();
        _cts = null;
        _udp = null;
    }
}
