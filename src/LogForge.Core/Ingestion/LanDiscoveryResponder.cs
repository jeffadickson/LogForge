using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LogForge.Core.Protocol;

namespace LogForge.Core.Ingestion;

public sealed record LanDiscoveryBeacon(
    string Protocol,
    string Engine,
    string Machine,
    int? TcpPort,
    int? TlsTcpPort,
    int? UdpPort,
    int? WebPort,
    string? IpcEndpoint,
    string? HostAddress = null);

/// <summary>
/// Zero-dependency UDP broadcast responder for Ethernet/LAN collector auto-discovery.
/// Clients send "LOGFORGE_DISCOVER_V1" (or JSON containing "logforge.discover") to UDP port 4562
/// and receive a JSON beacon describing all active collector endpoints.
/// </summary>
public sealed class LanDiscoveryResponder : IAsyncDisposable
{
    public const int DefaultPort = 4562;
    public const string QueryToken = "LOGFORGE_DISCOVER_V1";
    public const string ProtocolId = "logforge.discover.v1";

    private readonly int _requestedPort;
    private readonly IPAddress _bindAddress;
    private readonly Func<LanDiscoveryBeacon> _beaconFactory;
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public LanDiscoveryResponder(
        Func<LanDiscoveryBeacon> beaconFactory,
        int port = DefaultPort,
        IPAddress? bindAddress = null)
    {
        _beaconFactory = beaconFactory ?? throw new ArgumentNullException(nameof(beaconFactory));
        _requestedPort = port;
        _bindAddress = bindAddress ?? IPAddress.Any;
    }

    public int BoundPort { get; private set; }
    public bool IsRunning => _udp is not null;

    public void Start()
    {
        if (_udp is not null) return;
        _udp = new UdpClient(new IPEndPoint(_bindAddress, _requestedPort))
        {
            EnableBroadcast = true
        };
        BoundPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => LoopAsync(_cts.Token));
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        if (_udp is null) return;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                var text = Encoding.UTF8.GetString(result.Buffer).Trim();
                if (!IsDiscoveryQuery(text))
                    continue;

                var beacon = _beaconFactory();
                var json = JsonSerializer.Serialize(beacon, LogEventSerializer.JsonOptions);
                var payload = Encoding.UTF8.GetBytes(json);
                await _udp.SendAsync(payload, result.RemoteEndPoint, ct).ConfigureAwait(false);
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

    public static bool IsDiscoveryQuery(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        return text.Equals(QueryToken, StringComparison.OrdinalIgnoreCase)
            || text.Contains("logforge.discover", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Broadcasts (or sends unicast to targetAddress) a discovery probe on the Ethernet LAN
    /// and returns all LogForge collectors that respond within the timeout.
    /// </summary>
    public static async Task<IReadOnlyList<LanDiscoveryBeacon>> DiscoverAsync(
        int port = DefaultPort,
        TimeSpan? timeout = null,
        IPAddress? targetAddress = null,
        CancellationToken ct = default)
    {
        var wait = timeout ?? TimeSpan.FromMilliseconds(800);
        using var udp = new UdpClient(0) { EnableBroadcast = true };
        var target = new IPEndPoint(targetAddress ?? IPAddress.Broadcast, port);
        var query = Encoding.UTF8.GetBytes(QueryToken);
        await udp.SendAsync(query, target, ct).ConfigureAwait(false);

        var found = new List<LanDiscoveryBeacon>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(wait);

        while (!linked.IsCancellationRequested)
        {
            try
            {
                var res = await udp.ReceiveAsync(linked.Token).ConfigureAwait(false);
                var json = Encoding.UTF8.GetString(res.Buffer);
                var parsed = JsonSerializer.Deserialize<LanDiscoveryBeacon>(json, LogEventSerializer.JsonOptions);
                if (parsed is not null && parsed.Protocol.StartsWith("logforge.discover", StringComparison.OrdinalIgnoreCase))
                {
                    var host = res.RemoteEndPoint.Address.ToString();
                    var withHost = parsed with { HostAddress = host };
                    var key = $"{host}:{withHost.TcpPort}:{withHost.WebPort}";
                    if (seen.Add(key))
                        found.Add(withHost);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                break;
            }
        }
        return found;
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _cts.Dispose();
            _cts = null;
        }
        try { _udp?.Dispose(); } catch { }
        _udp = null;
        if (_loop is not null)
        {
            try { await _loop.ConfigureAwait(false); } catch { }
            _loop = null;
        }
    }
}
