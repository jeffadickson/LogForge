using System.Net;
using System.Security.Cryptography.X509Certificates;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

public sealed class LogForgeIngestOptions
{
    public int? TcpPort { get; set; } = 4560;
    public int? TlsTcpPort { get; set; }
    public X509Certificate2? TlsTcpCertificate { get; set; }
    public int? UdpPort { get; set; } = 4561;
    public string? IpcEndpoint { get; set; }
    public int? DiscoveryPort { get; set; }
    public Func<int?>? WebPortProvider { get; set; }
    public IPAddress BindAddress { get; set; } = IPAddress.Loopback;
    public List<string> TailFiles { get; } = new();
    public List<string> SerialPorts { get; } = new();
    public int MaxTcpLineBytes { get; set; } = TcpNdjsonListener.DefaultMaxLineBytes;
    public int MaxTcpConnections { get; set; } = TcpNdjsonListener.DefaultMaxConcurrentConnections;
}

/// <summary>
/// Coordinates TCP, TLS-TCP, UDP, Named Pipe / Unix Socket IPC, Serial/UART,
/// LAN Auto-Discovery, and File-tailing ingestion into a single LogEventStore.
/// </summary>
public sealed class LogForgeIngestService : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly List<IAsyncDisposable> _disposables = new();

    public LogForgeIngestService(LogEventStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public TcpNdjsonListener? TcpListener { get; private set; }
    public TcpNdjsonListener? TlsTcpListener { get; private set; }
    public UdpLogListener? UdpListener { get; private set; }
    public IpcLogListener? IpcListener { get; private set; }
    public LanDiscoveryResponder? DiscoveryResponder { get; private set; }
    public int? TcpPort => TcpListener?.BoundPort;
    public int? TlsTcpPort => TlsTcpListener?.BoundPort;
    public int? UdpPort => UdpListener?.BoundPort;
    public string? IpcEndpoint => IpcListener?.DisplayEndpoint;
    public int? DiscoveryPort => DiscoveryResponder?.BoundPort;

    public void Start(LogForgeIngestOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.TcpPort.HasValue)
        {
            TcpListener = new TcpNdjsonListener(
                _store,
                options.TcpPort.Value,
                options.BindAddress,
                options.MaxTcpLineBytes,
                options.MaxTcpConnections);
            TcpListener.Start();
            _disposables.Add(TcpListener);
        }

        if (options.TlsTcpPort.HasValue && options.TlsTcpCertificate is not null)
        {
            TlsTcpListener = new TcpNdjsonListener(
                _store,
                options.TlsTcpPort.Value,
                options.BindAddress,
                options.MaxTcpLineBytes,
                options.MaxTcpConnections,
                options.TlsTcpCertificate);
            TlsTcpListener.Start();
            _disposables.Add(TlsTcpListener);
        }

        if (options.UdpPort.HasValue)
        {
            UdpListener = new UdpLogListener(_store, options.UdpPort.Value, options.BindAddress);
            UdpListener.Start();
            _disposables.Add(UdpListener);
        }

        if (!string.IsNullOrWhiteSpace(options.IpcEndpoint))
        {
            IpcListener = new IpcLogListener(_store, options.IpcEndpoint, options.MaxTcpLineBytes);
            IpcListener.Start();
            _disposables.Add(IpcListener);
        }

        foreach (var spec in options.SerialPorts)
        {
            if (string.IsNullOrWhiteSpace(spec)) continue;
            var (portName, baud) = SerialLogReader.ParseSpec(spec);
            var reader = new SerialLogReader(_store, portName, baud);
            reader.Start();
            _disposables.Add(reader);
        }

        foreach (var file in options.TailFiles)
        {
            if (string.IsNullOrWhiteSpace(file)) continue;
            var tailer = new NdjsonFileTailer(_store, file);
            tailer.Start();
            _disposables.Add(tailer);
        }

        if (options.DiscoveryPort.HasValue)
        {
            DiscoveryResponder = new LanDiscoveryResponder(
                () => new LanDiscoveryBeacon(
                    Protocol: LanDiscoveryResponder.ProtocolId,
                    Engine: ".NET 11",
                    Machine: Environment.MachineName,
                    TcpPort: TcpPort,
                    TlsTcpPort: TlsTcpPort,
                    UdpPort: UdpPort,
                    WebPort: options.WebPortProvider?.Invoke(),
                    IpcEndpoint: IpcEndpoint),
                options.DiscoveryPort.Value,
                IPAddress.Any);
            DiscoveryResponder.Start();
            _disposables.Add(DiscoveryResponder);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var d in _disposables)
        {
            await d.DisposeAsync().ConfigureAwait(false);
        }
        _disposables.Clear();
    }
}
