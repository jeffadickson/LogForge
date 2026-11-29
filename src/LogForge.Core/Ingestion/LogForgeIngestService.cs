using System.Net;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

public sealed class LogForgeIngestOptions
{
    public int? TcpPort { get; set; } = 4560;
    public int? UdpPort { get; set; } = 4561;
    public IPAddress BindAddress { get; set; } = IPAddress.Loopback;
    public List<string> TailFiles { get; } = new();
    public int MaxTcpLineBytes { get; set; } = TcpNdjsonListener.DefaultMaxLineBytes;
    public int MaxTcpConnections { get; set; } = TcpNdjsonListener.DefaultMaxConcurrentConnections;
}

/// <summary>
/// Coordinates TCP, UDP, and File-tailing ingestion into a single LogEventStore.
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
    public UdpLogListener? UdpListener { get; private set; }
    public int? TcpPort => TcpListener?.BoundPort;
    public int? UdpPort => UdpListener?.BoundPort;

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

        if (options.UdpPort.HasValue)
        {
            UdpListener = new UdpLogListener(_store, options.UdpPort.Value, options.BindAddress);
            UdpListener.Start();
            _disposables.Add(UdpListener);
        }

        foreach (var file in options.TailFiles)
        {
            if (string.IsNullOrWhiteSpace(file)) continue;
            var tailer = new NdjsonFileTailer(_store, file);
            tailer.Start();
            _disposables.Add(tailer);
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
