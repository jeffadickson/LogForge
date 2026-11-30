using System.Diagnostics;
using System.Net;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Bridges;
using LogForge.Core.Demo;
using LogForge.Core.Ingestion;
using LogForge.Core.Query;
using LogForge.Core.Security;
using LogForge.Core.Storage;
using LogForge.Host.Logging;
using LogForge.Host.Web;
using Microsoft.Extensions.Logging;

namespace LogForge.Host;

public sealed class LogForgeEmbeddedOptions
{
    public int StoreCapacity { get; set; } = 100_000;
    public int? WebPort { get; set; } = 5177;
    public int? TcpPort { get; set; } = 4560;
    public int? UdpPort { get; set; } = 4561;
    public IPAddress BindAddress { get; set; } = IPAddress.Loopback;
    public string? FilterStorePath { get; set; }
    public string? DataDir { get; set; }
    public long WalMaxSegmentBytes { get; set; } = 10 * 1024 * 1024;
    public int WalMaxSegments { get; set; } = 10;
    public bool CompressRotatedWalSegments { get; set; } = false;
    public bool TailSamplingEnabled { get; set; } = false;
    public RedactionOptions RedactionOptions { get; } = new();
    public int MaxTcpLineBytes { get; set; } = TcpNdjsonListener.DefaultMaxLineBytes;
    public int MaxTcpConnections { get; set; } = TcpNdjsonListener.DefaultMaxConcurrentConnections;
    public LogForgeWebOptions WebOptions { get; } = new();
    public List<string> TailFiles { get; } = new();
    public bool AttachStaticLogger { get; set; } = true;
    public bool EmitDemoData { get; set; } = false;
}

/// <summary>
/// Embeddable all-in-one LogForge host: owns the LogEventStore, TCP/UDP/File ingest,
/// optional Kestrel Web UI, SavedFilterStore, AlertEngine, AnnotationStore, RemoteLevelControlStore,
/// RedactionPipeline, and .NET ILogger/TraceSource/StaticLogger bridges.
/// </summary>
public sealed class LogForgeEmbedded : IAsyncDisposable, IDisposable
{
    private readonly LogForgeIngestService _ingest;
    private readonly LogForgeWebServer? _webServer;
    private readonly IDisposable? _staticBridge;

    private LogForgeEmbedded(
        LogEventStore store,
        SavedFilterStore filterStore,
        AlertEngine alertEngine,
        AnnotationStore annotationStore,
        RemoteLevelControlStore levelControlStore,
        LogForgeIngestService ingest,
        LogForgeWebServer? webServer,
        IDisposable? staticBridge)
    {
        Store = store;
        FilterStore = filterStore;
        Alerts = alertEngine;
        Annotations = annotationStore;
        LevelControl = levelControlStore;
        _ingest = ingest;
        _webServer = webServer;
        _staticBridge = staticBridge;
    }

    public LogEventStore Store { get; }
    public SavedFilterStore FilterStore { get; }
    public AlertEngine Alerts { get; }
    public AnnotationStore Annotations { get; }
    public RemoteLevelControlStore LevelControl { get; }
    public string? WebUrl => _webServer?.Url;
    public int? WebPort => _webServer?.BoundPort;
    public int? OtlpGrpcPort => _webServer?.BoundOtlpGrpcPort;
    public int? TcpPort => _ingest.TcpPort;
    public int? UdpPort => _ingest.UdpPort;

    public static async Task<LogForgeEmbedded> StartAsync(Action<LogForgeEmbeddedOptions>? configure = null, CancellationToken ct = default)
    {
        var opts = new LogForgeEmbeddedOptions();
        configure?.Invoke(opts);

        var walOpts = string.IsNullOrWhiteSpace(opts.DataDir)
            ? null
            : new DiskWalOptions
            {
                DataDir = opts.DataDir,
                MaxSegmentBytes = opts.WalMaxSegmentBytes,
                MaxSegments = opts.WalMaxSegments,
                CompressRotatedSegments = opts.CompressRotatedWalSegments,
                TailSamplingEnabled = opts.TailSamplingEnabled
            };

        var alertEngine = new AlertEngine();
        var annotationStore = new AnnotationStore(string.IsNullOrWhiteSpace(opts.DataDir)
            ? null
            : Path.Combine(opts.DataDir, "annotations.json"));
        var levelControl = new RemoteLevelControlStore();

        var store = new LogEventStore(opts.StoreCapacity, walOpts)
        {
            Redactor = opts.RedactionOptions.Enabled ? new RedactionPipeline(opts.RedactionOptions) : null,
            Alerts = alertEngine
        };
        var filterStore = new SavedFilterStore(opts.FilterStorePath);

        var ingest = new LogForgeIngestService(store);
        var ingestOpts = new LogForgeIngestOptions
        {
            TcpPort = opts.TcpPort,
            UdpPort = opts.UdpPort,
            BindAddress = opts.BindAddress,
            MaxTcpLineBytes = opts.MaxTcpLineBytes,
            MaxTcpConnections = opts.MaxTcpConnections
        };
        ingestOpts.TailFiles.AddRange(opts.TailFiles);
        ingest.Start(ingestOpts);

        LogForgeWebServer? web = null;
        if (opts.WebPort.HasValue)
        {
            web = new LogForgeWebServer(store, filterStore, () => (ingest.TcpPort, ingest.UdpPort), alertEngine, annotationStore, levelControl);
            await web.StartAsync(opts.WebPort.Value, opts.BindAddress, opts.WebOptions, ct).ConfigureAwait(false);
        }

        IDisposable? staticBridge = opts.AttachStaticLogger
            ? LogForgeStaticBridge.AttachToStore(store)
            : null;

        if (opts.EmitDemoData)
        {
            DemoDataGenerator.EmitDemoBurst(store);
        }

        return new LogForgeEmbedded(store, filterStore, alertEngine, annotationStore, levelControl, ingest, web, staticBridge);
    }

    public static LogForgeEmbedded Start(Action<LogForgeEmbeddedOptions>? configure = null) =>
        StartAsync(configure).GetAwaiter().GetResult();

    public ILoggerProvider CreateLoggerProvider(Action<LogForgeLoggerOptions>? configure = null)
    {
        var opts = new LogForgeLoggerOptions();
        configure?.Invoke(opts);
        return new LogForgeLoggerProvider(Store, opts);
    }

    public TraceListener CreateTraceListener(string? application = null, string? machine = null) =>
        new LogForgeTraceListener(Store, application, machine);

    public IDisposable AttachStaticLogger() =>
        LogForgeStaticBridge.AttachToStore(Store);

    public async ValueTask DisposeAsync()
    {
        _staticBridge?.Dispose();
        if (_webServer is not null)
            await _webServer.DisposeAsync().ConfigureAwait(false);
        await _ingest.DisposeAsync().ConfigureAwait(false);
        Store.Dispose();
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}
