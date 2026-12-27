using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Demo;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Storage;
using LogForge.Host.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace LogForge.Host.Web;

public sealed class LogForgeWebOptions
{
    public string? ApiToken { get; set; }
    public List<string> CorsAllowedOrigins { get; } = new();
    public bool AllowInsecureRemote { get; set; }
    public X509Certificate2? TlsCertificate { get; set; }
    public string? TlsCertPath { get; set; }
    public string? TlsCertPassword { get; set; }
    public int? OtlpGrpcPort { get; set; }
    public long MaxRequestBodyBytes { get; set; } = 16 * 1024 * 1024;
    public int MaxConcurrentHttpConnections { get; set; } = 256;
    public ArtifactPolicy? ArtifactPolicy { get; set; }
}

/// <summary>
/// Hardened embedded Kestrel HTTP + HTTPS + HTTP/2 gRPC + SSE server serving the LogForge Web SPA,
/// Prometheus /metrics, OTLP JSON & Protobuf ingestion, and scoped artifact endpoints.
/// </summary>
public sealed class LogForgeWebServer : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly SavedFilterStore _filterStore;
    private readonly Func<(int? TcpPort, int? UdpPort)>? _ingestPortProvider;
    private readonly AlertEngine _alertEngine;
    private readonly AnnotationStore _annotationStore;
    private readonly RemoteLevelControlStore _levelControl;
    private readonly FlightRecorderCoordinator _flightRecorder;
    private WebApplication? _app;
    private LogForgeWebOptions _options = new();
    private byte[]? _tokenDigest;

    public LogForgeWebServer(
        LogEventStore store,
        SavedFilterStore filterStore,
        Func<(int? TcpPort, int? UdpPort)>? ingestPortProvider = null,
        AlertEngine? alertEngine = null,
        AnnotationStore? annotationStore = null,
        RemoteLevelControlStore? levelControl = null,
        FlightRecorderCoordinator? flightRecorder = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _filterStore = filterStore ?? throw new ArgumentNullException(nameof(filterStore));
        _ingestPortProvider = ingestPortProvider;
        _alertEngine = alertEngine ?? store.Alerts ?? new AlertEngine();
        _annotationStore = annotationStore ?? new AnnotationStore();
        _levelControl = levelControl ?? new RemoteLevelControlStore();
        _flightRecorder = flightRecorder ?? new FlightRecorderCoordinator();
        _store.Alerts ??= _alertEngine;
    }

    public string Url { get; private set; } = string.Empty;
    public int BoundPort { get; private set; }
    public int? BoundOtlpGrpcPort { get; private set; }
    public bool TlsEnabled { get; private set; }

    public Task StartAsync(int port = 5177, IPAddress? bindAddress = null, CancellationToken ct = default) =>
        StartAsync(port, bindAddress, null, ct);

    public async Task StartAsync(
        int port,
        IPAddress? bindAddress,
        LogForgeWebOptions? webOptions,
        CancellationToken ct = default)
    {
        if (_app is not null) return;

        _options = webOptions ?? new LogForgeWebOptions();
        var ip = bindAddress ?? IPAddress.Loopback;

        if (!IPAddress.IsLoopback(ip) &&
            string.IsNullOrWhiteSpace(_options.ApiToken) &&
            !_options.AllowInsecureRemote)
        {
            throw new InvalidOperationException(
                $"Refusing to bind LogForge web server to non-loopback address {ip} without ApiToken (set ApiToken or AllowInsecureRemote=true).");
        }

        _tokenDigest = string.IsNullOrWhiteSpace(_options.ApiToken)
            ? null
            : SHA256.HashData(Encoding.UTF8.GetBytes(_options.ApiToken));

        X509Certificate2? cert = _options.TlsCertificate;
        if (cert is not null && OperatingSystem.IsWindows())
        {
            // Windows SChannel cannot use in-memory ephemeral CNG keys created by CertificateRequest.CreateSelfSigned directly.
            cert = X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.UserKeySet);
        }
        else if (cert is null && !string.IsNullOrWhiteSpace(_options.TlsCertPath))
        {
            var flags = OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet;
            cert = X509CertificateLoader.LoadPkcs12FromFile(
                _options.TlsCertPath,
                _options.TlsCertPassword,
                flags);
        }
        TlsEnabled = cert is not null;

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Limits.MaxRequestBodySize = _options.MaxRequestBodyBytes;
            k.Limits.MaxConcurrentConnections = _options.MaxConcurrentHttpConnections;
            k.Listen(ip, port, lo =>
            {
                if (cert is not null)
                    lo.UseHttps(cert);
            });

            if (_options.OtlpGrpcPort.HasValue)
            {
                k.Listen(ip, _options.OtlpGrpcPort.Value, lo =>
                {
                    lo.Protocols = HttpProtocols.Http2;
                    if (cert is not null)
                        lo.UseHttps(cert);
                });
            }
        });

        var app = builder.Build();
        ConfigureMiddleware(app);
        MapEndpoints(app);
        await app.StartAsync(ct).ConfigureAwait(false);

        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses.ToList() ?? [];
        var scheme = TlsEnabled ? "https" : "http";
        var first = addresses.FirstOrDefault() ?? $"{scheme}://{ip}:{port}";
        if (Uri.TryCreate(first, UriKind.Absolute, out var uri))
        {
            BoundPort = uri.Port;
            Url = $"{scheme}://{ip}:{BoundPort}";
        }
        else
        {
            BoundPort = port;
            Url = first;
        }

        if (_options.OtlpGrpcPort.HasValue && addresses.Count > 1 && Uri.TryCreate(addresses[1], UriKind.Absolute, out var grpcUri))
        {
            BoundOtlpGrpcPort = grpcUri.Port;
        }
        else if (_options.OtlpGrpcPort.HasValue && _options.OtlpGrpcPort.Value > 0)
        {
            BoundOtlpGrpcPort = _options.OtlpGrpcPort.Value;
        }

        _app = app;
    }

    private void ConfigureMiddleware(WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            _store.IncrementActiveHttp();
            try
            {
                var origin = ctx.Request.Headers.Origin.ToString();
                if (!string.IsNullOrWhiteSpace(origin) && IsOriginAllowed(origin))
                {
                    ctx.Response.Headers.AccessControlAllowOrigin = _options.CorsAllowedOrigins.Contains("*") ? "*" : origin;
                    ctx.Response.Headers.AccessControlAllowHeaders = "Authorization, Content-Type, X-LogForge-Token";
                    ctx.Response.Headers.AccessControlAllowMethods = "GET, POST, DELETE, OPTIONS";
                    ctx.Response.Headers.Vary = "Origin";
                }

                if (HttpMethods.IsOptions(ctx.Request.Method))
                {
                    ctx.Response.StatusCode = StatusCodes.Status204NoContent;
                    return;
                }

                var path = ctx.Request.Path.Value ?? "/";
                bool isProtected =
                    path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith("/ingest/", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/mcp", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/v1/logs", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/metrics", StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith("/opentelemetry.proto.", StringComparison.OrdinalIgnoreCase);

                if (_tokenDigest is not null && isProtected && !IsAuthorized(ctx.Request))
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    ctx.Response.ContentType = "application/json; charset=utf-8";
                    await ctx.Response.WriteAsync("{\"error\":\"Unauthorized: valid Bearer or X-LogForge-Token required.\"}", ctx.RequestAborted).ConfigureAwait(false);
                    return;
                }

                await next().ConfigureAwait(false);
            }
            finally
            {
                _store.DecrementActiveHttp();
            }
        });
    }

    private bool IsOriginAllowed(string origin)
    {
        if (_options.CorsAllowedOrigins.Count == 0)
            return false;
        foreach (var allowed in _options.CorsAllowedOrigins)
        {
            if (allowed == "*" || string.Equals(allowed.TrimEnd('/'), origin.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private bool IsAuthorized(HttpRequest req)
    {
        if (_tokenDigest is null) return true;

        string? supplied = null;
        var auth = req.Headers.Authorization.ToString();
        if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            supplied = auth["Bearer ".Length..].Trim();
        else if (req.Headers.TryGetValue("X-LogForge-Token", out var xTok))
            supplied = xTok.ToString().Trim();
        else if (req.Query.TryGetValue("token", out var qTok))
            supplied = qTok.ToString().Trim();

        if (string.IsNullOrEmpty(supplied))
            return false;

        var candidate = SHA256.HashData(Encoding.UTF8.GetBytes(supplied));
        return CryptographicOperations.FixedTimeEquals(_tokenDigest, candidate);
    }

    private void MapEndpoints(WebApplication app)
    {
        app.MapGet("/", async context =>
        {
            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.WriteAsync(LoadEmbeddedUiHtml(), context.RequestAborted).ConfigureAwait(false);
        });

        app.MapGet("/api/health", () =>
        {
            var ports = _ingestPortProvider?.Invoke() ?? (null, null);
            var snap = _store.GetSnapshot();
            var metrics = LogGrouping.ComputeMetrics(snap);
            return Results.Json(new
            {
                status = "ok",
                engine = ".NET 11",
                count = _store.Count,
                capacity = _store.Capacity,
                totalIngested = _store.TotalIngested,
                latestSeq = _store.LatestSequenceId,
                errorCount = metrics.LevelCounts.GetValueOrDefault("Error") + metrics.LevelCounts.GetValueOrDefault("Fatal"),
                warnCount = metrics.LevelCounts.GetValueOrDefault("Warn"),
                p95ElapsedMs = metrics.P95ElapsedMs,
                droppedOversized = _store.DroppedOversizedCount,
                droppedConnections = _store.DroppedConnectionCount,
                droppedParseErrors = _store.DroppedParseErrorCount,
                activeTcp = _store.ActiveTcpConnections,
                activeHttp = _store.ActiveHttpConnections,
                activeSse = _store.ActiveSseConnections,
                walBytesWritten = _store.WalBytesWritten,
                walCorruptLinesSkipped = _store.WalCorruptLinesSkipped,
                uptimeSeconds = Math.Round((DateTimeOffset.UtcNow - _store.StartTimeUtc).TotalSeconds, 2),
                authRequired = _tokenDigest is not null,
                tlsEnabled = TlsEnabled,
                otlpGrpcPort = BoundOtlpGrpcPort,
                tcpPort = ports.TcpPort,
                udpPort = ports.UdpPort,
                webUrl = Url
            }, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/metrics", () =>
        {
            var snap = _store.GetSnapshot();
            var metrics = LogGrouping.ComputeMetrics(snap);
            var sb = new StringBuilder();
            sb.AppendLine("# HELP logforge_events_ingested_total Total log events ingested since collector start.");
            sb.AppendLine("# TYPE logforge_events_ingested_total counter");
            sb.AppendLine($"logforge_events_ingested_total {_store.TotalIngested}");
            sb.AppendLine("# HELP logforge_events_stored Current events held in the bounded ring buffer.");
            sb.AppendLine("# TYPE logforge_events_stored gauge");
            sb.AppendLine($"logforge_events_stored {_store.Count}");
            sb.AppendLine("# HELP logforge_store_capacity Maximum ring buffer event capacity.");
            sb.AppendLine("# TYPE logforge_store_capacity gauge");
            sb.AppendLine($"logforge_store_capacity {_store.Capacity}");
            sb.AppendLine("# HELP logforge_events_dropped_total Dropped events/connections grouped by reason.");
            sb.AppendLine("# TYPE logforge_events_dropped_total counter");
            sb.AppendLine($"logforge_events_dropped_total{{reason=\"oversized\"}} {_store.DroppedOversizedCount}");
            sb.AppendLine($"logforge_events_dropped_total{{reason=\"connection_limit\"}} {_store.DroppedConnectionCount}");
            sb.AppendLine($"logforge_events_dropped_total{{reason=\"parse_error\"}} {_store.DroppedParseErrorCount}");
            sb.AppendLine("# HELP logforge_events_by_severity Current stored events by severity.");
            sb.AppendLine("# TYPE logforge_events_by_severity gauge");
            foreach (var sev in new[] { "Trace", "Debug", "Info", "Warn", "Error", "Fatal" })
            {
                int c = metrics.LevelCounts.GetValueOrDefault(sev);
                sb.AppendLine($"logforge_events_by_severity{{severity=\"{sev}\"}} {c}");
            }
            sb.AppendLine("# HELP logforge_active_connections Active connections by protocol.");
            sb.AppendLine("# TYPE logforge_active_connections gauge");
            sb.AppendLine($"logforge_active_connections{{protocol=\"tcp\"}} {_store.ActiveTcpConnections}");
            sb.AppendLine($"logforge_active_connections{{protocol=\"http\"}} {_store.ActiveHttpConnections}");
            sb.AppendLine($"logforge_active_connections{{protocol=\"sse\"}} {_store.ActiveSseConnections}");
            sb.AppendLine("# HELP logforge_wal_bytes_written_total Total bytes appended to disk WAL.");
            sb.AppendLine("# TYPE logforge_wal_bytes_written_total counter");
            sb.AppendLine($"logforge_wal_bytes_written_total {_store.WalBytesWritten}");
            sb.AppendLine("# HELP logforge_uptime_seconds Process uptime in seconds.");
            sb.AppendLine("# TYPE logforge_uptime_seconds gauge");
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"logforge_uptime_seconds {(DateTimeOffset.UtcNow - _store.StartTimeUtc).TotalSeconds:F3}"));
            return Results.Text(sb.ToString(), "text/plain; version=0.0.4; charset=utf-8");
        });

        app.MapGet("/api/metrics", (HttpRequest req) =>
        {
            var filter = ParseFilterFromQuery(req.Query);
            var events = LogQueryEvaluator.Filter(_store.GetSnapshot(), filter);
            var metrics = LogGrouping.ComputeMetrics(events);
            return Results.Json(metrics, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/events", (HttpRequest req) =>
        {
            var filter = ParseFilterFromQuery(req.Query);
            long afterSeq = long.TryParse(req.Query["afterSeq"], out var a) ? a : 0;
            int limit = int.TryParse(req.Query["limit"], out var l) && l > 0 ? Math.Min(l, 100_000) : 50000;

            var source = afterSeq > 0
                ? _store.GetEventsAfter(afterSeq)
                : _store.GetSnapshot();

            var filtered = LogQueryEvaluator.Filter(source, filter);
            var sliced = filtered.Count > limit
                ? filtered.Skip(filtered.Count - limit).ToList()
                : filtered;

            return Results.Json(new
            {
                latestSeq = _store.LatestSequenceId,
                totalCount = _store.Count,
                filteredCount = filtered.Count,
                events = sliced
            }, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/groups", (HttpRequest req) =>
        {
            var filter = ParseFilterFromQuery(req.Query);
            var events = LogQueryEvaluator.Filter(_store.GetSnapshot(), filter);
            var tree = LogGrouping.BuildMachineRunTree(events);
            var stages = LogGrouping.Summarize(events, GroupByMode.Stage);
            var metrics = LogGrouping.ComputeMetrics(events);
            return Results.Json(new
            {
                machines = tree,
                stages,
                loggers = metrics.TopLoggers
            }, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/stream", async (HttpContext ctx) =>
        {
            _store.IncrementActiveSse();
            var alertChannel = Channel.CreateBounded<AlertTrigger>(new BoundedChannelOptions(128)
            {
                FullMode = BoundedChannelFullMode.DropOldest
            });
            void OnAlert(AlertTrigger t) => alertChannel.Writer.TryWrite(t);
            _alertEngine.OnAlertTriggered += OnAlert;
            using var sseGate = new SemaphoreSlim(1, 1);

            try
            {
                ctx.Response.Headers.CacheControl = "no-cache";
                ctx.Response.ContentType = "text/event-stream; charset=utf-8";
                await ctx.Response.WriteAsync(": connected\n\n", ctx.RequestAborted).ConfigureAwait(false);
                await ctx.Response.Body.FlushAsync(ctx.RequestAborted).ConfigureAwait(false);

                long lastSeq = long.TryParse(ctx.Request.Query["afterSeq"], out var a) ? a : 0;
                if (lastSeq > 0)
                {
                    var backlog = _store.GetEventsAfter(lastSeq);
                    foreach (var evt in backlog)
                    {
                        await WriteSseEventAsync(ctx.Response, evt, ctx.RequestAborted).ConfigureAwait(false);
                        lastSeq = Math.Max(lastSeq, evt.SequenceId);
                    }
                }

                var alertTask = Task.Run(async () =>
                {
                    await foreach (var trigger in alertChannel.Reader.ReadAllAsync(ctx.RequestAborted).ConfigureAwait(false))
                    {
                        await sseGate.WaitAsync(ctx.RequestAborted).ConfigureAwait(false);
                        try
                        {
                            var json = JsonSerializer.Serialize(trigger, LogEventSerializer.JsonOptions);
                            await ctx.Response.WriteAsync($"event: alert\ndata: {json}\n\n", ctx.RequestAborted).ConfigureAwait(false);
                            await ctx.Response.Body.FlushAsync(ctx.RequestAborted).ConfigureAwait(false);
                        }
                        finally { sseGate.Release(); }
                    }
                }, ctx.RequestAborted);

                await using var enumerator = _store.Subscribe(cancellationToken: ctx.RequestAborted).GetAsyncEnumerator(ctx.RequestAborted);
                while (!ctx.RequestAborted.IsCancellationRequested)
                {
                    bool moved;
                    try
                    {
                        moved = await enumerator.MoveNextAsync().ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                    if (!moved) break;
                    var evt = enumerator.Current;
                    if (evt.SequenceId <= lastSeq) continue;
                    lastSeq = evt.SequenceId;
                    await sseGate.WaitAsync(ctx.RequestAborted).ConfigureAwait(false);
                    try
                    {
                        await WriteSseEventAsync(ctx.Response, evt, ctx.RequestAborted).ConfigureAwait(false);
                    }
                    finally { sseGate.Release(); }
                }
                alertChannel.Writer.TryComplete();
                try { await alertTask.ConfigureAwait(false); } catch { }
            }
            finally
            {
                _alertEngine.OnAlertTriggered -= OnAlert;
                alertChannel.Writer.TryComplete();
                _store.DecrementActiveSse();
            }
        });

        app.MapGet("/api/filters", () =>
            Results.Json(_filterStore.GetAll(), LogEventSerializer.JsonOptions));

        app.MapPost("/api/filters", async (HttpRequest req) =>
        {
            var filter = await JsonSerializer.DeserializeAsync<SavedFilter>(req.Body, LogEventSerializer.JsonOptions, req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (filter is null || string.IsNullOrWhiteSpace(filter.Name))
                return Results.BadRequest(new { error = "Filter name is required." });

            _filterStore.Save(filter);
            return Results.Json(filter, LogEventSerializer.JsonOptions);
        });

        app.MapDelete("/api/filters/{name}", (string name) =>
        {
            bool deleted = _filterStore.Delete(Uri.UnescapeDataString(name));
            return deleted ? Results.Ok(new { deleted = true }) : Results.NotFound();
        });

        app.MapPost("/api/ingest", async (HttpRequest req) =>
        {
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(req, _options.MaxRequestBodyBytes).ConfigureAwait(false);
            if (tooLarge)
            {
                _store.IncrementDroppedOversized();
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            }

            var body = Encoding.UTF8.GetString(bytes);
            if (LogEventSerializer.TryParsePayload(body, out var events))
            {
                var added = _store.AppendRange(events);
                return Results.Json(new { ingested = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
            }
            _store.IncrementDroppedParseError();
            return Results.BadRequest(new { error = "Could not parse payload as NDJSON, JSON array, or Chainsaw XML." });
        });

        app.MapPost("/v1/logs", async (HttpRequest req) =>
        {
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(req, _options.MaxRequestBodyBytes).ConfigureAwait(false);
            if (tooLarge)
            {
                _store.IncrementDroppedOversized();
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            }

            try
            {
                var ctHeader = req.ContentType ?? string.Empty;
                IReadOnlyList<LogEvent> events = ctHeader.Contains("protobuf", StringComparison.OrdinalIgnoreCase) ||
                                                 ctHeader.Contains("octet-stream", StringComparison.OrdinalIgnoreCase)
                    ? OtlpProtobufParser.ParseExportLogsRequest(bytes)
                    : OtlpLogParser.ParseOtlpJson(Encoding.UTF8.GetString(bytes));

                var added = _store.AppendRange(events);
                return Results.Json(new { ingested = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
            }
            catch (Exception ex)
            {
                _store.IncrementDroppedParseError();
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapPost("/opentelemetry.proto.collector.logs.v1.LogsService/Export", async (HttpContext ctx) =>
        {
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(ctx.Request, _options.MaxRequestBodyBytes).ConfigureAwait(false);
            if (tooLarge)
            {
                _store.IncrementDroppedOversized();
                ctx.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                return;
            }

            try
            {
                if (!OtlpProtobufParser.TryUnwrapGrpcFrame(bytes, out var protoMsg))
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                var events = OtlpProtobufParser.ParseExportLogsRequest(protoMsg);
                _store.AppendRange(events);
                ctx.Response.ContentType = "application/grpc";
                await ctx.Response.Body.WriteAsync(OtlpProtobufParser.BuildEmptyGrpcResponse(), ctx.RequestAborted).ConfigureAwait(false);
                if (ctx.Response.SupportsTrailers())
                    ctx.Response.AppendTrailer("grpc-status", "0");
            }
            catch
            {
                _store.IncrementDroppedParseError();
                ctx.Response.ContentType = "application/grpc";
                if (ctx.Response.SupportsTrailers())
                    ctx.Response.AppendTrailer("grpc-status", "3"); // INVALID_ARGUMENT
            }
        });

        app.MapGet("/api/artifacts/file", (long seq, int index) =>
        {
            if (!_store.TryGetBySequenceId(seq, out var evt) || evt is null)
                return Results.NotFound(new { error = "Event not found." });

            if (index < 0 || index >= evt.Artifacts.Count)
                return Results.NotFound(new { error = "Artifact index out of range." });

            var artifact = evt.Artifacts[index];
            var policy = _options.ArtifactPolicy ?? new ArtifactPolicy();
            var status = policy.ValidateLocalFile(artifact.Path, out var resolvedPath, out var error);
            if (status == ArtifactValidationStatus.NotFound)
                return Results.NotFound(new { error });
            if (status != ArtifactValidationStatus.Ok)
                return Results.Json(new { error }, statusCode: StatusCodes.Status403Forbidden);

            var contentType = artifact.MimeType ?? LogArtifact.InferMimeType(artifact.Kind, resolvedPath);
            return Results.File(resolvedPath, contentType);
        });

        app.MapPost("/api/artifacts/open", (long seq, int index) =>
        {
            if (!_store.TryGetBySequenceId(seq, out var evt) || evt is null)
                return Results.NotFound(new { error = "Event not found." });

            if (index < 0 || index >= evt.Artifacts.Count)
                return Results.NotFound(new { error = "Artifact index out of range." });

            var policy = _options.ArtifactPolicy ?? new ArtifactPolicy();
            var art = evt.Artifacts[index];
            if (art.Kind != LogArtifact.KindUrl &&
                !(Uri.TryCreate(art.Path, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)))
            {
                var status = policy.ValidateLocalFile(art.Path, out _, out var err);
                if (status != ArtifactValidationStatus.Ok && status != ArtifactValidationStatus.NotFound)
                    return Results.Json(new ArtifactOpenResult(false, "", err), statusCode: StatusCodes.Status403Forbidden);
            }

            var result = ArtifactOpener.Open(art, policy);
            return Results.Json(result, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/demo", () =>
        {
            var added = DemoDataGenerator.EmitDemoBurst(_store);
            return Results.Json(new { emitted = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/clear", () =>
        {
            _store.Clear();
            return Results.Json(new { cleared = true, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/export", async (HttpContext ctx) =>
        {
            var filter = ParseFilterFromQuery(ctx.Request.Query);
            ctx.Response.ContentType = "application/x-ndjson; charset=utf-8";
            ctx.Response.Headers.ContentDisposition = "attachment; filename=\"logforge-export.ndjson\"";
            await _store.ExportNdjsonAsync(ctx.Response.Body, filter, ctx.RequestAborted).ConfigureAwait(false);
        });

        app.MapGet("/api/export/bundle", async (HttpContext ctx) =>
        {
            var filter = ParseFilterFromQuery(ctx.Request.Query);
            using var ms = new MemoryStream();
            IncidentBundleExporter.ExportToStream(
                ms,
                _store.GetSnapshot(),
                filter,
                _options.ArtifactPolicy,
                _annotationStore,
                ".NET 11");
            ctx.Response.ContentType = "application/zip";
            ctx.Response.Headers.ContentDisposition = "attachment; filename=\"logforge-incident.lfpack\"";
            ms.Position = 0;
            await ms.CopyToAsync(ctx.Response.Body, ctx.RequestAborted).ConfigureAwait(false);
        });

        app.MapPost("/ingest/clef", async (HttpRequest req) =>
        {
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(req, _options.MaxRequestBodyBytes).ConfigureAwait(false);
            if (tooLarge)
            {
                _store.IncrementDroppedOversized();
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            }
            var body = Encoding.UTF8.GetString(bytes);
            if (LogEventSerializer.TryParsePayload(body, out var events))
            {
                var added = _store.AppendRange(events);
                return Results.Json(new { ingested = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
            }
            _store.IncrementDroppedParseError();
            return Results.BadRequest(new { error = "Could not parse CLEF payload." });
        });

        app.MapPost("/api/analyze/bubbleup", async (HttpRequest req) =>
        {
            var (_, bytes) = await ReadBoundedBytesAsync(req, 1024 * 1024).ConfigureAwait(false);
            string? anomalyQuery = null;
            string? baselineQuery = null;
            if (bytes.Length > 0)
            {
                try
                {
                    using var doc = JsonDocument.Parse(bytes);
                    if (doc.RootElement.TryGetProperty("anomalyQuery", out var aq) && aq.ValueKind == JsonValueKind.String)
                        anomalyQuery = aq.GetString();
                    if (doc.RootElement.TryGetProperty("baselineQuery", out var bq) && bq.ValueKind == JsonValueKind.String)
                        baselineQuery = bq.GetString();
                }
                catch { }
            }
            var anomalyFilter = string.IsNullOrWhiteSpace(anomalyQuery) ? null : new LogFilter { SearchQuery = anomalyQuery };
            var baselineFilter = string.IsNullOrWhiteSpace(baselineQuery) ? null : new LogFilter { SearchQuery = baselineQuery };
            var report = BubbleUpAnalyzer.Analyze(_store.GetSnapshot(), anomalyFilter, baselineFilter);
            return Results.Json(report, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/analyze/waterfall", (HttpRequest req) =>
        {
            var runId = req.Query["runId"].ToString();
            var traceId = req.Query["traceId"].ToString();
            var report = WaterfallAnalyzer.BuildWaterfall(
                _store.GetSnapshot(),
                string.IsNullOrWhiteSpace(runId) ? null : runId,
                string.IsNullOrWhiteSpace(traceId) ? null : traceId);
            return Results.Json(report, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/analyze/run-diff", (HttpRequest req) =>
        {
            var baseline = req.Query["baseline"].ToString();
            var target = req.Query["target"].ToString();
            if (string.IsNullOrWhiteSpace(baseline) || string.IsNullOrWhiteSpace(target))
                return Results.BadRequest(new { error = "Both 'baseline' and 'target' runId query params are required." });
            var report = WaterfallAnalyzer.DiffRuns(_store.GetSnapshot(), baseline, target);
            return Results.Json(report, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/analyze/pipe", async (HttpRequest req) =>
        {
            var (_, bytes) = await ReadBoundedBytesAsync(req, 1024 * 1024).ConfigureAwait(false);
            string query = string.Empty;
            if (bytes.Length > 0)
            {
                try
                {
                    using var doc = JsonDocument.Parse(bytes);
                    if (doc.RootElement.TryGetProperty("query", out var q) && q.ValueKind == JsonValueKind.String)
                        query = q.GetString() ?? string.Empty;
                }
                catch { }
            }
            var res = PipeQueryEngine.Execute(_store.GetSnapshot(), query);
            return Results.Json(res, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/analyze/patterns", (HttpRequest req) =>
        {
            var filter = ParseFilterFromQuery(req.Query);
            int max = int.TryParse(req.Query["max"], out var m) && m > 0 ? Math.Min(m, 500) : 100;
            var filtered = LogQueryEvaluator.Filter(_store.GetSnapshot(), filter);
            var patterns = DrainPatternMiner.Mine(filtered, max);
            return Results.Json(patterns, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/alerts", () =>
            Results.Json(_alertEngine.GetRules(), LogEventSerializer.JsonOptions));

        app.MapPost("/api/alerts", async (HttpRequest req) =>
        {
            var rule = await JsonSerializer.DeserializeAsync<AlertRule>(req.Body, LogEventSerializer.JsonOptions, req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (rule is null || string.IsNullOrWhiteSpace(rule.Name))
                return Results.BadRequest(new { error = "Alert rule 'name' is required." });
            var saved = _alertEngine.UpsertRule(rule);
            return Results.Json(saved, LogEventSerializer.JsonOptions);
        });

        app.MapDelete("/api/alerts/{id}", (string id) =>
            _alertEngine.DeleteRule(Uri.UnescapeDataString(id)) ? Results.Ok(new { deleted = true }) : Results.NotFound());

        app.MapGet("/api/alerts/history", (HttpRequest req) =>
        {
            int limit = int.TryParse(req.Query["limit"], out var l) && l > 0 ? Math.Min(l, 500) : 100;
            return Results.Json(_alertEngine.GetHistory(limit), LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/annotations", () =>
            Results.Json(_annotationStore.GetAnnotations(), LogEventSerializer.JsonOptions));

        app.MapPost("/api/annotations", async (HttpRequest req) =>
        {
            var body = await JsonSerializer.DeserializeAsync<EventAnnotation>(req.Body, LogEventSerializer.JsonOptions, req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (body is null || body.SequenceId <= 0)
                return Results.BadRequest(new { error = "Valid 'sequenceId' is required." });
            var saved = _annotationStore.UpsertAnnotation(body.SequenceId, body.Bookmarked, body.Note);
            return Results.Json(saved, LogEventSerializer.JsonOptions);
        });

        app.MapDelete("/api/annotations/{seq:long}", (long seq) =>
            _annotationStore.DeleteAnnotation(seq) ? Results.Ok(new { deleted = true }) : Results.NotFound());

        app.MapGet("/api/color-rules", () =>
            Results.Json(_annotationStore.GetColorRules(), LogEventSerializer.JsonOptions));

        app.MapPost("/api/color-rules", async (HttpRequest req) =>
        {
            var rule = await JsonSerializer.DeserializeAsync<ColorRule>(req.Body, LogEventSerializer.JsonOptions, req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (rule is null || string.IsNullOrWhiteSpace(rule.Query))
                return Results.BadRequest(new { error = "Color rule 'query' is required." });
            var saved = _annotationStore.UpsertColorRule(rule);
            return Results.Json(saved, LogEventSerializer.JsonOptions);
        });

        app.MapDelete("/api/color-rules/{id}", (string id) =>
            _annotationStore.DeleteColorRule(Uri.UnescapeDataString(id)) ? Results.Ok(new { deleted = true }) : Results.NotFound());

        app.MapGet("/api/control/levels", (HttpRequest req) =>
        {
            var appName = req.Query["app"].ToString();
            var snap = _levelControl.GetSnapshot();
            return Results.Json(new
            {
                version = snap.Version,
                defaultFilterSpec = snap.DefaultFilterSpec,
                effectiveFilterSpec = _levelControl.ResolveForApplication(string.IsNullOrWhiteSpace(appName) ? null : appName),
                applicationSpecs = snap.ApplicationSpecs,
                updatedUtc = snap.UpdatedUtc
            }, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/control/levels", async (HttpRequest req) =>
        {
            var (_, bytes) = await ReadBoundedBytesAsync(req, 512 * 1024).ConfigureAwait(false);
            string? defaultSpec = null;
            Dictionary<string, string>? appSpecs = null;
            if (bytes.Length > 0)
            {
                using var doc = JsonDocument.Parse(bytes);
                if (doc.RootElement.TryGetProperty("defaultFilterSpec", out var ds) && ds.ValueKind == JsonValueKind.String)
                    defaultSpec = ds.GetString();
                if (doc.RootElement.TryGetProperty("applicationSpecs", out var ap) && ap.ValueKind == JsonValueKind.Object)
                {
                    appSpecs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var kv in ap.EnumerateObject())
                    {
                        if (kv.Value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(kv.Value.GetString()))
                            appSpecs[kv.Name] = kv.Value.GetString()!;
                    }
                }
            }
            var updated = _levelControl.Update(defaultSpec, appSpecs);
            return Results.Json(updated, LogEventSerializer.JsonOptions);
        });

        var mcpServer = new LogForgeMcpServer(_store, _options.ArtifactPolicy);
        app.MapPost("/mcp", async (HttpContext ctx) =>
        {
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(ctx.Request, 1024 * 1024).ConfigureAwait(false);
            if (tooLarge)
            {
                ctx.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                return;
            }
            var response = mcpServer.HandleJsonRpc(Encoding.UTF8.GetString(bytes));
            if (string.IsNullOrEmpty(response))
            {
                ctx.Response.StatusCode = StatusCodes.Status204NoContent;
                return;
            }
            ctx.Response.ContentType = "application/json; charset=utf-8";
            await ctx.Response.WriteAsync(response, ctx.RequestAborted).ConfigureAwait(false);
        });

        // --- v3 Cutting-Edge Observability Routes ---
        app.MapGet("/api/analyze/anomalies", (HttpRequest req) =>
        {
            double z = double.TryParse(req.Query["z"], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var zp) ? zp : 2.5;
            var anomalies = AnomalyAndSimilarityEngine.DetectChangePoints(_store.GetSnapshot(), z);
            return Results.Json(anomalies, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/analyze/similar", (HttpRequest req) =>
        {
            long seq = long.TryParse(req.Query["seq"], out var s) ? s : 0;
            int top = int.TryParse(req.Query["top"], out var t) ? t : 10;
            var matches = AnomalyAndSimilarityEngine.FindSimilar(_store.GetSnapshot(), seq, top);
            return Results.Json(matches, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/analyze/investigate", () =>
        {
            var report = AnomalyAndSimilarityEngine.InvestigateIncident(_store.GetSnapshot());
            return Results.Json(report, LogEventSerializer.JsonOptions);
        });

        app.MapGet("/api/export/columnar", (HttpContext ctx) =>
        {
            var enc = ColumnarLogCodec.Encode(_store.GetSnapshot());
            ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"logforge-events.lfcol\"";
            ctx.Response.Headers["X-Compression-Ratio"] = enc.CompressionRatio.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            ctx.Response.Headers["X-Template-Count"] = enc.TemplateCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Results.Bytes(enc.Bytes, "application/octet-stream");
        });

        app.MapGet("/api/flight-recorder/status", () =>
        {
            return Results.Json(new
            {
                epoch = _flightRecorder.CurrentEpoch,
                history = _flightRecorder.GetHistory(50)
            }, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/flight-recorder/trigger", async (HttpRequest req) =>
        {
            var (_, bytes) = await ReadBoundedBytesAsync(req, 128 * 1024).ConfigureAwait(false);
            string reason = "Manual flight-recorder dump";
            string? source = null;
            int? udpPort = null;
            string? bundleDir = null;
            if (bytes.Length > 0)
            {
                using var doc = JsonDocument.Parse(bytes);
                if (doc.RootElement.TryGetProperty("reason", out var rp) && rp.ValueKind == JsonValueKind.String)
                    reason = rp.GetString() ?? reason;
                if (doc.RootElement.TryGetProperty("sourceMachine", out var sp) && sp.ValueKind == JsonValueKind.String)
                    source = sp.GetString();
                if (doc.RootElement.TryGetProperty("udpBroadcastPort", out var up) && up.ValueKind == JsonValueKind.Number && up.TryGetInt32(out var port))
                    udpPort = port;
                if (doc.RootElement.TryGetProperty("autoBundleDir", out var bp) && bp.ValueKind == JsonValueKind.String)
                    bundleDir = bp.GetString();
            }
            var trig = await _flightRecorder.TriggerDumpAsync(reason, source, _store, _options.ArtifactPolicy, _annotationStore, udpPort, bundleDir).ConfigureAwait(false);
            return Results.Json(trig, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/replay", async (HttpRequest req) =>
        {
            var (_, bytes) = await ReadBoundedBytesAsync(req, 128 * 1024).ConfigureAwait(false);
            if (bytes.Length == 0) return Results.BadRequest(new { error = "path required" });
            using var doc = JsonDocument.Parse(bytes);
            var path = doc.RootElement.TryGetProperty("path", out var pp) && pp.ValueKind == JsonValueKind.String ? pp.GetString() : null;
            double speed = doc.RootElement.TryGetProperty("speed", out var sp) && sp.ValueKind == JsonValueKind.Number ? sp.GetDouble() : 0.0;
            if (string.IsNullOrWhiteSpace(path)) return Results.BadRequest(new { error = "path required" });
            if (!File.Exists(path)) return Results.NotFound(new { error = $"File not found: {path}" });
            var res = await IncidentReplayer.ReplayAsync(path, _store, speed).ConfigureAwait(false);
            return Results.Json(res, LogEventSerializer.JsonOptions);
        });

        app.MapPost("/api/import/archive", async (HttpRequest req) =>
        {
            const long maxArchiveBytes = 64 * 1024 * 1024;
            var (tooLarge, bytes) = await ReadBoundedBytesAsync(req, maxArchiveBytes).ConfigureAwait(false);
            if (tooLarge)
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            if (bytes.Length == 0)
                return Results.BadRequest(new { error = "empty archive payload" });

            var filename = (req.Query["filename"].ToString() ?? string.Empty).Trim().ToLowerInvariant();
            int imported = 0;
            string format = "unknown";
            try
            {
                if (filename.EndsWith(".lfcol") ||
                    (bytes.Length >= 8 && bytes.AsSpan(0, 8).SequenceEqual("LFCOL1\0\0"u8)))
                {
                    var events = ColumnarLogCodec.Decode(bytes);
                    _store.AppendRange(events);
                    imported = events.Count;
                    format = "lfcol";
                }
                else if (filename.EndsWith(".lfpack") || filename.EndsWith(".zip") ||
                         (bytes.Length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 0x03 && bytes[3] == 0x04))
                {
                    using var ms = new MemoryStream(bytes);
                    using var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read);
                    var entry = zip.Entries.FirstOrDefault(e =>
                        e.FullName.EndsWith(".ndjson", StringComparison.OrdinalIgnoreCase) ||
                        e.FullName.EndsWith(".log", StringComparison.OrdinalIgnoreCase) ||
                        e.FullName.EndsWith(".clef", StringComparison.OrdinalIgnoreCase));
                    if (entry is null)
                        return Results.BadRequest(new { error = "no log entry found in zip/.lfpack archive" });
                    using var es = entry.Open();
                    using var sr = new StreamReader(es, Encoding.UTF8);
                    var text = await sr.ReadToEndAsync(req.HttpContext.RequestAborted).ConfigureAwait(false);
                    if (LogEventSerializer.TryParsePayload(text, out var events))
                    {
                        _store.AppendRange(events);
                        imported = events.Count;
                    }
                    format = "lfpack";
                }
                else if (filename.EndsWith(".gz") ||
                         (bytes.Length >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B))
                {
                    using var ms = new MemoryStream(bytes);
                    using var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionMode.Decompress);
                    using var bounded = new MemoryStream();
                    var buf = new byte[8192];
                    long total = 0;
                    int read;
                    while ((read = await gz.ReadAsync(buf, req.HttpContext.RequestAborted).ConfigureAwait(false)) > 0)
                    {
                        total += read;
                        if (total > maxArchiveBytes)
                            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
                        bounded.Write(buf, 0, read);
                    }
                    var text = Encoding.UTF8.GetString(bounded.ToArray());
                    if (LogEventSerializer.TryParsePayload(text, out var events))
                    {
                        _store.AppendRange(events);
                        imported = events.Count;
                    }
                    format = "gzip";
                }
                else
                {
                    var text = Encoding.UTF8.GetString(bytes);
                    if (LogEventSerializer.TryParsePayload(text, out var events))
                    {
                        _store.AppendRange(events);
                        imported = events.Count;
                    }
                    format = "text";
                }

                return Results.Json(new { imported, format }, LogEventSerializer.JsonOptions);
            }
            catch (Exception ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });
    }

    private static async Task<(bool TooLarge, byte[] Bytes)> ReadBoundedBytesAsync(HttpRequest req, long maxBytes)
    {
        if (req.ContentLength.HasValue && req.ContentLength.Value > maxBytes)
            return (true, Array.Empty<byte>());

        using var ms = new MemoryStream();
        var buf = new byte[16384];
        long total = 0;
        while (true)
        {
            int n = await req.Body.ReadAsync(buf, req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (n <= 0) break;
            total += n;
            if (total > maxBytes)
                return (true, Array.Empty<byte>());
            ms.Write(buf, 0, n);
        }
        return (false, ms.ToArray());
    }

    private static async Task WriteSseEventAsync(HttpResponse response, LogEvent evt, CancellationToken ct)
    {
        var json = LogEventSerializer.SerializeNdjsonLine(evt);
        await response.WriteAsync($"id: {evt.SequenceId}\ndata: {json}\n\n", ct).ConfigureAwait(false);
        await response.Body.FlushAsync(ct).ConfigureAwait(false);
    }

    private static LogFilter ParseFilterFromQuery(IQueryCollection query)
    {
        var filter = new LogFilter();
        var levelsRaw = query["levels"].ToString();
        if (!string.IsNullOrWhiteSpace(levelsRaw))
        {
            var set = new HashSet<LogSeverity>();
            foreach (var part in levelsRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                set.Add(LogSeverityExtensions.Parse(part));
            }
            if (set.Count > 0) filter.Levels = set;
        }

        if (!string.IsNullOrWhiteSpace(query["runId"])) filter.RunId = query["runId"].ToString();
        if (!string.IsNullOrWhiteSpace(query["machine"])) filter.Machine = query["machine"].ToString();
        if (!string.IsNullOrWhiteSpace(query["application"])) filter.Application = query["application"].ToString();
        if (!string.IsNullOrWhiteSpace(query["logger"])) filter.Logger = query["logger"].ToString();
        if (!string.IsNullOrWhiteSpace(query["stage"])) filter.Stage = query["stage"].ToString();
        if (!string.IsNullOrWhiteSpace(query["q"])) filter.SearchQuery = query["q"].ToString();
        if (bool.TryParse(query["onlyArtifacts"], out var oa)) filter.OnlyWithArtifacts = oa;
        if (double.TryParse(query["minElapsedMs"], out var minMs)) filter.MinElapsedMs = minMs;
        if (long.TryParse(query["sinceMs"], out var sinceMs) && sinceMs > 0)
            filter.SinceUtc = DateTimeOffset.UtcNow.AddMilliseconds(-sinceMs);

        return filter;
    }

    private static string LoadEmbeddedUiHtml()
    {
        var asm = Assembly.GetExecutingAssembly();
        var resName = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("index.html", StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException("Embedded Web/ui/index.html resource not found.");
        using var stream = asm.GetManifestResourceStream(resName)!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.StopAsync().ConfigureAwait(false);
            await _app.DisposeAsync().ConfigureAwait(false);
            _app = null;
        }
    }
}
