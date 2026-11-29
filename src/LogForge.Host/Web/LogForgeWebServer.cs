using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LogForge.Core.Artifacts;
using LogForge.Core.Demo;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace LogForge.Host.Web;

/// <summary>
/// Embedded Kestrel HTTP + SSE server serving the LogForge Chainsaw Web SPA and REST/SSE/OTLP endpoints.
/// </summary>
public sealed class LogForgeWebServer : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly SavedFilterStore _filterStore;
    private readonly Func<(int? TcpPort, int? UdpPort)>? _ingestPortProvider;
    private WebApplication? _app;

    public LogForgeWebServer(
        LogEventStore store,
        SavedFilterStore filterStore,
        Func<(int? TcpPort, int? UdpPort)>? ingestPortProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _filterStore = filterStore ?? throw new ArgumentNullException(nameof(filterStore));
        _ingestPortProvider = ingestPortProvider;
    }

    public string Url { get; private set; } = string.Empty;
    public int BoundPort { get; private set; }

    public async Task StartAsync(int port = 5177, IPAddress? bindAddress = null, CancellationToken ct = default)
    {
        if (_app is not null) return;

        var ip = bindAddress ?? IPAddress.Loopback;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(ip, port);
        });

        var app = builder.Build();
        MapEndpoints(app);
        await app.StartAsync(ct).ConfigureAwait(false);

        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
        var first = addresses?.Addresses.FirstOrDefault() ?? $"http://{ip}:{port}";
        if (Uri.TryCreate(first, UriKind.Absolute, out var uri))
        {
            BoundPort = uri.Port;
            Url = $"http://{ip}:{BoundPort}";
        }
        else
        {
            BoundPort = port;
            Url = first;
        }

        _app = app;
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
                tcpPort = ports.TcpPort,
                udpPort = ports.UdpPort,
                webUrl = Url
            }, LogEventSerializer.JsonOptions);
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
            int limit = int.TryParse(req.Query["limit"], out var l) && l > 0 ? Math.Min(l, 50_000) : 5000;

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
                await WriteSseEventAsync(ctx.Response, evt, ctx.RequestAborted).ConfigureAwait(false);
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
            using var reader = new StreamReader(req.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync(req.HttpContext.RequestAborted).ConfigureAwait(false);
            if (LogEventSerializer.TryParsePayload(body, out var events))
            {
                var added = _store.AppendRange(events);
                return Results.Json(new { ingested = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
            }
            return Results.BadRequest(new { error = "Could not parse payload as NDJSON, JSON array, or Chainsaw XML." });
        });

        app.MapPost("/v1/logs", async (HttpRequest req) =>
        {
            using var reader = new StreamReader(req.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync(req.HttpContext.RequestAborted).ConfigureAwait(false);
            try
            {
                var events = OtlpLogParser.ParseOtlpJson(body);
                var added = _store.AppendRange(events);
                return Results.Json(new { ingested = added.Count, latestSeq = _store.LatestSequenceId }, LogEventSerializer.JsonOptions);
            }
            catch (Exception ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapGet("/api/artifacts/file", (long seq, int index) =>
        {
            if (!_store.TryGetBySequenceId(seq, out var evt) || evt is null)
                return Results.NotFound(new { error = "Event not found." });

            if (index < 0 || index >= evt.Artifacts.Count)
                return Results.NotFound(new { error = "Artifact index out of range." });

            var artifact = evt.Artifacts[index];
            if (string.IsNullOrWhiteSpace(artifact.Path) || !File.Exists(artifact.Path))
                return Results.NotFound(new { error = "Artifact file does not exist on disk." });

            var contentType = artifact.MimeType ?? LogArtifact.InferMimeType(artifact.Kind, artifact.Path);
            return Results.File(Path.GetFullPath(artifact.Path), contentType);
        });

        app.MapPost("/api/artifacts/open", (long seq, int index) =>
        {
            if (!_store.TryGetBySequenceId(seq, out var evt) || evt is null)
                return Results.NotFound(new { error = "Event not found." });

            if (index < 0 || index >= evt.Artifacts.Count)
                return Results.NotFound(new { error = "Artifact index out of range." });

            var result = ArtifactOpener.Open(evt.Artifacts[index]);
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
