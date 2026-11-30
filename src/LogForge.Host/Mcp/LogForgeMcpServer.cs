using System.Text;
using System.Text.Json;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Storage;

namespace LogForge.Host.Mcp;

/// <summary>
/// Built-in zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server
/// supporting both Streamable HTTP (POST /mcp) and stdio (logforge mcp).
/// </summary>
public sealed class LogForgeMcpServer
{
    private readonly LogEventStore _store;
    private readonly ArtifactPolicy _artifactPolicy;

    public LogForgeMcpServer(LogEventStore store, ArtifactPolicy? artifactPolicy = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _artifactPolicy = artifactPolicy ?? new ArtifactPolicy();
    }

    public async Task RunStdioAsync(Stream input, Stream output, CancellationToken ct = default)
    {
        using var reader = new StreamReader(input, Encoding.UTF8, leaveOpen: true);
        await using var writer = new StreamWriter(output, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) break;
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            var response = HandleJsonRpc(trimmed);
            if (!string.IsNullOrEmpty(response))
            {
                await writer.WriteLineAsync(response).ConfigureAwait(false);
            }
        }
    }

    public string HandleJsonRpc(string requestJson)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(requestJson);
        }
        catch (Exception ex)
        {
            return SerializeError(null, -32700, $"Parse error: {ex.Message}");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return SerializeError(null, -32600, "Invalid JSON-RPC request object.");

            JsonElement? idElem = doc.RootElement.TryGetProperty("id", out var idProp) ? idProp.Clone() : null;
            var method = doc.RootElement.TryGetProperty("method", out var mProp) && mProp.ValueKind == JsonValueKind.String
                ? mProp.GetString() ?? string.Empty
                : string.Empty;

            doc.RootElement.TryGetProperty("params", out var @params);

            try
            {
                switch (method)
                {
                    case "notifications/initialized":
                        return string.Empty;
                    case "ping":
                        return SerializeResult(idElem, new { ok = true });
                    case "initialize":
                        return SerializeResult(idElem, new
                        {
                            protocolVersion = "2024-11-05",
                            capabilities = new { tools = new { listChanged = false } },
                            serverInfo = new { name = "logforge", version = "2.0.0" }
                        });
                    case "tools/list":
                        return SerializeResult(idElem, new { tools = GetToolDefinitions() });
                    case "tools/call":
                        return HandleToolCall(idElem, @params);
                    default:
                        return SerializeError(idElem, -32601, $"Method not found: {method}");
                }
            }
            catch (Exception ex)
            {
                return SerializeError(idElem, -32603, ex.Message);
            }
        }
    }

    private string HandleToolCall(JsonElement? id, JsonElement @params)
    {
        if (@params.ValueKind != JsonValueKind.Object ||
            !@params.TryGetProperty("name", out var nameProp) ||
            nameProp.ValueKind != JsonValueKind.String)
        {
            return SerializeError(id, -32602, "tools/call requires 'name'.");
        }

        var toolName = nameProp.GetString()!;
        @params.TryGetProperty("arguments", out var args);
        var snap = _store.GetSnapshot();

        object resultObj = toolName switch
        {
            "query_logs" => ToolQueryLogs(snap, args),
            "run_pipe_query" => ToolRunPipeQuery(snap, args),
            "get_error_summary" => ToolGetErrorSummary(snap, args),
            "get_patterns" => ToolGetPatterns(snap, args),
            "bubble_up" => ToolBubbleUp(snap, args),
            "get_run_waterfall" => ToolGetRunWaterfall(snap, args),
            "diff_runs" => ToolDiffRuns(snap, args),
            "get_artifact_metadata" => ToolGetArtifactMetadata(args),
            "investigate_incident" => AnomalyAndSimilarityEngine.InvestigateIncident(snap),
            "find_similar_events" => AnomalyAndSimilarityEngine.FindSimilar(snap, GetLong(args, "seq", 0), GetInt(args, "top", 10)),
            _ => throw new ArgumentException($"Unknown MCP tool: {toolName}")
        };

        var text = JsonSerializer.Serialize(resultObj, LogEventSerializer.JsonOptions);
        return SerializeResult(id, new
        {
            content = new[]
            {
                new { type = "text", text }
            }
        });
    }

    private static object ToolQueryLogs(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var query = GetStr(args, "query");
        var level = GetStr(args, "level");
        var runId = GetStr(args, "runId");
        int limit = GetInt(args, "limit", 50);

        var filter = new LogFilter { SearchQuery = query, RunId = runId };
        if (!string.IsNullOrWhiteSpace(level))
        {
            var minLvl = LogSeverityExtensions.Parse(level, LogSeverity.Info);
            filter.Levels = Enum.GetValues<LogSeverity>().Where(l => l >= minLvl).ToHashSet();
        }

        var matches = LogQueryEvaluator.Filter(snap, filter);
        var slice = matches.TakeLast(Math.Clamp(limit, 1, 500)).ToList();
        return new { totalMatched = matches.Count, returned = slice.Count, events = slice };
    }

    private static object ToolRunPipeQuery(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var query = GetStr(args, "query") ?? "| top 10 Logger";
        return PipeQueryEngine.Execute(snap, query);
    }

    private static object ToolGetErrorSummary(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var runId = GetStr(args, "runId");
        int limit = GetInt(args, "limit", 25);
        var filter = new LogFilter
        {
            RunId = runId,
            Levels = new HashSet<LogSeverity> { LogSeverity.Error, LogSeverity.Fatal }
        };
        var errors = LogQueryEvaluator.Filter(snap, filter);
        var patterns = DrainPatternMiner.Mine(errors, 20);
        return new
        {
            errorCount = errors.Count,
            topPatterns = patterns,
            recentErrors = errors.TakeLast(Math.Clamp(limit, 1, 200)).ToList()
        };
    }

    private static object ToolGetPatterns(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var query = GetStr(args, "query");
        int max = GetInt(args, "maxPatterns", 50);
        var filtered = string.IsNullOrWhiteSpace(query)
            ? snap
            : LogQueryEvaluator.Filter(snap, new LogFilter { SearchQuery = query });
        return DrainPatternMiner.Mine(filtered, max);
    }

    private static object ToolBubbleUp(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var anomalyQ = GetStr(args, "anomalyQuery");
        var baselineQ = GetStr(args, "baselineQuery");
        var anomalyFilter = string.IsNullOrWhiteSpace(anomalyQ) ? null : new LogFilter { SearchQuery = anomalyQ };
        var baselineFilter = string.IsNullOrWhiteSpace(baselineQ) ? null : new LogFilter { SearchQuery = baselineQ };
        return BubbleUpAnalyzer.Analyze(snap, anomalyFilter, baselineFilter);
    }

    private static object ToolGetRunWaterfall(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var runId = GetStr(args, "runId");
        var traceId = GetStr(args, "traceId");
        return WaterfallAnalyzer.BuildWaterfall(snap, runId, traceId);
    }

    private static object ToolDiffRuns(IReadOnlyList<LogEvent> snap, JsonElement args)
    {
        var baseline = GetStr(args, "baselineRunId") ?? throw new ArgumentException("baselineRunId is required.");
        var target = GetStr(args, "targetRunId") ?? throw new ArgumentException("targetRunId is required.");
        return WaterfallAnalyzer.DiffRuns(snap, baseline, target);
    }

    private object ToolGetArtifactMetadata(JsonElement args)
    {
        long seq = GetLong(args, "seq", 0);
        if (seq <= 0 || !_store.TryGetBySequenceId(seq, out var evt) || evt is null)
            return new { found = false, seq };

        var items = evt.Artifacts.Select((a, idx) =>
        {
            var status = _artifactPolicy.ValidateLocalFile(a.Path, out var resolved, out var err);
            long? sizeBytes = status == ArtifactValidationStatus.Ok && File.Exists(resolved)
                ? new FileInfo(resolved).Length
                : null;
            return new
            {
                index = idx,
                a.Kind,
                a.Path,
                a.Label,
                a.MimeType,
                policyStatus = status.ToString(),
                sizeBytes,
                error = string.IsNullOrEmpty(err) ? null : err
            };
        }).ToList();

        return new { found = true, seq, evt.RunId, evt.Stage, artifacts = items };
    }

    private static object[] GetToolDefinitions() =>
    [
        new
        {
            name = "query_logs",
            description = "Query structured LogForge events using LogForge query syntax (SharpUnits, regex:/.../i, OR, has:screenshot, etc.).",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    query = new { type = "string" },
                    level = new { type = "string" },
                    runId = new { type = "string" },
                    limit = new { type = "integer" }
                }
            }
        },
        new
        {
            name = "run_pipe_query",
            description = "Run a pipe aggregation query (e.g. 'level>=warn | stats count(), p95(ElapsedMs) by Machine, Stage').",
            inputSchema = new
            {
                type = "object",
                properties = new { query = new { type = "string" } },
                required = new[] { "query" }
            }
        },
        new
        {
            name = "get_error_summary",
            description = "Summarize Error/Fatal events and clustered failure patterns, optionally scoped to a RunId.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    runId = new { type = "string" },
                    limit = new { type = "integer" }
                }
            }
        },
        new
        {
            name = "get_patterns",
            description = "Cluster log messages into Drain3-lite templates and highlight newly appearing patterns.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    query = new { type = "string" },
                    maxPatterns = new { type = "integer" }
                }
            }
        },
        new
        {
            name = "bubble_up",
            description = "Honeycomb-style BubbleUp root-cause diff comparing an anomaly query (default level>=error) against baseline.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    anomalyQuery = new { type = "string" },
                    baselineQuery = new { type = "string" }
                }
            }
        },
        new
        {
            name = "get_run_waterfall",
            description = "Build a chronological Gantt stage/span waterfall and detect unlogged dead-air gaps for a RunId or TraceId.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    runId = new { type = "string" },
                    traceId = new { type = "string" }
                }
            }
        },
        new
        {
            name = "diff_runs",
            description = "Compare per-stage latencies and errors between a baselineRunId and targetRunId to detect regressions.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    baselineRunId = new { type = "string" },
                    targetRunId = new { type = "string" }
                },
                required = new[] { "baselineRunId", "targetRunId" }
            }
        },
        new
        {
            name = "get_artifact_metadata",
            description = "Inspect attached screenshots, Playwright traces, and ArtifactPolicy status for a given SequenceId.",
            inputSchema = new
            {
                type = "object",
                properties = new { seq = new { type = "integer" } },
                required = new[] { "seq" }
            }
        },
        new
        {
            name = "investigate_incident",
            description = "One-call automated root-cause dossier combining EWMA change-point anomalies, BubbleUp dimensions, emerging Drain3 patterns, and causal trace edges.",
            inputSchema = new
            {
                type = "object",
                properties = new { }
            }
        },
        new
        {
            name = "find_similar_events",
            description = "Zero-dependency BM25 + 3-gram Jaccard semantic similarity search to find historical events similar to a target SequenceId.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    seq = new { type = "integer" },
                    top = new { type = "integer" }
                },
                required = new[] { "seq" }
            }
        }
    ];

    private static string? GetStr(JsonElement args, string name)
    {
        if (args.ValueKind != JsonValueKind.Object) return null;
        return args.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
    }

    private static int GetInt(JsonElement args, string name, int fallback)
    {
        if (args.ValueKind != JsonValueKind.Object) return fallback;
        return args.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var v) ? v : fallback;
    }

    private static long GetLong(JsonElement args, string name, long fallback)
    {
        if (args.ValueKind != JsonValueKind.Object) return fallback;
        return args.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt64(out var v) ? v : fallback;
    }

    private static string SerializeResult(JsonElement? id, object result)
    {
        var payload = new Dictionary<string, object?>
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id.HasValue ? JsonSerializer.Deserialize<object>(id.Value.GetRawText()) : null,
            ["result"] = result
        };
        return JsonSerializer.Serialize(payload, LogEventSerializer.JsonOptions);
    }

    private static string SerializeError(JsonElement? id, int code, string message)
    {
        var payload = new Dictionary<string, object?>
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id.HasValue ? JsonSerializer.Deserialize<object>(id.Value.GetRawText()) : null,
            ["error"] = new { code, message }
        };
        return JsonSerializer.Serialize(payload, LogEventSerializer.JsonOptions);
    }
}
