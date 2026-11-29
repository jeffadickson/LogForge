using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using LogForge.Core.Models;

namespace LogForge.Core.Protocol;

/// <summary>
/// Canonical NDJSON serializer/deserializer and property/artifact promoter.
/// </summary>
public static class LogEventSerializer
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string SerializeNdjsonLine(LogEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        return JsonSerializer.Serialize(evt, JsonOptions);
    }

    public static bool TryParsePayload(string? payload, out IReadOnlyList<LogEvent> events)
    {
        if (string.IsNullOrWhiteSpace(payload))
        {
            events = Array.Empty<LogEvent>();
            return false;
        }

        var trimmed = payload.Trim();
        if (trimmed.StartsWith('<'))
        {
            var xmlEvents = ChainsawXmlParser.ParseEvents(trimmed);
            events = xmlEvents;
            return xmlEvents.Count > 0;
        }

        if (trimmed.StartsWith('['))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    var list = new List<LogEvent>();
                    foreach (var el in doc.RootElement.EnumerateArray())
                    {
                        if (TryFromJsonElement(el, out var evt) && evt is not null)
                            list.Add(evt);
                    }
                    events = list;
                    return list.Count > 0;
                }
            }
            catch
            {
                events = Array.Empty<LogEvent>();
                return false;
            }
        }

        var lines = trimmed.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var parsed = new List<LogEvent>(lines.Length);
        foreach (var line in lines)
        {
            if (line.StartsWith('<'))
            {
                parsed.AddRange(ChainsawXmlParser.ParseEvents(line));
            }
            else if (TryParseNdjsonLine(line, out var evt) && evt is not null)
            {
                parsed.Add(evt);
            }
        }

        events = parsed;
        return parsed.Count > 0;
    }

    public static bool TryParseNdjsonLine(string? line, out LogEvent? evt)
    {
        evt = null;
        if (string.IsNullOrWhiteSpace(line))
            return false;

        try
        {
            using var doc = JsonDocument.Parse(line);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return false;

            return TryFromJsonElement(doc.RootElement, out evt);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryFromJsonElement(JsonElement root, out LogEvent? evt)
    {
        evt = null;
        if (root.ValueKind != JsonValueKind.Object)
            return false;

        long seqId = TryGetLong(root, out var sVal, "sequenceId", "sequence_id") && sVal > 0 ? sVal : 0;
        DateTimeOffset ts = DateTimeOffset.UtcNow;
        if (TryGetString(root, out var tsStr, "timestampUtc", "timestamp", "ts", "@t", "time") &&
            DateTimeOffset.TryParse(tsStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsedTs))
        {
            ts = parsedTs.ToUniversalTime();
        }

        var level = LogSeverity.Info;
        if (TryGetString(root, out var lvlStr, "level", "lvl", "severity", "@l"))
        {
            level = LogSeverityExtensions.Parse(lvlStr, LogSeverity.Info);
        }
        else if (TryGetInt(root, out var lvlNum, "level", "lvl", "severity"))
        {
            level = Enum.IsDefined(typeof(LogSeverity), lvlNum) ? (LogSeverity)lvlNum : LogSeverity.Info;
        }

        string logger = TryGetString(root, out var lgr, "logger", "category", "source", "sourceContext") && !string.IsNullOrWhiteSpace(lgr)
            ? lgr
            : "App";

        string message = TryGetString(root, out var msg, "message", "msg", "@m", "@mt") && msg is not null
            ? msg
            : string.Empty;

        TryGetString(root, out var exception, "exception", "ex", "error", "@x");
        TryGetString(root, out var runId, "runId", "run_id", "run");
        TryGetString(root, out var machine, "machine", "host", "hostname");
        TryGetString(root, out var app, "application", "app", "service", "serviceName");
        TryGetString(root, out var stage, "stage", "phase");

        int? pid = TryGetInt(root, out var pVal, "processId", "pid", "process_id") ? pVal : null;
        int? tid = TryGetInt(root, out var tVal, "threadId", "tid", "thread_id") ? tVal : null;
        double? elapsedMs = TryGetDouble(root, out var elVal, "elapsedMs", "elapsed_ms", "durationMs", "duration_ms") ? elVal : null;

        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (TryGetObject(root, out var propsObj, "properties", "props", "fields", "attributes"))
        {
            foreach (var p in propsObj.EnumerateObject())
            {
                props[p.Name] = UnwrapJsonValue(p.Value);
            }
        }

        var artifacts = new List<LogArtifact>();
        if (TryGetArray(root, out var artArr, "artifacts", "attachments"))
        {
            foreach (var item in artArr.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                TryGetString(item, out var kind, "kind", "type");
                TryGetString(item, out var path, "path", "file", "url", "href");
                TryGetString(item, out var label, "label", "name", "title");
                TryGetString(item, out var mime, "mimeType", "mime_type", "contentType");
                if (!string.IsNullOrWhiteSpace(path))
                {
                    var k = string.IsNullOrWhiteSpace(kind) ? LogArtifact.KindFile : kind.Trim().ToLowerInvariant();
                    artifacts.Add(new LogArtifact(k, path, label, mime ?? LogArtifact.InferMimeType(k, path)));
                }
            }
        }

        evt = NormalizeWithPromotedFields(new LogEvent
        {
            SequenceId = seqId,
            TimestampUtc = ts,
            Level = level,
            Logger = logger,
            Message = message,
            Exception = exception,
            RunId = runId,
            Machine = string.IsNullOrWhiteSpace(machine) ? Environment.MachineName : machine,
            Application = app,
            ProcessId = pid,
            ThreadId = tid,
            Stage = stage,
            ElapsedMs = elapsedMs,
            Properties = new ReadOnlyDictionary<string, object?>(props),
            Artifacts = artifacts
        });

        return true;
    }

    /// <summary>
    /// Promotes convention properties (RunId, Machine, Stage, ElapsedMs, ScreenshotPath, TracePath, etc.)
    /// into top-level LogEvent fields and LogArtifact entries.
    /// </summary>
    public static LogEvent NormalizeWithPromotedFields(LogEvent evt)
    {
        var props = evt.Properties;
        string? runId = evt.RunId ?? GetPropString(props, "RunId", "run_id", "run");
        string? machine = string.IsNullOrWhiteSpace(evt.Machine)
            ? (GetPropString(props, "Machine", "machine", "Host", "host") ?? Environment.MachineName)
            : evt.Machine;
        string? app = evt.Application ?? GetPropString(props, "Application", "application", "App", "app", "Service", "service.name");
        string? stage = evt.Stage ?? GetPropString(props, "Stage", "stage", "Phase", "phase");
        double? elapsedMs = evt.ElapsedMs ?? GetPropDouble(props, "ElapsedMs", "elapsed_ms", "DurationMs", "duration_ms");

        var artifacts = new List<LogArtifact>(evt.Artifacts);
        var seen = new HashSet<string>(artifacts.Select(a => $"{a.Kind}|{a.Path}"), StringComparer.OrdinalIgnoreCase);

        void TryAddArtifact(string kind, string? path, string? label = null)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            var key = $"{kind}|{path}";
            if (seen.Add(key))
            {
                artifacts.Add(new LogArtifact(kind, path, label, LogArtifact.InferMimeType(kind, path)));
            }
        }

        TryAddArtifact(LogArtifact.KindScreenshot, GetPropString(props, "ScreenshotPath", "Screenshot", "screenshot_path", "screenshot", "ImagePath"), "Screenshot");
        TryAddArtifact(LogArtifact.KindPlaywrightTrace, GetPropString(props, "PlaywrightTrace", "TracePath", "PlaywrightTracePath", "trace_path", "playwright_trace"), "Playwright Trace");
        TryAddArtifact(LogArtifact.KindFile, GetPropString(props, "ArtifactPath", "artifact_path"), "Artifact");

        return evt with
        {
            RunId = runId,
            Machine = machine,
            Application = app,
            Stage = stage,
            ElapsedMs = elapsedMs,
            Artifacts = artifacts
        };
    }

    private static string? GetPropString(IReadOnlyDictionary<string, object?> props, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (props.TryGetValue(k, out var val) && val is not null)
            {
                var s = Convert.ToString(val, CultureInfo.InvariantCulture);
                if (!string.IsNullOrWhiteSpace(s))
                    return s;
            }
        }
        return null;
    }

    private static double? GetPropDouble(IReadOnlyDictionary<string, object?> props, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (props.TryGetValue(k, out var val) && val is not null)
            {
                if (val is double d) return d;
                if (val is float f) return f;
                if (val is int i) return i;
                if (val is long l) return l;
                if (double.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out var parsed))
                    return parsed;
            }
        }
        return null;
    }

    public static object? UnwrapJsonValue(JsonElement el) => el.ValueKind switch
    {
        JsonValueKind.String => el.GetString(),
        JsonValueKind.Number => el.TryGetInt64(out var l) ? l : el.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        JsonValueKind.Object => UnwrapJsonObject(el),
        JsonValueKind.Array => el.EnumerateArray().Select(UnwrapJsonValue).ToList(),
        _ => el.GetRawText()
    };

    private static Dictionary<string, object?> UnwrapJsonObject(JsonElement el)
    {
        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in el.EnumerateObject())
            dict[p.Name] = UnwrapJsonValue(p.Value);
        return dict;
    }

    private static bool TryGetString(JsonElement obj, out string? value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                value = prop.GetString();
                return true;
            }
        }
        value = null;
        return false;
    }

    private static bool TryGetInt(JsonElement obj, out int value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out value))
                return true;
        }
        value = 0;
        return false;
    }

    private static bool TryGetLong(JsonElement obj, out long value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out value))
                return true;
        }
        value = 0;
        return false;
    }

    private static bool TryGetDouble(JsonElement obj, out double value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetDouble(out value))
                return true;
        }
        value = 0;
        return false;
    }

    private static bool TryGetObject(JsonElement obj, out JsonElement value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out value) && value.ValueKind == JsonValueKind.Object)
                return true;
        }
        value = default;
        return false;
    }

    private static bool TryGetArray(JsonElement obj, out JsonElement value, params string[] names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out value) && value.ValueKind == JsonValueKind.Array)
                return true;
        }
        value = default;
        return false;
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value))
            return true;

        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }
        value = default;
        return false;
    }
}
