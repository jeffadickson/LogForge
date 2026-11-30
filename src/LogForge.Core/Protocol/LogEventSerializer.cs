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
            if (xmlEvents.Count > 0)
            {
                events = xmlEvents;
                return true;
            }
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
                if (TryParseSyslogLine(line, out var sysEvt) && sysEvt is not null)
                    parsed.Add(sysEvt);
                else
                    parsed.AddRange(ChainsawXmlParser.ParseEvents(line));
            }
            else if (TryParseNdjsonLine(line, out var evt) && evt is not null)
            {
                parsed.Add(evt);
            }
            else if (TryParseLogfmtLine(line, out var lfEvt) && lfEvt is not null)
            {
                parsed.Add(lfEvt);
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

        string message = TryGetString(root, out var msg, "message", "msg", "@m") && msg is not null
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

        // Full Serilog CLEF support: capture @tr (TraceId), @sp (SpanId), @mt (MessageTemplate),
        // and promote root-level CLEF properties into Properties.
        bool isClef = TryGetPropertyIgnoreCase(root, "@t", out _) ||
                      TryGetPropertyIgnoreCase(root, "@mt", out _) ||
                      TryGetPropertyIgnoreCase(root, "@l", out _);

        if (TryGetString(root, out var clefTraceId, "@tr", "traceId", "trace_id") && !string.IsNullOrWhiteSpace(clefTraceId))
            props.TryAdd("TraceId", clefTraceId);
        if (TryGetString(root, out var clefSpanId, "@sp", "spanId", "span_id") && !string.IsNullOrWhiteSpace(clefSpanId))
            props.TryAdd("SpanId", clefSpanId);
        if (TryGetString(root, out var clefTemplate, "@mt", "messageTemplate", "message_template") && !string.IsNullOrWhiteSpace(clefTemplate))
            props.TryAdd("MessageTemplate", clefTemplate);

        if (isClef)
        {
            foreach (var p in root.EnumerateObject())
            {
                if (p.Name.StartsWith('@')) continue;
                if (IsCanonicalEnvelopeField(p.Name)) continue;
                props.TryAdd(p.Name, UnwrapJsonValue(p.Value));
            }

            if (string.IsNullOrEmpty(message) && !string.IsNullOrWhiteSpace(clefTemplate))
                message = RenderMessageTemplate(clefTemplate, props);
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

    private static bool IsCanonicalEnvelopeField(string name) => name.ToLowerInvariant() switch
    {
        "sequenceid" or "sequence_id" or "timestamputc" or "timestamp" or "ts" or "time" or
        "level" or "lvl" or "severity" or "logger" or "category" or "source" or "sourcecontext" or
        "message" or "msg" or "messagetemplate" or "message_template" or "exception" or "ex" or "error" or
        "runid" or "run_id" or "run" or "machine" or "host" or "hostname" or
        "application" or "app" or "service" or "servicename" or "stage" or "phase" or
        "processid" or "pid" or "process_id" or "threadid" or "tid" or "thread_id" or
        "elapsedms" or "elapsed_ms" or "durationms" or "duration_ms" or
        "properties" or "props" or "fields" or "attributes" or "artifacts" or "attachments" => true,
        _ => false
    };

    private static string RenderMessageTemplate(string template, IReadOnlyDictionary<string, object?> props)
    {
        var sb = new System.Text.StringBuilder(template.Length + 32);
        int i = 0;
        while (i < template.Length)
        {
            if (template[i] == '{')
            {
                if (i + 1 < template.Length && template[i + 1] == '{')
                {
                    sb.Append('{');
                    i += 2;
                    continue;
                }
                int close = template.IndexOf('}', i + 1);
                if (close > i + 1)
                {
                    var rawToken = template[(i + 1)..close];
                    var name = rawToken.TrimStart('@', '$');
                    int colon = name.IndexOf(':');
                    if (colon > 0) name = name[..colon];
                    int comma = name.IndexOf(',');
                    if (comma > 0) name = name[..comma];
                    if (props.TryGetValue(name.Trim(), out var val) && val is not null)
                        sb.Append(Convert.ToString(val, CultureInfo.InvariantCulture));
                    else
                        sb.Append(template.AsSpan(i, close - i + 1));
                    i = close + 1;
                    continue;
                }
            }
            else if (template[i] == '}' && i + 1 < template.Length && template[i + 1] == '}')
            {
                sb.Append('}');
                i += 2;
                continue;
            }
            sb.Append(template[i]);
            i++;
        }
        return sb.ToString();
    }

    /// <summary>
    /// Parses a logfmt line (e.g. ts=2026-11-29T12:00:00Z level=info msg="Clip done" elapsed_ms=42.5).
    /// </summary>
    public static bool TryParseLogfmtLine(string? line, out LogEvent? evt)
    {
        evt = null;
        if (string.IsNullOrWhiteSpace(line))
            return false;

        var s = line.Trim();
        if (s.StartsWith('{') || s.StartsWith('<'))
            return false;

        var pairs = new List<(string Key, string Value)>();
        int i = 0;
        while (i < s.Length)
        {
            while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
            if (i >= s.Length) break;

            int eq = s.IndexOf('=', i);
            if (eq <= i) return false;
            var key = s[i..eq].Trim();
            if (key.Length == 0 || key.Any(char.IsWhiteSpace)) return false;
            i = eq + 1;

            string val;
            if (i < s.Length && s[i] == '"')
            {
                i++;
                var sb = new System.Text.StringBuilder();
                while (i < s.Length && s[i] != '"')
                {
                    if (s[i] == '\\' && i + 1 < s.Length)
                    {
                        i++;
                        sb.Append(s[i] switch { 'n' => '\n', 't' => '\t', 'r' => '\r', _ => s[i] });
                    }
                    else
                    {
                        sb.Append(s[i]);
                    }
                    i++;
                }
                if (i < s.Length && s[i] == '"') i++;
                val = sb.ToString();
            }
            else
            {
                int start = i;
                while (i < s.Length && !char.IsWhiteSpace(s[i])) i++;
                val = s[start..i];
            }
            pairs.Add((key, val));
        }

        if (pairs.Count < 2)
            return false;

        var ts = DateTimeOffset.UtcNow;
        var level = LogSeverity.Info;
        string logger = "App";
        string message = string.Empty;
        string? exception = null;
        string? runId = null;
        string? machine = null;
        string? app = null;
        string? stage = null;
        double? elapsedMs = null;
        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        foreach (var (k, v) in pairs)
        {
            switch (k.ToLowerInvariant())
            {
                case "ts" or "time" or "timestamp" or "timestamputc":
                    if (DateTimeOffset.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsedTs))
                        ts = parsedTs.ToUniversalTime();
                    break;
                case "level" or "lvl" or "severity":
                    level = LogSeverityExtensions.Parse(v, LogSeverity.Info);
                    break;
                case "msg" or "message":
                    message = v;
                    break;
                case "logger" or "component" or "caller" or "source":
                    if (!string.IsNullOrWhiteSpace(v)) logger = v;
                    break;
                case "err" or "error" or "exception":
                    exception = v;
                    break;
                case "runid" or "run_id" or "run":
                    runId = v;
                    break;
                case "machine" or "host" or "hostname":
                    machine = v;
                    break;
                case "app" or "application" or "service":
                    app = v;
                    break;
                case "stage" or "phase":
                    stage = v;
                    break;
                case "elapsedms" or "elapsed_ms" or "dur_ms" or "duration_ms":
                    if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var d))
                        elapsedMs = d;
                    break;
                default:
                    if (long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l))
                        props[k] = l;
                    else if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var dbl))
                        props[k] = dbl;
                    else if (bool.TryParse(v, out var b))
                        props[k] = b;
                    else
                        props[k] = v;
                    break;
            }
        }

        evt = NormalizeWithPromotedFields(new LogEvent
        {
            TimestampUtc = ts,
            Level = level,
            Logger = logger,
            Message = message,
            Exception = exception,
            RunId = runId,
            Machine = string.IsNullOrWhiteSpace(machine) ? Environment.MachineName : machine,
            Application = app,
            Stage = stage,
            ElapsedMs = elapsedMs,
            Properties = new ReadOnlyDictionary<string, object?>(props)
        });
        return true;
    }

    /// <summary>
    /// Parses RFC 5424 and RFC 3164 Syslog lines (e.g. "&lt;134&gt;1 2026-11-29T12:00:00Z host app 123 ID47 - Message").
    /// </summary>
    public static bool TryParseSyslogLine(string? line, out LogEvent? evt)
    {
        evt = null;
        if (string.IsNullOrWhiteSpace(line))
            return false;

        var s = line.Trim();
        if (!s.StartsWith('<')) return false;
        if (s.StartsWith("<log4j:", StringComparison.OrdinalIgnoreCase) || s.StartsWith("<event", StringComparison.OrdinalIgnoreCase))
            return false;

        int closePri = s.IndexOf('>');
        if (closePri <= 1 || closePri > 5) return false;
        if (!int.TryParse(s.AsSpan(1, closePri - 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out int pri) || pri < 0)
            return false;

        int sevCode = pri & 0x7;
        int facility = pri >> 3;
        var level = sevCode switch
        {
            0 or 1 or 2 => LogSeverity.Fatal,
            3 => LogSeverity.Error,
            4 => LogSeverity.Warn,
            5 or 6 => LogSeverity.Info,
            7 => LogSeverity.Debug,
            _ => LogSeverity.Info
        };

        var rest = s[(closePri + 1)..].TrimStart();
        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["SyslogFacility"] = facility,
            ["SyslogSeverity"] = sevCode
        };

        // RFC 5424: starts with "1 "
        if (rest.StartsWith("1 ", StringComparison.Ordinal))
        {
            var parts = rest[2..].Split(' ', 6, StringSplitOptions.None);
            if (parts.Length >= 5)
            {
                var ts = DateTimeOffset.UtcNow;
                if (parts[0] != "-" && DateTimeOffset.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
                    ts = parsed.ToUniversalTime();
                var host = parts[1] == "-" ? Environment.MachineName : parts[1];
                var app = parts[2] == "-" ? "syslog" : parts[2];
                int? pid = parts[3] != "-" && int.TryParse(parts[3], out var p) ? p : null;
                if (parts[4] != "-") props["MsgId"] = parts[4];
                var tail = parts.Length > 5 ? parts[5] : string.Empty;
                var msg = tail;
                if (tail.StartsWith("- ", StringComparison.Ordinal))
                    msg = tail[2..];
                else if (tail.StartsWith('['))
                {
                    int sdEnd = tail.IndexOf("] ", StringComparison.Ordinal);
                    if (sdEnd > 0)
                    {
                        props["StructuredData"] = tail[..(sdEnd + 1)];
                        msg = tail[(sdEnd + 2)..];
                    }
                }

                evt = new LogEvent
                {
                    TimestampUtc = ts,
                    Level = level,
                    Logger = app,
                    Application = app,
                    Machine = host,
                    ProcessId = pid,
                    Message = msg,
                    Properties = new ReadOnlyDictionary<string, object?>(props)
                };
                return true;
            }
        }

        // RFC 3164 fallback: "Mon DD HH:MM:SS HOST TAG: MSG"
        int colon = rest.IndexOf(": ", StringComparison.Ordinal);
        if (colon > 0)
        {
            var header = rest[..colon];
            var msg = rest[(colon + 2)..];
            var hParts = header.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string host = hParts.Length >= 4 ? hParts[3] : Environment.MachineName;
            string tag = hParts.Length >= 5 ? hParts[4] : "syslog";
            int? pid = null;
            int brOpen = tag.IndexOf('[');
            int brClose = tag.IndexOf(']');
            if (brOpen > 0 && brClose > brOpen)
            {
                if (int.TryParse(tag.AsSpan(brOpen + 1, brClose - brOpen - 1), out var p))
                    pid = p;
                tag = tag[..brOpen];
            }
            evt = new LogEvent
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                Level = level,
                Logger = tag,
                Application = tag,
                Machine = host,
                ProcessId = pid,
                Message = msg,
                Properties = new ReadOnlyDictionary<string, object?>(props)
            };
            return true;
        }

        return false;
    }
}
