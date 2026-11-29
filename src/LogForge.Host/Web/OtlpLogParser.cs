using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using LogForge.Core.Models;
using LogForge.Core.Protocol;

namespace LogForge.Host.Web;

/// <summary>
/// Lightweight parser for OpenTelemetry OTLP/HTTP JSON log payloads (POST /v1/logs).
/// </summary>
public static class OtlpLogParser
{
    public static IReadOnlyList<LogEvent> ParseOtlpJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return Array.Empty<LogEvent>();

        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object ||
            !doc.RootElement.TryGetProperty("resourceLogs", out var resourceLogs) ||
            resourceLogs.ValueKind != JsonValueKind.Array)
            return Array.Empty<LogEvent>();

        var results = new List<LogEvent>();
        foreach (var rl in resourceLogs.EnumerateArray())
        {
            if (rl.ValueKind != JsonValueKind.Object) continue;
            var resourceProps = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            if (rl.TryGetProperty("resource", out var res) && res.ValueKind == JsonValueKind.Object &&
                res.TryGetProperty("attributes", out var rAttrs))
            {
                ReadAttributes(rAttrs, resourceProps);
            }

            if (!rl.TryGetProperty("scopeLogs", out var scopeLogs) || scopeLogs.ValueKind != JsonValueKind.Array)
                continue;

            foreach (var sl in scopeLogs.EnumerateArray())
            {
                if (sl.ValueKind != JsonValueKind.Object) continue;
                string scopeName = "OTLP";
                if (sl.TryGetProperty("scope", out var sc) && sc.ValueKind == JsonValueKind.Object &&
                    sc.TryGetProperty("name", out var sn) && sn.ValueKind == JsonValueKind.String)
                    scopeName = sn.GetString() ?? "OTLP";

                if (!sl.TryGetProperty("logRecords", out var records) || records.ValueKind != JsonValueKind.Array)
                    continue;

                foreach (var rec in records.EnumerateArray())
                {
                    if (rec.ValueKind != JsonValueKind.Object) continue;
                    var props = new Dictionary<string, object?>(resourceProps, StringComparer.OrdinalIgnoreCase);
                    if (rec.TryGetProperty("attributes", out var lAttrs))
                        ReadAttributes(lAttrs, props);

                    DateTimeOffset ts = DateTimeOffset.UtcNow;
                    if (rec.TryGetProperty("timeUnixNano", out var nanoEl))
                    {
                        long nanos = nanoEl.ValueKind == JsonValueKind.String && long.TryParse(nanoEl.GetString(), out var parsed)
                            ? parsed
                            : (nanoEl.ValueKind == JsonValueKind.Number && nanoEl.TryGetInt64(out var num) ? num : 0);
                        ts = SafeUnixNanosToTimestamp(nanos);
                    }

                    LogSeverity level = LogSeverity.Info;
                    if (rec.TryGetProperty("severityText", out var sevText) && sevText.ValueKind == JsonValueKind.String)
                        level = LogSeverityExtensions.Parse(sevText.GetString(), LogSeverity.Info);
                    else if (rec.TryGetProperty("severityNumber", out var sevNum) && sevNum.TryGetInt32(out var sNum))
                        level = MapOtlpSeverityNumber(sNum);

                    string message = string.Empty;
                    if (rec.TryGetProperty("body", out var bodyEl))
                        message = Convert.ToString(UnwrapAnyValue(bodyEl), CultureInfo.InvariantCulture) ?? string.Empty;

                    string? runId = props.TryGetValue("run.id", out var rVal) ? Convert.ToString(rVal, CultureInfo.InvariantCulture) : null;
                    string? machine = props.TryGetValue("host.name", out var hVal) ? Convert.ToString(hVal, CultureInfo.InvariantCulture) : null;
                    string? app = props.TryGetValue("service.name", out var aVal) ? Convert.ToString(aVal, CultureInfo.InvariantCulture) : null;

                    var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
                    {
                        TimestampUtc = ts,
                        Level = level,
                        Logger = scopeName,
                        Message = message,
                        RunId = runId,
                        Machine = string.IsNullOrWhiteSpace(machine) ? Environment.MachineName : machine,
                        Application = app,
                        Properties = new ReadOnlyDictionary<string, object?>(props)
                    });

                    results.Add(evt);
                }
            }
        }

        return results;
    }

    private static void ReadAttributes(JsonElement attrs, Dictionary<string, object?> target)
    {
        if (attrs.ValueKind != JsonValueKind.Array) return;
        foreach (var item in attrs.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            if (item.TryGetProperty("key", out var kEl) && kEl.ValueKind == JsonValueKind.String &&
                item.TryGetProperty("value", out var vEl))
            {
                var k = kEl.GetString();
                if (!string.IsNullOrWhiteSpace(k))
                    target[k] = UnwrapAnyValue(vEl);
            }
        }
    }

    private static object? UnwrapAnyValue(JsonElement anyVal)
    {
        if (anyVal.ValueKind != JsonValueKind.Object)
            return LogEventSerializer.UnwrapJsonValue(anyVal);

        if (anyVal.TryGetProperty("stringValue", out var sv))
            return sv.ValueKind == JsonValueKind.String ? sv.GetString() : sv.GetRawText();
        if (anyVal.TryGetProperty("intValue", out var iv))
            return iv.ValueKind == JsonValueKind.String && long.TryParse(iv.GetString(), out var l) ? l : LogEventSerializer.UnwrapJsonValue(iv);
        if (anyVal.TryGetProperty("doubleValue", out var dv) && dv.ValueKind == JsonValueKind.Number && dv.TryGetDouble(out var d))
            return d;
        if (anyVal.TryGetProperty("boolValue", out var bv) && bv.ValueKind is JsonValueKind.True or JsonValueKind.False)
            return bv.GetBoolean();
        return anyVal.GetRawText();
    }

    private static DateTimeOffset SafeUnixNanosToTimestamp(long nanos)
    {
        if (nanos <= 0) return DateTimeOffset.UtcNow;
        long ticks = nanos / 100;
        long maxDelta = DateTimeOffset.MaxValue.Ticks - DateTimeOffset.UnixEpoch.Ticks;
        if (ticks > maxDelta) return DateTimeOffset.MaxValue;
        return DateTimeOffset.UnixEpoch.AddTicks(ticks);
    }

    private static LogSeverity MapOtlpSeverityNumber(int num) => num switch
    {
        <= 4 => LogSeverity.Trace,
        <= 8 => LogSeverity.Debug,
        <= 12 => LogSeverity.Info,
        <= 16 => LogSeverity.Warn,
        <= 20 => LogSeverity.Error,
        _ => LogSeverity.Fatal
    };
}
