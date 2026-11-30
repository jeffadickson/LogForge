using System.Globalization;
using LogForge.Core.Models;
using LogForge.Core.Query;
using LogForge.Core.Units;

namespace LogForge.Core.Analytics;

public sealed record PipeQueryResult(
    IReadOnlyList<string> Columns,
    IReadOnlyList<Dictionary<string, object?>> Rows,
    int MatchedEvents,
    string ChartHint,
    long? TimeBucketMs);

/// <summary>
/// Seq/LogsQL-inspired pipe analytics engine supporting:
/// filter | stats count(), avg(f), sum(f), min(f), max(f), p50(f), p95(f), p99(f), uniq(f) [by f1, time(1m)]
/// | top N field | sort col [asc|desc] | limit N | where col>val
/// Automatically extracts SharpUnits siValue for physical quantity aggregations.
/// </summary>
public static class PipeQueryEngine
{
    public static bool HasPipeStages(string? rawQuery)
    {
        if (string.IsNullOrWhiteSpace(rawQuery)) return false;
        return SplitUnquotedPipes(rawQuery).Count > 1;
    }

    public static PipeQueryResult Execute(
        IReadOnlyList<LogEvent> events,
        string rawQuery,
        LogFilter? baseFilter = null)
    {
        ArgumentNullException.ThrowIfNull(events);
        var stages = SplitUnquotedPipes(rawQuery ?? string.Empty);
        var filterExpr = stages.Count > 0 ? stages[0].Trim() : string.Empty;

        var combinedFilter = baseFilter is null
            ? new LogFilter { SearchQuery = filterExpr }
            : new LogFilter
            {
                Levels = baseFilter.Levels,
                RunId = baseFilter.RunId,
                Machine = baseFilter.Machine,
                Application = baseFilter.Application,
                Logger = baseFilter.Logger,
                Stage = baseFilter.Stage,
                OnlyWithArtifacts = baseFilter.OnlyWithArtifacts,
                MinElapsedMs = baseFilter.MinElapsedMs,
                SinceUtc = baseFilter.SinceUtc,
                SearchQuery = string.IsNullOrWhiteSpace(baseFilter.SearchQuery)
                    ? filterExpr
                    : string.IsNullOrWhiteSpace(filterExpr)
                        ? baseFilter.SearchQuery
                        : $"{baseFilter.SearchQuery} {filterExpr}"
            };

        var matched = LogQueryEvaluator.Filter(events, combinedFilter);
        if (stages.Count <= 1)
        {
            var cols = new List<string> { "SequenceId", "TimestampUtc", "Level", "Machine", "RunId", "Stage", "ElapsedMs", "Logger", "Message" };
            var rows = matched.TakeLast(200).Select(e => new Dictionary<string, object?>
            {
                ["SequenceId"] = e.SequenceId,
                ["TimestampUtc"] = e.TimestampUtc,
                ["Level"] = e.Level.ToString(),
                ["Machine"] = e.Machine,
                ["RunId"] = e.RunId,
                ["Stage"] = e.Stage,
                ["ElapsedMs"] = e.ElapsedMs,
                ["Logger"] = e.Logger,
                ["Message"] = e.Message
            }).ToList();
            return new PipeQueryResult(cols, rows, matched.Count, "table", null);
        }

        List<string> columns = new();
        List<Dictionary<string, object?>> currentRows = new();
        string chartHint = "table";
        long? timeBucketMs = null;
        bool aggregated = false;

        for (int sIdx = 1; sIdx < stages.Count; sIdx++)
        {
            var stage = stages[sIdx].Trim();
            if (string.IsNullOrWhiteSpace(stage)) continue;

            if (stage.StartsWith("stats ", StringComparison.OrdinalIgnoreCase))
            {
                (columns, currentRows, timeBucketMs) = ExecuteStats(matched, stage[6..].Trim());
                chartHint = timeBucketMs.HasValue ? "line" : "bar";
                aggregated = true;
            }
            else if (stage.StartsWith("top ", StringComparison.OrdinalIgnoreCase))
            {
                var parts = stage[4..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                int n = 10;
                string field = "Logger";
                if (parts.Length >= 2 && int.TryParse(parts[0], out var parsedN))
                {
                    n = Math.Max(1, parsedN);
                    field = parts[1];
                }
                else if (parts.Length >= 1)
                {
                    field = parts[0];
                }
                (columns, currentRows, timeBucketMs) = ExecuteStats(matched, $"count() as count by {field}");
                currentRows = currentRows
                    .OrderByDescending(r => ToDouble(r.GetValueOrDefault("count")))
                    .Take(n)
                    .ToList();
                chartHint = "bar";
                aggregated = true;
            }
            else if (stage.StartsWith("sort ", StringComparison.OrdinalIgnoreCase))
            {
                if (!aggregated)
                {
                    (columns, currentRows) = EventsToRows(matched);
                    aggregated = true;
                }
                var parts = stage[5..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 1)
                {
                    var col = ResolveColumnName(columns, parts[0]);
                    bool desc = parts.Length < 2 || !parts[1].Equals("asc", StringComparison.OrdinalIgnoreCase);
                    currentRows = SortRows(currentRows, col, desc);
                }
            }
            else if (stage.StartsWith("limit ", StringComparison.OrdinalIgnoreCase) ||
                     stage.StartsWith("head ", StringComparison.OrdinalIgnoreCase))
            {
                if (!aggregated)
                {
                    (columns, currentRows) = EventsToRows(matched);
                    aggregated = true;
                }
                var numStr = stage.Split(' ', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(1);
                if (int.TryParse(numStr, out int n) && n >= 0)
                    currentRows = currentRows.Take(n).ToList();
            }
            else if (stage.StartsWith("where ", StringComparison.OrdinalIgnoreCase))
            {
                if (!aggregated)
                {
                    (columns, currentRows) = EventsToRows(matched);
                    aggregated = true;
                }
                currentRows = FilterRows(currentRows, stage[6..].Trim());
            }
        }

        return new PipeQueryResult(columns, currentRows, matched.Count, chartHint, timeBucketMs);
    }

    private sealed record AggSpec(string Func, string? Field, string Alias);

    private static (List<string> Columns, List<Dictionary<string, object?>> Rows, long? TimeBucketMs) ExecuteStats(
        IReadOnlyList<LogEvent> events,
        string expr)
    {
        string aggPart = expr;
        string byPart = string.Empty;
        int byIdx = IndexOfWordIgnoreCase(expr, " by ");
        if (byIdx >= 0)
        {
            aggPart = expr[..byIdx].Trim();
            byPart = expr[(byIdx + 4)..].Trim();
        }

        var aggs = ParseAggSpecs(aggPart);
        var groupFields = string.IsNullOrWhiteSpace(byPart)
            ? new List<string>()
            : byPart.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

        long? timeBucketMs = null;
        foreach (var gf in groupFields)
        {
            if (gf.StartsWith("time(", StringComparison.OrdinalIgnoreCase) && gf.EndsWith(')'))
            {
                timeBucketMs = ParseDurationMs(gf[5..^1]);
            }
        }

        var buckets = new Dictionary<string, (Dictionary<string, object?> KeyVals, List<LogEvent> Items)>(StringComparer.Ordinal);
        foreach (var evt in events)
        {
            var keyVals = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            var keyParts = new List<string>(groupFields.Count);
            foreach (var gf in groupFields)
            {
                object? val;
                if (gf.StartsWith("time(", StringComparison.OrdinalIgnoreCase) && gf.EndsWith(')') && timeBucketMs.HasValue)
                {
                    long ms = evt.TimestampUtc.ToUnixTimeMilliseconds();
                    long bMs = (ms / timeBucketMs.Value) * timeBucketMs.Value;
                    val = DateTimeOffset.FromUnixTimeMilliseconds(bMs).ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                    keyVals["time"] = val;
                }
                else
                {
                    val = ResolveEventValue(evt, gf) ?? "(none)";
                    keyVals[gf] = val;
                }
                keyParts.Add(Convert.ToString(val, CultureInfo.InvariantCulture) ?? "(none)");
            }

            var compositeKey = string.Join("\u001F", keyParts);
            if (!buckets.TryGetValue(compositeKey, out var bucket))
            {
                bucket = (keyVals, new List<LogEvent>());
                buckets[compositeKey] = bucket;
            }
            bucket.Items.Add(evt);
        }

        var columns = new List<string>();
        foreach (var gf in groupFields)
            columns.Add(gf.StartsWith("time(", StringComparison.OrdinalIgnoreCase) ? "time" : gf);
        foreach (var a in aggs)
            columns.Add(a.Alias);

        var rows = new List<Dictionary<string, object?>>(buckets.Count);
        foreach (var (_, bucket) in buckets)
        {
            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in bucket.KeyVals)
                row[kv.Key] = kv.Value;

            foreach (var agg in aggs)
                row[agg.Alias] = ComputeAggregate(agg, bucket.Items);

            rows.Add(row);
        }

        if (timeBucketMs.HasValue && columns.Contains("time"))
            rows = rows.OrderBy(r => Convert.ToString(r.GetValueOrDefault("time"), CultureInfo.InvariantCulture)).ToList();
        else if (aggs.Count > 0)
            rows = SortRows(rows, aggs[0].Alias, desc: true);

        return (columns, rows, timeBucketMs);
    }

    private static object? ComputeAggregate(AggSpec agg, List<LogEvent> items)
    {
        if (agg.Func == "count")
            return items.Count;

        if (agg.Func == "uniq")
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var it in items)
            {
                var v = agg.Field is null ? null : ResolveEventValue(it, agg.Field);
                if (v is not null) set.Add(Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty);
            }
            return set.Count;
        }

        var nums = new List<double>();
        foreach (var it in items)
        {
            if (agg.Field is null) continue;
            var v = ResolveEventValue(it, agg.Field);
            if (v is null) continue;
            if (SharpUnitsSupport.TryExtractQuantity(v, out var q) && q is not null)
                nums.Add(q.SiValue);
            else if (TryConvertDouble(v, out var d))
                nums.Add(d);
        }

        if (nums.Count == 0) return null;
        nums.Sort();
        return agg.Func switch
        {
            "sum" => Math.Round(nums.Sum(), 4),
            "avg" => Math.Round(nums.Average(), 4),
            "min" => Math.Round(nums[0], 4),
            "max" => Math.Round(nums[^1], 4),
            "p50" => Math.Round(Percentile(nums, 0.50), 4),
            "p95" => Math.Round(Percentile(nums, 0.95), 4),
            "p99" => Math.Round(Percentile(nums, 0.99), 4),
            _ => items.Count
        };
    }

    private static double Percentile(List<double> sorted, double p)
    {
        if (sorted.Count == 0) return 0;
        int idx = (int)Math.Ceiling(p * sorted.Count) - 1;
        return sorted[Math.Clamp(idx, 0, sorted.Count - 1)];
    }

    private static List<AggSpec> ParseAggSpecs(string aggPart)
    {
        var list = new List<AggSpec>();
        foreach (var raw in aggPart.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string expr = raw;
            string? alias = null;
            int asIdx = IndexOfWordIgnoreCase(raw, " as ");
            if (asIdx > 0)
            {
                expr = raw[..asIdx].Trim();
                alias = raw[(asIdx + 4)..].Trim();
            }

            int parenOpen = expr.IndexOf('(');
            int parenClose = expr.LastIndexOf(')');
            if (parenOpen > 0 && parenClose > parenOpen)
            {
                var fn = expr[..parenOpen].Trim().ToLowerInvariant();
                var field = expr[(parenOpen + 1)..parenClose].Trim();
                if (field == "*" || string.IsNullOrEmpty(field)) field = null;
                alias ??= field is null ? fn : $"{fn}_{field}";
                list.Add(new AggSpec(fn, field, alias));
            }
            else
            {
                list.Add(new AggSpec("count", null, alias ?? expr));
            }
        }
        if (list.Count == 0) list.Add(new AggSpec("count", null, "count"));
        return list;
    }

    private static List<string> SplitUnquotedPipes(string s)
    {
        var parts = new List<string>();
        bool inQuotes = false;
        int start = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '"') inQuotes = !inQuotes;
            else if (!inQuotes && s[i] == '|')
            {
                parts.Add(s[start..i]);
                start = i + 1;
            }
        }
        parts.Add(s[start..]);
        return parts;
    }

    private static int IndexOfWordIgnoreCase(string text, string word) =>
        text.IndexOf(word, StringComparison.OrdinalIgnoreCase);

    private static long ParseDurationMs(string raw)
    {
        var t = raw.Trim().ToLowerInvariant();
        if (t.EndsWith("ms") && long.TryParse(t[..^2], out var ms)) return Math.Max(100, ms);
        if (t.EndsWith('s') && long.TryParse(t[..^1], out var s)) return Math.Max(1000, s * 1000);
        if (t.EndsWith('m') && long.TryParse(t[..^1], out var m)) return Math.Max(1000, m * 60_000);
        if (t.EndsWith('h') && long.TryParse(t[..^1], out var h)) return Math.Max(1000, h * 3_600_000);
        return 60_000;
    }

    private static object? ResolveEventValue(LogEvent evt, string field)
    {
        switch (field.ToLowerInvariant())
        {
            case "level" or "lvl": return evt.Level.ToString();
            case "machine" or "host": return evt.Machine;
            case "runid" or "run": return evt.RunId;
            case "stage": return evt.Stage;
            case "logger": return evt.Logger;
            case "application" or "app": return evt.Application;
            case "elapsedms" or "elapsed": return evt.ElapsedMs;
            case "message" or "msg": return evt.Message;
            case "exception" or "ex": return evt.Exception;
            default:
                if (evt.Properties.TryGetValue(field, out var v)) return v;
                foreach (var kv in evt.Properties)
                {
                    if (string.Equals(kv.Key, field, StringComparison.OrdinalIgnoreCase))
                        return kv.Value;
                }
                return null;
        }
    }

    private static (List<string> Columns, List<Dictionary<string, object?>> Rows) EventsToRows(IReadOnlyList<LogEvent> events)
    {
        var cols = new List<string> { "SequenceId", "TimestampUtc", "Level", "Machine", "RunId", "Stage", "ElapsedMs", "Logger", "Message" };
        var rows = events.Select(e => new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["SequenceId"] = e.SequenceId,
            ["TimestampUtc"] = e.TimestampUtc,
            ["Level"] = e.Level.ToString(),
            ["Machine"] = e.Machine,
            ["RunId"] = e.RunId,
            ["Stage"] = e.Stage,
            ["ElapsedMs"] = e.ElapsedMs,
            ["Logger"] = e.Logger,
            ["Message"] = e.Message
        }).ToList();
        return (cols, rows);
    }

    private static List<Dictionary<string, object?>> SortRows(List<Dictionary<string, object?>> rows, string col, bool desc)
    {
        var ordered = desc
            ? rows.OrderByDescending(r => TryConvertDouble(r.GetValueOrDefault(col), out var d) ? d : double.MinValue)
                  .ThenByDescending(r => Convert.ToString(r.GetValueOrDefault(col), CultureInfo.InvariantCulture))
            : rows.OrderBy(r => TryConvertDouble(r.GetValueOrDefault(col), out var d) ? d : double.MaxValue)
                  .ThenBy(r => Convert.ToString(r.GetValueOrDefault(col), CultureInfo.InvariantCulture));
        return ordered.ToList();
    }

    private static List<Dictionary<string, object?>> FilterRows(List<Dictionary<string, object?>> rows, string cond)
    {
        string[] ops = [">=", "<=", "!=", "=", ">", "<", "~"];
        foreach (var op in ops)
        {
            int idx = cond.IndexOf(op, StringComparison.Ordinal);
            if (idx > 0 && idx < cond.Length - op.Length)
            {
                var key = cond[..idx].Trim();
                var expected = cond[(idx + op.Length)..].Trim().Trim('"');
                return rows.Where(r =>
                {
                    var val = r.GetValueOrDefault(key);
                    if (op is ">" or ">=" or "<" or "<=" && TryConvertDouble(val, out var a) && double.TryParse(expected, NumberStyles.Float, CultureInfo.InvariantCulture, out var b))
                    {
                        return op switch { ">" => a > b, ">=" => a >= b, "<" => a < b, "<=" => a <= b, _ => false };
                    }
                    var s = Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty;
                    return op switch
                    {
                        "=" => string.Equals(s, expected, StringComparison.OrdinalIgnoreCase),
                        "!=" => !string.Equals(s, expected, StringComparison.OrdinalIgnoreCase),
                        "~" => s.Contains(expected, StringComparison.OrdinalIgnoreCase),
                        _ => false
                    };
                }).ToList();
            }
        }
        return rows;
    }

    private static string ResolveColumnName(List<string> cols, string raw) =>
        cols.FirstOrDefault(c => string.Equals(c, raw, StringComparison.OrdinalIgnoreCase)) ?? raw;

    private static bool TryConvertDouble(object? v, out double d)
    {
        if (v is double dd) { d = dd; return true; }
        if (v is float ff) { d = ff; return true; }
        if (v is int ii) { d = ii; return true; }
        if (v is long ll) { d = ll; return true; }
        if (v is decimal mm) { d = (double)mm; return true; }
        return double.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out d);
    }

    private static double ToDouble(object? v) => TryConvertDouble(v, out var d) ? d : 0.0;
}
