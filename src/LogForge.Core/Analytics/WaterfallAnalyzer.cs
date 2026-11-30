using System.Globalization;
using LogForge.Core.Models;

namespace LogForge.Core.Analytics;

public sealed record WaterfallBar(
    string Id,
    string Stage,
    string Logger,
    string Machine,
    DateTimeOffset StartUtc,
    DateTimeOffset EndUtc,
    double StartOffsetMs,
    double DurationMs,
    int EventCount,
    int ErrorCount,
    int WarnCount,
    int ArtifactCount,
    long FirstSeq,
    long LastSeq,
    string? SpanId,
    string? ParentSpanId);

public sealed record WaterfallGap(
    double StartOffsetMs,
    double EndOffsetMs,
    double DurationMs,
    string BetweenStages);

public sealed record WaterfallReport(
    string? RunId,
    string? TraceId,
    DateTimeOffset? StartUtc,
    DateTimeOffset? EndUtc,
    double TotalDurationMs,
    IReadOnlyList<string> AvailableRuns,
    IReadOnlyList<WaterfallBar> Bars,
    IReadOnlyList<WaterfallGap> Gaps);

public sealed record StageDiffRow(
    string Stage,
    int BaselineCount,
    int TargetCount,
    double BaselineAvgMs,
    double TargetAvgMs,
    double BaselineMaxMs,
    double TargetMaxMs,
    double DeltaMs,
    double Ratio,
    int BaselineErrors,
    int TargetErrors,
    string Status);

public sealed record RunDiffReport(
    string BaselineRunId,
    string TargetRunId,
    double BaselineTotalMs,
    double TargetTotalMs,
    double TotalDeltaMs,
    IReadOnlyList<StageDiffRow> Stages);

/// <summary>
/// Builds chronological Gantt stage/span waterfalls from RunId/TraceId events
/// and computes Run-vs-Run stage latency regression diffs.
/// </summary>
public static class WaterfallAnalyzer
{
    public static WaterfallReport BuildWaterfall(
        IReadOnlyList<LogEvent> events,
        string? runId = null,
        string? traceId = null)
    {
        ArgumentNullException.ThrowIfNull(events);

        var availableRuns = events
            .Where(e => !string.IsNullOrWhiteSpace(e.RunId))
            .GroupBy(e => e.RunId!, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Max(x => x.TimestampUtc))
            .Select(g => g.Key)
            .ToList();

        string? selectedRun = runId;
        if (string.IsNullOrWhiteSpace(selectedRun) && string.IsNullOrWhiteSpace(traceId))
            selectedRun = availableRuns.FirstOrDefault();

        var filtered = events.Where(e =>
        {
            if (!string.IsNullOrWhiteSpace(traceId))
            {
                if (e.Properties.TryGetValue("TraceId", out var t) &&
                    string.Equals(Convert.ToString(t, CultureInfo.InvariantCulture), traceId, StringComparison.OrdinalIgnoreCase))
                    return true;
                return false;
            }
            if (!string.IsNullOrWhiteSpace(selectedRun))
                return string.Equals(e.RunId, selectedRun, StringComparison.OrdinalIgnoreCase);
            return true;
        }).OrderBy(e => e.TimestampUtc).ThenBy(e => e.SequenceId).ToList();

        if (filtered.Count == 0)
        {
            return new WaterfallReport(selectedRun, traceId, null, null, 0, availableRuns,
                Array.Empty<WaterfallBar>(), Array.Empty<WaterfallGap>());
        }

        // Group events into stage/span segments. If ElapsedMs is present on a completion event,
        // coalesce adjacent events of the same Stage/SpanId into one bar spanning [ts - elapsed .. ts].
        var groups = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);
        int syntheticIdx = 0;
        string? prevKey = null;
        int segmentOrdinal = 0;
        foreach (var e in filtered)
        {
            var spanId = GetProp(e, "SpanId");
            var stageName = !string.IsNullOrWhiteSpace(e.Stage) ? e.Stage! : e.Logger;
            string groupKey;
            if (!string.IsNullOrWhiteSpace(spanId))
            {
                groupKey = $"span:{spanId}";
            }
            else
            {
                if (!string.Equals(prevKey, stageName, StringComparison.OrdinalIgnoreCase))
                {
                    segmentOrdinal++;
                    prevKey = stageName;
                }
                groupKey = $"stage:{segmentOrdinal}:{stageName}";
            }

            if (!groups.TryGetValue(groupKey, out var list))
            {
                list = new List<LogEvent>();
                groups[groupKey] = list;
            }
            list.Add(e);
            syntheticIdx++;
        }

        var rawBars = new List<(DateTimeOffset Start, DateTimeOffset End, string Stage, List<LogEvent> Items, string? SpanId, string? ParentSpanId)>();
        foreach (var kv in groups)
        {
            var items = kv.Value;
            var first = items[0];
            var last = items[^1];
            DateTimeOffset minStart = first.TimestampUtc;
            DateTimeOffset maxEnd = last.TimestampUtc;

            foreach (var it in items)
            {
                if (it.ElapsedMs.HasValue && it.ElapsedMs.Value > 0)
                {
                    var inferredStart = it.TimestampUtc.AddMilliseconds(-it.ElapsedMs.Value);
                    if (inferredStart < minStart) minStart = inferredStart;
                }
                if (it.TimestampUtc < minStart) minStart = it.TimestampUtc;
                if (it.TimestampUtc > maxEnd) maxEnd = it.TimestampUtc;
            }

            if (maxEnd <= minStart)
                maxEnd = minStart.AddMilliseconds(1);

            var stageLabel = !string.IsNullOrWhiteSpace(last.Stage) ? last.Stage! : last.Logger;
            var spanId = GetProp(last, "SpanId");
            var parentSpanId = GetProp(last, "ParentSpanId");
            rawBars.Add((minStart, maxEnd, stageLabel, items, spanId, parentSpanId));
        }

        var globalStart = rawBars.Min(b => b.Start);
        var globalEnd = rawBars.Max(b => b.End);
        double totalMs = Math.Max(1.0, (globalEnd - globalStart).TotalMilliseconds);

        var ordered = rawBars.OrderBy(b => b.Start).ThenBy(b => b.Items[0].SequenceId).ToList();
        var bars = new List<WaterfallBar>(ordered.Count);
        for (int i = 0; i < ordered.Count; i++)
        {
            var b = ordered[i];
            double offset = Math.Max(0.0, (b.Start - globalStart).TotalMilliseconds);
            double dur = Math.Max(1.0, (b.End - b.Start).TotalMilliseconds);
            var rep = b.Items[^1];
            bars.Add(new WaterfallBar(
                Id: $"bar-{i + 1}",
                Stage: b.Stage,
                Logger: rep.Logger,
                Machine: rep.Machine,
                StartUtc: b.Start,
                EndUtc: b.End,
                StartOffsetMs: Math.Round(offset, 2),
                DurationMs: Math.Round(dur, 2),
                EventCount: b.Items.Count,
                ErrorCount: b.Items.Count(x => x.Level >= LogSeverity.Error),
                WarnCount: b.Items.Count(x => x.Level == LogSeverity.Warn),
                ArtifactCount: b.Items.Sum(x => x.Artifacts.Count),
                FirstSeq: b.Items.Min(x => x.SequenceId),
                LastSeq: b.Items.Max(x => x.SequenceId),
                SpanId: b.SpanId,
                ParentSpanId: b.ParentSpanId));
        }

        // Detect unlogged dead-air gaps (> 5% of total duration and > 10ms)
        var gaps = new List<WaterfallGap>();
        double coveredEndMs = bars[0].StartOffsetMs + bars[0].DurationMs;
        string prevStage = bars[0].Stage;
        for (int i = 1; i < bars.Count; i++)
        {
            var bar = bars[i];
            double gapMs = bar.StartOffsetMs - coveredEndMs;
            if (gapMs > 10.0 && gapMs > totalMs * 0.05)
            {
                gaps.Add(new WaterfallGap(
                    StartOffsetMs: Math.Round(coveredEndMs, 2),
                    EndOffsetMs: Math.Round(bar.StartOffsetMs, 2),
                    DurationMs: Math.Round(gapMs, 2),
                    BetweenStages: $"{prevStage} -> {bar.Stage}"));
            }
            double barEnd = bar.StartOffsetMs + bar.DurationMs;
            if (barEnd > coveredEndMs)
            {
                coveredEndMs = barEnd;
                prevStage = bar.Stage;
            }
        }

        return new WaterfallReport(
            RunId: selectedRun,
            TraceId: traceId,
            StartUtc: globalStart,
            EndUtc: globalEnd,
            TotalDurationMs: Math.Round(totalMs, 2),
            AvailableRuns: availableRuns,
            Bars: bars,
            Gaps: gaps);
    }

    public static RunDiffReport DiffRuns(
        IReadOnlyList<LogEvent> events,
        string baselineRunId,
        string targetRunId)
    {
        ArgumentNullException.ThrowIfNull(events);
        var baseWf = BuildWaterfall(events, runId: baselineRunId);
        var targWf = BuildWaterfall(events, runId: targetRunId);

        var baseByStage = AggregateByStage(events.Where(e => string.Equals(e.RunId, baselineRunId, StringComparison.OrdinalIgnoreCase)));
        var targByStage = AggregateByStage(events.Where(e => string.Equals(e.RunId, targetRunId, StringComparison.OrdinalIgnoreCase)));

        var allStages = new HashSet<string>(baseByStage.Keys, StringComparer.OrdinalIgnoreCase);
        allStages.UnionWith(targByStage.Keys);

        var rows = new List<StageDiffRow>(allStages.Count);
        foreach (var stage in allStages)
        {
            baseByStage.TryGetValue(stage, out var b);
            targByStage.TryGetValue(stage, out var t);

            double bAvg = b?.AvgMs ?? 0;
            double tAvg = t?.AvgMs ?? 0;
            double delta = tAvg - bAvg;
            double ratio = bAvg > 0.01 ? tAvg / bAvg : (tAvg > 0 ? 999.0 : 1.0);

            string status;
            if (b is null) status = "Added";
            else if (t is null) status = "Removed";
            else if (t.Errors > b.Errors) status = "NewError";
            else if (delta > Math.Max(20.0, bAvg * 0.25)) status = "Regression";
            else if (delta < -Math.Max(20.0, bAvg * 0.20)) status = "Improved";
            else status = "Stable";

            rows.Add(new StageDiffRow(
                Stage: stage,
                BaselineCount: b?.Count ?? 0,
                TargetCount: t?.Count ?? 0,
                BaselineAvgMs: Math.Round(bAvg, 2),
                TargetAvgMs: Math.Round(tAvg, 2),
                BaselineMaxMs: Math.Round(b?.MaxMs ?? 0, 2),
                TargetMaxMs: Math.Round(t?.MaxMs ?? 0, 2),
                DeltaMs: Math.Round(delta, 2),
                Ratio: Math.Round(ratio, 2),
                BaselineErrors: b?.Errors ?? 0,
                TargetErrors: t?.Errors ?? 0,
                Status: status));
        }

        var sorted = rows
            .OrderByDescending(r => r.Status is "NewError" or "Regression")
            .ThenByDescending(r => Math.Abs(r.DeltaMs))
            .ToList();

        return new RunDiffReport(
            BaselineRunId: baselineRunId,
            TargetRunId: targetRunId,
            BaselineTotalMs: baseWf.TotalDurationMs,
            TargetTotalMs: targWf.TotalDurationMs,
            TotalDeltaMs: Math.Round(targWf.TotalDurationMs - baseWf.TotalDurationMs, 2),
            Stages: sorted);
    }

    private sealed record StageStats(int Count, double AvgMs, double MaxMs, int Errors);

    private static Dictionary<string, StageStats> AggregateByStage(IEnumerable<LogEvent> events)
    {
        var map = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in events)
        {
            var key = !string.IsNullOrWhiteSpace(e.Stage) ? e.Stage! : e.Logger;
            if (!map.TryGetValue(key, out var list))
            {
                list = new List<LogEvent>();
                map[key] = list;
            }
            list.Add(e);
        }

        var result = new Dictionary<string, StageStats>(StringComparer.OrdinalIgnoreCase);
        foreach (var (stage, list) in map)
        {
            var el = list.Where(x => x.ElapsedMs.HasValue).Select(x => x.ElapsedMs!.Value).ToList();
            double avg = el.Count > 0 ? el.Average() : 0;
            double max = el.Count > 0 ? el.Max() : 0;
            int errs = list.Count(x => x.Level >= LogSeverity.Error);
            result[stage] = new StageStats(list.Count, avg, max, errs);
        }
        return result;
    }

    private static string? GetProp(LogEvent evt, string key)
    {
        if (evt.Properties.TryGetValue(key, out var v) && v is not null)
        {
            var s = Convert.ToString(v, CultureInfo.InvariantCulture);
            return string.IsNullOrWhiteSpace(s) ? null : s;
        }
        return null;
    }
}
