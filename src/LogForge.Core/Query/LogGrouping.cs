using LogForge.Core.Models;

namespace LogForge.Core.Query;

public sealed record GroupSummary(
    string Key,
    string Machine,
    string? RunId,
    int EventCount,
    int ErrorCount,
    int WarnCount,
    int ArtifactCount,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc);

public sealed record MachineRunTree(
    string Machine,
    int EventCount,
    int ErrorCount,
    int WarnCount,
    IReadOnlyList<GroupSummary> Runs);

public static class LogGrouping
{
    public static IReadOnlyList<GroupSummary> Summarize(IEnumerable<LogEvent> events, GroupByMode mode)
    {
        if (mode == GroupByMode.None)
            return Array.Empty<GroupSummary>();

        var buckets = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);
        foreach (var evt in events)
        {
            var key = GetGroupKey(evt, mode);
            if (!buckets.TryGetValue(key, out var list))
            {
                list = new List<LogEvent>();
                buckets[key] = list;
            }
            list.Add(evt);
        }

        var summaries = new List<GroupSummary>(buckets.Count);
        foreach (var (key, items) in buckets)
        {
            var first = items[0];
            summaries.Add(new GroupSummary(
                Key: key,
                Machine: first.Machine,
                RunId: mode is GroupByMode.RunId or GroupByMode.MachineAndRun ? first.RunId : null,
                EventCount: items.Count,
                ErrorCount: items.Count(e => e.Level >= LogSeverity.Error),
                WarnCount: items.Count(e => e.Level == LogSeverity.Warn),
                ArtifactCount: items.Sum(e => e.Artifacts.Count),
                FirstSeenUtc: items.Min(e => e.TimestampUtc),
                LastSeenUtc: items.Max(e => e.TimestampUtc)));
        }

        return summaries
            .OrderByDescending(s => s.LastSeenUtc)
            .ToList();
    }

    public static IReadOnlyList<MachineRunTree> BuildMachineRunTree(IEnumerable<LogEvent> events)
    {
        var byMachine = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);
        foreach (var evt in events)
        {
            var machine = string.IsNullOrWhiteSpace(evt.Machine) ? "(unknown)" : evt.Machine;
            if (!byMachine.TryGetValue(machine, out var list))
            {
                list = new List<LogEvent>();
                byMachine[machine] = list;
            }
            list.Add(evt);
        }

        var result = new List<MachineRunTree>(byMachine.Count);
        foreach (var (machine, mEvents) in byMachine.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var byRun = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);
            foreach (var evt in mEvents)
            {
                var run = string.IsNullOrWhiteSpace(evt.RunId) ? "(no-run)" : evt.RunId;
                if (!byRun.TryGetValue(run, out var runList))
                {
                    runList = new List<LogEvent>();
                    byRun[run] = runList;
                }
                runList.Add(evt);
            }

            var runs = byRun
                .Select(kv => new GroupSummary(
                    Key: kv.Key,
                    Machine: machine,
                    RunId: kv.Key == "(no-run)" ? null : kv.Key,
                    EventCount: kv.Value.Count,
                    ErrorCount: kv.Value.Count(e => e.Level >= LogSeverity.Error),
                    WarnCount: kv.Value.Count(e => e.Level == LogSeverity.Warn),
                    ArtifactCount: kv.Value.Sum(e => e.Artifacts.Count),
                    FirstSeenUtc: kv.Value.Min(e => e.TimestampUtc),
                    LastSeenUtc: kv.Value.Max(e => e.TimestampUtc)))
                .OrderByDescending(r => r.LastSeenUtc)
                .ToList();

            result.Add(new MachineRunTree(
                Machine: machine,
                EventCount: mEvents.Count,
                ErrorCount: mEvents.Count(e => e.Level >= LogSeverity.Error),
                WarnCount: mEvents.Count(e => e.Level == LogSeverity.Warn),
                Runs: runs));
        }

        return result;
    }

    public static string GetGroupKey(LogEvent evt, GroupByMode mode) => mode switch
    {
        GroupByMode.RunId => string.IsNullOrWhiteSpace(evt.RunId) ? "(no-run)" : evt.RunId,
        GroupByMode.Machine => string.IsNullOrWhiteSpace(evt.Machine) ? "(unknown)" : evt.Machine,
        GroupByMode.MachineAndRun => $"{(string.IsNullOrWhiteSpace(evt.Machine) ? "(unknown)" : evt.Machine)} / {(string.IsNullOrWhiteSpace(evt.RunId) ? "(no-run)" : evt.RunId)}",
        GroupByMode.Stage => string.IsNullOrWhiteSpace(evt.Stage) ? "(no-stage)" : evt.Stage,
        GroupByMode.Application => string.IsNullOrWhiteSpace(evt.Application) ? "(no-app)" : evt.Application,
        _ => "All"
    };

    public static LogMetrics ComputeMetrics(IReadOnlyList<LogEvent> events)
    {
        var levelCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var lvl in Enum.GetValues<LogSeverity>())
            levelCounts[lvl.ToString()] = 0;

        var elapsed = new List<double>();
        var stageMap = new Dictionary<string, (int Count, int Errors, List<double> Ms)>(StringComparer.OrdinalIgnoreCase);
        var loggerMap = new Dictionary<string, (int Count, int Errors)>(StringComparer.OrdinalIgnoreCase);

        foreach (var evt in events)
        {
            levelCounts[evt.Level.ToString()] = levelCounts.GetValueOrDefault(evt.Level.ToString()) + 1;
            if (evt.ElapsedMs.HasValue)
                elapsed.Add(evt.ElapsedMs.Value);

            if (!string.IsNullOrWhiteSpace(evt.Stage))
            {
                if (!stageMap.TryGetValue(evt.Stage, out var st))
                    st = (0, 0, new List<double>());
                st.Count++;
                if (evt.Level >= LogSeverity.Error) st.Errors++;
                if (evt.ElapsedMs.HasValue) st.Ms.Add(evt.ElapsedMs.Value);
                stageMap[evt.Stage] = st;
            }

            var lgr = string.IsNullOrWhiteSpace(evt.Logger) ? "App" : evt.Logger;
            if (!loggerMap.TryGetValue(lgr, out var lg))
                lg = (0, 0);
            lg.Count++;
            if (evt.Level >= LogSeverity.Error) lg.Errors++;
            loggerMap[lgr] = lg;
        }

        double p95 = 0;
        if (elapsed.Count > 0)
        {
            elapsed.Sort();
            int idx = (int)Math.Ceiling(elapsed.Count * 0.95) - 1;
            p95 = Math.Round(elapsed[Math.Clamp(idx, 0, elapsed.Count - 1)], 2);
        }

        int errors = levelCounts["Error"] + levelCounts["Fatal"];
        double errorRate = events.Count > 0 ? Math.Round((errors * 100.0) / events.Count, 2) : 0;

        // Build 24-bucket histogram across observed time span (or 60s window)
        const int bucketsCount = 24;
        var histogram = new List<HistogramBucket>(bucketsCount);
        if (events.Count == 0)
        {
            for (int i = 0; i < bucketsCount; i++)
                histogram.Add(new HistogramBucket($"{i}", 0, 0, 0));
        }
        else
        {
            var minT = events.Min(e => e.TimestampUtc).ToUnixTimeMilliseconds();
            var maxT = events.Max(e => e.TimestampUtc).ToUnixTimeMilliseconds();
            if (maxT <= minT) minT = maxT - 60_000;
            double span = Math.Max(1.0, maxT - minT);

            var infoArr = new int[bucketsCount];
            var warnArr = new int[bucketsCount];
            var errArr = new int[bucketsCount];
            foreach (var evt in events)
            {
                long ts = evt.TimestampUtc.ToUnixTimeMilliseconds();
                int b = (int)Math.Floor(((ts - minT) / span) * (bucketsCount - 1));
                b = Math.Clamp(b, 0, bucketsCount - 1);
                if (evt.Level >= LogSeverity.Error) errArr[b]++;
                else if (evt.Level == LogSeverity.Warn) warnArr[b]++;
                else infoArr[b]++;
            }

            for (int i = 0; i < bucketsCount; i++)
            {
                long bucketTs = minT + (long)((span * i) / (bucketsCount - 1));
                var label = DateTimeOffset.FromUnixTimeMilliseconds(bucketTs).ToString("HH:mm:ss");
                histogram.Add(new HistogramBucket(label, infoArr[i], warnArr[i], errArr[i]));
            }
        }

        var topStages = stageMap
            .Select(kv => new StageMetricSummary(
                kv.Key,
                kv.Value.Count,
                kv.Value.Errors,
                kv.Value.Ms.Count > 0 ? Math.Round(kv.Value.Ms.Average(), 2) : 0,
                kv.Value.Ms.Count > 0 ? Math.Round(kv.Value.Ms.Max(), 2) : 0))
            .OrderByDescending(s => s.Count)
            .Take(12)
            .ToList();

        var topLoggers = loggerMap
            .Select(kv => new LoggerMetricSummary(kv.Key, kv.Value.Count, kv.Value.Errors))
            .OrderByDescending(l => l.Count)
            .Take(12)
            .ToList();

        return new LogMetrics(levelCounts, events.Count, errorRate, p95, histogram, topStages, topLoggers);
    }
}

public sealed record HistogramBucket(string Label, int Info, int Warn, int Error);
public sealed record StageMetricSummary(string Stage, int Count, int ErrorCount, double AvgMs, double MaxMs);
public sealed record LoggerMetricSummary(string Logger, int Count, int ErrorCount);
public sealed record LogMetrics(
    IReadOnlyDictionary<string, int> LevelCounts,
    int TotalCount,
    double ErrorRatePct,
    double P95ElapsedMs,
    IReadOnlyList<HistogramBucket> Histogram,
    IReadOnlyList<StageMetricSummary> TopStages,
    IReadOnlyList<LoggerMetricSummary> TopLoggers);
