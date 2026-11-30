using System.Text.RegularExpressions;
using LogForge.Core.Models;
using LogForge.Core.Query;
using LogForge.Core.Units;

namespace LogForge.Core.Analytics;

public sealed record ChangePointAnomaly(
    string Metric,
    string Scope,
    long SequenceId,
    DateTimeOffset TimestampUtc,
    double ObservedValue,
    double BaselineMean,
    double BaselineStdDev,
    double ZScore,
    string Message);

public sealed record SimilarEventMatch(
    long SequenceId,
    double Score,
    string Level,
    string Logger,
    string? Stage,
    string Message);

public sealed record CausalEdge(
    string TraceId,
    string FromSpanOrStage,
    string ToSpanOrStage,
    int Count);

public sealed record IncidentInvestigationReport(
    int TotalEvents,
    int ErrorCount,
    int FatalCount,
    IReadOnlyList<ChangePointAnomaly> ChangePoints,
    IReadOnlyList<BubbleUpDimension> TopRootCauseDimensions,
    IReadOnlyList<PatternSummary> EmergingPatterns,
    IReadOnlyList<CausalEdge> CausalEdges,
    string ExecutiveSummary);

/// <summary>
/// Zero-dependency streaming statistical change-point anomaly detector (EWMA + Z-score),
/// BM25 + 3-gram Jaccard semantic event similarity engine, and one-call incident investigator
/// for both Web API and AI MCP agents.
/// </summary>
public static partial class AnomalyAndSimilarityEngine
{
    [GeneratedRegex(@"[a-zA-Z0-9_]+", RegexOptions.Compiled)]
    private static partial Regex WordRegex();

    public static IReadOnlyList<ChangePointAnomaly> DetectChangePoints(
        IReadOnlyList<LogEvent> events,
        double zThreshold = 2.5,
        int minWarmup = 4)
    {
        ArgumentNullException.ThrowIfNull(events);
        var series = new Dictionary<(string Metric, string Scope), List<(LogEvent Evt, double Val)>>();

        void AddSample(string metric, string scope, LogEvent evt, double val)
        {
            if (double.IsNaN(val) || double.IsInfinity(val)) return;
            var key = (metric, scope);
            if (!series.TryGetValue(key, out var list))
            {
                list = new List<(LogEvent, double)>();
                series[key] = list;
            }
            list.Add((evt, val));
        }

        foreach (var evt in events)
        {
            var scope = !string.IsNullOrWhiteSpace(evt.Stage) ? evt.Stage! : evt.Logger;
            if (evt.ElapsedMs.HasValue)
                AddSample("ElapsedMs", scope, evt, evt.ElapsedMs.Value);

            foreach (var kv in evt.Properties)
            {
                if (SharpUnitsSupport.TryExtractQuantity(kv.Value, out var q) && q is not null)
                    AddSample(kv.Key, scope, evt, q.SiValue);
            }
        }

        var anomalies = new List<ChangePointAnomaly>();
        const double alpha = 0.25;
        foreach (var ((metric, scope), pts) in series)
        {
            if (pts.Count <= minWarmup) continue;
            double mean = pts[0].Val;
            double variance = 0.0;
            for (int i = 1; i < pts.Count; i++)
            {
                double x = pts[i].Val;
                double diff = x - mean;
                double std = Math.Sqrt(Math.Max(variance, 1e-6));
                if (i >= minWarmup)
                {
                    double z = Math.Abs(diff) / std;
                    if (z >= zThreshold && Math.Abs(diff) > 1e-4)
                    {
                        anomalies.Add(new ChangePointAnomaly(
                            Metric: metric,
                            Scope: scope,
                            SequenceId: pts[i].Evt.SequenceId,
                            TimestampUtc: pts[i].Evt.TimestampUtc,
                            ObservedValue: x,
                            BaselineMean: Math.Round(mean, 4),
                            BaselineStdDev: Math.Round(std, 4),
                            ZScore: Math.Round(z, 2),
                            Message: pts[i].Evt.Message));
                    }
                }
                mean += alpha * diff;
                variance = (1.0 - alpha) * (variance + alpha * diff * diff);
            }
        }

        return anomalies.OrderByDescending(a => a.ZScore).Take(30).ToList();
    }

    public static IReadOnlyList<SimilarEventMatch> FindSimilar(
        IReadOnlyList<LogEvent> events,
        long targetSequenceId,
        int topK = 10)
    {
        ArgumentNullException.ThrowIfNull(events);
        var target = events.FirstOrDefault(e => e.SequenceId == targetSequenceId);
        if (target is null) return Array.Empty<SimilarEventMatch>();

        var docs = new List<(LogEvent Evt, Dictionary<string, int> Tf, HashSet<string> Trigrams, int Len)>(events.Count);
        var df = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        double totalLen = 0;

        foreach (var e in events)
        {
            var text = $"{e.Logger} {e.Stage} {e.Message} {e.Exception}";
            var tf = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int len = 0;
            foreach (Match m in WordRegex().Matches(text))
            {
                var w = m.Value.ToLowerInvariant();
                if (w.Length < 2) continue;
                tf[w] = tf.GetValueOrDefault(w) + 1;
                len++;
            }
            foreach (var k in tf.Keys)
                df[k] = df.GetValueOrDefault(k) + 1;
            var tris = ExtractTrigrams(e.Message);
            docs.Add((e, tf, tris, Math.Max(1, len)));
            totalLen += Math.Max(1, len);
        }

        double avgDl = Math.Max(1.0, totalLen / Math.Max(1, docs.Count));
        var targetDoc = docs.First(d => d.Evt.SequenceId == targetSequenceId);
        int n = docs.Count;
        const double k1 = 1.5, b = 0.75;

        double maxBm25 = 1e-9;
        var scored = new List<(LogEvent Evt, double Bm25, double Jaccard)>();
        foreach (var d in docs)
        {
            if (d.Evt.SequenceId == targetSequenceId) continue;
            double bm25 = 0;
            foreach (var qTerm in targetDoc.Tf.Keys)
            {
                if (!d.Tf.TryGetValue(qTerm, out int f)) continue;
                int docFreq = df.GetValueOrDefault(qTerm, 1);
                double idf = Math.Log(1.0 + (n - docFreq + 0.5) / (docFreq + 0.5));
                bm25 += idf * ((f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * (d.Len / avgDl))));
            }
            if (bm25 > maxBm25) maxBm25 = bm25;
            double jaccard = ComputeJaccard(targetDoc.Trigrams, d.Trigrams);
            scored.Add((d.Evt, bm25, jaccard));
        }

        return scored
            .Select(s =>
            {
                double normBm25 = s.Bm25 / maxBm25;
                double blend = 0.65 * normBm25 + 0.35 * s.Jaccard;
                return new SimilarEventMatch(
                    s.Evt.SequenceId,
                    Math.Round(blend, 4),
                    s.Evt.Level.ToString(),
                    s.Evt.Logger,
                    s.Evt.Stage,
                    s.Evt.Message);
            })
            .Where(m => m.Score > 0.05)
            .OrderByDescending(m => m.Score)
            .Take(Math.Max(1, topK))
            .ToList();
    }

    public static IncidentInvestigationReport InvestigateIncident(IReadOnlyList<LogEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        int errs = events.Count(e => e.Level == LogSeverity.Error);
        int fatals = events.Count(e => e.Level == LogSeverity.Fatal);
        var changePoints = DetectChangePoints(events);
        var bubble = BubbleUpAnalyzer.Analyze(events, new LogFilter
        {
            Levels = new HashSet<LogSeverity> { LogSeverity.Error, LogSeverity.Fatal }
        }, null, 6);
        var patterns = DrainPatternMiner.Mine(events, 25);
        var emerging = patterns.Where(p => p.IsNew || p.ErrorCount > 0).Take(8).ToList();
        var causal = BuildCausalEdges(events);

        var summaryParts = new List<string>
        {
            $"Analyzed {events.Count} events ({errs} errors, {fatals} fatals)."
        };
        if (changePoints.Count > 0)
        {
            var topCp = changePoints[0];
            summaryParts.Add($"Top change-point: {topCp.Metric} in '{topCp.Scope}' jumped to {topCp.ObservedValue:G4} vs baseline {topCp.BaselineMean:G4} (z={topCp.ZScore:F1}) at #{topCp.SequenceId}.");
        }
        if (bubble.Dimensions.Count > 0 && bubble.Dimensions[0].TopDeltas.Count > 0)
        {
            var d = bubble.Dimensions[0];
            var v = d.TopDeltas[0];
            summaryParts.Add($"Top BubbleUp driver: {d.Field}='{v.Value}' ({v.SelectionPct:F1}% in errors vs {v.BaselinePct:F1}% baseline).");
        }
        if (emerging.Count > 0)
            summaryParts.Add($"Emerging/error pattern: \"{emerging[0].Template}\" ({emerging[0].Count} hits).");

        return new IncidentInvestigationReport(
            events.Count,
            errs,
            fatals,
            changePoints,
            bubble.Dimensions,
            emerging,
            causal,
            string.Join(" ", summaryParts));
    }

    private static IReadOnlyList<CausalEdge> BuildCausalEdges(IReadOnlyList<LogEvent> events)
    {
        var edges = new Dictionary<(string Trace, string From, string To), int>(EqualityComparer<(string, string, string)>.Default);
        var byTrace = new Dictionary<string, List<LogEvent>>(StringComparer.OrdinalIgnoreCase);

        foreach (var e in events)
        {
            string? traceKey = null;
            if (e.Properties.TryGetValue("TraceId", out var t) && t is not null) traceKey = t.ToString();
            else if (!string.IsNullOrWhiteSpace(e.RunId)) traceKey = e.RunId;
            if (string.IsNullOrWhiteSpace(traceKey)) continue;
            if (!byTrace.TryGetValue(traceKey, out var list))
            {
                list = new List<LogEvent>();
                byTrace[traceKey] = list;
            }
            list.Add(e);
        }

        foreach (var (trace, list) in byTrace)
        {
            for (int i = 1; i < list.Count; i++)
            {
                var from = list[i - 1].Stage ?? list[i - 1].Logger;
                var to = list[i].Stage ?? list[i].Logger;
                if (string.Equals(from, to, StringComparison.OrdinalIgnoreCase)) continue;
                var k = (trace, from, to);
                edges[k] = edges.GetValueOrDefault(k) + 1;
            }
        }

        return edges
            .OrderByDescending(kv => kv.Value)
            .Take(20)
            .Select(kv => new CausalEdge(kv.Key.Trace, kv.Key.From, kv.Key.To, kv.Value))
            .ToList();
    }

    private static HashSet<string> ExtractTrigrams(string s)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lower = s.ToLowerInvariant();
        for (int i = 0; i + 3 <= lower.Length && set.Count < 128; i++)
            set.Add(lower.Substring(i, 3));
        return set;
    }

    private static double ComputeJaccard(HashSet<string> a, HashSet<string> b)
    {
        if (a.Count == 0 || b.Count == 0) return 0;
        int inter = 0;
        foreach (var x in a) if (b.Contains(x)) inter++;
        int union = a.Count + b.Count - inter;
        return union > 0 ? (double)inter / union : 0;
    }
}
