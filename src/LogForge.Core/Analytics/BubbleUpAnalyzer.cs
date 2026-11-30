using System.Globalization;
using LogForge.Core.Models;
using LogForge.Core.Query;
using LogForge.Core.Units;

namespace LogForge.Core.Analytics;

public sealed record BubbleUpValueDelta(
    string Value,
    int SelectionCount,
    int BaselineCount,
    double SelectionPct,
    double BaselinePct,
    double DeltaPct);

public sealed record BubbleUpDimension(
    string Field,
    double DivergenceScore,
    int SelectionUniqueCount,
    int BaselineUniqueCount,
    IReadOnlyList<BubbleUpValueDelta> TopDeltas);

public sealed record BubbleUpReport(
    int SelectionCount,
    int BaselineCount,
    IReadOnlyList<BubbleUpDimension> Dimensions);

/// <summary>
/// Honeycomb-style BubbleUp automatic root-cause analyzer: compares an anomalous subset
/// against a baseline across all built-in fields and structured properties, ranking
/// dimensions by Jensen-Shannon divergence + L1 distribution shift.
/// </summary>
public static class BubbleUpAnalyzer
{
    public static BubbleUpReport Analyze(
        IReadOnlyList<LogEvent> allEvents,
        LogFilter? anomalyFilter,
        LogFilter? baselineFilter = null,
        int maxDimensions = 12)
    {
        ArgumentNullException.ThrowIfNull(allEvents);
        var effectiveAnomaly = anomalyFilter ?? new LogFilter
        {
            Levels = new HashSet<LogSeverity> { LogSeverity.Error, LogSeverity.Fatal }
        };

        var selection = new List<LogEvent>();
        var baseline = new List<LogEvent>();

        foreach (var evt in allEvents)
        {
            bool isSel = LogQueryEvaluator.Matches(evt, effectiveAnomaly);
            if (isSel)
            {
                selection.Add(evt);
            }
            else if (baselineFilter is null || LogQueryEvaluator.Matches(evt, baselineFilter))
            {
                baseline.Add(evt);
            }
        }

        if (baselineFilter is not null && baseline.Count == 0)
        {
            // Explicit baseline filter may intentionally overlap selection
            foreach (var evt in allEvents)
            {
                if (LogQueryEvaluator.Matches(evt, baselineFilter))
                    baseline.Add(evt);
            }
        }

        if (selection.Count == 0 || baseline.Count == 0)
        {
            return new BubbleUpReport(selection.Count, baseline.Count, Array.Empty<BubbleUpDimension>());
        }

        var fields = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Machine", "RunId", "Stage", "Logger", "Level", "Application"
        };
        foreach (var evt in selection)
        {
            foreach (var k in evt.Properties.Keys)
                fields.Add(k);
        }
        foreach (var evt in baseline)
        {
            foreach (var k in evt.Properties.Keys)
                fields.Add(k);
        }

        var dimensions = new List<BubbleUpDimension>();
        foreach (var field in fields)
        {
            var selCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var baseCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            foreach (var evt in selection)
            {
                var v = ExtractBucketValue(evt, field);
                selCounts[v] = selCounts.GetValueOrDefault(v) + 1;
            }
            foreach (var evt in baseline)
            {
                var v = ExtractBucketValue(evt, field);
                baseCounts[v] = baseCounts.GetValueOrDefault(v) + 1;
            }

            var allValues = new HashSet<string>(selCounts.Keys, StringComparer.OrdinalIgnoreCase);
            allValues.UnionWith(baseCounts.Keys);
            if (allValues.Count <= 1 && allValues.Contains("(none)"))
                continue;

            // Compute Jensen-Shannon divergence (base 2, normalized to [0..1])
            double jsd = 0.0;
            double maxAbsDelta = 0.0;
            var deltas = new List<BubbleUpValueDelta>(allValues.Count);
            foreach (var val in allValues)
            {
                int sc = selCounts.GetValueOrDefault(val);
                int bc = baseCounts.GetValueOrDefault(val);
                double p = (double)sc / selection.Count;
                double q = (double)bc / baseline.Count;
                double m = 0.5 * (p + q);
                if (p > 0 && m > 0) jsd += 0.5 * p * Math.Log2(p / m);
                if (q > 0 && m > 0) jsd += 0.5 * q * Math.Log2(q / m);
                double deltaPct = (p - q) * 100.0;
                maxAbsDelta = Math.Max(maxAbsDelta, Math.Abs(deltaPct));
                deltas.Add(new BubbleUpValueDelta(
                    Value: val,
                    SelectionCount: sc,
                    BaselineCount: bc,
                    SelectionPct: Math.Round(p * 100.0, 2),
                    BaselinePct: Math.Round(q * 100.0, 2),
                    DeltaPct: Math.Round(deltaPct, 2)));
            }

            // Skip trivial fields where nothing meaningfully shifts
            if (jsd < 0.005 && maxAbsDelta < 2.0)
                continue;

            var topDeltas = deltas
                .OrderByDescending(d => Math.Abs(d.DeltaPct))
                .ThenByDescending(d => d.SelectionCount)
                .Take(8)
                .ToList();

            dimensions.Add(new BubbleUpDimension(
                Field: field,
                DivergenceScore: Math.Round(Math.Clamp(jsd, 0.0, 1.0), 4),
                SelectionUniqueCount: selCounts.Count,
                BaselineUniqueCount: baseCounts.Count,
                TopDeltas: topDeltas));
        }

        var ordered = dimensions
            .OrderByDescending(d => d.DivergenceScore)
            .Take(Math.Max(1, maxDimensions))
            .ToList();

        return new BubbleUpReport(selection.Count, baseline.Count, ordered);
    }

    private static string ExtractBucketValue(LogEvent evt, string field)
    {
        switch (field.ToLowerInvariant())
        {
            case "machine": return string.IsNullOrWhiteSpace(evt.Machine) ? "(none)" : evt.Machine;
            case "runid": return string.IsNullOrWhiteSpace(evt.RunId) ? "(none)" : evt.RunId;
            case "stage": return string.IsNullOrWhiteSpace(evt.Stage) ? "(none)" : evt.Stage;
            case "logger": return string.IsNullOrWhiteSpace(evt.Logger) ? "(none)" : evt.Logger;
            case "level": return evt.Level.ToString();
            case "application": return string.IsNullOrWhiteSpace(evt.Application) ? "(none)" : evt.Application;
        }

        if (!evt.Properties.TryGetValue(field, out var raw) || raw is null)
            return "(none)";

        if (SharpUnitsSupport.TryExtractQuantity(raw, out var qty) && qty is not null)
            return BucketNumber(qty.SiValue, qty.DisplayUnit ?? string.Empty);

        if (raw is int or long or float or double or decimal)
            return BucketNumber(Convert.ToDouble(raw, CultureInfo.InvariantCulture), string.Empty);

        var str = Convert.ToString(raw, CultureInfo.InvariantCulture);
        if (string.IsNullOrWhiteSpace(str)) return "(none)";
        return str.Length > 48 ? str[..48] + "…" : str;
    }

    private static string BucketNumber(double val, string unit)
    {
        if (double.IsNaN(val) || double.IsInfinity(val)) return "(nan)";
        if (Math.Abs(val) < 1e-9) return $"0{unit}";
        double abs = Math.Abs(val);
        double mag = Math.Pow(10, Math.Floor(Math.Log10(abs)));
        double lo = Math.Floor(val / mag) * mag;
        double hi = lo + mag;
        return $"{lo:G3}..{hi:G3}{(string.IsNullOrEmpty(unit) ? "" : " " + unit)}";
    }
}
