using System.Globalization;
using System.Text;
using LogForge.Core.Models;

namespace LogForge.Core.Analytics;

public sealed record PatternSummary(
    string PatternId,
    string Template,
    int Count,
    int ErrorCount,
    double Percentage,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    long SampleSeq,
    string SampleMessage,
    bool IsNew,
    IReadOnlyList<int> Sparkline);

/// <summary>
/// Online Drain3-lite log template miner that masks variable tokens (numbers, hex, UUIDs, IPs, paths)
/// and clusters logs using a fixed-depth prefix tree, flagging rare/new patterns.
/// </summary>
public static class DrainPatternMiner
{
    private sealed class ClusterNode
    {
        public string PatternId { get; set; } = string.Empty;
        public string[] Tokens { get; set; } = Array.Empty<string>();
        public int Count { get; set; }
        public int ErrorCount { get; set; }
        public DateTimeOffset FirstSeenUtc { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; }
        public long SampleSeq { get; set; }
        public string SampleMessage { get; set; } = string.Empty;
        public int[] Buckets { get; } = new int[10];
    }

    public static IReadOnlyList<PatternSummary> Mine(IReadOnlyList<LogEvent> events, int maxPatterns = 100)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (events.Count == 0) return Array.Empty<PatternSummary>();

        var minTs = events.Min(e => e.TimestampUtc);
        var maxTs = events.Max(e => e.TimestampUtc);
        double spanMs = Math.Max(1.0, (maxTs - minTs).TotalMilliseconds);
        var newCutoff = minTs.AddMilliseconds(spanMs * 0.80);

        // Depth-2 prefix tree keyed by (tokenCount, firstToken)
        var tree = new Dictionary<(int Len, string First), List<ClusterNode>>();
        var allClusters = new List<ClusterNode>();
        int nextId = 1;

        foreach (var evt in events)
        {
            string? explicitTemplate = null;
            if (evt.Properties.TryGetValue("MessageTemplate", out var mt) && mt is not null)
                explicitTemplate = Convert.ToString(mt, CultureInfo.InvariantCulture);

            var tokens = TokenizeAndMask(!string.IsNullOrWhiteSpace(explicitTemplate) ? explicitTemplate! : evt.Message);
            if (tokens.Length == 0)
                tokens = ["(empty)"];

            var key = (tokens.Length, tokens[0]);
            if (!tree.TryGetValue(key, out var candidates))
            {
                candidates = new List<ClusterNode>();
                tree[key] = candidates;
            }

            ClusterNode? best = null;
            double bestSim = 0.0;
            foreach (var c in candidates)
            {
                int same = 0;
                for (int i = 0; i < tokens.Length; i++)
                {
                    if (c.Tokens[i] == tokens[i] || c.Tokens[i] == "<*>")
                        same++;
                }
                double sim = (double)same / tokens.Length;
                if (sim >= 0.5 && sim > bestSim)
                {
                    bestSim = sim;
                    best = c;
                }
            }

            if (best is null)
            {
                best = new ClusterNode
                {
                    PatternId = $"P{nextId++:D3}",
                    Tokens = tokens,
                    FirstSeenUtc = evt.TimestampUtc,
                    LastSeenUtc = evt.TimestampUtc,
                    SampleSeq = evt.SequenceId,
                    SampleMessage = evt.Message
                };
                candidates.Add(best);
                allClusters.Add(best);
            }
            else
            {
                for (int i = 0; i < tokens.Length; i++)
                {
                    if (!string.Equals(best.Tokens[i], tokens[i], StringComparison.Ordinal))
                        best.Tokens[i] = "<*>";
                }
                if (evt.TimestampUtc < best.FirstSeenUtc) best.FirstSeenUtc = evt.TimestampUtc;
                if (evt.TimestampUtc > best.LastSeenUtc) best.LastSeenUtc = evt.TimestampUtc;
            }

            best.Count++;
            if (evt.Level >= LogSeverity.Error) best.ErrorCount++;
            int bIdx = (int)Math.Clamp(((evt.TimestampUtc - minTs).TotalMilliseconds / spanMs) * 9.99, 0, 9);
            best.Buckets[bIdx]++;
        }

        int total = events.Count;
        return allClusters
            .OrderByDescending(c => c.Count)
            .ThenByDescending(c => c.ErrorCount)
            .Take(Math.Max(1, maxPatterns))
            .Select(c => new PatternSummary(
                PatternId: c.PatternId,
                Template: string.Join(' ', c.Tokens),
                Count: c.Count,
                ErrorCount: c.ErrorCount,
                Percentage: Math.Round((double)c.Count / total * 100.0, 2),
                FirstSeenUtc: c.FirstSeenUtc,
                LastSeenUtc: c.LastSeenUtc,
                SampleSeq: c.SampleSeq,
                SampleMessage: c.SampleMessage,
                IsNew: c.FirstSeenUtc >= newCutoff || (c.Count <= 2 && c.ErrorCount > 0),
                Sparkline: c.Buckets.ToArray()))
            .ToList();
    }

    private static string[] TokenizeAndMask(string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return Array.Empty<string>();
        var raw = message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var result = new string[raw.Length];
        for (int i = 0; i < raw.Length; i++)
        {
            result[i] = MaskToken(raw[i]);
        }
        return result;
    }

    private static string MaskToken(string tok)
    {
        if (tok.StartsWith('{') && tok.EndsWith('}')) return tok; // keep Serilog placeholder
        if (tok.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && tok.Length > 2) return "<*>";
        if (Guid.TryParse(tok.Trim(',', '.', ';', ':'), out _)) return "<*>";
        if (IsNumericOrUnit(tok)) return "<*>";
        if (LooksLikeIp(tok)) return "<*>";
        if (tok.Length >= 2 && ((tok.StartsWith('"') && tok.EndsWith('"')) || (tok.StartsWith('\'') && tok.EndsWith('\''))))
            return "<*>";
        // Replace embedded digits inside id-like tokens such as run-042 -> run-<*>
        int eq = tok.IndexOf('=');
        if (eq > 0 && eq < tok.Length - 1)
            return tok[..(eq + 1)] + "<*>";
        return tok;
    }

    private static bool IsNumericOrUnit(string tok)
    {
        var s = tok.TrimEnd(',', '.', ';', ':', 'm', 's', 'V', 'A', 'W', '%');
        if (s.Length == 0) return false;
        return double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
    }

    private static bool LooksLikeIp(string tok)
    {
        int dots = 0;
        foreach (char c in tok)
        {
            if (c == '.') dots++;
            else if (!char.IsDigit(c) && c != ':') return false;
        }
        return dots == 3;
    }
}
