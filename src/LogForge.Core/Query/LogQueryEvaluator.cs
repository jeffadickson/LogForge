using System.Globalization;
using System.Text.RegularExpressions;
using LogForge.Core.Models;
using LogForge.Core.Units;

namespace LogForge.Core.Query;

/// <summary>
/// Evaluates LogFilter and structured query expressions (e.g. "ClipNumber=42 ElapsedMs>500 has:screenshot").
/// </summary>
public static class LogQueryEvaluator
{
    public static bool Matches(LogEvent evt, LogFilter? filter)
    {
        if (filter is null)
            return true;

        if (filter.Levels is { Count: > 0 } && !filter.Levels.Contains(evt.Level))
            return false;

        if (!string.IsNullOrWhiteSpace(filter.RunId) &&
            !string.Equals(evt.RunId, filter.RunId, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(filter.Machine) &&
            !string.Equals(evt.Machine, filter.Machine, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(filter.Application) &&
            !string.Equals(evt.Application, filter.Application, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(filter.Logger) &&
            !evt.Logger.Contains(filter.Logger, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(filter.Stage) &&
            !string.Equals(evt.Stage, filter.Stage, StringComparison.OrdinalIgnoreCase))
            return false;

        if (filter.OnlyWithArtifacts && evt.Artifacts.Count == 0)
            return false;

        if (filter.MinElapsedMs.HasValue && (!evt.ElapsedMs.HasValue || evt.ElapsedMs.Value < filter.MinElapsedMs.Value))
            return false;

        if (filter.SinceUtc.HasValue && evt.TimestampUtc < filter.SinceUtc.Value)
            return false;

        if (!string.IsNullOrWhiteSpace(filter.SearchQuery))
        {
            var branches = SplitOrBranches(filter.SearchQuery);
            bool anyBranchMatched = false;
            foreach (var branch in branches)
            {
                var tokens = Tokenize(branch);
                if (tokens.Count == 0) continue;
                bool allMatched = true;
                foreach (var token in tokens)
                {
                    if (!MatchesToken(evt, token))
                    {
                        allMatched = false;
                        break;
                    }
                }
                if (allMatched)
                {
                    anyBranchMatched = true;
                    break;
                }
            }
            if (!anyBranchMatched)
                return false;
        }

        return true;
    }

    private static List<string> SplitOrBranches(string query)
    {
        var branches = new List<string>();
        int start = 0;
        bool inQuotes = false;
        for (int i = 0; i < query.Length; i++)
        {
            if (query[i] == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (!inQuotes && i + 4 <= query.Length &&
                     string.Compare(query, i, " OR ", 0, 4, StringComparison.Ordinal) == 0)
            {
                branches.Add(query[start..i]);
                start = i + 4;
                i += 3;
            }
        }
        branches.Add(query[start..]);
        return branches;
    }

    public static IReadOnlyList<LogEvent> Filter(IEnumerable<LogEvent> events, LogFilter? filter)
    {
        if (filter is null)
            return events as IReadOnlyList<LogEvent> ?? events.ToList();

        var result = new List<LogEvent>();
        foreach (var evt in events)
        {
            if (Matches(evt, filter))
                result.Add(evt);
        }
        return result;
    }

    private static List<string> Tokenize(string query)
    {
        var tokens = new List<string>();
        int i = 0;
        while (i < query.Length)
        {
            while (i < query.Length && char.IsWhiteSpace(query[i])) i++;
            if (i >= query.Length) break;

            if (query[i] == '"')
            {
                i++;
                int start = i;
                while (i < query.Length && query[i] != '"') i++;
                var quoted = query[start..i];
                if (quoted.Length > 0) tokens.Add(quoted);
                if (i < query.Length && query[i] == '"') i++;
            }
            else
            {
                int start = i;
                while (i < query.Length && !char.IsWhiteSpace(query[i])) i++;
                tokens.Add(query[start..i]);
            }
        }
        return tokens;
    }

    private static bool MatchesToken(LogEvent evt, string token)
    {
        if (token.StartsWith('-') && token.Length > 1)
            return !MatchesToken(evt, token[1..]);

        // Check comparison operators for structured fields/properties
        string[] ops = [">=", "<=", "!=", "=", ">", "<", "~", ":"];
        foreach (var op in ops)
        {
            int idx = token.IndexOf(op, StringComparison.Ordinal);
            if (idx > 0 && idx < token.Length - op.Length)
            {
                var key = token[..idx].Trim();
                var value = token[(idx + op.Length)..].Trim().Trim('"');
                if (TryEvaluatePredicate(evt, key, op, value, out bool matched))
                    return matched;
            }
        }

        // Plain full-text substring search
        return ContainsIgnoreCase(evt.Message, token)
            || ContainsIgnoreCase(evt.Logger, token)
            || ContainsIgnoreCase(evt.Exception, token)
            || ContainsIgnoreCase(evt.RunId, token)
            || ContainsIgnoreCase(evt.Machine, token)
            || ContainsIgnoreCase(evt.Application, token)
            || ContainsIgnoreCase(evt.Stage, token)
            || evt.Properties.Any(kv =>
                ContainsIgnoreCase(kv.Key, token) ||
                ContainsIgnoreCase(Convert.ToString(kv.Value, CultureInfo.InvariantCulture), token))
            || evt.Artifacts.Any(a =>
                ContainsIgnoreCase(a.Kind, token) ||
                ContainsIgnoreCase(a.Path, token) ||
                ContainsIgnoreCase(a.Label, token));
    }

    private static bool TryEvaluatePredicate(LogEvent evt, string key, string op, string value, out bool matched)
    {
        matched = false;
        var lowerKey = key.ToLowerInvariant();

        if (lowerKey == "regex" && op == ":")
        {
            matched = MatchesRegex(evt, value);
            return true;
        }

        if (lowerKey == "kind" && op is ":" or "=" or "~")
        {
            matched = evt.Properties.Values.Any(v =>
                SharpUnitsSupport.TryExtractQuantity(v, out var q) && q is not null &&
                (op == "="
                    ? string.Equals(q.Kind, value, StringComparison.OrdinalIgnoreCase)
                    : q.Kind.Contains(value, StringComparison.OrdinalIgnoreCase)));
            return true;
        }

        if (lowerKey == "has" && op == ":")
        {
            matched = value.ToLowerInvariant() switch
            {
                "artifact" or "artifacts" => evt.Artifacts.Count > 0,
                "screenshot" or "img" or "image" => evt.Artifacts.Any(a => a.Kind == LogArtifact.KindScreenshot),
                "trace" or "playwright" or "playwright_trace" => evt.Artifacts.Any(a => a.Kind == LogArtifact.KindPlaywrightTrace),
                "error" or "exception" or "ex" => !string.IsNullOrWhiteSpace(evt.Exception) || evt.Level >= LogSeverity.Error,
                "elapsed" or "elapsedms" => evt.ElapsedMs.HasValue,
                "quantity" or "unit" or "sharpunits" => evt.Properties.Values.Any(v => SharpUnitsSupport.TryExtractQuantity(v, out _)),
                _ => evt.Properties.ContainsKey(value)
            };
            return true;
        }

        if (lowerKey is "level" or "lvl" or "severity")
        {
            var target = LogSeverityExtensions.Parse(value, (LogSeverity)(-1));
            if (!Enum.IsDefined(typeof(LogSeverity), target))
            {
                matched = false;
                return true;
            }
            matched = op switch
            {
                ":" or "=" => evt.Level == target,
                "!=" => evt.Level != target,
                ">=" => evt.Level >= target,
                "<=" => evt.Level <= target,
                ">" => evt.Level > target,
                "<" => evt.Level < target,
                _ => evt.Level == target
            };
            return true;
        }

        if (TryResolveField(evt, lowerKey, key, out var fieldVal))
        {
            matched = CompareValues(lowerKey, fieldVal, op, value);
            return true;
        }

        // If key wasn't a known field or property, treat numeric/explicit predicates as false,
        // while allowing ':' like URLs ("http://...") to fall back to substring search.
        if (op == ":")
            return false;

        matched = false;
        return true;
    }

    private static bool TryResolveField(LogEvent evt, string lowerKey, string originalKey, out object? value)
    {
        switch (lowerKey)
        {
            case "run" or "runid":
                value = evt.RunId;
                return true;
            case "machine" or "host":
                value = evt.Machine;
                return true;
            case "app" or "application":
                value = evt.Application;
                return true;
            case "logger" or "cat" or "category":
                value = evt.Logger;
                return true;
            case "stage":
                value = evt.Stage;
                return true;
            case "elapsed" or "elapsedms":
                value = evt.ElapsedMs;
                return true;
            case "msg" or "message":
                value = evt.Message;
                return true;
            case "ex" or "exception":
                value = evt.Exception;
                return true;
            case "pid" or "processid":
                value = evt.ProcessId;
                return true;
            case "tid" or "threadid":
                value = evt.ThreadId;
                return true;
            default:
                if (evt.Properties.TryGetValue(originalKey, out value))
                    return true;
                foreach (var kv in evt.Properties)
                {
                    if (string.Equals(kv.Key, originalKey, StringComparison.OrdinalIgnoreCase))
                    {
                        value = kv.Value;
                        return true;
                    }
                }
                value = null;
                return false;
        }
    }

    private static bool CompareValues(string lowerKey, object? actual, string op, string expected)
    {
        if (actual is null)
            return op == "!=";

        bool isElapsed = lowerKey is "elapsed" or "elapsedms";
        bool actualIsQuantity = SharpUnitsSupport.TryExtractQuantity(actual, out var qty) && qty is not null;

        if (op is ">" or ">=" or "<" or "<=")
        {
            double aNum;
            if (actualIsQuantity)
            {
                aNum = qty!.SiValue;
            }
            else if (!TryToDouble(actual, out aNum))
            {
                return false;
            }

            double eNum;
            if (SharpUnitsSupport.TryParseWithUnit(expected, out double expectedSi, out string baseUnit))
            {
                if (isElapsed && baseUnit == "s")
                    eNum = expectedSi * 1000.0; // ElapsedMs is stored in milliseconds
                else
                    eNum = expectedSi;
            }
            else if (!double.TryParse(expected, NumberStyles.Any, CultureInfo.InvariantCulture, out eNum))
            {
                return false;
            }

            return op switch
            {
                ">" => aNum > eNum,
                ">=" => aNum >= eNum,
                "<" => aNum < eNum,
                "<=" => aNum <= eNum,
                _ => false
            };
        }

        if (actualIsQuantity)
        {
            var qStr = $"{qty!.Kind} {qty.SiValue.ToString(CultureInfo.InvariantCulture)} {qty.DisplayUnit}";
            if (SharpUnitsSupport.TryParseWithUnit(expected, out double expectedSi, out _))
            {
                return op switch
                {
                    "=" => Math.Abs(qty.SiValue - expectedSi) <= 1e-9,
                    "!=" => Math.Abs(qty.SiValue - expectedSi) > 1e-9,
                    _ => qStr.Contains(expected, StringComparison.OrdinalIgnoreCase)
                };
            }
            return op switch
            {
                "=" => string.Equals(qty.Kind, expected, StringComparison.OrdinalIgnoreCase) || string.Equals(qty.DisplayUnit, expected, StringComparison.OrdinalIgnoreCase),
                "!=" => !string.Equals(qty.Kind, expected, StringComparison.OrdinalIgnoreCase),
                _ => qStr.Contains(expected, StringComparison.OrdinalIgnoreCase)
            };
        }

        var actualStr = Convert.ToString(actual, CultureInfo.InvariantCulture) ?? string.Empty;
        return op switch
        {
            "=" => string.Equals(actualStr, expected, StringComparison.OrdinalIgnoreCase),
            "!=" => !string.Equals(actualStr, expected, StringComparison.OrdinalIgnoreCase),
            "~" or ":" => actualStr.Contains(expected, StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }

    private static bool TryToDouble(object? val, out double result)
    {
        switch (val)
        {
            case double d: result = d; return true;
            case float f: result = f; return true;
            case int i: result = i; return true;
            case long l: result = l; return true;
            case decimal m: result = (double)m; return true;
            default:
                return double.TryParse(
                    Convert.ToString(val, CultureInfo.InvariantCulture),
                    NumberStyles.Any,
                    CultureInfo.InvariantCulture,
                    out result);
        }
    }

    private static bool MatchesRegex(LogEvent evt, string rawPattern)
    {
        if (string.IsNullOrWhiteSpace(rawPattern))
            return true;

        string pattern = rawPattern.Trim();
        var options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        if (pattern.StartsWith('/') && pattern.Length > 1)
        {
            int lastSlash = pattern.LastIndexOf('/');
            if (lastSlash > 0)
            {
                var flags = pattern[(lastSlash + 1)..];
                pattern = pattern[1..lastSlash];
                if (flags.Contains('c'))
                    options &= ~RegexOptions.IgnoreCase;
            }
        }

        try
        {
            var regex = new Regex(pattern, options, TimeSpan.FromMilliseconds(100));
            if (regex.IsMatch(evt.Message) || regex.IsMatch(evt.Logger))
                return true;
            if (!string.IsNullOrEmpty(evt.Exception) && regex.IsMatch(evt.Exception))
                return true;
            if (!string.IsNullOrEmpty(evt.Stage) && regex.IsMatch(evt.Stage))
                return true;
            foreach (var kv in evt.Properties)
            {
                var s = Convert.ToString(kv.Value, CultureInfo.InvariantCulture);
                if (!string.IsNullOrEmpty(s) && regex.IsMatch(s))
                    return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static bool ContainsIgnoreCase(string? haystack, string needle) =>
        !string.IsNullOrEmpty(haystack) && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);
}
