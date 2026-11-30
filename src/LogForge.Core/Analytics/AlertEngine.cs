using System.Net.Http;
using System.Text;
using System.Text.Json;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;

namespace LogForge.Core.Analytics;

public sealed record AlertRule
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..8];
    public required string Name { get; init; }
    public string Query { get; init; } = "level>=error";
    public int ThresholdCount { get; init; } = 1;
    public int WindowSeconds { get; init; } = 60;
    public int CooldownSeconds { get; init; } = 30;
    public string? WebhookUrl { get; init; }
    public bool Enabled { get; init; } = true;
}

public sealed record AlertTrigger(
    string Id,
    string RuleId,
    string RuleName,
    DateTimeOffset TriggeredUtc,
    int MatchCount,
    long SampleSeq,
    string Message,
    string Query);

/// <summary>
/// Thread-safe live alert rule evaluator with sliding-window threshold checks,
/// cooldown suppression, trigger history, and non-blocking HTTP webhook dispatch.
/// </summary>
public sealed class AlertEngine
{
    private static readonly HttpClient SharedHttp = new() { Timeout = TimeSpan.FromSeconds(3) };

    private readonly Lock _gate = new();
    private readonly Dictionary<string, AlertRule> _rules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _matches = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _lastFired = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<AlertTrigger> _history = new();

    public event Action<AlertTrigger>? OnAlertTriggered;

    public IReadOnlyList<AlertRule> GetRules()
    {
        lock (_gate) return _rules.Values.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public AlertRule UpsertRule(AlertRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var normalized = string.IsNullOrWhiteSpace(rule.Id)
            ? rule with { Id = Guid.NewGuid().ToString("N")[..8] }
            : rule;
        lock (_gate)
        {
            _rules[normalized.Id] = normalized;
        }
        return normalized;
    }

    public bool DeleteRule(string id)
    {
        lock (_gate)
        {
            _matches.Remove(id);
            _lastFired.Remove(id);
            return _rules.Remove(id);
        }
    }

    public IReadOnlyList<AlertTrigger> GetHistory(int limit = 100)
    {
        lock (_gate)
        {
            return _history.TakeLast(Math.Max(1, limit)).Reverse().ToList();
        }
    }

    public IReadOnlyList<AlertTrigger> Evaluate(LogEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        List<AlertRule> activeRules;
        lock (_gate)
        {
            if (_rules.Count == 0) return Array.Empty<AlertTrigger>();
            activeRules = _rules.Values.Where(r => r.Enabled).ToList();
        }

        if (activeRules.Count == 0) return Array.Empty<AlertTrigger>();

        var fired = new List<AlertTrigger>();
        var now = evt.TimestampUtc == default ? DateTimeOffset.UtcNow : evt.TimestampUtc;

        foreach (var rule in activeRules)
        {
            var filter = new LogFilter { SearchQuery = rule.Query };
            if (!LogQueryEvaluator.Matches(evt, filter))
                continue;

            AlertTrigger? trigger = null;
            lock (_gate)
            {
                if (!_matches.TryGetValue(rule.Id, out var q))
                {
                    q = new Queue<DateTimeOffset>();
                    _matches[rule.Id] = q;
                }
                q.Enqueue(now);

                var cutoff = now.AddSeconds(-Math.Max(1, rule.WindowSeconds));
                while (q.Count > 0 && q.Peek() < cutoff)
                    q.Dequeue();

                int threshold = Math.Max(1, rule.ThresholdCount);
                if (q.Count >= threshold)
                {
                    bool inCooldown = _lastFired.TryGetValue(rule.Id, out var prev) &&
                                      (now - prev).TotalSeconds < Math.Max(0, rule.CooldownSeconds);
                    if (!inCooldown)
                    {
                        _lastFired[rule.Id] = now;
                        trigger = new AlertTrigger(
                            Id: Guid.NewGuid().ToString("N")[..10],
                            RuleId: rule.Id,
                            RuleName: rule.Name,
                            TriggeredUtc: DateTimeOffset.UtcNow,
                            MatchCount: q.Count,
                            SampleSeq: evt.SequenceId,
                            Message: evt.Message,
                            Query: rule.Query);
                        _history.Add(trigger);
                        if (_history.Count > 500)
                            _history.RemoveAt(0);
                    }
                }
            }

            if (trigger is not null)
            {
                fired.Add(trigger);
                try { OnAlertTriggered?.Invoke(trigger); } catch { }
                if (!string.IsNullOrWhiteSpace(rule.WebhookUrl))
                    DispatchWebhookAsync(rule.WebhookUrl, trigger);
            }
        }

        return fired;
    }

    private static void DispatchWebhookAsync(string webhookUrl, AlertTrigger trigger)
    {
        if (!Uri.TryCreate(webhookUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                var payload = JsonSerializer.Serialize(new
                {
                    text = $"[LogForge Alert] {trigger.RuleName}: {trigger.MatchCount} matches ({trigger.Query}) — seq #{trigger.SampleSeq}: {trigger.Message}",
                    alert = trigger
                }, LogEventSerializer.JsonOptions);
                using var content = new StringContent(payload, Encoding.UTF8, "application/json");
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await SharedHttp.PostAsync(uri, content, cts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Non-blocking best-effort webhook
            }
        });
    }
}
