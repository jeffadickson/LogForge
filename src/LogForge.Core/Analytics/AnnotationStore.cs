using System.Text.Json;
using LogForge.Core.Protocol;

namespace LogForge.Core.Analytics;

public sealed record EventAnnotation(
    long SequenceId,
    bool Bookmarked,
    string? Note,
    DateTimeOffset UpdatedUtc);

public sealed record ColorRule(
    string Id,
    string Name,
    string Query,
    string ColorHex);

/// <summary>
/// Thread-safe store for row bookmarks, triage notes, and custom query-based row color rules.
/// </summary>
public sealed class AnnotationStore
{
    private sealed class PersistedState
    {
        public List<EventAnnotation> Annotations { get; set; } = new();
        public List<ColorRule> ColorRules { get; set; } = new();
    }

    private readonly Lock _gate = new();
    private readonly Dictionary<long, EventAnnotation> _annotations = new();
    private readonly Dictionary<string, ColorRule> _colorRules = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _persistPath;

    public AnnotationStore(string? persistPath = null)
    {
        _persistPath = persistPath;
        if (!string.IsNullOrWhiteSpace(_persistPath) && File.Exists(_persistPath))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<PersistedState>(File.ReadAllText(_persistPath), LogEventSerializer.JsonOptions);
                if (loaded is not null)
                {
                    foreach (var a in loaded.Annotations) _annotations[a.SequenceId] = a;
                    foreach (var r in loaded.ColorRules) _colorRules[r.Id] = r;
                }
            }
            catch { }
        }
    }

    public IReadOnlyList<EventAnnotation> GetAnnotations()
    {
        lock (_gate) return _annotations.Values.OrderBy(a => a.SequenceId).ToList();
    }

    public EventAnnotation UpsertAnnotation(long sequenceId, bool bookmarked, string? note)
    {
        lock (_gate)
        {
            var entry = new EventAnnotation(sequenceId, bookmarked, string.IsNullOrWhiteSpace(note) ? null : note.Trim(), DateTimeOffset.UtcNow);
            if (!entry.Bookmarked && entry.Note is null)
                _annotations.Remove(sequenceId);
            else
                _annotations[sequenceId] = entry;
            PersistLocked();
            return entry;
        }
    }

    public bool DeleteAnnotation(long sequenceId)
    {
        lock (_gate)
        {
            var removed = _annotations.Remove(sequenceId);
            if (removed) PersistLocked();
            return removed;
        }
    }

    public IReadOnlyList<ColorRule> GetColorRules()
    {
        lock (_gate) return _colorRules.Values.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public ColorRule UpsertColorRule(ColorRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var normalized = string.IsNullOrWhiteSpace(rule.Id)
            ? rule with { Id = Guid.NewGuid().ToString("N")[..8] }
            : rule;
        lock (_gate)
        {
            _colorRules[normalized.Id] = normalized;
            PersistLocked();
            return normalized;
        }
    }

    public bool DeleteColorRule(string id)
    {
        lock (_gate)
        {
            var removed = _colorRules.Remove(id);
            if (removed) PersistLocked();
            return removed;
        }
    }

    private void PersistLocked()
    {
        if (string.IsNullOrWhiteSpace(_persistPath)) return;
        try
        {
            var dir = Path.GetDirectoryName(_persistPath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            var state = new PersistedState
            {
                Annotations = _annotations.Values.OrderBy(a => a.SequenceId).ToList(),
                ColorRules = _colorRules.Values.ToList()
            };
            File.WriteAllText(_persistPath, JsonSerializer.Serialize(state, LogEventSerializer.JsonOptions));
        }
        catch { }
    }
}
