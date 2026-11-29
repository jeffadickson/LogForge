using System.Text.Json;
using System.Text.Json.Serialization;
using LogForge.Core.Models;

namespace LogForge.Core.Query;

public sealed record SavedFilter
{
    public string Name { get; init; } = string.Empty;
    public string? Description { get; init; }
    public List<LogSeverity>? Levels { get; init; }
    public string? RunId { get; init; }
    public string? Machine { get; init; }
    public string? Stage { get; init; }
    public string? SearchQuery { get; init; }
    public bool OnlyWithArtifacts { get; init; }
    public double? MinElapsedMs { get; init; }
    public GroupByMode GroupBy { get; init; } = GroupByMode.None;

    public LogFilter ToLogFilter() => new()
    {
        Levels = Levels is { Count: > 0 } ? new HashSet<LogSeverity>(Levels) : null,
        RunId = RunId,
        Machine = Machine,
        Stage = Stage,
        SearchQuery = SearchQuery,
        OnlyWithArtifacts = OnlyWithArtifacts,
        MinElapsedMs = MinElapsedMs,
        GroupBy = GroupBy
    };

    public static SavedFilter FromLogFilter(string name, LogFilter filter, string? description = null) => new()
    {
        Name = name,
        Description = description,
        Levels = filter.Levels is { Count: > 0 } ? filter.Levels.ToList() : null,
        RunId = filter.RunId,
        Machine = filter.Machine,
        Stage = filter.Stage,
        SearchQuery = filter.SearchQuery,
        OnlyWithArtifacts = filter.OnlyWithArtifacts,
        MinElapsedMs = filter.MinElapsedMs,
        GroupBy = filter.GroupBy
    };
}

/// <summary>
/// Thread-safe JSON persistence for saved filters with built-in presets.
/// </summary>
public sealed class SavedFilterStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly Lock _gate = new();
    private readonly List<SavedFilter> _filters = new();

    public SavedFilterStore(string? filePath = null)
    {
        FilePath = filePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LogForge",
            "filters.json");

        LoadOrInitialize();
    }

    public string FilePath { get; }

    public IReadOnlyList<SavedFilter> GetAll()
    {
        lock (_gate)
        {
            return _filters.ToList();
        }
    }

    public void Save(SavedFilter filter)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (string.IsNullOrWhiteSpace(filter.Name))
            throw new ArgumentException("Filter name cannot be empty.", nameof(filter));

        lock (_gate)
        {
            int idx = _filters.FindIndex(f => string.Equals(f.Name, filter.Name, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
                _filters[idx] = filter;
            else
                _filters.Add(filter);

            PersistLocked();
        }
    }

    public bool Delete(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;

        lock (_gate)
        {
            int removed = _filters.RemoveAll(f => string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                PersistLocked();
                return true;
            }
            return false;
        }
    }

    private void LoadOrInitialize()
    {
        lock (_gate)
        {
            if (File.Exists(FilePath))
            {
                try
                {
                    var json = File.ReadAllText(FilePath);
                    var loaded = JsonSerializer.Deserialize<List<SavedFilter>>(json, JsonOptions);
                    if (loaded is { Count: > 0 })
                    {
                        _filters.AddRange(loaded);
                        return;
                    }
                }
                catch
                {
                    // Fall back to defaults if file is corrupt
                }
            }

            _filters.AddRange(CreateDefaultPresets());
            TryPersistSafeLocked();
        }
    }

    private void PersistLocked()
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(_filters, JsonOptions);
        File.WriteAllText(FilePath, json);
    }

    private void TryPersistSafeLocked()
    {
        try
        {
            PersistLocked();
        }
        catch
        {
            // Ignore persistence failures on read-only paths during initialization
        }
    }

    public static IReadOnlyList<SavedFilter> CreateDefaultPresets() =>
    [
        new SavedFilter
        {
            Name = "All Events",
            Description = "Show every incoming event across all levels"
        },
        new SavedFilter
        {
            Name = "Errors & Fatal",
            Description = "Errors, fatal events, and exceptions",
            Levels = [LogSeverity.Error, LogSeverity.Fatal]
        },
        new SavedFilter
        {
            Name = "Slow Stages (>500ms)",
            Description = "Operations exceeding 500ms",
            MinElapsedMs = 500
        },
        new SavedFilter
        {
            Name = "With Screenshots or Traces",
            Description = "Events carrying screenshot or Playwright trace artifacts",
            OnlyWithArtifacts = true
        }
    ];
}
