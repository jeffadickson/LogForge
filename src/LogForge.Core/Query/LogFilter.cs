using LogForge.Core.Models;

namespace LogForge.Core.Query;

public enum GroupByMode
{
    None = 0,
    RunId = 1,
    Machine = 2,
    MachineAndRun = 3,
    Stage = 4,
    Application = 5
}

/// <summary>
/// Filter and grouping criteria evaluated against LogEvent instances.
/// </summary>
public sealed class LogFilter
{
    public HashSet<LogSeverity>? Levels { get; set; }
    public string? RunId { get; set; }
    public string? Machine { get; set; }
    public string? Application { get; set; }
    public string? Logger { get; set; }
    public string? Stage { get; set; }
    public string? SearchQuery { get; set; }
    public bool OnlyWithArtifacts { get; set; }
    public double? MinElapsedMs { get; set; }
    public DateTimeOffset? SinceUtc { get; set; }
    public GroupByMode GroupBy { get; set; } = GroupByMode.None;

    public LogFilter Clone() => new()
    {
        Levels = Levels is null ? null : new HashSet<LogSeverity>(Levels),
        RunId = RunId,
        Machine = Machine,
        Application = Application,
        Logger = Logger,
        Stage = Stage,
        SearchQuery = SearchQuery,
        OnlyWithArtifacts = OnlyWithArtifacts,
        MinElapsedMs = MinElapsedMs,
        SinceUtc = SinceUtc,
        GroupBy = GroupBy
    };
}
