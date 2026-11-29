using System.Collections.ObjectModel;

namespace LogForge.Core.Models;

/// <summary>
/// Canonical immutable structured log event stored and queried by LogForge.
/// </summary>
public sealed record LogEvent
{
    private static readonly IReadOnlyDictionary<string, object?> EmptyProperties =
        new ReadOnlyDictionary<string, object?>(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase));

    private static readonly IReadOnlyList<LogArtifact> EmptyArtifacts = Array.Empty<LogArtifact>();

    public long SequenceId { get; init; }
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
    public LogSeverity Level { get; init; } = LogSeverity.Info;
    public string Logger { get; init; } = "App";
    public string Message { get; init; } = string.Empty;
    public string? Exception { get; init; }
    public string? RunId { get; init; }
    public string Machine { get; init; } = Environment.MachineName;
    public string? Application { get; init; }
    public int? ProcessId { get; init; }
    public int? ThreadId { get; init; }
    public string? Stage { get; init; }
    public double? ElapsedMs { get; init; }
    public IReadOnlyDictionary<string, object?> Properties { get; init; } = EmptyProperties;
    public IReadOnlyList<LogArtifact> Artifacts { get; init; } = EmptyArtifacts;
}
