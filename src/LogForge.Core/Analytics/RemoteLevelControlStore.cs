namespace LogForge.Core.Analytics;

public sealed record RemoteLevelControlSnapshot(
    long Version,
    string? DefaultFilterSpec,
    IReadOnlyDictionary<string, string> ApplicationSpecs,
    DateTimeOffset UpdatedUtc);

/// <summary>
/// Thread-safe live remote level control store allowing SDKs to poll LOGFORGE_FILTER overrides
/// toggled from the LogForge Web UI or API without restarting applications.
/// </summary>
public sealed class RemoteLevelControlStore
{
    private readonly Lock _gate = new();
    private long _version = 1;
    private string? _defaultFilterSpec;
    private readonly Dictionary<string, string> _appSpecs = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _updatedUtc = DateTimeOffset.UtcNow;

    public RemoteLevelControlSnapshot GetSnapshot()
    {
        lock (_gate)
        {
            return new RemoteLevelControlSnapshot(
                Version: _version,
                DefaultFilterSpec: _defaultFilterSpec,
                ApplicationSpecs: new Dictionary<string, string>(_appSpecs, StringComparer.OrdinalIgnoreCase),
                UpdatedUtc: _updatedUtc);
        }
    }

    public string? ResolveForApplication(string? application)
    {
        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(application) && _appSpecs.TryGetValue(application, out var spec))
                return spec;
            return _defaultFilterSpec;
        }
    }

    public RemoteLevelControlSnapshot Update(string? defaultFilterSpec, IReadOnlyDictionary<string, string>? appSpecs = null)
    {
        lock (_gate)
        {
            _defaultFilterSpec = string.IsNullOrWhiteSpace(defaultFilterSpec) ? null : defaultFilterSpec.Trim();
            if (appSpecs is not null)
            {
                _appSpecs.Clear();
                foreach (var kv in appSpecs)
                {
                    if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
                        _appSpecs[kv.Key.Trim()] = kv.Value.Trim();
                }
            }
            _version++;
            _updatedUtc = DateTimeOffset.UtcNow;
            return GetSnapshot();
        }
    }
}
