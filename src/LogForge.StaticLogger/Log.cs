using System.Collections.Immutable;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using LogForge.StaticLogger.Internal;

namespace LogForge.StaticLogger;

/// <summary>
/// Zero-dependency static-only structured logger for C# / .NET 11.
/// Features a lock-free volatile fast path (~1ns / 0 allocations when disabled or no sinks attached),
/// [InterpolatedStringHandler] short-circuiting, ReadOnlySpan params, struct Scopes/Stages,
/// compile-time [Conditional] methods, and SharpUnits SemanticQuantity emission.
/// </summary>
public static class Log
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly Lock Gate = new();
    private static readonly Dictionary<string, object?> GlobalProps = new(StringComparer.OrdinalIgnoreCase);
    private static readonly List<Action<StaticLogRecord>> InProcSinks = new();
    private static readonly AsyncLocal<ImmutableStack<IReadOnlyDictionary<string, object?>>> ScopeStack = new();

    private static LogConfig _config = new();
    private static BackgroundDispatcher? _dispatcher;
    private static volatile int _effectiveMinLevel = (int)StaticLogLevel.Off;

    public static bool Enabled
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _config.Enabled;
        set => SetEnabled(value);
    }

    public static bool IsAnyEnabled
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _effectiveMinLevel < (int)StaticLogLevel.Off;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsEnabled(StaticLogLevel level) =>
        (int)level >= _effectiveMinLevel;

    private static void RecomputeEffectiveMinLevelLocked()
    {
        if (!_config.Enabled || (InProcSinks.Count == 0 && _dispatcher is null))
        {
            _effectiveMinLevel = (int)StaticLogLevel.Off;
        }
        else
        {
            _effectiveMinLevel = (int)_config.MinimumLevel;
        }
    }

    public static void Configure(Action<LogConfig> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        lock (Gate)
        {
            var next = new LogConfig();
            configure(next);
            _config = next;
            _dispatcher?.Dispose();
            _dispatcher = next.Enabled && NeedsBackgroundDispatcher(next)
                ? new BackgroundDispatcher(next)
                : null;
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void SetEnabled(bool enabled)
    {
        lock (Gate)
        {
            _config.Enabled = enabled;
            if (!enabled)
            {
                _dispatcher?.Dispose();
                _dispatcher = null;
            }
            else if (_dispatcher is null && NeedsBackgroundDispatcher(_config))
            {
                _dispatcher = new BackgroundDispatcher(_config);
            }
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void SetMinimumLevel(StaticLogLevel level)
    {
        lock (Gate)
        {
            _config.MinimumLevel = level;
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void AddSink(Action<StaticLogRecord> sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        lock (Gate)
        {
            if (!InProcSinks.Contains(sink))
                InProcSinks.Add(sink);
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void RemoveSink(Action<StaticLogRecord> sink)
    {
        lock (Gate)
        {
            InProcSinks.Remove(sink);
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void ClearSinks()
    {
        lock (Gate)
        {
            InProcSinks.Clear();
            RecomputeEffectiveMinLevelLocked();
        }
    }

    public static void SetGlobalProperty(string key, object? value)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        lock (Gate)
        {
            if (value is null)
                GlobalProps.Remove(key);
            else
                GlobalProps[key] = value;
        }
    }

    public static void SetRunId(string? runId)
    {
        lock (Gate)
        {
            _config.RunId = runId;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ScopeGuard Scope(params ReadOnlySpan<LogField> fields)
    {
        if (!IsAnyEnabled) return default;
        return PushScopeSlow(fields);
    }

    private static ScopeGuard PushScopeSlow(ReadOnlySpan<LogField> fields)
    {
        var dict = new Dictionary<string, object?>(fields.Length, StringComparer.OrdinalIgnoreCase);
        foreach (var field in fields)
        {
            if (!string.IsNullOrWhiteSpace(field.Key))
                dict[field.Key] = field.ToBoxedValue();
        }

        var prior = ScopeStack.Value ?? ImmutableStack<IReadOnlyDictionary<string, object?>>.Empty;
        ScopeStack.Value = prior.Push(dict);
        return new ScopeGuard(prior);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static StageScope Stage(string stageName, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return default;
        return new StageScope(stageName, fields.ToArray());
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ScopeGuard Correlation(string? traceId = null, string? spanId = null)
    {
        if (!IsAnyEnabled) return default;
        string tId = string.IsNullOrWhiteSpace(traceId) ? Guid.NewGuid().ToString("N")[..16] : traceId;
        string sId = string.IsNullOrWhiteSpace(spanId) ? Guid.NewGuid().ToString("N")[..16] : spanId;
        return PushScopeSlow([("TraceId", tId), ("SpanId", sId)]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Metric(string name, double value, string? unit = null, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        MetricSlow(name, value, unit, fields);
    }

    private static void MetricSlow(string name, double value, string? unit, ReadOnlySpan<LogField> fields)
    {
        var list = new List<LogField>(fields.Length + 3)
        {
            ("MetricName", name),
            ("MetricValue", value)
        };
        if (!string.IsNullOrWhiteSpace(unit))
            list.Add(("MetricUnit", unit));
        foreach (var f in fields) list.Add(f);

        var msg = string.IsNullOrWhiteSpace(unit)
            ? $"Metric {name}={value:G}"
            : $"Metric {name}={value:G} {unit}";
        Write(StaticLogLevel.Info, msg, null, null, null, null, null, list.ToArray());
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Quantity(
        string name,
        double siValue,
        string kind,
        string? displayUnit = null,
        double? standardUncertainty = null,
        params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        QuantitySlow(name, siValue, kind, displayUnit, standardUncertainty, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Measurement(
        string name,
        double siValue,
        double standardUncertainty,
        string kind,
        string? displayUnit = null,
        params ReadOnlySpan<LogField> fields) =>
        Quantity(name, siValue, kind, displayUnit, standardUncertainty, fields);

    private static void QuantitySlow(
        string name,
        double siValue,
        string kind,
        string? displayUnit,
        double? standardUncertainty,
        ReadOnlySpan<LogField> fields)
    {
        var envelope = new StaticQuantity
        {
            Version = 1,
            Kind = kind,
            SiValue = siValue,
            DisplayUnit = displayUnit,
            StandardUncertainty = standardUncertainty
        };

        var extra = new LogField[fields.Length + 1];
        extra[0] = (name, (object?)envelope);
        for (int i = 0; i < fields.Length; i++)
            extra[i + 1] = fields[i];

        var unitSuffix = string.IsNullOrWhiteSpace(displayUnit) ? "SI" : displayUnit;
        var unc = standardUncertainty.HasValue ? $" +/- {standardUncertainty.Value:G}" : string.Empty;
        var msg = $"Quantity {name}={siValue:G} {unitSuffix}{unc} ({kind})";
        Write(StaticLogLevel.Info, msg, null, null, null, null, null, extra);
    }

    // --- Fast-path level methods (ReadOnlySpan<LogField> params = 0 alloc when disabled) ---

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Trace(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Trace)) return;
        Write(StaticLogLevel.Trace, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Debug(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Debug)) return;
        Write(StaticLogLevel.Debug, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Info(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        Write(StaticLogLevel.Info, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Warn(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Warn)) return;
        Write(StaticLogLevel.Warn, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Error(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Error)) return;
        Write(StaticLogLevel.Error, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Error(Exception exception, string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Error)) return;
        Write(StaticLogLevel.Error, message, exception, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Fatal(string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Fatal)) return;
        Write(StaticLogLevel.Fatal, message, null, null, null, null, null, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Fatal(Exception exception, string message, params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Fatal)) return;
        Write(StaticLogLevel.Fatal, message, exception, null, null, null, null, fields);
    }

    // --- Zero-alloc [InterpolatedStringHandler] overloads ---

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Trace(ref TraceLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Trace, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Debug(ref DebugLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Debug, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Info(ref InfoLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Info, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Warn(ref WarnLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Warn, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Error(ref ErrorLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Error, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    [OverloadResolutionPriority(1)]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Fatal(ref FatalLogHandler message, params ReadOnlySpan<LogField> fields)
    {
        if (!message.IsEnabled) return;
        Write(StaticLogLevel.Fatal, message.ToStringAndClear(), null, null, null, null, null, fields);
    }

    // --- Tier 1 Compile-time stripped methods (0 instructions when symbol undefined) ---

    [Conditional("LOGFORGE_ENABLED")]
    public static void ConditionalTrace(string message, params LogField[] fields) =>
        Trace(message, fields.AsSpan());

    [Conditional("LOGFORGE_ENABLED")]
    public static void ConditionalDebug(string message, params LogField[] fields) =>
        Debug(message, fields.AsSpan());

    [Conditional("LOGFORGE_ENABLED")]
    public static void ConditionalInfo(string message, params LogField[] fields) =>
        Info(message, fields.AsSpan());

    [Conditional("DEBUG")]
    public static void DebugOnly(string message, params LogField[] fields) =>
        Debug(message, fields.AsSpan());

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void LogEvent(
        StaticLogLevel level,
        string message,
        Exception? exception = null,
        string? logger = null,
        string? stage = null,
        double? elapsedMs = null,
        IReadOnlyList<StaticLogArtifact>? artifacts = null,
        params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(level)) return;
        Write(level, message, exception, logger, stage, elapsedMs, artifacts, fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Screenshot(
        string message,
        string imagePath,
        string? label = null,
        params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        var artifact = new StaticLogArtifact("screenshot", imagePath, label ?? "Screenshot", InferMime(imagePath, "image/png"));
        Write(StaticLogLevel.Info, message, null, null, null, null, [artifact], fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void PlaywrightTrace(
        string message,
        string traceZipPath,
        string? label = null,
        params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        var artifact = new StaticLogArtifact("playwright_trace", traceZipPath, label ?? "Playwright Trace", "application/zip");
        Write(StaticLogLevel.Info, message, null, null, null, null, [artifact], fields);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Artifact(
        string message,
        string kind,
        string path,
        string? label = null,
        string? mimeType = null,
        params ReadOnlySpan<LogField> fields)
    {
        if (!IsEnabled(StaticLogLevel.Info)) return;
        var artifact = new StaticLogArtifact(kind, path, label, mimeType ?? InferMime(path, "application/octet-stream"));
        Write(StaticLogLevel.Info, message, null, null, null, null, [artifact], fields);
    }

    public static void Flush(TimeSpan? timeout = null)
    {
        BackgroundDispatcher? dispatcher;
        lock (Gate)
        {
            dispatcher = _dispatcher;
        }
        dispatcher?.Flush(timeout);
    }

    public static void Shutdown()
    {
        BackgroundDispatcher? dispatcher;
        lock (Gate)
        {
            dispatcher = _dispatcher;
            _dispatcher = null;
            RecomputeEffectiveMinLevelLocked();
        }
        dispatcher?.Dispose();
    }

    internal static void Write(
        StaticLogLevel level,
        string message,
        Exception? exception,
        string? logger,
        string? stage,
        double? elapsedMs,
        IReadOnlyList<StaticLogArtifact>? artifacts,
        ReadOnlySpan<LogField> fields,
        [CallerFilePath] string callerFile = "")
    {
        if (!IsEnabled(level))
            return;

        LogConfig cfg;
        BackgroundDispatcher? dispatcher;
        Action<StaticLogRecord>[] sinksSnapshot;
        var merged = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        lock (Gate)
        {
            cfg = _config;
            if (!cfg.Enabled || level < cfg.MinimumLevel)
                return;

            dispatcher = _dispatcher;
            sinksSnapshot = InProcSinks.ToArray();
            if (sinksSnapshot.Length == 0 && dispatcher is null)
                return;

            foreach (var kv in GlobalProps)
                merged[kv.Key] = kv.Value;
        }

        // Apply AsyncLocal scopes oldest-to-newest so inner scopes override outer ones
        var stack = ScopeStack.Value;
        if (stack is not null && !stack.IsEmpty)
        {
            var frames = stack.ToArray();
            for (int i = frames.Length - 1; i >= 0; i--)
            {
                foreach (var kv in frames[i])
                    merged[kv.Key] = kv.Value;
            }
        }

        foreach (var field in fields)
        {
            if (!string.IsNullOrWhiteSpace(field.Key))
                merged[field.Key] = field.ToBoxedValue();
        }

        string? runId = cfg.RunId;
        if (merged.TryGetValue("RunId", out var runVal) && runVal is not null)
            runId = Convert.ToString(runVal);

        string? resolvedStage = stage;
        if (string.IsNullOrWhiteSpace(resolvedStage) && merged.TryGetValue("Stage", out var stVal) && stVal is not null)
            resolvedStage = Convert.ToString(stVal);

        string resolvedLogger = !string.IsNullOrWhiteSpace(logger)
            ? logger
            : (string.IsNullOrWhiteSpace(callerFile) ? cfg.Application : Path.GetFileNameWithoutExtension(callerFile));

        var record = new StaticLogRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = level,
            Logger = resolvedLogger,
            Message = message,
            Exception = exception?.ToString(),
            RunId = runId,
            Machine = cfg.Machine,
            Application = cfg.Application,
            ProcessId = Environment.ProcessId,
            ThreadId = Environment.CurrentManagedThreadId,
            Stage = resolvedStage,
            ElapsedMs = elapsedMs,
            Properties = new ReadOnlyDictionary<string, object?>(merged),
            Artifacts = artifacts ?? Array.Empty<StaticLogArtifact>()
        };

        foreach (var sink in sinksSnapshot)
        {
            try { sink(record); } catch { }
        }

        if (dispatcher is not null)
        {
            var json = JsonSerializer.Serialize(record, JsonOptions);
            dispatcher.Enqueue(json);
        }
    }

    private static bool NeedsBackgroundDispatcher(LogConfig cfg) =>
        cfg.ConsoleEnabled
        || !string.IsNullOrWhiteSpace(cfg.FilePath)
        || !string.IsNullOrWhiteSpace(cfg.TcpEndpoint)
        || !string.IsNullOrWhiteSpace(cfg.UdpEndpoint)
        || !string.IsNullOrWhiteSpace(cfg.HttpEndpoint);

    private static string InferMime(string path, string fallback) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".webp" => "image/webp",
            ".zip" => "application/zip",
            _ => fallback
        };

    public readonly struct ScopeGuard : IDisposable
    {
        private readonly ImmutableStack<IReadOnlyDictionary<string, object?>>? _prior;
        private readonly bool _active;

        internal ScopeGuard(ImmutableStack<IReadOnlyDictionary<string, object?>> prior)
        {
            _prior = prior;
            _active = true;
        }

        public void Dispose()
        {
            if (_active)
            {
                ScopeStack.Value = _prior ?? ImmutableStack<IReadOnlyDictionary<string, object?>>.Empty;
            }
        }
    }

    internal sealed class StageState
    {
        public readonly string StageName;
        public readonly LogField[] Fields;
        public readonly Stopwatch Sw;
        public readonly List<StaticLogArtifact> Artifacts = new();
        public Exception? Failure;
        public int Disposed;

        public StageState(string stageName, LogField[] fields)
        {
            StageName = stageName;
            Fields = fields;
            Sw = Stopwatch.StartNew();
        }
    }

    public readonly struct StageScope : IDisposable
    {
        private readonly StageState? _state;

        internal StageScope(string stageName, LogField[] fields) =>
            _state = new StageState(stageName, fields);

        public void Fail(Exception ex)
        {
            if (_state is not null) _state.Failure = ex;
        }

        public void AttachArtifact(string kind, string path, string? label = null, string? mimeType = null) =>
            _state?.Artifacts.Add(new StaticLogArtifact(kind, path, label, mimeType));

        public void Dispose()
        {
            if (_state is null || Interlocked.Exchange(ref _state.Disposed, 1) != 0)
                return;

            _state.Sw.Stop();
            double elapsedMs = Math.Round(_state.Sw.Elapsed.TotalMilliseconds, 3);
            var level = _state.Failure is null ? StaticLogLevel.Info : StaticLogLevel.Error;
            var msg = _state.Failure is null
                ? $"Stage '{_state.StageName}' completed in {elapsedMs:F1}ms"
                : $"Stage '{_state.StageName}' failed after {elapsedMs:F1}ms: {_state.Failure.Message}";

            Write(level, msg, _state.Failure, null, _state.StageName, elapsedMs, _state.Artifacts, _state.Fields);
        }
    }
}
