using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;
using Microsoft.Extensions.Logging;

namespace LogForge.Host.Logging;

public sealed class LogForgeLoggerOptions
{
    public string? Application { get; set; }
    public string? Machine { get; set; }
    public string? DefaultRunId { get; set; }
    public LogLevel MinimumLevel { get; set; } = LogLevel.Trace;
}

/// <summary>
/// Native Microsoft.Extensions.Logging ILoggerProvider that captures scopes, structured state,
/// exceptions, and auto-promotes RunId/Stage/ElapsedMs/ScreenshotPath/TracePath into LogEventStore.
/// </summary>
public sealed class LogForgeLoggerProvider : ILoggerProvider, ISupportExternalScope
{
    private readonly LogEventStore _store;
    private readonly LogForgeLoggerOptions _options;
    private readonly ConcurrentDictionary<string, LogForgeLogger> _loggers = new(StringComparer.Ordinal);
    private IExternalScopeProvider? _scopeProvider;

    public LogForgeLoggerProvider(LogEventStore store, LogForgeLoggerOptions? options = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options ?? new LogForgeLoggerOptions();
    }

    public ILogger CreateLogger(string categoryName) =>
        _loggers.GetOrAdd(categoryName, name => new LogForgeLogger(name, _store, _options, () => _scopeProvider));

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopeProvider = scopeProvider;

    public void Dispose() => _loggers.Clear();

    private sealed class LogForgeLogger : ILogger
    {
        private readonly string _categoryName;
        private readonly LogEventStore _store;
        private readonly LogForgeLoggerOptions _options;
        private readonly Func<IExternalScopeProvider?> _getScopeProvider;

        public LogForgeLogger(
            string categoryName,
            LogEventStore store,
            LogForgeLoggerOptions options,
            Func<IExternalScopeProvider?> getScopeProvider)
        {
            _categoryName = categoryName;
            _store = store;
            _options = options;
            _getScopeProvider = getScopeProvider;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull =>
            _getScopeProvider()?.Push(state);

        public bool IsEnabled(LogLevel logLevel) =>
            logLevel != LogLevel.None && logLevel >= _options.MinimumLevel;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;

            var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            if (eventId.Id != 0) props["EventId"] = eventId.Id;
            if (!string.IsNullOrWhiteSpace(eventId.Name)) props["EventName"] = eventId.Name;

            var scopeMessages = new List<string>();
            _getScopeProvider()?.ForEachScope((scope, list) =>
            {
                if (scope is IEnumerable<KeyValuePair<string, object?>> kvs)
                {
                    foreach (var kv in kvs)
                    {
                        if (!string.Equals(kv.Key, "{OriginalFormat}", StringComparison.Ordinal))
                            props[kv.Key] = kv.Value;
                    }
                }
                else if (scope is not null)
                {
                    var s = scope.ToString();
                    if (!string.IsNullOrWhiteSpace(s))
                        list.Add(s);
                }
            }, scopeMessages);

            if (scopeMessages.Count > 0)
                props["Scopes"] = string.Join(" => ", scopeMessages);

            if (state is IEnumerable<KeyValuePair<string, object?>> statePairs)
            {
                foreach (var kv in statePairs)
                {
                    if (!string.Equals(kv.Key, "{OriginalFormat}", StringComparison.Ordinal))
                        props[kv.Key] = kv.Value;
                }
            }

            var message = formatter is not null ? formatter(state, exception) : state?.ToString() ?? string.Empty;

            var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                Level = MapLevel(logLevel),
                Logger = _categoryName,
                Message = message,
                Exception = exception?.ToString(),
                RunId = _options.DefaultRunId,
                Machine = string.IsNullOrWhiteSpace(_options.Machine) ? Environment.MachineName : _options.Machine,
                Application = _options.Application,
                ProcessId = Environment.ProcessId,
                ThreadId = Environment.CurrentManagedThreadId,
                Properties = new ReadOnlyDictionary<string, object?>(props)
            });

            _store.Append(evt);
        }

        private static LogSeverity MapLevel(LogLevel level) => level switch
        {
            LogLevel.Trace => LogSeverity.Trace,
            LogLevel.Debug => LogSeverity.Debug,
            LogLevel.Information => LogSeverity.Info,
            LogLevel.Warning => LogSeverity.Warn,
            LogLevel.Error => LogSeverity.Error,
            LogLevel.Critical => LogSeverity.Fatal,
            _ => LogSeverity.Info
        };
    }
}

public static class LogForgeLoggingBuilderExtensions
{
    public static ILoggingBuilder AddLogForge(
        this ILoggingBuilder builder,
        LogEventStore store,
        Action<LogForgeLoggerOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(store);

        var options = new LogForgeLoggerOptions();
        configure?.Invoke(options);
        builder.AddProvider(new LogForgeLoggerProvider(store, options));
        return builder;
    }
}
