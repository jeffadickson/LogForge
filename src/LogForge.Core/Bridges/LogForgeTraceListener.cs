using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Bridges;

/// <summary>
/// Bridges System.Diagnostics.TraceSource / Trace output directly into a LogEventStore,
/// parsing inline Key=Value tokens (RunId, ClipNumber, Stage, ElapsedMs, ScreenshotPath, etc.).
/// </summary>
public sealed class LogForgeTraceListener : TraceListener
{
    private readonly LogEventStore _store;
    private readonly string _machine;
    private readonly string? _application;

    public LogForgeTraceListener(LogEventStore store, string? application = null, string? machine = null)
        : base("LogForge")
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _application = application;
        _machine = string.IsNullOrWhiteSpace(machine) ? Environment.MachineName : machine;
    }

    public override void Write(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        Emit("Trace", LogSeverity.Info, message.TrimEnd());
    }

    public override void WriteLine(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        Emit("Trace", LogSeverity.Info, message.TrimEnd());
    }

    public override void TraceEvent(TraceEventCache? eventCache, string source, TraceEventType eventType, int id, string? message)
    {
        Emit(source, MapSeverity(eventType), message ?? string.Empty, eventCache, id);
    }

    public override void TraceEvent(TraceEventCache? eventCache, string source, TraceEventType eventType, int id, string? format, params object?[]? args)
    {
        var msg = format is null
            ? string.Empty
            : (args is { Length: > 0 } ? string.Format(CultureInfo.InvariantCulture, format, args) : format);
        Emit(source, MapSeverity(eventType), msg, eventCache, id);
    }

    public override void TraceData(TraceEventCache? eventCache, string source, TraceEventType eventType, int id, object? data)
    {
        Emit(source, MapSeverity(eventType), Convert.ToString(data, CultureInfo.InvariantCulture) ?? string.Empty, eventCache, id);
    }

    private void Emit(string source, LogSeverity severity, string message, TraceEventCache? cache = null, int? eventId = null)
    {
        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (eventId.HasValue && eventId.Value != 0)
            props["EventId"] = eventId.Value;

        ParseKeyValueTokens(message, props);

        var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
        {
            TimestampUtc = cache is not null ? new DateTimeOffset(cache.DateTime.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow,
            Level = severity,
            Logger = string.IsNullOrWhiteSpace(source) ? "TraceSource" : source,
            Message = message,
            Machine = _machine,
            Application = _application,
            ProcessId = cache?.ProcessId ?? Environment.ProcessId,
            ThreadId = int.TryParse(cache?.ThreadId, out var tid) ? tid : Environment.CurrentManagedThreadId,
            Properties = new ReadOnlyDictionary<string, object?>(props)
        });

        _store.Append(evt);
    }

    private static void ParseKeyValueTokens(string message, Dictionary<string, object?> props)
    {
        int i = 0;
        while (i < message.Length)
        {
            while (i < message.Length && char.IsWhiteSpace(message[i])) i++;
            if (i >= message.Length) break;

            int eq = message.IndexOf('=', i);
            int nextSpace = FindNextWhitespace(message, i);
            if (eq > i && (nextSpace == -1 || eq < nextSpace))
            {
                var key = message[i..eq].Trim();
                int valStart = eq + 1;
                string val;
                if (valStart < message.Length && message[valStart] == '"')
                {
                    int closeQuote = message.IndexOf('"', valStart + 1);
                    if (closeQuote > valStart)
                    {
                        val = message[(valStart + 1)..closeQuote];
                        i = closeQuote + 1;
                    }
                    else
                    {
                        val = message[valStart..];
                        i = message.Length;
                    }
                }
                else
                {
                    int end = FindNextWhitespace(message, valStart);
                    if (end == -1) end = message.Length;
                    val = message[valStart..end].TrimEnd(',', ';');
                    i = end;
                }

                if (IsValidKey(key))
                {
                    if (long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l))
                        props[key] = l;
                    else if (double.TryParse(val, NumberStyles.Float, CultureInfo.InvariantCulture, out var d))
                        props[key] = d;
                    else
                        props[key] = val;
                }
            }
            else
            {
                i = nextSpace == -1 ? message.Length : nextSpace + 1;
            }
        }
    }

    private static int FindNextWhitespace(string s, int start)
    {
        for (int i = start; i < s.Length; i++)
        {
            if (char.IsWhiteSpace(s[i])) return i;
        }
        return -1;
    }

    private static bool IsValidKey(string key) =>
        key.Length > 0 && key.All(c => char.IsLetterOrDigit(c) || c is '_' or '.');

    private static LogSeverity MapSeverity(TraceEventType type) => type switch
    {
        TraceEventType.Critical => LogSeverity.Fatal,
        TraceEventType.Error => LogSeverity.Error,
        TraceEventType.Warning => LogSeverity.Warn,
        TraceEventType.Information => LogSeverity.Info,
        TraceEventType.Verbose => LogSeverity.Debug,
        _ => LogSeverity.Trace
    };
}
