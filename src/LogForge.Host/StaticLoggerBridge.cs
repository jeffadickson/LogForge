using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;
using LogForge.StaticLogger;

namespace LogForge.Host;

/// <summary>
/// Connects LogForge.StaticLogger.Log directly into an in-process LogEventStore with zero network hops.
/// </summary>
public static class LogForgeStaticBridge
{
    public static IDisposable AttachToStore(LogEventStore store)
    {
        ArgumentNullException.ThrowIfNull(store);

        Action<StaticLogRecord> handler = record =>
        {
            var artifacts = record.Artifacts
                .Select(a => new LogArtifact(a.Kind, a.Path, a.Label, a.MimeType ?? LogArtifact.InferMimeType(a.Kind, a.Path)))
                .ToList();

            var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
            {
                TimestampUtc = record.TimestampUtc,
                Level = MapLevel(record.Level),
                Logger = record.Logger,
                Message = record.Message,
                Exception = record.Exception,
                RunId = record.RunId,
                Machine = record.Machine,
                Application = record.Application,
                ProcessId = record.ProcessId,
                ThreadId = record.ThreadId,
                Stage = record.Stage,
                ElapsedMs = record.ElapsedMs,
                Properties = record.Properties,
                Artifacts = artifacts
            });

            store.Append(evt);
        };

        Log.AddSink(handler);
        return new BridgeSubscription(handler);
    }

    private static LogSeverity MapLevel(StaticLogLevel level) => level switch
    {
        StaticLogLevel.Trace => LogSeverity.Trace,
        StaticLogLevel.Debug => LogSeverity.Debug,
        StaticLogLevel.Info => LogSeverity.Info,
        StaticLogLevel.Warn => LogSeverity.Warn,
        StaticLogLevel.Error => LogSeverity.Error,
        StaticLogLevel.Fatal => LogSeverity.Fatal,
        _ => LogSeverity.Info
    };

    private sealed class BridgeSubscription : IDisposable
    {
        private Action<StaticLogRecord>? _handler;
        public BridgeSubscription(Action<StaticLogRecord> handler) => _handler = handler;

        public void Dispose()
        {
            var h = Interlocked.Exchange(ref _handler, null);
            if (h is not null) Log.RemoveSink(h);
        }
    }
}
