using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LogForge.Core.Artifacts;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Analytics;

public sealed record FlightRecorderTrigger(
    string TriggerId,
    long Epoch,
    string Reason,
    string SourceMachine,
    DateTimeOffset TriggeredUtc,
    int SnapshotEventCount,
    string? BundlePath);

/// <summary>
/// Distributed "Black-Box Flight Recorder" coordinator:
/// When an anomaly, fatal error, or SharpUnits threshold fires on any machine,
/// broadcasts a UDP dump trigger on the LAN, bumps the HTTP-pollable trigger epoch
/// so every connected SDK flushes its silent Trace/Debug backtrace ring buffer,
/// and optionally captures a self-contained .lfpack forensic bundle automatically.
/// </summary>
public sealed class FlightRecorderCoordinator
{
    public const int DefaultBroadcastPort = 4564;
    public const string ProtocolId = "logforge.flightrecorder.dump.v1";

    private readonly Lock _gate = new();
    private long _epoch;
    private readonly List<FlightRecorderTrigger> _history = new();

    public long CurrentEpoch { get { lock (_gate) return _epoch; } }

    public IReadOnlyList<FlightRecorderTrigger> GetHistory(int limit = 50)
    {
        lock (_gate) return _history.TakeLast(Math.Max(1, limit)).Reverse().ToList();
    }

    public async Task<FlightRecorderTrigger> TriggerDumpAsync(
        string reason,
        string? sourceMachine,
        LogEventStore store,
        ArtifactPolicy? artifactPolicy = null,
        AnnotationStore? annotations = null,
        int? udpBroadcastPort = null,
        string? autoBundleDir = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        var id = Guid.NewGuid().ToString("N")[..10];
        var now = DateTimeOffset.UtcNow;
        var machine = string.IsNullOrWhiteSpace(sourceMachine) ? Environment.MachineName : sourceMachine.Trim();
        var cleanReason = string.IsNullOrWhiteSpace(reason) ? "Manual flight-recorder dump" : reason.Trim();

        long epoch;
        lock (_gate)
        {
            _epoch++;
            epoch = _epoch;
        }

        if (udpBroadcastPort.HasValue && udpBroadcastPort.Value > 0)
        {
            try
            {
                using var udp = new UdpClient { EnableBroadcast = true };
                var wire = JsonSerializer.Serialize(new
                {
                    protocol = ProtocolId,
                    triggerId = id,
                    epoch,
                    reason = cleanReason,
                    sourceMachine = machine,
                    triggeredUtc = now
                }, LogEventSerializer.JsonOptions);
                var bytes = Encoding.UTF8.GetBytes(wire);
                await udp.SendAsync(bytes, new IPEndPoint(IPAddress.Broadcast, udpBroadcastPort.Value), ct).ConfigureAwait(false);
            }
            catch { }
        }

        var snap = store.GetSnapshot();
        string? bundlePath = null;
        if (!string.IsNullOrWhiteSpace(autoBundleDir))
        {
            try
            {
                Directory.CreateDirectory(autoBundleDir);
                bundlePath = Path.Combine(autoBundleDir, $"blackbox-{now:yyyyMMdd-HHmmss}-{id}.lfpack");
                using var fs = File.Create(bundlePath);
                IncidentBundleExporter.ExportToStream(fs, snap, null, artifactPolicy, annotations, ".NET 11 FlightRecorder");
            }
            catch { bundlePath = null; }
        }

        var record = new FlightRecorderTrigger(id, epoch, cleanReason, machine, now, snap.Count, bundlePath);
        lock (_gate)
        {
            _history.Add(record);
            if (_history.Count > 200)
                _history.RemoveRange(0, _history.Count - 200);
        }
        return record;
    }
}
