using System.IO.Compression;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Analytics;

public sealed record ReplayResult(
    string SourcePath,
    int TotalLoaded,
    int ReplayedCount,
    double SpeedMultiplier);

/// <summary>
/// Incident DVR / Time-Travel Replayer:
/// Loads events from an `.lfpack` ZIP bundle, `.lfcol` columnar archive, `.ndjson`, or `.ndjson.gz`
/// and replays them into a live LogEventStore at 1x real-time, 10x fast-forward, instant (0),
/// or step-by-step for deterministic incident debugging and alert-rule backtesting.
/// </summary>
public static class IncidentReplayer
{
    public static IReadOnlyList<LogEvent> LoadEvents(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException($"Replay source not found: {path}", path);

        var lower = path.ToLowerInvariant();
        if (lower.EndsWith(".lfcol"))
            return ColumnarLogCodec.Decode(File.ReadAllBytes(path));

        if (lower.EndsWith(".lfpack") || lower.EndsWith(".zip"))
        {
            using var zip = ZipFile.OpenRead(path);
            var entry = zip.GetEntry("events.ndjson")
                ?? zip.Entries.FirstOrDefault(e => e.Name.EndsWith(".ndjson", StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidDataException("No events.ndjson entry found inside .lfpack archive.");
            using var s = entry.Open();
            return ReadNdjsonStream(s);
        }

        if (lower.EndsWith(".gz"))
        {
            using var fs = File.OpenRead(path);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            return ReadNdjsonStream(gz);
        }

        using var file = File.OpenRead(path);
        return ReadNdjsonStream(file);
    }

    public static async Task<ReplayResult> ReplayAsync(
        string sourcePath,
        LogEventStore targetStore,
        double speedMultiplier = 0.0,
        int? maxEvents = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(targetStore);
        var loaded = LoadEvents(sourcePath);
        int limit = maxEvents.HasValue ? Math.Min(loaded.Count, Math.Max(0, maxEvents.Value)) : loaded.Count;
        int replayed = 0;

        DateTimeOffset? prevTs = null;
        for (int i = 0; i < limit; i++)
        {
            ct.ThrowIfCancellationRequested();
            var evt = loaded[i];
            if (speedMultiplier > 0.0 && prevTs.HasValue)
            {
                var deltaMs = (evt.TimestampUtc - prevTs.Value).TotalMilliseconds / speedMultiplier;
                if (deltaMs > 1.0)
                    await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(deltaMs, 2000.0)), ct).ConfigureAwait(false);
            }
            prevTs = evt.TimestampUtc;
            targetStore.Append(evt with { SequenceId = 0 });
            replayed++;
        }

        return new ReplayResult(sourcePath, loaded.Count, replayed, speedMultiplier);
    }

    private static List<LogEvent> ReadNdjsonStream(Stream stream)
    {
        var list = new List<LogEvent>();
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (LogEventSerializer.TryParsePayload(line, out var parsed))
                list.AddRange(parsed);
        }
        return list;
    }
}
