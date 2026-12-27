using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;

namespace LogForge.Core.Storage;

public enum WalRollInterval
{
    None = 0,
    Hourly = 1,
    Daily = 2
}

public sealed record WalHashChainVerification(bool Valid, long CheckedCount, string? TipHash, string? BrokenReason = null);

public sealed class DiskWalOptions
{
    public required string DataDir { get; init; }
    public long MaxSegmentBytes { get; init; } = 10 * 1024 * 1024;
    public int MaxSegments { get; init; } = 10;
    public bool CompressRotatedSegments { get; init; } = false;
    public bool EnableSegmentIndex { get; init; } = true;
    public bool TailSamplingEnabled { get; init; } = false;
    public double TailSlowStageMs { get; init; } = 1000.0;
    public int TailHealthySampleRate { get; init; } = 10;
    public WalRollInterval RollInterval { get; init; } = WalRollInterval.None;
    public int MaxAgeDays { get; init; } = 0;
    public long MaxTotalBytes { get; init; } = 0;
    public long CircularMaxBytes { get; init; } = 0;
    public int CircularSegments { get; init; } = 4;
    public bool AsyncWrite { get; init; } = true;
    public int WriteQueueCapacity { get; init; } = 65536;
    public int FileBufferBytes { get; init; } = 64 * 1024;
    public ThreadPriority WriterPriority { get; init; } = ThreadPriority.Lowest;
    public bool EnableHashChain { get; init; } = false;
}

public sealed class WalSegmentIndex
{
    public string SegmentFile { get; set; } = string.Empty;
    public long MinSeq { get; set; }
    public long MaxSeq { get; set; }
    public DateTimeOffset? MinUtc { get; set; }
    public DateTimeOffset? MaxUtc { get; set; }
    public int EventCount { get; set; }
    public int ErrorCount { get; set; }
    public HashSet<string> Runs { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Machines { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Loggers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Levels { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public ulong TokenBloom { get; set; }
}

/// <summary>
/// Segmented, append-only NDJSON write-ahead log with optional gzip rotation compression,
/// per-segment Bloom/metadata sidecar indexes, and tail-based run sampling compaction.
/// </summary>
public sealed class DiskWalStore : IDisposable
{
    private const string Prefix = "logforge-wal-";
    private const string Suffix = ".ndjson";
    private const string GzSuffix = ".ndjson.gz";
    private const string IndexSuffix = ".idx.json";

    private readonly DiskWalOptions _options;
    private readonly Lock _gate = new();
    private readonly long _effectiveMaxSegmentBytes;
    private readonly int _effectiveMaxSegments;
    private readonly long _effectiveMaxTotalBytes;
    private readonly Channel<WalWorkItem>? _writeChannel;
    private readonly Thread? _writerThread;
    private long _droppedCount;
    private StreamWriter? _writer;
    private long _currentSegmentIndex;
    private long _currentSegmentBytes;
    private long _currentBucket;
    private string _lastChainHash = "GENESIS";
    private WalSegmentIndex _currentIndex = new();
    private long _bytesWritten;
    private long _corruptLinesSkipped;
    private bool _disposed;
    private int _disposedFlag;

    private readonly record struct WalWorkItem(IReadOnlyList<LogEvent>? Events, ManualResetEventSlim? FlushSignal);

    public DiskWalStore(DiskWalOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrWhiteSpace(options.DataDir))
            throw new ArgumentException("DataDir is required.", nameof(options));

        if (options.CircularMaxBytes > 0)
        {
            int segs = Math.Max(2, options.CircularSegments);
            _effectiveMaxSegments = segs;
            _effectiveMaxTotalBytes = options.CircularMaxBytes;
            long slotBytes = Math.Max(1024, options.CircularMaxBytes / segs);
            _effectiveMaxSegmentBytes = Math.Min(Math.Max(1024, options.MaxSegmentBytes), slotBytes);
        }
        else
        {
            _effectiveMaxSegments = Math.Max(1, options.MaxSegments);
            _effectiveMaxTotalBytes = options.MaxTotalBytes;
            _effectiveMaxSegmentBytes = Math.Max(1024, options.MaxSegmentBytes);
        }

        Directory.CreateDirectory(options.DataDir);
        var segments = ListSegmentFilesLocked();
        _currentSegmentIndex = 1;
        if (segments.Count > 0)
        {
            var last = segments[^1];
            _currentSegmentIndex = ParseSegmentIndex(last);
            if (last.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase))
                _currentSegmentIndex++;
        }

        _currentBucket = RollBucket(DateTimeOffset.UtcNow, options.RollInterval);
        var currentPath = SegmentPath(_currentSegmentIndex);
        if (File.Exists(currentPath))
            _currentSegmentBytes = new FileInfo(currentPath).Length;

        if (options.EnableHashChain && segments.Count > 0)
        {
            _lastChainHash = RecoverLastChainHashLocked(segments);
        }

        _currentIndex = LoadOrInitIndexLocked(currentPath);
        OpenWriterLocked(currentPath);

        if (options.AsyncWrite)
        {
            int qCap = Math.Max(64, options.WriteQueueCapacity);
            _writeChannel = Channel.CreateBounded<WalWorkItem>(
                new BoundedChannelOptions(qCap)
                {
                    FullMode = BoundedChannelFullMode.DropOldest,
                    SingleReader = true,
                    SingleWriter = false
                },
                itemDropped: dropped =>
                {
                    if (dropped.Events is not null)
                        Interlocked.Add(ref _droppedCount, dropped.Events.Count);
                });
            _writerThread = new Thread(WriterLoop)
            {
                Name = "LogForge-WAL-Writer",
                IsBackground = true,
                Priority = options.WriterPriority
            };
            _writerThread.Start();
        }
    }

    public long DroppedCount => Interlocked.Read(ref _droppedCount);
    public ThreadPriority? WriterThreadPriority => _writerThread?.Priority;
    public int? WriterThreadId => _writerThread?.ManagedThreadId;

    public bool Flush(TimeSpan? timeout = null)
    {
        if (_writeChannel is null)
        {
            lock (_gate)
            {
                _writer?.Flush();
                if (_options.EnableSegmentIndex)
                    SaveIndexLocked(SegmentPath(_currentSegmentIndex), _currentIndex);
            }
            return true;
        }

        using var signal = new ManualResetEventSlim(false);
        var waitTime = timeout ?? TimeSpan.FromSeconds(5);
        if (!_writeChannel.Writer.TryWrite(new WalWorkItem(null, signal)))
        {
            return _writerThread?.Join(waitTime) ?? true;
        }
        return signal.Wait(waitTime);
    }

    private void WriterLoop()
    {
        var reader = _writeChannel!.Reader;
        while (reader.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            while (reader.TryRead(out var item))
            {
                if (item.Events is not null)
                {
                    WriteBatchDirect(item.Events, flushAfter: false);
                }
                if (item.FlushSignal is not null)
                {
                    lock (_gate)
                    {
                        try { _writer?.Flush(); } catch { }
                        if (_options.EnableSegmentIndex)
                            SaveIndexLocked(SegmentPath(_currentSegmentIndex), _currentIndex);
                    }
                    item.FlushSignal.Set();
                }
            }
            lock (_gate)
            {
                try { _writer?.Flush(); } catch { }
                if (_options.EnableSegmentIndex)
                    SaveIndexLocked(SegmentPath(_currentSegmentIndex), _currentIndex);
            }
        }
    }

    public long BytesWritten
    {
        get { lock (_gate) return _bytesWritten; }
    }

    public long CorruptLinesSkipped
    {
        get { lock (_gate) return _corruptLinesSkipped; }
    }

    public List<LogEvent> ReplayAll()
    {
        Flush();
        lock (_gate)
        {
            var events = new List<LogEvent>();
            var files = ListSegmentFilesLocked();
            foreach (var file in files)
            {
                ReadSegmentEventsLocked(file, events);
            }
            return events;
        }
    }

    public List<LogEvent> QueryIndexed(LogFilter? filter, int limit = 5000)
    {
        Flush();
        lock (_gate)
        {
            _writer?.Flush();
            var result = new List<LogEvent>();
            var files = ListSegmentFilesLocked();
            foreach (var file in files)
            {
                if (filter is not null && !SegmentMayMatchFilterLocked(file, filter))
                    continue;

                var segEvents = new List<LogEvent>();
                ReadSegmentEventsLocked(file, segEvents);
                foreach (var evt in segEvents)
                {
                    if (filter is null || LogQueryEvaluator.Matches(evt, filter))
                    {
                        result.Add(evt);
                        if (result.Count > limit)
                            result.RemoveAt(0);
                    }
                }
            }
            return result;
        }
    }

    public IReadOnlyList<WalSegmentIndex> GetSegmentIndexes()
    {
        Flush();
        lock (_gate)
        {
            var list = new List<WalSegmentIndex>();
            foreach (var file in ListSegmentFilesLocked())
            {
                list.Add(LoadOrInitIndexLocked(file));
            }
            return list;
        }
    }

    public int CompactWithTailSampling()
    {
        Flush();
        lock (_gate)
        {
            _writer?.Flush();
            int removed = 0;
            var currentPath = SegmentPath(_currentSegmentIndex);
            var files = ListSegmentFilesLocked();
            int sampleN = Math.Max(2, _options.TailHealthySampleRate);
            double slowMs = _options.TailSlowStageMs > 0 ? _options.TailSlowStageMs : 1000.0;

            foreach (var file in files)
            {
                if (string.Equals(file, currentPath, StringComparison.OrdinalIgnoreCase))
                    continue;

                var events = new List<LogEvent>();
                ReadSegmentEventsLocked(file, events);
                if (events.Count == 0) continue;

                var unhealthyRuns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var e in events)
                {
                    if (!string.IsNullOrWhiteSpace(e.RunId) &&
                        (e.Level >= LogSeverity.Error || (e.ElapsedMs.HasValue && e.ElapsedMs.Value >= slowMs)))
                    {
                        unhealthyRuns.Add(e.RunId);
                    }
                }

                var kept = new List<LogEvent>(events.Count);
                int healthyVerboseCounter = 0;
                foreach (var e in events)
                {
                    bool unhealthy = !string.IsNullOrWhiteSpace(e.RunId) && unhealthyRuns.Contains(e.RunId);
                    if (unhealthy || e.Level >= LogSeverity.Info)
                    {
                        kept.Add(e);
                    }
                    else
                    {
                        healthyVerboseCounter++;
                        if (healthyVerboseCounter % sampleN == 1)
                            kept.Add(e);
                        else
                            removed++;
                    }
                }

                if (kept.Count < events.Count)
                {
                    RewriteSegmentLocked(file, kept);
                }
            }
            return removed;
        }
    }

    public WalHashChainVerification VerifyHashChain()
    {
        Flush();
        lock (_gate)
        {
            _writer?.Flush();
            string prev = "GENESIS";
            long checkedCount = 0;
            foreach (var file in ListSegmentFilesLocked())
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using Stream stream = file.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase)
                    ? new GZipStream(fs, CompressionMode.Decompress)
                    : fs;
                using var reader = new StreamReader(stream, Encoding.UTF8);
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    var trimmed = line.Trim();
                    if (trimmed.Length == 0) continue;
                    string? storedPrev;
                    string? storedHash;
                    string canonicalJson;
                    try
                    {
                        using var doc = JsonDocument.Parse(trimmed);
                        var root = doc.RootElement;
                        if (root.ValueKind != JsonValueKind.Object) continue;
                        if (!root.TryGetProperty("chainHash", out var chEl) || chEl.ValueKind != JsonValueKind.String)
                            continue;
                        storedHash = chEl.GetString();
                        storedPrev = root.TryGetProperty("chainPrevHash", out var cpEl) && cpEl.ValueKind == JsonValueKind.String
                            ? cpEl.GetString()
                            : null;
                        // Reconstruct canonical line without chainPrevHash / chainHash properties
                        var dict = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                        foreach (var prop in root.EnumerateObject())
                        {
                            if (prop.Name is "chainPrevHash" or "chainHash") continue;
                            dict[prop.Name] = prop.Value;
                        }
                        canonicalJson = JsonSerializer.Serialize(dict);
                    }
                    catch
                    {
                        return new WalHashChainVerification(false, checkedCount, prev, $"Corrupt JSON line in {Path.GetFileName(file)}");
                    }

                    if (!string.Equals(storedPrev, prev, StringComparison.Ordinal))
                        return new WalHashChainVerification(false, checkedCount, prev,
                            $"Previous hash mismatch in {Path.GetFileName(file)} at entry {checkedCount}");

                    var expected = ComputeChainHash(prev, canonicalJson);
                    if (!string.Equals(storedHash, expected, StringComparison.Ordinal))
                        return new WalHashChainVerification(false, checkedCount, prev,
                            $"Hash mismatch in {Path.GetFileName(file)} at entry {checkedCount}");

                    prev = expected;
                    checkedCount++;
                }
            }
            return new WalHashChainVerification(true, checkedCount, checkedCount > 0 ? prev : null);
        }
    }

    public void AppendBatch(IReadOnlyList<LogEvent> events)
    {
        if (events.Count == 0) return;
        if (_writeChannel is not null)
        {
            _writeChannel.Writer.TryWrite(new WalWorkItem(events, null));
            return;
        }
        WriteBatchDirect(events, flushAfter: true);
    }

    private void WriteBatchDirect(IReadOnlyList<LogEvent> events, bool flushAfter)
    {
        lock (_gate)
        {
            if (_disposed || _writer is null) return;
            foreach (var evt in events)
            {
                long bucket = RollBucket(evt.TimestampUtc == default ? DateTimeOffset.UtcNow : evt.TimestampUtc, _options.RollInterval);
                if (_options.RollInterval != WalRollInterval.None && _currentSegmentBytes > 0 && bucket != _currentBucket)
                {
                    RotateLocked(bucket);
                }

                var rawLine = LogEventSerializer.SerializeNdjsonLine(evt);
                string line = rawLine;
                if (_options.EnableHashChain)
                {
                    // Use the exact same dict serialization as VerifyHashChain so key order matches.
                    using var doc = JsonDocument.Parse(rawLine);
                    var dict = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                    foreach (var prop in doc.RootElement.EnumerateObject())
                    {
                        if (prop.Name is "chainPrevHash" or "chainHash") continue;
                        dict[prop.Name] = prop.Value;
                    }
                    var canonical = JsonSerializer.Serialize(dict);
                    var hash = ComputeChainHash(_lastChainHash, canonical);
                    var prev = _lastChainHash;
                    _lastChainHash = hash;
                    line = rawLine.Length > 1 && rawLine[^1] == '}'
                        ? $"{rawLine[..^1]},\"chainPrevHash\":\"{prev}\",\"chainHash\":\"{hash}\"}}"
                        : rawLine;
                }

                _writer.WriteLine(line);
                long delta = Encoding.UTF8.GetByteCount(line) + 1;
                _currentSegmentBytes += delta;
                _bytesWritten += delta;
                UpdateIndexLocked(_currentIndex, evt);
                if (_currentSegmentBytes >= _effectiveMaxSegmentBytes)
                    RotateLocked(bucket);
            }
            if (flushAfter)
            {
                _writer.Flush();
                if (_options.EnableSegmentIndex)
                    SaveIndexLocked(SegmentPath(_currentSegmentIndex), _currentIndex);
            }
        }
    }

    public void Clear()
    {
        Flush();
        lock (_gate)
        {
            if (_disposed) return;
            _writer?.Dispose();
            _writer = null;
            foreach (var file in ListSegmentFilesLocked())
            {
                try { File.Delete(file); } catch { }
                try { File.Delete(IndexPath(file)); } catch { }
            }
            _currentSegmentIndex++;
            _currentSegmentBytes = 0;
            _currentBucket = RollBucket(DateTimeOffset.UtcNow, _options.RollInterval);
            _lastChainHash = "GENESIS";
            var path = SegmentPath(_currentSegmentIndex);
            _currentIndex = new WalSegmentIndex { SegmentFile = Path.GetFileName(path) };
            OpenWriterLocked(path);
        }
    }

    private void RotateLocked(long? newBucket = null)
    {
        var finishedPath = SegmentPath(_currentSegmentIndex);
        _writer?.Flush();
        _writer?.Dispose();
        _writer = null;

        if (_options.EnableSegmentIndex)
            SaveIndexLocked(finishedPath, _currentIndex);

        if (_options.TailSamplingEnabled)
            CompactSingleSegmentLocked(finishedPath);

        if (_options.CompressRotatedSegments && File.Exists(finishedPath))
            CompressSegmentLocked(finishedPath);

        _currentSegmentIndex++;
        _currentSegmentBytes = 0;
        _currentBucket = newBucket ?? RollBucket(DateTimeOffset.UtcNow, _options.RollInterval);
        var nextPath = SegmentPath(_currentSegmentIndex);
        _currentIndex = new WalSegmentIndex { SegmentFile = Path.GetFileName(nextPath) };
        OpenWriterLocked(nextPath);

        PruneSegmentsLocked();
    }

    private void PruneSegmentsLocked()
    {
        int keep = Math.Max(1, _effectiveMaxSegments);
        var currentPath = SegmentPath(_currentSegmentIndex);
        var files = ListSegmentFilesLocked();

        if (_options.MaxAgeDays > 0)
        {
            var cutoff = DateTime.UtcNow.AddDays(-_options.MaxAgeDays);
            for (int i = files.Count - 1; i >= 0; i--)
            {
                var f = files[i];
                if (string.Equals(f, currentPath, StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    if (File.GetLastWriteTimeUtc(f) < cutoff)
                    {
                        try { File.Delete(f); } catch { }
                        try { File.Delete(IndexPath(f)); } catch { }
                        files.RemoveAt(i);
                    }
                }
                catch { }
            }
        }

        while (files.Count > keep)
        {
            var old = files[0];
            try { File.Delete(old); } catch { }
            try { File.Delete(IndexPath(old)); } catch { }
            files.RemoveAt(0);
        }

        if (_effectiveMaxTotalBytes > 0)
        {
            long totalBytes = 0;
            foreach (var f in files)
            {
                try { totalBytes += new FileInfo(f).Length; } catch { }
            }
            while (files.Count > 1 && totalBytes > _effectiveMaxTotalBytes)
            {
                var old = files[0];
                if (string.Equals(old, currentPath, StringComparison.OrdinalIgnoreCase)) break;
                long sz = 0;
                try { sz = new FileInfo(old).Length; } catch { }
                try { File.Delete(old); } catch { }
                try { File.Delete(IndexPath(old)); } catch { }
                files.RemoveAt(0);
                totalBytes -= sz;
            }
        }
    }

    private static string ComputeChainHash(string prevHash, string canonicalJson)
    {
        var input = Encoding.UTF8.GetBytes($"{prevHash}|{canonicalJson}");
        return Convert.ToHexStringLower(SHA256.HashData(input));
    }

    private static string RecoverLastChainHashLocked(List<string> segments)
    {
        for (int i = segments.Count - 1; i >= 0; i--)
        {
            try
            {
                var file = segments[i];
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using Stream stream = file.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase)
                    ? new GZipStream(fs, CompressionMode.Decompress)
                    : fs;
                using var reader = new StreamReader(stream, Encoding.UTF8);
                string? lastHash = null;
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        if (doc.RootElement.TryGetProperty("chainHash", out var ch) && ch.ValueKind == JsonValueKind.String)
                            lastHash = ch.GetString();
                    }
                    catch { }
                }
                if (!string.IsNullOrEmpty(lastHash)) return lastHash;
            }
            catch { }
        }
        return "GENESIS";
    }

    private static long RollBucket(DateTimeOffset ts, WalRollInterval interval) => interval switch
    {
        WalRollInterval.Hourly => ts.ToUnixTimeSeconds() / 3600,
        WalRollInterval.Daily => ts.ToUnixTimeSeconds() / 86400,
        _ => 0
    };

    private void CompactSingleSegmentLocked(string file)
    {
        var events = new List<LogEvent>();
        ReadSegmentEventsLocked(file, events);
        if (events.Count == 0) return;

        int sampleN = Math.Max(2, _options.TailHealthySampleRate);
        double slowMs = _options.TailSlowStageMs > 0 ? _options.TailSlowStageMs : 1000.0;
        var unhealthyRuns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in events)
        {
            if (!string.IsNullOrWhiteSpace(e.RunId) &&
                (e.Level >= LogSeverity.Error || (e.ElapsedMs.HasValue && e.ElapsedMs.Value >= slowMs)))
            {
                unhealthyRuns.Add(e.RunId);
            }
        }

        var kept = new List<LogEvent>(events.Count);
        int counter = 0;
        foreach (var e in events)
        {
            bool unhealthy = !string.IsNullOrWhiteSpace(e.RunId) && unhealthyRuns.Contains(e.RunId);
            if (unhealthy || e.Level >= LogSeverity.Info || (++counter % sampleN == 1))
                kept.Add(e);
        }

        if (kept.Count < events.Count)
            RewriteSegmentLocked(file, kept);
    }

    private void RewriteSegmentLocked(string file, List<LogEvent> events)
    {
        bool isGz = file.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase);
        var idx = new WalSegmentIndex { SegmentFile = Path.GetFileName(file) };
        if (isGz)
        {
            using var fs = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None);
            using var gz = new GZipStream(fs, CompressionLevel.Fastest);
            using var sw = new StreamWriter(gz, new UTF8Encoding(false));
            foreach (var e in events)
            {
                sw.WriteLine(LogEventSerializer.SerializeNdjsonLine(e));
                UpdateIndexLocked(idx, e);
            }
        }
        else
        {
            using var fs = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
            using var sw = new StreamWriter(fs, new UTF8Encoding(false));
            foreach (var e in events)
            {
                sw.WriteLine(LogEventSerializer.SerializeNdjsonLine(e));
                UpdateIndexLocked(idx, e);
            }
        }
        if (_options.EnableSegmentIndex)
            SaveIndexLocked(file, idx);
    }

    private void CompressSegmentLocked(string rawPath)
    {
        var gzPath = rawPath + ".gz";
        try
        {
            using (var src = new FileStream(rawPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var dst = new FileStream(gzPath, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var gz = new GZipStream(dst, CompressionLevel.Fastest))
            {
                src.CopyTo(gz);
            }

            var oldIdx = IndexPath(rawPath);
            if (File.Exists(oldIdx))
            {
                try
                {
                    var idx = JsonSerializer.Deserialize<WalSegmentIndex>(File.ReadAllText(oldIdx), LogEventSerializer.JsonOptions);
                    if (idx is not null)
                    {
                        idx.SegmentFile = Path.GetFileName(gzPath);
                        SaveIndexLocked(gzPath, idx);
                    }
                    File.Delete(oldIdx);
                }
                catch { }
            }
            File.Delete(rawPath);
        }
        catch { }
    }

    private void ReadSegmentEventsLocked(string file, List<LogEvent> dest)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using Stream stream = file.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase)
                ? new GZipStream(fs, CompressionMode.Decompress)
                : fs;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                var trimmed = line.Trim();
                if (trimmed.Length == 0) continue;
                if (LogEventSerializer.TryParseNdjsonLine(trimmed, out var evt) && evt is not null)
                    dest.Add(evt);
                else
                    _corruptLinesSkipped++;
            }
        }
        catch
        {
            _corruptLinesSkipped++;
        }
    }

    private bool SegmentMayMatchFilterLocked(string file, LogFilter filter)
    {
        if (!_options.EnableSegmentIndex) return true;
        var idxPath = IndexPath(file);
        if (!File.Exists(idxPath)) return true;

        WalSegmentIndex? idx;
        try
        {
            idx = JsonSerializer.Deserialize<WalSegmentIndex>(File.ReadAllText(idxPath), LogEventSerializer.JsonOptions);
        }
        catch
        {
            return true;
        }
        if (idx is null || idx.EventCount == 0) return true;

        if (filter.SinceUtc.HasValue && idx.MaxUtc.HasValue && idx.MaxUtc.Value < filter.SinceUtc.Value)
            return false;
        if (!string.IsNullOrWhiteSpace(filter.RunId) && idx.Runs.Count > 0 && !idx.Runs.Contains(filter.RunId))
            return false;
        if (!string.IsNullOrWhiteSpace(filter.Machine) && idx.Machines.Count > 0 && !idx.Machines.Contains(filter.Machine))
            return false;
        if (filter.Levels is { Count: > 0 } && idx.Levels.Count > 0)
        {
            bool anyLevel = filter.Levels.Any(l => idx.Levels.Contains(l.ToString()));
            if (!anyLevel) return false;
        }
        if (!string.IsNullOrWhiteSpace(filter.SearchQuery) && !filter.SearchQuery.Contains(" OR ", StringComparison.Ordinal))
        {
            foreach (var rawTok in filter.SearchQuery.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (rawTok.StartsWith('-') || rawTok.Contains(':') || rawTok.Contains('=') ||
                    rawTok.Contains('>') || rawTok.Contains('<') || rawTok.Contains('~'))
                    continue;
                var clean = rawTok.Trim('"');
                if (clean.Length >= 3)
                {
                    ulong mask = ComputeTokenBloomBit(clean.ToLowerInvariant());
                    if ((idx.TokenBloom & mask) != mask)
                        return false;
                }
            }
        }
        return true;
    }

    private WalSegmentIndex LoadOrInitIndexLocked(string segmentPath)
    {
        var idxPath = IndexPath(segmentPath);
        if (File.Exists(idxPath))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<WalSegmentIndex>(File.ReadAllText(idxPath), LogEventSerializer.JsonOptions);
                if (loaded is not null) return loaded;
            }
            catch { }
        }
        return new WalSegmentIndex { SegmentFile = Path.GetFileName(segmentPath) };
    }

    private static void SaveIndexLocked(string segmentPath, WalSegmentIndex idx)
    {
        try
        {
            File.WriteAllText(IndexPath(segmentPath), JsonSerializer.Serialize(idx, LogEventSerializer.JsonOptions));
        }
        catch { }
    }

    private static void UpdateIndexLocked(WalSegmentIndex idx, LogEvent evt)
    {
        idx.EventCount++;
        if (evt.SequenceId > 0)
        {
            idx.MinSeq = idx.MinSeq == 0 ? evt.SequenceId : Math.Min(idx.MinSeq, evt.SequenceId);
            idx.MaxSeq = Math.Max(idx.MaxSeq, evt.SequenceId);
        }
        var ts = evt.TimestampUtc == default ? DateTimeOffset.UtcNow : evt.TimestampUtc.ToUniversalTime();
        idx.MinUtc = !idx.MinUtc.HasValue || ts < idx.MinUtc.Value ? ts : idx.MinUtc;
        idx.MaxUtc = !idx.MaxUtc.HasValue || ts > idx.MaxUtc.Value ? ts : idx.MaxUtc;
        if (evt.Level >= LogSeverity.Error) idx.ErrorCount++;
        idx.Levels.Add(evt.Level.ToString());
        if (!string.IsNullOrWhiteSpace(evt.RunId)) idx.Runs.Add(evt.RunId);
        if (!string.IsNullOrWhiteSpace(evt.Machine)) idx.Machines.Add(evt.Machine);
        if (!string.IsNullOrWhiteSpace(evt.Logger)) idx.Loggers.Add(evt.Logger);

        idx.TokenBloom |= ComputeTextBloom(evt.Message);
        idx.TokenBloom |= ComputeTextBloom(evt.Logger);
        idx.TokenBloom |= ComputeTextBloom(evt.Stage);
        idx.TokenBloom |= ComputeTextBloom(evt.RunId);
    }

    private static ulong ComputeTextBloom(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return 0;
        ulong bloom = 0;
        int i = 0;
        while (i < text.Length)
        {
            while (i < text.Length && !char.IsLetterOrDigit(text[i]) && text[i] != '_' && text[i] != '-') i++;
            int start = i;
            while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_' || text[i] == '-')) i++;
            if (i - start >= 3)
            {
                var tok = text[start..i].ToLowerInvariant();
                bloom |= ComputeTokenBloomBit(tok);
            }
        }
        return bloom;
    }

    private static ulong ComputeTokenBloomBit(string lowerToken)
    {
        uint h1 = 2166136261u;
        uint h2 = 0x9e3779b9u;
        foreach (char c in lowerToken)
        {
            h1 = (h1 ^ c) * 16777619u;
            h2 = (h2 + c) * 2654435761u;
        }
        return (1UL << (int)(h1 & 63)) | (1UL << (int)(h2 & 63));
    }

    private void OpenWriterLocked(string path)
    {
        int bufBytes = Math.Clamp(_options.FileBufferBytes, 4096, 4 * 1024 * 1024);
        var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, bufBytes);
        _writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), bufBytes);
    }

    private List<string> ListSegmentFilesLocked()
    {
        var raw = Directory.GetFiles(_options.DataDir, $"{Prefix}*{Suffix}", SearchOption.TopDirectoryOnly);
        var gz = Directory.GetFiles(_options.DataDir, $"{Prefix}*{GzSuffix}", SearchOption.TopDirectoryOnly);
        var list = raw.Concat(gz).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        list.Sort((a, b) => ParseSegmentIndex(a).CompareTo(ParseSegmentIndex(b)));
        return list;
    }

    private string SegmentPath(long index) =>
        Path.Combine(_options.DataDir, $"{Prefix}{index:D10}{Suffix}");

    private static string IndexPath(string segmentPath)
    {
        if (segmentPath.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase))
            return segmentPath[..^GzSuffix.Length] + IndexSuffix;
        if (segmentPath.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
            return segmentPath[..^Suffix.Length] + IndexSuffix;
        return segmentPath + IndexSuffix;
    }

    private static long ParseSegmentIndex(string path)
    {
        var name = Path.GetFileName(path);
        if (name.EndsWith(GzSuffix, StringComparison.OrdinalIgnoreCase))
            name = name[..^GzSuffix.Length];
        else if (name.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
            name = name[..^Suffix.Length];
        if (name.StartsWith(Prefix, StringComparison.Ordinal) &&
            long.TryParse(name.AsSpan(Prefix.Length), out var idx))
            return idx;
        return 1;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0)
            return;

        if (_writeChannel is not null)
        {
            try
            {
                if (_writerThread is not null)
                    _writerThread.Priority = ThreadPriority.Normal;
            }
            catch { }
            _writeChannel.Writer.TryComplete();
            try { _writerThread?.Join(TimeSpan.FromSeconds(5)); } catch { }
        }
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            try { _writer?.Flush(); } catch { }
            if (_options.EnableSegmentIndex)
                SaveIndexLocked(SegmentPath(_currentSegmentIndex), _currentIndex);
            _writer?.Dispose();
            _writer = null;
        }
    }
}
