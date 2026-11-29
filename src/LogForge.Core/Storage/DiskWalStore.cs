using System.Text;
using LogForge.Core.Models;
using LogForge.Core.Protocol;

namespace LogForge.Core.Storage;

public sealed class DiskWalOptions
{
    public required string DataDir { get; init; }
    public long MaxSegmentBytes { get; init; } = 10 * 1024 * 1024;
    public int MaxSegments { get; init; } = 10;
}

/// <summary>
/// Segmented, append-only NDJSON write-ahead log so LogEventStore survives restarts
/// while bounding disk footprint via segment rotation and retention pruning.
/// </summary>
public sealed class DiskWalStore : IDisposable
{
    private const string Prefix = "logforge-wal-";
    private const string Suffix = ".ndjson";

    private readonly DiskWalOptions _options;
    private readonly Lock _gate = new();
    private StreamWriter? _writer;
    private long _currentSegmentIndex;
    private long _currentSegmentBytes;
    private long _bytesWritten;
    private long _corruptLinesSkipped;
    private bool _disposed;

    public DiskWalStore(DiskWalOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrWhiteSpace(options.DataDir))
            throw new ArgumentException("DataDir is required.", nameof(options));

        Directory.CreateDirectory(options.DataDir);
        var segments = ListSegmentFilesLocked();
        _currentSegmentIndex = segments.Count > 0 ? ParseSegmentIndex(segments[^1]) : 1;
        var currentPath = SegmentPath(_currentSegmentIndex);
        if (File.Exists(currentPath))
            _currentSegmentBytes = new FileInfo(currentPath).Length;
        OpenWriterLocked(currentPath);
    }

    public long BytesWritten
    {
        get { lock (_gate) return _bytesWritten; }
    }

    public long CorruptLinesSkipped
    {
        get { lock (_gate) return _corruptLinesSkipped; }
    }

    /// <summary>
    /// Reads all valid NDJSON events across existing WAL segments in chronological order,
    /// skipping corrupt or truncated lines safely.
    /// </summary>
    public List<LogEvent> ReplayAll()
    {
        lock (_gate)
        {
            var events = new List<LogEvent>();
            var files = ListSegmentFilesLocked();
            foreach (var file in files)
            {
                try
                {
                    using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var reader = new StreamReader(fs, Encoding.UTF8);
                    string? line;
                    while ((line = reader.ReadLine()) is not null)
                    {
                        var trimmed = line.Trim();
                        if (trimmed.Length == 0) continue;
                        if (LogEventSerializer.TryParseNdjsonLine(trimmed, out var evt) && evt is not null)
                            events.Add(evt);
                        else
                            _corruptLinesSkipped++;
                    }
                }
                catch
                {
                    _corruptLinesSkipped++;
                }
            }
            return events;
        }
    }

    public void AppendBatch(IReadOnlyList<LogEvent> events)
    {
        if (events.Count == 0) return;
        lock (_gate)
        {
            if (_disposed || _writer is null) return;
            foreach (var evt in events)
            {
                var line = LogEventSerializer.SerializeNdjsonLine(evt);
                _writer.WriteLine(line);
                long delta = Encoding.UTF8.GetByteCount(line) + 1;
                _currentSegmentBytes += delta;
                _bytesWritten += delta;
                if (_currentSegmentBytes >= Math.Max(1024, _options.MaxSegmentBytes))
                    RotateLocked();
            }
            _writer.Flush();
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _writer?.Dispose();
            _writer = null;
            foreach (var file in ListSegmentFilesLocked())
            {
                try { File.Delete(file); } catch { }
            }
            _currentSegmentIndex++;
            _currentSegmentBytes = 0;
            OpenWriterLocked(SegmentPath(_currentSegmentIndex));
        }
    }

    private void RotateLocked()
    {
        _writer?.Flush();
        _writer?.Dispose();
        _writer = null;

        _currentSegmentIndex++;
        _currentSegmentBytes = 0;
        OpenWriterLocked(SegmentPath(_currentSegmentIndex));

        int keep = Math.Max(1, _options.MaxSegments);
        var files = ListSegmentFilesLocked();
        while (files.Count > keep)
        {
            try { File.Delete(files[0]); } catch { }
            files.RemoveAt(0);
        }
    }

    private void OpenWriterLocked(string path)
    {
        var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        _writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), 16384);
    }

    private List<string> ListSegmentFilesLocked()
    {
        var list = Directory.GetFiles(_options.DataDir, $"{Prefix}*{Suffix}", SearchOption.TopDirectoryOnly).ToList();
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    private string SegmentPath(long index) =>
        Path.Combine(_options.DataDir, $"{Prefix}{index:D10}{Suffix}");

    private static long ParseSegmentIndex(string path)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        if (name.StartsWith(Prefix, StringComparison.Ordinal) &&
            long.TryParse(name.AsSpan(Prefix.Length), out var idx))
            return idx;
        return 1;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            try { _writer?.Flush(); } catch { }
            _writer?.Dispose();
            _writer = null;
        }
    }
}
