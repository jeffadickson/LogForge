using System.IO.Compression;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Tails NDJSON, Serilog CLEF, Chainsaw XML, logfmt, Syslog, or .gz compressed log files.
/// Supports single files, directories, and glob patterns (* / ?), and catches up on rollover
/// (.bak) files when an active file shrinks.
/// </summary>
public sealed class NdjsonFileTailer : IAsyncDisposable
{
    private sealed class TailCursor
    {
        public long Offset;
        public long LastGzLength = -1;
        public string Remainder = string.Empty;
    }

    private readonly LogEventStore _store;
    private readonly string _filePath;
    private readonly TimeSpan _pollInterval;
    private CancellationTokenSource? _cts;
    private Task? _loopTask;

    public NdjsonFileTailer(LogEventStore store, string filePath, TimeSpan? pollInterval = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _filePath = string.IsNullOrWhiteSpace(filePath)
            ? throw new ArgumentException("File path is required.", nameof(filePath))
            : filePath;
        _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(150);
    }

    public string FilePath => _filePath;

    public void Start()
    {
        if (_loopTask is not null) return;
        _cts = new CancellationTokenSource();
        _loopTask = Task.Run(() => TailLoopAsync(_cts.Token));
    }

    private async Task TailLoopAsync(CancellationToken ct)
    {
        var cursors = new Dictionary<string, TailCursor>(StringComparer.OrdinalIgnoreCase);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var targets = ResolveTargetFiles(_filePath);
                foreach (var target in targets)
                {
                    if (!cursors.TryGetValue(target, out var cursor))
                    {
                        cursor = new TailCursor();
                        cursors[target] = cursor;
                    }
                    await ReadTargetAsync(target, cursor, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // File may be locked transiently during rotation; retry on next poll tick.
            }

            try
            {
                await Task.Delay(_pollInterval, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task ReadTargetAsync(string path, TailCursor cursor, CancellationToken ct)
    {
        if (!File.Exists(path)) return;
        bool isGzip = path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
        if (isGzip)
        {
            var len = new FileInfo(path).Length;
            if (len != cursor.LastGzLength && len > 0)
            {
                await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                await using var gz = new GZipStream(fs, CompressionMode.Decompress);
                using var reader = new StreamReader(gz, Encoding.UTF8);
                var content = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                cursor.LastGzLength = len;
                if (LogEventSerializer.TryParsePayload(content, out var events))
                {
                    _store.AppendRange(events);
                }
            }
            return;
        }

        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (stream.Length < cursor.Offset)
        {
            // Catch up any tail bytes in the newest rollover .bak file before resetting cursor.
            TryCatchUpLatestRollover(path, cursor.Offset);
            cursor.Offset = 0;
            cursor.Remainder = string.Empty;
        }

        if (stream.Length > cursor.Offset)
        {
            stream.Seek(cursor.Offset, SeekOrigin.Begin);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: cursor.Offset == 0, bufferSize: 8192, leaveOpen: true);
            var chunk = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
            cursor.Offset = stream.Position;

            var combined = cursor.Remainder + chunk;
            int lastNewline = combined.LastIndexOf('\n');
            if (lastNewline >= 0)
            {
                var complete = combined[..(lastNewline + 1)];
                cursor.Remainder = combined[(lastNewline + 1)..];
                if (LogEventSerializer.TryParsePayload(complete, out var events))
                {
                    _store.AppendRange(events);
                }
            }
            else
            {
                cursor.Remainder = combined;
            }
        }
    }

    private void TryCatchUpLatestRollover(string activePath, long previousOffset)
    {
        try
        {
            var dir = Path.GetDirectoryName(activePath);
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            var name = Path.GetFileName(activePath);
            var candidate = Directory.GetFiles(dir, $"{name}.*.bak", SearchOption.TopDirectoryOnly)
                .OrderByDescending(f => f, StringComparer.Ordinal)
                .FirstOrDefault();
            if (candidate is null) return;
            using var fs = new FileStream(candidate, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length <= previousOffset) return;
            fs.Seek(previousOffset, SeekOrigin.Begin);
            using var reader = new StreamReader(fs, Encoding.UTF8);
            var tail = reader.ReadToEnd();
            if (!string.IsNullOrWhiteSpace(tail) && LogEventSerializer.TryParsePayload(tail, out var events))
            {
                _store.AppendRange(events);
            }
        }
        catch { }
    }

    internal static IReadOnlyList<string> ResolveTargetFiles(string spec)
    {
        if (Directory.Exists(spec))
        {
            return Directory.GetFiles(spec, "*", SearchOption.TopDirectoryOnly)
                .Where(IsSupportedLogFile)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        if (spec.Contains('*') || spec.Contains('?'))
        {
            var dir = Path.GetDirectoryName(spec);
            if (string.IsNullOrEmpty(dir)) dir = ".";
            if (!Directory.Exists(dir)) return Array.Empty<string>();
            var pattern = Path.GetFileName(spec);
            return Directory.GetFiles(dir, pattern, SearchOption.TopDirectoryOnly)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        return [spec];
    }

    private static bool IsSupportedLogFile(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".ndjson" or ".log" or ".clef" or ".gz" or ".txt";
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }
        if (_loopTask is not null)
        {
            try { await _loopTask.ConfigureAwait(false); } catch { }
        }
        _cts?.Dispose();
        _cts = null;
        _loopTask = null;
    }
}
