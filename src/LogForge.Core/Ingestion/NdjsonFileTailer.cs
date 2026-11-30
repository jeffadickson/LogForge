using System.IO.Compression;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Tails NDJSON, Serilog CLEF, Chainsaw XML, logfmt, Syslog, or .gz compressed log files,
/// ingesting existing and newly appended lines and resetting cleanly on truncation/rotation.
/// </summary>
public sealed class NdjsonFileTailer : IAsyncDisposable
{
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
        long offset = 0;
        long lastGzLength = -1;
        string remainder = string.Empty;
        bool isGzip = _filePath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (File.Exists(_filePath))
                {
                    if (isGzip)
                    {
                        var len = new FileInfo(_filePath).Length;
                        if (len != lastGzLength && len > 0)
                        {
                            await using var fs = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            await using var gz = new GZipStream(fs, CompressionMode.Decompress);
                            using var reader = new StreamReader(gz, Encoding.UTF8);
                            var content = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                            lastGzLength = len;
                            if (LogEventSerializer.TryParsePayload(content, out var events))
                            {
                                _store.AppendRange(events);
                            }
                        }
                    }
                    else
                    {
                        await using var fs = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        if (fs.Length < offset)
                        {
                            offset = 0;
                            remainder = string.Empty;
                        }

                        if (fs.Length > offset)
                        {
                            fs.Seek(offset, SeekOrigin.Begin);
                            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: offset == 0, bufferSize: 8192, leaveOpen: true);
                            var chunk = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                            offset = fs.Position;

                            var combined = remainder + chunk;
                            int lastNewline = combined.LastIndexOf('\n');
                            if (lastNewline >= 0)
                            {
                                var complete = combined[..(lastNewline + 1)];
                                remainder = combined[(lastNewline + 1)..];
                                if (LogEventSerializer.TryParsePayload(complete, out var events))
                                {
                                    _store.AppendRange(events);
                                }
                            }
                            else
                            {
                                remainder = combined;
                            }
                        }
                    }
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
