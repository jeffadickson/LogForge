using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;

namespace LogForge.StaticLogger.Internal;

internal readonly record struct DispatcherItem(string Ndjson, string? Pretty, ConsoleColor? Color);

internal sealed class BackgroundDispatcher : IDisposable
{
    private readonly LogConfig _config;
    private readonly Channel<DispatcherItem> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _worker;
    private readonly HttpClient? _httpClient;
    private readonly object _fileGate = new();
    private int _rotateSeq;

    private TcpClient? _tcpClient;
    private StreamWriter? _tcpWriter;
    private UdpClient? _udpClient;
    private IPEndPoint? _udpEndPoint;

    public BackgroundDispatcher(LogConfig config)
    {
        _config = config;
        _channel = Channel.CreateBounded<DispatcherItem>(new BoundedChannelOptions(Math.Max(64, config.QueueCapacity))
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

        if (!string.IsNullOrWhiteSpace(config.HttpEndpoint))
        {
            _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        }

        if (!string.IsNullOrWhiteSpace(config.UdpEndpoint) && TryParseHostPort(config.UdpEndpoint, out var uHost, out var uPort))
        {
            _udpClient = new UdpClient();
            _udpEndPoint = ResolveEndPoint(uHost, uPort);
        }

        _worker = Task.Run(() => ProcessAsync(_cts.Token));
    }

    public bool Enqueue(string ndjsonLine, string? prettyLine = null, ConsoleColor? color = null) =>
        _channel.Writer.TryWrite(new DispatcherItem(ndjsonLine, prettyLine, color));

    public bool Flush(TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(5));
        while (_channel.Reader.Count > 0 && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(10);
        }
        Thread.Sleep(25);
        return _channel.Reader.Count == 0;
    }

    private async Task ProcessAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var item in _channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (_config.ConsoleEnabled)
                {
                    if (_config.ConsolePretty && item.Pretty is not null)
                    {
                        if (_config.ConsoleColorize && item.Color.HasValue)
                        {
                            try
                            {
                                var prev = Console.ForegroundColor;
                                Console.ForegroundColor = item.Color.Value;
                                Console.Out.WriteLine(item.Pretty);
                                Console.ForegroundColor = prev;
                            }
                            catch
                            {
                                Console.Out.WriteLine(item.Pretty);
                            }
                        }
                        else
                        {
                            Console.Out.WriteLine(item.Pretty);
                        }
                    }
                    else
                    {
                        Console.Out.WriteLine(item.Ndjson);
                    }
                }

                if (!string.IsNullOrWhiteSpace(_config.FilePath))
                {
                    WriteToFile(item.Ndjson);
                }

                if (!string.IsNullOrWhiteSpace(_config.TcpEndpoint))
                {
                    await WriteToTcpAsync(item.Ndjson, ct).ConfigureAwait(false);
                }

                if (_udpClient is not null && _udpEndPoint is not null)
                {
                    try
                    {
                        var bytes = Encoding.UTF8.GetBytes(item.Ndjson + "\n");
                        await _udpClient.SendAsync(bytes, bytes.Length, _udpEndPoint).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }

                if (_httpClient is not null && !string.IsNullOrWhiteSpace(_config.HttpEndpoint))
                {
                    try
                    {
                        using var content = new StringContent(item.Ndjson + "\n", Encoding.UTF8, "application/x-ndjson");
                        using var _ = await _httpClient.PostAsync(_config.HttpEndpoint, content, ct).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void WriteToFile(string line)
    {
        try
        {
            var path = _config.FilePath!;
            lock (_fileGate)
            {
                var dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);

                if (File.Exists(path) && new FileInfo(path).Length >= _config.MaxFileBytes)
                {
                    int seq = ++_rotateSeq;
                    var rotated = $"{path}.{DateTime.UtcNow:yyyyMMddHHmmssfff}.{seq:D4}.bak";
                    File.Move(path, rotated, overwrite: true);
                    if (_config.CompressRotatedFiles)
                    {
                        var gzPath = rotated + ".gz";
                        using (var src = File.OpenRead(rotated))
                        using (var dst = File.Create(gzPath))
                        using (var gz = new GZipStream(dst, CompressionLevel.Optimal))
                        {
                            src.CopyTo(gz);
                        }
                        try { File.Delete(rotated); } catch { }
                    }
                    PruneRotatedFilesLocked(path);
                }

                File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch
        {
        }
    }

    private void PruneRotatedFilesLocked(string basePath)
    {
        int retention = _config.FileRetentionCount;
        if (retention <= 0) return;

        try
        {
            var dir = Path.GetDirectoryName(basePath);
            if (string.IsNullOrEmpty(dir)) dir = ".";
            var prefix = Path.GetFileName(basePath) + ".";
            var rotated = Directory.GetFiles(dir, $"{prefix}*.bak*", SearchOption.TopDirectoryOnly)
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToList();
            while (rotated.Count > retention)
            {
                try { File.Delete(rotated[0]); } catch { }
                rotated.RemoveAt(0);
            }
        }
        catch
        {
        }
    }

    private async Task WriteToTcpAsync(string line, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                if (_tcpClient is null || !_tcpClient.Connected || _tcpWriter is null)
                {
                    ResetTcp();
                    if (!TryParseHostPort(_config.TcpEndpoint!, out var host, out var port))
                        return;
                    _tcpClient = new TcpClient();
                    await _tcpClient.ConnectAsync(host, port, ct).ConfigureAwait(false);
                    _tcpWriter = new StreamWriter(_tcpClient.GetStream(), new UTF8Encoding(false), 4096, leaveOpen: true)
                    {
                        AutoFlush = true
                    };
                }

                await _tcpWriter.WriteLineAsync(line).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                ResetTcp();
            }
        }
    }

    private void ResetTcp()
    {
        try { _tcpWriter?.Dispose(); } catch { }
        try { _tcpClient?.Dispose(); } catch { }
        _tcpWriter = null;
        _tcpClient = null;
    }

    private static bool TryParseHostPort(string endpoint, out string host, out int port)
    {
        host = "127.0.0.1";
        port = 0;
        int idx = endpoint.LastIndexOf(':');
        if (idx <= 0 || idx >= endpoint.Length - 1) return false;
        host = endpoint[..idx].Trim();
        return int.TryParse(endpoint[(idx + 1)..], out port) && port > 0;
    }

    private static IPEndPoint ResolveEndPoint(string host, int port)
    {
        if (IPAddress.TryParse(host, out var ip))
            return new IPEndPoint(ip, port);
        var addrs = Dns.GetHostAddresses(host);
        var ipv4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs[0];
        return new IPEndPoint(ipv4, port);
    }

    public void Dispose()
    {
        _channel.Writer.TryComplete();
        try
        {
            _worker.Wait(TimeSpan.FromSeconds(2));
        }
        catch { }

        _cts.Cancel();
        ResetTcp();
        _udpClient?.Dispose();
        _httpClient?.Dispose();
        _cts.Dispose();
    }
}
