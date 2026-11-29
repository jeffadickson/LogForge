using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;

namespace LogForge.StaticLogger.Internal;

internal sealed class BackgroundDispatcher : IDisposable
{
    private readonly LogConfig _config;
    private readonly Channel<string> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _worker;
    private readonly HttpClient? _httpClient;
    private readonly object _fileGate = new();

    private TcpClient? _tcpClient;
    private StreamWriter? _tcpWriter;
    private UdpClient? _udpClient;
    private IPEndPoint? _udpEndPoint;

    public BackgroundDispatcher(LogConfig config)
    {
        _config = config;
        _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(Math.Max(64, config.QueueCapacity))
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

    public bool Enqueue(string ndjsonLine) => _channel.Writer.TryWrite(ndjsonLine);

    public bool Flush(TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(5));
        while (_channel.Reader.Count > 0 && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(10);
        }
        // Small grace period for the worker's in-flight write
        Thread.Sleep(25);
        return _channel.Reader.Count == 0;
    }

    private async Task ProcessAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var line in _channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (_config.ConsoleEnabled)
                {
                    Console.Out.WriteLine(line);
                }

                if (!string.IsNullOrWhiteSpace(_config.FilePath))
                {
                    WriteToFile(line);
                }

                if (!string.IsNullOrWhiteSpace(_config.TcpEndpoint))
                {
                    await WriteToTcpAsync(line, ct).ConfigureAwait(false);
                }

                if (_udpClient is not null && _udpEndPoint is not null)
                {
                    try
                    {
                        var bytes = Encoding.UTF8.GetBytes(line + "\n");
                        await _udpClient.SendAsync(bytes, bytes.Length, _udpEndPoint).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore transient UDP failures
                    }
                }

                if (_httpClient is not null && !string.IsNullOrWhiteSpace(_config.HttpEndpoint))
                {
                    try
                    {
                        using var content = new StringContent(line + "\n", Encoding.UTF8, "application/x-ndjson");
                        using var _ = await _httpClient.PostAsync(_config.HttpEndpoint, content, ct).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore transient HTTP failures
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
                    var rotated = $"{path}.{DateTime.UtcNow:yyyyMMddHHmmss}.bak";
                    File.Move(path, rotated, overwrite: true);
                }

                File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch
        {
            // Ignore file I/O errors in logger sink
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
