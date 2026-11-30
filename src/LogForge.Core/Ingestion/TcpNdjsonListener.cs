using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Concurrent TCP listener accepting bounded NDJSON lines and Apache Chainsaw log4j:event XML frames,
/// enforcing maximum line size and concurrent connection limits.
/// </summary>
public sealed class TcpNdjsonListener : IAsyncDisposable
{
    public const int DefaultMaxLineBytes = 1_048_576; // 1 MiB
    public const int DefaultMaxConcurrentConnections = 128;

    private readonly LogEventStore _store;
    private readonly IPAddress _bindAddress;
    private readonly int _requestedPort;
    private readonly int _maxLineBytes;
    private readonly int _maxConnections;
    private readonly X509Certificate2? _tlsCertificate;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private int _activeConnections;

    public TcpNdjsonListener(
        LogEventStore store,
        int port = 4560,
        IPAddress? bindAddress = null,
        int maxLineBytes = DefaultMaxLineBytes,
        int maxConcurrentConnections = DefaultMaxConcurrentConnections,
        X509Certificate2? tlsCertificate = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _requestedPort = port;
        _bindAddress = bindAddress ?? IPAddress.Loopback;
        _maxLineBytes = Math.Max(256, maxLineBytes);
        _maxConnections = Math.Max(1, maxConcurrentConnections);
        _tlsCertificate = tlsCertificate;
    }

    public int BoundPort { get; private set; }
    public bool IsRunning => _listener is not null;
    public bool IsTls => _tlsCertificate is not null;
    public int ActiveConnections => Volatile.Read(ref _activeConnections);

    public void Start()
    {
        if (_listener is not null) return;
        _listener = new TcpListener(_bindAddress, _requestedPort);
        _listener.Start();
        BoundPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _cts = new CancellationTokenSource();
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        if (_listener is null) return;
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested) break;
                await Task.Delay(50, ct).ConfigureAwait(false);
                continue;
            }

            if (Interlocked.Increment(ref _activeConnections) > _maxConnections)
            {
                Interlocked.Decrement(ref _activeConnections);
                _store.IncrementDroppedConnection();
                try { client.Dispose(); } catch { }
                continue;
            }

            _store.IncrementActiveTcp();
            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using (client)
            {
                await using var netStream = client.GetStream();
                Stream stream = netStream;
                SslStream? sslStream = null;
                if (_tlsCertificate is not null)
                {
                    sslStream = new SslStream(netStream, leaveInnerStreamOpen: false);
                    await sslStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _tlsCertificate,
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    }, ct).ConfigureAwait(false);
                    stream = sslStream;
                }
                await using var _ = sslStream;
                var lineReader = new BoundedStreamLineReader(stream, _maxLineBytes);
                var xmlBuffer = new StringBuilder();
                bool insideXmlEvent = false;

                while (!ct.IsCancellationRequested)
                {
                    var (eof, oversized, line) = await lineReader.ReadLineAsync(ct).ConfigureAwait(false);
                    if (eof && line is null && !oversized)
                        break;

                    if (oversized)
                    {
                        _store.IncrementDroppedOversized();
                        xmlBuffer.Clear();
                        insideXmlEvent = false;
                        if (eof) break;
                        continue;
                    }

                    if (line is null)
                        continue;

                    var trimmed = line.Trim();
                    if (trimmed.Length == 0)
                    {
                        if (eof) break;
                        continue;
                    }

                    if (insideXmlEvent || trimmed.StartsWith("<log4j:event", StringComparison.OrdinalIgnoreCase))
                    {
                        if (xmlBuffer.Length + line.Length + 2 > _maxLineBytes)
                        {
                            _store.IncrementDroppedOversized();
                            xmlBuffer.Clear();
                            insideXmlEvent = false;
                            if (eof) break;
                            continue;
                        }

                        xmlBuffer.AppendLine(line);
                        insideXmlEvent = true;
                        if (trimmed.Contains("</log4j:event>", StringComparison.OrdinalIgnoreCase))
                        {
                            var xml = xmlBuffer.ToString();
                            xmlBuffer.Clear();
                            insideXmlEvent = false;
                            if (LogEventSerializer.TryParsePayload(xml, out var xmlEvents))
                                _store.AppendRange(xmlEvents);
                            else
                                _store.IncrementDroppedParseError();
                        }
                        if (eof) break;
                        continue;
                    }

                    if (LogEventSerializer.TryParsePayload(trimmed, out var events))
                        _store.AppendRange(events);
                    else
                        _store.IncrementDroppedParseError();

                    if (eof) break;
                }

                if (xmlBuffer.Length > 0)
                {
                    if (LogEventSerializer.TryParsePayload(xmlBuffer.ToString(), out var trailing))
                        _store.AppendRange(trailing);
                    else
                        _store.IncrementDroppedParseError();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
            _store.DecrementActiveTcp();
        }
    }

    internal sealed class BoundedStreamLineReader
    {
        private readonly Stream _stream;
        private readonly int _maxBytes;
        private readonly byte[] _rxBuf = new byte[16384];
        private readonly List<byte> _acc = new(4096);
        private int _pos;
        private int _len;

        public BoundedStreamLineReader(Stream stream, int maxBytes)
        {
            _stream = stream;
            _maxBytes = maxBytes;
        }

        public async Task<(bool Eof, bool Oversized, string? Line)> ReadLineAsync(CancellationToken ct)
        {
            _acc.Clear();
            bool oversized = false;

            while (true)
            {
                if (_pos >= _len)
                {
                    _pos = 0;
                    _len = await _stream.ReadAsync(_rxBuf, ct).ConfigureAwait(false);
                    if (_len == 0)
                    {
                        if (oversized)
                            return (true, true, null);
                        if (_acc.Count == 0)
                            return (true, false, null);
                        return (true, false, DecodeTrimCr(_acc));
                    }
                }

                int nlIndex = Array.IndexOf(_rxBuf, (byte)'\n', _pos, _len - _pos);
                if (nlIndex >= 0)
                {
                    int segLen = nlIndex - _pos;
                    if (!oversized)
                    {
                        if (_acc.Count + segLen > _maxBytes)
                        {
                            oversized = true;
                            _acc.Clear();
                        }
                        else if (segLen > 0)
                        {
                            _acc.AddRange(_rxBuf.AsSpan(_pos, segLen));
                        }
                    }
                    _pos = nlIndex + 1;
                    return oversized
                        ? (false, true, null)
                        : (false, false, DecodeTrimCr(_acc));
                }

                int remaining = _len - _pos;
                if (!oversized)
                {
                    if (_acc.Count + remaining > _maxBytes)
                    {
                        oversized = true;
                        _acc.Clear();
                    }
                    else
                    {
                        _acc.AddRange(_rxBuf.AsSpan(_pos, remaining));
                    }
                }
                _pos = _len;
            }
        }

        private static string DecodeTrimCr(List<byte> bytes)
        {
            int count = bytes.Count;
            if (count > 0 && bytes[count - 1] == (byte)'\r')
                count--;
            if (count == 0)
                return string.Empty;
            var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(bytes)[..count];
            // Strip UTF-8 BOM if present
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
                span = span[3..];
            return Encoding.UTF8.GetString(span);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        try { _listener?.Stop(); } catch { }

        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.ConfigureAwait(false); } catch { }
        }

        _cts?.Dispose();
        _cts = null;
        _listener = null;
    }
}
