using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Storage;
using LogForge.Host;
using LogForge.Host.Web;

namespace LogForge.Tests;

internal static class FuzzRunner
{
    public static async Task<int> RunAsync(int durationSeconds)
    {
        durationSeconds = Math.Clamp(durationSeconds, 1, 3600);
        Console.WriteLine($"[Fuzz-.NET11] Starting {durationSeconds}s parallel fuzz & soak harness...");
        var walDir = Path.Combine(Path.GetTempPath(), $"logforge-dotnet-fuzz-wal-{Guid.NewGuid():N}");
        Directory.CreateDirectory(walDir);

        long parserOps = 0;
        long queryOps = 0;
        long ingestOps = 0;
        long unexpectedFailures = 0;
        var failureSamples = new System.Collections.Concurrent.ConcurrentDictionary<string, int>();
        void RecordFailure(string area, Exception ex)
        {
            Interlocked.Increment(ref unexpectedFailures);
            var key = $"{area}: {ex.GetType().Name}: {ex.Message}";
            failureSamples.AddOrUpdate(key, 1, (_, c) => c + 1);
        }
        var proc = Process.GetCurrentProcess();
        double startRssMb = proc.WorkingSet64 / (1024.0 * 1024.0);

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.StoreCapacity = 20_000;
            o.WebPort = 0;
            o.TcpPort = 0;
            o.UdpPort = null;
            o.DataDir = walDir;
            o.WalMaxSegmentBytes = 64 * 1024;
            o.WalMaxSegments = 4;
            o.MaxTcpLineBytes = 4096;
            o.MaxTcpConnections = 32;
            o.AttachStaticLogger = false;
        }).ConfigureAwait(false);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSeconds));
        var ct = cts.Token;

        var parserTask = Task.Run(() =>
        {
            var rng = new Random(0x51A7_0001);
            byte[] buf = new byte[512];
            while (!ct.IsCancellationRequested)
            {
                int len = rng.Next(0, buf.Length);
                rng.NextBytes(buf.AsSpan(0, len));
                string txt = Encoding.UTF8.GetString(buf, 0, len);
                string mutated = (rng.Next(5)) switch
                {
                    0 => $"{{\"message\":\"fuzz-{rng.Next()}\",\"level\":\"Warn\",\"extra\":{txt}}}",
                    1 => $"<log4j:event logger=\"Fuzz\" level=\"ERROR\"><log4j:message><![CDATA[{txt}]]></log4j:message></log4j:event>",
                    2 => $"{{\"resourceLogs\":[{{\"scopeLogs\":[{{\"logRecords\":[{{\"body\":{{\"stringValue\":\"{Convert.ToBase64String(buf, 0, Math.Min(32, len))}\"}}}}]}}]}}]}}",
                    _ => txt
                };

                try
                {
                    _ = LogEventSerializer.TryParsePayload(mutated, out _);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    RecordFailure("TryParsePayload", ex);
                }

                try
                {
                    _ = OtlpProtobufParser.ParseExportLogsRequest(buf.AsSpan(0, len));
                }
                catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
                {
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    RecordFailure("OtlpProtobuf", ex);
                }

                try
                {
                    _ = OtlpLogParser.ParseOtlpJson(mutated);
                }
                catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException)
                {
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    RecordFailure("OtlpJson", ex);
                }

                Interlocked.Increment(ref parserOps);
            }
        });

        var queryTask = Task.Run(() =>
        {
            var rng = new Random(0x51A7_0002);
            var sampleEvents = BuildSampleEvents();
            string[] tokens =
            [
                "SupplyVoltage>3000mV", "ElapsedMs>=50ms", "OR", "has:quantity", "has:screenshot",
                "kind:si.voltage", "regex:/timeout.*clip/i", "-Logger~Noise", "level>=warn",
                "\"unbalanced", "(a+)+b", "ClipNumber=42", "regex:/[a-z0-9]{1,8}/", "bad>=abc"
            ];
            while (!ct.IsCancellationRequested)
            {
                int n = rng.Next(1, 6);
                var sb = new StringBuilder();
                for (int i = 0; i < n; i++)
                {
                    if (i > 0) sb.Append(' ');
                    sb.Append(tokens[rng.Next(tokens.Length)]);
                }
                var filter = new LogFilter { SearchQuery = sb.ToString() };
                try
                {
                    _ = LogQueryEvaluator.Filter(sampleEvents, filter);
                }
                catch (Exception ex)
                {
                    RecordFailure("QueryFilter", ex);
                }
                Interlocked.Increment(ref queryOps);
            }
        });

        var soakTask = Task.Run(async () =>
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
            var rng = new Random(0x51A7_0003);
            int tcpPort = forge.TcpPort ?? 0;
            string webUrl = forge.WebUrl!;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, tcpPort, ct).ConfigureAwait(false);
            await using var stream = tcp.GetStream();

            int tick = 0;
            while (!ct.IsCancellationRequested)
            {
                tick++;
                try
                {
                    string line = (tick % 10) switch
                    {
                        0 => new string('A', 5200) + "\n", // deliberate oversized line (> 4096)
                        1 => "{malformed json line\n",
                        _ => $"{{\"message\":\"soak-{tick}\",\"level\":\"Info\",\"SupplyVoltage\":{{\"version\":1,\"kind\":\"si.voltage\",\"siValue\":3.31,\"displayUnit\":\"V\"}}}}\n"
                    };
                    var bytes = Encoding.UTF8.GetBytes(line);
                    await stream.WriteAsync(bytes, ct).ConfigureAwait(false);

                    if (tick % 25 == 0)
                    {
                        using var res = await http.GetAsync($"{webUrl}/metrics", ct).ConfigureAwait(false);
                        if (!res.IsSuccessStatusCode)
                            RecordFailure("HttpMetrics", new HttpRequestException($"Status {res.StatusCode}"));
                        var content = new StringContent("{\"message\":\"http-soak\",\"level\":\"Warn\"}\n", Encoding.UTF8, "application/x-ndjson");
                        using var post = await http.PostAsync($"{webUrl}/api/ingest", content, ct).ConfigureAwait(false);
                        if (!post.IsSuccessStatusCode)
                            RecordFailure("HttpIngest", new HttpRequestException($"Status {post.StatusCode}"));
                    }
                    Interlocked.Increment(ref ingestOps);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    RecordFailure("SoakLoop", ex);
                }
                if (tick % 10 == 0)
                    await Task.Delay(5, ct).ContinueWith(_ => { });
            }
        });

        await Task.WhenAll(parserTask, queryTask, soakTask).ConfigureAwait(false);

        proc.Refresh();
        double endRssMb = proc.WorkingSet64 / (1024.0 * 1024.0);
        try { Directory.Delete(walDir, recursive: true); } catch { }

        Console.WriteLine(
            $"[Fuzz-.NET11] Completed {durationSeconds}s | ParserOps={parserOps:N0} | QueryOps={queryOps:N0} | IngestSoakOps={ingestOps:N0} | " +
            $"Stored={forge.Store.Count} | DroppedOversized={forge.Store.DroppedOversizedCount} | Failures={unexpectedFailures} | RSS={startRssMb:F1}MB->{endRssMb:F1}MB");
        foreach (var kv in failureSamples.OrderByDescending(k => k.Value).Take(10))
        {
            Console.WriteLine($"  [Fuzz-Failure] x{kv.Value} {kv.Key}");
        }
        return unexpectedFailures == 0 ? 0 : 1;
    }

    private static List<LogEvent> BuildSampleEvents()
    {
        var list = new List<LogEvent>();
        for (int i = 0; i < 32; i++)
        {
            list.Add(new LogEvent
            {
                SequenceId = i + 1,
                TimestampUtc = DateTimeOffset.UtcNow,
                Level = (LogSeverity)(i % 6),
                Logger = $"Worker.{i % 4}",
                Message = $"Processing clip {i} timeout check",
                Stage = "CaptureClip",
                ElapsedMs = i * 40.0,
                Properties = new Dictionary<string, object?>
                {
                    ["ClipNumber"] = i == 5 ? 42 : i,
                    ["SupplyVoltage"] = new { version = 1, kind = "si.voltage", siValue = 3.31, displayUnit = "V" }
                }
            });
        }
        return list;
    }
}
