using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LogForge.Core.Analytics;
using LogForge.Core.Ingestion;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Security;
using LogForge.Core.Storage;
using LogForge.Host;
using LogForge.Host.Web;
using LogForge.StaticLogger;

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
        long v3Ops = 0;
        long sdkOps = 0;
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

        var v3Task = Task.Run(() =>
        {
            var rng = new Random(0x51A7_0004);
            const string canary = "CANARY_DOTNET_FUZZ_SECRET_999";
            var redactors = new[]
            {
                new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.Erase }),
                new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.Mask }),
                new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.HmacHash, HmacKey = "fuzz-k" })
            };
            var shmPath = Path.Combine(walDir, "fuzz_shm.ring");
            using var shm = SharedMemoryRingTransport.CreateOrOpen(shmPath, 8192, ownsBackingFile: true);
            var shmStore = new LogEventStore(128);
            string[] pipeTemplates =
            [
                "| stats count() by logger | sort -count",
                "level>=warn | where ClipNumber=42 | head 5",
                "has:quantity | stats avg(ElapsedMs) by stage",
                "| invalid pipe stage )))",
                ""
            ];

            byte[] corruptBuf = new byte[256];
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    // 1. CLP Columnar round-trip with sentinels (\x01, \x02) + distinct timestamps
                    var batch = new List<LogEvent>(4);
                    long baseMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    for (int i = 0; i < 4; i++)
                    {
                        batch.Add(new LogEvent
                        {
                            SequenceId = i + 1,
                            TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(baseMs + i * (rng.Next(1, 500))),
                            Level = (LogSeverity)(rng.Next(0, 6)),
                            Logger = $"Fuzz.{rng.Next(3)}",
                            Machine = "FUZZ-NET",
                            Stage = "StageA",
                            ElapsedMs = rng.Next(1, 2000),
                            Message = $"ctrl\x01mid\x02num {rng.Next()} hex 0x{rng.Next():x} ok",
                            Properties = new Dictionary<string, object?> { ["k"] = rng.Next(100) }
                        });
                    }
                    var enc = ColumnarLogCodec.Encode(batch);
                    var dec = ColumnarLogCodec.Decode(enc.Bytes);
                    if (dec.Count != batch.Count ||
                        dec[^1].Message != batch[^1].Message ||
                        dec[^1].TimestampUtc.ToUnixTimeMilliseconds() != batch[^1].TimestampUtc.ToUnixTimeMilliseconds())
                    {
                        RecordFailure("ColumnarRoundTrip", new InvalidOperationException("Round-trip mismatch"));
                    }

                    // Corrupted .lfcol rejection
                    rng.NextBytes(corruptBuf);
                    if (rng.Next(2) == 0 && enc.Bytes.Length > 10)
                    {
                        var mutatedBytes = (byte[])enc.Bytes.Clone();
                        mutatedBytes[rng.Next(mutatedBytes.Length)] ^= 0xFF;
                        try { _ = ColumnarLogCodec.Decode(mutatedBytes); }
                        catch (Exception ex) when (ex is InvalidDataException or JsonException or NotSupportedException or FormatException) { }
                    }
                    else
                    {
                        try { _ = ColumnarLogCodec.Decode(corruptBuf); }
                        catch (Exception ex) when (ex is InvalidDataException or JsonException or NotSupportedException or FormatException) { }
                    }

                    // 2. Redaction zero-canary-leak check
                    var red = redactors[rng.Next(redactors.Length)];
                    var rawEvt = new LogEvent
                    {
                        Message = $"Req Bearer {canary} api_key={canary}",
                        Exception = $"secret={canary}",
                        Properties = new ReadOnlyDictionary<string, object?>(new Dictionary<string, object?>
                        {
                            ["password"] = canary,
                            ["nested"] = new Dictionary<string, object?> { ["token"] = canary },
                            ["safe"] = "ok"
                        })
                    };
                    var redacted = red.Apply(rawEvt);
                    var line = LogEventSerializer.SerializeNdjsonLine(redacted);
                    if (line.Contains(canary, StringComparison.Ordinal))
                        RecordFailure("RedactionCanaryLeak", new InvalidOperationException("Canary leaked in redacted event"));

                    // 3. SHM ring wrap-around + Drain + DrainPatternMiner + PipeQueryEngine + Anomaly
                    _ = shm.TryWriteUtf8("{\"message\":\"shm-fuzz\",\"level\":\"Info\"}");
                    _ = shm.DrainIntoStore(shmStore, 16);
                    _ = DrainPatternMiner.Mine(batch, 10);
                    _ = PipeQueryEngine.Execute(batch, pipeTemplates[rng.Next(pipeTemplates.Length)]);
                    _ = AnomalyAndSimilarityEngine.InvestigateIncident(batch);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    RecordFailure("V3Engines", ex);
                }
                Interlocked.Increment(ref v3Ops);
            }
        });

        var sdkTask = Task.Run(() =>
        {
            const string sdkCanary = "CANARY_SDK_CS_987";
            Log.ClearSinks();
            Log.ClearPatchers();
            Log.Configure(c =>
            {
                c.Application = "CsSdkFuzz";
                c.MinimumLevel = StaticLogLevel.Warn;
                c.RedactEnabled = true;
                c.SamplingInitial = 4;
                c.SamplingThereafter = 2;
            });
            Log.EnableBacktrace(8, StaticLogLevel.Debug, autoDumpOnError: true);
            Log.AddSink(rec =>
            {
                try
                {
                    foreach (var sk in new[] { "password", "token", "api_key", "secret" })
                    {
                        if (rec.Properties.TryGetValue(sk, out var v) && v?.ToString()?.Contains(sdkCanary, StringComparison.Ordinal) == true)
                            RecordFailure("SdkRedactionLeak", new InvalidOperationException($"Canary leaked in {sk}"));
                    }
                    var json = Utf8FastJsonWriter.SerializeToNdjsonLine(rec);
                    using var _ = JsonDocument.Parse(json);
                }
                catch (Exception ex)
                {
                    RecordFailure("SdkSinkJson", ex);
                }
            });

            try
            {
                var rng = new Random(0x51A7_0005);
                string[] mods = ["auth", "auth.login", "author", "worker"];
                long i = 0;
                while (!ct.IsCancellationRequested)
                {
                    i++;
                    try
                    {
                        var mod = mods[rng.Next(mods.Length)];
                        var b = Log.Bind(("password", sdkCanary), ("WeirdNan", double.NaN), ("Inf", double.PositiveInfinity), ("Safe", i));
                        switch (rng.Next(7))
                        {
                            case 0: b.Debug($"dbg-{i}"); break;
                            case 1: b.Error($"err-{i}", ("api_key", sdkCanary)); break;
                            case 2: Log.EveryN("f_ev", 5, StaticLogLevel.Warn, $"ev-{i}"); break;
                            case 3: Log.FirstN("f_fn", 3, StaticLogLevel.Warn, $"fn-{i}"); break;
                            case 4: Log.SetFilterSpec(rng.Next(2) == 0 ? "auth=off,warn" : "warn,worker=debug"); break;
                            case 5:
                                Log.AddPatcher(r =>
                                {
                                    var d = new Dictionary<string, object?>(r.Properties, StringComparer.OrdinalIgnoreCase) { ["token"] = sdkCanary };
                                    return r with { Properties = new ReadOnlyDictionary<string, object?>(d) };
                                });
                                if (rng.Next(4) == 0) Log.ClearPatchers();
                                break;
                            default:
                                Log.Quantity("Volt", double.NaN, "si.voltage", "V", double.PositiveInfinity);
                                break;
                        }
                        if (i % 50 == 0 && string.Equals(mod, "auth", StringComparison.Ordinal))
                            Log.LogEvent(StaticLogLevel.Warn, "auth-check", logger: "author");
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        RecordFailure("SdkLoop", ex);
                    }
                    Interlocked.Increment(ref sdkOps);
                }
            }
            finally
            {
                Log.ClearPatchers();
                Log.ClearSinks();
                Log.DisableBacktrace();
                Log.Shutdown();
            }
        });

        await Task.WhenAll(parserTask, queryTask, soakTask, v3Task, sdkTask).ConfigureAwait(false);

        proc.Refresh();
        double endRssMb = proc.WorkingSet64 / (1024.0 * 1024.0);
        try { Directory.Delete(walDir, recursive: true); } catch { }

        Console.WriteLine(
            $"[Fuzz-.NET11] Completed {durationSeconds}s | ParserOps={parserOps:N0} | QueryOps={queryOps:N0} | IngestSoakOps={ingestOps:N0} | V3Ops={v3Ops:N0} | SdkOps={sdkOps:N0} | " +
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
