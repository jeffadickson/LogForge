using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Bridges;
using LogForge.Core.Demo;
using LogForge.Core.Ingestion;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Security;
using LogForge.Core.Storage;
using LogForge.Core.Units;
using LogForge.Host;
using LogForge.Host.Logging;
using LogForge.Host.Mcp;
using LogForge.Host.Web;
using LogForge.SharpUnits;
using LogForge.StaticLogger;
using LogForge.Tui;
using Microsoft.Extensions.Logging;

namespace LogForge.Tests;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals("--fuzz-seconds", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(args[i + 1], out int secs))
            {
                return await FuzzRunner.RunAsync(secs).ConfigureAwait(false);
            }
        }

        var tests = new (string Name, Func<Task> Run)[]
        {
            ("Store_RingBuffer_PauseAndCatchup_Subscribe", TestStoreRingBufferAndPauseAsync),
            ("Store_CapacityOne_Boundary", TestStoreCapacityOneAsync),
            ("Store_ConcurrentMultiThreadStress", TestStoreConcurrentStressAsync),
            ("Store_ExportAndImportNdjsonRoundTrip", TestStoreExportImportAsync),
            ("QueryEvaluator_StructuredAndFullText", TestQueryEvaluatorAsync),
            ("QueryEvaluator_SinceUtcTimeWindow", TestQuerySinceUtcAsync),
            ("QueryEvaluator_SharpUnits_UnitAwareConversion", TestSharpUnitsQueriesAsync),
            ("SharpUnits_ConverterAndEnvelopeParser", TestSharpUnitsSupportAsync),
            ("SharpUnits_AdapterAndStoreIntegration", TestSharpUnitsAdapterAsync),
            ("SavedFilterStore_DefaultsAndPersistence", TestSavedFilterStoreAsync),
            ("SavedFilterStore_OverwriteAndCorruptRecovery", TestSavedFilterCorruptRecoveryAsync),
            ("ChainsawXml_And_NdjsonSerializer", TestChainsawXmlAndSerializerAsync),
            ("ChainsawXml_Cdata_Entities_MultiEvent_Malformed", TestChainsawXmlEdgeCasesAsync),
            ("OtlpParser_AllValueTypesAndSeverityNumbers", TestOtlpParserEdgeCasesAsync),
            ("Tcp_Udp_FileTailer_Ingestion", TestTcpUdpAndFileTailerAsync),
            ("FileTailer_TruncationAndRotation", TestFileTailerTruncationAsync),
            ("DotNet_ILogger_And_TraceSource_Bridges", TestDotNetLoggingBridgesAsync),
            ("CSharp_StaticLogger_Scopes_Stages_Artifacts", TestStaticLoggerAsync),
            ("CSharp_StaticLogger_ZeroAlloc_And_ZeroEval_WhenDisabled", TestStaticLoggerZeroOverheadAsync),
            ("CSharp_StaticLogger_AutoOff_And_LiveToggle", TestStaticLoggerAutoOffToggleAsync),
            ("CSharp_StaticLogger_SinksAndTimes_OnTheWriterThread", TestSinksAndTimesOnTheWriterThreadAsync),
            ("CSharp_StaticLogger_QueueMemory_IsReused", TestQueueMemoryIsReusedAsync),
            ("WebServer_Api_Otlp_ArtifactSecurity_Sse", TestWebServerAndSseAsync),
            ("WebServer_FiltersCrud_Export_Clear", TestWebServerCrudAndExportAsync),
            ("TuiRenderer_Live_And_PausedBuffered", TestTuiRendererAsync),
            ("TuiRenderer_SavedFiltersModal_SearchBar_NarrowAndWide", TestTuiRendererModesAsync),
            ("DemoDataGenerator_ProducesValidPngAndZip", TestDemoDataGeneratorFilesAsync),
            ("ArtifactPolicy_RootScoping_And_Extensions", TestArtifactPolicyAsync),
            ("DiskWalStore_Rotate_Replay_And_CorruptRecovery", TestDiskWalStoreAsync),
            ("TcpListener_OversizedLine_And_ConnectionLimit", TestTcpBoundsAndLimitAsync),
            ("WebServer_Auth_Cors_And_RemoteBindGuard", TestWebAuthCorsAndRemoteGuardAsync),
            ("WebServer_Tls_Https_And_PrometheusMetrics", TestWebTlsAndPrometheusAsync),
            ("OtlpProtobuf_Http_And_Grpc_Export", TestOtlpProtobufAndGrpcAsync),
            ("CSharp_StaticLogger_Loguru_Backtrace_Sampling_Redaction", TestStaticLoggerFlagshipFeaturesAsync),
            ("CSharp_StaticLogger_FileRetention_And_Gzip", TestStaticLoggerFileRetentionGzipAsync),
            ("V2_RedactionPipeline_EraseMaskHmacAndSecrets", TestV2RedactionPipelineAsync),
            ("V2_UniversalIngestion_ClefLogfmtSyslogAndGzipTailer", TestV2UniversalIngestionAsync),
            ("V2_DiskWalStore_CompressedIndexedAndTailSampling", TestV2DiskWalIndexedTailSampleAsync),
            ("V2_Analytics_BubbleUpWaterfallPipeAndDrainPatterns", TestV2AnalyticsSuiteAsync),
            ("V2_Alerts_Annotations_LevelControl_And_IncidentBundle", TestV2AlertsAnnotationsAndBundleAsync),
            ("V2_WebServer_Routes_Auth_And_McpServer", TestV2WebRoutesAndMcpAsync),
            ("V2_CSharpSdk_FastWriterTemplatesHmacAndRemoteControl", TestV2CSharpSdkFeaturesAsync),
            ("V2_ExtendedTransports_LanDiscovery_Ipc_TlsTcp_Serial", TestV2ExtendedTransportsAsync),
            ("V3_FlightRecorder_Columnar_AnomalySimilarity_Shm_Replay_Mcp", TestV3EnginesAsync),
            ("SliceB_RawLfcol_WalHashChain_GlobTailer_ArchiveImport_SpoolZip", TestSliceBRollingHashChainArchiveAndSpoolAsync),
            ("CircularLogs_LowPriorityBufferedWriter_And_AsyncWal", TestCircularAndLowPriorityWriterAsync),
            ("StaticLogger_WriterThreadMakesTheText_FromTheValuesOfTheCall", TestWriterThreadMakesTheTextAsync),
            ("StaticLogger_ShutdownWritesTheFile_WhenTheViewerDoesNotAnswer", TestShutdownWithSilentViewerAsync),
            ("StaticLogger_ShutdownIsQuick_WhenTheViewerIsMissing", TestShutdownWithMissingViewerAsync)
        };

        int failed = 0;
        foreach (var (name, run) in tests)
        {
            try
            {
                await run().ConfigureAwait(false);
                Console.WriteLine($"[PASS] {name}");
            }
            catch (Exception ex)
            {
                failed++;
                Console.Error.WriteLine($"[FAIL] {name}: {ex}");
            }
        }

        Console.WriteLine($"Summary: {tests.Length - failed}/{tests.Length} passed.");
        return failed == 0 ? 0 : 1;
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Assertion failed: " + message);
    }

    private static async Task TestStoreRingBufferAndPauseAsync()
    {
        var store = new LogEventStore(capacity: 5);
        for (int i = 1; i <= 8; i++)
        {
            store.Append(new LogEvent { Message = $"msg-{i}", Machine = "M1", RunId = i <= 4 ? "run-a" : "run-b" });
        }

        Assert(store.Count == 5, $"Expected count 5, got {store.Count}");
        Assert(store.TotalIngested == 8, $"Expected TotalIngested 8, got {store.TotalIngested}");
        Assert(store.LatestSequenceId == 8, $"Expected LatestSequenceId 8, got {store.LatestSequenceId}");

        var snap = store.GetSnapshot();
        Assert(snap[0].SequenceId == 4 && snap[^1].SequenceId == 8, "Ring buffer did not retain newest 5 events.");

        long pausedAt = 6;
        Assert(store.CountAfter(pausedAt) == 2, "Pause buffered count mismatch.");
        var catchup = store.GetEventsAfter(pausedAt);
        Assert(catchup.Count == 2 && catchup[0].SequenceId == 7 && catchup[1].SequenceId == 8, "Catchup failed.");

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var received = new List<LogEvent>();
        var subTask = Task.Run(async () =>
        {
            await foreach (var ev in store.Subscribe(cancellationToken: cts.Token))
            {
                received.Add(ev);
                if (received.Count == 2) break;
            }
        }, cts.Token);

        await Task.Delay(30, cts.Token);
        store.Append(new LogEvent { Message = "live-1" });
        store.Append(new LogEvent { Message = "live-2" });
        await subTask;
        Assert(received.Count == 2 && received[1].Message == "live-2", "Subscriber missed live events.");
    }

    private static Task TestStoreCapacityOneAsync()
    {
        var store = new LogEventStore(capacity: 1);
        store.Append(new LogEvent { Message = "one" });
        store.Append(new LogEvent { Message = "two" });
        Assert(store.Count == 1, "Capacity-1 store count mismatch.");
        Assert(store.GetSnapshot()[0].Message == "two", "Capacity-1 store should hold newest.");
        Assert(!store.TryGetBySequenceId(1, out _), "Evicted sequence 1 should not resolve.");
        Assert(store.TryGetBySequenceId(2, out var found) && found?.Message == "two", "Sequence 2 should resolve.");
        return Task.CompletedTask;
    }

    private static async Task TestStoreConcurrentStressAsync()
    {
        var store = new LogEventStore(capacity: 10_000);
        var tasks = Enumerable.Range(0, 8).Select(t => Task.Run(() =>
        {
            for (int i = 0; i < 500; i++)
                store.Append(new LogEvent { Message = $"t{t}-{i}", Machine = $"M{t}" });
        })).ToArray();
        await Task.WhenAll(tasks);

        Assert(store.Count == 4000, $"Expected 4000 events, got {store.Count}");
        Assert(store.TotalIngested == 4000, "TotalIngested mismatch.");
        var snap = store.GetSnapshot();
        for (int i = 1; i < snap.Count; i++)
        {
            Assert(snap[i].SequenceId == snap[i - 1].SequenceId + 1, "SequenceIds must be strictly monotonic.");
        }
    }

    private static async Task TestStoreExportImportAsync()
    {
        var s1 = new LogEventStore();
        s1.Append(new LogEvent { Level = LogSeverity.Info, Message = "keep", RunId = "r1" });
        s1.Append(new LogEvent { Level = LogSeverity.Error, Message = "err-export", RunId = "r2" });

        using var ms = new MemoryStream();
        await s1.ExportNdjsonAsync(ms, new LogFilter { Levels = [LogSeverity.Error] });
        ms.Position = 0;

        var s2 = new LogEventStore();
        int imported = await s2.ImportNdjsonAsync(ms);
        Assert(imported == 1 && s2.Count == 1 && s2.GetSnapshot()[0].Message == "err-export", "Export/Import filtered mismatch.");
    }

    private static Task TestQueryEvaluatorAsync()
    {
        var evt = new LogEvent
        {
            Level = LogSeverity.Warn,
            Logger = "LiveBarn.Capture",
            Message = "Slow frame capture on rink 2",
            RunId = "run-live-9",
            Machine = "WIN-CAP-01",
            Stage = "CaptureClip",
            ElapsedMs = 820.5,
            Properties = new ReadOnlyDictionary<string, object?>(new Dictionary<string, object?>
            {
                ["ClipNumber"] = 42,
                ["PageId"] = "page-rink-2"
            }),
            Artifacts = [new LogArtifact(LogArtifact.KindScreenshot, "shot.png")]
        };

        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "ClipNumber=42 ElapsedMs>500 has:screenshot level>=warn" }),
            "Compound query should match.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "ClipNumber>=42 ElapsedMs>=820.5" }),
            "Numeric >= boundary equality should match.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "ClipNumber<=42 ElapsedMs<=820.5" }),
            "Numeric <= boundary equality should match.");
        Assert(!LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "ClipNumber=99" }),
            "Mismatched ClipNumber should not match.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "\"rink 2\" PageId~rink" }),
            "Quoted substring + ~ operator should match.");
        Assert(!LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "-has:screenshot" }),
            "Negated predicate should exclude event.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "ClipNumber=999 OR regex:/slow.*rink/i" }),
            "OR + regex query should match.");
        Assert(!LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "regex:/^doesnotmatch$/" }),
            "Non-matching regex should fail.");

        return Task.CompletedTask;
    }

    private static Task TestQuerySinceUtcAsync()
    {
        var now = DateTimeOffset.UtcNow;
        var oldEvt = new LogEvent { Message = "old", TimestampUtc = now.AddMinutes(-10) };
        var freshEvt = new LogEvent { Message = "fresh", TimestampUtc = now.AddSeconds(-10) };
        var f = new LogFilter { SinceUtc = now.AddMinutes(-1) };
        Assert(!LogQueryEvaluator.Matches(oldEvt, f), "Old event should be excluded by SinceUtc.");
        Assert(LogQueryEvaluator.Matches(freshEvt, f), "Fresh event should pass SinceUtc.");
        return Task.CompletedTask;
    }

    private static Task TestSharpUnitsQueriesAsync()
    {
        var evt = new LogEvent
        {
            Message = "Power rail telemetry",
            ElapsedMs = 750.0,
            Properties = new ReadOnlyDictionary<string, object?>(new Dictionary<string, object?>
            {
                ["SupplyVoltage"] = new UnitQuantity(1, "si.voltage", 3.31, "V", 0.01),
                ["RailCurrent"] = new UnitQuantity(1, "si.current", 0.42, "A", 0.005)
            })
        };

        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "has:quantity kind:si.voltage" }), "has:quantity/kind failed.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "SupplyVoltage>3000mV SupplyVoltage<4V" }), "mV/V unit conversion failed.");
        Assert(LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "RailCurrent>=400mA ElapsedMs>0.5s" }), "mA/s unit conversion failed.");
        Assert(!LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = "SupplyVoltage>5V" }), "SupplyVoltage>5V should be false.");
        return Task.CompletedTask;
    }

    private static Task TestSharpUnitsSupportAsync()
    {
        Assert(SharpUnitsSupport.TryParseWithUnit("3300mV", out double v, out var vu) && Math.Abs(v - 3.3) < 1e-9 && vu == "V", "mV parse failed.");
        Assert(SharpUnitsSupport.TryParseWithUnit("400mA", out double a, out var au) && Math.Abs(a - 0.4) < 1e-9 && au == "A", "mA parse failed.");
        Assert(SharpUnitsSupport.TryParseWithUnit("25degC", out double k, out var ku) && Math.Abs(k - 298.15) < 1e-9 && ku == "K", "degC parse failed.");
        Assert(SharpUnitsSupport.TryParseWithUnit("10Mbps", out double bps, out var bu) && Math.Abs(bps - 1e7) < 1e-6 && bu == "bps", "Mbps parse failed.");
        return Task.CompletedTask;
    }

    private static Task TestSharpUnitsAdapterAsync()
    {
        var store = new LogEventStore();
        using var bridge = LogForgeStaticBridge.AttachToStore(store);

        Log.Configure(c => { c.Application = "UnitsApp"; c.Enabled = true; });
        LogSharpUnits.LogMeasurement("SupplyVoltage", 3.31, 0.01, "si.voltage", "V", ("ClipNumber", 42));
        Assert(Log.Flush(), "The bridge must have the first record before the second is appended.");
        LogSharpUnits.AppendQuantity(store, "Manual spec", "RailCurrent", new QuantitySpec("si.current", 0.42, "A", 0.005), runId: "run-u1");

        Log.Shutdown();
        var snap = store.GetSnapshot();
        Assert(snap.Count == 2, $"Expected 2 SharpUnits events, got {snap.Count}");
        Assert(LogQueryEvaluator.Matches(snap[0], new LogFilter { SearchQuery = "SupplyVoltage>3000mV kind:si.voltage" }), "Static quantity query failed.");
        Assert(LogQueryEvaluator.Matches(snap[1], new LogFilter { SearchQuery = "RailCurrent>=400mA" }), "Adapter AppendQuantity query failed.");
        return Task.CompletedTask;
    }

    private static Task TestSavedFilterStoreAsync()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"logforge-filters-{Guid.NewGuid():N}.json");
        try
        {
            var fs1 = new SavedFilterStore(tmp);
            Assert(fs1.GetAll().Count >= 4, "Default presets missing.");

            fs1.Save(new SavedFilter
            {
                Name = "Clip42",
                SearchQuery = "ClipNumber=42",
                Levels = [LogSeverity.Warn, LogSeverity.Error]
            });

            var fs2 = new SavedFilterStore(tmp);
            var loaded = fs2.GetAll().FirstOrDefault(f => f.Name == "Clip42");
            Assert(loaded is not null && loaded.SearchQuery == "ClipNumber=42", "Saved filter did not persist.");
            Assert(fs2.Delete("Clip42"), "Delete should return true.");
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
        return Task.CompletedTask;
    }

    private static Task TestSavedFilterCorruptRecoveryAsync()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"logforge-corrupt-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tmp, "{not valid json!!!");
            var fs = new SavedFilterStore(tmp);
            Assert(fs.GetAll().Count >= 4, "Corrupt filter file should recover to defaults.");

            fs.Save(new SavedFilter { Name = "OverwriteMe", SearchQuery = "v1" });
            fs.Save(new SavedFilter { Name = "overwriteme", SearchQuery = "v2" });
            var hits = fs.GetAll().Where(f => f.Name.Equals("OverwriteMe", StringComparison.OrdinalIgnoreCase)).ToList();
            Assert(hits.Count == 1 && hits[0].SearchQuery == "v2", "Case-insensitive overwrite failed.");
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
        return Task.CompletedTask;
    }

    private static Task TestChainsawXmlAndSerializerAsync()
    {
        const string xml = """
            <log4j:event logger="LiveBarn.Log4Net" timestamp="1764432000000" level="ERROR" thread="19">
              <log4j:message>Clip download failed</log4j:message>
              <log4j:throwable>System.IO.IOException: Disk full</log4j:throwable>
              <log4j:properties>
                <log4j:data name="RunId" value="run-xml-1" />
                <log4j:data name="ClipNumber" value="77" />
                <log4j:data name="ScreenshotPath" value="C:\temp\err77.png" />
              </log4j:properties>
            </log4j:event>
            """;

        Assert(LogEventSerializer.TryParsePayload(xml, out var events) && events.Count == 1, "Chainsaw XML failed to parse.");
        var e = events[0];
        Assert(e.Level == LogSeverity.Error && e.RunId == "run-xml-1", "XML level/RunId mapping incorrect.");
        Assert(e.Exception?.Contains("Disk full") == true, "XML throwable missing.");
        Assert(e.Artifacts.Any(a => a.Kind == LogArtifact.KindScreenshot && a.Path == @"C:\temp\err77.png"),
            "ScreenshotPath property was not promoted to LogArtifact.");

        var roundTripJson = LogEventSerializer.SerializeNdjsonLine(e);
        Assert(LogEventSerializer.TryParseNdjsonLine(roundTripJson, out var rt) && rt is not null, "NDJSON roundtrip failed.");
        Assert(rt!.RunId == "run-xml-1" && rt.Artifacts.Count == 1, "NDJSON roundtrip lost fields.");
        return Task.CompletedTask;
    }

    private static Task TestChainsawXmlEdgeCasesAsync()
    {
        const string multiXml = """
            <log4j:event logger="L1" timestamp="1764432000000" level="WARN" thread="worker-1">
              <log4j:message><![CDATA[A & B <tag>]]></log4j:message>
            </log4j:event>
            <log4j:event logger="L2" timestamp="1764432001000" level="FATAL" thread="worker-2">
              <log4j:message>Second &amp; final</log4j:message>
            </log4j:event>
            """;
        Assert(LogEventSerializer.TryParsePayload(multiXml, out var evs) && evs.Count == 2, "Multi-event Chainsaw XML failed.");
        Assert(evs[0].Message == "A & B <tag>" && evs[1].Level == LogSeverity.Fatal, "CDATA/entities mismatch.");
        Assert(!LogEventSerializer.TryParsePayload("<log4j:event broken", out _), "Malformed XML should return false cleanly.");
        return Task.CompletedTask;
    }

    private static Task TestOtlpParserEdgeCasesAsync()
    {
        const string otlp = """
            {
              "resourceLogs": [{
                "resource": { "attributes": [
                  { "key": "service.name", "value": { "stringValue": "Svc" } },
                  { "key": "host.name", "value": { "stringValue": "HOST-1" } }
                ]},
                "scopeLogs": [{
                  "scope": { "name": "ScopeX" },
                  "logRecords": [{
                    "timeUnixNano": "1764432000000000000",
                    "severityNumber": 21,
                    "body": { "stringValue": "Fatal numeric sev" },
                    "attributes": [
                      { "key": "RetryCount", "value": { "intValue": "3" } },
                      { "key": "Healthy", "value": { "boolValue": false } }
                    ]
                  }]
                }]
              }]
            }
            """;
        var parsed = OtlpLogParser.ParseOtlpJson(otlp);
        Assert(parsed.Count == 1 && parsed[0].Level == LogSeverity.Fatal, "OTLP severityNumber 21 should map to Fatal.");
        Assert(parsed[0].Machine == "HOST-1" && parsed[0].Application == "Svc", "OTLP resource mapping failed.");
        Assert(OtlpLogParser.ParseOtlpJson("123").Count == 0, "Scalar OTLP JSON should safely return empty.");
        Assert(OtlpLogParser.ParseOtlpJson("{\"resourceLogs\":[123,{\"scopeLogs\":[null,{\"logRecords\":[42]}]}]}").Count == 0,
            "Non-object nested OTLP elements should safely skip.");
        return Task.CompletedTask;
    }

    private static async Task TestTcpUdpAndFileTailerAsync()
    {
        var store = new LogEventStore();
        var tmpFile = Path.Combine(Path.GetTempPath(), $"logforge-tail-{Guid.NewGuid():N}.ndjson");
        await File.WriteAllTextAsync(tmpFile, "{\"message\":\"from-file-1\",\"runId\":\"r-file\"}\n");

        await using var ingest = new LogForgeIngestService(store);
        var opts = new LogForgeIngestOptions { TcpPort = 0, UdpPort = 0 };
        opts.TailFiles.Add(tmpFile);
        ingest.Start(opts);

        Assert(ingest.TcpPort > 0 && ingest.UdpPort > 0, "Listeners failed to bind ephemeral ports.");

        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, ingest.TcpPort!.Value);
            await using var writer = new StreamWriter(tcp.GetStream(), new UTF8Encoding(false)) { AutoFlush = true };
            await writer.WriteLineAsync("{\"message\":\"from-tcp\",\"runId\":\"r-tcp\",\"level\":\"Warn\"}");
        }

        using (var udp = new UdpClient())
        {
            var bytes = Encoding.UTF8.GetBytes("{\"message\":\"from-udp\",\"runId\":\"r-udp\",\"level\":\"Error\"}\n");
            await udp.SendAsync(bytes, bytes.Length, new IPEndPoint(IPAddress.Loopback, ingest.UdpPort!.Value));
        }

        await File.AppendAllTextAsync(tmpFile, "{\"message\":\"from-file-2\",\"runId\":\"r-file\"}\n");

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (store.Count < 4 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(30);
        }

        var msgs = store.GetSnapshot().Select(x => x.Message).ToHashSet();
        Assert(msgs.Contains("from-tcp"), "Missing TCP message");
        Assert(msgs.Contains("from-udp"), "Missing UDP message");
        Assert(msgs.Contains("from-file-1") && msgs.Contains("from-file-2"), "Missing FileTailer messages");

        if (File.Exists(tmpFile)) File.Delete(tmpFile);
    }

    private static async Task TestFileTailerTruncationAsync()
    {
        var store = new LogEventStore();
        var tmpFile = Path.Combine(Path.GetTempPath(), $"logforge-rot-{Guid.NewGuid():N}.ndjson");
        await File.WriteAllTextAsync(tmpFile, "{\"message\":\"before-rot-very-long-line-to-exceed-after-rot\"}\n");

        await using var tailer = new NdjsonFileTailer(store, tmpFile, TimeSpan.FromMilliseconds(40));
        tailer.Start();
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (store.Count < 1 && DateTime.UtcNow < deadline) await Task.Delay(20);
        Assert(store.Count == 1, "Initial line not tailed.");

        // Truncate and write shorter content
        await File.WriteAllTextAsync(tmpFile, "{\"message\":\"after-rot\"}\n");
        deadline = DateTime.UtcNow.AddSeconds(3);
        while (store.Count < 2 && DateTime.UtcNow < deadline) await Task.Delay(20);
        Assert(store.GetSnapshot().Any(e => e.Message == "after-rot"), "File truncation reset failed.");
        if (File.Exists(tmpFile)) File.Delete(tmpFile);
    }

    private static Task TestDotNetLoggingBridgesAsync()
    {
        var store = new LogEventStore();

        using var factory = LoggerFactory.Create(b =>
        {
            b.SetMinimumLevel(LogLevel.Trace);
            b.AddLogForge(store, o => o.Application = "BridgeApp");
        });

        var logger = factory.CreateLogger("LiveBarn.Service");
        using (logger.BeginScope(new Dictionary<string, object?> { ["RunId"] = "run-il-1", ["PageId"] = "p-12" }))
        {
            logger.LogWarning("Stage {Stage} slow ({ElapsedMs}ms) shot={ScreenshotPath}", "LoadPage", 612.4, @"C:\temp\il.png");
        }

        var ts = new TraceSource("LegacyTrace", SourceLevels.All);
        ts.Listeners.Add(new LogForgeTraceListener(store, "LegacyApp"));
        ts.TraceInformation("RunId=run-ts-1 ClipNumber=15 Stage=Encode ElapsedMs=44.2");

        var snap = store.GetSnapshot();
        Assert(snap.Count == 2, $"Expected 2 bridged events, got {snap.Count}");
        Assert(snap[0].RunId == "run-il-1" && snap[0].Stage == "LoadPage" && snap[0].ElapsedMs > 600, "ILogger promotion failed.");
        Assert(snap[0].Artifacts.Any(a => a.Kind == LogArtifact.KindScreenshot), "ILogger artifact promotion failed.");
        Assert(snap[1].RunId == "run-ts-1" && snap[1].Stage == "Encode", "TraceListener promotion failed.");
        return Task.CompletedTask;
    }

    private static async Task TestStaticLoggerAsync()
    {
        var store = new LogEventStore();
        using var bridge = LogForgeStaticBridge.AttachToStore(store);

        Log.Configure(c =>
        {
            c.Application = "StaticApp";
            c.Machine = "CSHARP-M1";
            c.RunId = "run-cs-static";
        });

        using (Log.Correlation())
        using (Log.Scope(("ClipNumber", 303), ("Language", "csharp")))
        {
            using (var st = Log.Stage("DownloadClip"))
            {
                await Task.Delay(15);
                st.AttachArtifact("screenshot", @"C:\temp\s303.png", "Frame 303");
            }
            Log.PlaywrightTrace("Trace ready", @"C:\temp\t303.zip");
            Log.Metric("CaptureFps", 59.94, "fps", ("ClipNumber", 303));
        }

        Log.ClearSinks();
        Log.Shutdown();
        var snap = store.GetSnapshot();
        Assert(snap.Count == 3, $"Expected 3 static logger events, got {snap.Count}");
        Assert(snap[0].Stage == "DownloadClip" && snap[0].ElapsedMs >= 10, "Stage timing missing.");
        Assert(snap[0].Properties["ClipNumber"]?.ToString() == "303", "AsyncLocal scope missing.");
        Assert(snap[0].Properties.ContainsKey("TraceId") && snap[0].Properties.ContainsKey("SpanId"), "Correlation IDs missing.");
        Assert(snap[1].Artifacts[0].Kind == LogArtifact.KindPlaywrightTrace, "Playwright trace artifact missing.");
        Assert(snap[2].Properties["MetricName"]?.ToString() == "CaptureFps", "Metric property missing.");
    }

    private static Task TestStaticLoggerZeroOverheadAsync()
    {
        Log.ClearSinks();
        Log.Configure(c => { c.Enabled = false; });

        int expensiveEvalCount = 0;
        int Compute(int i)
        {
            expensiveEvalCount++;
            return i * 2;
        }

        // Warmup JIT
        for (int i = 0; i < 1000; i++)
        {
            Log.Debug($"Warmup {Compute(i)}", ("Idx", i));
            using var sc = Log.Scope(("k", i));
            using var st = Log.Stage("WarmStage");
        }

        long startTs = Stopwatch.GetTimestamp();
        long beforeBytes = GC.GetAllocatedBytesForCurrentThread();
        const int iterations = 100_000;
        for (int i = 0; i < iterations; i++)
        {
            Log.Debug($"Clip {i} computed={Compute(i)}", ("Clip", i));
            Log.Info("Static literal disabled", ("Clip", i));
            using var sc = Log.Scope(("k", i));
            using var st = Log.Stage("HotStage");
            Log.Quantity("SupplyVoltage", 3.3, "si.voltage", "V");
        }
        long afterBytes = GC.GetAllocatedBytesForCurrentThread();
        TimeSpan elapsed = Stopwatch.GetElapsedTime(startTs);
        long allocBytes = afterBytes - beforeBytes;

        Assert(expensiveEvalCount == 0, $"InterpolatedStringHandler should skip argument evaluation, got {expensiveEvalCount}");
        Assert(allocBytes == 0, $"Expected 0 bytes allocated when disabled, allocated {allocBytes} bytes.");
        double nsPerCall = elapsed.TotalNanoseconds / (iterations * 5.0);
        Console.WriteLine($"  [Bench] 500k disabled C# calls: {elapsed.TotalMilliseconds:F2}ms ({nsPerCall:F2} ns/call, {allocBytes} bytes alloc)");
        return Task.CompletedTask;
    }

    private static Task TestSinksAndTimesOnTheWriterThreadAsync()
    {
        Log.Shutdown();
        Log.ClearSinks();
        Log.Configure(c => c.MinimumLevel = StaticLogLevel.Trace);
        using var held = new ManualResetEventSlim();
        var records = new List<StaticLogRecord>();
        var threads = new HashSet<int>();
        int inCall = 0;
        Log.AddSink(r =>
        {
            held.Wait();
            threads.Add(Environment.CurrentManagedThreadId);
            records.Add(r);
            if (r.Message == "first") Log.Info("from the sink");
        });
        Log.AddSink(_ => throw new InvalidOperationException("A sink that throws costs nothing else."));

        // LogForge's thread stands still, and the times are still those of the calls.
        var expected = new List<(DateTimeOffset From, DateTimeOffset To)>();
        for (int i = 0; i < 3; i++)
        {
            var from = DateTimeOffset.UtcNow;
            Log.InfoTemplate(i == 0 ? "first" : "Rink {Rink}", ("Rink", i));
            expected.Add((from, DateTimeOffset.UtcNow));
            Thread.Sleep(20);
        }
        Assert(!Log.Flush(TimeSpan.FromMilliseconds(50)), "Flush must wait for the sink.");
        held.Set();
        Assert(Log.Flush(TimeSpan.FromSeconds(5)) && Log.Flush(TimeSpan.FromSeconds(5)), "Flush must end after the sink.");
        Assert(records.Count == 4 && records[2].Message == "Rink 2" && records[3].Message == "from the sink", "The sink must get every record in order.");
        Assert(records[2].Properties["MessageTemplate"] is "Rink {Rink}", "The template must be there.");
        for (int i = 0; i < 3; i++)
            Assert(records[i].TimestampUtc >= expected[i].From && records[i].TimestampUtc <= expected[i].To, "A record must have the time of its call.");
        Assert(threads.SetEquals([Log.GetWriterThreadInfo().ThreadId!.Value]), "Sinks must run on LogForge's thread.");

        Log.AddSink(_ => inCall = Environment.CurrentManagedThreadId, LogSinkThread.Caller);
        Log.Info("in the call");
        Assert(inCall == Environment.CurrentManagedThreadId, "A sink for the caller must have run when the call returns.");
        Log.ClearSinks();
        Assert(records.Count == 5, "Removing a sink first gives it what waits.");
        Log.Shutdown();
        return Task.CompletedTask;
    }

    private static Task TestQueueMemoryIsReusedAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), $"logforge-memory-{Guid.NewGuid():N}.ndjson");
        try
        {
            Log.ClearSinks();
            Log.Configure(c => { c.FilePath = path; c.MaxFileBytes = 1L << 30; });
            var huge = new string('h', 300_000);
            long Burst()
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                for (int i = 0; i < 5_000; i++) Log.Info("A burst", ("I", i), ("Ratio", 0.5), ("Name", "abc"));
                long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
                Log.Info(huge); // Larger than a slab
                Assert(Log.Flush(TimeSpan.FromSeconds(10)), "Flush failed.");
                return allocated;
            }
            for (int i = 0; i < 20; i++) Burst();
            // How many slabs a burst needs depends on the writer, so one of the later bursts may need one more.
            var later = Enumerable.Range(0, 10).Select(_ => Burst()).ToArray();
            Assert(later.Count(x => x == 0) >= 7, $"Later bursts must reuse the memory, but they allocated {string.Join(", ", later)} bytes.");
            Assert(Log.DroppedCount == 0, "Nothing may be lost.");
            Log.Shutdown();
            var lines = File.ReadAllLines(path);
            Assert(lines.Length == 30 * 5_001 && lines[^1].Contains(huge), $"Expected every record, got {lines.Length}.");
        }
        finally
        {
            Log.Shutdown();
            foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + "*"))
                File.Delete(f);
        }
        return Task.CompletedTask;
    }

    private static Task TestStaticLoggerAutoOffToggleAsync()
    {
        Log.ClearSinks();
        Log.Configure(c => { c.Enabled = true; c.MinimumLevel = StaticLogLevel.Trace; });
        Assert(!Log.IsAnyEnabled, "With 0 sinks and 0 dispatchers, IsAnyEnabled should auto-off.");

        var list = new List<StaticLogRecord>();
        void Sink(StaticLogRecord r) => list.Add(r);
        Log.AddSink(Sink);
        Assert(Log.IsAnyEnabled && Log.IsEnabled(StaticLogLevel.Debug), "Adding sink should auto-enable.");
        Log.Info("live-1");

        Log.SetEnabled(false);
        Assert(!Log.IsAnyEnabled, "SetEnabled(false) should turn off.");
        Log.Info("skipped");

        Log.SetEnabled(true);
        Log.SetMinimumLevel(StaticLogLevel.Warn);
        Log.Info("filtered-by-min-level");
        Log.Warn("live-2");

        Log.RemoveSink(Sink);
        Assert(!Log.IsAnyEnabled, "Removing last sink should auto-off.");
        Assert(list.Count == 2 && list[0].Message == "live-1" && list[1].Message == "live-2", "Live toggle mismatch.");
        return Task.CompletedTask;
    }

    private static async Task TestWebServerAndSseAsync()
    {
        var filterFile = Path.Combine(Path.GetTempPath(), $"logforge-web-filters-{Guid.NewGuid():N}.json");
        try
        {
            await using var forge = await LogForgeEmbedded.StartAsync(o =>
            {
                o.WebPort = 0;
                o.TcpPort = 0;
                o.UdpPort = 0;
                o.FilterStorePath = filterFile;
                o.EmitDemoData = true;
            });

            using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };
            var html = await http.GetStringAsync("/");
            Assert(html.Contains("LogForge"), "Root UI HTML missing.");

            var healthJson = await http.GetFromJsonAsync<JsonElement>("/api/health");
            Assert(healthJson.GetProperty("count").GetInt32() >= 6, "Demo events missing in health.");
            Assert(healthJson.GetProperty("engine").GetString() == ".NET 11", "Engine badge missing.");

            var metricsJson = await http.GetFromJsonAsync<JsonElement>("/api/metrics");
            Assert(metricsJson.GetProperty("histogram").GetArrayLength() == 24, "Histogram should have 24 buckets.");

            // Verify SharpUnits query over HTTP
            var unitResp = await http.GetFromJsonAsync<JsonElement>("/api/events?q=" + Uri.EscapeDataString("SupplyVoltage>3000mV"));
            Assert(unitResp.GetProperty("filteredCount").GetInt32() >= 1, "HTTP unit-aware query failed.");

            var otlpPayload = """
                {
                  "resourceLogs": [{
                    "resource": { "attributes": [
                      { "key": "service.name", "value": { "stringValue": "OtlpWorker" } },
                      { "key": "host.name", "value": { "stringValue": "OTLP-HOST" } }
                    ]},
                    "scopeLogs": [{
                      "scope": { "name": "OtlpScope" },
                      "logRecords": [{
                        "severityText": "ERROR",
                        "body": { "stringValue": "OTLP boom" },
                        "attributes": [{ "key": "run.id", "value": { "stringValue": "run-otlp-1" } }]
                      }]
                    }]
                  }]
                }
                """;
            var otlpRes = await http.PostAsync("/v1/logs", new StringContent(otlpPayload, Encoding.UTF8, "application/json"));
            otlpRes.EnsureSuccessStatusCode();

            var eventsResp = await http.GetFromJsonAsync<JsonElement>("/api/events?q=run:run-otlp-1");
            Assert(eventsResp.GetProperty("filteredCount").GetInt32() == 1, "OTLP event not searchable.");

            var demoShotEvent = forge.Store.GetSnapshot().First(e => e.Artifacts.Any(a => a.Kind == LogArtifact.KindScreenshot));
            var imgBytes = await http.GetByteArrayAsync($"/api/artifacts/file?seq={demoShotEvent.SequenceId}&index=0");
            Assert(imgBytes.Length > 8 && imgBytes[0] == 0x89 && imgBytes[1] == 0x50, "Artifact endpoint did not return valid PNG.");

            var badArt = await http.GetAsync($"/api/artifacts/file?seq={demoShotEvent.SequenceId}&index=99");
            Assert(badArt.StatusCode == HttpStatusCode.NotFound, "Out of bounds artifact index should return 404.");

            using var sseCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var stream = await http.GetStreamAsync($"/api/stream?afterSeq={forge.Store.LatestSequenceId}", sseCts.Token);
            using var reader = new StreamReader(stream);

            forge.Store.Append(new LogEvent { Message = "sse-live-ping", RunId = "run-sse" });
            string? foundLine = null;
            while (!sseCts.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(sseCts.Token);
                if (line is null) break;
                if (line.StartsWith("data:") && line.Contains("sse-live-ping"))
                {
                    foundLine = line;
                    break;
                }
            }
            Assert(foundLine is not null, "SSE did not push live event.");

            // What is there and what comes must join without a gap, even if it comes while the first is being read.
            long start = forge.Store.LatestSequenceId;
            for (int i = 0; i < 3; i++) forge.Store.Append(new LogEvent { Message = $"join-{i}" });
            using var joinCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var joined = forge.Store.Subscribe(afterSequenceId: start + 1, cancellationToken: joinCts.Token).GetAsyncEnumerator();
            for (int i = 1; i < 5; i++)
            {
                Assert(await joined.MoveNextAsync() && joined.Current.Message == $"join-{i}", $"Event {i} is missing from the subscription.");
                if (i < 3) forge.Store.Append(new LogEvent { Message = $"join-{i + 2}" });
            }
        }
        finally
        {
            if (File.Exists(filterFile)) File.Delete(filterFile);
        }
    }

    private static async Task TestWebServerCrudAndExportAsync()
    {
        var filterFile = Path.Combine(Path.GetTempPath(), $"logforge-crud-filters-{Guid.NewGuid():N}.json");
        try
        {
            await using var forge = await LogForgeEmbedded.StartAsync(o =>
            {
                o.WebPort = 0; o.TcpPort = null; o.UdpPort = null; o.FilterStorePath = filterFile;
            });
            using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };

            var postF = await http.PostAsJsonAsync("/api/filters", new SavedFilter { Name = "ApiSaved", SearchQuery = "Stage=Cap" });
            postF.EnsureSuccessStatusCode();
            var delF = await http.DeleteAsync("/api/filters/ApiSaved");
            delF.EnsureSuccessStatusCode();

            var ingestRes = await http.PostAsync("/api/ingest", new StringContent("{\"message\":\"via-http\",\"level\":\"Warn\"}\n", Encoding.UTF8, "application/x-ndjson"));
            ingestRes.EnsureSuccessStatusCode();

            var exported = await http.GetStringAsync("/api/export");
            Assert(exported.Contains("via-http"), "Export did not include ingested event.");

            var clrRes = await http.PostAsync("/api/clear", null);
            clrRes.EnsureSuccessStatusCode();
            Assert(forge.Store.Count == 0, "Clear endpoint failed.");
        }
        finally
        {
            if (File.Exists(filterFile)) File.Delete(filterFile);
        }
    }

    private static Task TestTuiRendererAsync()
    {
        var store = new LogEventStore();
        store.Append(new LogEvent { Message = "first-evt", Machine = "M1", RunId = "R1", Level = LogSeverity.Info });
        var filterFile = Path.Combine(Path.GetTempPath(), $"logforge-tui-filters-{Guid.NewGuid():N}.json");
        try
        {
            var filters = new SavedFilterStore(filterFile);
            var state = new TuiState { IsPaused = true, PausedAtSequenceId = 1 };
            store.Append(new LogEvent { Message = "second-evt", Machine = "M1", RunId = "R1", Level = LogSeverity.Error });
            store.Append(new LogEvent { Message = "third-evt", Machine = "M1", RunId = "R1", Level = LogSeverity.Warn });

            var frame = TuiRenderer.RenderFrame(store, filters, state, 120, 24, "LogForge TUI", useAnsiColors: false);
            Assert(frame.Lines.Length == 24, $"Expected 24 lines, got {frame.Lines.Length}");
            Assert(frame.Lines[0].Contains("PAUSED (+2 buffered)"), $"Expected buffered indicator in header, got: {frame.Lines[0]}");
            Assert(frame.VisibleEvents.Count == 1 && frame.VisibleEvents[0].Message == "first-evt",
                "Paused TUI should freeze visible events at PausedAtSequenceId.");
        }
        finally
        {
            if (File.Exists(filterFile)) File.Delete(filterFile);
        }
        return Task.CompletedTask;
    }

    private static Task TestTuiRendererModesAsync()
    {
        var store = new LogEventStore();
        DemoDataGenerator.EmitDemoBurst(store);
        var filterFile = Path.Combine(Path.GetTempPath(), $"logforge-tui-modes-{Guid.NewGuid():N}.json");
        try
        {
            var filters = new SavedFilterStore(filterFile);
            var state = new TuiState { InputMode = TuiInputMode.SavedFilters, ShowSidebar = true, ShowDetails = true };
            var f1 = TuiRenderer.RenderFrame(store, filters, state, 80, 20, "TUI", false);
            Assert(f1.Lines.Length == 20 && f1.Lines.Any(l => l.Contains("SAVED FILTERS")), "SavedFilters modal missing.");

            state.InputMode = TuiInputMode.Search;
            state.InputBuffer = "ClipNumber=42";
            var f2 = TuiRenderer.RenderFrame(store, filters, state, 160, 40, "TUI", true);
            Assert(f2.Lines.Length == 40 && f2.Lines[1].Contains("ClipNumber=42"), "Search prompt missing.");
        }
        finally
        {
            if (File.Exists(filterFile)) File.Delete(filterFile);
        }
        return Task.CompletedTask;
    }

    private static Task TestDemoDataGeneratorFilesAsync()
    {
        var store = new LogEventStore();
        var dir = Path.Combine(Path.GetTempPath(), $"logforge-demo-test-{Guid.NewGuid():N}");
        try
        {
            var events = DemoDataGenerator.EmitDemoBurst(store, dir);
            Assert(events.Count >= 6, "Demo burst count too low.");
            var shot = events.SelectMany(e => e.Artifacts).First(a => a.Kind == LogArtifact.KindScreenshot);
            var trace = events.SelectMany(e => e.Artifacts).First(a => a.Kind == LogArtifact.KindPlaywrightTrace);
            Assert(File.Exists(shot.Path) && File.ReadAllBytes(shot.Path)[..4].SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47 }),
                "Demo PNG invalid.");
            Assert(File.Exists(trace.Path) && File.ReadAllBytes(trace.Path)[..2].SequenceEqual(new byte[] { 0x50, 0x4B }),
                "Demo ZIP invalid.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        return Task.CompletedTask;
    }

    private static async Task TestArtifactPolicyAsync()
    {
        var allowedDir = Path.Combine(Path.GetTempPath(), $"lf-art-allowed-{Guid.NewGuid():N}");
        var outsideDir = Path.Combine(Path.GetTempPath(), $"lf-art-outside-{Guid.NewGuid():N}");
        Directory.CreateDirectory(allowedDir);
        Directory.CreateDirectory(outsideDir);
        try
        {
            var goodPng = Path.Combine(allowedDir, "ok.png");
            var badExt = Path.Combine(allowedDir, "evil.exe");
            var outsidePng = Path.Combine(outsideDir, "secret.png");
            DemoDataGenerator.CreateValidPng(goodPng, 8, 8, 10, 20, 30);
            DemoDataGenerator.CreateValidPng(outsidePng, 8, 8, 10, 20, 30);
            File.WriteAllText(badExt, "MZ");

            var policy = new ArtifactPolicy { RequireAllowedRoots = true };
            policy.AllowedRoots.Add(allowedDir);

            Assert(policy.ValidateLocalFile(goodPng, out _, out _) == ArtifactValidationStatus.Ok, "Valid root PNG should pass.");
            Assert(policy.ValidateLocalFile(badExt, out _, out _) == ArtifactValidationStatus.ExtensionBlocked, ".exe should be blocked.");
            Assert(policy.ValidateLocalFile(outsidePng, out _, out _) == ArtifactValidationStatus.OutsideAllowedRoots, "Outside root should be blocked.");

            await using var forge = await LogForgeEmbedded.StartAsync(o =>
            {
                o.WebPort = 0;
                o.TcpPort = null;
                o.UdpPort = null;
                o.AttachStaticLogger = false;
                o.WebOptions.ArtifactPolicy = policy;
            }).ConfigureAwait(false);

            var eGood = forge.Store.Append(new LogEvent { Message = "good", Artifacts = [new LogArtifact("screenshot", goodPng)] });
            var eOut = forge.Store.Append(new LogEvent { Message = "out", Artifacts = [new LogArtifact("screenshot", outsidePng)] });

            using var http = new HttpClient();
            var rGood = await http.GetAsync($"{forge.WebUrl}/api/artifacts/file?seq={eGood.SequenceId}&index=0").ConfigureAwait(false);
            var rOut = await http.GetAsync($"{forge.WebUrl}/api/artifacts/file?seq={eOut.SequenceId}&index=0").ConfigureAwait(false);
            Assert(rGood.StatusCode == HttpStatusCode.OK, "Allowed artifact should return 200.");
            Assert(rOut.StatusCode == HttpStatusCode.Forbidden, "Outside-root artifact should return 403.");
        }
        finally
        {
            if (Directory.Exists(allowedDir)) Directory.Delete(allowedDir, true);
            if (Directory.Exists(outsideDir)) Directory.Delete(outsideDir, true);
        }
    }

    private static Task TestDiskWalStoreAsync()
    {
        var walDir = Path.Combine(Path.GetTempPath(), $"lf-wal-{Guid.NewGuid():N}");
        try
        {
            var opts = new DiskWalOptions { DataDir = walDir, MaxSegmentBytes = 1024, MaxSegments = 3 };
            using (var store = new LogEventStore(capacity: 100, opts))
            {
                for (int i = 0; i < 40; i++)
                    store.Append(new LogEvent { Message = $"wal-msg-{i:D2}-payload-padding-for-rotation" });
                store.Wal?.Flush();
                Assert(store.WalBytesWritten > 1024, "WAL bytes written should reflect rotated batches.");
            }

            var segs = Directory.GetFiles(walDir, "logforge-wal-*.ndjson");
            Assert(segs.Length >= 1 && segs.Length <= 4, $"WAL retention should prune segments cleanly, got {segs.Length}.");
            File.AppendAllText(segs[^1], "{corrupt_truncated_json\n");

            using (var reloaded = new LogEventStore(capacity: 100, opts))
            {
                Assert(reloaded.Count > 0, "Reloaded store should recover events from WAL.");
                Assert(reloaded.WalCorruptLinesSkipped == 1, $"Expected 1 corrupt WAL line skipped, got {reloaded.WalCorruptLinesSkipped}");
                var next = reloaded.Append(new LogEvent { Message = "after-reload" });
                Assert(next.SequenceId > 40, $"Expected SequenceId > 40 after WAL replay, got {next.SequenceId}");
            }
        }
        finally
        {
            if (Directory.Exists(walDir)) Directory.Delete(walDir, true);
        }
        return Task.CompletedTask;
    }

    private static async Task TestTcpBoundsAndLimitAsync()
    {
        using var store = new LogEventStore(100);
        await using var tcp = new TcpNdjsonListener(store, 0, IPAddress.Loopback, maxLineBytes: 512, maxConcurrentConnections: 1);
        tcp.Start();

        using var c1 = new TcpClient();
        await c1.ConnectAsync(IPAddress.Loopback, tcp.BoundPort).ConfigureAwait(false);
        await using var s1 = c1.GetStream();

        string huge = new string('X', 2000) + "\n";
        string ok = "{\"message\":\"after-oversized\",\"level\":\"Info\"}\n";
        await s1.WriteAsync(Encoding.UTF8.GetBytes(huge + ok)).ConfigureAwait(false);
        await s1.FlushAsync().ConfigureAwait(false);

        for (int i = 0; i < 40 && store.Count == 0; i++)
            await Task.Delay(25).ConfigureAwait(false);

        Assert(store.DroppedOversizedCount == 1, $"Expected 1 oversized drop, got {store.DroppedOversizedCount}");
        Assert(store.Count == 1 && store.GetSnapshot()[0].Message == "after-oversized", "Valid line after oversized should ingest.");

        // 2nd simultaneous connection should be rejected by MaxConcurrentConnections=1
        using var c2 = new TcpClient();
        try { await c2.ConnectAsync(IPAddress.Loopback, tcp.BoundPort).ConfigureAwait(false); } catch { }
        for (int i = 0; i < 20 && store.DroppedConnectionCount == 0; i++)
            await Task.Delay(20).ConfigureAwait(false);
        Assert(store.DroppedConnectionCount >= 1, "Expected DroppedConnectionCount >= 1.");
    }

    private static async Task TestWebAuthCorsAndRemoteGuardAsync()
    {
        using var store = new LogEventStore(50);
        var filters = new SavedFilterStore(Path.Combine(Path.GetTempPath(), $"lf-auth-f-{Guid.NewGuid():N}.json"));
        await using var remoteDenied = new LogForgeWebServer(store, filters);
        bool threw = false;
        try
        {
            await remoteDenied.StartAsync(0, IPAddress.Any, new LogForgeWebOptions()).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            threw = true;
        }
        Assert(threw, "Non-loopback bind without ApiToken must throw.");

        var opts = new LogForgeWebOptions { ApiToken = "super-secret-rc1-token" };
        opts.CorsAllowedOrigins.Add("https://app.logforge.local");

        await using var web = new LogForgeWebServer(store, filters);
        await web.StartAsync(0, IPAddress.Loopback, opts).ConfigureAwait(false);

        using var http = new HttpClient();
        var unauth = await http.GetAsync($"{web.Url}/api/health").ConfigureAwait(false);
        Assert(unauth.StatusCode == HttpStatusCode.Unauthorized, "Missing token should return 401.");

        var req = new HttpRequestMessage(HttpMethod.Get, $"{web.Url}/api/health");
        req.Headers.Add("Authorization", "Bearer super-secret-rc1-token");
        req.Headers.Add("Origin", "https://app.logforge.local");
        var authed = await http.SendAsync(req).ConfigureAwait(false);
        Assert(authed.StatusCode == HttpStatusCode.OK, "Valid Bearer token should return 200.");
        Assert(authed.Headers.TryGetValues("Access-Control-Allow-Origin", out var corsVals) &&
               corsVals.Contains("https://app.logforge.local"), "CORS header missing.");

        var preflight = new HttpRequestMessage(HttpMethod.Options, $"{web.Url}/api/ingest");
        preflight.Headers.Add("Origin", "https://app.logforge.local");
        var preRes = await http.SendAsync(preflight).ConfigureAwait(false);
        Assert(preRes.StatusCode == HttpStatusCode.NoContent, "CORS OPTIONS preflight should return 204.");
    }

    private static async Task TestWebTlsAndPrometheusAsync()
    {
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = 0;
            o.TcpPort = null;
            o.UdpPort = null;
            o.AttachStaticLogger = false;
            o.WebOptions.TlsCertificate = cert;
        }).ConfigureAwait(false);

        forge.Store.Append(new LogEvent { Message = "tls-event", Level = LogSeverity.Warn });
        Assert(forge.WebUrl!.StartsWith("https://", StringComparison.Ordinal), $"Expected https URL, got {forge.WebUrl}");

        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, presented, _, _) =>
                presented is not null && presented.Thumbprint == cert.Thumbprint
        };
        using var http = new HttpClient(handler);
        var metrics = await http.GetStringAsync($"{forge.WebUrl}/metrics").ConfigureAwait(false);
        Assert(metrics.Contains("logforge_events_ingested_total 1"), $"Unexpected /metrics output:\n{metrics}");
        Assert(metrics.Contains("logforge_events_by_severity{severity=\"Warn\"} 1"), "Severity gauge missing in /metrics.");
    }

    private static async Task TestOtlpProtobufAndGrpcAsync()
    {
        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = 0;
            o.TcpPort = null;
            o.UdpPort = null;
            o.AttachStaticLogger = false;
            o.WebOptions.OtlpGrpcPort = 0;
        }).ConfigureAwait(false);

        byte[] proto = BuildSampleOtlpProtobuf("ProtoSvc", "protobuf-log-msg");

        using var http = new HttpClient();
        var content = new ByteArrayContent(proto);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-protobuf");
        var httpRes = await http.PostAsync($"{forge.WebUrl}/v1/logs", content).ConfigureAwait(false);
        Assert(httpRes.IsSuccessStatusCode, "OTLP Protobuf HTTP POST failed.");

        // Real HTTP/2 gRPC Export against bound OtlpGrpcPort
        Assert(forge.OtlpGrpcPort is > 0, "Expected OtlpGrpcPort > 0.");
        byte[] grpcFrame = new byte[5 + proto.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(grpcFrame.AsSpan(1, 4), (uint)proto.Length);
        proto.CopyTo(grpcFrame.AsSpan(5));

        using var h2Client = new HttpClient(new SocketsHttpHandler { EnableMultipleHttp2Connections = true })
        {
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        var grpcContent = new ByteArrayContent(grpcFrame);
        grpcContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/grpc");
        var grpcRes = await h2Client.PostAsync($"http://127.0.0.1:{forge.OtlpGrpcPort}/opentelemetry.proto.collector.logs.v1.LogsService/Export", grpcContent).ConfigureAwait(false);
        Assert(grpcRes.IsSuccessStatusCode, $"OTLP gRPC HTTP/2 failed: {grpcRes.StatusCode}");

        var snap = forge.Store.GetSnapshot();
        Assert(snap.Count == 2 && snap[0].Message == "protobuf-log-msg" && snap[0].Application == "ProtoSvc",
            "OTLP Protobuf HTTP & gRPC events not parsed accurately.");
    }

    private static byte[] BuildSampleOtlpProtobuf(string serviceName, string bodyMsg)
    {
        static byte[] TagLen(int field, byte[] inner)
        {
            var outList = new List<byte>();
            WriteVarint(outList, (ulong)((field << 3) | 2));
            WriteVarint(outList, (ulong)inner.Length);
            outList.AddRange(inner);
            return outList.ToArray();
        }
        static void WriteVarint(List<byte> dst, ulong v)
        {
            while (v >= 0x80)
            {
                dst.Add((byte)((v & 0x7F) | 0x80));
                v >>= 7;
            }
            dst.Add((byte)v);
        }
        static byte[] KvStr(string k, string v)
        {
            var any = TagLen(1, Encoding.UTF8.GetBytes(v));
            var kv = new List<byte>();
            kv.AddRange(TagLen(1, Encoding.UTF8.GetBytes(k)));
            kv.AddRange(TagLen(2, any));
            return kv.ToArray();
        }

        var logRec = new List<byte>();
        WriteVarint(logRec, (2 << 3) | 0); WriteVarint(logRec, 17); // severity_number = Error
        logRec.AddRange(TagLen(5, TagLen(1, Encoding.UTF8.GetBytes(bodyMsg)))); // body
        var scope = TagLen(1, Encoding.UTF8.GetBytes("ProtoLogger"));
        var scopeLogs = new List<byte>();
        scopeLogs.AddRange(TagLen(1, scope));
        scopeLogs.AddRange(TagLen(2, logRec.ToArray()));
        var resource = TagLen(1, KvStr("service.name", serviceName));
        var rl = new List<byte>();
        rl.AddRange(TagLen(1, resource));
        rl.AddRange(TagLen(2, scopeLogs.ToArray()));
        return TagLen(1, rl.ToArray());
    }

    private static async Task TestStaticLoggerFlagshipFeaturesAsync()
    {
        var list = new List<StaticLogRecord>();
        Log.ClearSinks();
        Log.Configure(c =>
        {
            c.Application = "CsFlagship";
            c.MinimumLevel = StaticLogLevel.Trace;
            c.FilterSpec = "info,VerboseMod=debug,NoisyMod=off";
            c.RedactEnabled = true;
            c.SamplingInitial = 2;
            c.SamplingThereafter = 3;
            c.IncludeCaller = true;
        });

        int sid = Log.AddFilteredSink(r => list.Add(r), StaticLogLevel.Debug, r => !r.Message.Contains("drop-filter"));
        Log.AddPatcher(r =>
        {
            var p = new Dictionary<string, object?>(r.Properties, StringComparer.OrdinalIgnoreCase) { ["Patched"] = "ok" };
            return r with { Properties = new ReadOnlyDictionary<string, object?>(p) };
        });

        var bound = Log.Bind(("Rink", 3)).Bind(("ClipNumber", 505));
        bound.Trace("ignored-by-sink-min-level");
        bound.Info("drop-filter-msg");
        bound.Success("Ready!", ("api_key", "secret_val"));

        int caughtVal = Log.Catch(() => int.Parse("not-an-int"), fallback: -99, context: "ParseFailed");
        Assert(caughtVal == -99, "Catch fallback mismatch.");
        int asyncCaught = await Log.CatchAsync<int>(async () => { await Task.Yield(); throw new InvalidOperationException("async-ex"); }, fallback: -7).ConfigureAwait(false);
        Assert(asyncCaught == -7, "CatchAsync fallback mismatch.");

        // Caller helper
        Log.WithCaller().Warn("with-caller-warn");

        // Hot-reload EnvFilter + Disable/Enable
        Log.SetFilterSpec("warn,VerboseMod=debug,NoisyMod=off");
        Log.LogEvent(StaticLogLevel.Info, "default-warn-blocks", logger: "OtherMod");
        Log.LogEvent(StaticLogLevel.Fatal, "noisy-off-blocks", logger: "NoisyMod.Worker");
        Log.LogEvent(StaticLogLevel.Debug, "verbose-allowed", logger: "VerboseMod.Sub");
        Log.Disable("DynMod");
        Log.LogEvent(StaticLogLevel.Fatal, "dyn-disabled", logger: "DynMod.Task");
        Log.Enable("DynMod");
        Log.LogEvent(StaticLogLevel.Warn, "dyn-enabled", logger: "DynMod.Task");

        // Sampling test: 8 identical messages -> 1, 2, 5, 8 = 4 emitted
        for (int i = 0; i < 8; i++)
            Log.Warn("cs-burst");

        // EveryN & FirstN
        for (int i = 0; i < 10; i++)
        {
            Log.EveryN("cs-every", 4, StaticLogLevel.Warn, $"ev-{i}");
            Log.FirstN("cs-first", 2, StaticLogLevel.Warn, $"fr-{i}");
        }

        Assert(Log.Flush(), "The sink must have run.");
        Assert(list.Any(r => r.Properties.TryGetValue("LogSubLevel", out var s) && s?.ToString() == "Success" &&
                             r.Properties["Rink"]?.ToString() == "3" &&
                             r.Properties["api_key"]?.ToString() == "[REDACTED]" &&
                             r.Properties["Patched"]?.ToString() == "ok"), "Bound/Success/Redaction/Patcher failed.");
        Assert(list.Any(r => r.Message == "ParseFailed" && r.Level == StaticLogLevel.Error), "Catch failed.");
        Assert(list.Any(r => r.Message == "verbose-allowed") && !list.Any(r => r.Message == "noisy-off-blocks") && !list.Any(r => r.Message == "dyn-disabled") && list.Any(r => r.Message == "dyn-enabled"), "EnvFilter/Disable/Enable failed.");
        Assert(list.Count(r => r.Message == "cs-burst") == 4, $"Expected 4 sampled messages, got {list.Count(r => r.Message == "cs-burst")}");
        Assert(list.Count(r => r.Message.StartsWith("ev-")) == 3, "EveryN count mismatch.");
        Assert(list.Count(r => r.Message.StartsWith("fr-")) == 2, "FirstN count mismatch.");
        Assert(list.Any(r => r.Message == "with-caller-warn" && r.Properties.ContainsKey("CallerFunc")), "Caller metadata missing.");

        // Backtrace ring-buffer auto-dump on error
        list.Clear();
        Log.Configure(c => { c.Application = "CsBt"; c.MinimumLevel = StaticLogLevel.Warn; });
        Log.EnableBacktrace(capacity: 3, maxLevel: StaticLogLevel.Debug, autoDumpOnError: true);
        for (int i = 0; i < 5; i++) Log.Debug($"bt-{i}");
        Assert(Log.Flush(), "The sink must have run.");
        Assert(list.Count == 0, "Backtrace messages should buffer silently until Error.");
        Log.Error("bt-trigger");
        Assert(Log.Flush(), "The sink must have run.");
        Assert(list.Count == 4 && list[0].Message == "bt-trigger" && list[1].Message == "bt-2" && list[3].Message == "bt-4",
            "Backtrace auto-dump failed.");

        // Directed mutation boundaries: module hierarchy ("auth" must not block "author"), sampling_initial cap=2 with thereafter=0, patcher redaction, NaN/Inf JSON safety
        list.Clear();
        Log.ClearPatchers();
        Log.DisableBacktrace();
        Log.AddPatcher(r =>
        {
            var p = new Dictionary<string, object?>(r.Properties, StringComparer.OrdinalIgnoreCase) { ["token"] = "CANARY_PATCH_CS" };
            return r with { Properties = new ReadOnlyDictionary<string, object?>(p) };
        });
        Log.Configure(c =>
        {
            c.Application = "CsEdge";
            c.FilterSpec = "auth=off,info";
            c.SamplingInitial = 2;
            c.SamplingThereafter = 0;
            c.RedactEnabled = true;
        });
        Log.LogEvent(StaticLogLevel.Error, "auth-blocked", logger: "auth");
        Log.LogEvent(StaticLogLevel.Error, "auth-login-blocked", logger: "auth.login");
        Log.LogEvent(StaticLogLevel.Info, "author-allowed", logger: "author");
        Assert(Log.Flush(), "The sink must have run.");
        Assert(list.Count == 1 && list[0].Message == "author-allowed", $"Module prefix bleed detected: count={list.Count}");
        Assert(list[0].Properties["token"]?.ToString() == "[REDACTED]", "Patcher-injected secret not redacted.");

        list.Clear();
        for (int i = 0; i < 6; i++)
            Log.Info("cs-cap2", ("NanVal", double.NaN), ("InfVal", double.PositiveInfinity));
        Assert(Log.Flush(), "The sink must have run.");
        Assert(list.Count == 2, $"Expected exact sampling_initial=2 cap, got {list.Count}");
        var strictJson = Utf8FastJsonWriter.SerializeToNdjsonLine(list[0] with { ElapsedMs = double.NaN });
        using (var doc = JsonDocument.Parse(strictJson))
        {
            Assert(doc.RootElement.GetProperty("elapsedMs").ValueKind == JsonValueKind.Null, "NaN elapsedMs must serialize as null.");
        }
        Log.ClearPatchers();

        Assert(Log.RemoveSink(sid), "RemoveSink(id) failed.");
        Log.ClearSinks();
        Log.Shutdown();
    }

    private static Task TestStaticLoggerFileRetentionGzipAsync()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lf-cs-gz-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "app.ndjson");
            Log.ClearSinks();
            Log.Configure(c =>
            {
                c.FilePath = path;
                c.MaxFileBytes = 180;
                c.FileRetentionCount = 2;
                c.CompressRotatedFiles = true;
            });
            for (int i = 0; i < 10; i++)
            {
                Log.Info($"cs-gz-line-{i}-" + new string('A', 90));
                Thread.Sleep(5);
            }
            Log.Flush(TimeSpan.FromSeconds(5));
            Log.Shutdown();

            var gzFiles = Directory.GetFiles(dir, "*.gz");
            Assert(gzFiles.Length >= 1 && gzFiles.Length <= 2, $"Expected 1..2 retained .gz files, got {gzFiles.Length}.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        return Task.CompletedTask;
    }

    private static Task TestV2RedactionPipelineAsync()
    {
        var baseEvt = new LogEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = LogSeverity.Info,
            Logger = "SecurityTest",
            Machine = "M1",
            Message = "Secret token ghp_1234567890abcdefghij123456 jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345 aws AKIA1234567890ABCDEF",
            Properties = new Dictionary<string, object?>
            {
                ["password"] = "hunter2",
                ["api_key"] = "key-xyz-9999",
                ["safe"] = "visible"
            }
        };

        var erase = new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.Erase });
        var e1 = erase.Apply(baseEvt);
        Assert(e1.Properties["password"]?.ToString() == "[REDACTED]", "Erase mode failed on password.");
        Assert(e1.Properties["safe"]?.ToString() == "visible", "Erase mode should preserve non-sensitive property.");
        Assert(!e1.Message.Contains("ghp_1234567890") && !e1.Message.Contains("eyJhbGci") && !e1.Message.Contains("AKIA1234567890"),
            $"Secret scanner missed token in message: {e1.Message}");

        var mask = new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.Mask });
        var e2 = mask.Apply(baseEvt);
        var maskedApi = e2.Properties["api_key"]?.ToString() ?? "";
        Assert(maskedApi.Contains("***") && maskedApi.EndsWith("9999", StringComparison.Ordinal), $"Mask failed: {maskedApi}");

        var hmac = new RedactionPipeline(new RedactionOptions { Enabled = true, Mode = RedactionMode.HmacHash, HmacKey = "cs-hmac-key" });
        var e3a = hmac.Apply(baseEvt);
        var e3b = hmac.Apply(baseEvt);
        var h1 = e3a.Properties["password"]?.ToString() ?? "";
        var h2 = e3b.Properties["password"]?.ToString() ?? "";
        Assert(h1.StartsWith("hmac:", StringComparison.Ordinal) && h1 == h2, $"HmacHash deterministic check failed: {h1}");
        return Task.CompletedTask;
    }

    private static async Task TestV2UniversalIngestionAsync()
    {
        var clef = """{"@t":"2026-01-01T00:00:00Z","@mt":"Order {Id} failed","@l":"Error","@tr":"abc123","@sp":"def456","Id":42}""";
        Assert(LogEventSerializer.TryParsePayload(clef, out var clefEvts) && clefEvts.Count == 1, "CLEF parse failed.");
        Assert(clefEvts[0].Level == LogSeverity.Error && clefEvts[0].Message == "Order 42 failed", "CLEF template render failed.");
        Assert(clefEvts[0].Properties["TraceId"]?.ToString() == "abc123" && clefEvts[0].Properties["SpanId"]?.ToString() == "def456",
            "CLEF @tr/@sp mapping failed.");

        var logfmt = """ts=2026-01-01T00:00:00Z level=warn logger=DiskMon msg="disk slow" latency_ms=150""";
        Assert(LogEventSerializer.TryParsePayload(logfmt, out var lfEvts) && lfEvts.Count == 1, "logfmt parse failed.");
        Assert(lfEvts[0].Level == LogSeverity.Warn && lfEvts[0].Message == "disk slow" && lfEvts[0].Logger == "DiskMon",
            "logfmt field mapping failed.");

        var rfc5424 = "<131>1 2026-01-01T00:00:00Z dbhost pg 123 - - Connection pool exhausted";
        Assert(LogEventSerializer.TryParsePayload(rfc5424, out var s5424) && s5424.Count == 1, "RFC 5424 syslog parse failed.");
        Assert(s5424[0].Level == LogSeverity.Error && s5424[0].Machine == "dbhost" && s5424[0].Logger == "pg",
            "RFC 5424 field mapping failed.");

        var rfc3164 = "<36>Jan  1 00:00:00 edgebox sshd[99]: Failed password";
        Assert(LogEventSerializer.TryParsePayload(rfc3164, out var s3164) && s3164.Count == 1, "RFC 3164 syslog parse failed.");
        Assert(s3164[0].Machine == "edgebox" && s3164[0].Message.Contains("Failed password"), "RFC 3164 mapping failed.");

        // Gzip tailer test
        var dir = Path.Combine(Path.GetTempPath(), $"lf-gz-tail-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var gzPath = Path.Combine(dir, "app.ndjson.gz");
            await using (var fs = File.Create(gzPath))
            await using (var gz = new GZipStream(fs, CompressionLevel.Fastest))
            await using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
            {
                await sw.WriteLineAsync("""{"timestampUtc":"2026-01-01T00:00:01Z","level":"Info","logger":"Gz","message":"gz-line-1"}""");
                await sw.WriteLineAsync("""{"timestampUtc":"2026-01-01T00:00:02Z","level":"Error","logger":"Gz","message":"gz-line-2"}""");
            }

            var store = new LogEventStore(100);
            await using var tailer = new NdjsonFileTailer(store, gzPath, TimeSpan.FromMilliseconds(30));
            tailer.Start();
            var swWait = Stopwatch.StartNew();
            while (store.Count < 2 && swWait.ElapsedMilliseconds < 2500)
                await Task.Delay(30);
            Assert(store.Count == 2 && store.GetSnapshot().Any(e => e.Message == "gz-line-2"), "NdjsonFileTailer .gz ingestion failed.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private static Task TestV2DiskWalIndexedTailSampleAsync()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lf-wal-v2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using var wal = new DiskWalStore(new DiskWalOptions
            {
                DataDir = dir,
                MaxSegmentBytes = 1024,
                MaxSegments = 16,
                CompressRotatedSegments = true,
                EnableSegmentIndex = true,
                TailSamplingEnabled = false,
                TailHealthySampleRate = 5
            });

            var baseTs = DateTimeOffset.UtcNow;
            var batch = new List<LogEvent>();
            for (int i = 0; i < 36; i++)
            {
                bool isErr = i == 17;
                batch.Add(new LogEvent
                {
                    SequenceId = i + 1,
                    TimestampUtc = baseTs.AddMilliseconds(i * 10),
                    Level = isErr ? LogSeverity.Error : LogSeverity.Debug,
                    Logger = "WalWorker",
                    RunId = isErr ? "run-err" : "run-healthy",
                    Message = isErr
                        ? "cs_wal_needle_crash happened"
                        : $"healthy debug wal padding payload {i:000} " + new string('P', 60)
                });
            }
            wal.AppendBatch(batch);

            Assert(wal.GetSegmentIndexes().Count >= 1, "Expected WAL segment indexes.");
            Assert(Directory.GetFiles(dir, "*.idx.json").Length >= 1, "Expected .idx.json sidecar files.");
            Assert(Directory.GetFiles(dir, "*.ndjson.gz").Length >= 1, "Expected compressed .ndjson.gz rotated segment.");

            var hits = wal.QueryIndexed(new LogFilter { SearchQuery = "cs_wal_needle_crash" }, 50);
            Assert(hits.Count == 1 && hits[0].Level == LogSeverity.Error, $"QueryIndexed expected 1 hit, got {hits.Count}.");

            int beforeCount = wal.ReplayAll().Count;
            int removed = wal.CompactWithTailSampling();
            var after = wal.ReplayAll();
            Assert(removed > 0 && after.Count < beforeCount, "CompactWithTailSampling should reduce healthy Debug volume.");
            Assert(after.Any(e => e.Level == LogSeverity.Error && e.Message.Contains("cs_wal_needle_crash")),
                "Error event must survive tail-sampling compaction.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        return Task.CompletedTask;
    }

    private static Task TestV2AnalyticsSuiteAsync()
    {
        var baseTs = DateTimeOffset.Parse("2026-01-01T00:00:00Z");
        var events = new List<LogEvent>();
        for (int i = 0; i < 8; i++)
        {
            events.Add(new LogEvent
            {
                SequenceId = i + 1,
                TimestampUtc = baseTs.AddMilliseconds(i * 100),
                Level = LogSeverity.Info,
                Machine = "WIN-01",
                Logger = "Pipeline",
                RunId = "run-a",
                Stage = i < 4 ? "Fetch" : "Encode",
                ElapsedMs = i == 7 ? 50.0 : 20.0,
                Message = $"User {100 + i} processed",
                Properties = new Dictionary<string, object?>
                {
                    ["Codec"] = "h264",
                    ["Distance"] = new Dictionary<string, object?> { ["kind"] = "Length", ["siValue"] = 100.0 + i, ["displayUnit"] = "m" }
                }
            });
        }
        for (int i = 0; i < 6; i++)
        {
            bool isErr = i >= 2;
            events.Add(new LogEvent
            {
                SequenceId = 20 + i,
                TimestampUtc = baseTs.AddSeconds(5).AddMilliseconds(i * 200),
                Level = isErr ? LogSeverity.Error : LogSeverity.Info,
                Machine = "WIN-02",
                Logger = "Pipeline",
                RunId = "run-b",
                Stage = "Encode",
                ElapsedMs = isErr ? 250.0 : 40.0,
                Message = $"User {200 + i} failed on gpu",
                Properties = new Dictionary<string, object?>
                {
                    ["Codec"] = "av1",
                    ["Distance"] = new Dictionary<string, object?> { ["kind"] = "Length", ["siValue"] = 500.0 + i, ["displayUnit"] = "m" }
                }
            });
        }

        // BubbleUp
        var bu = BubbleUpAnalyzer.Analyze(events, null);
        Assert(bu.SelectionCount == 4 && bu.BaselineCount >= 8, "BubbleUp counts mismatch.");
        Assert(bu.Dimensions.Any(d => d.Field.Equals("Codec", StringComparison.OrdinalIgnoreCase)), "BubbleUp missed Codec divergence.");

        // Waterfall & DiffRuns
        var wf = WaterfallAnalyzer.BuildWaterfall(events, "run-a");
        Assert(wf.RunId == "run-a" && wf.Bars.Count > 0, "Waterfall bars missing.");
        var diff = WaterfallAnalyzer.DiffRuns(events, "run-a", "run-b");
        Assert(diff.Stages.Any(s => s.Stage == "Encode" && s.Status == "NewError"), "DiffRuns did not flag Encode regression.");

        // PipeQueryEngine
        var stats = PipeQueryEngine.Execute(events, "level>=Info | stats count(), avg(Distance) as avgDist by Logger | sort count desc | limit 5");
        Assert(stats.ChartHint == "bar" && stats.Rows.Count == 1 && Convert.ToInt32(stats.Rows[0]["count"]) == 14, "Pipe stats failed.");
        Assert(Convert.ToDouble(stats.Rows[0]["avgDist"]) > 150.0, "Pipe SharpUnits siValue avg failed.");

        var timeSeries = PipeQueryEngine.Execute(events, "| stats count() by time(1s) | where count>=1");
        Assert(timeSeries.ChartHint == "line" && timeSeries.TimeBucketMs == 1000 && timeSeries.Rows.Count >= 2, "Pipe time() bucket query failed.");

        var top = PipeQueryEngine.Execute(events, "| top 2 Machine");
        Assert(top.Rows.Count == 2, "Pipe top query failed.");

        // DrainPatternMiner
        var pats = DrainPatternMiner.Mine(events, 20);
        Assert(pats.Count > 0 && pats.Any(p => p.Template.Contains("<*>")) && pats.Any(p => p.IsNew), "Drain pattern mining failed.");
        return Task.CompletedTask;
    }

    private static async Task TestV2AlertsAnnotationsAndBundleAsync()
    {
        // Minimal TCP webhook listener to verify non-blocking HTTP POST webhook without HttpListener ACL issues
        using var webhookListener = new TcpListener(IPAddress.Loopback, 0);
        webhookListener.Start();
        int whPort = ((IPEndPoint)webhookListener.LocalEndpoint).Port;
        string? receivedWebhook = null;
        var whDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = Task.Run(async () =>
        {
            try
            {
                using var client = await webhookListener.AcceptTcpClientAsync().ConfigureAwait(false);
                using var stream = client.GetStream();
                using var sr = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
                int contentLen = 0;
                while (true)
                {
                    var line = await sr.ReadLineAsync().ConfigureAwait(false);
                    if (string.IsNullOrEmpty(line)) break;
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        int.TryParse(line["Content-Length:".Length..].Trim(), out contentLen);
                }
                if (contentLen > 0)
                {
                    var buf = new char[contentLen];
                    int read = 0;
                    while (read < contentLen)
                        read += await sr.ReadAsync(buf.AsMemory(read, contentLen - read)).ConfigureAwait(false);
                    receivedWebhook = new string(buf);
                }
                var resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"u8.ToArray();
                await stream.WriteAsync(resp).ConfigureAwait(false);
            }
            catch { }
            finally { whDone.TrySetResult(); }
        });

        var alerts = new AlertEngine();
        alerts.UpsertRule(new AlertRule
        {
            Id = "err-rule",
            Name = "ErrorSpike",
            Query = "level>=error",
            ThresholdCount = 1,
            WindowSeconds = 60,
            CooldownSeconds = 60,
            WebhookUrl = $"http://127.0.0.1:{whPort}/hook"
        });

        var now = DateTimeOffset.UtcNow;
        var errEvt = new LogEvent { SequenceId = 1, TimestampUtc = now, Level = LogSeverity.Error, Logger = "Api", Message = "Boom 1" };
        var errEvt2 = new LogEvent { SequenceId = 2, TimestampUtc = now.AddSeconds(1), Level = LogSeverity.Error, Logger = "Api", Message = "Boom 2" };
        Assert(alerts.Evaluate(errEvt).Count == 1, "First matching event should trigger alert.");
        Assert(alerts.Evaluate(errEvt2).Count == 0, "Cooldown should suppress immediate second alert.");
        await Task.WhenAny(whDone.Task, Task.Delay(3000));
        Assert(!string.IsNullOrEmpty(receivedWebhook) && receivedWebhook.Contains("ErrorSpike"), $"Webhook payload missing: {receivedWebhook}");

        // Annotations & RemoteLevelControl
        var anns = new AnnotationStore();
        anns.UpsertAnnotation(1, true, "check stack");
        anns.UpsertColorRule(new ColorRule("", "WarnRow", "level>=warn", "#ffcc00"));
        Assert(anns.GetAnnotations().Count == 1 && anns.GetColorRules().Count == 1, "AnnotationStore failed.");

        var lc = new RemoteLevelControlStore();
        lc.Update("warn", new Dictionary<string, string> { ["WorkerA"] = "debug" });
        Assert(lc.ResolveForApplication("WorkerA") == "debug" && lc.ResolveForApplication("Other") == "warn", "RemoteLevelControlStore failed.");

        // Incident Bundle Exporter (.lfpack ZIP + ArtifactPolicy)
        var dir = Path.Combine(Path.GetTempPath(), $"lf-bnd-{Guid.NewGuid():N}");
        var outsidePath = Path.Combine(Path.GetTempPath(), $"lf-outside-{Guid.NewGuid():N}.png");
        Directory.CreateDirectory(dir);
        try
        {
            var insidePath = Path.Combine(dir, "inside.png");
            await File.WriteAllBytesAsync(insidePath, "\x89PNG\r\n\x1a\n"u8.ToArray());
            await File.WriteAllBytesAsync(outsidePath, "\x89PNG\r\n\x1a\n"u8.ToArray());

            var policy = new ArtifactPolicy { RequireAllowedRoots = true };
            policy.AllowedRoots.Add(dir);

            var evt = new LogEvent
            {
                SequenceId = 1,
                TimestampUtc = now,
                Level = LogSeverity.Error,
                Logger = "Media",
                Message = "Export test",
                Artifacts = new LogArtifact[]
                {
                    new LogArtifact(LogArtifact.KindScreenshot, insidePath, "Inside"),
                    new LogArtifact(LogArtifact.KindScreenshot, outsidePath, "Outside")
                }
            };

            using var ms = new MemoryStream();
            var res = IncidentBundleExporter.ExportToStream(ms, new[] { evt }, null, policy, anns);
            Assert(res.EventCount == 1 && res.BundledArtifacts == 1 && res.Warnings.Count >= 1,
                $"Expected 1 bundled artifact + outside warning, got bundled={res.BundledArtifacts}, warnings={res.Warnings.Count}.");

            ms.Position = 0;
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            Assert(zip.GetEntry("manifest.json") is not null && zip.GetEntry("events.ndjson") is not null, "Bundle missing manifest/events.");
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
            if (File.Exists(outsidePath)) File.Delete(outsidePath);
        }
    }

    private static async Task TestV2WebRoutesAndMcpAsync()
    {
        await using var forge = await LogForgeEmbedded.StartAsync(opts =>
        {
            opts.WebPort = 0;
            opts.TcpPort = null;
            opts.UdpPort = null;
            opts.AttachStaticLogger = false;
            opts.WebOptions.ApiToken = "cs-v2-tok";
        });
        using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };

        // Auth guard check
        var unauthMcp = await http.PostAsJsonAsync("/mcp", new { jsonrpc = "2.0", id = 1, method = "initialize" });
        Assert(unauthMcp.StatusCode == HttpStatusCode.Unauthorized, "Expected 401 on unauthenticated /mcp.");
        var unauthPat = await http.GetAsync("/api/analyze/patterns");
        Assert(unauthPat.StatusCode == HttpStatusCode.Unauthorized, "Expected 401 on unauthenticated /api/analyze/patterns.");

        http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", "cs-v2-tok");

        // Alert rule + CLEF ingest + alert history
        var alResp = await http.PostAsJsonAsync("/api/alerts", new { name = "CsErrRule", query = "level>=error", thresholdCount = 1, windowSeconds = 60, cooldownSeconds = 1 });
        alResp.EnsureSuccessStatusCode();

        var clefResp = await http.PostAsync("/ingest/clef", new StringContent(
            """{"@t":"2026-01-01T00:00:00Z","@mt":"Job {Id} failed","@l":"Error","@tr":"t1","@sp":"s1","Id":77}""",
            Encoding.UTF8, "application/json"));
        clefResp.EnsureSuccessStatusCode();

        forge.Store.Append(new LogEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = LogSeverity.Info,
            Logger = "StageRunner",
            RunId = "run-cs-1",
            Stage = "Render",
            ElapsedMs = 35.0,
            Message = "Job 88 finished"
        });

        var histArr = await http.GetFromJsonAsync<JsonElement>("/api/alerts/history");
        Assert(histArr.GetArrayLength() >= 1, "Alert history should record fired rule.");

        // Annotations & ColorRules
        (await http.PostAsJsonAsync("/api/annotations", new { sequenceId = 1, bookmarked = true, note = "triage" })).EnsureSuccessStatusCode();
        (await http.PostAsJsonAsync("/api/color-rules", new { name = "ErrHex", query = "level>=error", colorHex = "#ff4444" })).EnsureSuccessStatusCode();
        var anns = await http.GetFromJsonAsync<JsonElement>("/api/annotations");
        Assert(anns.GetArrayLength() >= 1, "GET /api/annotations empty.");

        // Remote level control
        (await http.PostAsJsonAsync("/api/control/levels", new { defaultFilterSpec = "warn,Job=trace" })).EnsureSuccessStatusCode();
        var lcJson = await http.GetFromJsonAsync<JsonElement>("/api/control/levels");
        Assert(lcJson.GetProperty("effectiveFilterSpec").GetString() == "warn,Job=trace", "GET /api/control/levels mismatch.");

        // Analytics routes
        var wfJson = await http.GetFromJsonAsync<JsonElement>("/api/analyze/waterfall");
        Assert(wfJson.GetProperty("bars").GetArrayLength() >= 1, "GET /api/analyze/waterfall missing bars.");
        var pipeResp = await http.PostAsJsonAsync("/api/analyze/pipe", new { query = "| stats count() by Level" });
        pipeResp.EnsureSuccessStatusCode();
        var patJson = await http.GetFromJsonAsync<JsonElement>("/api/analyze/patterns");
        Assert(patJson.GetArrayLength() >= 1, "GET /api/analyze/patterns empty.");

        // Bundle route
        var bndBytes = await http.GetByteArrayAsync("/api/export/bundle");
        Assert(bndBytes.Length > 4 && bndBytes[0] == (byte)'P' && bndBytes[1] == (byte)'K', "Bundle route did not return ZIP.");

        // MCP HTTP: tools/list -> 10 tools, tools/call
        var mcpList = await http.PostAsJsonAsync("/mcp", new { jsonrpc = "2.0", id = 2, method = "tools/list" });
        var mcpListDoc = await mcpList.Content.ReadFromJsonAsync<JsonElement>();
        Assert(mcpListDoc.GetProperty("result").GetProperty("tools").GetArrayLength() == 10, "Expected 10 MCP tools.");

        var mcpCall = await http.PostAsJsonAsync("/mcp", new
        {
            jsonrpc = "2.0",
            id = 3,
            method = "tools/call",
            @params = new { name = "query_logs", arguments = new { query = "failed", limit = 10 } }
        });
        var mcpCallDoc = await mcpCall.Content.ReadFromJsonAsync<JsonElement>();
        Assert(mcpCallDoc.GetProperty("result").TryGetProperty("content", out _), "MCP tools/call result missing content.");

        // MCP stdio transport check
        var mcpServer = new LogForgeMcpServer(forge.Store);
        var inBytes = Encoding.UTF8.GetBytes("""{"jsonrpc":"2.0","id":10,"method":"ping"}""" + "\n");
        using var inStream = new MemoryStream(inBytes);
        using var outStream = new MemoryStream();
        await mcpServer.RunStdioAsync(inStream, outStream);
        var stdioOut = Encoding.UTF8.GetString(outStream.ToArray());
        Assert(stdioOut.Contains("\"ok\":true"), $"MCP stdio output unexpected: {stdioOut}");
    }

    private static async Task TestV2CSharpSdkFeaturesAsync()
    {
        await using var forge = await LogForgeEmbedded.StartAsync(opts =>
        {
            opts.WebPort = 0;
            opts.TcpPort = null;
            opts.UdpPort = null;
            opts.AttachStaticLogger = false;
        });
        using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };
        (await http.PostAsJsonAsync("/api/control/levels", new { defaultFilterSpec = "warn,Templated=info" })).EnsureSuccessStatusCode();

        Log.ClearSinks();
        var records = new List<StaticLogRecord>();
        Log.AddSink(r => { lock (records) records.Add(r); });
        Log.Configure(c =>
        {
            c.Application = "CsSdkV2";
            c.MinimumLevel = StaticLogLevel.Trace;
            c.RedactEnabled = true;
            c.RedactMode = StaticRedactionMode.HmacHash;
            c.RedactHmacKey = "sdk-v2-hmac";
        });

        Log.InfoTemplate("Processed item {ItemId} for {User}", ("ItemId", 99), ("User", "alice"), ("password", "secret-val"));
        Log.WarnTemplate("Slow op {Ms}ms", ("Ms", 123));
        Assert(Log.Flush(TimeSpan.FromSeconds(5)), "The sink must have run.");

        lock (records)
        {
            Assert(records.Count == 2, $"Expected 2 templated records, got {records.Count}.");
            Assert(records[0].Message == "Processed item 99 for alice", $"Rendered template mismatch: {records[0].Message}");
            Assert(records[0].Properties["MessageTemplate"]?.ToString() == "Processed item {ItemId} for {User}", "MessageTemplate property missing.");
            var h = records[0].Properties["password"]?.ToString() ?? "";
            Assert(h.StartsWith("hmac:", StringComparison.Ordinal), $"C# SDK HmacHash redaction failed: {h}");

            var fastJson = Utf8FastJsonWriter.SerializeToNdjsonLine(records[0]);
            using var doc = JsonDocument.Parse(fastJson);
            Assert(doc.RootElement.GetProperty("message").GetString() == "Processed item 99 for alice", "Utf8FastJsonWriter message mismatch.");
        }

        // Remote level control polling
        var controlUrl = $"{forge.WebUrl!.TrimEnd('/')}/api/control/levels";
        Log.EnableRemoteLevelControl(controlUrl, TimeSpan.FromMilliseconds(50), application: "Templated");
        var sw = Stopwatch.StartNew();
        while (!Log.IsEnabled(StaticLogLevel.Info) || Log.IsEnabled(StaticLogLevel.Debug))
        {
            if (sw.ElapsedMilliseconds > 2500) break;
            await Task.Delay(40);
        }
        Log.DisableRemoteLevelControl();
        Assert(!Log.IsEnabled(StaticLogLevel.Debug) && Log.IsEnabled(StaticLogLevel.Info), "Remote level control did not apply 'Templated=info'.");

        Log.ClearSinks();
        Log.Shutdown();
    }

    private static async Task TestV2ExtendedTransportsAsync()
    {
        // 1. Ephemeral self-signed cert for TLS-over-TCP (tcps://)
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=localhost", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var ephemCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var pfxBytes = ephemCert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, "testpw");
        using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(pfxBytes, "testpw");

        var ipcName = $"logforge_test_ipc_{Guid.NewGuid():N}";
        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = 0;
            o.TcpPort = 0;
            o.TlsTcpPort = 0;
            o.TlsTcpCertificate = cert;
            o.UdpPort = 0;
            o.IpcEndpoint = ipcName;
            o.DiscoveryPort = 0;
            o.AttachStaticLogger = false;
        });

        Assert(forge.TlsTcpPort.HasValue && forge.TlsTcpPort.Value > 0, "TLS-TCP did not bind.");
        Assert(!string.IsNullOrWhiteSpace(forge.IpcEndpoint), "IPC endpoint did not start.");
        Assert(forge.DiscoveryPort.HasValue && forge.DiscoveryPort.Value > 0, "LAN discovery did not bind.");

        // 2. LAN Auto-Discovery probe (unicast to loopback)
        var discovered = await LanDiscoveryResponder.DiscoverAsync(
            forge.DiscoveryPort!.Value,
            TimeSpan.FromMilliseconds(800),
            IPAddress.Loopback);
        Assert(discovered.Count >= 1, "LAN discovery did not receive beacon.");
        Assert(discovered[0].TlsTcpPort == forge.TlsTcpPort, "Beacon missing TlsTcpPort.");
        Assert(discovered[0].IpcEndpoint == forge.IpcEndpoint, "Beacon missing IpcEndpoint.");

        // 3. TLS-over-TCP (SslStream) ingestion
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, forge.TlsTcpPort!.Value);
            await using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync("localhost");
            var msg = Encoding.UTF8.GetBytes("{\"message\":\"hello-over-tls-tcp\",\"level\":\"Warn\"}\n");
            await ssl.WriteAsync(msg);
            await ssl.FlushAsync();
            await ssl.ShutdownAsync();
        }

        // 4. Local IPC (Named Pipe on Windows / Unix Domain Socket on Unix)
        await IpcLogListener.SendAsync(ipcName, "{\"message\":\"hello-over-ipc\",\"level\":\"Error\"}");

        // 5. Serial / UART reader from virtual stream (NDJSON + ESP32 plain-text + null-byte cleanup)
        var uartPayload = "\0{\"message\":\"uart-json\",\"level\":\"Info\"}\r\nE (1024) motor: stall detected\r\n";
        using var uartStream = new MemoryStream(Encoding.UTF8.GetBytes(uartPayload));
        await using var serial = SerialLogReader.StartFromStream(forge.Store, uartStream, "COM9", 115200);
        Assert(SerialLogReader.ParseSpec("COM7@921600") == ("COM7", 921600), "Serial spec parser failed.");

        var sw = Stopwatch.StartNew();
        IReadOnlyList<LogEvent> snap = [];
        while (sw.ElapsedMilliseconds < 5000)
        {
            snap = forge.Store.GetSnapshot();
            if (snap.Any(e => e.Message == "hello-over-tls-tcp") &&
                snap.Any(e => e.Message == "hello-over-ipc") &&
                snap.Any(e => e.Message == "uart-json") &&
                snap.Any(e => e.Message.Contains("stall detected")))
                break;
            await Task.Delay(25);
        }
        Assert(snap.Any(e => e.Message == "hello-over-tls-tcp" && e.Level == LogSeverity.Warn), "TLS-TCP event missing.");
        Assert(snap.Any(e => e.Message == "hello-over-ipc" && e.Level == LogSeverity.Error), "IPC event missing.");
        Assert(snap.Any(e => e.Message == "uart-json" && e.Properties.ContainsKey("SerialPort")), "Serial NDJSON event missing.");
        Assert(snap.Any(e => e.Message.Contains("stall detected") && e.Level == LogSeverity.Error), "Serial ESP32 plain-text error inference failed.");
    }

    private static async Task TestV3EnginesAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lf_v3_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            await using var forge = await LogForgeEmbedded.StartAsync(o =>
            {
                o.WebPort = 0;
                o.TcpPort = null;
                o.UdpPort = null;
                o.AttachStaticLogger = false;
            });

            // Populate baseline + anomaly spike + similar error messages
            for (int i = 0; i < 10; i++)
            {
                forge.Store.Append(new LogEvent
                {
                    TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(i * 10),
                    Level = LogSeverity.Info,
                    Logger = "CaptureWorker",
                    Machine = "RIG-01",
                    RunId = "run-v3-1",
                    Stage = "Encode",
                    ElapsedMs = 10.0 + (i % 2),
                    Message = $"Encoded frame {100 + i} for rink alpha in {10 + (i % 2)}ms"
                });
            }
            var err1 = forge.Store.Append(new LogEvent
            {
                TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(120),
                Level = LogSeverity.Error,
                Logger = "CaptureWorker",
                Machine = "RIG-01",
                RunId = "run-v3-1",
                Stage = "Encode",
                ElapsedMs = 420.0,
                Message = "NVENC encoder timeout while encoding frame 111 for rink alpha"
            });
            forge.Store.Append(new LogEvent
            {
                TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(130),
                Level = LogSeverity.Error,
                Logger = "CaptureWorker",
                Machine = "RIG-01",
                RunId = "run-v3-1",
                Stage = "Upload",
                ElapsedMs = 18.0,
                Message = "NVENC encoder timeout while encoding frame 112 for rink beta"
            });

            // 1. CLP Columnar (.lfcol) encode + lossless decode (including delta timestamps, \x01/\x02 sentinels, and malformed input rejection)
            var allEvents = forge.Store.GetSnapshot();
            var colEnc = ColumnarLogCodec.Encode(allEvents);
            Assert(colEnc.EventCount == allEvents.Count && colEnc.Bytes.Length > 16, "Columnar encode failed.");
            var decoded = ColumnarLogCodec.Decode(colEnc.Bytes);
            Assert(decoded.Count == allEvents.Count && decoded[^2].Message == err1.Message, "Columnar lossless decode mismatch.");
            for (int i = 0; i < allEvents.Count; i++)
                Assert(decoded[i].TimestampUtc.ToUnixTimeMilliseconds() == allEvents[i].TimestampUtc.ToUnixTimeMilliseconds(), $"Columnar timestamp mismatch at {i}");

            var sentinelEvt = new LogEvent { SequenceId = 999, TimestampUtc = DateTimeOffset.UtcNow, Message = "ctrl\x01mid\x02num 42 end 0x7f" };
            var sentinelDec = ColumnarLogCodec.Decode(ColumnarLogCodec.Encode(new[] { sentinelEvt }).Bytes);
            Assert(sentinelDec[0].Message == sentinelEvt.Message, "Columnar sentinel escaping failed.");

            var badMagicBytes = (byte[])colEnc.Bytes.Clone();
            badMagicBytes[0] = (byte)'X';
            bool badMagicThrew = false;
            try { _ = ColumnarLogCodec.Decode(badMagicBytes); }
            catch (InvalidDataException) { badMagicThrew = true; }
            Assert(badMagicThrew, "Columnar decoder must reject bad magic header.");
            var lfcolPath = Path.Combine(tempDir, "archive.lfcol");
            await File.WriteAllBytesAsync(lfcolPath, colEnc.Bytes);

            // 2. EWMA Change-Point Anomaly Detection + BM25 Similarity + InvestigateIncident
            var anomalies = AnomalyAndSimilarityEngine.DetectChangePoints(allEvents);
            Assert(anomalies.Count >= 1 && anomalies[0].SequenceId == err1.SequenceId, "Change-point anomaly not detected.");
            var similar = AnomalyAndSimilarityEngine.FindSimilar(allEvents, err1.SequenceId, 5);
            Assert(similar.Count >= 1 && similar[0].Message.Contains("NVENC encoder timeout"), "BM25 similarity failed.");
            var dossier = AnomalyAndSimilarityEngine.InvestigateIncident(allEvents);
            Assert(dossier.ErrorCount == 2 && dossier.ExecutiveSummary.Contains("change-point", StringComparison.OrdinalIgnoreCase), "InvestigateIncident failed.");

            // 3. Distributed Black-Box Flight Recorder Trigger + auto .lfpack capture
            var trig = await forge.FlightRecorder.TriggerDumpAsync(
                "NVENC spike", "RIG-01", forge.Store, null, forge.Annotations, null, tempDir);
            Assert(trig.Epoch == 1 && !string.IsNullOrEmpty(trig.BundlePath) && File.Exists(trig.BundlePath), "FlightRecorder auto-bundle failed.");

            // 4. Shared-Memory Ring Buffer IPC + corrupt header capacity guard
            var shmPath = Path.Combine(tempDir, "ring.shm");
            using (var shm = SharedMemoryRingTransport.CreateOrOpen(shmPath, 65536, ownsBackingFile: true))
            {
                Assert(shm.TryWriteUtf8("{\"message\":\"shm-ring-evt\",\"level\":\"Warn\"}"), "SHM write failed.");
                int drained = shm.DrainIntoStore(forge.Store);
                Assert(drained == 1 && forge.Store.GetSnapshot().Any(e => e.Message == "shm-ring-evt"), "SHM drain failed.");
            }
            var badShmPath = Path.Combine(tempDir, "bad_ring.shm");
            using (var bfs = new FileStream(badShmPath, FileMode.Create, FileAccess.ReadWrite))
            {
                bfs.SetLength(4096 + 64);
                var hdr = new byte[16];
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0, 4), 0x4D52464Cu);
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(4, 4), 1u);
                System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(hdr.AsSpan(8, 8), 999_999_999L);
                bfs.Write(hdr);
            }
            bool badShmThrew = false;
            try { using var _ = SharedMemoryRingTransport.CreateOrOpen(badShmPath, 4096); }
            catch (InvalidDataException) { badShmThrew = true; }
            Assert(badShmThrew, "Corrupt SHM ring capacity must be rejected.");

            // 5. Incident DVR Replayer (from .lfcol & .lfpack)
            var replayStore = new LogEventStore(100);
            var rep1 = await IncidentReplayer.ReplayAsync(lfcolPath, replayStore, 0.0);
            Assert(rep1.ReplayedCount == allEvents.Count, "Replay from .lfcol failed.");
            var rep2 = await IncidentReplayer.ReplayAsync(trig.BundlePath!, replayStore, 0.0);
            Assert(rep2.ReplayedCount == allEvents.Count, "Replay from .lfpack failed.");

            // 6. Web API + 10-tool MCP Server
            using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };
            var invJson = await http.GetStringAsync("/api/analyze/investigate");
            Assert(invJson.Contains("executiveSummary", StringComparison.OrdinalIgnoreCase), "GET /api/analyze/investigate failed.");
            var anomJson = await http.GetStringAsync("/api/analyze/anomalies");
            Assert(anomJson.Contains("zScore", StringComparison.OrdinalIgnoreCase), "GET /api/analyze/anomalies failed.");
            var simJson = await http.GetStringAsync($"/api/analyze/similar?seq={err1.SequenceId}");
            Assert(simJson.Contains("NVENC encoder timeout"), "GET /api/analyze/similar failed.");
            var colResp = await http.GetAsync("/api/export/columnar");
            Assert(colResp.IsSuccessStatusCode && colResp.Headers.Contains("X-Compression-Ratio"), "GET /api/export/columnar failed.");
            var frResp = await http.PostAsync("/api/flight-recorder/trigger", new StringContent("{\"reason\":\"http-test\"}", Encoding.UTF8, "application/json"));
            Assert(frResp.IsSuccessStatusCode && (await frResp.Content.ReadAsStringAsync()).Contains("\"epoch\":2"), "POST /api/flight-recorder/trigger failed.");
            var repHttp = await http.PostAsync("/api/replay", new StringContent(JsonSerializer.Serialize(new { path = lfcolPath, speed = 0 }), Encoding.UTF8, "application/json"));
            Assert(repHttp.IsSuccessStatusCode, "POST /api/replay failed.");

            var mcpListResp = await http.PostAsync("/mcp", new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", Encoding.UTF8, "application/json"));
            var mcpListBody = await mcpListResp.Content.ReadAsStringAsync();
            Assert(mcpListBody.Contains("investigate_incident") && mcpListBody.Contains("find_similar_events"), "MCP tools/list missing v3 tools.");
            var mcpCallResp = await http.PostAsync("/mcp", new StringContent("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"investigate_incident\",\"arguments\":{}}}", Encoding.UTF8, "application/json"));
            Assert((await mcpCallResp.Content.ReadAsStringAsync()).Contains("executiveSummary"), "MCP investigate_incident failed.");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static async Task TestSliceBRollingHashChainArchiveAndSpoolAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lf-sliceb-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // 1. ColumnarLogCodec auto-detect raw UTF-8 JSON after LFCOL1\0\0
            var rawBlock = JsonSerializer.Serialize(new
            {
                version = 1,
                dictTemplates = new[] { "hello \x01" },
                dictLoggers = new[] { "RawLogger" },
                dictMachines = new[] { "RAW-HOST" },
                dictRuns = new[] { "run-raw" },
                dictStages = Array.Empty<string>(),
                baseTimestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                deltaTimestampMs = new[] { 0L },
                sequenceIds = new[] { 42L },
                levels = new[] { (int)LogSeverity.Warn },
                templateIds = new[] { 0 },
                templateVars = new[] { new[] { "123" } },
                loggerIds = new[] { 0 },
                machineIds = new[] { 0 },
                runIds = new[] { 0 },
                stageIds = new[] { -1 },
                elapsedMs = new double?[] { 12.5 },
                exceptions = new string?[] { null },
                propertiesJson = new string?[] { null }
            });
            var rawBytes = Encoding.UTF8.GetBytes("LFCOL1\0\0").Concat(Encoding.UTF8.GetBytes(rawBlock)).ToArray();
            var rawDecoded = ColumnarLogCodec.Decode(rawBytes);
            Assert(rawDecoded.Count == 1 && rawDecoded[0].Message == "hello 123" && rawDecoded[0].Logger == "RawLogger",
                "ColumnarLogCodec must auto-detect raw JSON .lfcol payload.");

            // 2. DiskWalStore SHA-256 hash chain + tamper detection + retention
            var walDir = Path.Combine(tempDir, "wal");
            using (var wal = new DiskWalStore(new DiskWalOptions
            {
                DataDir = walDir,
                MaxSegmentBytes = 1024,
                MaxSegments = 5,
                RollInterval = WalRollInterval.Hourly,
                EnableHashChain = true,
                CompressRotatedSegments = true
            }))
            {
                var baseTs = DateTimeOffset.UtcNow;
                var evts = Enumerable.Range(0, 6).Select(i => new LogEvent
                {
                    SequenceId = i + 1,
                    TimestampUtc = baseTs.AddSeconds(i),
                    Level = LogSeverity.Info,
                    Logger = "WalChain",
                    Message = $"chain-msg-{i}-" + new string('z', 200)
                }).ToList();
                wal.AppendBatch(evts);
                var verify = wal.VerifyHashChain();
                Assert(verify.Valid && verify.CheckedCount == 6 && !string.IsNullOrEmpty(verify.TipHash),
                    $"WAL hash chain expected valid 6 entries, got valid={verify.Valid} count={verify.CheckedCount} reason={verify.BrokenReason}");
            }

            // Tamper with a WAL segment (uncompressed or .gz) containing chain-msg-5 and verify detection
            bool tamperedOne = false;
            foreach (var f in Directory.GetFiles(walDir, "*.ndjson"))
            {
                var txt = File.ReadAllText(f);
                if (txt.Contains("chain-msg-5"))
                {
                    File.WriteAllText(f, txt.Replace("chain-msg-5", "TAMPER-msg-5"));
                    tamperedOne = true;
                    break;
                }
            }
            if (!tamperedOne)
            {
                foreach (var gzPath in Directory.GetFiles(walDir, "*.ndjson.gz"))
                {
                    string txt;
                    using (var fs = File.OpenRead(gzPath))
                    using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                    using (var sr = new StreamReader(gz, Encoding.UTF8))
                        txt = sr.ReadToEnd();
                    if (txt.Contains("chain-msg-5"))
                    {
                        var replaced = txt.Replace("chain-msg-5", "TAMPER-msg-5");
                        using var fsOut = File.Create(gzPath);
                        using var gzOut = new GZipStream(fsOut, CompressionLevel.Fastest);
                        using var sw = new StreamWriter(gzOut, new UTF8Encoding(false));
                        sw.Write(replaced);
                        tamperedOne = true;
                        break;
                    }
                }
            }
            Assert(tamperedOne, "Expected to find chain-msg-5 in a WAL segment to tamper.");
            using (var wal2 = new DiskWalStore(new DiskWalOptions { DataDir = walDir, EnableHashChain = true }))
            {
                var tampered = wal2.VerifyHashChain();
                Assert(!tampered.Valid, "Tampered WAL hash chain must fail verification.");
            }

            // 3. Glob tailer across multiple files
            var tailDir = Path.Combine(tempDir, "tail");
            Directory.CreateDirectory(tailDir);
            var tailStore = new LogEventStore(100);
            await File.WriteAllTextAsync(Path.Combine(tailDir, "a.ndjson"), "{\"message\":\"glob-a\",\"level\":\"Info\"}\n");
            await File.WriteAllTextAsync(Path.Combine(tailDir, "b.ndjson"), "{\"message\":\"glob-b\",\"level\":\"Warn\"}\n");
            await using (var tailer = new NdjsonFileTailer(tailStore, Path.Combine(tailDir, "*.ndjson"), TimeSpan.FromMilliseconds(40)))
            {
                tailer.Start();
                await Task.Delay(250);
            }
            var tailSnap = tailStore.GetSnapshot();
            Assert(tailSnap.Any(e => e.Message == "glob-a") && tailSnap.Any(e => e.Message == "glob-b"),
                "Glob tailer must ingest both a.ndjson and b.ndjson.");

            // 4. POST /api/import/archive (.lfcol + .gz)
            await using var forge = await LogForgeEmbedded.StartAsync(o =>
            {
                o.WebPort = 0;
                o.TcpPort = null;
                o.UdpPort = null;
                o.AttachStaticLogger = false;
            });
            using var http = new HttpClient { BaseAddress = new Uri(forge.WebUrl!) };
            var colContent = new ByteArrayContent(rawBytes);
            var colImp = await http.PostAsync("/api/import/archive?filename=test.lfcol", colContent);
            Assert(colImp.IsSuccessStatusCode && (await colImp.Content.ReadAsStringAsync()).Contains("\"imported\":1"),
                "POST /api/import/archive .lfcol failed.");

            using var gzMs = new MemoryStream();
            using (var gz = new GZipStream(gzMs, CompressionLevel.Fastest, leaveOpen: true))
            {
                var lineBytes = Encoding.UTF8.GetBytes("{\"message\":\"gz-imported\",\"level\":\"Error\"}\n");
                gz.Write(lineBytes, 0, lineBytes.Length);
            }
            var gzImp = await http.PostAsync("/api/import/archive?filename=test.ndjson.gz", new ByteArrayContent(gzMs.ToArray()));
            Assert(gzImp.IsSuccessStatusCode && forge.Store.GetSnapshot().Any(e => e.Message == "gz-imported"),
                "POST /api/import/archive .gz failed.");

            // 5. StaticLogger zip compression + offline TCP spool + auto-drain
            var zipDir = Path.Combine(tempDir, "zip-logs");
            var spoolDir = Path.Combine(tempDir, "spool");
            Directory.CreateDirectory(zipDir);
            Directory.CreateDirectory(spoolDir);
            var zipLogPath = Path.Combine(zipDir, "app.ndjson");
            Log.ClearSinks();
            Log.Configure(c =>
            {
                c.FilePath = zipLogPath;
                c.MaxFileBytes = 150;
                c.FileRetentionCount = 4;
                c.CompressRotatedFiles = true;
                c.FileCompression = "zip";
                c.SpoolDirectory = spoolDir;
                c.TcpEndpoint = "127.0.0.1:1"; // unreachable to trigger offline spool
                c.FlushOnProcessExit = true;
            });
            for (int i = 0; i < 6; i++)
            {
                Log.Info($"zip-line-{i}-" + new string('Q', 100));
                Thread.Sleep(5);
            }
            Log.Flush(TimeSpan.FromSeconds(5));
            Log.Shutdown();
            var zipFiles = Directory.GetFiles(zipDir, "*.zip");
            Assert(zipFiles.Length >= 1, "Expected at least one rotated .zip archive.");
            var spoolFile = Path.Combine(spoolDir, "logforge-spool-tcp.ndjson");
            Assert(File.Exists(spoolFile) && File.ReadAllLines(spoolFile).Length >= 1,
                "Expected offline TCP spool file to buffer undelivered lines.");
        }
        finally
        {
            Log.ClearSinks();
            Log.Shutdown();
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static Task TestWriterThreadMakesTheTextAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), $"lf-writer-{Guid.NewGuid():N}.ndjson");
        try
        {
            Log.ClearSinks();
            Log.Configure(c => { c.FilePath = path; c.MaxFileBytes = 1L << 30; c.RunId = "first"; c.QueueMaxBytes = 1L << 30; });

            var list = new List<int> { 1, 2 };
            var array = new[] { 1.5, 2.5 };
            var scoped = new List<string> { "a" };
            var probe = new ThreadProbe();
            Log.SetGlobalProperty("Build", 7);
            Log.Info("before", ("List", (object)list), ("Array", (object)array), ("token", "abc"), ("Nan", double.NaN), ("Probe", (object)probe));
            using (Log.Scope(("Scoped", (object)scoped)))
                Log.Info("scoped", ("Scoped2", 1));

            // None of this may reach the records above.
            list.Add(3);
            array[0] = 9;
            scoped[0] = "b";
            Log.SetGlobalProperty("Build", 8);
            Log.SetRunId("second");
            Log.Info("after");
            Log.SetGlobalProperty("Build", null);
            Log.Flush(TimeSpan.FromSeconds(5));

            var lines = ReadShared(path).Select(x => JsonDocument.Parse(x).RootElement).ToArray();
            Assert(lines.Length == 3, $"Expected 3 records, got {lines.Length}.");
            var p = lines[0].GetProperty("properties");
            Assert(p.GetProperty("List").GetRawText() == "[1,2]", "A list changed after the call reached the log.");
            Assert(p.GetProperty("Array").GetRawText() == "[1.5,2.5]", "An array changed after the call reached the log.");
            Assert(p.GetProperty("token").GetString() == "[REDACTED]", "The writer thread must redact.");
            Assert(p.GetProperty("Nan").ValueKind == JsonValueKind.Null, "NaN must become null.");
            Assert(p.GetProperty("Build").GetInt32() == 7 && lines[0].GetProperty("runId").GetString() == "first",
                "A record must keep the settings of the moment it was logged.");
            Assert(lines[1].GetProperty("properties").GetProperty("Scoped").GetRawText() == "[\"a\"]", "A scope value changed after the call.");
            Assert(lines[2].GetProperty("properties").GetProperty("Build").GetInt32() == 8 && lines[2].GetProperty("runId").GetString() == "second",
                "New settings must apply to the next record.");
            Assert(lines.All(x => x.GetProperty("threadId").GetInt32() == Environment.CurrentManagedThreadId), "Records must name the caller's thread.");
            Assert(probe.FormattedOn == Log.GetWriterThreadInfo().ThreadId, "Text must be made on the writer thread itself.");

            // Shutdown writes everything that waits, in order.
            const int Many = 200_000;
            for (int i = 0; i < Many; i++) Log.Info("many", ("I", i));
            Log.Shutdown();
            int next = 0;
            foreach (var line in File.ReadLines(path).Skip(3))
                Assert(line.Contains($"\"I\":{next++}}}"), $"Record {next - 1} is missing or out of order.");
            Assert(next == Many, $"Expected {Many} records, got {next}.");
        }
        finally
        {
            Log.SetGlobalProperty("Build", null);
            Log.Shutdown();
            foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + "*"))
                File.Delete(f);
        }
        return Task.CompletedTask;
    }

    private static Task TestShutdownWithSilentViewerAsync()
    {
        var folder = Directory.CreateTempSubdirectory("lf-silent-").FullName;
        // Accepts connections and never reads from them.
        var viewer = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        viewer.Start();
        try
        {
            const int Many = 500;
            var path = Path.Combine(folder, "app.ndjson");
            Log.ClearSinks();
            Log.Configure(c =>
            {
                c.FilePath = path;
                c.TcpEndpoint = $"127.0.0.1:{((System.Net.IPEndPoint)viewer.LocalEndpoint).Port}";
                c.SpoolDirectory = Path.Combine(folder, "spool");
                c.QueueMaxBytes = 1L << 30;
                c.MaxFileBytes = c.MaxSpoolBytes = 1L << 30;
            });
            string filler = new('x', 100_000);
            for (int i = 0; i < Many; i++) Log.Info("many", ("I", i), ("Filler", filler));
            Log.Shutdown();

            int next = 0;
            foreach (var line in File.ReadLines(path))
                Assert(line.Contains($"\"I\":{next++},"), $"Record {next - 1} is missing or out of order.");
            Assert(next == Many, $"Expected {Many} records, got {next}.");
            Assert(File.ReadLines(Path.Combine(folder, "spool", "logforge-spool-tcp.ndjson")).Last().Contains($"\"I\":{Many - 1},"),
                "What the viewer didn't take belongs into the spool.");
        }
        finally
        {
            Log.Shutdown();
            viewer.Stop();
            Directory.Delete(folder, true);
        }
        return Task.CompletedTask;
    }

    private static Task TestShutdownWithMissingViewerAsync()
    {
        var folder = Directory.CreateTempSubdirectory("lf-missing-").FullName;
        // With its short queue full, connecting takes long: two seconds on Windows, no end on Linux.
        using var viewer = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
        viewer.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        viewer.Listen(1);
        var waiting = Enumerable.Range(0, 4).Select(_ => new System.Net.Sockets.TcpClient()).ToArray();
        try
        {
            int port = ((System.Net.IPEndPoint)viewer.LocalEndPoint!).Port;
            foreach (var client in waiting)
                _ = client.ConnectAsync("127.0.0.1", port).ContinueWith(t => t.Exception, TaskScheduler.Default);
            Thread.Sleep(200);

            var path = Path.Combine(folder, "app.ndjson");
            Log.ClearSinks();
            Log.Configure(c =>
            {
                c.FilePath = path;
                c.TcpEndpoint = $"127.0.0.1:{port}";
                c.SpoolDirectory = Path.Combine(folder, "spool");
            });
            for (int i = 0; i < 50; i++) Log.Info("many", ("I", i));
            var watch = Stopwatch.StartNew();
            Log.Shutdown();
            Assert(watch.Elapsed < TimeSpan.FromSeconds(8), $"The shutdown took {watch.Elapsed.TotalSeconds:F1} s.");
            foreach (var file in new[] { path, Path.Combine(folder, "spool", "logforge-spool-tcp.ndjson") })
                Assert(File.ReadLines(file).Select((line, i) => line.Contains($"\"I\":{i}}}")).Count(x => x) == 50, $"{file} must have all 50 records in order.");
        }
        finally
        {
            Log.Shutdown();
            foreach (var client in waiting) client.Dispose();
            Directory.Delete(folder, true);
        }
        return Task.CompletedTask;
    }

    private static string[] ReadShared(string path)
    {
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    /// <summary>A value that remembers which thread turned it into text.</summary>
    private sealed class ThreadProbe : IUtf8SpanFormattable
    {
        public int FormattedOn;

        public bool TryFormat(Span<byte> destination, out int written, ReadOnlySpan<char> format, IFormatProvider? provider)
        {
            FormattedOn = Environment.CurrentManagedThreadId;
            written = 1;
            destination[0] = (byte)'x';
            return true;
        }
    }

    private static Task TestCircularAndLowPriorityWriterAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lf-circ-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // 1. StaticLogger: dedicated low-priority background thread + circular byte budget
            var logDir = Path.Combine(tempDir, "sdk");
            Directory.CreateDirectory(logDir);
            var logPath = Path.Combine(logDir, "circ.ndjson");
            int callerThread = Environment.CurrentManagedThreadId;

            Log.ClearSinks();
            Log.Configure(c =>
            {
                c.FilePath = logPath;
                c.CircularMaxBytes = 4096;
                c.CircularSegments = 4;
                c.QueueCapacity = 1024;
                c.FileBufferBytes = 64 * 1024;
                c.FlushIntervalMs = 200;
                c.WriterThreadPriority = LogWriterPriority.Lowest;
            });

            var (writerTid, writerPrio) = Log.GetWriterThreadInfo();
            Assert(writerTid.HasValue && writerTid.Value != callerThread,
                "Writer must run on a dedicated background thread distinct from caller.");
            Assert(writerPrio == ThreadPriority.Lowest,
                $"Expected Lowest writer thread priority, got {writerPrio}.");

            for (int i = 0; i < 60; i++)
            {
                Log.Info($"circ-cs-{i:D3}-" + new string('C', 220));
            }
            Log.Flush(TimeSpan.FromSeconds(5));
            Log.Shutdown();

            var allFiles = Directory.GetFiles(logDir, "circ.ndjson*");
            long totalBytes = allFiles.Sum(f => new FileInfo(f).Length);
            Assert(allFiles.Length >= 2 && allFiles.Length <= 4,
                $"Expected 2..4 circular files, got {allFiles.Length}.");
            Assert(totalBytes <= 4096 + 1024,
                $"Circular log exceeded budget: {totalBytes} bytes across {allFiles.Length} files.");
            var activeText = File.ReadAllText(logPath);
            Assert(activeText.Contains("circ-cs-059"), "Newest circular event must be retained.");

            Assert(LogConfig.ParseWriterPriority("low") == LogWriterPriority.Lowest, "ParseWriterPriority(low) failed.");
            Assert(LogConfig.ParseWriterPriority("below-normal") == LogWriterPriority.BelowNormal, "ParseWriterPriority(below-normal) failed.");
            Assert(LogConfig.ParseWriterPriority("normal") == LogWriterPriority.Normal, "ParseWriterPriority(normal) failed.");

            // 2. DiskWalStore: async low-priority writer (default Lowest) + circular cap
            var walDir = Path.Combine(tempDir, "wal");
            using (var wal = new DiskWalStore(new DiskWalOptions
            {
                DataDir = walDir,
                CircularMaxBytes = 6144,
                CircularSegments = 3,
                AsyncWrite = true,
                WriteQueueCapacity = 4096,
                FileBufferBytes = 64 * 1024
            }))
            {
                Assert(wal.WriterThreadPriority == ThreadPriority.Lowest,
                    $"Expected WAL default Lowest priority, got {wal.WriterThreadPriority}.");
                Assert(wal.WriterThreadId.HasValue && wal.WriterThreadId.Value != callerThread,
                    "WAL writer must run on a separate background thread.");
                for (int i = 0; i < 40; i++)
                {
                    wal.AppendBatch([new LogEvent
                    {
                        SequenceId = i + 1,
                        TimestampUtc = DateTimeOffset.UtcNow,
                        Level = LogSeverity.Info,
                        Logger = "CircWal",
                        Message = $"wal-circ-{i:D3}-" + new string('W', 260)
                    }]);
                }
                Assert(wal.Flush(TimeSpan.FromSeconds(5)), "WAL flush timed out.");
                var replayed = wal.ReplayAll();
                Assert(replayed.Count > 0 && replayed.Any(e => e.Message.Contains("wal-circ-039")),
                    "Newest WAL circular event must be retained.");
            }
            var walSegs = Directory.GetFiles(walDir, "logforge-wal-*.ndjson*");
            Assert(walSegs.Length <= 3, $"Expected <= 3 circular WAL segments, got {walSegs.Length}.");
        }
        finally
        {
            Log.ClearSinks();
            Log.Shutdown();
            try { Directory.Delete(tempDir, true); } catch { }
        }
        return Task.CompletedTask;
    }
}
