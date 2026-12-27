using System.Diagnostics;
using System.Net;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Ingestion;
using LogForge.Core.Demo;
using LogForge.Core.Security;
using LogForge.Host;
using LogForge.Host.Logging;
using LogForge.Host.Mcp;
using LogForge.StaticLogger;
using LogForge.Tui;
using Microsoft.Extensions.Logging;

namespace LogForge.Cli;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        var cmd = args[0].ToLowerInvariant();
        var rest = args[1..];

        return cmd switch
        {
            "web" => await RunWebAsync(rest).ConfigureAwait(false),
            "tui" => await RunTuiAsync(rest).ConfigureAwait(false),
            "mcp" => await RunMcpAsync(rest).ConfigureAwait(false),
            "discover" => await RunDiscoverAsync(rest).ConfigureAwait(false),
            "replay" => await RunReplayAsync(rest).ConfigureAwait(false),
            "demo" => await RunDemoClientAsync(rest).ConfigureAwait(false),
            "embedded-sample" => await RunEmbeddedSampleAsync(rest).ConfigureAwait(false),
            _ => UnknownCommand(cmd)
        };
    }

    private static int UnknownCommand(string cmd)
    {
        Console.Error.WriteLine($"Unknown command: {cmd}");
        PrintUsage();
        return 1;
    }

    private static async Task<int> RunDiscoverAsync(string[] args)
    {
        int port = ParseInt(args, "--port", LanDiscoveryResponder.DefaultPort);
        int timeoutMs = ParseInt(args, "--timeout-ms", 1000);
        Console.WriteLine($"Scanning Ethernet LAN on UDP:{port} ({timeoutMs}ms)...");
        var found = await LanDiscoveryResponder.DiscoverAsync(port, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
        if (found.Count == 0)
        {
            Console.WriteLine("No LogForge collectors discovered. Start one with --discover.");
            return 0;
        }
        foreach (var b in found)
        {
            Console.WriteLine($"  [{b.Engine}] {b.Machine} @ {b.HostAddress} | Web:{b.WebPort?.ToString() ?? "-"} TCP:{b.TcpPort?.ToString() ?? "-"} TLS-TCP:{b.TlsTcpPort?.ToString() ?? "-"} UDP:{b.UdpPort?.ToString() ?? "-"} IPC:{b.IpcEndpoint ?? "-"}");
        }
        return 0;
    }

    private static async Task<int> RunReplayAsync(string[] args)
    {
        var path = args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(path))
        {
            Console.Error.WriteLine("Usage: logforge replay <file.lfpack|.lfcol|.ndjson|.ndjson.gz> [--speed 0] [--port 5177]");
            return 1;
        }
        double speed = double.TryParse(ParseString(args, "--speed", "0"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var sp) ? sp : 0.0;
        int port = ParseInt(args, "--port", 5177);

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = port;
            o.TcpPort = null;
            o.UdpPort = null;
            o.AttachStaticLogger = false;
        }, cts.Token).ConfigureAwait(false);

        Console.WriteLine($"Incident DVR Web UI: {forge.WebUrl}");
        var res = await IncidentReplayer.ReplayAsync(path, forge.Store, speed, null, cts.Token).ConfigureAwait(false);
        Console.WriteLine($"Replayed {res.ReplayedCount}/{res.TotalLoaded} events from {res.SourcePath} (speed={res.SpeedMultiplier}x). Press Ctrl+C to stop.");
        try { await Task.Delay(Timeout.Infinite, cts.Token).ConfigureAwait(false); } catch (OperationCanceledException) { }
        return 0;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            LogForge CLI — Live Structured Logging Collector & Viewer (.NET 11)

            Commands:
              web [--port 5177] [--tcp-port 4560] [--tls-tcp-port 0] [--udp-port 4561] [--otlp-grpc-port 0]
                  [--ipc <pipeNameOrUnixSock>] [--serial <COM3@115200>] [--discover] [--discover-port 4562]
                  [--bind 127.0.0.1] [--api-token <secret>] [--cors-origin <origin>] [--allow-insecure-remote]
                  [--tls-cert <pfx>] [--tls-password <pw>] [--artifact-root <dir>] [--strict-artifacts]
                  [--data-dir <walDir>] [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal]
                  [--compress-wal] [--tail-sample]
                  [--redact-secrets] [--redact-mode erase|mask|hmac] [--redact-field <pattern>] [--redact-key <secret>]
                  [--max-line-bytes 1048576] [--max-connections 128]
                  [--file <path>] [--demo] [--open]
                  Start standalone web viewer with hardened TCP/TLS-TCP/UDP/IPC/Serial/HTTP/OTLP/Prometheus/MCP endpoints.

              discover [--port 4562] [--timeout-ms 1000]
                  Broadcast a UDP discovery probe on the Ethernet LAN to find active LogForge collectors.

              replay <file.lfpack|.lfcol|.ndjson|.ndjson.gz> [--speed 0] [--port 5177]
                  Incident DVR / Time-Travel replay into a live Web viewer (speed 0 = instant, 1 = real-time, 10 = 10x).

              tui [--tcp-port 4560] [--udp-port 4561] [--web-port 0] [--data-dir <walDir>]
                  [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal]
                  [--redact-secrets] [--redact-mode erase|mask|hmac] [--file <path>] [--demo]
                  Start interactive ANSI terminal viewer.

              mcp [--data-dir <walDir>] [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal]
                  [--file <path>] [--tcp-port 0] [--udp-port 0] [--demo]
                  Start built-in zero-dependency MCP JSON-RPC 2.0 server over stdio for AI coding agents.

              demo [--host 127.0.0.1] [--tcp-port 4560] [--http-url <url>] [--count 12]
                  [--writer-priority low|below-normal|normal]
                  Send structured C# StaticLogger events + PNG/Playwright artifacts to a running LogForge collector.

              embedded-sample [--port 5177] [--duration-sec 0]
                  Run a sample .NET 11 host embedding LogForge via ILogger<T>, TraceSource, and LogForge.StaticLogger.
            """);
    }

    private static async Task<int> RunWebAsync(string[] args)
    {
        int port = ParseInt(args, "--port", 5177);
        int tcpPort = ParseInt(args, "--tcp-port", 4560);
        int tlsTcpPort = ParseInt(args, "--tls-tcp-port", 0);
        int udpPort = ParseInt(args, "--udp-port", 4561);
        int grpcPort = ParseInt(args, "--otlp-grpc-port", 0);
        string? ipcEndpoint = ParseStringOrNull(args, "--ipc");
        var serialPorts = GetAll(args, "--serial");
        int discoverPort = ParseInt(args, "--discover-port", HasFlag(args, "--discover") ? LanDiscoveryResponder.DefaultPort : 0);
        string bindRaw = ParseString(args, "--bind", "127.0.0.1");
        IPAddress bindIp = IPAddress.TryParse(bindRaw, out var parsedIp) ? parsedIp : IPAddress.Loopback;
        string? apiToken = ParseStringOrNull(args, "--api-token") ?? Environment.GetEnvironmentVariable("LOGFORGE_API_TOKEN");
        var corsOrigins = GetAll(args, "--cors-origin");
        bool allowInsecureRemote = HasFlag(args, "--allow-insecure-remote");
        string? tlsCert = ParseStringOrNull(args, "--tls-cert");
        string? tlsPw = ParseStringOrNull(args, "--tls-password");
        var artifactRoots = GetAll(args, "--artifact-root");
        bool strictArtifacts = HasFlag(args, "--strict-artifacts");
        string? dataDir = ParseStringOrNull(args, "--data-dir");
        int maxLineBytes = ParseInt(args, "--max-line-bytes", 1_048_576);
        int maxConns = ParseInt(args, "--max-connections", 128);
        bool demo = HasFlag(args, "--demo");
        bool open = HasFlag(args, "--open");
        var files = GetAll(args, "--file");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.BindAddress = bindIp;
            o.WebPort = port;
            o.TcpPort = tcpPort > 0 ? tcpPort : null;
            o.TlsTcpPort = tlsTcpPort > 0 ? tlsTcpPort : null;
            o.UdpPort = udpPort > 0 ? udpPort : null;
            o.IpcEndpoint = ipcEndpoint;
            o.DiscoveryPort = discoverPort > 0 ? discoverPort : null;
            o.SerialPorts.AddRange(serialPorts);
            o.DataDir = dataDir;
            o.WalCircularMaxBytes = ParseLong(args, "--circular-max-bytes", 0);
            o.WalWriterPriority = MapThreadPriority(ParseWriterPriority(args));
            o.CompressRotatedWalSegments = HasFlag(args, "--compress-wal");
            o.TailSamplingEnabled = HasFlag(args, "--tail-sample");
            ConfigureRedactionFromArgs(args, o.RedactionOptions);
            o.MaxTcpLineBytes = maxLineBytes;
            o.MaxTcpConnections = maxConns;
            o.EmitDemoData = demo;
            o.TailFiles.AddRange(files);
            o.WebOptions.ApiToken = apiToken;
            o.WebOptions.CorsAllowedOrigins.AddRange(corsOrigins);
            o.WebOptions.AllowInsecureRemote = allowInsecureRemote;
            o.WebOptions.TlsCertPath = tlsCert;
            o.WebOptions.TlsCertPassword = tlsPw;
            o.WebOptions.OtlpGrpcPort = grpcPort > 0 ? grpcPort : null;
            if (artifactRoots.Count > 0 || strictArtifacts)
            {
                var policy = new ArtifactPolicy { RequireAllowedRoots = strictArtifacts };
                policy.AllowedRoots.AddRange(artifactRoots);
                o.WebOptions.ArtifactPolicy = policy;
            }
        }, cts.Token).ConfigureAwait(false);

        Console.WriteLine($"LogForge Web UI: {forge.WebUrl}");
        Console.WriteLine($"Ingest TCP: {forge.TcpPort?.ToString() ?? "disabled"} | TLS-TCP: {forge.TlsTcpPort?.ToString() ?? "disabled"} | UDP: {forge.UdpPort?.ToString() ?? "disabled"} | IPC: {forge.IpcEndpoint ?? "disabled"} | Discover: {forge.DiscoveryPort?.ToString() ?? "disabled"} | OTLP gRPC: {forge.OtlpGrpcPort?.ToString() ?? "disabled"}");
        Console.WriteLine("Press Ctrl+C to stop.");

        if (open && !string.IsNullOrEmpty(forge.WebUrl))
        {
            try { Process.Start(new ProcessStartInfo { FileName = forge.WebUrl, UseShellExecute = true }); } catch { }
        }

        try
        {
            await Task.Delay(Timeout.Infinite, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }

        return 0;
    }

    private static async Task<int> RunTuiAsync(string[] args)
    {
        int tcpPort = ParseInt(args, "--tcp-port", 4560);
        int udpPort = ParseInt(args, "--udp-port", 4561);
        int webPort = ParseInt(args, "--web-port", 0);
        string? dataDir = ParseStringOrNull(args, "--data-dir");
        bool demo = HasFlag(args, "--demo");
        var files = GetAll(args, "--file");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = webPort > 0 ? webPort : null;
            o.TcpPort = tcpPort > 0 ? tcpPort : null;
            o.UdpPort = udpPort > 0 ? udpPort : null;
            o.DataDir = dataDir;
            o.WalCircularMaxBytes = ParseLong(args, "--circular-max-bytes", 0);
            o.WalWriterPriority = MapThreadPriority(ParseWriterPriority(args));
            o.CompressRotatedWalSegments = HasFlag(args, "--compress-wal");
            o.TailSamplingEnabled = HasFlag(args, "--tail-sample");
            ConfigureRedactionFromArgs(args, o.RedactionOptions);
            o.EmitDemoData = demo;
            o.TailFiles.AddRange(files);
        }, cts.Token).ConfigureAwait(false);

        var banner = $"TCP:{forge.TcpPort?.ToString() ?? "-"} UDP:{forge.UdpPort?.ToString() ?? "-"}";
        LogForgeTuiApp.Run(forge.Store, forge.FilterStore, new TuiOptions { StatusBanner = banner }, cts.Token);
        return 0;
    }

    private static async Task<int> RunMcpAsync(string[] args)
    {
        int tcpPort = ParseInt(args, "--tcp-port", 0);
        int udpPort = ParseInt(args, "--udp-port", 0);
        string? dataDir = ParseStringOrNull(args, "--data-dir");
        bool demo = HasFlag(args, "--demo");
        var files = GetAll(args, "--file");
        var artifactRoots = GetAll(args, "--artifact-root");
        bool strictArtifacts = HasFlag(args, "--strict-artifacts");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = null;
            o.TcpPort = tcpPort > 0 ? tcpPort : null;
            o.UdpPort = udpPort > 0 ? udpPort : null;
            o.DataDir = dataDir;
            o.WalCircularMaxBytes = ParseLong(args, "--circular-max-bytes", 0);
            o.WalWriterPriority = MapThreadPriority(ParseWriterPriority(args));
            o.AttachStaticLogger = false;
            o.EmitDemoData = demo;
            o.TailFiles.AddRange(files);
            ConfigureRedactionFromArgs(args, o.RedactionOptions);
        }, cts.Token).ConfigureAwait(false);

        var policy = new ArtifactPolicy { RequireAllowedRoots = strictArtifacts };
        policy.AllowedRoots.AddRange(artifactRoots);
        var server = new LogForgeMcpServer(forge.Store, policy);
        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        await server.RunStdioAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
        return 0;
    }

    private static void ConfigureRedactionFromArgs(string[] args, RedactionOptions opts)
    {
        var extraFields = GetAll(args, "--redact-field");
        var modeRaw = ParseStringOrNull(args, "--redact-mode");
        var key = ParseStringOrNull(args, "--redact-key");
        if (HasFlag(args, "--redact-secrets") || extraFields.Count > 0 || !string.IsNullOrWhiteSpace(modeRaw))
            opts.Enabled = true;
        if (!string.IsNullOrWhiteSpace(modeRaw))
        {
            opts.Mode = modeRaw.Trim().ToLowerInvariant() switch
            {
                "mask" => RedactionMode.Mask,
                "hmac" or "hmachash" => RedactionMode.HmacHash,
                _ => RedactionMode.Erase
            };
        }
        if (!string.IsNullOrWhiteSpace(key)) opts.HmacKey = key;
        foreach (var f in extraFields) opts.FieldPatterns.Add(f);
    }

    private static Task<int> RunDemoClientAsync(string[] args)
    {
        string host = ParseString(args, "--host", "127.0.0.1");
        int tcpPort = ParseInt(args, "--tcp-port", 4560);
        string? httpUrl = ParseStringOrNull(args, "--http-url");
        int count = ParseInt(args, "--count", 6);

        var tempDir = Path.Combine(Path.GetTempPath(), "LogForgeCliDemo");
        Directory.CreateDirectory(tempDir);
        var png = Path.Combine(tempDir, $"cli-shot-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.png");
        var trace = Path.Combine(tempDir, $"cli-trace-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.zip");
        DemoDataGenerator.CreateValidPng(png, 320, 180, 56, 189, 248);
        DemoDataGenerator.CreateValidPlaywrightTraceZip(trace, "run-cli-csharp", 101);

        Log.Configure(c =>
        {
            c.Application = "LogForge.Cli.Demo";
            c.Machine = "WIN-CSHARP-CLIENT";
            c.RunId = "run-cli-csharp";
            c.WriterThreadPriority = ParseWriterPriority(args);
            c.TcpEndpoint = string.IsNullOrWhiteSpace(httpUrl) ? $"{host}:{tcpPort}" : null;
            c.HttpEndpoint = httpUrl;
        });

        using (Log.Scope(("Language", "csharp"), ("PageId", "page-cli-1")))
        {
            for (int i = 0; i < count; i++)
            {
                using var stage = Log.Stage("CaptureClip", ("ClipNumber", 100 + i), ("RequestId", $"req-cs-{i}"));
                Thread.Sleep(15);
                if (i == 0)
                {
                    Log.Screenshot("C# StaticLogger captured screenshot", png, "C# Demo PNG", ("ClipNumber", 100 + i));
                    Log.PlaywrightTrace("C# StaticLogger recorded trace", trace, "C# Demo Trace", ("ClipNumber", 100 + i));
                }
                else if (i == count - 1)
                {
                    stage.Fail(new InvalidOperationException("Simulated C# stage failure"));
                }
            }
        }

        Log.Flush(TimeSpan.FromSeconds(5));
        Log.Shutdown();
        Console.WriteLine($"Sent C# StaticLogger demo batch ({count} stages + artifacts).");
        return Task.FromResult(0);
    }

    private static async Task<int> RunEmbeddedSampleAsync(string[] args)
    {
        int port = ParseInt(args, "--port", 5177);
        int durationSec = ParseInt(args, "--duration-sec", 0);

        await using var forge = await LogForgeEmbedded.StartAsync(o =>
        {
            o.WebPort = port;
            o.TcpPort = null;
            o.UdpPort = null;
            o.AttachStaticLogger = true;
        }).ConfigureAwait(false);

        using var loggerFactory = LoggerFactory.Create(b =>
        {
            b.SetMinimumLevel(LogLevel.Trace);
            b.AddLogForge(forge.Store, opt =>
            {
                opt.Application = "EmbeddedSample";
                opt.DefaultRunId = "run-embedded-01";
            });
        });

        var ilogger = loggerFactory.CreateLogger("EmbeddedSample.Worker");
        using (ilogger.BeginScope(new Dictionary<string, object?> { ["PageId"] = "page-embed-1" }))
        {
            ilogger.LogInformation("ILogger event for clip {ClipNumber} stage {Stage} in {ElapsedMs}ms", 77, "Init", 42.5);
        }

        var ts = new TraceSource("LiveBarn.Legacy", SourceLevels.All);
        ts.Listeners.Add(forge.CreateTraceListener("EmbeddedSample"));
        ts.TraceInformation("RunId=run-embedded-01 ClipNumber=77 Stage=LegacyTrace ElapsedMs=88.3");

        using (Log.Scope(("RunId", "run-embedded-01"), ("ClipNumber", 77), ("Language", "csharp")))
        using (var st = Log.Stage("EmbeddedStaticStage"))
        {
            await Task.Delay(25).ConfigureAwait(false);
            Log.Info("StaticLogger in-process message");
        }

        Console.WriteLine($"Embedded sample running at {forge.WebUrl} with {forge.Store.Count} events.");
        if (durationSec > 0)
        {
            await Task.Delay(TimeSpan.FromSeconds(durationSec)).ConfigureAwait(false);
        }
        else
        {
            Console.WriteLine("Press Enter to exit...");
            Console.ReadLine();
        }
        return 0;
    }

    private static int ParseInt(string[] args, string flag, int def)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase) && int.TryParse(args[i + 1], out int v))
                return v;
        return def;
    }

    private static long ParseLong(string[] args, string flag, long def)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase) && long.TryParse(args[i + 1], out long v))
                return v;
        return def;
    }

    private static LogWriterPriority ParseWriterPriority(string[] args)
    {
        var raw = ParseStringOrNull(args, "--writer-priority")
            ?? Environment.GetEnvironmentVariable("LOGFORGE_WRITER_PRIORITY")
            ?? "low";
        return LogConfig.ParseWriterPriority(raw, LogWriterPriority.Lowest);
    }

    private static ThreadPriority MapThreadPriority(LogWriterPriority p) => p switch
    {
        LogWriterPriority.Lowest => ThreadPriority.Lowest,
        LogWriterPriority.Normal => ThreadPriority.Normal,
        _ => ThreadPriority.BelowNormal
    };

    private static string ParseString(string[] args, string flag, string def) =>
        ParseStringOrNull(args, flag) ?? def;

    private static string? ParseStringOrNull(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));

    private static List<string> GetAll(string[] args, string flag)
    {
        var list = new List<string>();
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                list.Add(args[i + 1]);
        return list;
    }
}
