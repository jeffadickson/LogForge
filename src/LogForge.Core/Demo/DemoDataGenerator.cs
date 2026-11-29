using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Text;
using LogForge.Core.Models;
using LogForge.Core.Storage;
using LogForge.Core.Units;

namespace LogForge.Core.Demo;

/// <summary>
/// Generates realistic multi-machine LiveBarn structured demo events along with
/// genuine PNG screenshots and Playwright trace .zip files (zero external dependencies).
/// </summary>
public static class DemoDataGenerator
{
    public static IReadOnlyList<LogEvent> EmitDemoBurst(LogEventStore store, string? artifactDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        var dir = artifactDirectory ?? Path.Combine(Path.GetTempPath(), "LogForgeDemo");
        Directory.CreateDirectory(dir);

        var png1 = Path.Combine(dir, $"livebarn-clip-42-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.png");
        var png2 = Path.Combine(dir, $"livebarn-clip-43-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.png");
        var trace1 = Path.Combine(dir, $"livebarn-trace-42-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.zip");

        CreateValidPng(png1, 320, 180, accentR: 56, accentG: 189, accentB: 248);
        CreateValidPng(png2, 320, 180, accentR: 248, accentG: 113, accentB: 113);
        CreateValidPlaywrightTraceZip(trace1, "run-livebarn-001", 42);

        var now = DateTimeOffset.UtcNow;
        var batch = new List<LogEvent>
        {
            new()
            {
                TimestampUtc = now.AddSeconds(-6),
                Level = LogSeverity.Info,
                Logger = "LiveBarn.Orchestrator",
                Message = "Initialized Playwright browser context for rink capture",
                RunId = "run-livebarn-001",
                Machine = "WIN-CAPTURE-01",
                Application = "LiveBarn.Worker",
                ProcessId = 4120,
                ThreadId = 1,
                Stage = "BrowserInit",
                ElapsedMs = 185.4,
                Properties = Props(("PageId", "page-rink-a"), ("RequestId", "req-1001"), ("ClipNumber", 42), ("Language", "csharp"))
            },
            new()
            {
                TimestampUtc = now.AddSeconds(-5),
                Level = LogSeverity.Debug,
                Logger = "LiveBarn.Navigation",
                Message = "Navigated to stream playback page",
                RunId = "run-livebarn-001",
                Machine = "WIN-CAPTURE-01",
                Application = "LiveBarn.Worker",
                ProcessId = 4120,
                ThreadId = 7,
                Stage = "Navigate",
                ElapsedMs = 412.8,
                Properties = Props(("PageId", "page-rink-a"), ("RequestId", "req-1002"), ("ClipNumber", 42), ("Url", "https://livebarn.example/rink/12"))
            },
            new()
            {
                TimestampUtc = now.AddSeconds(-4),
                Level = LogSeverity.Info,
                Logger = "LiveBarn.Capture",
                Message = "Captured clip 42 screenshot and Playwright trace",
                RunId = "run-livebarn-001",
                Machine = "WIN-CAPTURE-01",
                Application = "LiveBarn.Worker",
                ProcessId = 4120,
                ThreadId = 7,
                Stage = "CaptureClip",
                ElapsedMs = 264.1,
                Properties = Props(
                    ("PageId", "page-rink-a"),
                    ("RequestId", "req-1003"),
                    ("ClipNumber", 42),
                    ("Resolution", "1920x1080"),
                    ("SupplyVoltage", new UnitQuantity(1, "si.voltage", 3.31, "V", 0.01)),
                    ("RailCurrent", new UnitQuantity(1, "si.current", 0.42, "A", 0.005))),
                Artifacts =
                [
                    new LogArtifact(LogArtifact.KindScreenshot, png1, "Clip 42 Frame", "image/png"),
                    new LogArtifact(LogArtifact.KindPlaywrightTrace, trace1, "Clip 42 Playwright Trace", "application/zip")
                ]
            },
            new()
            {
                TimestampUtc = now.AddSeconds(-3),
                Level = LogSeverity.Warn,
                Logger = "LiveBarn.Transcoder",
                Message = "HLS segment download exceeded 500ms budget",
                RunId = "run-livebarn-002",
                Machine = "WIN-CAPTURE-02",
                Application = "LiveBarn.Transcoder",
                ProcessId = 8892,
                ThreadId = 14,
                Stage = "DownloadSegment",
                ElapsedMs = 742.9,
                Properties = Props(("PageId", "page-rink-b"), ("RequestId", "req-2001"), ("ClipNumber", 43), ("RetryCount", 1), ("Language", "python"))
            },
            new()
            {
                TimestampUtc = now.AddSeconds(-2),
                Level = LogSeverity.Error,
                Logger = "LiveBarn.Capture",
                Message = "Video element stalled waiting for keyframe on Clip 43",
                Exception = "System.TimeoutException: WaitForFunctionAsync timed out after 1500ms at LiveBarn.Capture.ClipRecorder.WaitForKeyframeAsync()",
                RunId = "run-livebarn-002",
                Machine = "WIN-CAPTURE-02",
                Application = "LiveBarn.Transcoder",
                ProcessId = 8892,
                ThreadId = 14,
                Stage = "WaitForKeyframe",
                ElapsedMs = 1502.3,
                Properties = Props(("PageId", "page-rink-b"), ("RequestId", "req-2002"), ("ClipNumber", 43), ("BitrateKbps", 0)),
                Artifacts =
                [
                    new LogArtifact(LogArtifact.KindScreenshot, png2, "Clip 43 Timeout Frame", "image/png")
                ]
            },
            new()
            {
                TimestampUtc = now.AddSeconds(-1),
                Level = LogSeverity.Info,
                Logger = "LiveBarn.Uploader",
                Message = "Uploaded clip 42 manifest and verified checksum",
                RunId = "run-livebarn-001",
                Machine = "WIN-CAPTURE-01",
                Application = "LiveBarn.Worker",
                ProcessId = 4120,
                ThreadId = 9,
                Stage = "UploadManifest",
                ElapsedMs = 95.6,
                Properties = Props(("PageId", "page-rink-a"), ("RequestId", "req-1004"), ("ClipNumber", 42), ("Bytes", 1482904))
            }
        };

        return store.AppendRange(batch);
    }

    private static IReadOnlyDictionary<string, object?> Props(params (string Key, object? Value)[] pairs)
    {
        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in pairs) dict[k] = v;
        return new ReadOnlyDictionary<string, object?>(dict);
    }

    /// <summary>
    /// Writes a standards-compliant 24-bit RGB PNG using System.IO.Compression.ZLibStream.
    /// </summary>
    public static void CreateValidPng(string path, int width, int height, byte accentR, byte accentG, byte accentB)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        int stride = 1 + (width * 3);
        var raw = new byte[stride * height];
        for (int y = 0; y < height; y++)
        {
            int rowStart = y * stride;
            raw[rowStart] = 0; // Filter type 0 (None)
            for (int x = 0; x < width; x++)
            {
                int px = rowStart + 1 + (x * 3);
                bool border = x < 4 || y < 4 || x >= width - 4 || y >= height - 4;
                bool banner = y is >= 24 and < 52 && x is >= 20 and < 260;
                bool grid = (x % 32 == 0) || (y % 32 == 0);
                if (border || banner)
                {
                    raw[px] = accentR;
                    raw[px + 1] = accentG;
                    raw[px + 2] = accentB;
                }
                else if (grid)
                {
                    raw[px] = 38;
                    raw[px + 1] = 48;
                    raw[px + 2] = 66;
                }
                else
                {
                    raw[px] = 15;
                    raw[px + 1] = 23;
                    raw[px + 2] = 42;
                }
            }
        }

        byte[] compressed;
        using (var ms = new MemoryStream())
        {
            using (var zlib = new ZLibStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            {
                zlib.Write(raw, 0, raw.Length);
            }
            compressed = ms.ToArray();
        }

        using var fs = File.Create(path);
        // PNG signature
        fs.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        // IHDR
        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // color type: RGB
        ihdr[10] = 0;
        ihdr[11] = 0;
        ihdr[12] = 0;
        WritePngChunk(fs, "IHDR"u8, ihdr);
        WritePngChunk(fs, "IDAT"u8, compressed);
        WritePngChunk(fs, "IEND"u8, ReadOnlySpan<byte>.Empty);
    }

    private static void WritePngChunk(Stream s, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);
        s.Write(lenBuf);
        s.Write(type);
        s.Write(data);

        uint crc = 0xFFFFFFFFu;
        crc = UpdateCrc32(crc, type);
        crc = UpdateCrc32(crc, data);
        crc ^= 0xFFFFFFFFu;

        Span<byte> crcBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBuf, crc);
        s.Write(crcBuf);
    }

    private static uint UpdateCrc32(uint crc, ReadOnlySpan<byte> bytes)
    {
        foreach (byte b in bytes)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }
        return crc;
    }

    public static void CreateValidPlaywrightTraceZip(string path, string runId, int clipNumber)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        if (File.Exists(path)) File.Delete(path);
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        var entry = zip.CreateEntry("trace.trace");
        using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
        writer.WriteLine($"{{\"type\":\"context-options\",\"version\":6,\"browserName\":\"chromium\",\"title\":\"{runId} clip {clipNumber}\"}}");
        writer.WriteLine($"{{\"type\":\"before\",\"callId\":\"call@1\",\"apiName\":\"page.goto\",\"params\":{{\"url\":\"https://livebarn.example/clip/{clipNumber}\"}}}}");
        writer.WriteLine($"{{\"type\":\"after\",\"callId\":\"call@1\"}}");
    }
}
