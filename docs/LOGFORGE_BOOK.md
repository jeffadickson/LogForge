# The LogForge Book
### Zero-Overhead Structured Logging, Telemetry, Forensics & Multi-Engine Observability (v2.0 / v3 Engines)

> **Interactive Companion:** Open [deep-dive.html](deep-dive.html) in any browser for a self-contained visual architecture explorer, live multi-language code emitter, `SharpUnits` query playground, cutting-edge anomaly/BM25/Flight-Recorder lab, and an embedded interactive LogForge GUI + DVR Time-Travel Replayer.

---

## Table of Contents
1. [Chapter 1 — Why LogForge Exists & The Zero-Overhead Philosophy](#chapter-1--why-logforge-exists--the-zero-overhead-philosophy)
2. [Chapter 2 — Architecture & Dual Native Engines (.NET 11 + Rust)](#chapter-2--architecture--dual-native-engines-net-11--rust)
3. [Chapter 3 — Quickstart & Installation Across Platforms](#chapter-3--quickstart--installation-across-platforms)
4. [Chapter 4 — C# StaticLogger & .NET Bridges (`ILogger<T>`, `TraceSource`)](#chapter-4--c-staticlogger--net-bridges)
5. [Chapter 5 — Rust, Python & C++20 Static SDKs](#chapter-5--rust-python--c20-static-sdks)
6. [Chapter 6 — Physical Telemetry with `SharpUnits`](#chapter-6--physical-telemetry-with-sharpunits)
7. [Chapter 7 — Query Language & Pipe Analytics Cookbook](#chapter-7--query-language--pipe-analytics-cookbook)
8. [Chapter 8 — Mastering the 4 GUIs & Interactive DEC-2026 TUI](#chapter-8--mastering-the-4-guis--interactive-dec-2026-tui)
9. [Chapter 9 — Transports & Multi-Machine Networking](#chapter-9--transports--multi-machine-networking)
10. [Chapter 10 — Cutting-Edge Forensics (Flight Recorder, `.lfcol`, Anomaly/BM25, DVR Replay)](#chapter-10--cutting-edge-forensics)
11. [Chapter 11 — AI-Assisted Debugging with the Built-In 10-Tool MCP Server](#chapter-11--ai-assisted-debugging-with-the-built-in-10-tool-mcp-server)
12. [Chapter 12 — Security, Hardening & Production Deployment Checklist](#chapter-12--security-hardening--production-deployment-checklist)

---

## Chapter 1 — Why LogForge Exists & The Zero-Overhead Philosophy

Traditional logging libraries fail in two opposite directions:
- **Heavy enterprise pipelines** (Elasticsearch, Seq, Grafana Loki, JVM Chainsaw) require Docker stacks, external databases, and gigabytes of RAM just to inspect logs from a local test rig or CI run.
- **Plain text / `TraceSource` / standard `ILogger`** still evaluate string interpolation and allocate objects on hot paths when disabled, lack structured `SharpUnits` physical units, and have no way to bind screenshots or Playwright traces to timeline events.

LogForge solves both with **zero external NuGet, pip, crate, C++, or CDN dependencies** and a **two-tier zero-overhead gate**:

### Tier 1 — Compile-Time Elimination (0 CPU Instructions)
When stripped at compile time, log statements vanish completely from the compiled binary:
- **C#:** `[Conditional("LOGFORGE_ENABLED")]` / `[Conditional("DEBUG")]`
- **Rust:** `--features disable_all`
- **C++20:** `#define LOGFORGE_DISABLED`
- **Python:** `if __debug__:` with `python -O`

### Tier 2 — Runtime Lock-Free Gate (~1–2 ns, 0 Heap Allocations)
Even when compiled in, LogForge automatically flips its lock-free atomic `_effectiveMinLevel` to `Off (99)` whenever `Enabled == false` **or** zero sinks/transports are attached:
- **C#:** `[InterpolatedStringHandler]`, `params ReadOnlySpan<LogField>`, and `readonly struct` `ScopeGuard` / `StageScope` allocate **0 bytes** on disabled calls (verified over 500k iterations with `GC.GetAllocatedBytesForCurrentThread() == 0`).
- **Rust & C++20:** `lf_*!` and `LOGFORGE_*` macros check the atomic minimum level **before** evaluating any message or field expressions.
- **Python:** Lazy `lambda:` message/value callables are never invoked when disabled.

---

## Chapter 2 — Architecture & Dual Native Engines (.NET 11 + Rust)

LogForge ships **two complete, wire-compatible collector & viewer engines**:
1. **`.NET 11` Engine** (`LogForge.Core`, `LogForge.Host`, `LogForge.Cli`, `LogForge.Desktop`, `LogForge.Tui`)
2. **`Rust` Engine** (`rust/logforge-viewer`, binary `logforge-rs`)

Both engines share:
- Identical canonical JSON/NDJSON schema (`SequenceId`, `TimestampUtc`, `Level`, `Logger`, `Message`, `Exception`, `RunId`, `Machine`, `Application`, `Stage`, `ElapsedMs`, `Properties`, `Artifacts`)
- Identical query DSL (`OR`, `-negation`, `regex:/.../i`, Thompson NFA in Rust, `SharpUnits` SI unit conversions)
- Identical 7-tab Web SPA (`index.html`), HTTP/SSE API, Prometheus `/metrics`, OTLP JSON/Protobuf `/v1/logs`, and 10-tool MCP server (`POST /mcp` and `mcp` stdio)
- Identical UDP LAN Discovery beacon (`LOGFORGE_DISCOVER_V1` on UDP `4562`)

---

## Chapter 3 — Quickstart & Installation Across Platforms

### Run the .NET 11 Engine
```powershell
# Standalone Web SPA + TCP:4560 + UDP:4561 + OTLP gRPC:4317 + LAN Discovery + Demo
dotnet run --project src/LogForge.Cli -- web --port 5177 --tcp-port 4560 --udp-port 4561 --otlp-grpc-port 4317 --discover --demo

# Native WPF Desktop GUI (Windows)
dotnet run --project src/LogForge.Desktop -- --tcp-port 4560 --udp-port 4561 --web-port 5177 --demo

# Interactive DEC-2026 Truecolor TUI
dotnet run --project src/LogForge.Cli -- tui --demo
```

### Run the Rust Engine
```powershell
# Standalone Web SPA + TCP:4560 + UDP:4561 + LAN Discovery + Demo
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- web --port 5178 --discover --demo

# Native Rust Desktop GUI (Win32+GDI on Windows, Cocoa+WKWebView on macOS)
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- gui --demo

# Interactive DEC-2026 Truecolor TUI
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- tui --demo
```

### Run the Native macOS SwiftUI App (macOS 13+)
```bash
swift run --package-path macos/LogForgeMac
# Or build a standalone LogForge.app bundle:
./macos/LogForgeMac/build-app.sh
```

---

## Chapter 4 — C# StaticLogger & .NET Bridges

### 4.1 Zero-Dependency Static Setup
```csharp
using LogForge.StaticLogger;

Log.Configure(c =>
{
    c.Application = "LiveBarn.Capture";
    c.Machine = Environment.MachineName;
    c.RunId = "run-2026-11-29-01";
    c.MinimumLevel = StaticLogLevel.Debug;
    c.ConsolePretty = true;
    c.IncludeCaller = true;
    c.TcpEndpoint = "127.0.0.1:4560";
});
Log.EnableBacktrace(capacity: 64, autoDumpOnError: true);
```

### 4.2 Structured Templates, Stages, Scopes & Evidence Artifacts
```csharp
using (Log.Stage("CaptureClip"))
using (Log.Bind(("RinkId", "rink-north-02"), ("ClipNumber", 42)))
{
    Log.InfoTemplate("Captured {FrameCount} frames for {RinkId}", 1800, "rink-north-02");
    Log.AttachScreenshot("artifacts/frame-42.png", label: "Before Upload");
    Log.Success("Clip upload verified");
}
```

### 4.3 Flagship Ergonomics: `Catch`, `EveryN`, `FirstN`, `Patch`, `Redact` & `RemoteLevelControl`
```csharp
// Loguru-style exception wrapper
Log.Catch(() => RiskyUpload(), rethrow: false);

// Rate-limited hot-loop logging (glog / zap style)
Log.EveryN(100, StaticLogLevel.Debug, "Heartbeat tick");
Log.FirstN(5, StaticLogLevel.Warn, "Initial warm-up retry");

// Record patcher + pino-style redaction
Log.AddPatcher(rec => rec.Set("DeploymentRing", "canary"));
Log.SetRedaction(enabled: true, mode: StaticRedactionMode.Mask, "password", "token", "secret");

// Live LOGFORGE_FILTER updates without process restart
Log.EnableRemoteLevelControl("http://127.0.0.1:5177/api/control/levels", TimeSpan.FromSeconds(2), application: "LiveBarn.Capture");
```

### 4.4 Embedding in Existing .NET Apps (`ILogger<T>` & `TraceSource`)
```csharp
await using var forge = await LogForgeEmbedded.StartAsync(o =>
{
    o.WebPort = 5177;
    o.TcpPort = 4560;
    o.DiscoveryPort = 4562;
    o.IpcEndpoint = "logforge";
});

builder.Logging.AddProvider(forge.CreateLoggerProvider());
traceSource.Listeners.Add(forge.CreateTraceListener("LegacyWorker"));
```

---

## Chapter 5 — Rust, Python & C++20 Static SDKs

### Queues and sinks

The SDK records the time of the call, even when the writer is busy. Ordinarily the call copies the values and the normal-priority writer redacts them, runs sinks and builds JSON. A patcher, backtrace or caller-thread sink can move work into the call. C# also snapshots mutable values there.

The queue reuses 64 KiB blocks. A record larger than a block gets a separate allocation. The default limits are 4 MiB of queued data and 1,048,576 records. The byte limit usually comes first. Each viewer connection has a separate sender and queue, so a slow viewer can fall behind while file output continues.

The default policy drops the oldest waiting records to make room. Choose `Wait` when every record matters. A full sender queue can then stall the writer and eventually the logging call. Neither policy guarantees delivery to a disconnected viewer.

A sink can still be running when the logging call returns. Flush and check for a timeout before reading the results. If the callback uses thread-local state, run it in the caller instead.

| SDK | Wait for space | Run a sink in the caller |
|---|---|---|
| C# | `WhenFull = LogWhenFull.Wait` | `Log.AddSink(sink, LogSinkThread.Caller)` |
| Rust | `when_full: WhenFull::Wait` | `Log::add_sink_on(SinkThread::Caller, level, None, sink)` |
| Python | `when_full="wait"` | `Log.add_sink(sink, thread="caller")` |
| C++ | `cfg.when_full = logforge::WhenFull::Wait` | Pass `logforge::SinkThread::Caller` as the fourth argument to `Log::add_sink` |

### 5.1 Rust (`sdks/rust/logforge`)
```rust
use logforge::{lf_every_n, lf_info, lf_success, Log, LogConfig, LogLevel};

fn main() {
    Log::configure(LogConfig {
        application: "RustEncoder".into(),
        run_id: Some("run-rs-01".into()),
        tcp_endpoint: Some("127.0.0.1:4560".into()),
        ..LogConfig::default()
    });
    {
        let _stage = Log::stage("EncodeH264", [("Camera", "cam-1")]);
        lf_info!("Frame encoded", "FrameId" => 42, "ElapsedMs" => 12.4);
        lf_every_n!(50, LogLevel::Debug, "Periodic status");
        lf_success!("Stream healthy");
    }
    Log::shutdown();
}
```

What still waits is written when `main` returns, also after a panic. On Windows, `std::process::exit` ends the program at once and loses it, so call `Log::shutdown()` before it.

### 5.2 Python (`sdks/python/logforge.py`)
```python
from logforge import Log

Log.configure(application="PyController", run_id="run-py-01", tcp_endpoint="127.0.0.1:4560", redact_mode="mask", redact_keys=("api_key",))
Log.enable_remote_level_control("http://127.0.0.1:5177/api/control/levels", application="PyController")

@Log.catch(reraise=False)
def process_clip(clip_id: int):
    with Log.stage("ProcessClip", ClipNumber=clip_id):
        Log.log_template("Info", "Processing clip {ClipNumber}", ClipNumber=clip_id)
        Log.quantity("SupplyVoltage", 3.31, "si.voltage", display_unit="V", standard_uncertainty=0.02)
        Log.success("Clip processed")
```

Python writer-thread sinks receive the same values as the file, so a date arrives as text and a tuple as a list. They require the C library, as do file, console and network outputs. Install with `pip install ./sdks/python` or run `python sdks/c/build.py --local` to use the checkout directly. Caller-thread sinks work without the library.

### 5.3 C++20 (`sdks/cpp/include/logforge.hpp`)
```cpp
#include "logforge.hpp"

int main() {
    logforge::LogConfig cfg;
    cfg.application = "CppMotorCtrl";
    cfg.when_full = logforge::WhenFull::Wait;
    cfg.tcp_endpoint = "127.0.0.1:4560";
    logforge::Log::configure(cfg);
    {
        auto stage = logforge::Log::stage("ServoLoop");
        logforge::Log::quantity("SupplyVoltage", 24.1, "si.voltage", "V");
        LOGFORGE_EVERY_N(logforge::LogLevel::Debug, 100, "Encoder tick");
        LOGFORGE_SUCCESS("Homing complete");
    }
    logforge::Log::shutdown();
}
```

### 5.4 Any language that can call C (`sdks/c`)
[`logforge_c.h`](../sdks/c/include/logforge_c.h) offers the C++ version as a shared or static library with plain C functions. `python sdks/c/build.py` builds it for Windows, Linux and macOS, on Intel/AMD and ARM.

---

## Chapter 6 — Physical Telemetry with `SharpUnits`

All four SDKs emit canonical `SharpUnits.SemanticQuantityRecord` JSON envelopes:
```json
{
  "version": 1,
  "kind": "si.voltage",
  "siValue": 3.31,
  "displayUnit": "V",
  "standardUncertainty": 0.02
}
```
Both `.NET 11` and `Rust` convert units automatically during filtering and pipe aggregations:
- `SupplyVoltage>3000mV` matches `3.31 V` (converts `3000mV` → `3.0 V` SI)
- `RailCurrent>=400mA` matches `0.42 A`
- `ElapsedMs>0.5s` converts `0.5s` → `500ms`
- `has:quantity` filters events carrying physical measurements
- `kind:si.voltage` selects all voltage telemetry across property names
- In the **Timeline** tab (Web SPA & WPF Desktop), any `SharpUnits` property can be plotted directly on the synchronized time-series graph.

---

## Chapter 7 — Query Language & Pipe Analytics Cookbook

### Filter Predicates
| Syntax | Meaning | Example |
|---|---|---|
| Bare text | Case-insensitive substring across message, exception, logger, stage, properties | `timeout` |
| `Field=Val`, `!=`, `>`, `>=`, `<`, `<=`, `~` | Structured field or property comparison | `ClipNumber=42 ElapsedMs>500` |
| `OR` | Logical disjunction | `level>=error OR ElapsedMs>1s` |
| `-Predicate` | Negation | `-Logger~HealthCheck` |
| `regex:/pattern/i` | Linear-time Thompson NFA regex (Rust) / compiled regex (.NET) | `regex:/clip-[a-f0-9]{4}/i` |
| `has:screenshot`, `has:trace`, `has:quantity` | Artifact or telemetry presence | `has:screenshot level>=warn` |
| `kind:<si.kind>` | `SharpUnits` physical dimension filter | `kind:si.temperature` |

### Pipe Analytics (`| stats`, `| top`, `| sort`, `| limit`, `| where`)
```text
# Stage latency distribution (count, mean, P95, P99)
| stats count(), avg(ElapsedMs), p95(ElapsedMs), p99(ElapsedMs) by Stage | sort p95 desc

# Error rate over 1-minute time buckets (auto-renders SVG line chart)
level>=warn | stats count() by time(1m)

# Top noisy loggers
| top 10 Logger

# SharpUnits average bus voltage per machine, highlighting brownouts
has:quantity | stats avg(SupplyVoltage), min(SupplyVoltage) by Machine | where min<3.1
```

---

## Chapter 8 — Mastering the 4 GUIs & Interactive DEC-2026 TUI

1. **7-Tab Web SPA** (`http://127.0.0.1:5177` / `:5178`):
   - `Events` (50k-row virtualized grid, pause+buffer, PNG lightbox, `playwright show-trace`), `Waterfall & Diff`, `Timeline` (latency + `SharpUnits` + PNG filmstrip), `Patterns`, `BubbleUp`, `Analytics`, `Alerts & Control`.
2. **WPF Native Desktop GUI (Windows)**:
   - Hardware DirectWrite ClearType text, recycling pixel-scroll `DataGrid`, Machine/Run tree, right-click context menu (`Filter by RunId`, `Filter by Stage`, `Exclude Logger`, `Set Δanchor`), persistent triage notes, custom row color rules, and all v2 analysis tabs.
3. **Native Rust Desktop GUI (`logforge-rs gui`)**:
   - Zero external crates! Double-buffered Win32+GDI dark-mode desktop window on Windows (with dirty-frame sequence gating + cached GDI brush palette), native Cocoa `NSWindow` + `WKWebView` on macOS, chromeless app launcher on Linux.
4. **Native macOS SwiftUI App (`macos/LogForgeMac`)**:
   - `NavigationSplitView`, Metal-backed `Canvas(rendersAsynchronously: true)` sparkline & timeline, `.lfpack` `NSSavePanel` export, local `logforge-rs` auto-spawn, and `Cmd+1..8` menu shortcuts.
5. **DEC-2026 Truecolor TUI (`.NET` & `Rust`)**:
   - Wraps frames in **DECSET 2026 Synchronized Output** (`\x1b[?2026h` … `\x1b[?2026l`) + unchanged-frame skip for tear-free GPU terminal rendering (Ghostty, WezTerm, Kitty, Alacritty, Windows Terminal).
   - Hotkeys: `/` search, `Space` pause, `f` follow, `b` bookmark, `u`/`U` next/prev bookmark, `e`/`E` next/prev error, `t` cycle `Δt`, `v` waterfall, `p` patterns, `s` saved filters.

---

## Chapter 9 — Transports & Multi-Machine Networking

| Transport | Flag / Port | Best For |
|---|---|---|
| **TCP** | `--tcp-port 4560` | Reliable streaming of NDJSON, CLEF, `logfmt`, Syslog, Chainsaw XML |
| **TLS-over-TCP (`tcps://`)** | `--tls-tcp-port 4563 --tls-cert <pfx>` | Encrypted raw TCP over untrusted networks (.NET 11) |
| **UDP** | `--udp-port 4561` | Zero-backpressure fire-and-forget datagrams |
| **HTTP / HTTPS / OTLP** | `--port 5177`, `--otlp-grpc-port 4317` | Web API, `/v1/logs` (OTLP JSON/Protobuf), `/ingest/clef`, Prometheus `/metrics` |
| **LAN Auto-Discovery** | `--discover` (`UDP:4562`) & `discover` CLI | Zero-config collector discovery across an Ethernet subnet |
| **Named Pipes / Unix Sockets** | `--ipc logforge` | Clean same-machine IPC (`\\.\pipe\logforge` or `/tmp/logforge.sock`) |
| **Shared-Memory Ring Buffer** | `SharedMemoryRingTransport` | Sub-microsecond lock-free circular IPC (`LFRM` binary header) |
| **Serial / UART** | `--serial COM3@115200` | Microcontroller/embedded firmware logs (ESP32, STM32, Arduino, FTDI) |
| **File & `.gz` Tailing** | `--file app.ndjson` | Live tailing with rotation/truncation detection & Bloom-indexed WAL |

---

## Chapter 10 — Cutting-Edge Forensics

- **Distributed Black-Box Flight Recorder (`POST /api/flight-recorder/trigger`, `GET /api/flight-recorder/status`):** Bumps a global trigger epoch, broadcasts `logforge.flightrecorder.dump.v1` on LAN UDP `4564` so fleet nodes dump their in-RAM `Trace` backtrace buffers, and optionally writes an automatic `.lfpack` bundle.
- **CLP-Inspired Columnar Codec (`GET /api/export/columnar`, `.lfcol`):** Splits messages into template + variable columns, dictionary-encodes repeated `Logger`/`Machine`/`RunId`/`Stage`, and delta-encodes timestamps for compact lossless archival.
- **EWMA Change-Point Anomaly Detection (`GET /api/analyze/anomalies?z=2.5`):** Tracks per-stage EWMA mean & variance over `ElapsedMs` and `SharpUnits` telemetry to catch latency or voltage regressions automatically.
- **BM25 + 3-Gram Jaccard Event Similarity (`GET /api/analyze/similar?seq=...`):** Finds structurally and textually similar events across the buffer without any external vector DB or LLM call.
- **Incident DVR Time-Travel Replay (`POST /api/replay`, `replay` CLI):** Replays `.lfpack`, `.lfcol`, `.ndjson`, or `.ndjson.gz` files at `0x` (instant), `1x` (real-time), or `10x` fast-forward into a live viewer.

---

## Chapter 11 — AI-Assisted Debugging with the Built-In 10-Tool MCP Server

Connect Claude Code, Cursor, Antigravity, or any MCP client via **Streamable HTTP** (`POST /mcp`) or **stdio** (`logforge mcp` / `logforge-rs mcp`):

| # | Tool | Purpose |
|---|---|---|
| 1 | `query_logs` | Filter events using full LogForge query syntax (`SharpUnits`, regex, `OR`) |
| 2 | `run_pipe_query` | Run pipe aggregations (`| stats ... by ... | top | sort | where`) |
| 3 | `get_error_summary` | Summarize errors/fatals and failure clusters |
| 4 | `get_patterns` | Drain3-lite pattern mining + `isNew` flagging |
| 5 | `bubble_up` | Jensen-Shannon + L1 root-cause divergence vs baseline |
| 6 | `get_run_waterfall` | Stage/span Gantt waterfall + dead-air gap detection |
| 7 | `diff_runs` | Run-vs-Run latency & error regression diff |
| 8 | `get_artifact_metadata` | Inspect screenshots, Playwright traces & `ArtifactPolicy` status |
| 9 | `investigate_incident` | **One-call automated root-cause dossier** (change-points + BubbleUp + patterns + causal trace edges) |
| 10 | `find_similar_events` | **BM25 + 3-gram Jaccard** similarity search for a target `SequenceId` |

---

## Chapter 12 — Security, Hardening & Production Deployment Checklist

1. **Always set `--api-token <secret>` when binding `--bind 0.0.0.0`** (collectors refuse non-loopback binds without a token unless `--allow-insecure-remote` is explicitly passed).
2. **Restrict `--cors-origin` and `--artifact-root ... --strict-artifacts`** so artifact endpoints never traverse outside approved directories or follow malicious symlinks.
3. **Enable PII & Secret Redaction** (`--redact-secrets --redact-mode mask` or `hmac --redact-key <secret>`) to scrub GitHub PATs, JWTs, AWS keys, and sensitive properties before WAL persistence.
4. **Enable WAL Indexing, Compression & Tail-Sampling** (`--data-dir ./wal --compress-wal --tail-sample`) for bounded disk usage that always retains Error/slow runs.
5. **Scrape `/metrics`** with Prometheus to monitor `logforge_events_ingested_total`, `logforge_dropped_oversized_total`, and `logforge_active_connections`.
