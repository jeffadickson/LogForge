# LogForge

**LogForge** is a flagship Apache Chainsaw-style structured logging collector and live viewer suite built with **zero external NuGet, pip, crate, C++, or CDN dependencies**.

It ships **two complete, wire-compatible viewer & collector engines** — **.NET 11** and **Rust** — sharing the same canonical NDJSON, Apache Chainsaw XML (`<log4j:event>`), and OTLP/HTTP JSON (`/v1/logs`) protocols, plus zero-overhead static-only structured logger SDKs for **C#**, **Rust**, **Python**, and **C++20** with first-class **`SharpUnits`** physical quantity support.

> **Interactive Deep Dive & Live Browser Sandbox:** Open [docs/deep-dive.html](docs/deep-dive.html) directly in any browser for the visual architecture diagram, zero-overhead simulator, `SharpUnits` query playground, copyable multi-language snippets, and a full client-side LogForge viewer sandbox.

---

## Why LogForge Is Useful — And Why It's Best-in-Class

| Capability | Plain Text / `TraceSource` | Apache Chainsaw | Seq / OpenTelemetry | lnav | **LogForge (.NET 11 + Rust)** |
|---|---|---|---|---|---|
| **Zero-overhead when disabled** | String formatting still runs | N/A (viewer only) | App-side SDK dependent | N/A | **Tier 1 compile-time + Tier 2 ~1–2 ns, 0-alloc runtime gate** |
| **Embeddable in-process** | File/console only | Standalone Java Swing | External Docker/server | Standalone CLI | **1–3 lines in .NET 11 (`LogForgeEmbedded`) & Rust (`LogForgeEmbedded`)** |
| **Pause without dropping events** | No | Partial | Polling only | Scrollback | **Live `PAUSED (+N buffered)` with seamless catch-up** |
| **Screenshots & Playwright traces** | File paths in text | No | External links | No | **Inline PNG preview + lightbox + 1-click `playwright show-trace`** |
| **Physical unit-aware queries (`SharpUnits`)** | No | No | No | No | **`SupplyVoltage>3000mV`, `ElapsedMs>0.5s`, `kind:si.voltage`** |
| **Cross-language static SDKs** | .NET only | log4j / log4net XML | Vendor SDKs | N/A | **4 zero-dep static SDKs (C#, Rust, Python, C++20)** |
| **Zero external dependencies** | Built-in | Heavy JVM | Heavy external DB | Native C++ | **100% self-contained (.NET 11 SDK / Rust stdlib / Python stdlib / C++20)** |

### What Makes LogForge Stand Out
1. **True Zero-Performance-Hit Instrumentation**: Leave rich telemetry (`Log.Debug($"...")`, `lf_debug!`, `LOGFORGE_DEBUG`, `Log::stage`) everywhere in hot paths. When logging is disabled—or when no viewer/sink is attached—LogForge short-circuits on a single lock-free atomic check (`0` heap allocations in C#/Rust/C++ and `0` argument evaluations via `[InterpolatedStringHandler]` and macro guards).
2. **Evidence-First Debugging**: Built for automation, robotics, and capture pipelines (such as LiveBarn) where every event needs `RunId`, `Machine`, `Stage`, `ElapsedMs`, physical quantities (`SharpUnits`), PNG screenshots, and Playwright `.zip` traces linked right inside the inspector.
3. **Dual Native Engines**: Embed directly inside `.NET 11` apps (with `ILogger<T>`, `TraceSource`, WPF `LogViewerControl`, and Web SPA) **or** embed/deploy the single-binary Rust engine (`logforge-rs` with Truecolor TUI and multithreaded HTTP/SSE Web SPA) with identical wire compatibility.

---

## Zero-Overhead Architecture

- **Tier 1 (Compile-Time, 0 CPU instructions)**:
  - C#: `[Conditional("LOGFORGE_ENABLED")]` / `[Conditional("DEBUG")]`
  - Rust: `--features disable_all`
  - C++20: `#define LOGFORGE_DISABLED`
  - Python: `if __debug__:` + `python -O`
- **Tier 2 (Runtime Toggleable, ~1–2 ns, 0 Allocations)**:
  - Lock-free atomic `_effectiveMinLevel` automatically switches to `Off (99)` whenever `Enabled == false` **or** zero sinks/transports are attached.
  - C# `[InterpolatedStringHandler]`, `params ReadOnlySpan<...>`, and `readonly struct` `ScopeGuard` / `StageScope` allocate **0 bytes** on disabled calls (`GC.GetAllocatedBytesForCurrentThread() == 0` verified over 100k iterations).
  - Rust `lf_*!` and C++20 `LOGFORGE_*` macros evaluate the atomic check before evaluating message/field expressions.

---

## Flagship Static Logger Features (`C#`, `Rust`, `Python`, `C++20`)

Every LogForge static SDK unifies ergonomic highlights from **Loguru**, **spdlog**, **.NET `LogBuffering`**, **pino**, **glog**, **zap**, and **Rust `tracing`**:

| Feature | Inspiration | C# (`Log`) | Rust (`logforge`) | Python (`logforge`) | C++20 (`logforge.hpp`) |
|---|---|---|---|---|---|
| **Child / Bound Loggers** | Loguru `bind`, pino child | `Log.Bind(...)` / `BoundLogger` | `Log::bind(...)` / `BoundLogger` | `Log.bind(...)` / `BoundLogger` | `Log::bind(...)` / `BoundLogger` |
| **Exception Catching** | Loguru `catch` | `Log.Catch` / `CatchAsync` | `catch_result`, `catch_unwind`, `lf_catch!` | `@Log.catch` (sync, `async`, `with`) | `Log::catch_call`, `catch_or`, `LOGFORGE_CATCH` |
| **Record Patchers** | Loguru `patch`, structlog | `AddPatcher` / `ClearPatchers` | `add_patcher` / `clear_patchers` | `Log.patch(...)` | `add_patcher` / `clear_patchers` |
| **Module / `EnvFilter`** | Loguru `enable`/`disable`, `tracing` | `Enable` / `Disable` / `FilterSpec` (`LOGFORGE_FILTER`) | `enable` / `disable` / `set_filter_spec` | `enable` / `disable` / `set_filter_spec` | `enable` / `disable` / `set_filter_spec` |
| **Filtered Indexed Sinks** | Loguru `add(filter, level)` | `AddFilteredSink` / `RemoveSink` | `add_sink_filtered` / `remove_sink` | `add_sink(..., filter=)` / `remove_sink_by_id` | `add_sink(fn, min, filter)` / `remove_sink` |
| **Backtrace Ring Buffer** | `spdlog`, `.NET LogBuffering` | `EnableBacktrace` / `DumpBacktrace` (auto on Error/Fatal) | `enable_backtrace` / `dump_backtrace` | `enable_backtrace` / `dump_backtrace` | `enable_backtrace` / `dump_backtrace` |
| **Secret / PII Redaction** | `pino` redaction | `RedactEnabled` / `RedactKeys` -> `"[REDACTED]"` | `redact_enabled` / `redact_keys` | `redact_enabled` / `redact_keys` | `redact_enabled` / `redact_keys` |
| **Log Rate / Burst Sampling** | `glog`, `zap` | `EveryN` / `FirstN` + `SamplingInitial`/`Thereafter` | `lf_every_n!` / `lf_first_n!` + 1s `zap` sampler | `every_n` / `first_n` + 1s `zap` sampler | `LOGFORGE_EVERY_N` / `LOGFORGE_FIRST_N` + `zap` sampler |
| **Retention & Compression** | Loguru file lifecycle | `FileRetentionCount`, `.gz` rotation | `file_retention` pruning | `file_retention`, `.gz` / `.zip` compression | `file_retention` pruning |
| **Pretty Console & Caller** | Loguru color & `opt()` | `ConsolePretty`, `WithCaller`, `Success` | `console_pretty`, `lf_success!`, `module_path!`/`line!` | `opt(depth, lazy, diagnose)`, `console_pretty`, `success`, `await complete()` | `console_pretty`, `with_caller` (`std::source_location`), `success` / `LOGFORGE_SUCCESS` |

---

## `SharpUnits` Physical Quantity Support

All four static SDKs emit canonical `SharpUnits.SemanticQuantityRecord` (`version: 1`, `kind`, `siValue`, `displayUnit`, `standardUncertainty`) envelopes, and both the **.NET 11** and **Rust** query engines plus the **Web SPA** perform unit-aware conversions:
- `SupplyVoltage>3000mV` (compares against `siValue = 3.31 V`)
- `RailCurrent>=400mA` (compares against `siValue = 0.42 A`)
- `ElapsedMs>0.5s` (converts `0.5s` -> `500ms`)
- `has:quantity` and `kind:si.voltage`
- Strongly-typed C# adapter in [LogSharpUnits.cs](src/LogForge.SharpUnits/LogSharpUnits.cs) (supports wire-compatible `QuantitySpec` standalone, and direct `SharpUnits.Quantity` / `Measurement` / `SemanticQuantity` overloads when built with `-p:SharpUnitsProjectPath=...` or `-p:SharpUnitsDllPath=...`).

---

## Quickstart

### Rust Flagship Viewer & Collector
```powershell
# Standalone Hardened Web Viewer (TCP:4560, UDP:4561, HTTP/SSE + Prometheus /metrics + OTLP JSON/Protobuf:5178)
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- web --port 5178 --data-dir ./wal-rs --demo

# Remote bind with Bearer Auth, CORS, LAN Auto-Discovery, Local IPC & Serial/UART
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- web --bind 0.0.0.0 --port 5178 --api-token secret --cors-origin https://console.local --discover --ipc logforge --serial COM3@115200

# Discover active LogForge collectors on the Ethernet LAN
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- discover

# Pretty Truecolor Interactive TUI
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- tui --data-dir ./wal-rs --demo

# Zero-Dependency Native Rust Desktop GUI (Win32+GDI on Windows, Cocoa+WKWebView on macOS)
cargo run --manifest-path rust/logforge-viewer/Cargo.toml -- gui --tcp-port 4560 --udp-port 4561 --web-port 5178 --demo

# Parallel Fuzz & Live Soak (Rust)
cargo run --release --bin logforge_fuzz --manifest-path rust/logforge-viewer/Cargo.toml -- 60
```

### .NET 11 Viewer & Desktop GUI
```powershell
# Standalone Hardened Web Viewer (+ HTTP/2 OTLP gRPC :4317, TLS-TCP :4563, LAN Discovery, Named Pipes/Unix IPC, Serial/UART & Disk WAL)
dotnet run --project src/LogForge.Cli -- web --port 5177 --tcp-port 4560 --tls-tcp-port 4563 --udp-port 4561 --otlp-grpc-port 4317 --discover --ipc logforge --data-dir ./wal-net --demo

# Interactive TUI
dotnet run --project src/LogForge.Cli -- tui --tcp-port 4560 --udp-port 4561 --data-dir ./wal-net --demo

# Native WPF Desktop GUI (Full v2 Parity: Sparkline, Waterfall & Diff, Timeline, Patterns, BubbleUp, Analytics, Alerts & Control)
dotnet run --project src/LogForge.Desktop -- --tcp-port 4560 --udp-port 4561 --web-port 5177 --demo

# Native macOS SwiftUI Desktop GUI (macOS 13+, zero external Swift packages)
# swift run --package-path macos/LogForgeMac   (or ./macos/LogForgeMac/build-app.sh for LogForge.app)

# Parallel Fuzz & Live Soak (.NET 11)
dotnet run --project tests/LogForge.Tests -c Release -- --fuzz-seconds 60
```

---

## Flagship v2 Capabilities (v2.0)

LogForge v2 extends both the **.NET 11** and **Rust** engines, Web SPA (7 tabs), TUI, Desktop, and all 4 static SDKs while remaining **100% zero-dependency**:

- **7-Tab Unified Web SPA**: `Events`, `Waterfall & Diff` (Run/Stage Gantt & regression diff), `Timeline` (synchronized latency/`SharpUnits` plots + PNG filmstrip), `Patterns` (Drain3-lite clustering & `isNew` flagging), `BubbleUp` (Honeycomb-style root-cause divergence), `Analytics` (pipe language: `| stats ... by ..., time(1m) | top | sort | limit | where`), and `Alerts & Control` (live alert rules + SSE/webhooks, `.lfpack` ZIP bundle export, live remote `LOGFORGE_FILTER` control).
- **Built-In Zero-Dep MCP Server (`POST /mcp` & `mcp` stdio subcommand)**: Exposes 8 tools (`query_logs`, `run_pipe_query`, `get_error_summary`, `get_patterns`, `bubble_up`, `get_run_waterfall`, `diff_runs`, `get_artifact_metadata`) directly to AI coding agents.
- **Universal Auto-Ingestion & Privacy**: Serilog CLEF (`@tr`/`@sp`/`@mt` rendering), `logfmt`, RFC 5424/3164 Syslog (`<PRI>`), `.gz` file tailing, and `Erase`/`Mask`/`HmacHash` PII & secret scanning (`--redact-secrets --redact-mode mask|hmac`).
- **Compressed Indexed WAL**: Per-segment `.idx.json` + 64-bit token Bloom filter sidecars, `.ndjson.gz` rotation (`.NET --compress-wal`), and tail-sampled compaction (`--tail-sample`).
- **SDK v2 Upgrades**: C# `Utf8FastJsonWriter`, C++20 lock-free `SpscRingBuffer` (`deferred_async`), structured message templates (`InfoTemplate`/`log_template`), HMAC/Mask redaction, and live remote level control across C#, Rust, Python, and C++20.

See **[docs/FLAGSHIP_V2_FEATURES.md](docs/FLAGSHIP_V2_FEATURES.md)** for full API routes, MCP client config, CLI flags, and SDK details.

---

## Documentation & Next Steps
- **Flagship v2 Guide**: [docs/FLAGSHIP_V2_FEATURES.md](docs/FLAGSHIP_V2_FEATURES.md)
- **Interactive Deep Dive & Browser Sandbox**: [docs/deep-dive.html](docs/deep-dive.html)
- **Architecture, Rust vs. .NET 11 & `ILogger` Evaluation**: [docs/ARCHITECTURE_EVALUATION.md](docs/ARCHITECTURE_EVALUATION.md)
- **RC1 Readiness & Gap Analysis**: [docs/RC1_GAP_ANALYSIS.md](docs/RC1_GAP_ANALYSIS.md)
