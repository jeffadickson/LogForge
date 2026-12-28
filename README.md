# LogForge

**LogForge** is a flagship Apache Chainsaw-style structured logging collector and live viewer suite built with **zero external NuGet, pip, crate, C++, or CDN dependencies**.

It ships **two complete, wire-compatible viewer & collector engines** — **.NET 11** and **Rust** — sharing the same canonical NDJSON, Apache Chainsaw XML (`<log4j:event>`), and OTLP/HTTP JSON (`/v1/logs`) protocols, plus zero-overhead static-only structured logger SDKs for **C#**, **Rust**, **Python**, and **C++20** with first-class **`SharpUnits`** physical quantity support.

> **The Complete LogForge Book:** Read **[docs/LOGFORGE_BOOK.md](docs/LOGFORGE_BOOK.md)** (12 chapters covering SDKs, `SharpUnits`, Pipe Analytics, Transports, Forensics, MCP & Hardening).
>
> **Interactive Deep Dive & Live Browser GUI:** Open **[docs/deep-dive.html](docs/deep-dive.html)** directly in any browser for the visual architecture diagram, zero-overhead simulator, runnable 4-language + UART examples, `SharpUnits` + Pipe Analytics lab, and a full 7-tab interactive LogForge GUI + DVR Time-Travel Replayer.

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
| **Zero external dependencies** | Built-in | Heavy JVM | Heavy external DB | Native C++ | **100% self-contained (.NET 11 SDK / Rust stdlib / Python stdlib + our C library / C++20)** |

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

### C interface and ready-made libraries ([sdks/c](sdks/c/README.md))

The C++20 version as a shared or static library with plain C functions, for every language that can call C. `python sdks/c/build.py` makes it for Windows, Linux and macOS. The Python SDK is built on it.

### C++26 Static Reflection SDK ([sdks/cpp26/include/logforge26.hpp](sdks/cpp26/include/logforge26.hpp))

- **Yes — C++26 gives compile-time function, type, enum, and struct reflection:**
  - **Function names (`Log26::info`, `Log26::auto_stage`)**: Automatically attaches clean `FunctionName`, `QualifiedFunction`, `SourceFile`, `SourceLine`, and `SourceColumn` with zero macros via `std::source_location` + `consteval` signature parsing (and P2996 `std::meta::identifier_of(^^Fn)` for `call_traced<^^fn>()` when `__cpp_impl_reflection >= 202506L` / `<meta>` is available).
  - **Zero-macro struct & enum logging (`Log26::info_struct`)**: Uses C++26 `template for` over `std::meta::nonstatic_data_members_of(^^T)` / `enumerators_of(^^E)` natively on P2996 compilers, and portable `LOGFORGE26_REFLECT_STRUCT` / `LOGFORGE26_REFLECT_ENUM` traits (plus zero-macro compile-time `enum_value_name<Enum::Val>()`) on current `/std:c++latest` compilers (MSVC 19.44+, GCC, Clang) — while still passing through `pino` secret redaction automatically.
  - **Modern STL integration**: Compile-time checked `std::format_string`, monadic `std::expected` inspection/capture (`Log26::inspect_expected`, `Log26::catch_expected`), and native `std::stacktrace` capture (`Log26::error_with_trace`).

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

## Flagship v2.0 & Cutting-Edge Capabilities

LogForge v2.0 extends both the **.NET 11** and **Rust** engines, all **4 GUIs** (7-tab Web SPA, WPF Desktop, Rust Win32/Cocoa Native GUI, macOS SwiftUI + Metal Canvas), **DEC-2026 Truecolor TUI**, and all **4 static SDKs** while remaining **100% zero-dependency**:

- **4 Native Graphical UIs + DEC-2026 TUI**: 7-Tab Virtualized Web SPA (`Events`, `Waterfall & Diff`, `Timeline`, `Patterns`, `BubbleUp`, `Analytics`, `Alerts & Control`), WPF Desktop (`DirectWrite` ClearType, triage notes, color rules, context menu), Rust Native GUI (Win32+GDI double-buffered / macOS Cocoa `WKWebView`), macOS SwiftUI App (`macos/LogForgeMac`), and tear-free DECSET 2026 TUI.
- **Built-In 10-Tool Zero-Dep MCP Server (`POST /mcp` & `mcp` stdio)**: `query_logs`, `run_pipe_query`, `get_error_summary`, `get_patterns`, `bubble_up`, `get_run_waterfall`, `diff_runs`, `get_artifact_metadata`, **`investigate_incident`** (one-call root-cause dossier), and **`find_similar_events`** (BM25 + 3-gram Jaccard).
- **Cutting-Edge Forensics & Storage**:
  - **Distributed Black-Box Flight Recorder** (`POST /api/flight-recorder/trigger`): Bumps fleet trigger epoch + UDP broadcast (`:4564`) and captures automatic `.lfpack` bundles.
  - **CLP-Inspired Columnar Codec (`.lfcol`, `GET /api/export/columnar`)**: Template + dictionary + delta-timestamp lossless encoding.
  - **EWMA Change-Point Anomaly Detector (`GET /api/analyze/anomalies`) & BM25 Similarity (`GET /api/analyze/similar`)**.
  - **Incident DVR / Time-Travel Replay (`replay` CLI & `POST /api/replay`)**: Replay `.lfpack`, `.lfcol`, `.ndjson`, or `.ndjson.gz` at `0x`/`1x`/`10x`.
- **9 Zero-Dep Transports**: TCP, **TLS-over-TCP** (`--tls-tcp-port 4563`), UDP, HTTP/HTTPS/OTLP JSON & Protobuf/gRPC, **Ethernet LAN Auto-Discovery** (`--discover` / `discover`), **Named Pipes & Unix Domain Sockets** (`--ipc`), **Lock-Free Shared-Memory Ring Buffer** (`LFRM`), **Serial / UART** (`--serial COM3@115200`), and File/`.gz` tailing with Bloom-indexed WAL.
- **Universal Auto-Ingestion & Privacy**: Serilog CLEF (`@tr`/`@sp`/`@mt`), `logfmt`, RFC 5424/3164 Syslog (`<PRI>`), and `Erase`/`Mask`/`HmacHash` PII & secret scanning (`--redact-secrets --redact-mode mask|hmac`).

- **Size-Limited Circular Logs (`CircularMaxBytes` / `CircularSegments`)**: Strict active + rotated byte budget across all 4 SDKs (`C#`, `Rust`, `Python`, `C++20/26`) and both WAL engines (`.NET 11 DiskWalStore` & `Rust DiskWal`) with automatic slot sizing, oldest-segment eviction, and zero torn lines.
- **Dedicated Low-Priority Buffered Async Writers**: Dedicated OS background threads defaulting to **`low` (`Lowest`)** priority — configurable via **`--writer-priority low|below-normal|normal`** (or `LOGFORGE_WRITER_PRIORITY` env var) on both CLIs (`web`, `tui`, `gui`, `mcp`, `demo`) and programmatically (`WriterThreadPriority` / `writer_priority`). The logging call only copies its values; the writer thread redacts, makes the JSON text and writes it. Uses non-blocking queues of 1,048,576 records with `DroppedCount`; when full (also at 1 GiB, `queue_max_bytes`), the oldest record is dropped, or with `when_full` = wait the call waits and nothing is lost, 64 KiB buffered I/O (`FileBufferBytes`), and batch-drain + `FlushIntervalMs` flushing so logging to slow disks or network shares never impacts application threads. On shutdown/Ctrl+C/exit, writers temporarily boost priority back to `Normal`, drain remaining queued items, flush & close file handles/sockets cleanly, and save final WAL indexes (idempotent `Dispose()`/`Shutdown()`). In Rust on Windows, call `Log::shutdown()` before `std::process::exit`, which otherwise ends the program with records still waiting.
- **Zero-Dep RFC 1951/1952 DEFLATE & GZip Everywhere**: Pure-stdlib LZ77 + Fixed Huffman encoder and full Stored/Fixed/Dynamic inflate decoder in Rust ([gzip.rs](rust/logforge-viewer/src/gzip.rs) + Rust SDK) and C++20/26 ([logforge.hpp](sdks/cpp/include/logforge.hpp)), interoperable with `.NET GZipStream`/`ZipArchive` and Python `gzip`/`zipfile`.
- **Cross-Engine Archive Parity & UI Import**: Full bidirectional `.NET 11 <-> Rust` compatibility for `.lfcol` (`LFCOL1\0\0` + GZip) and DEFLATE `.lfpack`/`.zip` bundles, `POST /api/import/archive?filename=...` on both engines, and **Open Archive** button + drag-and-drop import in both Web UIs.
- **Rolling Logs, Retention & Tamper-Evident WAL**: Hybrid Size-OR-Time (`Hourly`/`Daily`) rolling, `max_age_days` and `max_total_bytes` retention caps, `.gz`/`.zip` rotated archive compression, cached open file handles in Rust & C++ SDKs, and SHA-256 hash-chained WAL segments with `VerifyHashChain()` / `verify_hash_chain()`.
- **Multi-File Tailing, Offline Spooling & Exit Hooks**: Directory and glob (`*`/`?`) tailing with `.gz` and rollover `.bak` catch-up, bounded offline TCP/HTTP disk spooling (`SpoolDirectory` / `spool_dir`) with automatic FIFO drain on reconnect, and idempotent flush hooks (`FlushOnProcessExit`, Python `atexit`, Rust `Log::install_panic_hook()`, C++ `Log::install_exit_flush()`).
- **Same Behavior in Every Language**: [`tests/same_behavior/run.py`](tests/same_behavior/run.py) runs the same 24 cases (values, redaction, filters, sampling, full queues, rotation, HTTP) through the C++, C#, Rust and Python versions and compares what each one writes.
- **Verified Quality Gate**: `.NET 11` (`44/44` tests, `0 bytes alloc` on 500k disabled calls), `Rust viewer` (`27/27`), `Rust SDK` (`11/11` + `--features disable_all`), `Python SDK` (`17/17`), `C++20` & `C++26` (`PASS` + `/DLOGFORGE_DISABLED`), dual-backend 4-language E2E, cross-engine `.lfcol`/`.lfpack`/`.gz` interop, and **`43/43` (100.0%)** directed mutation kill score (`tests/mutation_runner.py`).

See **[docs/LOGFORGE_BOOK.md](docs/LOGFORGE_BOOK.md)** and **[docs/FLAGSHIP_V2_FEATURES.md](docs/FLAGSHIP_V2_FEATURES.md)** for complete guides, API routes, MCP client config, CLI flags, and SDK details.

---

## Documentation & Next Steps
- **The Complete LogForge Book (12 Chapters)**: [docs/LOGFORGE_BOOK.md](docs/LOGFORGE_BOOK.md)
- **Interactive Deep Dive, Examples & Live Browser GUI**: [docs/deep-dive.html](docs/deep-dive.html)
- **Flagship v2 API & Feature Reference**: [docs/FLAGSHIP_V2_FEATURES.md](docs/FLAGSHIP_V2_FEATURES.md)
- **Architecture, Rust vs. .NET 11 & `ILogger` Evaluation**: [docs/ARCHITECTURE_EVALUATION.md](docs/ARCHITECTURE_EVALUATION.md)
- **RC1 Readiness & Gap Analysis**: [docs/RC1_GAP_ANALYSIS.md](docs/RC1_GAP_ANALYSIS.md)
