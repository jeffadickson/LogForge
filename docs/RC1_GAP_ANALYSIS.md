# LogForge RC1 Gap Analysis

This document catalogs every concrete gap between the current **Flagship Beta** implementation in `j:\dev\LogForge` and a hardened **Release Candidate 1 (RC1)** suitable for multi-host production and CI/CD deployment.

---

## P0 — RC1 Blockers (Security, Reliability & Correctness)

1. **Network Authentication & TLS**
   - **Current state**: HTTP (`LogForgeWebServer` / `web.rs`), TCP (`4560`), and UDP (`4561`) bind to `127.0.0.1` by default with no TLS or bearer token authentication.
   - **RC1 requirement**: Add optional API bearer-token / mTLS authentication when binding to non-loopback interfaces (`0.0.0.0` or LAN IPs), plus explicit CORS policy configuration.

2. **Artifact File Endpoint Path Scoping**
   - **Current state**: `/api/artifacts/file` and `/api/artifacts/open` only serve paths explicitly attached to an existing `LogEvent` in `LogEventStore`, preventing arbitrary path traversal via query parameters. However, a remote untrusted ingest producer could attach a sensitive local path (e.g. `C:\Users\...\secret.txt`) in an ingested JSON event.
   - **RC1 requirement**: Enforce an explicit **allowed artifact root directory allowlist** (`ArtifactAllowedRoots`) and file-extension policy before serving or shelling out to any artifact path.

3. **Ingestion Payload Caps & Backpressure**
   - **Current state**: TCP line readers and Rust HTTP body reader (`16 MiB` cap on HTTP body) accept unbounded line lengths on TCP NDJSON sockets.
   - **RC1 requirement**: Enforce per-line max byte limits (e.g. `1 MiB` per event), max concurrent TCP/HTTP connections, and rate-limiting metrics (`droppedCount`) exposed in `/api/health`.

4. **Rust HTTP/1.1 Keep-Alive & Chunked Transfer-Encoding**
   - **Current state**: `rust/logforge-viewer/src/web.rs` handles standard `Content-Length` requests with `Connection: close` and SSE `keep-alive` streams.
   - **RC1 requirement**: Support `Transfer-Encoding: chunked` on `POST /api/ingest` and `/v1/logs` (used by some OTLP exporters) and HTTP/1.1 persistent keep-alive connections for high-rate HTTP ingestion.

---

## P1 — RC1 High Priority (Scale, Cross-Platform & UI Parity)

5. **Optional Disk-Backed WAL / Spillover Ring Buffer**
   - **Current state**: `LogEventStore` (both `.NET 11` and `Rust`) is an in-memory bounded ring buffer (default `100,000` events). Restarting the collector loses buffered history unless exported.
   - **RC1 requirement**: Add an optional append-only NDJSON write-ahead log (`--data-dir`) that replays the last `N` events on startup and compacts/rotates old segments automatically.

6. **Web SPA Virtualized Table Rendering**
   - **Current state**: WPF `LogViewerControl` uses `VirtualizingStackPanel`, while the Web SPA (`index.html`) renders `<tbody>` rows directly (capped at 5,000 rows by default).
   - **RC1 requirement**: Add virtualized window scrolling in `index.html` so 50,000+ live events stay smooth at 60fps in the browser.

7. **Cross-Platform Raw Terminal Input in Rust TUI**
   - **Current state**: `rust/logforge-viewer/src/tui.rs` implements zero-dependency Windows Console API (`kernel32`) raw input and VT processing, with a stub fallback on Unix/macOS (`#[cfg(not(windows))]`).
   - **RC1 requirement**: Implement POSIX `termios` raw mode + `TIOCGWINSZ` terminal sizing via `libc` FFI so interactive keyboard navigation in `logforge-rs tui` works identically on Linux and macOS.

8. **WPF Desktop Parity with Flagship Web SPA**
   - **Current state**: `LogForge.Desktop` supports live follow, pause with `+N buffered`, level toggles, Machine/Run tree, saved filters, structured query, inline PNG preview, and Playwright trace launch.
   - **RC1 requirement**: Add the live Activity Sparkline bar, `SharpUnits` formatted quantity badges (`3.31 V ±0.01 · si.voltage`), `OR` / `regex:/.../` filter bar help, and Raw JSON tab to `LogViewerControl.xaml`.

9. **Strict `SharpUnits` CI Integration**
   - **Current state**: `LogForge.SharpUnits` builds standalone zero-dependency by default and enables `#if HAS_SHARPUNITS` strongly-typed overloads when `-p:SharpUnitsProjectPath=...` or `-p:SharpUnitsDllPath=...` is passed.
   - **RC1 requirement**: Publish `SharpUnits` to an internal/public NuGet feed (or git submodule) so CI runs both standalone and `#if HAS_SHARPUNITS` conformance tests automatically on every commit.

---

## P2 — Post-RC1 / v1.1 Enhancements

10. **True Regular Expression Engine in Rust Query Evaluator**: Replace the zero-dep `simple_glob_regex_match` in `rust/logforge-viewer/src/query.rs` with full character-class (`[a-z0-9]`, `\b`, `{m,n}`) support.
11. **Packaging & Distribution**: Publish `LogForge.Core`, `LogForge.Host`, `LogForge.StaticLogger`, and `LogForge.SharpUnits` to NuGet; `logforge` and `logforge_viewer` to crates.io; `logforge-sdk` to PyPI; CMake `FetchContent` / vcpkg port for `logforge.hpp`.
12. **Native OTLP gRPC (`:4317`) & Prometheus `/metrics`**: Add protobuf/gRPC OTLP collector alongside `/v1/logs` HTTP JSON, and export collector throughput/drop counters in Prometheus text format.
13. **Fuzzing & Long-Duration Soak Suite**: Add `cargo-fuzz` targets for `json.rs`, `protocol.rs` (Chainsaw XML + OTLP), and `query.rs`, plus a 24-hour multi-language soak test checking memory RSS stability.
