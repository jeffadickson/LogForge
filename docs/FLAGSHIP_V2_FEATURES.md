# LogForge Flagship v2 Capabilities

LogForge v2 delivers **12 flagship capabilities** across both the **.NET 11** and **Rust** engines, the unified **7-tab Web SPA**, **TUI**, **WPF Desktop**, **built-in MCP JSON-RPC 2.0 server**, and all **4 zero-dependency static SDKs** (**C#**, **Rust**, **Python**, **C++20**), while preserving strict **zero external dependency** guarantees.

---

## 1. The 12 Flagship Capabilities

1. **Multimodal Synchronized Timeline Scrubber (`Timeline` Tab)**
   - Plots numeric latency (`ElapsedMs`) and `SharpUnits` physical quantities (`siValue` across events), aligns attached PNG screenshots into a synchronized filmstrip strip, and keeps the selected event cursor synced across the plots and event log.
2. **Honeycomb-Style BubbleUp Anomaly Diff (`BubbleUp` Tab & `POST /api/analyze/bubbleup`)**
   - Compares an anomalous event selection (defaulting to `Error`/`Fatal`) against the healthy baseline across all built-in fields and structured properties, ranking dimensions by Jensen-Shannon divergence + L1 shift to surface root-cause attribute deltas (`selectionPct`, `baselinePct`, `deltaPct`).
3. **Built-In Zero-Dependency MCP Server (`POST /mcp` & `mcp` stdio)**
   - Implements MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, `ping`) in both [LogForgeMcpServer.cs](../src/LogForge.Host/Mcp/LogForgeMcpServer.cs) and [mcp.rs](../rust/logforge-viewer/src/mcp.rs), exposing 8 investigation tools to AI coding assistants.
4. **Run / Stage Gantt Waterfall & Run-vs-Run Diff (`Waterfall & Diff` Tab)**
   - Builds chronological stage/span waterfalls (`GET /api/analyze/waterfall`) including inter-stage gap detection, plus side-by-side Run-vs-Run stage latency and new-error regression diffs (`GET /api/analyze/run-diff`).
5. **Pipe-Based Analytics & Aggregation Language (`Analytics` Tab & `POST /api/analyze/pipe`)**
   - Supports Seq/LogsQL-inspired pipe queries with `SharpUnits` SI-value extraction:
     `filter | stats count(), avg(f), sum(f), min(f), max(f), p50(f), p95(f), p99(f), uniq(f) [by f1, time(1m)] | top N field | sort col [asc|desc] | limit N | where col>=val`
   - Automatically hints `"table"`, `"bar"`, or `"line"` (for `time(...)` buckets) for SVG visualization in the SPA.
6. **Online Drain3-Lite Log Pattern Mining (`Patterns` Tab & `GET /api/analyze/patterns`)**
   - Masks variable tokens (numbers, hex values, UUIDs, IPs, paths) into stable templates (`<*>`), computes frequency sparklines, counts errors per cluster, and highlights `isNew` patterns emerging late in the window.
7. **Live Alert Rules, Webhook Dispatch & Self-Contained `.lfpack` Incident Bundles**
   - `AlertEngine` evaluates sliding-window thresholds with cooldown suppression, pushes live `event: alert` events over SSE (`/api/stream`), and fires non-blocking HTTP JSON webhooks.
   - `IncidentBundleExporter` (`GET /api/export/bundle`) generates self-contained `.lfpack` ZIP archives containing `manifest.json`, rewritten `events.ndjson`, triage annotations, an offline HTML viewer, and `ArtifactPolicy`-validated screenshots/traces (skipping disallowed paths with manifest warnings).
8. **Power-User Triage UX (Web SPA, TUI, WPF Desktop)**
   - Row bookmarks and persistent notes (`/api/annotations`), query-based custom row color rules (`/api/color-rules`), `Δt` timestamp delta modes (`Clock`, `ΔPrev`, `ΔAnchor`), pinned columns, and right-click context actions.
   - TUI hotkeys: `b` (bookmark), `u`/`U` (next/prev bookmark), `e`/`E` (next/prev error), `t` (cycle `Δt` mode), `v` (waterfall overlay), `p` (patterns overlay).
9. **Zero-Dependency PII & Secret Redaction Pipeline**
   - Collector-side (`RedactionPipeline`) and SDK-side redaction supporting `Erase` (`[REDACTED]`), `Mask` (`***last4`), and deterministic correlation-preserving `HmacHash` (`hmac:<hex>`) modes, plus built-in scanners for common tokens (GitHub PATs, JWTs, AWS access keys).
10. **Universal Format Auto-Ingestion & Live Remote Level Control**
    - Auto-detects and ingests Serilog CLEF (`@t`, `@mt` template rendering, `@l`, `@tr` -> `TraceId`, `@sp` -> `SpanId`, root property promotion), `logfmt`, RFC 5424 & RFC 3164 Syslog (`<PRI>`), NDJSON, JSON arrays, Apache Chainsaw XML, and OTLP JSON/Protobuf, plus `.gz` file tailing.
    - `RemoteLevelControlStore` (`GET`/`POST /api/control/levels`) lets operators update `LOGFORGE_FILTER` specs live from the UI/API without restarting instrumented processes.
11. **SDK v2 Upgrades (`C#`, `Rust`, `Python`, `C++20`)**
    - **All four** use a normal-priority writer, reusable 64 KiB blocks and a separate sender for each viewer connection. Sinks run on the writer by default. See [queues and sinks](LOGFORGE_BOOK.md#queues-and-sinks) for limits, overflow and callback choices.
    - **C# (`LogForge.StaticLogger`)**: Zero-allocation `Utf8FastJsonWriter`, `InfoTemplate`/`WarnTemplate`/`ErrorTemplate` (`MessageTemplate` + rendered message), `StaticRedactionMode.Mask` / `HmacHash`, and `EnableRemoteLevelControl` / `DisableRemoteLevelControl`.
    - **Rust (`logforge`)**: `RedactionMode::{Erase, Mask, HmacHash}` with zero-dep SHA-256 HMAC, `Log::log_template`, and `Log::apply_remote_level_spec`.
    - **Python (`logforge.py`)**: `redact_mode` (`"erase"`, `"mask"`, `"hmac"`), `redact_hmac_key`, `Log.log_template`, and `Log.enable_remote_level_control` / `disable_remote_level_control`.
    - **C++20 (`logforge.hpp`)**: The writer thread completes, formats and serializes every record and runs the sinks; the call only copies its arguments (`queue_capacity`, `queue_max_bytes`, `WhenFull::{DropOldest, Wait}`, `SinkThread::{Writer, Caller}`), `RedactionMode::{Erase, Mask}`, `Log::log_template`, and `Log::apply_remote_filter_json`.
12. **Indexed & Tail-Sampled Disk WAL**
    - Writes per-segment `.idx.json` metadata + 64-bit token Bloom filter sidecars (`QueryIndexed` / `query_indexed`) for rapid segment pruning, `.ndjson.gz` rotated segment compression in .NET (`--compress-wal`), and `CompactWithTailSampling` / `compact_with_tail_sampling` (`--tail-sample`) to keep all Error/slow runs while sampling healthy verbose runs.

---

## 2. HTTP & MCP API Reference

All new endpoints enforce `ApiToken` Bearer auth and CORS policies when configured:

| Method & Path | Purpose |
|---|---|
| `POST /ingest/clef` | Ingest Serilog CLEF / universal structured payloads |
| `POST /api/analyze/bubbleup` | BubbleUp root-cause divergence report |
| `GET /api/analyze/waterfall` | Gantt waterfall (`?runId=...` or `?traceId=...`) |
| `GET /api/analyze/run-diff` | Run-vs-Run stage diff (`?baseline=...&target=...`) |
| `POST /api/analyze/pipe` | Execute pipe analytics query (`{"query":"..."}`) |
| `GET /api/analyze/patterns` | Drain3-lite mined log templates (`?max=...`) |
| `GET` / `POST` / `DELETE /api/alerts` | List, create/update, or delete alert rules |
| `GET /api/alerts/history` | Recent triggered alert history |
| `GET` / `POST` / `DELETE /api/annotations` | Manage sequence bookmarks & triage notes |
| `GET` / `POST` / `DELETE /api/color-rules` | Manage query-based custom row highlight rules |
| `GET` / `POST /api/control/levels` | Read (`?app=...`) or update live `LOGFORGE_FILTER` specs |
| `GET /api/export/bundle` | Download self-contained `.lfpack` ZIP forensic bundle |
| `POST /mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint |

---

## 3. Built-In MCP Server Usage

### Exposed Tools (8)
`query_logs`, `run_pipe_query`, `get_error_summary`, `get_patterns`, `bubble_up`, `get_run_waterfall`, `diff_runs`, `get_artifact_metadata`

### Client Configuration Example (`stdio`)
```json
{
  "mcpServers": {
    "logforge-dotnet": {
      "command": "dotnet",
      "args": ["run", "--project", "src/LogForge.Cli", "-c", "Release", "--", "mcp", "--data-dir", "./wal-net"]
    },
    "logforge-rust": {
      "command": "logforge-rs",
      "args": ["mcp", "--data-dir", "./wal-rs"]
    }
  }
}
```

---

## 4. New CLI Subcommands & Flags

Both `LogForge.Cli` (.NET 11) and `logforge-rs` (Rust) accept:
- `mcp [--data-dir <walDir>] [--file <path>] [--tcp-port 0] [--udp-port 0] [--demo]`
- `--tail-sample`: Enable tail-sampling WAL compaction on rotated segments
- `--compress-wal` (.NET CLI): Compress rotated WAL segments as `.ndjson.gz`
- `--redact-secrets`: Scan log messages/exceptions for secrets (GitHub PATs, JWTs, AWS keys)
- `--redact-mode erase|mask|hmac`: Select collector redaction mode
- `--redact-field <pattern>`: Add extra sensitive property patterns
- `--redact-key <secret>`: Set HMAC-SHA256 salt/key for `hmac` redaction mode
