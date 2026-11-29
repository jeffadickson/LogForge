# LogForge Architecture & Ecosystem Evaluation

## 1. Runtime & Language Evaluation: Rust vs. .NET 11

| Dimension | Rust | .NET 11 | Verdict |
|---|---|---|---|
| **Embeddability in C# / .NET apps (e.g. LiveBarn)** | Requires C-ABI FFI bindings, P/Invoke marshaling, and manual memory lifetime boundaries. | First-class in-process embedding: reference `LogForge.Host` or `LogForge.Desktop`, share `LogEventStore`, attach `ILoggerProvider` / `TraceListener` / `LogForge.StaticLogger` in 1–3 lines with zero marshaling. | **.NET 11** |
| **Native `.NET` Logging Integration** | External process only (TCP/UDP/OTLP). | Direct `ILoggerProvider` (`ISupportExternalScope`), `System.Diagnostics.TraceListener`, and in-process `LogForge.StaticLogger` sink. | **.NET 11** |
| **GUI & TUI Ecosystem** | Strong TUI (`ratatui`), fragmented native Windows/cross-platform GUI (`egui`/`iced`/`tauri`) and larger cross-compile ceremony. | Built-in Kestrel/SSE Web UI (`Microsoft.AspNetCore.App`), native WPF Desktop UI (`net11.0-windows`) with virtualized `DataGrid` + inline PNG preview, and zero-dependency ANSI TUI (`LogForge.Tui`). | **.NET 11** |
| **Throughput & Latency** | Predictable bare-metal memory & sub-microsecond parsing; no GC pauses. | .NET 11 `System.Text.Json` (`Utf8JsonReader`), `System.Threading.Channels`, `Span<T>`, and bounded ring buffers easily sustain >100k events/sec in memory with sub-millisecond UI updates. | **Tie / Sufficient in .NET 11** |
| **Cross-Language Interoperability** | Neutral wire protocol via NDJSON/OTLP. | Identical neutral wire protocol via NDJSON over TCP/UDP/HTTP, plus Apache Chainsaw XML (`log4j:event`) and OTLP JSON (`/v1/logs`). | **Tie** |

### Conclusion: Dual-Engine Flagship Architecture (.NET 11 + Rust) + Open Wire Protocol
**LogForge** provides full-parity flagship collector & viewer implementations in **both .NET 11 and Rust** with zero external dependencies:
- **`.NET 11` (`LogForge.Core`, `LogForge.Host`, `LogForge.Tui`, `LogForge.Desktop`)**: ideal when embedding directly inside C# / LiveBarn processes with native `ILogger<T>`, `TraceSource`, `LogForge.StaticLogger`, Kestrel Web UI, and native WPF Desktop GUI.
- **Rust (`rust/logforge-viewer/`)**: ideal as an ultra-lightweight single-binary standalone collector/viewer (`logforge-rs`) or when embedding directly inside Rust applications via `LogForgeEmbedded` with Truecolor Unicode TUI, zero-dependency HTTP/SSE Web UI, and `logforge` static-logger macros (`lf_info!`).

Both engines share the exact same **NDJSON schema**, **Apache Chainsaw XML (`<log4j:event>`)**, **OTLP/HTTP JSON (`/v1/logs`)**, and **Flagship Web SPA**.

---

## 2. Evaluation of `.NET` `Microsoft.Extensions.Logging` (`ILogger<T>`)

### Where `ILogger<T>` Excels
- **Provider abstraction**: An application can log once and fan out to Console, File, Seq, OpenTelemetry, and `LogForgeLoggerProvider` simultaneously.
- **Structured message templates**: `logger.LogInformation("Clip {ClipNumber} processed in {ElapsedMs}ms", 42, 128.4)` emits typed key/value pairs (`IReadOnlyList<KeyValuePair<string, object?>>`) rather than pre-flattened strings.
- **Scope propagation**: `BeginScope(new Dictionary<string, object?> { ["RunId"] = ... })` flows across `async`/`await` via `AsyncLocal` when `ISupportExternalScope` is implemented.

### Where `ILogger<T>` Falls Short (and Why Static-Only Loggers Were Generated)
1. **DI Ceremony in Scripts, Workers, and Libraries**: `ILogger<T>` assumes a DI container (`IServiceProvider`) and constructor injection. Small tools, static helpers, or Playwright automation drivers often have no clean DI graph.
2. **Weak Ergonomics for Timed Stages & Run Context**: Tracking `RunId`, `Machine`, `Stage`, and `ElapsedMs` with `ILogger` requires boilerplate `BeginScope` + manual `Stopwatch` plumbing at every call site.
3. **No First-Class Rich Artifact Model**: Screenshots (`.png`) and Playwright traces (`.zip`) must be smuggled through ad-hoc state dictionaries with no standardized `kind`/`path`/`mimeType` contract.
4. **.NET-Only**: Python workers, Rust services, and C++20 native modules cannot call `ILogger<T>`.

### Hybrid Strategy in LogForge
- **Full First-Class `.NET` Support**: `LogForgeLoggerProvider` (`ILoggingBuilder.AddLogForge(...)`) and `LogForgeTraceListener` (`TraceSource`) capture scopes, structured state, exceptions, and auto-promote artifact properties (`ScreenshotPath`, `TracePath`, etc.) so existing `.NET` / LiveBarn code works immediately.
- **Modern Static-Only Loggers (`C#`, `Python`, `Rust`, `C++20`)**: Zero-dependency static facades (`Log.Info`, `Log.Scope`, `Log.Stage`, `Log.Screenshot`, `Log.PlaywrightTrace`) emitting the exact same canonical NDJSON schema.

---

## 3. Canonical Wire Schema (NDJSON)

Each line is a UTF-8 JSON object (`\n`-delimited):

```json
{
  "timestampUtc": "2026-11-29T17:30:00.1234567Z",
  "level": "Info",
  "logger": "LiveBarn.Capture",
  "message": "Captured clip screenshot",
  "runId": "run-livebarn-001",
  "machine": "WIN-CAPTURE-01",
  "application": "LiveBarn.Worker",
  "processId": 12345,
  "threadId": 4,
  "stage": "CaptureClip",
  "elapsedMs": 142.5,
  "exception": null,
  "properties": {
    "ClipNumber": 42,
    "PageId": "page-rink-2",
    "RequestId": "req-9981",
    "Language": "csharp"
  },
  "artifacts": [
    {
      "kind": "screenshot",
      "path": "C:\\temp\\clip-42.png",
      "label": "Clip 42 frame",
      "mimeType": "image/png"
    },
    {
      "kind": "playwright_trace",
      "path": "C:\\temp\\trace-42.zip",
      "label": "Playwright trace",
      "mimeType": "application/zip"
    }
  ]
}
```

### Accepted Transport Protocols
- **TCP NDJSON / Chainsaw XML**: newline-delimited JSON or `<log4j:event ...>` XML frames (default port `4560`).
- **UDP NDJSON / Chainsaw XML**: single or multi-line datagrams (default port `4561`).
- **HTTP Ingestion**: `POST /api/ingest` (single JSON object, NDJSON stream, or Chainsaw XML) and `POST /v1/logs` (OTLP/HTTP JSON).
- **File Tail**: any local `.ndjson` / `.log` file tailed live with rotation/truncation detection.
