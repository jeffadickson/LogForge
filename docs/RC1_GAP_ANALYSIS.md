# LogForge RC1 Readiness & Gap Analysis

**Status: RC1 Feature-Complete & Hardened (Verified Across `.NET 11` + `Rust` + 4 SDKs)**

Every **P0**, **P1**, and **P2** engineering gap identified prior to RC1 has now been implemented with **zero external runtime dependencies**, unit/integration tested across both engines, and validated under sustained parallel fuzz + soak testing.

---

## P0 — Security, Reliability & Correctness (`All Implemented`)

1. **Network Authentication, CORS & TLS — `[DONE]`**
   - **.NET 11**: [LogForgeWebServer.cs](../src/LogForge.Host/Web/LogForgeWebServer.cs) enforces constant-time SHA-256 `CryptographicOperations.FixedTimeEquals` token verification (`Authorization: Bearer ...`, `X-LogForge-Token`, `?token=`), CORS allowlist + `OPTIONS` preflight, non-loopback bind refusal without `ApiToken` (unless `--allow-insecure-remote`), and PKCS#12/certificate TLS (`https://`).
   - **Rust**: [web.rs](../rust/logforge-viewer/src/web.rs) enforces constant-time token verification, CORS allowlist + `OPTIONS` preflight, and non-loopback bind refusal without `api_token`. *(Note: Rust HTTP TLS still delegates to a reverse proxy/stunnel to keep zero OpenSSL/rustls crate dependencies.)*

2. **Artifact File Endpoint Path Scoping & Symlink Defense — `[DONE]`**
   - **.NET 11**: [ArtifactOpener.cs](../src/LogForge.Core/Artifacts/ArtifactOpener.cs) (`ArtifactPolicy`) resolves symlinks (`ResolveLinkTarget`), checks default/custom extension allowlists, and verifies `AllowedRoots` containment; `/api/artifacts/file` and `/api/artifacts/open` return `403 Forbidden` on policy denial.
   - **Rust**: [artifacts.rs](../rust/logforge-viewer/src/artifacts.rs) (`ArtifactPolicy`) canonicalizes paths, checks `allowed_extensions`, enforces `allowed_roots`, and returns `403 Forbidden` in [web.rs](../rust/logforge-viewer/src/web.rs).

3. **Bounded Ingestion, Connection Caps & Backpressure Telemetry — `[DONE]`**
   - **.NET 11**: [TcpNdjsonListener.cs](../src/LogForge.Core/Ingestion/TcpNdjsonListener.cs) uses `BoundedStreamLineReader` (`MaxLineBytes = 1 MiB` default, `MaxConcurrentConnections = 128` default), tracks active TCP/HTTP/SSE connections, and records `DroppedOversizedCount`, `DroppedConnectionCount`, and `DroppedParseErrorCount` on `LogEventStore`.
   - **Rust**: [ingest.rs](../rust/logforge-viewer/src/ingest.rs) enforces bounded line reads (`DEFAULT_MAX_LINE_BYTES = 1 MiB`), XML frame bounds, and `DEFAULT_MAX_CONNECTIONS = 128` with atomic counters on `LogEventStore`.

4. **Rust HTTP/1.1 Persistent Keep-Alive & `Transfer-Encoding: chunked` — `[DONE]`**
   - Implemented full HTTP/1.1 persistent keep-alive loops, `Transfer-Encoding: chunked` request body decoding, and `413 Payload Too Large` guards in [web.rs](../rust/logforge-viewer/src/web.rs).

---

## P1 — Scale, Cross-Platform & UI Parity (`All Implemented`)

5. **Segmented Disk-Backed NDJSON WAL (`--data-dir`) — `[DONE]`**
   - Implemented in [DiskWalStore.cs](../src/LogForge.Core/Storage/DiskWalStore.cs) and [wal.rs](../rust/logforge-viewer/src/wal.rs) with `logforge-wal-*.ndjson` segment rotation, retention pruning, corrupt-line-tolerant replay, and monotonic `SequenceId` preservation across restarts (`SequenceId` restored by [LogEventSerializer.cs](../src/LogForge.Core/Protocol/LogEventSerializer.cs) and [model.rs](../rust/logforge-viewer/src/model.rs)).

6. **Web SPA Virtualized Table Scrolling & Token Support — `[DONE]`**
   - Upgraded [index.html](../src/LogForge.Host/Web/ui/index.html) (synced identically to [rust/logforge-viewer/src/ui/index.html](../rust/logforge-viewer/src/ui/index.html)) with fixed-height `27px` viewport virtualization (`OVERSCAN = 20`, top/bottom spacers, `requestAnimationFrame` scroll throttling) up to 50,000+ rows plus header `Token` modal (`Authorization: Bearer` / `?token=`).

7. **POSIX `termios` Raw Input & `TIOCGWINSZ` in Rust TUI — `[DONE]`**
   - Replaced the non-Windows stub in [tui.rs](../rust/logforge-viewer/src/tui.rs) with zero-dep `extern "C"` POSIX `tcgetattr`/`tcsetattr`, `ioctl(STDOUT_FILENO, TIOCGWINSZ, ...)` for Linux and macOS, `poll`+`read`, and cross-platform `parse_ansi_key_bytes`. Verified compilation via [.github/workflows/ci.yml](../.github/workflows/ci.yml) `rust-unix-check` matrix.

8. **WPF Desktop Parity with Web SPA — `[DONE]`**
   - Upgraded [LogViewerControl.xaml](../src/LogForge.Desktop/Controls/LogViewerControl.xaml) and [LogViewerControl.xaml.cs](../src/LogForge.Desktop/Controls/LogViewerControl.xaml.cs) with live Activity Sparkline bars, error-rate & P95 badges, query syntax tips (`OR`, `regex:/.../i`, `SharpUnits`), and a 4-tab inspector (`Overview`, `Properties`, `Artifacts`, `Raw JSON`).

9. **Packaging, CI & `SharpUnits` Probe Integration — `[DONE]`**
   - Added [LICENSE](../LICENSE) (MIT), NuGet/crates.io/PyPI/CMake packaging metadata ([Directory.Build.props](../Directory.Build.props), [pyproject.toml](../sdks/python/pyproject.toml), [CMakeLists.txt](../sdks/cpp/CMakeLists.txt)), and GitHub Actions workflow [.github/workflows/ci.yml](../.github/workflows/ci.yml).

---

## P2 — Advanced Engine & Telemetry Enhancements (`All Implemented`)

10. **Linear-Time Thompson NFA Regex Engine in Rust — `[DONE]`**: Implemented single-pass `O(N * states)` ReDoS-proof Thompson NFA in [regex.rs](../rust/logforge-viewer/src/regex.rs) (`[a-z]`, `[^...]`, `\d`/`\w`/`\s`/`\b`, `{m,n}`, `(...)`, `|`, `(?i)`).
11. **Native OTLP Protobuf (`POST /v1/logs`), HTTP/2 gRPC (`:4317`) & Prometheus `/metrics` — `[DONE]`**: Implemented zero-dep Protobuf decoders ([OtlpProtobufParser.cs](../src/LogForge.Host/Web/OtlpProtobufParser.cs), [otlp_proto.rs](../rust/logforge-viewer/src/otlp_proto.rs)), HTTP/2 gRPC Export endpoint in [.NET 11](../src/LogForge.Host/Web/LogForgeWebServer.cs), and Prometheus `/metrics` exposition in both engines.
12. **Fuzzing & Live Soak Validation — `[DONE]`**: Added `cargo-fuzz` scaffolds ([rust/logforge-viewer/fuzz/](../rust/logforge-viewer/fuzz/Cargo.toml)), zero-dep `logforge_fuzz` ([logforge_fuzz.rs](../rust/logforge-viewer/src/bin/logforge_fuzz.rs)), and `.NET 11` `FuzzRunner` ([FuzzRunner.cs](../tests/LogForge.Tests/FuzzRunner.cs)).

### Observed Parallel Fuzz & Soak Results
- **Rust (`logforge_fuzz.exe 300`, 5 minutes)**: `300.00s | ParserOps=9,409,058 | RegexQueryOps=1,418,728 | SoakOps=138,500 | Stored=20,000 | DroppedOversized=11,541 | WalBytes=21,194,618 | Panics=0`
- **.NET 11 (`--fuzz-seconds 300` initial 5-minute run)**: Processed `ParserOps=3,753,604 | QueryOps=3,303,793 | IngestSoakOps=146,541` (`RSS=26.4MB->106.4MB`), uncovering **161** occurrences of a single JSON edge-case bug where `OtlpLogParser.ParseOtlpJson` threw `InvalidOperationException` on valid non-object JSON scalars/malformed nested OTLP elements.
- **.NET 11 Post-Fix Verification (`--fuzz-seconds 60`)**: After hardening `OtlpLogParser.cs` and `OtlpProtobufParser.cs`, re-ran cleanly with **`Failures=0` (`ParserOps=1,054,753 | QueryOps=919,922 | IngestSoakOps=36,430 | Stored=20,000 | DroppedOversized=3,643 | RSS=26.7MB->100.3MB`)**.

---

## Remaining Non-Code Release Checklist
- Publish packages to external registries (**NuGet**, **crates.io**, **PyPI**) once registry API tokens/secrets are configured in repository settings.
- Point `SHARPUNITS_PROJECT_PATH` or NuGet feed in CI to run the `#if HAS_SHARPUNITS` conformance target against the upstream `SharpUnits` repository automatically on every tag.
