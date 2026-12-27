//! Standalone Rust CLI & Collector (`logforge-rs`): `web`, `tui`, `demo`, `embedded-sample`.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use logforge::{lf_info, lf_warn, Log, LogConfig, LogValue, WriterPriority};
use logforge_viewer::artifacts::ArtifactPolicy;
use logforge_viewer::demo::{create_valid_playwright_trace_zip, create_valid_png};
use logforge_viewer::mcp::McpServer;
use logforge_viewer::redact::{RedactionConfig, RedactionMode};
use logforge_viewer::wal::WalWriterPriority;
use logforge_viewer::web::WebServerOptions;
use logforge_viewer::{EmbeddedOptions, GuiOptions, LogForgeEmbedded, TuiOptions};

static STOP_SIGNALED: AtomicBool = AtomicBool::new(false);

fn install_stop_handler() {
    #[cfg(windows)]
    {
        extern "system" fn handler(_ctrl_type: u32) -> i32 {
            STOP_SIGNALED.store(true, Ordering::SeqCst);
            1
        }
        extern "system" {
            fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
        }
        unsafe {
            let _ = SetConsoleCtrlHandler(handler, 1);
        }
    }
    #[cfg(unix)]
    {
        extern "C" fn handler(_sig: i32) {
            STOP_SIGNALED.store(true, Ordering::SeqCst);
        }
        extern "C" {
            fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        }
        unsafe {
            let _ = signal(2 /* SIGINT */, handler);
            let _ = signal(15 /* SIGTERM */, handler);
        }
    }
}

fn parse_writer_priority_str(args: &[String]) -> String {
    parse_str(args, "--writer-priority")
        .or_else(|| std::env::var("LOGFORGE_WRITER_PRIORITY").ok())
        .unwrap_or_else(|| "low".to_string())
}

fn parse_wal_priority(args: &[String]) -> WalWriterPriority {
    WalWriterPriority::parse(&parse_writer_priority_str(args))
}

fn parse_sdk_priority(args: &[String]) -> WriterPriority {
    WriterPriority::parse(&parse_writer_priority_str(args))
}

fn parse_u64(args: &[String], flag: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|w| w[0].eq_ignore_ascii_case(flag))
        .and_then(|w| w[1].parse::<u64>().ok())
        .unwrap_or(default)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }

    let cmd = args[1].as_str();
    let rest = &args[2..];

    let exit_code = match cmd {
        "web" => run_web(rest),
        "tui" => run_tui_cmd(rest),
        "gui" => run_gui_cmd(rest),
        "mcp" => run_mcp_cmd(rest),
        "discover" => run_discover_cmd(rest),
        "replay" => run_replay_cmd(rest),
        "demo" => run_demo_client(rest),
        "embedded-sample" => run_embedded_sample(rest),
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            1
        }
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn print_usage() {
    println!(
        "logforge-rs — Flagship Rust Structured Logging Collector & Viewer\n\n\
         Commands:\n  \
         web [--port 5178] [--tcp-port 4560] [--udp-port 4561] [--bind 127.0.0.1]\n      \
         [--ipc <pipeNameOrUnixSock>] [--serial <COM3@115200>] [--discover] [--discover-port 4562]\n      \
         [--api-token <secret>] [--cors-origin <origin>] [--allow-insecure-remote]\n      \
         [--artifact-root <dir>] [--strict-artifacts] [--data-dir <walDir>]\n      \
         [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal] [--tail-sample]\n      \
         [--redact-secrets] [--redact-mode erase|mask|hmac] [--redact-field <pat>] [--redact-key <secret>]\n      \
         [--max-line-bytes 1048576] [--max-connections 128] [--file <path>] [--demo] [--open]\n      \
         Start standalone Flagship Web viewer + hardened TCP/UDP/HTTP/OTLP/Prometheus/MCP endpoints.\n\n  \
         tui [--tcp-port 4560] [--udp-port 4561] [--web-port 0] [--data-dir <walDir>]\n      \
         [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal] [--tail-sample]\n      \
         [--redact-secrets] [--redact-mode erase|mask|hmac] [--file <path>] [--demo]\n      \
         Start interactive Truecolor ANSI terminal viewer.\n\n  \
         gui [--tcp-port 4560] [--udp-port 4561] [--web-port 5178] [--data-dir <walDir>]\n      \
         [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal] [--tail-sample]\n      \
         [--redact-secrets] [--redact-mode erase|mask|hmac] [--file <path>] [--demo]\n      \
         Start zero-dependency native Rust Desktop GUI (Win32+GDI on Windows, Cocoa+WKWebView on macOS).\n\n  \
         mcp [--data-dir <walDir>] [--circular-max-bytes <bytes>] [--writer-priority low|below-normal|normal]\n      \
         [--file <path>] [--tcp-port 0] [--udp-port 0] [--demo]\n      \
         Start built-in zero-dependency MCP JSON-RPC 2.0 server over stdio.\n\n  \
         discover [--port 4562] [--timeout-ms 1000]\n      \
         Broadcast a UDP discovery probe on the Ethernet LAN to find active LogForge collectors.\n\n  \
         replay <file.lfpack|.lfcol|.ndjson> [--speed 0] [--port 5178]\n      \
         Incident DVR / Time-Travel replay into a live Web viewer.\n\n  \
         demo [--tcp 127.0.0.1:4560] [--count 6] [--writer-priority low|below-normal|normal]\n      \
         Stream Rust StaticLogger demo events + PNG & Playwright trace to a collector.\n\n  \
         embedded-sample [--port 5178] [--duration-sec 0]\n      \
         Run a sample Rust app embedding LogForgeEmbedded with lf_info!/Stage/Artifacts."
    );
}

fn run_web(args: &[String]) -> i32 {
    let port = parse_u16(args, "--port", 5178);
    let tcp_port = parse_u16(args, "--tcp-port", 4560);
    let udp_port = parse_u16(args, "--udp-port", 4561);
    let bind_ip = parse_str(args, "--bind").unwrap_or_else(|| "127.0.0.1".into());
    let api_token = parse_str(args, "--api-token")
        .or_else(|| std::env::var("LOGFORGE_API_TOKEN").ok());
    let cors_allowed_origins = get_all(args, "--cors-origin");
    let allow_insecure_remote = has_flag(args, "--allow-insecure-remote");
    let artifact_roots: Vec<PathBuf> = get_all(args, "--artifact-root")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let strict_artifacts = has_flag(args, "--strict-artifacts");
    let data_dir = parse_str(args, "--data-dir").map(PathBuf::from);
    let max_tcp_line_bytes = parse_usize(args, "--max-line-bytes", 1_048_576);
    let max_tcp_connections = parse_usize(args, "--max-connections", 128);
    let demo = has_flag(args, "--demo");
    let open = has_flag(args, "--open");
    let files = get_all(args, "--file").into_iter().map(PathBuf::from).collect();
    let ipc_endpoint = parse_str(args, "--ipc");
    let serial_ports = get_all(args, "--serial");
    let discovery_port = {
        let dp = parse_u16(
            args,
            "--discover-port",
            if has_flag(args, "--discover") {
                logforge_viewer::transports::DEFAULT_DISCOVERY_PORT
            } else {
                0
            },
        );
        if dp > 0 { Some(dp) } else { None }
    };

    let mut artifact_policy = ArtifactPolicy::default();
    artifact_policy.allowed_roots = artifact_roots;
    artifact_policy.require_allowed_roots = strict_artifacts;

    let mut opts = EmbeddedOptions {
        bind_ip,
        web_port: Some(port),
        tcp_port: if tcp_port > 0 { Some(tcp_port) } else { None },
        udp_port: if udp_port > 0 { Some(udp_port) } else { None },
        ipc_endpoint,
        discovery_port,
        serial_ports,
        data_dir,
        wal_circular_max_bytes: parse_u64(args, "--circular-max-bytes", 0),
        wal_writer_priority: parse_wal_priority(args),
        tail_sampling_enabled: has_flag(args, "--tail-sample"),
        redaction_config: configure_redaction(args),
        max_tcp_line_bytes,
        max_tcp_connections,
        tail_files: files,
        emit_demo_data: demo,
        ..EmbeddedOptions::default()
    };
    opts.web_options = WebServerOptions {
        api_token,
        cors_allowed_origins,
        allow_insecure_remote,
        artifact_policy,
        ..WebServerOptions::default()
    };

    let forge = match LogForgeEmbedded::start(opts) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start LogForge Rust collector: {e}");
            return 1;
        }
    };

    let url = forge.web_url().unwrap_or("");
    println!("LogForge Rust Web UI: {url}");
    println!(
        "Ingest TCP: {} | UDP: {} | OTLP: {url}/v1/logs | Prometheus: {url}/metrics",
        forge.tcp_port().map(|p| p.to_string()).unwrap_or_else(|| "disabled".into()),
        forge.udp_port().map(|p| p.to_string()).unwrap_or_else(|| "disabled".into())
    );

    if open && !url.is_empty() {
        #[cfg(target_os = "windows")]
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
        #[cfg(target_os = "macos")]
        let _ = Command::new("open").arg(url).spawn();
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let _ = Command::new("xdg-open").arg(url).spawn();
    }

    install_stop_handler();
    while !STOP_SIGNALED.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(150));
    }
    println!("Shutting down LogForge Rust collector gracefully...");
    drop(forge);
    0
}

fn run_tui_cmd(args: &[String]) -> i32 {
    let tcp_port = parse_u16(args, "--tcp-port", 4560);
    let udp_port = parse_u16(args, "--udp-port", 4561);
    let web_port = parse_u16(args, "--web-port", 0);
    let data_dir = parse_str(args, "--data-dir").map(PathBuf::from);
    let demo = has_flag(args, "--demo");
    let files = get_all(args, "--file").into_iter().map(PathBuf::from).collect();

    let forge = match LogForgeEmbedded::start(EmbeddedOptions {
        web_port: if web_port > 0 { Some(web_port) } else { None },
        tcp_port: if tcp_port > 0 { Some(tcp_port) } else { None },
        udp_port: if udp_port > 0 { Some(udp_port) } else { None },
        data_dir,
        wal_circular_max_bytes: parse_u64(args, "--circular-max-bytes", 0),
        wal_writer_priority: parse_wal_priority(args),
        tail_sampling_enabled: has_flag(args, "--tail-sample"),
        redaction_config: configure_redaction(args),
        tail_files: files,
        emit_demo_data: demo,
        ..EmbeddedOptions::default()
    }) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start LogForge Rust TUI: {e}");
            return 1;
        }
    };

    if let Err(e) = forge.run_tui(Some(TuiOptions::default())) {
        eprintln!("TUI exited with error: {e}");
        return 1;
    }
    0
}

fn run_gui_cmd(args: &[String]) -> i32 {
    let tcp_port = parse_u16(args, "--tcp-port", 4560);
    let udp_port = parse_u16(args, "--udp-port", 4561);
    let web_port = parse_u16(args, "--web-port", 5178);
    let data_dir = parse_str(args, "--data-dir").map(PathBuf::from);
    let demo = has_flag(args, "--demo");
    let files = get_all(args, "--file").into_iter().map(PathBuf::from).collect();

    let forge = match LogForgeEmbedded::start(EmbeddedOptions {
        web_port: if web_port > 0 { Some(web_port) } else { Some(0) },
        tcp_port: if tcp_port > 0 { Some(tcp_port) } else { None },
        udp_port: if udp_port > 0 { Some(udp_port) } else { None },
        data_dir,
        wal_circular_max_bytes: parse_u64(args, "--circular-max-bytes", 0),
        wal_writer_priority: parse_wal_priority(args),
        tail_sampling_enabled: has_flag(args, "--tail-sample"),
        redaction_config: configure_redaction(args),
        tail_files: files,
        emit_demo_data: demo,
        ..EmbeddedOptions::default()
    }) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start LogForge Rust GUI: {e}");
            return 1;
        }
    };

    if let Err(e) = forge.run_gui(Some(GuiOptions::default())) {
        eprintln!("GUI exited with error: {e}");
        return 1;
    }
    0
}

fn run_mcp_cmd(args: &[String]) -> i32 {
    let tcp_port = parse_u16(args, "--tcp-port", 0);
    let udp_port = parse_u16(args, "--udp-port", 0);
    let data_dir = parse_str(args, "--data-dir").map(PathBuf::from);
    let demo = has_flag(args, "--demo");
    let files = get_all(args, "--file").into_iter().map(PathBuf::from).collect();
    let artifact_roots: Vec<PathBuf> = get_all(args, "--artifact-root").into_iter().map(PathBuf::from).collect();
    let strict_artifacts = has_flag(args, "--strict-artifacts");

    let forge = match LogForgeEmbedded::start(EmbeddedOptions {
        web_port: None,
        tcp_port: if tcp_port > 0 { Some(tcp_port) } else { None },
        udp_port: if udp_port > 0 { Some(udp_port) } else { None },
        data_dir,
        wal_circular_max_bytes: parse_u64(args, "--circular-max-bytes", 0),
        wal_writer_priority: parse_wal_priority(args),
        tail_sampling_enabled: has_flag(args, "--tail-sample"),
        redaction_config: configure_redaction(args),
        tail_files: files,
        attach_static_logger: false,
        emit_demo_data: demo,
        ..EmbeddedOptions::default()
    }) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start LogForge Rust MCP: {e}");
            return 1;
        }
    };

    let mut policy = ArtifactPolicy::default();
    policy.allowed_roots = artifact_roots;
    policy.require_allowed_roots = strict_artifacts;
    let mcp = McpServer::new(forge.store(), policy);
    if let Err(e) = mcp.run_stdio() {
        eprintln!("MCP stdio error: {e}");
        return 1;
    }
    0
}

fn run_discover_cmd(args: &[String]) -> i32 {
    let port = parse_u16(
        args,
        "--port",
        logforge_viewer::transports::DEFAULT_DISCOVERY_PORT,
    );
    let timeout_ms = parse_usize(args, "--timeout-ms", 1000) as u64;
    println!("Scanning Ethernet LAN on UDP:{port} ({timeout_ms}ms)...");
    match logforge_viewer::transports::discover_collectors(port, Duration::from_millis(timeout_ms), None) {
        Ok(found) if found.is_empty() => {
            println!("No LogForge collectors discovered. Start one with --discover.");
            0
        }
        Ok(found) => {
            for b in found {
                println!(
                    "  [{}] {} @ {} | Web:{} TCP:{} UDP:{} IPC:{}",
                    b.engine,
                    b.machine,
                    b.host_address.as_deref().unwrap_or("-"),
                    b.web_port.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    b.tcp_port.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    b.udp_port.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    b.ipc_endpoint.as_deref().unwrap_or("-"),
                );
            }
            0
        }
        Err(e) => {
            eprintln!("Discovery error: {e}");
            1
        }
    }
}

fn run_replay_cmd(args: &[String]) -> i32 {
    let Some(path) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!("Usage: logforge-rs replay <file.lfpack|.lfcol|.ndjson> [--speed 0] [--port 5178]");
        return 1;
    };
    let speed: f64 = parse_str(args, "--speed")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let port = parse_u16(args, "--port", 5178);

    let forge = match LogForgeEmbedded::start(EmbeddedOptions {
        web_port: Some(port),
        tcp_port: None,
        udp_port: None,
        attach_static_logger: false,
        ..EmbeddedOptions::default()
    }) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start replay viewer: {e}");
            return 1;
        }
    };

    println!("Incident DVR Web UI: {}", forge.web_url().unwrap_or("-"));
    match logforge_viewer::v3_engines::replay_into_store(
        std::path::Path::new(path),
        &forge.store(),
        speed,
        None,
    ) {
        Ok((total, replayed)) => {
            println!("Replayed {replayed}/{total} events from {path} (speed={speed}x). Press Ctrl+C to stop.");
        }
        Err(e) => {
            eprintln!("Replay error: {e}");
            return 1;
        }
    }

    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

fn configure_redaction(args: &[String]) -> RedactionConfig {
    let mut cfg = RedactionConfig::default();
    let extra = get_all(args, "--redact-field");
    let mode_raw = parse_str(args, "--redact-mode");
    let key = parse_str(args, "--redact-key");
    if has_flag(args, "--redact-secrets") || !extra.is_empty() || mode_raw.is_some() {
        cfg.enabled = true;
    }
    if let Some(m) = mode_raw {
        cfg.mode = match m.trim().to_ascii_lowercase().as_str() {
            "mask" => RedactionMode::Mask,
            "hmac" | "hmachash" => RedactionMode::HmacHash,
            _ => RedactionMode::Erase,
        };
    }
    if let Some(k) = key {
        if !k.is_empty() {
            cfg.hmac_key = k;
        }
    }
    cfg.field_patterns.extend(extra);
    cfg
}

fn run_demo_client(args: &[String]) -> i32 {
    let tcp = parse_str(args, "--tcp").unwrap_or_else(|| "127.0.0.1:4560".into());
    let count = parse_u16(args, "--count", 6) as usize;

    let tmp_dir = std::env::temp_dir().join("LogForgeRustCliDemo");
    let png = tmp_dir.join("rust-cli-shot.png");
    let trace = tmp_dir.join("rust-cli-trace.zip");
    let _ = create_valid_png(&png, 320, 180, 56, 189, 248);
    let _ = create_valid_playwright_trace_zip(&trace, "run-rust-cli", 1);

    Log::configure(LogConfig {
        application: "logforge-rs.demo".into(),
        machine: "WIN-RUST-CLIENT".into(),
        run_id: Some("run-rust-cli".into()),
        writer_priority: parse_sdk_priority(args),
        tcp_endpoint: Some(tcp),
        ..LogConfig::default()
    });

    let _corr = Log::correlation(None, None);
    let _scope = Log::scope([
        ("Language", LogValue::from("rust")),
        ("PageId", LogValue::from("page-rs-cli")),
    ]);

    for i in 0..count {
        let mut st = Log::stage("CaptureClip", [("ClipNumber", 300 + i as i64)]);
        thread::sleep(Duration::from_millis(12));
        if i == 0 {
            Log::screenshot("Rust CLI screenshot", &png.display().to_string(), Some("Rust Shot"), vec![]);
            Log::playwright_trace("Rust CLI trace", &trace.display().to_string(), Some("Rust Trace"), vec![]);
        } else if i + 1 == count {
            st.fail("Simulated Rust stage timeout");
        }
    }

    Log::flush(Duration::from_secs(3));
    Log::shutdown();
    println!("Sent Rust demo batch ({count} stages + artifacts).");
    0
}

fn run_embedded_sample(args: &[String]) -> i32 {
    let port = parse_u16(args, "--port", 5178);
    let duration_sec = parse_u16(args, "--duration-sec", 0);

    let forge = match LogForgeEmbedded::start(EmbeddedOptions {
        web_port: Some(port),
        tcp_port: None,
        udp_port: None,
        attach_static_logger: true,
        ..EmbeddedOptions::default()
    }) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to start embedded sample: {e}");
            return 1;
        }
    };

    Log::configure(LogConfig {
        application: "RustEmbeddedSample".into(),
        machine: "WIN-RUST-HOST".into(),
        run_id: Some("run-rust-embedded-01".into()),
        ..LogConfig::default()
    });

    {
        let _corr = Log::correlation(None, None);
        let _sc = Log::scope([("ClipNumber", LogValue::from(88)), ("Language", LogValue::from("rust"))]);
        {
            let _st = Log::stage("EmbeddedRustStage", [("PageId", "page-emb-1")]);
            thread::sleep(Duration::from_millis(15));
            lf_info!("Embedded Rust macro event", "Step" => "Capture");
            lf_warn!("Simulated latency spike", "ElapsedMs" => 612.0);
        }
        Log::metric("CaptureFps", 60.0, Some("fps"), vec![]);
    }

    println!(
        "Embedded Rust sample running at {} with {} events.",
        forge.web_url().unwrap_or("-"),
        forge.store().count()
    );

    if duration_sec > 0 {
        thread::sleep(Duration::from_secs(duration_sec as u64));
    } else {
        println!("Press Enter to exit...");
        let mut buf = String::new();
        let _ = std::io::stdin().read_line(&mut buf);
    }
    0
}

fn parse_u16(args: &[String], flag: &str, default: u16) -> u16 {
    args.windows(2)
        .find(|w| w[0].eq_ignore_ascii_case(flag))
        .and_then(|w| w[1].parse::<u16>().ok())
        .unwrap_or(default)
}

fn parse_usize(args: &[String], flag: &str, default: usize) -> usize {
    args.windows(2)
        .find(|w| w[0].eq_ignore_ascii_case(flag))
        .and_then(|w| w[1].parse::<usize>().ok())
        .unwrap_or(default)
}

fn parse_str(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0].eq_ignore_ascii_case(flag))
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case(flag))
}

fn get_all(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0].eq_ignore_ascii_case(flag))
        .map(|w| w[1].clone())
        .collect()
}
