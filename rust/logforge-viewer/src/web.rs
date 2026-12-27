//! Zero-dependency pure-Rust HTTP/1.1 + Keep-Alive + Chunked + SSE server
//! serving the Flagship LogForge Web SPA, Prometheus /metrics, Auth/CORS, and OTLP JSON/Protobuf.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::alerts::{AlertEngine, AlertRule, AnnotationStore, ColorRule, RemoteLevelControlStore};
use crate::analyze::{analyze_bubbleup, build_waterfall, diff_runs, execute_pipe_query, mine_patterns};
use crate::artifacts::{open_artifact_with_policy, ArtifactPolicy, ArtifactValidationError};
use crate::bundle::export_incident_bundle;
use crate::demo::emit_demo_burst;
use crate::json::{parse_json, JsonValue};
use crate::mcp::McpServer;
use crate::model::{now_utc_iso_and_ms, LogArtifact, LogSeverity};
use crate::otlp_proto::parse_otlp_protobuf;
use crate::protocol::{parse_otlp_json, parse_payload};
use crate::query::{
    build_machine_run_tree, compute_metrics, filter_events, summarize_groups, GroupByMode,
    LogFilter, SavedFilter, SavedFilterStore,
};
use crate::store::LogEventStore;
use crate::v3_engines::{
    detect_change_points, encode_columnar, find_similar_events, investigate_incident,
    replay_into_store, FlightRecorderCoordinator,
};

const INDEX_HTML: &str = include_str!("ui/index.html");

#[derive(Clone)]
pub struct WebServerOptions {
    pub api_token: Option<String>,
    pub cors_allowed_origins: Vec<String>,
    pub allow_insecure_remote: bool,
    pub max_body_bytes: usize,
    pub max_connections: usize,
    pub artifact_policy: ArtifactPolicy,
    pub alerts: Option<Arc<AlertEngine>>,
    pub annotations: Option<Arc<AnnotationStore>>,
    pub level_control: Option<Arc<RemoteLevelControlStore>>,
    pub flight_recorder: Option<Arc<FlightRecorderCoordinator>>,
}

impl std::fmt::Debug for WebServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebServerOptions")
            .field("api_token", &self.api_token.as_ref().map(|_| "***"))
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("allow_insecure_remote", &self.allow_insecure_remote)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl Default for WebServerOptions {
    fn default() -> Self {
        Self {
            api_token: None,
            cors_allowed_origins: Vec::new(),
            allow_insecure_remote: false,
            max_body_bytes: 16 * 1024 * 1024,
            max_connections: 256,
            artifact_policy: ArtifactPolicy::default(),
            alerts: None,
            annotations: None,
            level_control: None,
            flight_recorder: None,
        }
    }
}

pub struct WebServer {
    url: String,
    bound_port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WebServer {
    pub fn start(
        store: Arc<LogEventStore>,
        filter_store: Arc<SavedFilterStore>,
        bind_ip: &str,
        port: u16,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
    ) -> io::Result<Self> {
        Self::start_with_options(
            store,
            filter_store,
            bind_ip,
            port,
            tcp_port,
            udp_port,
            WebServerOptions::default(),
        )
    }

    pub fn start_with_options(
        store: Arc<LogEventStore>,
        filter_store: Arc<SavedFilterStore>,
        bind_ip: &str,
        port: u16,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        options: WebServerOptions,
    ) -> io::Result<Self> {
        let addr: SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let is_loopback = match addr.ip() {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        let has_token = options
            .api_token
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !is_loopback && !has_token && !options.allow_insecure_remote {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing to bind LogForge Rust web server to non-loopback address {bind_ip} without api_token (or allow_insecure_remote=true)."
                ),
            ));
        }

        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound_port = listener.local_addr()?.port();
        let url = format!("http://{bind_ip}:{bound_port}");
        let url_c = url.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let mut opts_val = options;
        let alerts_arc = opts_val
            .alerts
            .take()
            .or_else(|| store.alerts())
            .unwrap_or_else(|| Arc::new(AlertEngine::new()));
        if store.alerts().is_none() {
            store.set_alerts(Some(Arc::clone(&alerts_arc)));
        }
        opts_val.alerts = Some(alerts_arc);
        if opts_val.annotations.is_none() {
            opts_val.annotations = Some(Arc::new(AnnotationStore::new(None)));
        }
        if opts_val.level_control.is_none() {
            opts_val.level_control = Some(Arc::new(RemoteLevelControlStore::new()));
        }
        let opts = Arc::new(opts_val);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let max_conns = opts.max_connections.max(1);

        let handle = thread::Builder::new()
            .name("logforge-rs-web".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                            if prev >= max_conns {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                store.inc_dropped_connections();
                                drop(stream);
                                continue;
                            }
                            let s = Arc::clone(&store);
                            let fs = Arc::clone(&filter_store);
                            let st = Arc::clone(&stop_c);
                            let u = url_c.clone();
                            let o = Arc::clone(&opts);
                            let c = Arc::clone(&active_conns);
                            thread::spawn(move || {
                                handle_http_conn(stream, s, fs, st, tcp_port, udp_port, &u, &o, &c);
                            });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            url,
            bound_port,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct HttpConnGuard<'a> {
    store: &'a LogEventStore,
    conns: &'a AtomicUsize,
}

impl<'a> Drop for HttpConnGuard<'a> {
    fn drop(&mut self) {
        self.conns.fetch_sub(1, Ordering::AcqRel);
        self.store.dec_active_http();
    }
}

enum BodyReadResult {
    Ok(Vec<u8>),
    TooLarge,
    IoErr,
}

fn read_chunked_body(
    reader: &mut BufReader<TcpStream>,
    max_body_bytes: usize,
) -> BodyReadResult {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        match reader.read_line(&mut size_line) {
            Ok(0) | Err(_) => return BodyReadResult::IoErr,
            Ok(_) => {}
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = match usize::from_str_radix(hex_part, 16) {
            Ok(v) => v,
            Err(_) => return BodyReadResult::IoErr,
        };
        if chunk_len == 0 {
            // Drain optional trailing headers until empty line
            loop {
                let mut tr = String::new();
                match reader.read_line(&mut tr) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if tr.trim().is_empty() => break,
                    Ok(_) => {}
                }
            }
            return BodyReadResult::Ok(body);
        }
        if body.len().saturating_add(chunk_len) > max_body_bytes {
            return BodyReadResult::TooLarge;
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        if reader.read_exact(&mut body[start..]).is_err() {
            return BodyReadResult::IoErr;
        }
        let mut crlf = [0u8; 2];
        if reader.read_exact(&mut crlf).is_err() {
            return BodyReadResult::IoErr;
        }
    }
}

fn handle_http_conn(
    stream: TcpStream,
    store: Arc<LogEventStore>,
    filter_store: Arc<SavedFilterStore>,
    stop: Arc<AtomicBool>,
    tcp_port: Option<u16>,
    udp_port: Option<u16>,
    web_url: &str,
    options: &WebServerOptions,
    conns: &AtomicUsize,
) {
    store.inc_active_http();
    let _guard = HttpConnGuard {
        store: &store,
        conns,
    };

    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::with_capacity(16384, stream);

    while !stop.load(Ordering::Relaxed) {
        let mut request_line = String::new();
        match reader.read_line(&mut request_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0].to_string();
        let raw_target = parts[1].to_string();
        let version = parts.get(2).copied().unwrap_or("HTTP/1.1");

        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut content_type = String::new();
        let mut origin: Option<String> = None;
        let mut auth_header: Option<String> = None;
        let mut x_token_header: Option<String> = None;
        let mut conn_hdr: Option<String> = None;

        loop {
            let mut hline = String::new();
            if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = hline.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim();
                let vl = v.trim();
                if kl.eq_ignore_ascii_case("Content-Length") {
                    content_length = vl.parse().unwrap_or(0);
                } else if kl.eq_ignore_ascii_case("Transfer-Encoding")
                    && vl.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if kl.eq_ignore_ascii_case("Content-Type") {
                    content_type = vl.to_string();
                } else if kl.eq_ignore_ascii_case("Origin") {
                    origin = Some(vl.to_string());
                } else if kl.eq_ignore_ascii_case("Authorization") {
                    auth_header = Some(vl.to_string());
                } else if kl.eq_ignore_ascii_case("X-LogForge-Token") {
                    x_token_header = Some(vl.to_string());
                } else if kl.eq_ignore_ascii_case("Connection") {
                    conn_hdr = Some(vl.to_string());
                }
            }
        }

        let want_close = match conn_hdr.as_deref() {
            Some(c) if c.eq_ignore_ascii_case("close") => true,
            Some(c) if c.eq_ignore_ascii_case("keep-alive") => false,
            _ => version.eq_ignore_ascii_case("HTTP/1.0"),
        };

        let cors_hdr = build_cors_headers(origin.as_deref(), &options.cors_allowed_origins);

        if is_chunked && content_length > 0 {
            // Read body only if present
        }
        let body_bytes = if is_chunked {
            match read_chunked_body(&mut reader, options.max_body_bytes) {
                BodyReadResult::Ok(b) => b,
                BodyReadResult::TooLarge => {
                    store.inc_dropped_oversized();
                    write_error_ext(
                        &mut writer,
                        413,
                        "Payload Too Large",
                        "Request body exceeds max_body_bytes.",
                        &cors_hdr,
                        true,
                    );
                    return;
                }
                BodyReadResult::IoErr => return,
            }
        } else if content_length > options.max_body_bytes {
            store.inc_dropped_oversized();
            write_error_ext(
                &mut writer,
                413,
                "Payload Too Large",
                "Request Content-Length exceeds max_body_bytes.",
                &cors_hdr,
                true,
            );
            return;
        } else if content_length > 0 {
            let mut b = vec![0u8; content_length];
            if reader.read_exact(&mut b).is_err() {
                return;
            }
            b
        } else {
            Vec::new()
        };

        let (path, query_str) = match raw_target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_target.as_str(), ""),
        };
        let query = parse_query_params(query_str);

        if method == "OPTIONS" {
            write_response_ext(&mut writer, 204, "No Content", "text/plain", b"", &cors_hdr, want_close);
            if want_close {
                return;
            }
            continue;
        }

        let is_protected = path.starts_with("/api/")
            || path.starts_with("/ingest/")
            || path == "/mcp"
            || path == "/v1/logs"
            || path == "/metrics";
        if let Some(ref expected) = options.api_token {
            if !expected.trim().is_empty() && is_protected {
                let candidate = extract_token(
                    auth_header.as_deref(),
                    x_token_header.as_deref(),
                    query.get("token").map(|s| s.as_str()),
                );
                let ok = candidate
                    .map(|c| constant_time_eq(expected.as_bytes(), c.as_bytes()))
                    .unwrap_or(false);
                if !ok {
                    write_error_ext(
                        &mut writer,
                        401,
                        "Unauthorized",
                        "Unauthorized: valid Bearer or X-LogForge-Token required.",
                        &cors_hdr,
                        true,
                    );
                    return;
                }
            }
        }

        if method == "GET" && path == "/api/stream" {
            serve_sse(&mut writer, &store, options.alerts.as_deref(), &query, &stop, &cors_hdr);
            return;
        }

        let body_str = String::from_utf8_lossy(&body_bytes);

        match (method.as_str(), path) {
            ("GET", "/") => {
                write_response_ext(
                    &mut writer,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    &cors_hdr,
                    want_close,
                );
            }
            ("GET", "/api/health") => {
                let snap = store.snapshot();
                let metrics = compute_metrics(&snap);
                let err_c = metrics.level_counts.get("Error").copied().unwrap_or(0)
                    + metrics.level_counts.get("Fatal").copied().unwrap_or(0);
                let warn_c = metrics.level_counts.get("Warn").copied().unwrap_or(0);

                let mut obj = BTreeMap::new();
                obj.insert("status".into(), JsonValue::Str("ok".into()));
                obj.insert("engine".into(), JsonValue::Str("Rust".into()));
                obj.insert("count".into(), JsonValue::Int(store.count() as i64));
                obj.insert("capacity".into(), JsonValue::Int(store.capacity() as i64));
                obj.insert("totalIngested".into(), JsonValue::Int(store.total_ingested() as i64));
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                obj.insert("errorCount".into(), JsonValue::Int(err_c as i64));
                obj.insert("warnCount".into(), JsonValue::Int(warn_c as i64));
                obj.insert("p95ElapsedMs".into(), JsonValue::Float(metrics.p95_elapsed_ms));
                obj.insert("droppedOversized".into(), JsonValue::Int(store.dropped_oversized() as i64));
                obj.insert("droppedConnections".into(), JsonValue::Int(store.dropped_connections() as i64));
                obj.insert("droppedParseErrors".into(), JsonValue::Int(store.dropped_parse_errors() as i64));
                obj.insert("activeTcp".into(), JsonValue::Int(store.active_tcp_connections()));
                obj.insert("activeHttp".into(), JsonValue::Int(store.active_http_connections()));
                obj.insert("activeSse".into(), JsonValue::Int(store.active_sse_connections()));
                obj.insert("walBytesWritten".into(), JsonValue::Int(store.wal_bytes_written() as i64));
                obj.insert("walCorruptLinesSkipped".into(), JsonValue::Int(store.wal_corrupt_lines_skipped() as i64));
                obj.insert("uptimeSeconds".into(), JsonValue::Float((store.uptime_seconds() * 100.0).round() / 100.0));
                obj.insert(
                    "authRequired".into(),
                    JsonValue::Bool(options.api_token.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)),
                );
                obj.insert("tlsEnabled".into(), JsonValue::Bool(false));
                obj.insert(
                    "tcpPort".into(),
                    tcp_port.map(|p| JsonValue::Int(p as i64)).unwrap_or(JsonValue::Null),
                );
                obj.insert(
                    "udpPort".into(),
                    udp_port.map(|p| JsonValue::Int(p as i64)).unwrap_or(JsonValue::Null),
                );
                obj.insert("webUrl".into(), JsonValue::Str(web_url.to_string()));
                write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
            }
            ("GET", "/metrics") => {
                let prom = format_prometheus_metrics(&store);
                write_response_ext(
                    &mut writer,
                    200,
                    "OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    prom.as_bytes(),
                    &cors_hdr,
                    want_close,
                );
            }
            ("GET", "/api/metrics") => {
                let filter = build_filter(&query);
                let filtered = filter_events(&store.snapshot(), &filter);
                let metrics = compute_metrics(&filtered);
                write_json_ext(&mut writer, 200, "OK", &metrics.to_json_value(), &cors_hdr, want_close);
            }
            ("GET", "/api/events") => {
                let filter = build_filter(&query);
                let after_seq = query.get("afterSeq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let limit = query
                    .get("limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .map(|n| n.min(100_000))
                    .unwrap_or(50_000);

                let source = if after_seq > 0 {
                    store.events_after(after_seq, None)
                } else {
                    store.snapshot()
                };
                let filtered = filter_events(&source, &filter);
                let filtered_count = filtered.len();
                let start = filtered_count.saturating_sub(limit);
                let sliced = &filtered[start..];

                let mut obj = BTreeMap::new();
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                obj.insert("totalCount".into(), JsonValue::Int(store.count() as i64));
                obj.insert("filteredCount".into(), JsonValue::Int(filtered_count as i64));
                obj.insert(
                    "events".into(),
                    JsonValue::Array(sliced.iter().map(|e| e.to_json_value()).collect()),
                );
                write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
            }
            ("GET", "/api/groups") => {
                let filter = build_filter(&query);
                let events = filter_events(&store.snapshot(), &filter);
                let tree = build_machine_run_tree(&events);
                let stages = summarize_groups(&events, GroupByMode::Stage);
                let metrics = compute_metrics(&events);

                let mut obj = BTreeMap::new();
                obj.insert(
                    "machines".into(),
                    JsonValue::Array(tree.iter().map(|m| m.to_json_value()).collect()),
                );
                obj.insert(
                    "stages".into(),
                    JsonValue::Array(stages.iter().map(|s| s.to_json_value()).collect()),
                );
                obj.insert(
                    "loggers".into(),
                    metrics.to_json_value().get_ci("topLoggers").cloned().unwrap_or(JsonValue::Array(vec![])),
                );
                write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
            }
            ("GET", "/api/filters") => {
                let all = filter_store.get_all();
                let arr = JsonValue::Array(all.iter().map(|f| f.to_json_value()).collect());
                write_json_ext(&mut writer, 200, "OK", &arr, &cors_hdr, want_close);
            }
            ("POST", "/api/filters") => {
                match parse_json(&body_str).ok().and_then(|v| SavedFilter::from_json_value(&v)) {
                    Some(sf) => {
                        let json_val = sf.to_json_value();
                        filter_store.save(sf);
                        write_json_ext(&mut writer, 200, "OK", &json_val, &cors_hdr, want_close);
                    }
                    None => write_error_ext(&mut writer, 400, "Bad Request", "Filter name is required.", &cors_hdr, want_close),
                }
            }
            ("DELETE", p) if p.starts_with("/api/filters/") => {
                let encoded = &p["/api/filters/".len()..];
                let name = url_decode(encoded);
                if filter_store.delete(&name) {
                    let mut obj = BTreeMap::new();
                    obj.insert("deleted".into(), JsonValue::Bool(true));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
                } else {
                    write_error_ext(&mut writer, 404, "Not Found", "Filter not found.", &cors_hdr, want_close);
                }
            }
            ("POST", "/api/ingest") => {
                let events = parse_payload(&body_str);
                if events.is_empty() {
                    store.inc_dropped_parse_errors();
                    write_error_ext(&mut writer, 400, "Bad Request", "No valid events found in payload.", &cors_hdr, want_close);
                } else {
                    let added = store.append_batch(events);
                    let mut obj = BTreeMap::new();
                    obj.insert("ingested".into(), JsonValue::Int(added.len() as i64));
                    obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
                }
            }
            ("POST", "/v1/logs") => {
                let ct_lower = content_type.to_ascii_lowercase();
                let parsed = if ct_lower.contains("protobuf") || ct_lower.contains("octet-stream") {
                    parse_otlp_protobuf(&body_bytes)
                } else {
                    parse_otlp_json(&body_str)
                };
                match parsed {
                    Ok(events) => {
                        let added = store.append_batch(events);
                        let mut obj = BTreeMap::new();
                        obj.insert("ingested".into(), JsonValue::Int(added.len() as i64));
                        obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                        write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
                    }
                    Err(e) => {
                        store.inc_dropped_parse_errors();
                        write_error_ext(&mut writer, 400, "Bad Request", &e, &cors_hdr, want_close);
                    }
                }
            }
            ("GET", "/api/artifacts/file") => {
                let seq = query.get("seq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let idx = query.get("index").and_then(|s| s.parse::<usize>().ok());
                match (store.get_by_sequence_id(seq), idx) {
                    (Some(evt), Some(i)) if i < evt.artifacts.len() => {
                        let art = &evt.artifacts[i];
                        match options.artifact_policy.validate_local_file(&art.path) {
                            Ok(canon) => {
                                if let Ok(bytes) = fs::read(&canon) {
                                    let mime = art
                                        .mime_type
                                        .as_deref()
                                        .unwrap_or_else(|| LogArtifact::infer_mime_type(&art.kind, &art.path));
                                    write_response_ext(&mut writer, 200, "OK", mime, &bytes, &cors_hdr, want_close);
                                } else {
                                    write_error_ext(&mut writer, 500, "Internal Server Error", "Failed to read artifact.", &cors_hdr, want_close);
                                }
                            }
                            Err((ArtifactValidationError::NotFound, msg)) => {
                                write_error_ext(&mut writer, 404, "Not Found", &msg, &cors_hdr, want_close);
                            }
                            Err((_, msg)) => {
                                write_error_ext(&mut writer, 403, "Forbidden", &msg, &cors_hdr, want_close);
                            }
                        }
                    }
                    _ => write_error_ext(&mut writer, 404, "Not Found", "Artifact not found.", &cors_hdr, want_close),
                }
            }
            ("POST", "/api/artifacts/open") => {
                let seq = query.get("seq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let idx = query.get("index").and_then(|s| s.parse::<usize>().ok());
                match (store.get_by_sequence_id(seq), idx) {
                    (Some(evt), Some(i)) if i < evt.artifacts.len() => {
                        let art = &evt.artifacts[i];
                        let is_url = art.kind == LogArtifact::KIND_URL
                            || art.path.starts_with("http://")
                            || art.path.starts_with("https://");
                        if !is_url {
                            if let Err((kind, msg)) = options.artifact_policy.validate_local_file(&art.path) {
                                if kind != ArtifactValidationError::NotFound {
                                    write_error_ext(&mut writer, 403, "Forbidden", &msg, &cors_hdr, want_close);
                                    if want_close {
                                        return;
                                    }
                                    continue;
                                }
                            }
                        }
                        let res = open_artifact_with_policy(art, &options.artifact_policy);
                        write_json_ext(&mut writer, 200, "OK", &res.to_json_value(), &cors_hdr, want_close);
                    }
                    _ => write_error_ext(&mut writer, 404, "Not Found", "Artifact not found.", &cors_hdr, want_close),
                }
            }
            ("POST", "/api/demo") => {
                let added = emit_demo_burst(&store, None);
                let mut obj = BTreeMap::new();
                obj.insert("emitted".into(), JsonValue::Int(added.len() as i64));
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
            }
            ("POST", "/api/clear") => {
                store.clear();
                let mut obj = BTreeMap::new();
                obj.insert("cleared".into(), JsonValue::Bool(true));
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
            }
            ("GET", "/api/export") => {
                let filter = build_filter(&query);
                let ndjson = store.export_ndjson(Some(&filter));
                let conn_str = if want_close { "close" } else { "keep-alive" };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nContent-Disposition: attachment; filename=\"logforge-export.ndjson\"\r\n{cors_hdr}Connection: {conn_str}\r\nContent-Length: {}\r\n\r\n",
                    ndjson.len()
                );
                let _ = writer.write_all(header.as_bytes());
                let _ = writer.write_all(ndjson.as_bytes());
                let _ = writer.flush();
            }
            ("GET", "/api/export/bundle") => {
                let filter = build_filter(&query);
                let snap = store.snapshot();
                let res = export_incident_bundle(
                    &snap,
                    Some(&filter),
                    &options.artifact_policy,
                    options.annotations.as_deref(),
                    "Rust",
                );
                let conn_str = if want_close { "close" } else { "keep-alive" };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"logforge-incident.lfpack\"\r\n{cors_hdr}Connection: {conn_str}\r\nContent-Length: {}\r\n\r\n",
                    res.zip_bytes.len()
                );
                let _ = writer.write_all(header.as_bytes());
                let _ = writer.write_all(&res.zip_bytes);
                let _ = writer.flush();
            }
            ("POST", "/ingest/clef") => {
                let events = parse_payload(&body_str);
                if events.is_empty() {
                    store.inc_dropped_parse_errors();
                    write_error_ext(&mut writer, 400, "Bad Request", "Could not parse CLEF payload.", &cors_hdr, want_close);
                } else {
                    let added = store.append_batch(events);
                    let mut obj = BTreeMap::new();
                    obj.insert("ingested".into(), JsonValue::Int(added.len() as i64));
                    obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(obj), &cors_hdr, want_close);
                }
            }
            ("POST", "/api/analyze/bubbleup") => {
                let mut aq: Option<String> = None;
                let mut bq: Option<String> = None;
                if let Ok(v) = parse_json(&body_str) {
                    aq = v.get_ci("anomalyQuery").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()).map(|s| s.to_string());
                    bq = v.get_ci("baselineQuery").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()).map(|s| s.to_string());
                }
                let af = aq.map(|q| LogFilter { search_query: Some(q), ..LogFilter::default() });
                let bf = bq.map(|q| LogFilter { search_query: Some(q), ..LogFilter::default() });
                let report = analyze_bubbleup(&store.snapshot(), af.as_ref(), bf.as_ref(), 12);
                write_json_ext(&mut writer, 200, "OK", &report, &cors_hdr, want_close);
            }
            ("GET", "/api/analyze/waterfall") => {
                let run_id = query.get("runId").map(|s| s.as_str()).filter(|s| !s.trim().is_empty());
                let trace_id = query.get("traceId").map(|s| s.as_str()).filter(|s| !s.trim().is_empty());
                let report = build_waterfall(&store.snapshot(), run_id, trace_id);
                write_json_ext(&mut writer, 200, "OK", &report, &cors_hdr, want_close);
            }
            ("GET", "/api/analyze/run-diff") => {
                let baseline = query.get("baseline").map(|s| s.trim()).unwrap_or("");
                let target = query.get("target").map(|s| s.trim()).unwrap_or("");
                if baseline.is_empty() || target.is_empty() {
                    write_error_ext(&mut writer, 400, "Bad Request", "Both 'baseline' and 'target' runId params are required.", &cors_hdr, want_close);
                } else {
                    let report = diff_runs(&store.snapshot(), baseline, target);
                    write_json_ext(&mut writer, 200, "OK", &report, &cors_hdr, want_close);
                }
            }
            ("POST", "/api/analyze/pipe") => {
                let pipe_q = parse_json(&body_str)
                    .ok()
                    .and_then(|v| v.get_ci("query").and_then(|x| x.as_str()).map(|s| s.to_string()))
                    .unwrap_or_default();
                let res = execute_pipe_query(&store.snapshot(), &pipe_q, None);
                write_json_ext(&mut writer, 200, "OK", &res, &cors_hdr, want_close);
            }
            ("GET", "/api/analyze/patterns") => {
                let filter = build_filter(&query);
                let max_p = query.get("max").and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0).unwrap_or(100).min(500);
                let filtered = filter_events(&store.snapshot(), &filter);
                let patterns = mine_patterns(&filtered, max_p);
                write_json_ext(&mut writer, 200, "OK", &patterns, &cors_hdr, want_close);
            }
            ("GET", "/api/alerts") => {
                let rules = options.alerts.as_ref().map(|a| a.get_rules()).unwrap_or_default();
                let arr = JsonValue::Array(rules.iter().map(|r| r.to_json_value()).collect());
                write_json_ext(&mut writer, 200, "OK", &arr, &cors_hdr, want_close);
            }
            ("POST", "/api/alerts") => {
                let Some(ref alerts) = options.alerts else {
                    write_error_ext(&mut writer, 500, "Error", "Alert engine unavailable.", &cors_hdr, want_close);
                    continue;
                };
                match parse_json(&body_str).ok().and_then(|v| AlertRule::from_json_value(&v, alerts.next_rule_seq())) {
                    Some(rule) => {
                        let saved = alerts.upsert_rule(rule);
                        write_json_ext(&mut writer, 200, "OK", &saved.to_json_value(), &cors_hdr, want_close);
                    }
                    None => write_error_ext(&mut writer, 400, "Bad Request", "Alert rule 'name' is required.", &cors_hdr, want_close),
                }
            }
            ("DELETE", p) if p.starts_with("/api/alerts/") => {
                let id = url_decode(&p["/api/alerts/".len()..]);
                let deleted = options.alerts.as_ref().map(|a| a.delete_rule(&id)).unwrap_or(false);
                if deleted {
                    let mut o = BTreeMap::new();
                    o.insert("deleted".into(), JsonValue::Bool(true));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(o), &cors_hdr, want_close);
                } else {
                    write_error_ext(&mut writer, 404, "Not Found", "Alert rule not found.", &cors_hdr, want_close);
                }
            }
            ("GET", "/api/alerts/history") => {
                let limit = query.get("limit").and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0).unwrap_or(100).min(500);
                let hist = options.alerts.as_ref().map(|a| a.get_history(limit)).unwrap_or_default();
                let arr = JsonValue::Array(hist.iter().map(|t| t.to_json_value()).collect());
                write_json_ext(&mut writer, 200, "OK", &arr, &cors_hdr, want_close);
            }
            ("GET", "/api/annotations") => {
                let list = options.annotations.as_ref().map(|a| a.get_annotations()).unwrap_or_default();
                let arr = JsonValue::Array(list.iter().map(|x| x.to_json_value()).collect());
                write_json_ext(&mut writer, 200, "OK", &arr, &cors_hdr, want_close);
            }
            ("POST", "/api/annotations") => {
                let Some(ref anns) = options.annotations else {
                    write_error_ext(&mut writer, 500, "Error", "Annotation store unavailable.", &cors_hdr, want_close);
                    continue;
                };
                match parse_json(&body_str).ok() {
                    Some(v) => {
                        let seq = v.get_ci("sequenceId").and_then(|x| x.as_i64()).unwrap_or(0);
                        if seq <= 0 {
                            write_error_ext(&mut writer, 400, "Bad Request", "Valid 'sequenceId' is required.", &cors_hdr, want_close);
                        } else {
                            let bm = v.get_ci("bookmarked").and_then(|x| x.as_bool()).unwrap_or(false);
                            let note = v.get_ci("note").and_then(|x| x.as_str()).map(|s| s.to_string());
                            let saved = anns.upsert_annotation(seq as u64, bm, note);
                            write_json_ext(&mut writer, 200, "OK", &saved.to_json_value(), &cors_hdr, want_close);
                        }
                    }
                    None => write_error_ext(&mut writer, 400, "Bad Request", "Invalid JSON.", &cors_hdr, want_close),
                }
            }
            ("DELETE", p) if p.starts_with("/api/annotations/") => {
                let seq = p["/api/annotations/".len()..].parse::<u64>().unwrap_or(0);
                let deleted = options.annotations.as_ref().map(|a| a.delete_annotation(seq)).unwrap_or(false);
                if deleted {
                    let mut o = BTreeMap::new();
                    o.insert("deleted".into(), JsonValue::Bool(true));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(o), &cors_hdr, want_close);
                } else {
                    write_error_ext(&mut writer, 404, "Not Found", "Annotation not found.", &cors_hdr, want_close);
                }
            }
            ("GET", "/api/color-rules") => {
                let list = options.annotations.as_ref().map(|a| a.get_color_rules()).unwrap_or_default();
                let arr = JsonValue::Array(list.iter().map(|x| x.to_json_value()).collect());
                write_json_ext(&mut writer, 200, "OK", &arr, &cors_hdr, want_close);
            }
            ("POST", "/api/color-rules") => {
                let Some(ref anns) = options.annotations else {
                    write_error_ext(&mut writer, 500, "Error", "Annotation store unavailable.", &cors_hdr, want_close);
                    continue;
                };
                match parse_json(&body_str).ok() {
                    Some(v) => {
                        let q = v.get_ci("query").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                        if q.is_empty() {
                            write_error_ext(&mut writer, 400, "Bad Request", "Color rule 'query' is required.", &cors_hdr, want_close);
                        } else {
                            let id = v.get_ci("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let name = v.get_ci("name").and_then(|x| x.as_str()).unwrap_or(&q).to_string();
                            let color_hex = v.get_ci("colorHex").and_then(|x| x.as_str()).unwrap_or("#38bdf8").to_string();
                            let saved = anns.upsert_color_rule(ColorRule { id, name, query: q, color_hex });
                            write_json_ext(&mut writer, 200, "OK", &saved.to_json_value(), &cors_hdr, want_close);
                        }
                    }
                    None => write_error_ext(&mut writer, 400, "Bad Request", "Invalid JSON.", &cors_hdr, want_close),
                }
            }
            ("DELETE", p) if p.starts_with("/api/color-rules/") => {
                let id = url_decode(&p["/api/color-rules/".len()..]);
                let deleted = options.annotations.as_ref().map(|a| a.delete_color_rule(&id)).unwrap_or(false);
                if deleted {
                    let mut o = BTreeMap::new();
                    o.insert("deleted".into(), JsonValue::Bool(true));
                    write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(o), &cors_hdr, want_close);
                } else {
                    write_error_ext(&mut writer, 404, "Not Found", "Color rule not found.", &cors_hdr, want_close);
                }
            }
            ("GET", "/api/control/levels") => {
                let app = query.get("app").map(|s| s.as_str()).filter(|s| !s.trim().is_empty());
                let snap = options
                    .level_control
                    .as_ref()
                    .map(|lc| lc.snapshot_json(app))
                    .unwrap_or(JsonValue::Object(BTreeMap::new()));
                write_json_ext(&mut writer, 200, "OK", &snap, &cors_hdr, want_close);
            }
            ("POST", "/api/control/levels") => {
                let Some(ref lc) = options.level_control else {
                    write_error_ext(&mut writer, 500, "Error", "Level control unavailable.", &cors_hdr, want_close);
                    continue;
                };
                let mut def_spec = None;
                let mut app_specs: Option<BTreeMap<String, String>> = None;
                if let Ok(v) = parse_json(&body_str) {
                    def_spec = v.get_ci("defaultFilterSpec").and_then(|x| x.as_str()).map(|s| s.to_string());
                    if let Some(obj) = v.get_ci("applicationSpecs").and_then(|x| x.as_object()) {
                        let mut m = BTreeMap::new();
                        for (k, val) in obj {
                            if let Some(s) = val.as_str() {
                                m.insert(k.clone(), s.to_string());
                            }
                        }
                        app_specs = Some(m);
                    }
                }
                let updated = lc.update(def_spec, app_specs);
                write_json_ext(&mut writer, 200, "OK", &updated, &cors_hdr, want_close);
            }
            ("POST", "/mcp") => {
                let mcp = McpServer::new(Arc::clone(&store), options.artifact_policy.clone());
                let resp = mcp.handle_json_rpc(&body_str);
                if resp.is_empty() {
                    write_response_ext(&mut writer, 204, "No Content", "text/plain", b"", &cors_hdr, want_close);
                } else {
                    write_response_ext(
                        &mut writer,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        resp.as_bytes(),
                        &cors_hdr,
                        want_close,
                    );
                }
            }
            ("GET", "/api/analyze/anomalies") => {
                let z = query
                    .get("z")
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(2.5);
                let snap = store.snapshot();
                let res = detect_change_points(&snap, z, 4);
                write_json_ext(&mut writer, 200, "OK", &res, &cors_hdr, want_close);
            }
            ("GET", "/api/analyze/similar") => {
                let seq = query
                    .get("seq")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let top = query
                    .get("top")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(10);
                let snap = store.snapshot();
                let res = find_similar_events(&snap, seq, top);
                write_json_ext(&mut writer, 200, "OK", &res, &cors_hdr, want_close);
            }
            ("GET", "/api/analyze/investigate") => {
                let snap = store.snapshot();
                let res = investigate_incident(&snap);
                write_json_ext(&mut writer, 200, "OK", &res, &cors_hdr, want_close);
            }
            ("GET", "/api/export/columnar") => {
                let snap = store.snapshot();
                let enc = encode_columnar(&snap);
                let extra = format!(
                    "{cors_hdr}Content-Disposition: attachment; filename=\"logforge-events.lfcol\"\r\nX-Compression-Ratio: {:.2}\r\nX-Template-Count: {}\r\n",
                    enc.compression_ratio, enc.template_count
                );
                write_response_ext(
                    &mut writer,
                    200,
                    "OK",
                    "application/octet-stream",
                    &enc.bytes,
                    &extra,
                    want_close,
                );
            }
            ("GET", "/api/flight-recorder/status") => {
                let res = options
                    .flight_recorder
                    .as_ref()
                    .map(|fr| fr.status_json())
                    .unwrap_or_else(|| FlightRecorderCoordinator::new().status_json());
                write_json_ext(&mut writer, 200, "OK", &res, &cors_hdr, want_close);
            }
            ("POST", "/api/flight-recorder/trigger") => {
                let mut reason = "Manual flight-recorder dump".to_string();
                let mut source: Option<String> = None;
                let mut udp_port: Option<u16> = None;
                let mut bundle_dir: Option<std::path::PathBuf> = None;
                if let Ok(v) = parse_json(&body_str) {
                    if let Some(r) = v.get_ci("reason").and_then(|x| x.as_str()) {
                        reason = r.to_string();
                    }
                    source = v.get_ci("sourceMachine").and_then(|x| x.as_str()).map(|s| s.to_string());
                    udp_port = v.get_ci("udpBroadcastPort").and_then(|x| x.as_i64()).map(|p| p as u16);
                    bundle_dir = v.get_ci("autoBundleDir").and_then(|x| x.as_str()).map(std::path::PathBuf::from);
                }
                let trig = match options.flight_recorder {
                    Some(ref fr) => fr.trigger_dump(
                        &reason,
                        source.as_deref(),
                        &store,
                        &options.artifact_policy,
                        options.annotations.as_deref(),
                        udp_port,
                        bundle_dir.as_deref(),
                    ),
                    None => FlightRecorderCoordinator::new().trigger_dump(
                        &reason,
                        source.as_deref(),
                        &store,
                        &options.artifact_policy,
                        options.annotations.as_deref(),
                        udp_port,
                        bundle_dir.as_deref(),
                    ),
                };
                write_json_ext(&mut writer, 200, "OK", &trig.to_json_value(), &cors_hdr, want_close);
            }
            ("POST", "/api/import/archive") => {
                let filename = query
                    .get("filename")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let res: Result<(Vec<crate::model::LogEvent>, &'static str), String> =
                    if body_bytes.len() >= 8 && &body_bytes[..8] == b"LFCOL1\0\0" {
                        crate::v3_engines::decode_columnar(&body_bytes).map(|ev| (ev, "lfcol"))
                    } else if body_bytes.len() >= 4 && &body_bytes[..4] == b"PK\x03\x04" {
                        crate::v3_engines::load_events_from_zip_bytes(&body_bytes).map(|ev| (ev, "lfpack/zip"))
                    } else if body_bytes.len() >= 2 && body_bytes[0] == 0x1F && body_bytes[1] == 0x8B {
                        crate::gzip::gzip_decompress(&body_bytes, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .map(|raw| {
                                let txt = String::from_utf8_lossy(&raw);
                                (txt.lines().flat_map(parse_payload).collect(), "gzip")
                            })
                    } else if filename.ends_with(".lfcol") {
                        crate::v3_engines::decode_columnar(&body_bytes).map(|ev| (ev, "lfcol"))
                    } else if filename.ends_with(".lfpack") || filename.ends_with(".zip") {
                        crate::v3_engines::load_events_from_zip_bytes(&body_bytes).map(|ev| (ev, "lfpack/zip"))
                    } else {
                        let txt = String::from_utf8_lossy(&body_bytes);
                        Ok((txt.lines().flat_map(parse_payload).collect(), "text"))
                    };
                match res {
                    Ok((events, fmt)) => {
                        let count = events.len();
                        if count > 0 {
                            store.append_batch(events);
                        }
                        let mut o = BTreeMap::new();
                        o.insert("imported".into(), JsonValue::Int(count as i64));
                        o.insert("format".into(), JsonValue::Str(fmt.into()));
                        write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(o), &cors_hdr, want_close);
                    }
                    Err(e) => write_error_ext(&mut writer, 400, "Bad Request", &e, &cors_hdr, want_close),
                }
            }
            ("POST", "/api/replay") => {
                let parsed = parse_json(&body_str).ok();
                let path_str = parsed
                    .as_ref()
                    .and_then(|v| v.get_ci("path"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let speed = parsed
                    .as_ref()
                    .and_then(|v| v.get_ci("speed"))
                    .and_then(|x| x.as_f64())
                    .unwrap_or(0.0);
                if path_str.trim().is_empty() {
                    write_error_ext(&mut writer, 400, "Bad Request", "path required.", &cors_hdr, want_close);
                } else {
                    match replay_into_store(std::path::Path::new(path_str), &store, speed, None) {
                        Ok((total, replayed)) => {
                            let mut o = BTreeMap::new();
                            o.insert("sourcePath".into(), JsonValue::Str(path_str.into()));
                            o.insert("totalLoaded".into(), JsonValue::Int(total as i64));
                            o.insert("replayedCount".into(), JsonValue::Int(replayed as i64));
                            o.insert("speedMultiplier".into(), JsonValue::Float(speed));
                            write_json_ext(&mut writer, 200, "OK", &JsonValue::Object(o), &cors_hdr, want_close);
                        }
                        Err(e) => write_error_ext(&mut writer, 400, "Bad Request", &e, &cors_hdr, want_close),
                    }
                }
            }
            _ => write_error_ext(&mut writer, 404, "Not Found", "Unknown endpoint.", &cors_hdr, want_close),
        }

        if want_close {
            return;
        }
    }
}

fn format_prometheus_metrics(store: &LogEventStore) -> String {
    let snap = store.snapshot();
    let metrics = compute_metrics(&snap);
    let mut s = String::with_capacity(1024);
    s.push_str("# HELP logforge_events_ingested_total Total log events ingested since collector start.\n");
    s.push_str("# TYPE logforge_events_ingested_total counter\n");
    s.push_str(&format!("logforge_events_ingested_total {}\n", store.total_ingested()));
    s.push_str("# HELP logforge_events_stored Current events held in the bounded ring buffer.\n");
    s.push_str("# TYPE logforge_events_stored gauge\n");
    s.push_str(&format!("logforge_events_stored {}\n", store.count()));
    s.push_str("# HELP logforge_store_capacity Maximum ring buffer event capacity.\n");
    s.push_str("# TYPE logforge_store_capacity gauge\n");
    s.push_str(&format!("logforge_store_capacity {}\n", store.capacity()));
    s.push_str("# HELP logforge_events_dropped_total Dropped events/connections grouped by reason.\n");
    s.push_str("# TYPE logforge_events_dropped_total counter\n");
    s.push_str(&format!("logforge_events_dropped_total{{reason=\"oversized\"}} {}\n", store.dropped_oversized()));
    s.push_str(&format!("logforge_events_dropped_total{{reason=\"connection_limit\"}} {}\n", store.dropped_connections()));
    s.push_str(&format!("logforge_events_dropped_total{{reason=\"parse_error\"}} {}\n", store.dropped_parse_errors()));
    s.push_str("# HELP logforge_events_by_severity Current stored events by severity.\n");
    s.push_str("# TYPE logforge_events_by_severity gauge\n");
    for sev in ["Trace", "Debug", "Info", "Warn", "Error", "Fatal"] {
        let c = metrics.level_counts.get(sev).copied().unwrap_or(0);
        s.push_str(&format!("logforge_events_by_severity{{severity=\"{sev}\"}} {c}\n"));
    }
    s.push_str("# HELP logforge_active_connections Active connections by protocol.\n");
    s.push_str("# TYPE logforge_active_connections gauge\n");
    s.push_str(&format!("logforge_active_connections{{protocol=\"tcp\"}} {}\n", store.active_tcp_connections()));
    s.push_str(&format!("logforge_active_connections{{protocol=\"http\"}} {}\n", store.active_http_connections()));
    s.push_str(&format!("logforge_active_connections{{protocol=\"sse\"}} {}\n", store.active_sse_connections()));
    s.push_str("# HELP logforge_wal_bytes_written_total Total bytes appended to disk WAL.\n");
    s.push_str("# TYPE logforge_wal_bytes_written_total counter\n");
    s.push_str(&format!("logforge_wal_bytes_written_total {}\n", store.wal_bytes_written()));
    s.push_str("# HELP logforge_uptime_seconds Process uptime in seconds.\n");
    s.push_str("# TYPE logforge_uptime_seconds gauge\n");
    s.push_str(&format!("logforge_uptime_seconds {:.3}\n", store.uptime_seconds()));
    s
}

struct SseGuard<'a>(&'a LogEventStore);
impl<'a> Drop for SseGuard<'a> {
    fn drop(&mut self) {
        self.0.dec_active_sse();
    }
}

fn serve_sse(
    writer: &mut TcpStream,
    store: &LogEventStore,
    alerts: Option<&AlertEngine>,
    query: &BTreeMap<String, String>,
    stop: &Arc<AtomicBool>,
    cors_hdr: &str,
) {
    store.inc_active_sse();
    let _guard = SseGuard(store);

    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\n{cors_hdr}Connection: keep-alive\r\n\r\n: connected\n\n"
    );
    if writer.write_all(head.as_bytes()).is_err() || writer.flush().is_err() {
        return;
    }

    let mut last_seq = query.get("afterSeq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let rx = store.subscribe();
    let alert_rx = alerts.map(|a| a.subscribe());
    if last_seq > 0 {
        for evt in store.events_after(last_seq, None) {
            let frame = format!("id: {}\ndata: {}\n\n", evt.sequence_id, evt.to_ndjson_line());
            if writer.write_all(frame.as_bytes()).is_err() {
                return;
            }
            last_seq = last_seq.max(evt.sequence_id);
        }
        let _ = writer.flush();
    }

    let mut idle_ticks = 0u32;
    while !stop.load(Ordering::Relaxed) {
        if let Some(ref arx) = alert_rx {
            while let Ok(trig) = arx.try_recv() {
                let frame = format!("event: alert\ndata: {}\n\n", trig.to_json_value().to_json_string());
                if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                    return;
                }
            }
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(evt) => {
                idle_ticks = 0;
                if evt.sequence_id <= last_seq {
                    continue;
                }
                last_seq = evt.sequence_id;
                let frame = format!("id: {}\ndata: {}\n\n", evt.sequence_id, evt.to_ndjson_line());
                if writer.write_all(frame.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                idle_ticks += 1;
                if idle_ticks >= 20 {
                    idle_ticks = 0;
                    if writer.write_all(b": keepalive\n\n").is_err() || writer.flush().is_err() {
                        break;
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn build_cors_headers(origin: Option<&str>, allowed: &[String]) -> String {
    let orig = match origin {
        Some(o) if !allowed.is_empty() => o,
        _ => return String::new(),
    };
    let mut matched = false;
    let mut wildcard = false;
    for a in allowed {
        if a == "*" {
            matched = true;
            wildcard = true;
            break;
        }
        if a.trim_end_matches('/').eq_ignore_ascii_case(orig.trim_end_matches('/')) {
            matched = true;
            break;
        }
    }
    if !matched {
        return String::new();
    }
    let val = if wildcard { "*" } else { orig };
    format!(
        "Access-Control-Allow-Origin: {val}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-LogForge-Token\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nVary: Origin\r\n"
    )
}

fn extract_token<'a>(
    auth_header: Option<&'a str>,
    x_token: Option<&'a str>,
    q_token: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(a) = auth_header {
        if a.len() >= 7 && a[..7].eq_ignore_ascii_case("Bearer ") {
            return Some(a[7..].trim());
        }
    }
    if let Some(x) = x_token {
        if !x.trim().is_empty() {
            return Some(x.trim());
        }
    }
    q_token.map(|q| q.trim()).filter(|q| !q.is_empty())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = *a.get(i).unwrap_or(&0);
        let bb = *b.get(i).unwrap_or(&0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn write_json_ext(
    writer: &mut TcpStream,
    code: u16,
    reason: &str,
    val: &JsonValue,
    cors_hdr: &str,
    close: bool,
) {
    let s = val.to_json_string();
    write_response_ext(
        writer,
        code,
        reason,
        "application/json; charset=utf-8",
        s.as_bytes(),
        cors_hdr,
        close,
    );
}

fn write_error_ext(
    writer: &mut TcpStream,
    code: u16,
    reason: &str,
    message: &str,
    cors_hdr: &str,
    close: bool,
) {
    let mut obj = BTreeMap::new();
    obj.insert("error".into(), JsonValue::Str(message.to_string()));
    write_json_ext(writer, code, reason, &JsonValue::Object(obj), cors_hdr, close);
}

fn write_response_ext(
    writer: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    cors_hdr: &str,
    close: bool,
) {
    let conn = if close { "close" } else { "keep-alive" };
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cors_hdr}Connection: {conn}\r\n\r\n",
        body.len()
    );
    let _ = writer.write_all(header.as_bytes());
    if !body.is_empty() {
        let _ = writer.write_all(body);
    }
    let _ = writer.flush();
}

fn build_filter(query: &BTreeMap<String, String>) -> LogFilter {
    let mut f = LogFilter::default();
    if let Some(lvls_raw) = query.get("levels") {
        let mut set = HashSet::new();
        for part in lvls_raw.split(',') {
            if let Some(l) = LogSeverity::parse(part) {
                set.insert(l);
            }
        }
        if !set.is_empty() {
            f.levels = Some(set);
        }
    }
    if let Some(v) = query.get("runId").filter(|s| !s.trim().is_empty()) {
        f.run_id = Some(v.clone());
    }
    if let Some(v) = query.get("machine").filter(|s| !s.trim().is_empty()) {
        f.machine = Some(v.clone());
    }
    if let Some(v) = query.get("application").filter(|s| !s.trim().is_empty()) {
        f.application = Some(v.clone());
    }
    if let Some(v) = query.get("logger").filter(|s| !s.trim().is_empty()) {
        f.logger = Some(v.clone());
    }
    if let Some(v) = query.get("stage").filter(|s| !s.trim().is_empty()) {
        f.stage = Some(v.clone());
    }
    if let Some(v) = query.get("q").filter(|s| !s.trim().is_empty()) {
        f.search_query = Some(v.clone());
    }
    if query.get("onlyArtifacts").map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false) {
        f.only_with_artifacts = true;
    }
    if let Some(min_ms) = query.get("minElapsedMs").and_then(|s| s.parse::<f64>().ok()) {
        f.min_elapsed_ms = Some(min_ms);
    }
    if let Some(since_ms) = query.get("sinceMs").and_then(|s| s.parse::<i64>().ok()) {
        if since_ms > 0 {
            let (_, now_ms) = now_utc_iso_and_ms();
            f.since_epoch_ms = Some(now_ms - since_ms);
        }
    }
    f
}

fn parse_query_params(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        } else {
            map.insert(url_decode(pair), String::new());
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
