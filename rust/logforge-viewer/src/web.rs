//! Zero-dependency pure-Rust HTTP/1.1 + SSE server serving the Flagship LogForge Web SPA.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::artifacts::open_artifact;
use crate::demo::emit_demo_burst;
use crate::json::{parse_json, JsonValue};
use crate::model::{now_utc_iso_and_ms, LogArtifact, LogSeverity};
use crate::protocol::{parse_otlp_json, parse_payload};
use crate::query::{
    build_machine_run_tree, compute_metrics, filter_events, summarize_groups, GroupByMode,
    LogFilter, SavedFilter, SavedFilterStore,
};
use crate::store::LogEventStore;

const INDEX_HTML: &str = include_str!("ui/index.html");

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
        let addr: SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound_port = listener.local_addr()?.port();
        let url = format!("http://{bind_ip}:{bound_port}");
        let url_c = url.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("logforge-rs-web".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let s = Arc::clone(&store);
                            let fs = Arc::clone(&filter_store);
                            let st = Arc::clone(&stop_c);
                            let u = url_c.clone();
                            thread::spawn(move || {
                                handle_http_conn(stream, s, fs, st, tcp_port, udp_port, &u);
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

fn handle_http_conn(
    stream: TcpStream,
    store: Arc<LogEventStore>,
    filter_store: Arc<SavedFilterStore>,
    stop: Arc<AtomicBool>,
    tcp_port: Option<u16>,
    udp_port: Option<u16>,
    web_url: &str,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];

    let mut content_length: usize = 0;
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
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_length.min(16 * 1024 * 1024)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body).to_string();

    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let query = parse_query_params(query_str);
    let mut writer = reader.into_inner();

    if method == "GET" && path == "/api/stream" {
        serve_sse(&mut writer, &store, &query, &stop);
        return;
    }

    match (method, path) {
        ("GET", "/") => {
            write_response(&mut writer, 200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes());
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
            obj.insert(
                "tcpPort".into(),
                tcp_port.map(|p| JsonValue::Int(p as i64)).unwrap_or(JsonValue::Null),
            );
            obj.insert(
                "udpPort".into(),
                udp_port.map(|p| JsonValue::Int(p as i64)).unwrap_or(JsonValue::Null),
            );
            obj.insert("webUrl".into(), JsonValue::Str(web_url.to_string()));
            write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
        }
        ("GET", "/api/metrics") => {
            let filter = build_filter(&query);
            let filtered = filter_events(&store.snapshot(), &filter);
            let metrics = compute_metrics(&filtered);
            write_json(&mut writer, 200, "OK", &metrics.to_json_value());
        }
        ("GET", "/api/events") => {
            let filter = build_filter(&query);
            let after_seq = query.get("afterSeq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|&n| n > 0)
                .map(|n| n.min(50_000))
                .unwrap_or(5000);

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
            write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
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
            write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
        }
        ("GET", "/api/filters") => {
            let all = filter_store.get_all();
            let arr = JsonValue::Array(all.iter().map(|f| f.to_json_value()).collect());
            write_json(&mut writer, 200, "OK", &arr);
        }
        ("POST", "/api/filters") => {
            match parse_json(&body_str).ok().and_then(|v| SavedFilter::from_json_value(&v)) {
                Some(sf) => {
                    let json_val = sf.to_json_value();
                    filter_store.save(sf);
                    write_json(&mut writer, 200, "OK", &json_val);
                }
                None => write_error(&mut writer, 400, "Bad Request", "Filter name is required."),
            }
        }
        ("DELETE", p) if p.starts_with("/api/filters/") => {
            let encoded = &p["/api/filters/".len()..];
            let name = url_decode(encoded);
            if filter_store.delete(&name) {
                let mut obj = BTreeMap::new();
                obj.insert("deleted".into(), JsonValue::Bool(true));
                write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
            } else {
                write_error(&mut writer, 404, "Not Found", "Filter not found.");
            }
        }
        ("POST", "/api/ingest") => {
            let events = parse_payload(&body_str);
            if events.is_empty() {
                write_error(&mut writer, 400, "Bad Request", "No valid events found in payload.");
            } else {
                let added = store.append_batch(events);
                let mut obj = BTreeMap::new();
                obj.insert("ingested".into(), JsonValue::Int(added.len() as i64));
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
            }
        }
        ("POST", "/v1/logs") => match parse_otlp_json(&body_str) {
            Ok(events) => {
                let added = store.append_batch(events);
                let mut obj = BTreeMap::new();
                obj.insert("ingested".into(), JsonValue::Int(added.len() as i64));
                obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
                write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
            }
            Err(e) => write_error(&mut writer, 400, "Bad Request", &e),
        },
        ("GET", "/api/artifacts/file") => {
            let seq = query.get("seq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let idx = query.get("index").and_then(|s| s.parse::<usize>().ok());
            match (store.get_by_sequence_id(seq), idx) {
                (Some(evt), Some(i)) if i < evt.artifacts.len() => {
                    let art = &evt.artifacts[i];
                    let p = Path::new(&art.path);
                    if !p.is_file() {
                        write_error(&mut writer, 404, "Not Found", "Artifact file missing on disk.");
                    } else if let Ok(bytes) = fs::read(p) {
                        let mime = art
                            .mime_type
                            .as_deref()
                            .unwrap_or_else(|| LogArtifact::infer_mime_type(&art.kind, &art.path));
                        write_response(&mut writer, 200, "OK", mime, &bytes);
                    } else {
                        write_error(&mut writer, 500, "Internal Server Error", "Failed to read artifact.");
                    }
                }
                _ => write_error(&mut writer, 404, "Not Found", "Artifact not found."),
            }
        }
        ("POST", "/api/artifacts/open") => {
            let seq = query.get("seq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let idx = query.get("index").and_then(|s| s.parse::<usize>().ok());
            match (store.get_by_sequence_id(seq), idx) {
                (Some(evt), Some(i)) if i < evt.artifacts.len() => {
                    let res = open_artifact(&evt.artifacts[i]);
                    write_json(&mut writer, 200, "OK", &res.to_json_value());
                }
                _ => write_error(&mut writer, 404, "Not Found", "Artifact not found."),
            }
        }
        ("POST", "/api/demo") => {
            let added = emit_demo_burst(&store, None);
            let mut obj = BTreeMap::new();
            obj.insert("emitted".into(), JsonValue::Int(added.len() as i64));
            obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
            write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
        }
        ("POST", "/api/clear") => {
            store.clear();
            let mut obj = BTreeMap::new();
            obj.insert("cleared".into(), JsonValue::Bool(true));
            obj.insert("latestSeq".into(), JsonValue::Int(store.latest_sequence_id() as i64));
            write_json(&mut writer, 200, "OK", &JsonValue::Object(obj));
        }
        ("GET", "/api/export") => {
            let filter = build_filter(&query);
            let ndjson = store.export_ndjson(Some(&filter));
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nContent-Disposition: attachment; filename=\"logforge-export.ndjson\"\r\nConnection: close\r\nContent-Length: ";
            let _ = writer.write_all(format!("{headers}{}\r\n\r\n", ndjson.len()).as_bytes());
            let _ = writer.write_all(ndjson.as_bytes());
            let _ = writer.flush();
        }
        _ => write_error(&mut writer, 404, "Not Found", "Unknown endpoint."),
    }
}

fn serve_sse(
    writer: &mut TcpStream,
    store: &LogEventStore,
    query: &BTreeMap<String, String>,
    stop: &Arc<AtomicBool>,
) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n: connected\n\n";
    if writer.write_all(head.as_bytes()).is_err() || writer.flush().is_err() {
        return;
    }

    let mut last_seq = query.get("afterSeq").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let rx = store.subscribe();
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

    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(evt) => {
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
                if writer.write_all(b": keepalive\n\n").is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn write_json(writer: &mut TcpStream, code: u16, reason: &str, val: &JsonValue) {
    let s = val.to_json_string();
    write_response(writer, code, reason, "application/json; charset=utf-8", s.as_bytes());
}

fn write_error(writer: &mut TcpStream, code: u16, reason: &str, message: &str) {
    let mut obj = BTreeMap::new();
    obj.insert("error".into(), JsonValue::Str(message.to_string()));
    write_json(writer, code, reason, &JsonValue::Object(obj));
}

fn write_response(writer: &mut TcpStream, code: u16, reason: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = writer.write_all(header.as_bytes());
    let _ = writer.write_all(body);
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
