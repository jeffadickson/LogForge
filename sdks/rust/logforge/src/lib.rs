//! Zero-dependency static-only structured logger SDK for LogForge.
//! Emits canonical NDJSON over Console, rotating File, TCP, UDP, or HTTP POST /api/ingest.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Off = 99,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Trace => "Trace",
            LogLevel::Debug => "Debug",
            LogLevel::Info => "Info",
            LogLevel::Warn => "Warn",
            LogLevel::Error => "Error",
            LogLevel::Fatal => "Fatal",
            LogLevel::Off => "Off",
        }
    }
}

#[derive(Debug, Clone)]
pub enum LogValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Quantity {
        kind: String,
        si_value: f64,
        display_unit: Option<String>,
        standard_uncertainty: Option<f64>,
    },
}

impl From<&str> for LogValue {
    fn from(v: &str) -> Self {
        LogValue::Text(v.to_string())
    }
}
impl From<String> for LogValue {
    fn from(v: String) -> Self {
        LogValue::Text(v)
    }
}
impl From<i32> for LogValue {
    fn from(v: i32) -> Self {
        LogValue::Int(v as i64)
    }
}
impl From<i64> for LogValue {
    fn from(v: i64) -> Self {
        LogValue::Int(v)
    }
}
impl From<usize> for LogValue {
    fn from(v: usize) -> Self {
        LogValue::Int(v as i64)
    }
}
impl From<f64> for LogValue {
    fn from(v: f64) -> Self {
        LogValue::Float(v)
    }
}
impl From<bool> for LogValue {
    fn from(v: bool) -> Self {
        LogValue::Bool(v)
    }
}

#[derive(Debug, Clone)]
pub struct LogArtifact {
    pub kind: String,
    pub path: String,
    pub label: Option<String>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LogRecord {
    pub timestamp_utc: String,
    pub level: LogLevel,
    pub logger: String,
    pub message: String,
    pub exception: Option<String>,
    pub run_id: Option<String>,
    pub machine: String,
    pub application: String,
    pub process_id: u32,
    pub thread_id: String,
    pub stage: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub properties: BTreeMap<String, LogValue>,
    pub artifacts: Vec<LogArtifact>,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub enabled: bool,
    pub application: String,
    pub machine: String,
    pub run_id: Option<String>,
    pub minimum_level: LogLevel,
    pub console_enabled: bool,
    pub file_path: Option<String>,
    pub max_file_bytes: u64,
    pub tcp_endpoint: Option<String>,
    pub udp_endpoint: Option<String>,
    pub http_endpoint: Option<String>,
    pub queue_capacity: usize,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            application: "rust-app".to_string(),
            machine: default_hostname(),
            run_id: None,
            minimum_level: LogLevel::Trace,
            console_enabled: false,
            file_path: None,
            max_file_bytes: 10 * 1024 * 1024,
            tcp_endpoint: None,
            udp_endpoint: None,
            http_endpoint: None,
            queue_capacity: 16384,
        }
    }
}

type SinkFn = Arc<dyn Fn(&LogRecord) + Send + Sync>;

enum WorkerMsg {
    Line(String),
    Flush(SyncSender<()>),
    Shutdown,
}

struct Dispatcher {
    tx: SyncSender<WorkerMsg>,
    handle: Option<JoinHandle<()>>,
}

impl Dispatcher {
    fn start(cfg: LogConfig) -> Self {
        let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(cfg.queue_capacity.max(64));
        let handle = thread::Builder::new()
            .name("logforge-rust-dispatcher".to_string())
            .spawn(move || {
                let mut tcp_stream: Option<TcpStream> = None;
                let udp_socket = cfg
                    .udp_endpoint
                    .as_ref()
                    .and_then(|_| UdpSocket::bind("0.0.0.0:0").ok());

                while let Ok(msg) = rx.recv() {
                    match msg {
                        WorkerMsg::Line(line) => {
                            dispatch_line(&cfg, &line, &mut tcp_stream, udp_socket.as_ref());
                        }
                        WorkerMsg::Flush(ack) => {
                            if let Some(ref mut s) = tcp_stream {
                                let _ = s.flush();
                            }
                            let _ = ack.send(());
                        }
                        WorkerMsg::Shutdown => break,
                    }
                }
            })
            .ok();

        Self { tx, handle }
    }

    fn enqueue(&self, line: String) {
        let _ = self.tx.try_send(WorkerMsg::Line(line));
    }

    fn flush(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(WorkerMsg::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }

    fn shutdown(mut self) {
        let _ = self.tx.send(WorkerMsg::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn dispatch_line(
    cfg: &LogConfig,
    line: &str,
    tcp_stream: &mut Option<TcpStream>,
    udp_socket: Option<&UdpSocket>,
) {
    if cfg.console_enabled {
        println!("{line}");
    }

    if let Some(ref path) = cfg.file_path {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() >= cfg.max_file_bytes {
                let rotated = format!("{path}.{}.bak", unix_epoch_secs());
                let _ = fs::rename(path, rotated);
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }

    if let Some(ref endpoint) = cfg.tcp_endpoint {
        let payload = format!("{line}\n");
        for _ in 0..2 {
            if tcp_stream.is_none() {
                *tcp_stream = TcpStream::connect(endpoint).ok();
            }
            if let Some(ref mut s) = tcp_stream {
                if s.write_all(payload.as_bytes()).is_ok() && s.flush().is_ok() {
                    break;
                }
            }
            *tcp_stream = None;
        }
    }

    if let (Some(sock), Some(ref endpoint)) = (udp_socket, &cfg.udp_endpoint) {
        let payload = format!("{line}\n");
        let _ = sock.send_to(payload.as_bytes(), endpoint);
    }

    if let Some(ref http_url) = cfg.http_endpoint {
        let _ = send_http_post(http_url, line);
    }
}

fn send_http_post(url: &str, body_line: &str) -> Result<(), ()> {
    let stripped = url.strip_prefix("http://").ok_or(())?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/api/ingest"),
    };
    let mut stream = TcpStream::connect(host_port).map_err(|_| ())?;
    let body = format!("{body_line}\n");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).map_err(|_| ())?;
    stream.flush().map_err(|_| ())
}

struct GlobalState {
    config: LogConfig,
    global_props: BTreeMap<String, LogValue>,
    sinks: Vec<SinkFn>,
    dispatcher: Option<Dispatcher>,
}

impl GlobalState {
    fn new() -> Self {
        Self {
            config: LogConfig::default(),
            global_props: BTreeMap::new(),
            sinks: Vec::new(),
            dispatcher: None,
        }
    }
}

fn state() -> &'static Mutex<GlobalState> {
    static STATE: OnceLock<Mutex<GlobalState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(GlobalState::new()))
}

thread_local! {
    static SCOPE_STACK: RefCell<Vec<Vec<(String, LogValue)>>> = const { RefCell::new(Vec::new()) };
}

pub struct ScopeGuard {
    active: bool,
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            SCOPE_STACK.with(|s| {
                s.borrow_mut().pop();
            });
        }
    }
}

static EFFECTIVE_MIN_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Off as u8);

fn recompute_effective_min_level(guard: &GlobalState) {
    let eff = if !guard.config.enabled || (guard.sinks.is_empty() && guard.dispatcher.is_none()) {
        LogLevel::Off as u8
    } else {
        guard.config.minimum_level as u8
    };
    EFFECTIVE_MIN_LEVEL.store(eff, Ordering::Relaxed);
}

pub struct StageGuard {
    inner: Option<StageInner>,
}

struct StageInner {
    stage_name: String,
    fields: Vec<(String, LogValue)>,
    start: Instant,
    failure: Option<String>,
    artifacts: Vec<LogArtifact>,
    finished: bool,
}

impl StageGuard {
    pub fn fail(&mut self, error: impl Into<String>) {
        if let Some(ref mut inner) = self.inner {
            inner.failure = Some(error.into());
        }
    }

    pub fn attach_artifact(
        &mut self,
        kind: impl Into<String>,
        path: impl Into<String>,
        label: Option<&str>,
    ) {
        if let Some(ref mut inner) = self.inner {
            let kind_s = kind.into();
            let path_s = path.into();
            let mime = infer_mime(&kind_s, &path_s);
            inner.artifacts.push(LogArtifact {
                kind: kind_s,
                path: path_s,
                label: label.map(|s| s.to_string()),
                mime_type: Some(mime.to_string()),
            });
        }
    }

    pub fn finish(mut self) {
        self.emit_once();
    }

    fn emit_once(&mut self) {
        let Some(ref mut inner) = self.inner else {
            return;
        };
        if inner.finished {
            return;
        }
        inner.finished = true;
        let elapsed_ms = (inner.start.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        let (level, msg) = match &inner.failure {
            Some(err) => (
                LogLevel::Error,
                format!("Stage '{}' failed after {:.1}ms: {}", inner.stage_name, elapsed_ms, err),
            ),
            None => (
                LogLevel::Info,
                format!("Stage '{}' completed in {:.1}ms", inner.stage_name, elapsed_ms),
            ),
        };
        let fields = std::mem::take(&mut inner.fields);
        let arts = std::mem::take(&mut inner.artifacts);
        let exc = inner.failure.take();
        Log::emit_internal(
            level,
            &msg,
            exc,
            None,
            Some(inner.stage_name.clone()),
            Some(elapsed_ms),
            arts,
            fields,
        );
    }
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        self.emit_once();
    }
}

pub struct Log;

impl Log {
    #[inline(always)]
    pub fn is_enabled(level: LogLevel) -> bool {
        #[cfg(feature = "disable_all")]
        {
            let _ = level;
            false
        }
        #[cfg(not(feature = "disable_all"))]
        {
            (level as u8) >= EFFECTIVE_MIN_LEVEL.load(Ordering::Relaxed)
        }
    }

    #[inline(always)]
    pub fn is_any_enabled() -> bool {
        #[cfg(feature = "disable_all")]
        {
            false
        }
        #[cfg(not(feature = "disable_all"))]
        {
            EFFECTIVE_MIN_LEVEL.load(Ordering::Relaxed) < (LogLevel::Off as u8)
        }
    }

    pub fn configure(cfg: LogConfig) {
        let mut guard = state().lock().unwrap();
        if let Some(old) = guard.dispatcher.take() {
            drop(guard);
            old.shutdown();
            guard = state().lock().unwrap();
        }
        let needs_bg = cfg.enabled
            && (cfg.console_enabled
                || cfg.file_path.is_some()
                || cfg.tcp_endpoint.is_some()
                || cfg.udp_endpoint.is_some()
                || cfg.http_endpoint.is_some());
        guard.dispatcher = if needs_bg {
            Some(Dispatcher::start(cfg.clone()))
        } else {
            None
        };
        guard.config = cfg;
        recompute_effective_min_level(&guard);
    }

    pub fn set_enabled(enabled: bool) {
        let mut guard = state().lock().unwrap();
        guard.config.enabled = enabled;
        if !enabled {
            if let Some(old) = guard.dispatcher.take() {
                drop(guard);
                old.shutdown();
                let guard2 = state().lock().unwrap();
                recompute_effective_min_level(&guard2);
                return;
            }
        }
        recompute_effective_min_level(&guard);
    }

    pub fn set_minimum_level(level: LogLevel) {
        let mut guard = state().lock().unwrap();
        guard.config.minimum_level = level;
        recompute_effective_min_level(&guard);
    }

    pub fn add_sink<F>(sink: F)
    where
        F: Fn(&LogRecord) + Send + Sync + 'static,
    {
        let mut guard = state().lock().unwrap();
        guard.sinks.push(Arc::new(sink));
        recompute_effective_min_level(&guard);
    }

    pub fn clear_sinks() {
        let mut guard = state().lock().unwrap();
        guard.sinks.clear();
        recompute_effective_min_level(&guard);
    }

    pub fn set_global_property(key: impl Into<String>, value: impl Into<LogValue>) {
        let mut guard = state().lock().unwrap();
        guard.global_props.insert(key.into(), value.into());
    }

    pub fn set_run_id(run_id: Option<&str>) {
        let mut guard = state().lock().unwrap();
        guard.config.run_id = run_id.map(|s| s.to_string());
    }

    pub fn scope<I, K, V>(fields: I) -> ScopeGuard
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<LogValue>,
    {
        if !Self::is_any_enabled() {
            return ScopeGuard { active: false };
        }
        let vec: Vec<(String, LogValue)> = fields
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        SCOPE_STACK.with(|s| s.borrow_mut().push(vec));
        ScopeGuard { active: true }
    }

    pub fn stage<I, K, V>(stage_name: impl Into<String>, fields: I) -> StageGuard
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<LogValue>,
    {
        if !Self::is_enabled(LogLevel::Info) {
            return StageGuard { inner: None };
        }
        StageGuard {
            inner: Some(StageInner {
                stage_name: stage_name.into(),
                fields: fields.into_iter().map(|(k, v)| (k.into(), v.into())).collect(),
                start: Instant::now(),
                failure: None,
                artifacts: Vec::new(),
                finished: false,
            }),
        }
    }

    pub fn correlation(trace_id: Option<&str>, span_id: Option<&str>) -> ScopeGuard {
        if !Self::is_any_enabled() {
            return ScopeGuard { active: false };
        }
        let t_id = trace_id
            .map(|s| s.to_string())
            .unwrap_or_else(next_correlation_hex);
        let s_id = span_id
            .map(|s| s.to_string())
            .unwrap_or_else(next_correlation_hex);
        Self::scope([("TraceId", t_id), ("SpanId", s_id)])
    }

    pub fn metric(name: &str, value: f64, unit: Option<&str>, fields: Vec<(&str, LogValue)>) {
        if !Self::is_enabled(LogLevel::Info) {
            return;
        }
        let mut all: Vec<(String, LogValue)> = fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        all.push(("MetricName".to_string(), LogValue::Text(name.to_string())));
        all.push(("MetricValue".to_string(), LogValue::Float(value)));
        if let Some(u) = unit {
            all.push(("MetricUnit".to_string(), LogValue::Text(u.to_string())));
        }
        let msg = match unit {
            Some(u) => format!("Metric {name}={value} {u}"),
            None => format!("Metric {name}={value}"),
        };
        Self::emit_internal(LogLevel::Info, &msg, None, None, None, None, Vec::new(), all);
    }

    pub fn quantity(
        name: &str,
        si_value: f64,
        kind: &str,
        display_unit: Option<&str>,
        standard_uncertainty: Option<f64>,
        fields: Vec<(&str, LogValue)>,
    ) {
        if !Self::is_enabled(LogLevel::Info) {
            return;
        }
        let mut all: Vec<(String, LogValue)> = fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        all.push((
            name.to_string(),
            LogValue::Quantity {
                kind: kind.to_string(),
                si_value,
                display_unit: display_unit.map(|s| s.to_string()),
                standard_uncertainty,
            },
        ));
        let unit_lbl = display_unit.unwrap_or("SI");
        let msg = match standard_uncertainty {
            Some(u) => format!("Quantity {name}={si_value} {unit_lbl} +/- {u} ({kind})"),
            None => format!("Quantity {name}={si_value} {unit_lbl} ({kind})"),
        };
        Self::emit_internal(LogLevel::Info, &msg, None, None, None, None, Vec::new(), all);
    }

    pub fn measurement(
        name: &str,
        si_value: f64,
        standard_uncertainty: f64,
        kind: &str,
        display_unit: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        Self::quantity(name, si_value, kind, display_unit, Some(standard_uncertainty), fields);
    }

    pub fn trace(message: &str, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Trace, message, None, fields);
    }

    pub fn debug(message: &str, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Debug, message, None, fields);
    }

    pub fn info(message: &str, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Info, message, None, fields);
    }

    pub fn warn(message: &str, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Warn, message, None, fields);
    }

    pub fn error(message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Error, message, exception.map(|s| s.to_string()), fields);
    }

    pub fn fatal(message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Fatal, message, exception.map(|s| s.to_string()), fields);
    }

    pub fn screenshot(
        message: &str,
        image_path: &str,
        label: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        let art = LogArtifact {
            kind: "screenshot".to_string(),
            path: image_path.to_string(),
            label: Some(label.unwrap_or("Screenshot").to_string()),
            mime_type: Some(infer_mime("screenshot", image_path).to_string()),
        };
        let owned = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, vec![art], owned);
    }

    pub fn playwright_trace(
        message: &str,
        trace_zip_path: &str,
        label: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        let art = LogArtifact {
            kind: "playwright_trace".to_string(),
            path: trace_zip_path.to_string(),
            label: Some(label.unwrap_or("Playwright Trace").to_string()),
            mime_type: Some("application/zip".to_string()),
        };
        let owned = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, vec![art], owned);
    }

    pub fn artifact(
        message: &str,
        kind: &str,
        path: &str,
        label: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        let art = LogArtifact {
            kind: kind.to_string(),
            path: path.to_string(),
            label: label.map(|s| s.to_string()),
            mime_type: Some(infer_mime(kind, path).to_string()),
        };
        let owned = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, vec![art], owned);
    }

    pub fn flush(timeout: Duration) -> bool {
        let guard = state().lock().unwrap();
        if let Some(ref d) = guard.dispatcher {
            return d.flush(timeout);
        }
        true
    }

    pub fn shutdown() {
        let old = {
            let mut guard = state().lock().unwrap();
            let d = guard.dispatcher.take();
            recompute_effective_min_level(&guard);
            d
        };
        if let Some(d) = old {
            d.shutdown();
        }
    }

    fn emit_fields(
        level: LogLevel,
        message: &str,
        exception: Option<String>,
        fields: Vec<(&str, LogValue)>,
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        let owned = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        Self::emit_internal(level, message, exception, None, None, None, Vec::new(), owned);
    }

    fn emit_internal(
        level: LogLevel,
        message: &str,
        exception: Option<String>,
        logger: Option<String>,
        stage: Option<String>,
        elapsed_ms: Option<f64>,
        artifacts: Vec<LogArtifact>,
        fields: Vec<(String, LogValue)>,
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        let (cfg, mut props, sinks, has_dispatcher) = {
            let guard = state().lock().unwrap();
            if !guard.config.enabled || level < guard.config.minimum_level {
                return;
            }
            if guard.sinks.is_empty() && guard.dispatcher.is_none() {
                return;
            }
            (
                guard.config.clone(),
                guard.global_props.clone(),
                guard.sinks.clone(),
                guard.dispatcher.is_some(),
            )
        };

        SCOPE_STACK.with(|s| {
            for frame in s.borrow().iter() {
                for (k, v) in frame {
                    props.insert(k.clone(), v.clone());
                }
            }
        });

        for (k, v) in fields {
            props.insert(k, v);
        }

        let run_id = match props.get("RunId").or_else(|| props.get("runId")) {
            Some(LogValue::Text(s)) => Some(s.clone()),
            _ => cfg.run_id.clone(),
        };

        let resolved_stage = stage.or_else(|| match props.get("Stage").or_else(|| props.get("stage")) {
            Some(LogValue::Text(s)) => Some(s.clone()),
            _ => None,
        });

        let record = LogRecord {
            timestamp_utc: iso_utc_now(),
            level,
            logger: logger.unwrap_or_else(|| cfg.application.clone()),
            message: message.to_string(),
            exception,
            run_id,
            machine: cfg.machine.clone(),
            application: cfg.application.clone(),
            process_id: std::process::id(),
            thread_id: format!("{:?}", thread::current().id()),
            stage: resolved_stage,
            elapsed_ms,
            properties: props,
            artifacts,
        };

        for sink in sinks {
            sink(&record);
        }

        if has_dispatcher {
            let json = serialize_record(&record);
            let guard = state().lock().unwrap();
            if let Some(ref d) = guard.dispatcher {
                d.enqueue(json);
            }
        }
    }
}

pub fn serialize_record(r: &LogRecord) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    push_kv_str(&mut out, "timestampUtc", &r.timestamp_utc, false);
    push_kv_str(&mut out, "level", r.level.as_str(), true);
    push_kv_str(&mut out, "logger", &r.logger, true);
    push_kv_str(&mut out, "message", &r.message, true);
    if let Some(ref run) = r.run_id {
        push_kv_str(&mut out, "runId", run, true);
    }
    push_kv_str(&mut out, "machine", &r.machine, true);
    push_kv_str(&mut out, "application", &r.application, true);
    out.push_str(",\"processId\":");
    out.push_str(&r.process_id.to_string());
    if let Some(ref st) = r.stage {
        push_kv_str(&mut out, "stage", st, true);
    }
    if let Some(ms) = r.elapsed_ms {
        out.push_str(&format!(",\"elapsedMs\":{ms:.3}"));
    }
    if let Some(ref ex) = r.exception {
        push_kv_str(&mut out, "exception", ex, true);
    }

    out.push_str(",\"properties\":{");
    let mut first = true;
    for (k, v) in &r.properties {
        if !first {
            out.push(',');
        }
        first = false;
        push_json_str(&mut out, k);
        out.push(':');
        match v {
            LogValue::Null => out.push_str("null"),
            LogValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            LogValue::Int(i) => out.push_str(&i.to_string()),
            LogValue::Float(f) => out.push_str(&f.to_string()),
            LogValue::Text(s) => push_json_str(&mut out, s),
            LogValue::Quantity {
                kind,
                si_value,
                display_unit,
                standard_uncertainty,
            } => {
                out.push_str("{\"version\":1,");
                push_kv_str(&mut out, "kind", kind, false);
                out.push_str(&format!(",\"siValue\":{si_value}"));
                if let Some(ref du) = display_unit {
                    push_kv_str(&mut out, "displayUnit", du, true);
                }
                if let Some(unc) = standard_uncertainty {
                    out.push_str(&format!(",\"standardUncertainty\":{unc}"));
                }
                out.push('}');
            }
        }
    }
    out.push('}');

    out.push_str(",\"artifacts\":[");
    for (idx, a) in r.artifacts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        push_kv_str(&mut out, "kind", &a.kind, false);
        push_kv_str(&mut out, "path", &a.path, true);
        if let Some(ref lbl) = a.label {
            push_kv_str(&mut out, "label", lbl, true);
        }
        if let Some(ref mime) = a.mime_type {
            push_kv_str(&mut out, "mimeType", mime, true);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn push_kv_str(out: &mut String, key: &str, val: &str, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn infer_mime(kind: &str, path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".zip") || kind == "playwright_trace" {
        "application/zip"
    } else if kind == "screenshot" {
        "image/png"
    } else {
        "application/octet-stream"
    }
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "rust-host".to_string())
}

fn unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_correlation_hex() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{:08x}{:08x}", (nanos ^ 0x9e37_79b9) as u32, seq as u32)
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_trace {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_trace {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Trace) {
            $crate::Log::trace($msg, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_debug {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_debug {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Debug) {
            $crate::Log::debug($msg, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_info {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_info {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Info) {
            $crate::Log::info($msg, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_warn {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_warn {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Warn) {
            $crate::Log::warn($msg, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_error {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_error {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Error) {
            $crate::Log::error($msg, None, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_fatal {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_fatal {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Fatal) {
            $crate::Log::fatal($msg, None, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

fn iso_utc_now() -> String {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86400);
    let rem = total_secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

// Howard Hinnant civil-from-days algorithm
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex as StdMutex};

    static TEST_GATE: OnceLock<StdMutex<()>> = OnceLock::new();
    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_GATE.get_or_init(|| StdMutex::new(())).lock().unwrap()
    }

    #[test]
    fn scopes_stages_artifacts_and_tcp_stream() {
        let _g = test_lock();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(StdMutex::new(Vec::<String>::new()));
        let recv_clone = Arc::clone(&received);

        let srv = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let reader = BufReader::new(stream);
                for line in reader.lines().flatten() {
                    recv_clone.lock().unwrap().push(line);
                    if recv_clone.lock().unwrap().len() >= 2 {
                        break;
                    }
                }
            }
        });

        let in_proc = Arc::new(StdMutex::new(Vec::<String>::new()));
        let in_proc_c = Arc::clone(&in_proc);

        Log::clear_sinks();
        Log::add_sink(move |rec| {
            in_proc_c.lock().unwrap().push(serialize_record(rec));
        });
        Log::configure(LogConfig {
            application: "RustTest".to_string(),
            machine: "RUST-BOX".to_string(),
            run_id: Some("run-rust-1".to_string()),
            tcp_endpoint: Some(format!("127.0.0.1:{port}")),
            ..LogConfig::default()
        });

        {
            let _scope = Log::scope([
                ("ClipNumber", LogValue::Int(55)),
                ("Language", LogValue::Text("rust".to_string())),
            ]);
            {
                let mut stage = Log::stage("RustEncode", [("RequestId", "req-rs-1")]);
                thread::sleep(Duration::from_millis(12));
                stage.attach_artifact("screenshot", "C:\\temp\\rust.png", Some("Rust Frame"));
            }
            Log::playwright_trace("Rust trace", "C:\\temp\\rust-trace.zip", None, vec![]);
        }

        assert!(Log::flush(Duration::from_secs(3)));
        Log::shutdown();
        let _ = srv.join();

        let local = in_proc.lock().unwrap();
        assert_eq!(local.len(), 2);
        assert!(local[0].contains("\"stage\":\"RustEncode\""));
        assert!(local[0].contains("\"ClipNumber\":55"));
        assert!(local[1].contains("\"kind\":\"playwright_trace\""));

        let tcp_lines = received.lock().unwrap();
        assert_eq!(tcp_lines.len(), 2);
        assert!(tcp_lines[0].contains("\"runId\":\"run-rust-1\""));
    }

    #[test]
    fn macros_correlation_and_metric() {
        let _g = test_lock();
        let captured = Arc::new(StdMutex::new(Vec::<LogRecord>::new()));
        let cap_c = Arc::clone(&captured);

        Log::clear_sinks();
        Log::add_sink(move |rec| {
            cap_c.lock().unwrap().push(rec.clone());
        });
        Log::configure(LogConfig {
            application: "RustMacros".to_string(),
            machine: "RUST-BOX".to_string(),
            run_id: Some("run-macro-1".to_string()),
            ..LogConfig::default()
        });

        {
            let _corr = Log::correlation(None, None);
            lf_info!("Macro message", "ClipNumber" => 42, "Stage" => "Capture");
            Log::metric("DecodeLatency", 14.25, Some("ms"), vec![("ClipNumber", LogValue::from(42))]);
        }

        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].properties.contains_key("TraceId"));
        assert!(items[0].properties.contains_key("SpanId"));
        assert_eq!(items[0].stage.as_deref(), Some("Capture"));
        assert_eq!(items[1].message, "Metric DecodeLatency=14.25 ms");
    }

    #[test]
    fn disabled_macro_zero_eval_and_auto_off() {
        let _g = test_lock();
        Log::clear_sinks();
        Log::configure(LogConfig {
            enabled: true,
            minimum_level: LogLevel::Trace,
            ..LogConfig::default()
        });
        assert!(!Log::is_any_enabled(), "Auto-off expected when 0 sinks/dispatchers.");

        let evals = Arc::new(AtomicU64::new(0));
        let expensive = || -> i64 {
            evals.fetch_add(1, Ordering::Relaxed);
            42
        };

        for _ in 0..100_000 {
            lf_debug!("Should not eval", "Val" => expensive());
            let _sc = Log::scope([("k", "v")]);
            let _st = Log::stage("HotStage", [("k", "v")]);
        }
        assert_eq!(evals.load(Ordering::Relaxed), 0);

        let captured = Arc::new(StdMutex::new(Vec::<LogRecord>::new()));
        let c2 = Arc::clone(&captured);
        Log::add_sink(move |r| c2.lock().unwrap().push(r.clone()));
        assert!(Log::is_any_enabled());

        Log::set_enabled(false);
        lf_info!("Disabled via set_enabled", "Val" => expensive());
        assert_eq!(evals.load(Ordering::Relaxed), 0);

        Log::set_enabled(true);
        lf_info!("Enabled now", "Val" => expensive());
        assert_eq!(evals.load(Ordering::Relaxed), 1);
        assert_eq!(captured.lock().unwrap().len(), 1);
        Log::clear_sinks();
    }

    #[test]
    fn quantity_and_measurement_serialize_sharpunits_envelope() {
        let _g = test_lock();
        let captured = Arc::new(StdMutex::new(Vec::<String>::new()));
        let c2 = Arc::clone(&captured);
        Log::clear_sinks();
        Log::add_sink(move |rec| c2.lock().unwrap().push(serialize_record(rec)));
        Log::configure(LogConfig::default());

        Log::measurement("SupplyVoltage", 3.31, 0.01, "si.voltage", Some("V"), vec![]);
        let lines = captured.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"kind\":\"si.voltage\""));
        assert!(lines[0].contains("\"siValue\":3.31"));
        assert!(lines[0].contains("\"standardUncertainty\":0.01"));
        Log::clear_sinks();
    }

    #[test]
    fn json_escaping_and_unicode() {
        let _g = test_lock();
        let captured = Arc::new(StdMutex::new(Vec::<String>::new()));
        let c2 = Arc::clone(&captured);
        Log::clear_sinks();
        Log::add_sink(move |rec| c2.lock().unwrap().push(serialize_record(rec)));
        Log::configure(LogConfig::default());

        lf_info!("Line1\n\"Quoted\"\\Slash\tÜnicode", "Note" => "a\"b\\c");
        let lines = captured.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("Line1\\n\\\"Quoted\\\"\\\\Slash\\tÜnicode"));
        Log::clear_sinks();
    }

    #[test]
    fn multithreaded_concurrent_logging() {
        let _g = test_lock();
        let count = Arc::new(AtomicU64::new(0));
        let c2 = Arc::clone(&count);
        Log::clear_sinks();
        Log::add_sink(move |_| {
            c2.fetch_add(1, Ordering::Relaxed);
        });
        Log::configure(LogConfig::default());

        let handles: Vec<_> = (0..6)
            .map(|t| {
                thread::spawn(move || {
                    for i in 0..200 {
                        lf_info!("Concurrent", "Thread" => t, "Iter" => i);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(count.load(Ordering::Relaxed), 1200);
        Log::clear_sinks();
    }
}
