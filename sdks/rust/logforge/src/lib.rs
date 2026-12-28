//! Static-only structured logger for LogForge: a safe Rust layer over LogForge's C++ library.
//! Emits canonical NDJSON over Console, rotating File, TCP, UDP, or HTTP POST /api/ingest.
//!
//! A logging call hands its data to the library's queue. The library's own low-priority thread does the rest:
//! redaction, JSON, files and connections. build.rs explains where the library comes from.

mod ffi;

use std::any::Any;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt::Debug;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::thread;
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
    fn from_number(level: i32) -> Self {
        match level {
            0 => LogLevel::Trace,
            1 => LogLevel::Debug,
            2 => LogLevel::Info,
            3 => LogLevel::Warn,
            4 => LogLevel::Error,
            5 => LogLevel::Fatal,
            _ => LogLevel::Off,
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionMode {
    Erase,
    Mask,
    HmacHash,
}

impl Default for RedactionMode {
    fn default() -> Self {
        RedactionMode::Erase
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollInterval {
    None,
    Hourly,
    Daily,
}

impl Default for RollInterval {
    fn default() -> Self {
        RollInterval::None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterPriority {
    Lowest,
    BelowNormal,
    Normal,
}

impl Default for WriterPriority {
    fn default() -> Self {
        WriterPriority::Lowest
    }
}

impl WriterPriority {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" | "lowest" => WriterPriority::Lowest,
            "below-normal" | "belownormal" | "below_normal" => WriterPriority::BelowNormal,
            "normal" => WriterPriority::Normal,
            _ => WriterPriority::Lowest,
        }
    }
}

/// What happens to a record when the queue is full because the writer can't keep up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenFull {
    /// The oldest waiting record is lost and counted in `Log::dropped_count()`; logging never waits.
    #[default]
    DropOldest,
    /// The call waits until the writer has made room; nothing is lost.
    Wait,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub enabled: bool,
    pub application: String,
    /// Empty: this computer's name.
    pub machine: String,
    pub run_id: Option<String>,
    pub minimum_level: LogLevel,
    pub console_enabled: bool,
    pub console_pretty: bool,
    pub console_colorize: bool,
    pub file_path: Option<String>,
    pub max_file_bytes: u64,
    pub file_retention: usize,
    pub compress_rotated_files: bool,
    pub roll_interval: RollInterval,
    pub max_age_days: u32,
    pub max_total_bytes: u64,
    pub circular_max_bytes: u64,
    pub circular_segments: usize,
    pub spool_dir: Option<String>,
    pub max_spool_bytes: u64,
    pub tcp_endpoint: Option<String>,
    pub udp_endpoint: Option<String>,
    pub http_endpoint: Option<String>,
    pub queue_capacity: usize,
    /// A second limit for the queue, in bytes. By default only `queue_capacity` counts.
    pub queue_max_bytes: u64,
    pub when_full: WhenFull,
    pub file_buffer_bytes: usize,
    pub flush_interval_ms: u64,
    pub writer_priority: WriterPriority,
    pub filter_spec: Option<String>,
    pub redact_enabled: bool,
    pub redact_mode: RedactionMode,
    pub redact_hmac_key: String,
    pub redact_keys: Vec<String>,
    pub sampling_initial: u64,
    pub sampling_thereafter: u64,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            application: "rust-app".to_string(),
            machine: String::new(),
            run_id: None,
            minimum_level: LogLevel::Trace,
            console_enabled: false,
            console_pretty: false,
            console_colorize: true,
            file_path: None,
            max_file_bytes: 10 * 1024 * 1024,
            file_retention: 5,
            compress_rotated_files: false,
            roll_interval: RollInterval::None,
            max_age_days: 0,
            max_total_bytes: 0,
            circular_max_bytes: 0,
            circular_segments: 4,
            spool_dir: None,
            max_spool_bytes: 16 * 1024 * 1024,
            tcp_endpoint: None,
            udp_endpoint: None,
            http_endpoint: None,
            queue_capacity: 1_048_576,
            queue_max_bytes: u64::MAX,
            when_full: WhenFull::DropOldest,
            file_buffer_bytes: 64 * 1024,
            flush_interval_ms: 250,
            writer_priority: WriterPriority::Lowest,
            filter_spec: None,
            redact_enabled: true,
            redact_mode: RedactionMode::Erase,
            redact_hmac_key: "logforge-default-redaction-key".to_string(),
            redact_keys: vec![
                "password", "passwd", "secret", "token", "api_key", "apikey",
                "authorization", "cookie", "credit_card", "ssn",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            sampling_initial: 0,
            sampling_thereafter: 0,
        }
    }
}

type SinkFilterFn = Arc<dyn Fn(&LogRecord) -> bool + Send + Sync>;

struct Sink {
    filter: Option<SinkFilterFn>,
    callback: Box<dyn Fn(&LogRecord) + Send + Sync>,
}

struct Patcher(Box<dyn Fn(&mut LogRecord) + Send + Sync>);

/// Fields as C takes them. They point into the Rust ones.
struct CFields<'a> {
    fields: Vec<ffi::Field<'a>>,
    // Boxed, because the fields point to them
    _quantities: Vec<Box<ffi::Quantity<'a>>>,
}

impl<'a> CFields<'a> {
    fn new<K: AsRef<str> + 'a>(source: impl ExactSizeIterator<Item = (&'a K, &'a LogValue)>) -> Self {
        let mut fields = Vec::with_capacity(source.len());
        let mut quantities = Vec::new();
        for (key, value) in source {
            let (kind, value) = match value {
                LogValue::Null => (ffi::NULL, ffi::Value { i: 0 }),
                LogValue::Bool(b) => (ffi::BOOL, ffi::Value { i: *b as i64 }),
                LogValue::Int(i) => (ffi::INT, ffi::Value { i: *i }),
                LogValue::Float(f) => (ffi::FLOAT, ffi::Value { f: *f }),
                LogValue::Text(s) => (ffi::TEXT, ffi::Value { text: ffi::Text::new(s) }),
                LogValue::Quantity { kind, si_value, display_unit, standard_uncertainty } => {
                    let quantity = Box::new(ffi::Quantity {
                        kind: ffi::Text::new(kind),
                        display_unit: ffi::Text::optional(display_unit.as_deref()),
                        si_value: *si_value,
                        standard_uncertainty: standard_uncertainty.unwrap_or(0.0),
                        has_uncertainty: standard_uncertainty.is_some() as i32,
                    });
                    let value = ffi::Value { quantity: &*quantity };
                    quantities.push(quantity);
                    (ffi::QUANTITY, value)
                }
            };
            fields.push(ffi::Field { key: ffi::Text::new(key.as_ref()), kind, value });
        }
        Self { fields, _quantities: quantities }
    }
}

fn c_artifacts(artifacts: &[LogArtifact]) -> Vec<ffi::Artifact<'_>> {
    artifacts
        .iter()
        .map(|a| ffi::Artifact {
            kind: ffi::Text::new(&a.kind),
            path: ffi::Text::new(&a.path),
            label: ffi::Text::optional(a.label.as_deref()),
            mime_type: ffi::Text::optional(a.mime_type.as_deref()),
        })
        .collect()
}

fn with_c_record<R>(r: &LogRecord, f: impl FnOnce(&ffi::Record) -> R) -> R {
    let fields = CFields::new(r.properties.iter());
    let artifacts = c_artifacts(&r.artifacts);
    f(&ffi::Record {
        level: r.level as i32,
        has_elapsed: r.elapsed_ms.is_some() as i32,
        process_id: r.process_id as i64,
        elapsed_ms: r.elapsed_ms.unwrap_or(0.0),
        timestamp_utc: ffi::Text::new(&r.timestamp_utc),
        logger: ffi::Text::new(&r.logger),
        message: ffi::Text::new(&r.message),
        exception: ffi::Text::optional(r.exception.as_deref()),
        run_id: ffi::Text::optional(r.run_id.as_deref()),
        machine: ffi::Text::new(&r.machine),
        application: ffi::Text::new(&r.application),
        stage: ffi::Text::optional(r.stage.as_deref()),
        fields: fields.fields.as_ptr(),
        field_count: fields.fields.len(),
        artifacts: artifacts.as_ptr(),
        artifact_count: artifacts.len(),
    })
}

unsafe fn c_slice<'a, T>(data: *const T, count: usize) -> &'a [T] {
    if count == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, count)
    }
}

unsafe fn value_from_c(field: &ffi::Field) -> LogValue {
    match field.kind {
        ffi::BOOL => LogValue::Bool(field.value.i != 0),
        ffi::INT => LogValue::Int(field.value.i),
        ffi::FLOAT => LogValue::Float(field.value.f),
        ffi::TEXT => LogValue::Text(field.value.text.to_owned().unwrap_or_default()),
        ffi::QUANTITY => {
            let q = &*field.value.quantity;
            LogValue::Quantity {
                kind: q.kind.to_owned().unwrap_or_default(),
                si_value: q.si_value,
                display_unit: q.display_unit.to_owned(),
                standard_uncertainty: (q.has_uncertainty != 0).then_some(q.standard_uncertainty),
            }
        }
        _ => LogValue::Null,
    }
}

unsafe fn record_from_c(r: &ffi::Record) -> LogRecord {
    LogRecord {
        timestamp_utc: r.timestamp_utc.to_owned().unwrap_or_default(),
        level: LogLevel::from_number(r.level),
        logger: r.logger.to_owned().unwrap_or_default(),
        message: r.message.to_owned().unwrap_or_default(),
        exception: r.exception.to_owned(),
        run_id: r.run_id.to_owned(),
        machine: r.machine.to_owned().unwrap_or_default(),
        application: r.application.to_owned().unwrap_or_default(),
        process_id: r.process_id as u32,
        thread_id: format!("{:?}", thread::current().id()),
        stage: r.stage.to_owned(),
        elapsed_ms: (r.has_elapsed != 0).then_some(r.elapsed_ms),
        properties: c_slice(r.fields, r.field_count)
            .iter()
            .map(|f| (f.key.to_owned().unwrap_or_default(), value_from_c(f)))
            .collect(),
        artifacts: c_slice(r.artifacts, r.artifact_count)
            .iter()
            .map(|a| LogArtifact {
                kind: a.kind.to_owned().unwrap_or_default(),
                path: a.path.to_owned().unwrap_or_default(),
                label: a.label.to_owned(),
                mime_type: a.mime_type.to_owned(),
            })
            .collect(),
    }
}

thread_local! {
    /// The first panic of a sink or patcher. It can't unwind through C++, so the logging call goes on with it afterwards.
    static PANIC: Cell<Option<Box<dyn Any + Send>>> = const { Cell::new(None) };
}

fn hold_panic(f: impl FnOnce()) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(f)) {
        PANIC.with(|p| {
            let first = p.take().unwrap_or(payload);
            p.set(Some(first));
        });
    }
}

fn resume_panic() {
    if let Some(payload) = PANIC.with(Cell::take) {
        resume_unwind(payload);
    }
}

unsafe extern "C" fn call_sink(user: *mut c_void, record: *const ffi::Record) {
    hold_panic(|| {
        let sink = &*(user as *const Sink);
        let record = record_from_c(&*record);
        if sink.filter.as_ref().map_or(true, |f| f(&record)) {
            (sink.callback)(&record);
        }
    });
}

unsafe extern "C" fn call_patcher(user: *mut c_void, record: *const ffi::Record, target: *mut ffi::RecordRef) {
    hold_panic(|| {
        let mut record = record_from_c(&*record);
        ((*(user as *const Patcher)).0)(&mut record);
        with_c_record(&record, |r| ffi::lf_replace_record(target, r));
    });
}

unsafe extern "C" fn drop_user<T>(user: *mut c_void) {
    hold_panic(|| drop(Box::from_raw(user as *mut T)));
}

/// Where the library keeps the lowest level that anything takes.
static LEVEL: AtomicPtr<AtomicI32> = AtomicPtr::new(std::ptr::null_mut());

#[inline(always)]
fn effective_level() -> i32 {
    let level = LEVEL.load(Ordering::Relaxed);
    if level.is_null() {
        return find_level();
    }
    unsafe { (*level).load(Ordering::Relaxed) }
}

#[cold]
fn find_level() -> i32 {
    let (found, level) = unsafe { (ffi::lf_abi_version(), ffi::lf_level_address()) };
    assert_eq!(found, ffi::ABI_VERSION, "this logforge_c library doesn't fit this version of the logforge crate");
    LEVEL.store(level as *mut AtomicI32, Ordering::Relaxed);
    unsafe { (*(level as *const AtomicI32)).load(Ordering::Relaxed) }
}

/// Writes what is still waiting when the program ends. Done from here, because a Windows DLL can't do it itself.
fn flush_at_exit() {
    static ONCE: Once = Once::new();
    extern "C" {
        fn atexit(callback: extern "C" fn()) -> i32;
    }
    extern "C" fn shutdown() {
        unsafe { ffi::lf_shutdown() }
    }
    ONCE.call_once(|| {
        unsafe { atexit(shutdown) };
    });
}

fn millis(time: Duration) -> u32 {
    time.as_millis().min(u32::MAX as u128) as u32
}

pub struct ScopeGuard {
    active: bool,
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe { ffi::lf_scope_pop() };
        }
    }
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
            exc.as_deref(),
            None,
            Some(&inner.stage_name),
            Some(elapsed_ms),
            &arts,
            &fields,
        );
    }
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        self.emit_once();
    }
}

#[derive(Clone, Default)]
pub struct BoundLogger {
    fields: Vec<(String, LogValue)>,
}

impl BoundLogger {
    pub fn bind<I, K, V>(&self, fields: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<LogValue>,
    {
        if !Log::is_any_enabled() {
            return Self::default();
        }
        let mut combined = self.fields.clone();
        for (k, v) in fields {
            combined.push((k.into(), v.into()));
        }
        Self { fields: combined }
    }

    fn merge(&self, fields: Vec<(&str, LogValue)>, is_success: bool) -> Vec<(String, LogValue)> {
        let mut all = self.fields.clone();
        for (k, v) in fields {
            all.push((k.to_string(), v));
        }
        if is_success {
            all.push(("LogSubLevel".to_string(), LogValue::Text("Success".to_string())));
        }
        all
    }

    pub fn trace(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Trace) {
            Log::emit_internal(LogLevel::Trace, message, None, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn debug(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Debug) {
            Log::emit_internal(LogLevel::Debug, message, None, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn info(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Info) {
            Log::emit_internal(LogLevel::Info, message, None, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn success(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Info) {
            Log::emit_internal(LogLevel::Info, message, None, None, None, None, &[], &self.merge(fields, true));
        }
    }

    pub fn warn(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Warn) {
            Log::emit_internal(LogLevel::Warn, message, None, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn error(&self, message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Error) {
            Log::emit_internal(LogLevel::Error, message, exception, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn fatal(&self, message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Fatal) {
            Log::emit_internal(LogLevel::Fatal, message, exception, None, None, None, &[], &self.merge(fields, false));
        }
    }

    pub fn stage(&self, stage_name: impl Into<String>, fields: Vec<(&str, LogValue)>) -> StageGuard {
        if !Log::is_enabled(LogLevel::Info) {
            return StageGuard { inner: None };
        }
        StageGuard {
            inner: Some(StageInner {
                stage_name: stage_name.into(),
                fields: self.merge(fields, false),
                start: Instant::now(),
                failure: None,
                artifacts: Vec::new(),
                finished: false,
            }),
        }
    }

    pub fn quantity(
        &self,
        name: &str,
        si_value: f64,
        kind: &str,
        display_unit: Option<&str>,
        standard_uncertainty: Option<f64>,
        fields: Vec<(&str, LogValue)>,
    ) {
        if !Log::is_enabled(LogLevel::Info) {
            return;
        }
        let mut all = self.merge(fields, false);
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
        Log::emit_internal(LogLevel::Info, &msg, None, None, None, None, &[], &all);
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
            (level as i32) >= effective_level()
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
            effective_level() < (LogLevel::Off as i32)
        }
    }

    pub fn dropped_count() -> u64 {
        unsafe { ffi::lf_dropped_count() }
    }

    pub fn configure(cfg: LogConfig) {
        effective_level();
        let keys: Vec<ffi::Text> = cfg.redact_keys.iter().map(|k| ffi::Text::new(k)).collect();
        fn text(t: &Option<String>) -> ffi::Text<'_> {
            ffi::Text::optional(t.as_deref())
        }
        let config = ffi::Config {
            struct_size: std::mem::size_of::<ffi::Config>(),
            application: ffi::Text::new(&cfg.application),
            machine: ffi::Text::new(&cfg.machine),
            run_id: text(&cfg.run_id),
            file_path: text(&cfg.file_path),
            spool_dir: text(&cfg.spool_dir),
            tcp_endpoint: text(&cfg.tcp_endpoint),
            udp_endpoint: text(&cfg.udp_endpoint),
            http_endpoint: text(&cfg.http_endpoint),
            filter_spec: text(&cfg.filter_spec),
            redact_hmac_key: ffi::Text::new(&cfg.redact_hmac_key),
            redact_keys: keys.as_ptr(),
            redact_key_count: keys.len(),
            max_file_bytes: cfg.max_file_bytes,
            file_retention: cfg.file_retention as u64,
            max_total_bytes: cfg.max_total_bytes,
            circular_max_bytes: cfg.circular_max_bytes,
            circular_segments: cfg.circular_segments as u64,
            max_spool_bytes: cfg.max_spool_bytes,
            queue_capacity: cfg.queue_capacity as u64,
            queue_max_bytes: cfg.queue_max_bytes,
            file_buffer_bytes: cfg.file_buffer_bytes as u64,
            sampling_initial: cfg.sampling_initial,
            sampling_thereafter: cfg.sampling_thereafter,
            max_age_days: cfg.max_age_days,
            flush_interval_ms: cfg.flush_interval_ms.min(u32::MAX as u64) as u32,
            minimum_level: cfg.minimum_level as i32,
            roll_interval: match cfg.roll_interval {
                RollInterval::None => 0,
                RollInterval::Hourly => 1,
                RollInterval::Daily => 2,
            },
            writer_priority: match cfg.writer_priority {
                WriterPriority::Lowest => 0,
                WriterPriority::BelowNormal => 1,
                WriterPriority::Normal => 2,
            },
            when_full: match cfg.when_full {
                WhenFull::DropOldest => 0,
                WhenFull::Wait => 1,
            },
            redact_mode: match cfg.redact_mode {
                RedactionMode::Erase => 0,
                RedactionMode::Mask => 1,
                RedactionMode::HmacHash => 2,
            },
            enabled: cfg.enabled as i32,
            console_enabled: cfg.console_enabled as i32,
            console_pretty: cfg.console_pretty as i32,
            console_colorize: cfg.console_colorize as i32,
            compress_rotated_files: cfg.compress_rotated_files as i32,
            redact_enabled: cfg.redact_enabled as i32,
            flush_on_exit: 0,
        };
        unsafe { ffi::lf_configure(&config) };
        flush_at_exit();
    }

    pub fn set_enabled(enabled: bool) {
        unsafe { ffi::lf_set_enabled(enabled as i32) }
    }

    pub fn set_minimum_level(level: LogLevel) {
        unsafe { ffi::lf_set_minimum_level(level as i32) }
    }

    pub fn add_sink<F>(sink: F)
    where
        F: Fn(&LogRecord) + Send + Sync + 'static,
    {
        Self::add_sink_filtered(LogLevel::Trace, None, sink);
    }

    /// The sink runs in the thread that logs, before the logging call returns.
    pub fn add_sink_filtered<F>(
        min_level: LogLevel,
        filter: Option<SinkFilterFn>,
        sink: F,
    ) -> u64
    where
        F: Fn(&LogRecord) + Send + Sync + 'static,
    {
        let user = Box::into_raw(Box::new(Sink { filter, callback: Box::new(sink) }));
        unsafe { ffi::lf_add_sink(call_sink, user as *mut c_void, Some(drop_user::<Sink>), min_level as i32, ffi::SINK_IN_CALLER) }
    }

    pub fn remove_sink(sink_id: u64) -> bool {
        unsafe { ffi::lf_remove_sink(sink_id) != 0 }
    }

    /// Also removes patchers, filters and the backtrace buffer.
    pub fn clear_sinks() {
        unsafe {
            ffi::lf_clear_sinks();
            ffi::lf_clear_patchers();
            ffi::lf_clear_filters();
            ffi::lf_disable_backtrace();
        }
    }

    pub fn add_patcher<F>(patcher: F)
    where
        F: Fn(&mut LogRecord) + Send + Sync + 'static,
    {
        let user = Box::into_raw(Box::new(Patcher(Box::new(patcher))));
        unsafe { ffi::lf_add_patcher(call_patcher, user as *mut c_void, Some(drop_user::<Patcher>)) };
    }

    pub fn clear_patchers() {
        unsafe { ffi::lf_clear_patchers() }
    }

    /// Turns off a logger and everything below it. `net*` means all that start so, `*net*` all that contain it.
    pub fn disable(prefix: &str) {
        unsafe { ffi::lf_disable(ffi::Text::new(prefix.trim())) }
    }

    pub fn enable(prefix: &str) {
        unsafe { ffi::lf_enable(ffi::Text::new(prefix.trim())) }
    }

    /// Rules such as `info,Net=debug,Noisy=off`. `None` takes the environment variable `LOGFORGE_FILTER`.
    pub fn set_filter_spec(spec: Option<&str>) {
        unsafe { ffi::lf_set_filter(ffi::Text::optional(spec)) }
    }

    pub fn enable_backtrace(capacity: usize, max_level: LogLevel, auto_dump_on_error: bool) {
        unsafe { ffi::lf_enable_backtrace(capacity, max_level as i32, auto_dump_on_error as i32) }
    }

    pub fn disable_backtrace() {
        unsafe { ffi::lf_disable_backtrace() }
    }

    pub fn dump_backtrace() -> usize {
        let count = unsafe { ffi::lf_dump_backtrace() };
        resume_panic();
        count
    }

    pub fn bind<I, K, V>(fields: I) -> BoundLogger
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<LogValue>,
    {
        if !Self::is_any_enabled() {
            return BoundLogger::default();
        }
        BoundLogger {
            fields: fields.into_iter().map(|(k, v)| (k.into(), v.into())).collect(),
        }
    }

    pub fn success(message: &str, fields: Vec<(&str, LogValue)>) {
        if !Self::is_enabled(LogLevel::Info) {
            return;
        }
        let mut owned = fields;
        owned.push(("LogSubLevel", LogValue::Text("Success".to_string())));
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, &[], &owned);
    }

    pub fn catch_result<T, E: Debug>(res: Result<T, E>, context: &str) -> Option<T> {
        match res {
            Ok(v) => Some(v),
            Err(e) => {
                if Self::is_enabled(LogLevel::Error) {
                    let msg = format!("{context}: {e:?}");
                    Self::emit_internal(
                        LogLevel::Error,
                        &msg,
                        Some(&format!("{e:?}")),
                        None,
                        None,
                        None,
                        &[],
                        &NO_FIELDS,
                    );
                }
                None
            }
        }
    }

    pub fn catch_unwind<F, T>(f: F, context: &str) -> Option<T>
    where
        F: FnOnce() -> T,
    {
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(v) => Some(v),
            Err(payload) => {
                if Self::is_enabled(LogLevel::Error) {
                    let desc = if let Some(s) = payload.downcast_ref::<&str>() {
                        (*s).to_string()
                    } else if let Some(s) = payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "panic".to_string()
                    };
                    let msg = format!("{context}: panic: {desc}");
                    Self::emit_internal(
                        LogLevel::Error,
                        &msg,
                        Some(&desc),
                        None,
                        None,
                        None,
                        &[],
                        &NO_FIELDS,
                    );
                }
                None
            }
        }
    }

    pub fn install_panic_hook() {
        #[cfg(not(feature = "disable_all"))]
        {
            static INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            static IN_PANIC_HOOK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            INSTALLED.get_or_init(|| {
                let prev = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    if IN_PANIC_HOOK.swap(true, Ordering::SeqCst) {
                        prev(info);
                        return;
                    }
                    if Self::is_any_enabled() {
                        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                            (*s).to_string()
                        } else if let Some(s) = info.payload().downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "panic".to_string()
                        };
                        let loc = info
                            .location()
                            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                            .unwrap_or_else(|| "unknown".to_string());
                        if Self::is_enabled(LogLevel::Fatal) {
                            Self::emit_internal(
                                LogLevel::Fatal,
                                &format!("Unhandled panic at {loc}: {msg}"),
                                Some(&format!("panic at {loc}: {msg}")),
                                None,
                                None,
                                None,
                                &[],
                                &[("PanicLocation", LogValue::Text(loc))],
                            );
                        }
                        let _ = Self::dump_backtrace();
                        let _ = Self::flush(Duration::from_millis(250));
                    }
                    IN_PANIC_HOOK.store(false, Ordering::SeqCst);
                    prev(info);
                }));
            });
        }
    }

    pub fn set_global_property(key: impl Into<String>, value: impl Into<LogValue>) {
        let field = [(key.into(), value.into())];
        let fields = CFields::new(field.iter().map(|(k, v)| (k, v)));
        unsafe { ffi::lf_set_global_property(&fields.fields[0]) }
    }

    pub fn set_run_id(run_id: Option<&str>) {
        unsafe { ffi::lf_set_run_id(ffi::Text::optional(run_id)) }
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
        let fields = CFields::new(vec.iter().map(|(k, v)| (k, v)));
        unsafe { ffi::lf_scope_push(fields.fields.as_ptr(), fields.fields.len()) };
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
        let mut all = fields;
        all.push(("MetricName", LogValue::Text(name.to_string())));
        all.push(("MetricValue", LogValue::Float(value)));
        if let Some(u) = unit {
            all.push(("MetricUnit", LogValue::Text(u.to_string())));
        }
        let msg = match unit {
            Some(u) => format!("Metric {name}={value} {u}"),
            None => format!("Metric {name}={value}"),
        };
        Self::emit_internal(LogLevel::Info, &msg, None, None, None, None, &[], &all);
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
        let mut all = fields;
        all.push((
            name,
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
        Self::emit_internal(LogLevel::Info, &msg, None, None, None, None, &[], &all);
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

    pub fn log_template(level: LogLevel, template: &str, fields: Vec<(&str, LogValue)>) {
        if !Self::is_enabled(level) {
            return;
        }
        let mut rendered = template.to_string();
        for (k, v) in &fields {
            let disp = match v {
                LogValue::Text(s) => s.clone(),
                LogValue::Int(i) => i.to_string(),
                LogValue::Float(f) => f.to_string(),
                LogValue::Bool(b) => b.to_string(),
                LogValue::Null => "null".to_string(),
                LogValue::Quantity { si_value, display_unit, .. } => {
                    format!("{si_value}{}", display_unit.as_deref().unwrap_or(""))
                }
            };
            rendered = rendered.replace(&format!("{{{k}}}"), &disp);
        }
        let mut owned = fields;
        owned.push(("MessageTemplate", LogValue::Text(template.to_string())));
        Self::emit_internal(level, &rendered, None, None, None, None, &[], &owned);
    }

    pub fn apply_remote_level_spec(spec: Option<&str>) {
        Self::set_filter_spec(spec);
    }

    pub fn warn(message: &str, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Warn, message, None, fields);
    }

    pub fn error(message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Error, message, exception, fields);
    }

    pub fn fatal(message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        Self::emit_fields(LogLevel::Fatal, message, exception, fields);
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
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, &[art], &fields);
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
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, &[art], &fields);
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
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, &[art], &fields);
    }

    pub fn flush(timeout: Duration) -> bool {
        unsafe { ffi::lf_flush(millis(timeout)) != 0 }
    }

    pub fn shutdown() {
        unsafe { ffi::lf_shutdown() }
    }

    fn emit_fields(
        level: LogLevel,
        message: &str,
        exception: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        Self::emit_internal(level, message, exception, None, None, None, &[], &fields);
    }

    pub fn emit_with_logger(
        level: LogLevel,
        message: &str,
        exception: Option<&str>,
        logger: Option<&str>,
        fields: Vec<(&str, LogValue)>,
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        Self::emit_internal(
            level,
            message,
            exception,
            logger,
            None,
            None,
            &[],
            &fields,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_internal<K: AsRef<str>>(
        level: LogLevel,
        message: &str,
        exception: Option<&str>,
        logger: Option<&str>,
        stage: Option<&str>,
        elapsed_ms: Option<f64>,
        artifacts: &[LogArtifact],
        fields: &[(K, LogValue)],
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        let fields = CFields::new(fields.iter().map(|(k, v)| (k, v)));
        let artifacts = c_artifacts(artifacts);
        let event = ffi::Event {
            level: level as i32,
            has_elapsed: elapsed_ms.is_some() as i32,
            elapsed_ms: elapsed_ms.unwrap_or(0.0),
            message: ffi::Text::new(message),
            exception: ffi::Text::optional(exception),
            logger: ffi::Text::optional(logger),
            stage: ffi::Text::optional(stage),
            fields: fields.fields.as_ptr(),
            field_count: fields.fields.len(),
            artifacts: artifacts.as_ptr(),
            artifact_count: artifacts.len(),
        };
        unsafe { ffi::lf_log(&event) };
        resume_panic();
    }
}

const NO_FIELDS: [(&str, LogValue); 0] = [];

unsafe fn take_c_bytes(text: ffi::Text<'static>) -> Vec<u8> {
    let bytes = text.bytes().map(<[u8]>::to_vec).unwrap_or_default();
    ffi::lf_free(text);
    bytes
}

pub fn serialize_record(r: &LogRecord) -> String {
    let json = with_c_record(r, |r| unsafe { take_c_bytes(ffi::lf_record_to_json(r)) });
    String::from_utf8(json).unwrap_or_default()
}

pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    unsafe { take_c_bytes(ffi::lf_gzip(data.as_ptr(), data.len())) }
}

pub fn crc32(data: &[u8]) -> u32 {
    unsafe { ffi::lf_crc32(data.as_ptr(), data.len()) }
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

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_success {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_success {
    ($msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($crate::LogLevel::Info) {
            $crate::Log::success($msg, vec![$(($k, $crate::LogValue::from($v))),*]);
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_every_n {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_every_n {
    ($n:expr, $lvl:expr, $msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($lvl) {
            static COUNTER: ::std::sync::atomic::AtomicU64 = ::std::sync::atomic::AtomicU64::new(0);
            let c = COUNTER.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed);
            let step = ($n) as u64;
            if step > 0 && c % step == 0 {
                $crate::Log::emit_with_logger($lvl, $msg, None, None, vec![$(($k, $crate::LogValue::from($v))),*]);
            }
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_first_n {
    ($($tt:tt)*) => {{}};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_first_n {
    ($n:expr, $lvl:expr, $msg:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        if $crate::Log::is_enabled($lvl) {
            static COUNTER: ::std::sync::atomic::AtomicU64 = ::std::sync::atomic::AtomicU64::new(0);
            let c = COUNTER.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed);
            if c < (($n) as u64) {
                $crate::Log::emit_with_logger($lvl, $msg, None, None, vec![$(($k, $crate::LogValue::from($v))),*]);
            }
        }
    }};
}

#[cfg(feature = "disable_all")]
#[macro_export]
macro_rules! lf_catch {
    ($expr:expr) => {{
        ($expr).ok()
    }};
    ($ctx:expr => $expr:expr) => {{
        let _ = $ctx;
        ($expr).ok()
    }};
}
#[cfg(not(feature = "disable_all"))]
#[macro_export]
macro_rules! lf_catch {
    ($expr:expr) => {{
        $crate::Log::catch_result($expr, concat!(file!(), ":", line!()))
    }};
    ($ctx:expr => $expr:expr) => {{
        $crate::Log::catch_result($expr, $ctx)
    }};
}

// Howard Hinnant civil-from-days algorithm

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex, Mutex as StdMutex};

    fn unix_epoch_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    static TEST_GATE: std::sync::OnceLock<StdMutex<()>> = std::sync::OnceLock::new();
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

    #[test]
    fn worker_makes_the_text_from_the_settings_of_the_call() {
        let _g = test_lock();
        let path = std::env::temp_dir().join(format!("lf-rs-worker-{}.ndjson", std::process::id()));
        let _ = fs::remove_file(&path);
        Log::clear_sinks();
        Log::configure(LogConfig {
            file_path: Some(path.to_string_lossy().into_owned()),
            max_file_bytes: 1 << 30,
            run_id: Some("first".into()),
            ..Default::default()
        });
        Log::info("before", vec![("token", "abc".into())]);
        Log::set_run_id(Some("second"));
        Log::info("after", vec![]);
        assert!(Log::flush(Duration::from_secs(5)));
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("{\"timestampUtc\":\"20"), "{}", lines[0]);
        assert!(lines[0].contains("[REDACTED]") && !lines[0].contains("abc"), "{}", lines[0]);
        assert!(lines[0].contains("\"runId\":\"first\"") && lines[1].contains("\"runId\":\"second\""));

        // Shutdown writes everything that waits, in order.
        for i in 0..100_000i64 {
            Log::info("many", vec![("I", i.into())]);
        }
        Log::shutdown();
        let text = fs::read_to_string(&path).unwrap();
        let mut next = 0i64;
        for line in text.lines().skip(2) {
            assert!(line.contains(&format!("\"I\":{next}}}")), "{line}");
            next += 1;
        }
        assert_eq!(next, 100_000);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn bind_catch_success_patch_redact_and_filtered_sink() {
        let _g = test_lock();
        let captured = Arc::new(StdMutex::new(Vec::<LogRecord>::new()));
        let c2 = Arc::clone(&captured);

        Log::clear_sinks();
        Log::configure(LogConfig {
            application: "RustFlagship".into(),
            filter_spec: Some("info,VerboseMod=debug,NoisyMod=off".into()),
            redact_enabled: true,
            ..LogConfig::default()
        });
        let sid = Log::add_sink_filtered(
            LogLevel::Debug,
            Some(Arc::new(|r| !r.message.contains("drop-me"))),
            move |rec| c2.lock().unwrap().push(rec.clone()),
        );
        Log::add_patcher(|r| {
            r.properties.insert("Patched".into(), LogValue::from("yes"));
        });

        let bound = Log::bind([("Rink", LogValue::from(5))]).bind([("Clip", LogValue::from(99))]);
        bound.info("drop-me-filtered", vec![]);
        bound.success("Bound OK", vec![("secret", LogValue::from("hunter2"))]);
        lf_success!("Macro OK");

        let bad: Result<i32, &str> = Err("oops-rs");
        assert!(lf_catch!("ParseCheck" => bad).is_none());
        assert!(Log::catch_unwind(|| -> i32 { panic!("boom-unwind") }, "UnwindCheck").is_none());

        Log::emit_with_logger(LogLevel::Info, "blocked-default-or-wait", None, Some("OtherMod"), vec![]);
        Log::emit_with_logger(LogLevel::Fatal, "blocked-noisy", None, Some("NoisyMod::Sub"), vec![]);
        Log::emit_with_logger(LogLevel::Debug, "allowed-verbose", None, Some("VerboseMod::Sub"), vec![]);
        Log::disable("DynLib");
        Log::emit_with_logger(LogLevel::Error, "blocked-dyn", None, Some("DynLib::Worker"), vec![]);
        Log::enable("DynLib");
        Log::emit_with_logger(LogLevel::Error, "allowed-dyn", None, Some("DynLib::Worker"), vec![]);

        let items = captured.lock().unwrap();
        assert!(items.iter().any(|r| {
            matches!(r.properties.get("LogSubLevel"), Some(LogValue::Text(s)) if s == "Success")
                && matches!(r.properties.get("Rink"), Some(LogValue::Int(5)))
                && matches!(r.properties.get("secret"), Some(LogValue::Text(s)) if s == "[REDACTED]")
                && matches!(r.properties.get("Patched"), Some(LogValue::Text(s)) if s == "yes")
        }));
        assert!(items.iter().any(|r| r.message.contains("ParseCheck: \"oops-rs\"")));
        assert!(items.iter().any(|r| r.message.contains("UnwindCheck: panic: boom-unwind")));
        assert!(items.iter().any(|r| r.message == "allowed-verbose"));
        assert!(!items.iter().any(|r| r.message == "blocked-noisy" || r.message == "blocked-dyn"));
        assert!(items.iter().any(|r| r.message == "allowed-dyn"));
        drop(items);
        assert!(Log::remove_sink(sid));
        Log::clear_sinks();
    }

    #[test]
    fn backtrace_every_n_first_n_sampling_and_file_retention() {
        let _g = test_lock();
        let captured = Arc::new(StdMutex::new(Vec::<LogRecord>::new()));
        let c2 = Arc::clone(&captured);

        Log::clear_sinks();
        Log::configure(LogConfig {
            application: "RustBt".into(),
            minimum_level: LogLevel::Warn,
            sampling_initial: 2,
            sampling_thereafter: 3,
            ..LogConfig::default()
        });
        Log::enable_backtrace(3, LogLevel::Debug, true);
        Log::add_sink(move |rec| c2.lock().unwrap().push(rec.clone()));

        for i in 0..5 {
            lf_debug!("bt-dbg", "Idx" => i);
        }
        assert_eq!(captured.lock().unwrap().len(), 0);
        lf_error!("trigger-bt");
        {
            let guard = captured.lock().unwrap();
            assert_eq!(guard.len(), 4);
            assert_eq!(guard[0].message, "trigger-bt");
            assert!(guard[1..].iter().all(|r| matches!(r.properties.get("Backtrace"), Some(LogValue::Bool(true)))));
        }
        Log::disable_backtrace();

        captured.lock().unwrap().clear();
        Log::configure(LogConfig {
            application: "RustEveryFirst".into(),
            minimum_level: LogLevel::Warn,
            ..LogConfig::default()
        });
        for _ in 0..10 {
            lf_every_n!(4, LogLevel::Warn, "every-4");
            lf_first_n!(2, LogLevel::Warn, "first-2");
        }
        Log::configure(LogConfig {
            application: "RustSample".into(),
            minimum_level: LogLevel::Warn,
            sampling_initial: 2,
            sampling_thereafter: 3,
            ..LogConfig::default()
        });
        for _ in 0..8 {
            lf_warn!("burst-rs");
        }
        let guard = captured.lock().unwrap();
        assert_eq!(guard.iter().filter(|r| r.message == "every-4").count(), 3);
        assert_eq!(guard.iter().filter(|r| r.message == "first-2").count(), 2);
        assert_eq!(guard.iter().filter(|r| r.message == "burst-rs").count(), 4);
        drop(guard);
        Log::clear_sinks();

        let dir = std::env::temp_dir().join(format!("lf_rs_rot_{}", unix_epoch_secs()));
        let _ = fs::create_dir_all(&dir);
        let fpath = dir.join("rs.ndjson");
        Log::configure(LogConfig {
            file_path: Some(fpath.display().to_string()),
            max_file_bytes: 120,
            file_retention: 2,
            ..LogConfig::default()
        });
        for i in 0..10 {
            lf_info!("rs-retention-line", "Idx" => i, "Pad" => "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX");
        }
        Log::flush(Duration::from_secs(3));
        Log::shutdown();
        let baks: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak"))
            .collect();
        assert!(baks.len() >= 1 && baks.len() <= 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_hmac_mask_templates_and_remote_spec() {
        let _g = test_lock();
        let captured = Arc::new(Mutex::new(Vec::<LogRecord>::new()));
        let cap_c = Arc::clone(&captured);

        Log::clear_sinks();
        Log::configure(LogConfig {
            application: "RustV2".into(),
            minimum_level: LogLevel::Trace,
            redact_enabled: true,
            redact_mode: RedactionMode::Mask,
            ..LogConfig::default()
        });
        Log::add_sink(move |rec| cap_c.lock().unwrap().push(rec.clone()));
        lf_info!("mask test", "api_key" => "secret-token-7788");
        {
            let g = captured.lock().unwrap();
            match g.last().unwrap().properties.get("api_key") {
                Some(LogValue::Text(s)) => assert!(s.contains("***") && s.ends_with("7788"), "got {s}"),
                other => panic!("unexpected masked value: {other:?}"),
            }
        }

        captured.lock().unwrap().clear();
        Log::configure(LogConfig {
            application: "RustV2".into(),
            minimum_level: LogLevel::Trace,
            redact_enabled: true,
            redact_mode: RedactionMode::HmacHash,
            redact_hmac_key: "rs-hmac-key".into(),
            ..LogConfig::default()
        });
        let cap_c2 = Arc::clone(&captured);
        Log::clear_sinks();
        Log::add_sink(move |rec| cap_c2.lock().unwrap().push(rec.clone()));

        Log::log_template(
            LogLevel::Info,
            "Job {Id} in {Stage}",
            vec![("Id", LogValue::Int(7)), ("Stage", LogValue::Text("Build".into())), ("password", LogValue::Text("pw-123".into()))],
        );
        Log::log_template(
            LogLevel::Warn,
            "Job {Id} in {Stage}",
            vec![("Id", LogValue::Int(8)), ("Stage", LogValue::Text("Test".into())), ("password", LogValue::Text("pw-123".into()))],
        );
        {
            let g = captured.lock().unwrap();
            assert_eq!(g.len(), 2);
            assert_eq!(g[0].message, "Job 7 in Build");
            match g[0].properties.get("MessageTemplate") {
                Some(LogValue::Text(s)) => assert_eq!(s, "Job {Id} in {Stage}"),
                other => panic!("unexpected template prop: {other:?}"),
            }
            let h1 = match g[0].properties.get("password") {
                Some(LogValue::Text(s)) => s.clone(),
                other => panic!("unexpected hmac value 1: {other:?}"),
            };
            let h2 = match g[1].properties.get("password") {
                Some(LogValue::Text(s)) => s.clone(),
                other => panic!("unexpected hmac value 2: {other:?}"),
            };
            assert!(h1.starts_with("hmac:"), "got {h1}");
            assert_eq!(h1, h2);
        }

        captured.lock().unwrap().clear();
        Log::apply_remote_level_spec(Some("error,Worker=debug"));
        Log::emit_with_logger(LogLevel::Debug, "worker-debug-visible", None, Some("Worker"), vec![]);
        Log::emit_with_logger(LogLevel::Debug, "other-debug-filtered", None, Some("Other"), vec![]);
        {
            let g = captured.lock().unwrap();
            assert!(g.iter().any(|r| r.message == "worker-debug-visible"));
            assert!(!g.iter().any(|r| r.message == "other-debug-filtered"));
        }

        // Directed mutation boundaries: sampling_initial exact cap, patcher-injected redaction, NaN/Inf JSON safety
        captured.lock().unwrap().clear();
        Log::clear_sinks();
        Log::clear_patchers();
        Log::add_patcher(|r| {
            r.properties.insert("secret".to_string(), LogValue::Text("CANARY_RUST_PATCH".to_string()));
        });
        Log::configure(LogConfig {
            application: "RustEdge".into(),
            minimum_level: LogLevel::Info,
            sampling_initial: 2,
            sampling_thereafter: 0,
            redact_enabled: true,
            ..LogConfig::default()
        });
        let cap_edge = Arc::clone(&captured);
        Log::add_sink(move |rec| cap_edge.lock().unwrap().push(rec.clone()));
        for _ in 0..5 {
            lf_info!("rs-cap2", "BadF" => f64::NAN, "InfF" => f64::INFINITY);
        }
        {
            let g = captured.lock().unwrap();
            assert_eq!(g.len(), 2);
            match g[0].properties.get("secret") {
                Some(LogValue::Text(s)) => assert_eq!(s, "[REDACTED]"),
                other => panic!("patcher-injected secret not redacted: {other:?}"),
            }
            let json = serialize_record(&g[0]);
            assert!(json.contains("\"BadF\":null") && json.contains("\"InfF\":null"), "bad JSON: {json}");
        }
        Log::clear_patchers();
        Log::clear_sinks();
        Log::shutdown();
    }

    #[test]
    fn gzip_rotation_max_total_bytes_spool_drain_and_panic_hook() {
        let _g = test_lock();
        Log::clear_sinks();
        let dir = std::env::temp_dir().join(format!("lf-rs-sdk-gz-{}", unix_epoch_secs()));
        let spool = dir.join("spool");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("app.ndjson");

        Log::configure(LogConfig {
            application: "RustGzTest".into(),
            file_path: Some(log_path.to_string_lossy().into_owned()),
            max_file_bytes: 160,
            file_retention: 20,
            compress_rotated_files: true,
            roll_interval: RollInterval::Hourly,
            max_total_bytes: 600,
            spool_dir: Some(spool.to_string_lossy().into_owned()),
            tcp_endpoint: Some("127.0.0.1:1".into()),
            ..LogConfig::default()
        });
        for i in 0..10 {
            let msg = format!("rs-gz-{i}-{}", "X".repeat(120));
            lf_info!(&msg);
        }
        Log::flush(Duration::from_secs(3));
        Log::shutdown();

        let gz_files: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("gz"))
            .collect();
        assert!(!gz_files.is_empty(), "expected at least one rotated .gz file");
        let first_gz = fs::read(&gz_files[0]).unwrap();
        assert!(first_gz.len() >= 18 && first_gz[0] == 0x1F && first_gz[1] == 0x8B && first_gz[2] == 0x08);
        let total_gz: u64 = gz_files.iter().filter_map(|p| fs::metadata(p).ok().map(|m| m.len())).sum();
        assert!(total_gz <= 600, "max_total_bytes exceeded: {total_gz}");

        let spool_file = spool.join("logforge-spool-tcp.ndjson");
        assert!(spool_file.exists(), "expected offline TCP spool file");

        // Start a real TCP listener and confirm spool auto-drains (non-blocking with bounded timeout)
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _ = listener.set_nonblocking(true);
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut buf = String::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        use std::io::Read;
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = s.read_to_string(&mut buf);
                        break;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            buf
        });
        Log::configure(LogConfig {
            application: "RustGzTest".into(),
            spool_dir: Some(spool.to_string_lossy().into_owned()),
            tcp_endpoint: Some(addr.to_string()),
            ..LogConfig::default()
        });
        lf_info!("rs-drain-trigger");
        Log::flush(Duration::from_secs(3));
        Log::shutdown();
        let received = handle.join().unwrap();
        assert!(!spool_file.exists(), "spool file should be drained");
        assert!(received.lines().count() >= 2, "expected drained + live events, got: {received}");

        Log::install_panic_hook();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn circular_log_budget_and_low_priority_buffered_writer() {
        let _g = test_lock();
        Log::clear_sinks();
        let dir = std::env::temp_dir().join(format!("lf-rs-circ-{}", unix_epoch_secs()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("circ.ndjson");

        Log::configure(LogConfig {
            application: "RustCirc".into(),
            file_path: Some(log_path.to_string_lossy().into_owned()),
            circular_max_bytes: 4096,
            circular_segments: 4,
            queue_capacity: 1024,
            file_buffer_bytes: 64 * 1024,
            flush_interval_ms: 200,
            writer_priority: WriterPriority::Lowest,
            ..LogConfig::default()
        });
        for i in 0..60 {
            let msg = format!("rs-circ-{i:03}-{}", "C".repeat(220));
            lf_info!(&msg);
        }
        assert!(Log::flush(Duration::from_secs(5)));
        Log::shutdown();

        let files: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|s| s.to_str()).map(|n| n.starts_with("circ.ndjson")).unwrap_or(false))
            .collect();
        assert!(files.len() >= 2 && files.len() <= 4, "expected 2..=4 circular files, got {}", files.len());
        let total: u64 = files.iter().filter_map(|p| fs::metadata(p).ok().map(|m| m.len())).sum();
        assert!(total <= 4096 + 1024, "circular log exceeded budget: {total}");
        let active = fs::read_to_string(&log_path).unwrap();
        assert!(active.contains("rs-circ-059"), "newest circular event missing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_reach_sinks_and_patchers_whole() {
        let _g = test_lock();
        Log::clear_sinks();
        Log::configure(LogConfig { machine: "BOX".into(), ..LogConfig::default() });
        Log::add_patcher(|r| {
            assert!(r.properties.contains_key("Voltage") && r.artifacts.len() == 1);
            r.message.push_str(" ü");
            r.exception = Some(String::new());
            r.artifacts[0].label = None;
            r.properties.remove("Gone");
        });
        let seen = Arc::new(Mutex::new(Vec::<LogRecord>::new()));
        let seen_c = Arc::clone(&seen);
        Log::add_sink(move |r| seen_c.lock().unwrap().push(r.clone()));
        let mut stage = Log::stage(
            "Measure",
            [
                (
                    "Voltage",
                    LogValue::Quantity {
                        kind: "si.voltage".into(),
                        si_value: 1.0 / 3.0,
                        display_unit: Some("V".into()),
                        standard_uncertainty: Some(0.125),
                    },
                ),
                ("Nothing", LogValue::Null),
                ("Yes", LogValue::Bool(true)),
                ("Least", LogValue::Int(i64::MIN)),
                ("Empty", LogValue::from("")),
                ("Gone", LogValue::from(1)),
            ],
        );
        stage.attach_artifact("screenshot", "a.png", Some("A"));
        stage.fail("why");
        stage.finish();
        let seen = seen.lock().unwrap();
        let r = &seen[0];
        assert_eq!((r.level, r.logger.as_str(), r.machine.as_str()), (LogLevel::Error, "rust-app", "BOX"));
        assert!(r.message.starts_with("Stage 'Measure' failed after ") && r.message.ends_with("ms: why ü"), "{}", r.message);
        assert_eq!((r.exception.as_deref(), r.run_id.as_deref(), r.stage.as_deref()), (Some(""), None, Some("Measure")));
        assert!(r.elapsed_ms.is_some() && r.process_id == std::process::id());
        assert_eq!(r.thread_id, format!("{:?}", thread::current().id()));
        assert_eq!(r.artifacts[0].path, "a.png");
        assert_eq!((r.artifacts[0].label.as_deref(), r.artifacts[0].mime_type.as_deref()), (None, Some("image/png")));
        assert_eq!(
            format!("{:?}", r.properties),
            "{\"Empty\": Text(\"\"), \"Least\": Int(-9223372036854775808), \"Nothing\": Null, \"Voltage\": Quantity { kind: \"si.voltage\", \
             si_value: 0.3333333333333333, display_unit: Some(\"V\"), standard_uncertainty: Some(0.125) }, \"Yes\": Bool(true)}"
        );
        assert!(serialize_record(r).contains("\"siValue\":0.3333333333333333"));
        Log::clear_sinks();
    }

    #[test]
    fn a_panic_in_a_sink_reaches_the_caller() {
        let _g = test_lock();
        Log::clear_sinks();
        Log::configure(LogConfig::default());
        let dropped = Arc::new(());
        let held = Arc::clone(&dropped);
        Log::add_sink(move |r| {
            let _ = &held;
            if r.message == "bad" {
                panic!("sink");
            }
        });
        Log::info("good", vec![]);
        let caught = catch_unwind(|| Log::info("bad", vec![])).unwrap_err();
        assert_eq!(caught.downcast_ref::<&str>(), Some(&"sink"));
        Log::info("good again", vec![]);
        assert_eq!(Arc::strong_count(&dropped), 2);
        Log::clear_sinks();
        assert_eq!(Arc::strong_count(&dropped), 1);
    }

    #[test]
    fn http_endpoint_gets_one_post_per_record() {
        use std::io::{Read, Write};
        let _g = test_lock();
        Log::clear_sinks();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut part = [0u8; 4096];
            while !request.ends_with(b"}\n") {
                match stream.read(&mut part) {
                    Ok(n) if n > 0 => request.extend_from_slice(&part[..n]),
                    _ => break,
                }
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            String::from_utf8(request).unwrap()
        });
        Log::configure(LogConfig { http_endpoint: Some(format!("http://{address}")), ..LogConfig::default() });
        Log::info("posted", vec![]);
        Log::shutdown();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /api/ingest HTTP/1.1\r\n") && request.contains("\"message\":\"posted\""), "{request}");
    }

    #[test]
    fn checksum_and_gzip() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let packed = gzip_compress(b"abcabcabc");
        assert_eq!(packed[..3], [0x1F, 0x8B, 8]);
        assert_eq!(packed[packed.len() - 8..packed.len() - 4], crc32(b"abcabcabc").to_le_bytes());
        assert!(gzip_compress(&[]).len() >= 18);
    }

    #[test]
    fn shutdown_is_quick_when_the_viewer_is_missing() {
        let _g = test_lock();
        Log::clear_sinks();
        let dir = std::env::temp_dir().join(format!("lf-rs-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // With its queue full, connecting takes long: two seconds on Windows, no end on Linux.
        let viewer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = viewer.local_addr().unwrap();
        let mut waiting = Vec::new();
        while let Ok(client) = std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
            waiting.push(client);
        }

        let path = dir.join("app.ndjson");
        let spool = dir.join("spool");
        Log::configure(LogConfig {
            file_path: Some(path.to_string_lossy().into_owned()),
            tcp_endpoint: Some(address.to_string()),
            spool_dir: Some(spool.to_string_lossy().into_owned()),
            ..LogConfig::default()
        });
        for i in 0..50 {
            let text = format!("many-{i}");
            lf_info!(&text);
        }
        let started = Instant::now();
        Log::shutdown();
        assert!(started.elapsed() < Duration::from_secs(8), "the shutdown took {:?}", started.elapsed());
        for file in [path, spool.join("logforge-spool-tcp.ndjson")] {
            let text = fs::read_to_string(&file).unwrap();
            assert_eq!(text.lines().count(), 50, "{file:?}");
            assert!(text.lines().enumerate().all(|(i, line)| line.contains(&format!("\"many-{i}\""))), "{file:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
