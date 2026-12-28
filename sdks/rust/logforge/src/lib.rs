//! Zero-dependency static-only structured logger SDK for LogForge.
//! Emits canonical NDJSON over Console, rotating File, TCP, UDP, or HTTP POST /api/ingest.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Debug;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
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
    fn from_number(number: u8) -> LogLevel {
        use LogLevel::*;
        [Trace, Debug, Info, Warn, Error, Fatal].into_iter().find(|level| *level as u8 == number).unwrap_or(Off)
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
    List(Vec<LogValue>),
    /// Names and values, in this order.
    Map(Vec<(String, LogValue)>),
}

impl<T: Into<LogValue>> From<Vec<T>> for LogValue {
    fn from(items: Vec<T>) -> Self {
        LogValue::List(items.into_iter().map(Into::into).collect())
    }
}
impl From<BTreeMap<String, LogValue>> for LogValue {
    fn from(items: BTreeMap<String, LogValue>) -> Self {
        LogValue::Map(items.into_iter().collect())
    }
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
        WriterPriority::Normal
    }
}

impl WriterPriority {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" | "lowest" => WriterPriority::Lowest,
            "below-normal" | "belownormal" | "below_normal" => WriterPriority::BelowNormal,
            "normal" => WriterPriority::Normal,
            _ => WriterPriority::Normal,
        }
    }
}

#[cfg(windows)]
extern "system" {
    fn GetCurrentThread() -> *mut std::ffi::c_void;
    fn SetThreadPriority(h_thread: *mut std::ffi::c_void, n_priority: i32) -> i32;
}

#[cfg(windows)]
fn windows_priority(priority: WriterPriority) -> i32 {
    match priority {
        WriterPriority::Lowest => -2,      // THREAD_PRIORITY_LOWEST
        WriterPriority::BelowNormal => -1, // THREAD_PRIORITY_BELOW_NORMAL
        WriterPriority::Normal => 0,       // THREAD_PRIORITY_NORMAL
    }
}

/// Changes the priority of another thread. Only Windows lets an ordinary user raise it again.
#[cfg(windows)]
fn set_thread_priority(handle: Option<&JoinHandle<()>>, priority: WriterPriority) {
    use std::os::windows::io::AsRawHandle;
    if let Some(h) = handle {
        unsafe {
            let _ = SetThreadPriority(h.as_raw_handle() as *mut std::ffi::c_void, windows_priority(priority));
        }
    }
}

#[cfg(not(windows))]
fn set_thread_priority(_handle: Option<&JoinHandle<()>>, _priority: WriterPriority) {}

#[cfg(windows)]
fn set_current_thread_priority(priority: WriterPriority) {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), windows_priority(priority));
    }
}

#[cfg(target_os = "linux")]
fn set_current_thread_priority(priority: WriterPriority) {
    let nice = match priority {
        WriterPriority::Lowest => 15,
        WriterPriority::BelowNormal => 10,
        WriterPriority::Normal => 0,
    };
    extern "C" {
        fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
        fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    }
    #[cfg(target_arch = "x86_64")]
    const SYS_GETTID: std::ffi::c_long = 186;
    #[cfg(target_arch = "aarch64")]
    const SYS_GETTID: std::ffi::c_long = 178;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        let tid = syscall(SYS_GETTID);
        if tid > 0 {
            let _ = setpriority(0 /* PRIO_PROCESS */, tid as u32, nice);
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = nice;
}

#[cfg(all(unix, not(target_os = "linux")))]
fn set_current_thread_priority(_priority: WriterPriority) {}

/// What a logging call does when the queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenFull {
    /// Throws away the oldest record, which `Log::dropped_count()` counts.
    #[default]
    DropOldest,
    /// Waits for the writer, so nothing is lost.
    Wait,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub enabled: bool,
    pub application: String,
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
    /// "gz" or "zip"
    pub file_compression: String,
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
    /// The queue takes memory only for what waits in it. It is full at the first of these two limits.
    pub queue_capacity: usize,
    pub queue_max_bytes: usize,
    pub when_full: WhenFull,
    /// Writes what waits when `main` returns without `Log::shutdown()`. `std::process::exit` does the same on Linux and macOS;
    /// on Windows it ends the program at once, so call `Log::shutdown()` before it. Turn this off in a DLL that is unloaded
    /// while the program runs.
    pub flush_on_exit: bool,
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
            machine: default_hostname(),
            run_id: None,
            minimum_level: LogLevel::Trace,
            console_enabled: false,
            console_pretty: false,
            console_colorize: true,
            file_path: None,
            max_file_bytes: 10 * 1024 * 1024,
            file_retention: 5,
            compress_rotated_files: false,
            file_compression: "gz".to_string(),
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
            queue_max_bytes: 4 * 1024 * 1024, // Some 40,000 small records
            when_full: WhenFull::DropOldest,
            flush_on_exit: true,
            file_buffer_bytes: 64 * 1024,
            flush_interval_ms: 250,
            writer_priority: WriterPriority::Normal, // A lower one lets the queue grow while the processors are busy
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

type SinkFn = Arc<dyn Fn(&LogRecord) + Send + Sync>;
type SinkFilterFn = Arc<dyn Fn(&LogRecord) -> bool + Send + Sync>;
type PatcherFn = Arc<dyn Fn(&mut LogRecord) + Send + Sync>;

/// Where a sink's filter and function run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SinkThread {
    /// On LogForge's thread, after the logging call has returned. `Log::flush` waits for it.
    #[default]
    Writer,
    /// In the logging call, which then has to complete the record itself.
    Caller,
}

#[derive(Clone)]
struct SinkEntry {
    id: u64,
    min_level: LogLevel,
    filter: Option<SinkFilterFn>,
    callback: SinkFn,
    thread: SinkThread,
    removed: Arc<AtomicBool>,
}

impl SinkEntry {
    fn call(&self, record: &LogRecord) {
        if record.level >= self.min_level
            && !self.removed.load(Ordering::SeqCst)
            && self.filter.as_ref().is_none_or(|filter| filter(record))
        {
            (self.callback)(record);
        }
    }
}

/// How long the worker collects records after the first one.
const COLLECT: Duration = Duration::from_millis(10);

struct PendingRecord {
    logged_at: SystemTime,
    level: LogLevel,
    logger: Option<String>,
    message: String,
    /// The message is a template for the fields from this one on.
    template: Option<usize>,
    exception: Option<String>,
    run_id: Option<String>,
    stage: Option<String>,
    elapsed_ms: Option<f64>,
    artifacts: Vec<LogArtifact>,
    globals: Arc<BTreeMap<String, LogValue>>,
    fields: Vec<(String, LogValue)>,
    thread_id: u64,
}

/// What a logging call hands over, still in the caller's hands.
struct Call<'a, K> {
    logged_at: SystemTime,
    level: LogLevel,
    logger: Option<&'a str>,
    message: &'a str,
    is_template: bool,
    exception: Option<&'a str>,
    stage: Option<&'a str>,
    elapsed_ms: Option<f64>,
    artifacts: &'a [LogArtifact],
    /// Outer scopes first, then inner ones, then the fields of the call: the last value of a key counts.
    scopes: &'a [Vec<(String, LogValue)>],
    fields: &'a [(K, LogValue)],
    thread_id: u64,
}

impl<K: AsRef<str>> Call<'_, K> {
    fn packed_size(&self) -> usize {
        let mut counter = Packer::default();
        counter.call(self);
        HEAD_BYTES + counter.size
    }
}

/// Fills the names in braces with the values of the fields.
fn render_template(template: &str, fields: &[(String, LogValue)]) -> String {
    let mut rendered = template.to_string();
    for (k, v) in fields {
        let disp = match v {
            LogValue::Text(s) => s.clone(),
            LogValue::Int(i) => i.to_string(),
            LogValue::Float(f) => number_text(*f),
            LogValue::Bool(b) => b.to_string(),
            LogValue::Null => "null".to_string(),
            LogValue::Quantity { si_value, display_unit, .. } => {
                format!("{si_value}{}", display_unit.as_deref().unwrap_or(""))
            }
            LogValue::List(_) | LogValue::Map(_) => json_text(v),
        };
        rendered = rendered.replace(&format!("{{{k}}}"), &disp);
    }
    rendered
}

/// How a record waits in the queue: as plain bytes, one value after the other, in this process's memory only.
/// Without `out` it only counts them.
#[derive(Default)]
struct Packer<'a> {
    out: Option<&'a mut Vec<u8>>,
    size: usize,
}

impl Packer<'_> {
    fn raw(&mut self, data: &[u8]) {
        if let Some(out) = &mut self.out {
            out.extend_from_slice(data);
        }
        self.size += data.len();
    }
    fn byte(&mut self, value: u8) {
        self.raw(&[value]);
    }
    /// Seven bits per byte.
    fn count(&mut self, mut value: usize) {
        while value >= 128 {
            self.byte(value as u8 | 128);
            value >>= 7;
        }
        self.byte(value as u8);
    }
    fn number(&mut self, value: u64) {
        self.raw(&value.to_ne_bytes());
    }
    fn text(&mut self, value: &str) {
        self.count(value.len());
        self.raw(value.as_bytes());
    }
    fn maybe<T>(&mut self, value: Option<T>, pack: impl FnOnce(&mut Self, T)) {
        self.byte(value.is_some() as u8);
        if let Some(value) = value {
            pack(self, value);
        }
    }
    fn value(&mut self, value: &LogValue) {
        match value {
            LogValue::Null => self.byte(0),
            LogValue::Bool(b) => self.byte(1 + *b as u8),
            LogValue::Int(i) => {
                self.byte(3);
                self.number(*i as u64);
            }
            LogValue::Float(f) => {
                self.byte(4);
                self.number(f.to_bits());
            }
            LogValue::Text(t) => {
                self.byte(5);
                self.text(t);
            }
            LogValue::Quantity { kind, si_value, display_unit, standard_uncertainty } => {
                self.byte(6);
                self.text(kind);
                self.number(si_value.to_bits());
                self.maybe(display_unit.as_deref(), Self::text);
                self.maybe(*standard_uncertainty, |p, u| p.number(u.to_bits()));
            }
            LogValue::List(items) => {
                self.byte(7);
                self.count(items.len());
                items.iter().for_each(|item| self.value(item));
            }
            LogValue::Map(items) => {
                self.byte(8);
                self.count(items.len());
                self.fields(items);
            }
        }
    }
    fn fields<K: AsRef<str>>(&mut self, fields: &[(K, LogValue)]) {
        for (name, value) in fields {
            self.text(name.as_ref());
            self.value(value);
        }
    }
    fn call<K: AsRef<str>>(&mut self, call: &Call<K>) {
        let since = call.logged_at.duration_since(UNIX_EPOCH).unwrap_or_default();
        self.number(since.as_secs());
        self.number(since.subsec_nanos() as u64);
        self.byte(call.level as u8);
        self.number(call.thread_id);
        self.maybe(call.logger, Self::text);
        self.text(call.message);
        self.maybe(call.exception, Self::text);
        self.maybe(call.stage, Self::text);
        self.maybe(call.elapsed_ms, |p, ms| p.number(ms.to_bits()));
        self.count(call.artifacts.len());
        for a in call.artifacts {
            self.text(&a.kind);
            self.text(&a.path);
            self.maybe(a.label.as_deref(), Self::text);
            self.maybe(a.mime_type.as_deref(), Self::text);
        }
        let in_scopes = call.scopes.iter().map(Vec::len).sum::<usize>();
        self.maybe(call.is_template.then_some(in_scopes), Self::count);
        self.count(in_scopes + call.fields.len());
        call.scopes.iter().for_each(|scope| self.fields(scope));
        self.fields(call.fields);
    }
}

/// Reads what `Packer` wrote.
struct Unpacker<'a>(&'a [u8]);

impl Unpacker<'_> {
    fn byte(&mut self) -> u8 {
        let value = self.0[0];
        self.0 = &self.0[1..];
        value
    }
    fn count(&mut self) -> usize {
        let (mut value, mut shift) = (0, 0);
        loop {
            let part = self.byte();
            value |= ((part & 127) as usize) << shift;
            if part < 128 {
                return value;
            }
            shift += 7;
        }
    }
    fn number(&mut self) -> u64 {
        let (number, rest) = self.0.split_at(8);
        self.0 = rest;
        u64::from_ne_bytes(number.try_into().unwrap_or_default())
    }
    fn float(&mut self) -> f64 {
        f64::from_bits(self.number())
    }
    fn text(&mut self) -> String {
        let size = self.count();
        let (text, rest) = self.0.split_at(size);
        self.0 = rest;
        String::from_utf8_lossy(text).into_owned()
    }
    fn maybe<T>(&mut self, unpack: impl FnOnce(&mut Self) -> T) -> Option<T> {
        (self.byte() != 0).then(|| unpack(self))
    }
    fn many<T>(&mut self, mut unpack: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let count = self.count();
        (0..count).map(|_| unpack(self)).collect()
    }
    fn value(&mut self) -> LogValue {
        match self.byte() {
            0 => LogValue::Null,
            b @ (1 | 2) => LogValue::Bool(b == 2),
            3 => LogValue::Int(self.number() as i64),
            4 => LogValue::Float(self.float()),
            5 => LogValue::Text(self.text()),
            6 => LogValue::Quantity {
                kind: self.text(),
                si_value: self.float(),
                display_unit: self.maybe(Self::text),
                standard_uncertainty: self.maybe(Self::float),
            },
            7 => LogValue::List(self.many(Self::value)),
            _ => LogValue::Map(self.many(|u| (u.text(), u.value()))),
        }
    }
    fn record(mut self, globals: Arc<BTreeMap<String, LogValue>>, run_id: Option<String>) -> PendingRecord {
        PendingRecord {
            logged_at: UNIX_EPOCH + Duration::from_secs(self.number()) + Duration::from_nanos(self.number()),
            level: LogLevel::from_number(self.byte()),
            thread_id: self.number(),
            logger: self.maybe(Self::text),
            message: self.text(),
            exception: self.maybe(Self::text),
            stage: self.maybe(Self::text),
            elapsed_ms: self.maybe(Self::float),
            artifacts: self.many(|u| LogArtifact { kind: u.text(), path: u.text(), label: u.maybe(Self::text), mime_type: u.maybe(Self::text) }),
            template: self.maybe(Self::count),
            fields: self.many(|u| (u.text(), u.value())),
            globals,
            run_id,
        }
    }
}

/// The text that a value of `RunId` or `Stage` stands for.
fn name_of(value: &LogValue) -> Option<String> {
    match value {
        LogValue::Text(s) => Some(s.clone()),
        LogValue::Int(i) => Some(i.to_string()),
        LogValue::Float(f) => Some(number_text(*f)),
        LogValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

impl PendingRecord {
    /// Joins the properties and resolves run and stage. Runs in the worker or in the caller.
    fn complete(mut self, cfg: &LogConfig) -> LogRecord {
        if let Some(first) = self.template {
            let rendered = render_template(&self.message, &self.fields[first..]);
            let template = std::mem::replace(&mut self.message, rendered);
            self.fields.push(("MessageTemplate".to_string(), LogValue::Text(template)));
        }
        let mut props = (*self.globals).clone();
        props.extend(self.fields);
        let run_id = props.get("RunId").or_else(|| props.get("runId")).and_then(name_of).or(self.run_id);
        let stage = self.stage.or_else(|| props.get("Stage").or_else(|| props.get("stage")).and_then(name_of));
        LogRecord {
            timestamp_utc: iso_utc(self.logged_at),
            level: self.level,
            logger: self.logger.unwrap_or_else(|| cfg.application.clone()),
            message: self.message,
            exception: self.exception,
            run_id,
            machine: cfg.machine.clone(),
            application: cfg.application.clone(),
            process_id: std::process::id(),
            thread_id: format!("ThreadId({})", self.thread_id),
            stage,
            elapsed_ms: self.elapsed_ms,
            properties: props,
            artifacts: self.artifacts,
        }
    }
}

/// About the memory of a record that waits as an object.
fn object_bytes(record: &LogRecord) -> usize {
    let mut packer = Packer::default();
    for (name, value) in &record.properties {
        packer.text(name);
        packer.value(value);
        packer.size += std::mem::size_of::<(String, LogValue)>();
    }
    std::mem::size_of::<LogRecord>() + record.message.len() + record.exception.as_ref().map_or(0, String::len) + packer.size
}

/// So many waiting records wake the worker before `COLLECT` is over.
const WAKE_RECORDS: usize = 256;
/// Large enough for some hundred records, small enough that a quiet program needs little.
const SLAB_BYTES: usize = 64 * 1024;
/// Stands before each record in a slab: its packed size with this head, and what it counts for in the queue, which is more
/// if an object waits beside the slab.
const HEAD_BYTES: usize = 16;

/// Global properties, run id and sinks, which seldom change.
struct SlabContext {
    from: usize,
    sinks: Arc<Vec<SinkEntry>>,
    globals: Arc<BTreeMap<String, LogValue>>,
    run_id: Option<String>,
}

/// A piece of the queue's memory. It is allocated once and goes back to `Queue::spare` when the worker has emptied it, so once
/// the queue has been at its fullest, it allocates nothing more. A whole slab goes to the worker at once.
#[derive(Default)]
struct Slab {
    memory: Vec<u8>,
    begin: usize,
    /// The number of the record at `begin`. Those before it were dropped.
    first: usize,
    records: usize,
    bytes: usize,
    contexts: Vec<SlabContext>,
    /// Records that a sink, a patcher or the backtrace buffer needed complete in the caller.
    objects: VecDeque<Box<LogRecord>>,
    /// Who waits until the records before this have been written.
    flushes: Vec<SyncSender<()>>,
}

impl Slab {
    fn with_capacity(size: usize) -> Self {
        Slab { memory: Vec::with_capacity(size), ..Slab::default() }
    }

    fn left(&self) -> usize {
        self.records - self.first
    }

    fn head(&self) -> (usize, usize) {
        let mut head = Unpacker(&self.memory[self.begin..]);
        (head.number() as usize, head.number() as usize)
    }

    /// Leaves the first record behind. Gives the place of its bytes, and the object if it is one.
    fn next(&mut self) -> (std::ops::Range<usize>, Option<Box<LogRecord>>, usize) {
        let (packed, bytes) = self.head();
        let place = self.begin + HEAD_BYTES..self.begin + packed;
        self.begin += packed;
        self.first += 1;
        self.bytes -= bytes;
        let object = if packed == HEAD_BYTES { self.objects.pop_front() } else { None };
        (place, object, bytes)
    }

    fn clear(&mut self) {
        self.memory.clear();
        self.contexts.clear();
        self.objects.clear();
        self.flushes.clear();
        (self.begin, self.first, self.records, self.bytes) = (0, 0, 0, 0);
    }
}

#[derive(Default)]
struct QueueState {
    slabs: VecDeque<Slab>,
    spare: Vec<Slab>,
    records: usize,
    bytes: usize,
    urgent: bool,
    closed: bool,
}

impl QueueState {
    /// The last slab, if it has room for so many bytes more, or another one.
    fn slab_with_room(&mut self, packed: usize) -> &mut Slab {
        if self.slabs.back().is_none_or(|last| last.memory.capacity() - last.memory.len() < packed) {
            // A record that is larger than a slab gets one of its own, which is freed afterwards.
            let slab = if packed > SLAB_BYTES { None } else { self.spare.pop() };
            self.slabs.push_back(slab.unwrap_or_else(|| Slab::with_capacity(packed.max(SLAB_BYTES))));
        }
        let last = self.slabs.len() - 1;
        &mut self.slabs[last]
    }

    fn give_back(&mut self, mut slab: Slab) {
        if slab.memory.capacity() == SLAB_BYTES {
            slab.clear();
            self.spare.push(slab);
        }
    }

    fn drop_oldest(&mut self) {
        // A slab without records may still have a flush that waits.
        let Some(oldest) = self.slabs.iter().position(|slab| slab.left() > 0) else { return };
        let slab = &mut self.slabs[oldest];
        let (_, _, bytes) = slab.next();
        self.records -= 1;
        self.bytes -= bytes;
        if slab.left() == 0 && slab.flushes.is_empty() {
            if let Some(slab) = self.slabs.remove(oldest) {
                self.give_back(slab);
            }
        }
    }
}

/// The records on their way to the worker.
struct Queue {
    state: Mutex<QueueState>,
    filled: Condvar,
    room: Condvar,
    capacity: usize,
    max_bytes: usize,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// One record always has room, however large it is.
    fn is_full(&self, state: &QueueState, more_bytes: usize) -> bool {
        state.records >= self.capacity || (state.records > 0 && state.bytes + more_bytes > self.max_bytes)
    }

    /// Half of the smallest queue at most, so that waiting for company never makes a queue drop records.
    fn wake_count(&self) -> usize {
        WAKE_RECORDS.min(self.capacity / 2)
    }

    fn wait_for_room(&self, bytes: usize) {
        let mut state = self.lock();
        state.urgent = true;
        self.filled.notify_one();
        while !state.closed && self.is_full(&state, bytes) {
            state = self.room.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Waits for records and takes the first slab, which may be empty. None if the queue is closed and empty.
    fn take(&self, idle: Duration) -> Option<Slab> {
        let mut state = self.lock();
        if state.slabs.is_empty() && !state.closed {
            state = self.filled.wait_timeout(state, idle).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
        // Collect what follows a first record, so that a burst doesn't wake this thread for each one.
        let deadline = Instant::now() + COLLECT;
        while !state.slabs.is_empty() && !state.urgent && !state.closed && state.records < self.wake_count() {
            let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { break };
            state = self.filled.wait_timeout(state, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
        let Some(slab) = state.slabs.pop_front() else { return (!state.closed).then(Slab::default) };
        state.records -= slab.left();
        state.bytes -= slab.bytes;
        if state.slabs.is_empty() {
            state.urgent = false;
        }
        drop(state);
        self.room.notify_all();
        Some(slab)
    }
}

/// Where a [`Sender`] takes its lines.
#[derive(Clone, Copy, PartialEq)]
enum Target {
    Tcp,
    Http,
    Udp,
}

#[derive(Default)]
struct SenderState {
    lines: VecDeque<Arc<str>>,
    bytes: usize,
    busy: bool,
    closed: bool,
}

/// Takes finished lines to one viewer or server on a thread of its own, so that a slow one holds up neither the file nor
/// the other connections. It has a queue with the same limits as the writer's.
struct Sender {
    state: Mutex<SenderState>,
    filled: Condvar,
    room: Condvar,
    idle: Condvar,
    ending: AtomicBool,
    cfg: Arc<LogConfig>,
    dropped_count: Arc<AtomicU64>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Sender {
    fn start(target: Target, cfg: &Arc<LogConfig>, dropped_count: &Arc<AtomicU64>) -> Arc<Self> {
        let sender = Arc::new(Sender {
            state: Mutex::default(),
            filled: Condvar::new(),
            room: Condvar::new(),
            idle: Condvar::new(),
            ending: AtomicBool::new(false),
            cfg: Arc::clone(cfg),
            dropped_count: Arc::clone(dropped_count),
            handle: Mutex::new(None),
        });
        let sender_bg = Arc::clone(&sender);
        let handle = thread::Builder::new().name("logforge-rust-sender".to_string()).spawn(move || sender_bg.run(target)).ok();
        if handle.is_none() {
            sender.lock().closed = true; // Nobody would ever take a line
        }
        *sender.handle.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = handle;
        sender
    }

    fn lock(&self) -> MutexGuard<'_, SenderState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_full(&self, state: &SenderState, more_bytes: usize) -> bool {
        state.lines.len() >= self.cfg.queue_capacity.max(64)
            || (!state.lines.is_empty() && state.bytes + more_bytes > self.cfg.queue_max_bytes)
    }

    /// With `WhenFull::Wait` the writer waits here, and so in the end does the program.
    fn push(&self, lines: &[Arc<str>]) {
        let mut state = self.lock();
        for line in lines {
            while !state.closed && self.is_full(&state, line.len()) {
                if self.cfg.when_full == WhenFull::Wait {
                    state = self.room.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
                } else if let Some(oldest) = state.lines.pop_front() {
                    state.bytes -= oldest.len();
                    self.dropped_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            if state.closed {
                return;
            }
            state.bytes += line.len();
            state.lines.push_back(Arc::clone(line));
            if state.lines.len() == 1 {
                self.filled.notify_one();
            }
        }
    }

    fn flush(&self, until: Instant) -> bool {
        let mut state = self.lock();
        while state.busy || !state.lines.is_empty() {
            let Some(left) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { return false };
            state = self.idle.wait_timeout(state, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
        true
    }

    /// From now on, a viewer that takes nothing for 5 s is given up. Before, it may take as long as it likes.
    fn end_soon(&self) {
        self.ending.store(true, Ordering::Relaxed);
    }

    /// Sends what waits.
    fn shutdown(&self) {
        self.end_soon();
        self.lock().closed = true;
        self.filled.notify_one();
        let handle = self.handle.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    fn run(&self, target: Target) {
        const BATCH_BYTES: usize = 256 * 1024;
        let mut tcp = TcpSender::default();
        let mut http = Connector::default();
        let udp_socket = (target == Target::Udp).then(|| UdpSocket::bind("0.0.0.0:0").ok()).flatten();
        let mut batch: Vec<Arc<str>> = Vec::new();
        let mut state = self.lock();
        loop {
            while state.lines.is_empty() && !state.closed {
                state = self.filled.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            // Over TCP several lines go out together. The others send one by one, so what waits stays in the queue.
            let mut size = 0;
            while let Some(line) = state.lines.pop_front() {
                size += line.len();
                state.bytes -= line.len();
                batch.push(line);
                if target != Target::Tcp || size >= BATCH_BYTES {
                    break;
                }
            }
            if batch.is_empty() {
                return;
            }
            state.busy = true;
            drop(state);
            self.room.notify_all();

            match target {
                Target::Tcp => tcp.send(&self.cfg, &batch, &self.ending),
                Target::Http => {
                    let url = self.cfg.http_endpoint.as_deref().unwrap_or_default();
                    if send_http_post(&mut http, url, &batch[0]).is_ok() {
                        drain_spool(&self.cfg, "http", |line| send_http_post(&mut http, url, line).is_ok());
                    } else {
                        enqueue_spool(&self.cfg, "http", &batch[0]);
                    }
                }
                Target::Udp => {
                    if let (Some(socket), Some(endpoint)) = (&udp_socket, &self.cfg.udp_endpoint) {
                        let _ = socket.send_to(format!("{}\n", batch[0]).as_bytes(), endpoint);
                    }
                }
            }
            batch.clear();

            state = self.lock();
            state.busy = false;
            if state.lines.is_empty() {
                self.idle.notify_all();
            }
        }
    }
}

#[derive(Default)]
struct TcpSender {
    stream: Option<TcpStream>,
    connector: Connector,
    given_up: bool,
}

impl TcpSender {
    fn send(&mut self, cfg: &LogConfig, lines: &[Arc<str>], ending: &AtomicBool) {
        let endpoint = cfg.tcp_endpoint.as_deref().unwrap_or_default();
        let mut sent = 0;
        for _ in 0..2 {
            if sent == lines.len() || self.given_up {
                break;
            }
            if self.stream.is_none() {
                self.stream = self.connector.connect(endpoint).filter(|s| s.set_nonblocking(true).is_ok());
            }
            if self.stream.is_none() {
                break;
            }
            sent += self.send_lines(&lines[sent..], ending);
            if sent < lines.len() {
                self.stream = None;
            }
        }
        if sent == lines.len() {
            drain_spool(cfg, "tcp", |line| self.send_lines(&[Arc::from(line)], ending) == 1);
        }
        for line in &lines[sent..] {
            enqueue_spool(cfg, "tcp", line);
        }
    }

    /// How many lines the connection took completely.
    fn send_lines(&mut self, lines: &[Arc<str>], ending: &AtomicBool) -> usize {
        let Some(stream) = &mut self.stream else { return 0 };
        let mut data = String::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
        let mut ends = Vec::with_capacity(lines.len());
        for line in lines {
            data.push_str(line);
            data.push('\n');
            ends.push(data.len());
        }
        let mut done = 0;
        let mut last_progress = Instant::now();
        while done < data.len() {
            match stream.write(&data.as_bytes()[done..]) {
                Ok(0) => break,
                Ok(n) => {
                    done += n;
                    last_progress = Instant::now();
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if !ending.load(Ordering::Relaxed) {
                        last_progress = Instant::now();
                    } else if last_progress.elapsed() >= Duration::from_secs(5) {
                        self.given_up = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(5)); // The standard library can't wait for room
                }
                Err(_) => break,
            }
        }
        ends.partition_point(|end| *end <= done)
    }
}

fn has_outputs(cfg: &LogConfig) -> bool {
    cfg.console_enabled || cfg.file_path.is_some() || cfg.tcp_endpoint.is_some() || cfg.udp_endpoint.is_some() || cfg.http_endpoint.is_some()
}

struct Flush {
    ack: mpsc::Receiver<()>,
    senders: Vec<Arc<Sender>>,
}

impl Flush {
    fn wait(&self, timeout: Duration) -> bool {
        let until = Instant::now() + timeout;
        self.ack.recv_timeout(timeout).is_ok() && self.senders.iter().all(|sender| sender.flush(until))
    }
}

struct Dispatcher {
    senders: Vec<Arc<Sender>>,
    queue: Arc<Queue>,
    handle: Option<JoinHandle<()>>,
    waiting: Arc<AtomicUsize>,
    priority: WriterPriority,
    when_full: WhenFull,
    dropped_count: Arc<AtomicU64>,
}

impl Dispatcher {
    fn start(cfg: LogConfig) -> Self {
        let queue = Arc::new(Queue {
            state: Mutex::default(),
            filled: Condvar::new(),
            room: Condvar::new(),
            capacity: cfg.queue_capacity.max(64),
            max_bytes: cfg.queue_max_bytes,
        });
        let cfg = Arc::new(cfg);
        let dropped_count = Arc::new(AtomicU64::new(0));
        let senders: Vec<Arc<Sender>> =
            [(Target::Tcp, &cfg.tcp_endpoint), (Target::Http, &cfg.http_endpoint), (Target::Udp, &cfg.udp_endpoint)]
                .into_iter()
                .filter(|(_, endpoint)| endpoint.is_some())
                .map(|(target, _)| Sender::start(target, &cfg, &dropped_count))
                .collect();
        let senders_bg = senders.clone();
        let queue_bg = Arc::clone(&queue);
        let priority = cfg.writer_priority;
        let when_full = cfg.when_full;
        let waiting = Arc::new(AtomicUsize::new(0));
        let waiting_bg = Arc::clone(&waiting);
        let flush_interval = Duration::from_millis(cfg.flush_interval_ms.max(10));
        let handle = thread::Builder::new()
            .name("logforge-rust-dispatcher".to_string())
            .spawn(move || {
                set_current_thread_priority(cfg.writer_priority);
                if waiting_bg.load(Ordering::SeqCst) > 0 {
                    set_current_thread_priority(WriterPriority::Normal);
                }
                // One batch's lines on their way to the senders
                let mut outgoing: Vec<Arc<str>> = Vec::new();
                let send_out = |outgoing: &mut Vec<Arc<str>>| {
                    for sender in &senders_bg {
                        sender.push(outgoing);
                    }
                    outgoing.clear();
                };
                let mut file_writer: Option<BufWriter<File>> = None;
                let mut file_dirty = false;
                let mut last_flush = Instant::now();
                let mut current_file_bytes: u64 = cfg
                    .file_path
                    .as_deref()
                    .and_then(|p| fs::metadata(p).ok().map(|m| m.len()))
                    .unwrap_or(0);
                let mut last_bucket: u64 = roll_bucket(unix_epoch_secs(), cfg.roll_interval);
                let mut rotate_seq: u64 = 0;

                let write_record = |record: LogRecord,
                                    outgoing: &mut Vec<Arc<str>>,
                                    file_writer: &mut Option<BufWriter<File>>,
                                    current_file_bytes: &mut u64,
                                    last_bucket: &mut u64,
                                    rotate_seq: &mut u64| {
                    let json = serialize_record(&record);
                    let pretty = cfg.console_pretty.then(|| format_pretty_record(&record, cfg.console_colorize));
                    dispatch_line(&cfg, &json, pretty.as_deref(), file_writer, current_file_bytes, last_bucket, rotate_seq);
                    if !senders_bg.is_empty() {
                        outgoing.push(Arc::from(json));
                        if outgoing.len() >= WAKE_RECORDS {
                            send_out(outgoing);
                        }
                    }
                };

                let flush_when_due = |file_writer: &mut Option<BufWriter<File>>, file_dirty: &mut bool, last_flush: &mut Instant| {
                    if *file_dirty && last_flush.elapsed() >= flush_interval {
                        if let Some(w) = file_writer {
                            let _ = w.flush();
                        }
                        *file_dirty = false;
                        *last_flush = Instant::now();
                    }
                };

                while let Some(mut slab) = queue_bg.take(flush_interval) {
                    let mut context = 0;
                    while slab.left() > 0 {
                        while slab.contexts.get(context + 1).is_some_and(|next| next.from <= slab.first) {
                            context += 1;
                        }
                        let next = slab.next();
                        let SlabContext { globals, run_id, sinks, .. } = &slab.contexts[context];
                        let record = match next {
                            (_, Some(object), _) => *object,
                            (place, None, _) => {
                                let pending = Unpacker(&slab.memory[place]).record(globals.clone(), run_id.clone());
                                let mut record = pending.complete(&cfg);
                                redact_record(&mut record, &cfg);
                                record
                            }
                        };
                        for sink in sinks.iter().filter(|sink| sink.thread == SinkThread::Writer) {
                            if catch_unwind(AssertUnwindSafe(|| sink.call(&record))).is_err() {
                                eprintln!("LogForge: a sink failed");
                            }
                        }
                        if !has_outputs(&cfg) {
                            continue;
                        }
                        write_record(
                            record,
                            &mut outgoing,
                            &mut file_writer,
                            &mut current_file_bytes,
                            &mut last_bucket,
                            &mut rotate_seq,
                        );
                        file_dirty = true;
                        flush_when_due(&mut file_writer, &mut file_dirty, &mut last_flush);
                    }
                    send_out(&mut outgoing);
                    if !slab.flushes.is_empty() {
                        if let Some(ref mut w) = file_writer {
                            let _ = w.flush();
                        }
                        file_dirty = false;
                        last_flush = Instant::now();
                        for ack in slab.flushes.drain(..) {
                            let _ = ack.send(());
                        }
                    }
                    flush_when_due(&mut file_writer, &mut file_dirty, &mut last_flush);
                    queue_bg.lock().give_back(slab);
                }
                if let Some(ref mut w) = file_writer {
                    let _ = w.flush();
                }
                drop(file_writer);
                for sender in &senders_bg {
                    sender.shutdown();
                }
            })
            .ok();

        Self { senders, queue, handle, waiting, priority, when_full, dropped_count }
    }

    /// On the worker, which must not wait for itself.
    fn on_worker(&self) -> bool {
        self.handle.as_ref().is_some_and(|handle| handle.thread().id() == thread::current().id())
    }

    /// With `WhenFull::Wait`, whether the queue has no room. A sink that logs would wait for itself, so its record goes in regardless.
    fn must_wait(&self, bytes: usize) -> bool {
        if self.when_full != WhenFull::Wait || self.on_worker() {
            return false;
        }
        let state = self.queue.lock();
        !state.closed && self.queue.is_full(&state, bytes)
    }

    fn log<K: AsRef<str>>(&self, call: &Call<K>, state: &GlobalState) {
        let packed = call.packed_size();
        self.add(packed, packed, call.level, state, |slab| Packer { out: Some(&mut slab.memory), size: 0 }.call(call));
    }

    /// A record that a sink, a patcher or the backtrace buffer needed complete in the caller.
    fn write(&self, record: LogRecord, state: &GlobalState) {
        let (level, bytes) = (record.level, HEAD_BYTES + object_bytes(&record));
        self.add(HEAD_BYTES, bytes, level, state, |slab| slab.objects.push_back(Box::new(record)));
    }

    /// Called with the lock of the global state, after `must_wait` was false.
    fn add(&self, packed: usize, bytes: usize, level: LogLevel, global: &GlobalState, fill: impl FnOnce(&mut Slab)) {
        let mut state = self.queue.lock();
        if self.when_full == WhenFull::DropOldest {
            while state.records > 0 && self.queue.is_full(&state, bytes) {
                state.drop_oldest();
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if state.closed {
            return;
        }
        let slab = state.slab_with_room(packed);
        slab.memory.extend_from_slice(&(packed as u64).to_ne_bytes());
        slab.memory.extend_from_slice(&(bytes as u64).to_ne_bytes());
        fill(slab);
        let is_same = |last: &SlabContext| {
            Arc::ptr_eq(&last.globals, &global.global_props) && Arc::ptr_eq(&last.sinks, &global.sinks) && last.run_id == global.config.run_id
        };
        if !slab.contexts.last().is_some_and(is_same) {
            slab.contexts.push(SlabContext {
                from: slab.records,
                sinks: global.sinks.clone(),
                globals: global.global_props.clone(),
                run_id: global.config.run_id.clone(),
            });
        }
        slab.records += 1;
        slab.bytes += bytes;
        state.records += 1;
        state.bytes += bytes;
        let urgent = level >= LogLevel::Error;
        state.urgent |= urgent;
        if urgent || state.records == 1 || state.records == self.queue.wake_count() {
            self.queue.filled.notify_one();
        }
    }

    // While a call waits for the writer, a busy system must not starve it.
    fn hurry(&self) {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        set_thread_priority(self.handle.as_ref(), WriterPriority::Normal);
    }

    fn end_hurry(&self) {
        if self.waiting.fetch_sub(1, Ordering::SeqCst) == 1 {
            set_thread_priority(self.handle.as_ref(), self.priority);
        }
    }

    fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }

    /// Asks for a flush. The rest needs no `Dispatcher`, so it can wait without the lock of the global state, which a sink needs.
    fn start_flush(&self) -> Flush {
        let (ack_tx, ack) = mpsc::sync_channel(1);
        self.hurry();
        let mut state = self.queue.lock();
        state.slab_with_room(0).flushes.push(ack_tx);
        state.urgent = true;
        self.queue.filled.notify_one();
        Flush { ack, senders: self.senders.clone() }
    }

    fn shutdown(mut self) {
        set_thread_priority(self.handle.as_ref(), WriterPriority::Normal);
        self.waiting.fetch_add(1, Ordering::SeqCst); // So that a worker that starts only now keeps that priority
        self.queue.lock().closed = true;
        self.queue.filled.notify_all();
        self.queue.room.notify_all();
        for sender in &self.senders {
            sender.end_soon(); // The writer may be waiting for one that is full
        }
        if self.on_worker() {
            return; // A sink ends the logging. The worker goes on until the queue is empty, and sends that.
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        for sender in &self.senders {
            sender.shutdown();
        }
    }
}

fn roll_bucket(unix_secs: u64, interval: RollInterval) -> u64 {
    match interval {
        RollInterval::Hourly => unix_secs / 3600,
        RollInterval::Daily => unix_secs / 86400,
        RollInterval::None => 0,
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct GzBitWriter {
    out: Vec<u8>,
    buf: u64,
    bits: u32,
}

impl GzBitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self { out: Vec::with_capacity(cap), buf: 0, bits: 0 }
    }
    #[inline]
    fn write_bits_lsb(&mut self, val: u32, count: u32) {
        self.buf |= (val as u64) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }
    #[inline]
    fn write_bits_msb(&mut self, val: u32, count: u32) {
        let mut rev = 0u32;
        let mut v = val;
        for _ in 0..count {
            rev = (rev << 1) | (v & 1);
            v >>= 1;
        }
        self.write_bits_lsb(rev, count);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
        }
        self.out
    }
}

pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    const LENGTH_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LENGTH_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    #[inline]
    fn write_litlen(bw: &mut GzBitWriter, sym: u16) {
        if sym <= 143 {
            bw.write_bits_msb(0x30 + sym as u32, 8);
        } else if sym <= 255 {
            bw.write_bits_msb(0x190 + (sym as u32 - 144), 9);
        } else if sym <= 279 {
            bw.write_bits_msb(sym as u32 - 256, 7);
        } else {
            bw.write_bits_msb(0xC0 + (sym as u32 - 280), 8);
        }
    }
    #[inline]
    fn hash3(b: &[u8], i: usize) -> usize {
        let v = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | (b[i + 2] as usize);
        ((v.wrapping_mul(2654435761)) >> 19) & 0x1FFF
    }

    let mut bw = GzBitWriter::with_capacity(data.len() / 2 + 16);
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);
    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    let mut head = vec![usize::MAX; 8192];
    let mut prev = vec![usize::MAX; WIN_SIZE];
    let n = data.len();
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= n {
            let h = hash3(data, i);
            let mut cand = head[h];
            let mut steps = 0usize;
            let max_len = (n - i).min(258);
            while cand != usize::MAX && i > cand && (i - cand) <= WIN_SIZE && steps < 16 {
                let mut m = 0usize;
                while m < max_len && data[cand + m] == data[i + m] {
                    m += 1;
                }
                if m >= 3 && m > best_len {
                    best_len = m;
                    best_dist = i - cand;
                    if best_len >= 64 { break; }
                }
                let next_c = prev[cand & WIN_MASK];
                if next_c >= cand { break; }
                cand = next_c;
                steps += 1;
            }
            prev[i & WIN_MASK] = head[h];
            head[h] = i;
        }
        if best_len >= 3 {
            let l_idx = LENGTH_BASE.iter().rposition(|&b| best_len >= b as usize).unwrap_or(0);
            write_litlen(&mut bw, (257 + l_idx) as u16);
            if LENGTH_EXTRA[l_idx] > 0 {
                bw.write_bits_lsb((best_len - LENGTH_BASE[l_idx] as usize) as u32, LENGTH_EXTRA[l_idx] as u32);
            }
            let d_idx = DIST_BASE.iter().rposition(|&b| best_dist >= b as usize).unwrap_or(0);
            bw.write_bits_msb(d_idx as u32, 5);
            if DIST_EXTRA[d_idx] > 0 {
                bw.write_bits_lsb((best_dist - DIST_BASE[d_idx] as usize) as u32, DIST_EXTRA[d_idx] as u32);
            }
            let end = (i + best_len).min(n);
            for k in (i + 1)..end {
                if k + 3 <= n {
                    let h = hash3(data, k);
                    prev[k & WIN_MASK] = head[h];
                    head[h] = k;
                }
            }
            i += best_len;
        } else {
            write_litlen(&mut bw, data[i] as u16);
            i += 1;
        }
    }
    write_litlen(&mut bw, 256);
    let deflated = bw.finish();
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// The same data as a ZIP archive with one file.
fn zip_compress(name: &str, data: &[u8]) -> Vec<u8> {
    let gz = gzip_compress(data); // 10 bytes of header, the compressed data, 4 bytes checksum, 4 bytes size
    let packed = &gz[10..gz.len() - 8];
    let mut details = Vec::new();
    // Needs version 2.0, the name is UTF-8, deflate, midnight on January 1, 1980: the file's own time isn't kept
    for n in [20u16, 0x0800, 8, 0, 0x21] {
        details.extend_from_slice(&n.to_le_bytes());
    }
    for n in [crc32(data), packed.len() as u32, data.len() as u32] {
        details.extend_from_slice(&n.to_le_bytes());
    }
    details.extend_from_slice(&(name.len() as u16).to_le_bytes());
    details.extend_from_slice(&[0; 2]);

    let mut out = b"PK\x03\x04".to_vec();
    out.extend_from_slice(&details);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(packed);
    let directory = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02\x14\x00");
    out.extend_from_slice(&details);
    out.extend_from_slice(&[0; 14]); // No comment, first disk, no attributes, starts at 0
    out.extend_from_slice(name.as_bytes());
    let directory_size = out.len() as u32 - directory;
    out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    out.extend_from_slice(&directory_size.to_le_bytes());
    out.extend_from_slice(&directory.to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    out
}

fn enqueue_spool(cfg: &LogConfig, kind: &str, line: &str) {
    let Some(ref dir) = cfg.spool_dir else { return };
    if fs::create_dir_all(dir).is_err() { return; }
    let sp = Path::new(dir).join(format!("logforge-spool-{kind}.ndjson"));
    let payload = format!("{line}\n");
    let max_b = if cfg.max_spool_bytes > 0 { cfg.max_spool_bytes } else { 16 * 1024 * 1024 };
    let existing = fs::metadata(&sp).map(|m| m.len()).unwrap_or(0);
    if existing + payload.len() as u64 > max_b {
        return;
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&sp) {
        let _ = f.write_all(payload.as_bytes());
    }
}

/// Sends what was kept while the connection was gone.
fn drain_spool(cfg: &LogConfig, kind: &str, mut send: impl FnMut(&str) -> bool) {
    let Some(ref dir) = cfg.spool_dir else { return };
    let sp = Path::new(dir).join(format!("logforge-spool-{kind}.ndjson"));
    let Ok(raw) = fs::read_to_string(&sp) else { return };
    let _ = fs::remove_file(&sp);
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty()).peekable();
    while lines.next_if(|line| send(line)).is_some() {}
    for line in lines {
        enqueue_spool(cfg, kind, line);
    }
}

/// Connects to a viewer, and leaves it alone for a while after a failed attempt that took long. Windows needs two seconds to
/// report a refused connection, and one attempt per record would hold up the file and the shutdown.
#[derive(Default)]
struct Connector {
    paused_until: Option<Instant>,
}

impl Connector {
    fn connect(&mut self, endpoint: &str) -> Option<TcpStream> {
        let started = Instant::now();
        if self.paused_until.is_some_and(|until| started < until) {
            return None;
        }
        let stream = endpoint
            .to_socket_addrs()
            .ok()
            .and_then(|mut all| all.find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).ok()));
        if stream.is_none() {
            self.attempt_failed(started);
        }
        stream
    }

    fn attempt_failed(&mut self, started: Instant) {
        if started.elapsed() >= Duration::from_millis(100) {
            self.paused_until = Some(Instant::now() + Duration::from_secs(5));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_line(
    cfg: &LogConfig,
    line: &str,
    pretty: Option<&str>,
    file_writer: &mut Option<BufWriter<File>>,
    current_file_bytes: &mut u64,
    last_bucket: &mut u64,
    rotate_seq: &mut u64,
) {
    if cfg.console_enabled {
        if let Some(p) = pretty {
            println!("{p}");
        } else {
            println!("{line}");
        }
    }

    if let Some(ref path) = cfg.file_path {
        let (eff_max_file, eff_retention, eff_max_total) = if cfg.circular_max_bytes > 0 {
            let segs = cfg.circular_segments.max(2);
            ((cfg.circular_max_bytes / segs as u64).max(256), segs - 1, cfg.circular_max_bytes)
        } else {
            (cfg.max_file_bytes.max(256), cfg.file_retention, cfg.max_total_bytes)
        };
        let now_secs = unix_epoch_secs();
        let bucket = roll_bucket(now_secs, cfg.roll_interval);
        let time_roll = cfg.roll_interval != RollInterval::None && bucket != *last_bucket && *current_file_bytes > 0;
        let size_roll = *current_file_bytes >= eff_max_file && *current_file_bytes > 0;
        if time_roll || size_roll {
            if let Some(mut w) = file_writer.take() {
                let _ = w.flush();
            }
            *last_bucket = bucket;
            *rotate_seq += 1;
            let rotated = format!("{path}.{now_secs}.{:04}.bak", *rotate_seq);
            let _ = fs::rename(path, &rotated);
            if cfg.compress_rotated_files {
                if let Ok(raw) = fs::read(&rotated) {
                    let (packed, packed_path) = if cfg.file_compression.eq_ignore_ascii_case("zip") {
                        let name = Path::new(&rotated).file_name().unwrap_or_default().to_string_lossy();
                        (zip_compress(&name, &raw), format!("{rotated}.zip"))
                    } else {
                        (gzip_compress(&raw), format!("{rotated}.gz"))
                    };
                    if fs::write(&packed_path, packed).is_ok() {
                        let _ = fs::remove_file(&rotated);
                    }
                }
            }
            *current_file_bytes = 0;
            prune_rotated_files(path, eff_retention, cfg.max_age_days, eff_max_total, 0);
        }
        if file_writer.is_none() {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(path) {
                *current_file_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                let buf_bytes = cfg.file_buffer_bytes.clamp(4096, 4 * 1024 * 1024);
                *file_writer = Some(BufWriter::with_capacity(buf_bytes, f));
            }
        }
        if let Some(ref mut w) = file_writer {
            if writeln!(w, "{line}").is_ok() {
                *current_file_bytes += (line.len() + 1) as u64;
            }
        }
    }
}

fn send_http_post(connector: &mut Connector, url: &str, body_line: &str) -> Result<(), ()> {
    let stripped = url.strip_prefix("http://").ok_or(())?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/api/ingest"),
    };
    let started = Instant::now();
    let mut stream = connector.connect(host_port).ok_or(())?;
    let body = format!("{body_line}\n");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let status = http_status(&mut stream, req.as_bytes());
    if status.is_none() {
        connector.attempt_failed(started);
    }
    status.filter(|code| (200..300).contains(code)).map(|_| ()).ok_or(())
}

/// Sends a request and gives the status of the answer, for which it waits up to 5 seconds.
fn http_status(stream: &mut TcpStream, request: &[u8]) -> Option<u16> {
    let limit = Some(Duration::from_secs(5));
    stream.set_read_timeout(limit).ok()?;
    stream.set_write_timeout(limit).ok()?;
    stream.write_all(request).ok()?;
    let mut answer = Vec::new();
    let mut part = [0u8; 256];
    while !answer.contains(&b'\n') && answer.len() < 4096 {
        match stream.read(&mut part).ok()? {
            0 => break,
            n => answer.extend_from_slice(&part[..n]),
        }
    }
    let line = String::from_utf8_lossy(&answer);
    line.strip_prefix("HTTP/")?.split_whitespace().nth(1)?.parse().ok()
}

fn prune_rotated_files(base_path: &str, retention: usize, max_age_days: u32, max_total_bytes: u64, active_bytes: u64) {
    let p = Path::new(base_path);
    let parent = p.parent().filter(|x| !x.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let base_name = match p.file_name().and_then(|s| s.to_str()) {
        Some(n) => format!("{n}."),
        None => return,
    };
    if let Ok(entries) = fs::read_dir(parent) {
        let mut rotated: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|fp| {
                fp.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.starts_with(&base_name) && s.contains(".bak"))
                    .unwrap_or(false)
            })
            .collect();
        rotated.sort();
        if max_age_days > 0 {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(max_age_days as u64 * 86400))
                .unwrap_or(UNIX_EPOCH);
            rotated.retain(|fp| {
                let expired = fs::metadata(fp)
                    .and_then(|m| m.modified())
                    .map(|mt| mt < cutoff)
                    .unwrap_or(false);
                if expired {
                    let _ = fs::remove_file(fp);
                    false
                } else {
                    true
                }
            });
        }
        if retention > 0 {
            while rotated.len() > retention {
                let old = rotated.remove(0);
                let _ = fs::remove_file(old);
            }
        }
        if max_total_bytes > 0 {
            let mut total: u64 = active_bytes + rotated
                .iter()
                .filter_map(|fp| fs::metadata(fp).ok().map(|m| m.len()))
                .sum::<u64>();
            while !rotated.is_empty() && total > max_total_bytes {
                let old = rotated.remove(0);
                let sz = fs::metadata(&old).map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(old);
                total = total.saturating_sub(sz);
            }
        }
    }
}

struct GlobalState {
    config: LogConfig,
    global_props: Arc<BTreeMap<String, LogValue>>,
    sinks: Arc<Vec<SinkEntry>>,
    next_sink_id: u64,
    patchers: Vec<PatcherFn>,
    disabled_prefixes: HashSet<String>,
    env_default: Option<LogLevel>,
    env_rules: BTreeMap<String, LogLevel>,
    bt_capacity: usize,
    bt_max_level: LogLevel,
    bt_auto_dump: bool,
    bt_buffer: VecDeque<LogRecord>,
    sample_buckets: BTreeMap<(u8, String, String), (u64, u64)>,
    dispatcher: Option<Dispatcher>,
}

impl GlobalState {
    fn new() -> Self {
        Self {
            config: LogConfig::default(),
            global_props: Arc::new(BTreeMap::new()),
            sinks: Arc::default(),
            next_sink_id: 1,
            patchers: Vec::new(),
            disabled_prefixes: HashSet::new(),
            env_default: None,
            env_rules: BTreeMap::new(),
            bt_capacity: 0,
            bt_max_level: LogLevel::Debug,
            bt_auto_dump: true,
            bt_buffer: VecDeque::new(),
            sample_buckets: BTreeMap::new(),
            dispatcher: None,
        }
    }
}

/// Rust's standard library can't run code at the end of a program, but the C library that it stands on can.
fn shut_down_at_exit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    unsafe extern "C" {
        fn atexit(callback: extern "C" fn()) -> i32;
    }
    extern "C" fn shut_down() {
        // A sink that ends the program holds no lock, but another thread may: don't wait for it forever.
        for _ in 0..100 {
            if let Ok(mut guard) = state().try_lock() {
                let old = guard.dispatcher.take();
                drop(guard);
                if let Some(old) = old {
                    let _ = catch_unwind(AssertUnwindSafe(|| old.shutdown()));
                }
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    ONCE.call_once(|| {
        // SAFETY: the function is a plain one, lives as long as the program, and lets no panic out.
        unsafe { atexit(shut_down) };
    });
}

fn state() -> &'static Mutex<GlobalState> {
    static STATE: OnceLock<Mutex<GlobalState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(GlobalState::new()))
}

/// The number in this thread's `ThreadId`.
fn current_thread_number() -> u64 {
    thread_local! {
        static NUMBER: u64 = thread_number(&format!("{:?}", thread::current().id())).unwrap_or(0);
    }
    NUMBER.try_with(|n| *n).unwrap_or(0)
}

fn thread_number(id: &str) -> Option<u64> {
    id.trim_start_matches("ThreadId(").trim_end_matches(')').parse().ok()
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

fn parse_level_str(s: &str, fallback: LogLevel) -> LogLevel {
    match s.trim().to_ascii_lowercase().as_str() {
        "trc" | "trace" => LogLevel::Trace,
        "dbg" | "debug" => LogLevel::Debug,
        "inf" | "info" | "success" => LogLevel::Info,
        "wrn" | "warn" | "warning" => LogLevel::Warn,
        "err" | "error" => LogLevel::Error,
        "ftl" | "fatal" | "crit" | "critical" => LogLevel::Fatal,
        "off" | "none" => LogLevel::Off,
        _ => fallback,
    }
}

fn apply_filter_spec(guard: &mut GlobalState, spec: Option<&str>) {
    guard.env_default = None;
    guard.env_rules.clear();
    let env_val = std::env::var("LOGFORGE_FILTER").ok();
    let raw = spec.or(env_val.as_deref()).unwrap_or("");
    if raw.trim().is_empty() {
        return;
    }
    for part in raw.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            guard.env_rules.insert(k.trim().to_ascii_lowercase(), parse_level_str(v, LogLevel::Info));
        } else {
            guard.env_default = Some(parse_level_str(tok, LogLevel::Info));
        }
    }
}

/// Whether a name is that module or below it. `net*` takes every name that starts like that, `*net*` every name with it.
fn is_in_module(lower_name: &str, module: &str) -> bool {
    if let Some(start) = module.strip_suffix('*') {
        return match start.strip_prefix('*') {
            Some(part) => lower_name.contains(part),
            None => lower_name.starts_with(start),
        };
    }
    lower_name.strip_prefix(module).is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', ':', '/']))
}

fn resolve_logger_min_level(guard: &GlobalState, logger_name: &str) -> LogLevel {
    let lower = logger_name.to_ascii_lowercase();
    if guard.disabled_prefixes.iter().any(|module| module.is_empty() || is_in_module(&lower, module)) {
        return LogLevel::Off;
    }
    let mut best_len = 0usize;
    let mut best: Option<LogLevel> = None;
    for (k, &lvl) in &guard.env_rules {
        if is_in_module(&lower, k) && k.len() > best_len {
            best_len = k.len();
            best = Some(lvl);
        }
    }
    best.or(guard.env_default).unwrap_or(guard.config.minimum_level)
}

fn recompute_effective_min_level(guard: &GlobalState) {
    let eff = if !guard.config.enabled || (guard.sinks.is_empty() && !(guard.dispatcher.is_some() && has_outputs(&guard.config)) && guard.bt_capacity == 0) {
        LogLevel::Off as u8
    } else if guard.bt_capacity > 0 {
        LogLevel::Trace as u8
    } else {
        let mut min_v = guard.config.minimum_level as u8;
        if let Some(d) = guard.env_default {
            min_v = min_v.min(d as u8);
        }
        for &v in guard.env_rules.values() {
            min_v = min_v.min(v as u8);
        }
        min_v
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
            Log::emit_internal(LogLevel::Trace, message, None, None, None, None, Vec::new(), self.merge(fields, false));
        }
    }

    pub fn debug(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Debug) {
            Log::emit_internal(LogLevel::Debug, message, None, None, None, None, Vec::new(), self.merge(fields, false));
        }
    }

    pub fn info(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Info) {
            Log::emit_internal(LogLevel::Info, message, None, None, None, None, Vec::new(), self.merge(fields, false));
        }
    }

    pub fn success(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Info) {
            Log::emit_internal(LogLevel::Info, message, None, None, None, None, Vec::new(), self.merge(fields, true));
        }
    }

    pub fn warn(&self, message: &str, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Warn) {
            Log::emit_internal(LogLevel::Warn, message, None, None, None, None, Vec::new(), self.merge(fields, false));
        }
    }

    pub fn error(&self, message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Error) {
            Log::emit_internal(LogLevel::Error, message, exception.map(str::to_string), None, None, None, Vec::new(), self.merge(fields, false));
        }
    }

    pub fn fatal(&self, message: &str, exception: Option<&str>, fields: Vec<(&str, LogValue)>) {
        if Log::is_enabled(LogLevel::Fatal) {
            Log::emit_internal(LogLevel::Fatal, message, exception.map(str::to_string), None, None, None, Vec::new(), self.merge(fields, false));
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
        Log::emit_internal(LogLevel::Info, &msg, None, None, None, None, Vec::new(), all);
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

    pub fn dropped_count() -> u64 {
        state()
            .lock()
            .unwrap()
            .dispatcher
            .as_ref()
            .map(|d| d.dropped_count())
            .unwrap_or(0)
    }

    pub fn configure(cfg: LogConfig) {
        let mut guard = state().lock().unwrap();
        if let Some(old) = guard.dispatcher.take() {
            drop(guard);
            old.shutdown();
            guard = state().lock().unwrap();
        }
        guard.dispatcher = Self::start_dispatcher(&cfg, &guard.sinks);
        let spec = cfg.filter_spec.clone();
        guard.config = cfg;
        apply_filter_spec(&mut guard, spec.as_deref());
        recompute_effective_min_level(&guard);
    }

    fn needs_dispatcher(cfg: &LogConfig, sinks: &[SinkEntry]) -> bool {
        cfg.enabled && (has_outputs(cfg) || sinks.iter().any(|sink| sink.thread == SinkThread::Writer))
    }

    fn start_dispatcher(cfg: &LogConfig, sinks: &[SinkEntry]) -> Option<Dispatcher> {
        let needs_one = Self::needs_dispatcher(cfg, sinks);
        if needs_one && cfg.flush_on_exit {
            shut_down_at_exit();
        }
        needs_one.then(|| Dispatcher::start(cfg.clone()))
    }

    pub fn set_enabled(enabled: bool) {
        let mut guard = state().lock().unwrap();
        guard.config.enabled = enabled;
        let old = if enabled { None } else { guard.dispatcher.take() };
        if enabled && guard.dispatcher.is_none() {
            guard.dispatcher = Self::start_dispatcher(&guard.config, &guard.sinks);
        }
        recompute_effective_min_level(&guard);
        drop(guard);
        if let Some(old) = old {
            old.shutdown();
        }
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
        Self::add_sink_filtered(LogLevel::Trace, None, sink);
    }

    pub fn add_sink_filtered<F>(
        min_level: LogLevel,
        filter: Option<SinkFilterFn>,
        sink: F,
    ) -> u64
    where
        F: Fn(&LogRecord) + Send + Sync + 'static,
    {
        Self::add_sink_on(SinkThread::Writer, min_level, filter, sink)
    }

    /// As `add_sink_filtered`, on the thread of your choice.
    pub fn add_sink_on<F>(thread: SinkThread, min_level: LogLevel, filter: Option<SinkFilterFn>, sink: F) -> u64
    where
        F: Fn(&LogRecord) + Send + Sync + 'static,
    {
        let mut guard = state().lock().unwrap();
        let id = guard.next_sink_id;
        guard.next_sink_id += 1;
        let entry = SinkEntry { id, min_level, filter, callback: Arc::new(sink), thread, removed: Arc::default() };
        Arc::make_mut(&mut guard.sinks).push(entry);
        if guard.dispatcher.is_none() {
            guard.dispatcher = Self::start_dispatcher(&guard.config, &guard.sinks);
        }
        recompute_effective_min_level(&guard);
        id
    }

    /// First gives the sink what was logged for it before, for up to 5 s. No call begins once this returns.
    /// Don't hold a lock that the sink takes.
    pub fn remove_sink(sink_id: u64) -> bool {
        Self::remove_sinks_if(|sink| sink.id == sink_id)
    }

    fn remove_sinks_if(matches: impl Fn(&SinkEntry) -> bool) -> bool {
        let removed: Vec<SinkEntry> = {
            let mut guard = state().lock().unwrap();
            let (removed, kept) = guard.sinks.iter().cloned().partition(|sink| matches(sink));
            guard.sinks = Arc::new(kept);
            recompute_effective_min_level(&guard);
            removed
        };
        if !removed.is_empty() {
            Self::flush(Duration::from_secs(5));
        }
        for sink in &removed {
            sink.removed.store(true, Ordering::SeqCst);
        }
        !removed.is_empty()
    }

    pub fn clear_sinks() {
        Self::remove_sinks_if(|_| true);
        let mut guard = state().lock().unwrap();
        guard.patchers.clear();
        guard.disabled_prefixes.clear();
        guard.env_default = None;
        guard.env_rules.clear();
        guard.bt_capacity = 0;
        guard.bt_buffer.clear();
        guard.sample_buckets.clear();
        recompute_effective_min_level(&guard);
    }

    pub fn add_patcher<F>(patcher: F)
    where
        F: Fn(&mut LogRecord) + Send + Sync + 'static,
    {
        let mut guard = state().lock().unwrap();
        guard.patchers.push(Arc::new(patcher));
    }

    pub fn clear_patchers() {
        state().lock().unwrap().patchers.clear();
    }

    pub fn disable(prefix: &str) {
        let mut guard = state().lock().unwrap();
        guard.disabled_prefixes.insert(prefix.trim().to_ascii_lowercase());
    }

    pub fn enable(prefix: &str) {
        let p = prefix.trim().to_ascii_lowercase();
        let mut guard = state().lock().unwrap();
        guard.disabled_prefixes.remove(&p);
        guard.env_rules.remove(&p);
    }

    pub fn set_filter_spec(spec: Option<&str>) {
        let mut guard = state().lock().unwrap();
        guard.config.filter_spec = spec.map(|s| s.to_string());
        apply_filter_spec(&mut guard, spec);
        recompute_effective_min_level(&guard);
    }

    pub fn enable_backtrace(capacity: usize, max_level: LogLevel, auto_dump_on_error: bool) {
        let mut guard = state().lock().unwrap();
        guard.bt_capacity = capacity.max(1);
        guard.bt_max_level = max_level;
        guard.bt_auto_dump = auto_dump_on_error;
        guard.bt_buffer.clear();
        recompute_effective_min_level(&guard);
    }

    pub fn disable_backtrace() {
        let mut guard = state().lock().unwrap();
        guard.bt_capacity = 0;
        guard.bt_buffer.clear();
        recompute_effective_min_level(&guard);
    }

    pub fn dump_backtrace() -> usize {
        let (items, sinks, has_disp) = {
            let mut guard = state().lock().unwrap();
            let v: Vec<LogRecord> = guard.bt_buffer.drain(..).collect();
            (v, guard.sinks.clone(), guard.dispatcher.is_some())
        };
        let n = items.len();
        for mut rec in items {
            rec.properties.insert("Backtrace".to_string(), LogValue::Bool(true));
            Self::deliver_record(rec, &sinks, has_disp);
        }
        n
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
        let mut owned: Vec<(String, LogValue)> = fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        owned.push(("LogSubLevel".to_string(), LogValue::Text("Success".to_string())));
        Self::emit_internal(LogLevel::Info, message, None, None, None, None, Vec::new(), owned);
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
                        Some(format!("{e:?}")),
                        None,
                        None,
                        None,
                        Vec::new(),
                        Vec::<(String, LogValue)>::new(),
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
                        Some(desc),
                        None,
                        None,
                        None,
                        Vec::new(),
                        Vec::<(String, LogValue)>::new(),
                    );
                }
                None
            }
        }
    }

    pub fn install_panic_hook() {
        #[cfg(not(feature = "disable_all"))]
        {
            static INSTALLED: OnceLock<()> = OnceLock::new();
            static IN_PANIC_HOOK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            INSTALLED.get_or_init(|| {
                let prev = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    if IN_PANIC_HOOK.swap(true, Ordering::SeqCst) {
                        prev(info);
                        return;
                    }
                    // Skip logging if the global state mutex is currently held or poisoned
                    // on this thread to prevent re-entrant deadlock during a panic.
                    if state().try_lock().is_ok() {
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
                                Some(format!("panic at {loc}: {msg}")),
                                None,
                                None,
                                None,
                                Vec::new(),
                                vec![("PanicLocation".to_string(), LogValue::Text(loc))],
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
        let mut guard = state().lock().unwrap();
        Arc::make_mut(&mut guard.global_props).insert(key.into(), value.into());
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

    pub fn log_template(level: LogLevel, template: &str, fields: Vec<(&str, LogValue)>) {
        if !Self::is_enabled(level) {
            return;
        }
        Self::emit_message(level, template, true, None, None, None, None, Vec::new(), fields);
    }

    pub fn apply_remote_level_spec(spec: Option<&str>) {
        Self::set_filter_spec(spec);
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

    /// False if it takes longer, and in a sink, which can't wait for its own record.
    pub fn flush(timeout: Duration) -> bool {
        let (flush, queue) = {
            let guard = state().lock().unwrap();
            let Some(ref d) = guard.dispatcher else { return true };
            if d.on_worker() {
                return false;
            }
            (d.start_flush(), d.queue.clone())
        };
        let done = flush.wait(timeout);
        if let Some(d) = state().lock().unwrap().dispatcher.as_ref().filter(|d| Arc::ptr_eq(&d.queue, &queue)) {
            d.end_hurry();
        }
        done
    }

    /// Waits until the queue has room for a record, if that is asked for, without the lock in the meantime.
    fn with_room(mut guard: MutexGuard<'static, GlobalState>, bytes: usize) -> MutexGuard<'static, GlobalState> {
        while let Some(d) = guard.dispatcher.as_ref().filter(|d| d.must_wait(bytes)) {
            d.hurry();
            let queue = d.queue.clone();
            drop(guard);
            queue.wait_for_room(bytes);
            guard = state().lock().unwrap();
            if let Some(d) = guard.dispatcher.as_ref().filter(|d| Arc::ptr_eq(&d.queue, &queue)) {
                d.end_hurry();
            }
        }
        guard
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
        Self::emit_internal(level, message, exception, None, None, None, Vec::new(), fields);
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
            exception.map(|s| s.to_string()),
            logger.map(|s| s.to_string()),
            None,
            None,
            Vec::new(),
            fields,
        );
    }

    fn deliver_record(record: LogRecord, sinks: &[SinkEntry], has_dispatcher: bool) {
        for sink in sinks.iter().filter(|sink| sink.thread == SinkThread::Caller || !has_dispatcher) {
            sink.call(&record);
        }
        if has_dispatcher {
            let guard = Self::with_room(state().lock().unwrap(), HEAD_BYTES + object_bytes(&record));
            if let Some(ref d) = guard.dispatcher {
                d.write(record, &guard);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_internal<K: AsRef<str> + Into<String>>(
        level: LogLevel,
        message: &str,
        exception: Option<String>,
        logger: Option<String>,
        stage: Option<String>,
        elapsed_ms: Option<f64>,
        artifacts: Vec<LogArtifact>,
        fields: Vec<(K, LogValue)>,
    ) {
        Self::emit_message(level, message, false, exception, logger, stage, elapsed_ms, artifacts, fields);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_message<K: AsRef<str> + Into<String>>(
        level: LogLevel,
        message: &str,
        is_template: bool,
        exception: Option<String>,
        logger: Option<String>,
        stage: Option<String>,
        elapsed_ms: Option<f64>,
        artifacts: Vec<LogArtifact>,
        fields: Vec<(K, LogValue)>,
    ) {
        if !Self::is_enabled(level) {
            return;
        }
        let now = SystemTime::now();
        let (cfg, run_id, globals, sinks, patchers, has_dispatcher, should_buffer) = {
            let mut guard = state().lock().unwrap();
            if !guard.config.enabled {
                return;
            }
            if guard.sinks.is_empty() && guard.dispatcher.is_none() && guard.bt_capacity == 0 {
                return;
            }
            let min_lvl = resolve_logger_min_level(&guard, logger.as_deref().unwrap_or(&guard.config.application));
            let should_emit = level >= min_lvl && (!guard.sinks.is_empty() || guard.dispatcher.is_some());
            let should_buf = !should_emit && guard.bt_capacity > 0 && level <= guard.bt_max_level;
            if !should_emit && !should_buf {
                return;
            }

            if should_emit && guard.config.sampling_initial > 0 && level != LogLevel::Fatal {
                let sec = unix_epoch_secs();
                let key = (level as u8, logger.clone().unwrap_or_default(), message.to_string());
                let entry = guard.sample_buckets.entry(key).or_insert((sec, 0));
                if entry.0 != sec {
                    *entry = (sec, 1);
                } else {
                    entry.1 += 1;
                }
                let cnt = entry.1;
                let init = guard.config.sampling_initial;
                let thereafter = guard.config.sampling_thereafter;
                if guard.sample_buckets.len() > 4096 {
                    guard.sample_buckets.clear();
                }
                if cnt > init && (thereafter == 0 || (cnt - init) % thereafter != 0) {
                    return;
                }
            }

            // Usually the worker does everything it can. What has to see the finished record in this thread
            // (its sinks, patchers, the backtrace buffer) completes it here.
            let has_dispatcher = guard.dispatcher.is_some();
            let in_caller = guard.sinks.iter().any(|sink| level >= sink.min_level && (sink.thread == SinkThread::Caller || !has_dispatcher)) || !guard.patchers.is_empty() || guard.bt_capacity > 0;
            if !in_caller {
                SCOPE_STACK.with(|scopes| {
                    let call = Call {
                        logged_at: now,
                        level,
                        logger: logger.as_deref(),
                        message,
                        is_template,
                        exception: exception.as_deref(),
                        stage: stage.as_deref(),
                        elapsed_ms,
                        artifacts: &artifacts,
                        scopes: &scopes.borrow(),
                        fields: &fields,
                        thread_id: current_thread_number(),
                    };
                    let must_wait = guard.dispatcher.as_ref().is_some_and(|d| d.when_full == WhenFull::Wait);
                    let guard = if must_wait { Self::with_room(guard, call.packed_size()) } else { guard };
                    if let Some(ref d) = guard.dispatcher {
                        d.log(&call, &guard);
                    }
                });
                return;
            }
            (
                guard.config.clone(),
                guard.config.run_id.clone(),
                guard.global_props.clone(),
                guard.sinks.clone(),
                guard.patchers.clone(),
                guard.dispatcher.is_some(),
                should_buf,
            )
        };

        // Outer scopes first, then inner ones, then the fields of the call: the last value of a key counts.
        let mut all: Vec<(String, LogValue)> = SCOPE_STACK.with(|s| s.borrow().iter().flatten().cloned().collect());
        let template = is_template.then_some(all.len());
        all.extend(fields.into_iter().map(|(k, v)| (k.into(), v)));
        let pending = PendingRecord {
            logged_at: now,
            level,
            logger,
            message: message.to_string(),
            template,
            exception,
            run_id,
            stage,
            elapsed_ms,
            artifacts,
            globals,
            fields: all,
            thread_id: current_thread_number(),
        };

        let mut record = pending.complete(&cfg);

        for p in patchers {
            p(&mut record);
        }
        redact_record(&mut record, &cfg);

        if should_buffer {
            let mut guard = state().lock().unwrap();
            if guard.bt_capacity > 0 {
                while guard.bt_buffer.len() >= guard.bt_capacity {
                    guard.bt_buffer.pop_front();
                }
                guard.bt_buffer.push_back(record);
            }
            return;
        }

        let bt_dump = if level >= LogLevel::Error {
            let mut guard = state().lock().unwrap();
            if guard.bt_capacity > 0 && guard.bt_auto_dump && !guard.bt_buffer.is_empty() {
                Some(guard.bt_buffer.drain(..).collect::<Vec<_>>())
            } else {
                None
            }
        } else {
            None
        };

        Self::deliver_record(record, &sinks, has_dispatcher);
        if let Some(dumped) = bt_dump {
            for mut bt in dumped {
                bt.properties.insert("Backtrace".to_string(), LogValue::Bool(true));
                Self::deliver_record(bt, &sinks, has_dispatcher);
            }
        }
    }
}

fn redact_record(record: &mut LogRecord, cfg: &LogConfig) {
    if !cfg.redact_enabled || cfg.redact_keys.is_empty() {
        return;
    }
    for (k, v) in record.properties.iter_mut() {
        redact_field(k, v, cfg);
    }
}

fn redact_field(name: &str, value: &mut LogValue, cfg: &LogConfig) {
    if !cfg.redact_keys.iter().any(|rk| rk.eq_ignore_ascii_case(name)) {
        return redact_inside(value, cfg);
    }
    let raw = match value {
        LogValue::Text(s) => s.clone(),
        LogValue::Int(i) => i.to_string(),
        LogValue::Float(f) => number_text(*f),
        LogValue::Bool(b) => b.to_string(),
        LogValue::Null => String::new(),
        LogValue::Quantity { si_value, .. } => si_value.to_string(),
        LogValue::List(_) | LogValue::Map(_) => json_text(value),
    };
    *value = LogValue::Text(format_redacted_value(&raw, cfg.redact_mode, &cfg.redact_hmac_key));
}

/// Hides the secrets inside a list or map.
fn redact_inside(value: &mut LogValue, cfg: &LogConfig) {
    match value {
        LogValue::List(items) => items.iter_mut().for_each(|item| redact_inside(item, cfg)),
        LogValue::Map(items) => items.iter_mut().for_each(|(name, item)| redact_field(name, item, cfg)),
        _ => {}
    }
}

fn format_pretty_record(r: &LogRecord, colorize: bool) -> String {
    let ts = r.timestamp_utc.get(11..23).unwrap_or(&r.timestamp_utc);
    let is_success = matches!(r.properties.get("LogSubLevel"), Some(LogValue::Text(s)) if s == "Success");
    let label = if is_success { "SUCCESS" } else { r.level.as_str() };
    if colorize {
        let code = if is_success {
            "\x1b[92;1m"
        } else {
            match r.level {
                LogLevel::Trace => "\x1b[90m",
                LogLevel::Debug => "\x1b[36m",
                LogLevel::Info => "\x1b[32m",
                LogLevel::Warn => "\x1b[33m",
                LogLevel::Error => "\x1b[31m",
                LogLevel::Fatal => "\x1b[35;1m",
                LogLevel::Off => "",
            }
        };
        format!("{code}{ts} | {label:<7}\x1b[0m | {} - {}", r.logger, r.message)
    } else {
        format!("{ts} | {label:<7} | {} - {}", r.logger, r.message)
    }
}

fn json_text(value: &LogValue) -> String {
    let mut out = String::new();
    push_json_value(&mut out, value);
    out
}

fn push_json_value(out: &mut String, v: &LogValue) {
    match v {
        LogValue::Null => out.push_str("null"),
        LogValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        LogValue::Int(i) => out.push_str(&i.to_string()),
        LogValue::Float(f) => {
            if f.is_finite() {
                out.push_str(&number_text(*f));
            } else {
                out.push_str("null");
            }
        }
        LogValue::Text(s) => push_json_str(out, s),
        LogValue::Quantity {
            kind,
            si_value,
            display_unit,
            standard_uncertainty,
        } => {
            out.push_str("{\"version\":1,");
            push_kv_str(out, "kind", kind, false);
            if si_value.is_finite() {
                out.push_str(&format!(",\"siValue\":{}", number_text(*si_value)));
            } else {
                out.push_str(",\"siValue\":null");
            }
            if let Some(ref du) = display_unit {
                push_kv_str(out, "displayUnit", du, true);
            }
            if let Some(unc) = standard_uncertainty {
                if unc.is_finite() {
                    out.push_str(&format!(",\"standardUncertainty\":{}", number_text(*unc)));
                } else {
                    out.push_str(",\"standardUncertainty\":null");
                }
            }
            out.push('}');
        }
        LogValue::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_value(out, item);
            }
            out.push(']');
        }
        LogValue::Map(items) => {
            out.push('{');
            for (i, (name, item)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, name);
                out.push(':');
                push_json_value(out, item);
            }
            out.push('}');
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
    if let Some(number) = thread_number(&r.thread_id) {
        out.push_str(&format!(",\"threadId\":{number}"));
    }
    if let Some(ref st) = r.stage {
        push_kv_str(&mut out, "stage", st, true);
    }
    if let Some(ms) = r.elapsed_ms {
        if ms.is_finite() {
            out.push_str(&format!(",\"elapsedMs\":{ms:.3}"));
        } else {
            out.push_str(",\"elapsedMs\":null");
        }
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
        push_json_value(&mut out, v);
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

/// The shortest text that gives the same number again, with an exponent if there would be many zeros.
fn number_text(value: f64) -> String {
    let plain = value.to_string();
    if plain.len() > 24 {
        format!("{value:e}")
    } else {
        plain
    }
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

fn format_redacted_value(raw: &str, mode: RedactionMode, hmac_key: &str) -> String {
    match mode {
        RedactionMode::Erase => "[REDACTED]".to_string(),
        RedactionMode::Mask => {
            let chars: Vec<char> = raw.chars().collect();
            if chars.len() <= 4 {
                "****".to_string()
            } else {
                let tail: String = chars[chars.len() - 4..].iter().collect();
                format!("***{tail}")
            }
        }
        RedactionMode::HmacHash => {
            let key = if hmac_key.is_empty() { "logforge-default-redaction-key" } else { hmac_key };
            let mac = sdk_hmac_sha256(key.as_bytes(), raw.as_bytes());
            let mut hex = String::with_capacity(16);
            for b in &mac[..8] {
                hex.push_str(&format!("{b:02x}"));
            }
            format!("hmac:{hex}")
        }
    }
}

fn sdk_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&sdk_sha256(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= kb[i];
        opad[i] ^= kb[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sdk_sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sdk_sha256(&outer)
}

fn sdk_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 { h[i] = h[i].wrapping_add(add[i]); }
    }
    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i*4..i*4+4].copy_from_slice(&val.to_be_bytes());
    }
    out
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

fn iso_utc(at: SystemTime) -> String {
    let dur = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let micros = dur.subsec_micros();
    let days = total_secs.div_euclid(86400);
    let rem = total_secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{micros:06}Z")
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

        assert!(Log::flush(Duration::from_secs(5)));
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

        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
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
            queue_max_bytes: 1 << 30,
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

        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
        assert_eq!(captured.lock().unwrap().len(), 0);
        lf_error!("trigger-bt");
        {
            assert!(Log::flush(Duration::from_secs(5)));
            let guard = captured.lock().unwrap();
            assert_eq!(guard.len(), 4);
            assert_eq!(guard[0].message, "trigger-bt");
            assert!(guard[1..].iter().all(|r| matches!(r.properties.get("Backtrace"), Some(LogValue::Bool(true)))));
        }
        Log::disable_backtrace();

        assert!(Log::flush(Duration::from_secs(5)));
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
        assert!(Log::flush(Duration::from_secs(5)));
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
            assert!(Log::flush(Duration::from_secs(5)));
            let g = captured.lock().unwrap();
            match g.last().unwrap().properties.get("api_key") {
                Some(LogValue::Text(s)) => assert!(s.contains("***") && s.ends_with("7788"), "got {s}"),
                other => panic!("unexpected masked value: {other:?}"),
            }
        }

        assert!(Log::flush(Duration::from_secs(5)));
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
            assert!(Log::flush(Duration::from_secs(5)));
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

        assert!(Log::flush(Duration::from_secs(5)));
        captured.lock().unwrap().clear();
        Log::apply_remote_level_spec(Some("error,Worker=debug"));
        Log::emit_with_logger(LogLevel::Debug, "worker-debug-visible", None, Some("Worker"), vec![]);
        Log::emit_with_logger(LogLevel::Debug, "other-debug-filtered", None, Some("Other"), vec![]);
        {
            assert!(Log::flush(Duration::from_secs(5)));
            let g = captured.lock().unwrap();
            assert!(g.iter().any(|r| r.message == "worker-debug-visible"));
            assert!(!g.iter().any(|r| r.message == "other-debug-filtered"));
        }

        // Directed mutation boundaries: sampling_initial exact cap, patcher-injected redaction, NaN/Inf JSON safety
        assert!(Log::flush(Duration::from_secs(5)));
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
            assert!(Log::flush(Duration::from_secs(5)));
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
        // Each of the four files may end one record late.
        assert!(total <= 4096 + 4 * 450, "circular log exceeded budget: {total}");
        let active = fs::read_to_string(&log_path).unwrap();
        assert!(active.contains("rs-circ-059"), "newest circular event missing");
        let _ = fs::remove_dir_all(&dir);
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
        while let Ok(client) = TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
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

    /// While the worker is held up, the times are still those of the calls, a full queue lets a sink log, and the queue
    /// takes no more memory after the first burst.
    #[test]
    fn times_and_memory_of_the_queue() {
        let _guard = test_lock();
        Log::clear_sinks();
        Log::configure(LogConfig { minimum_level: LogLevel::Trace, ..LogConfig::default() });
        let hold = Arc::new(AtomicBool::new(true));
        let times = Arc::new(Mutex::new(Vec::new()));
        let (held, seen) = (hold.clone(), times.clone());
        Log::add_sink(move |r| {
            while held.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(1));
            }
            if r.level == LogLevel::Warn {
                seen.lock().unwrap().push(r.timestamp_utc.clone());
            }
        });
        let mut limits = Vec::new();
        for _ in 0..20 {
            let before = iso_utc(SystemTime::now());
            Log::log_template(LogLevel::Warn, "time {A}", vec![("A", LogValue::Int(1))]);
            limits.push((before, iso_utc(SystemTime::now())));
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(50));
        hold.store(false, Ordering::SeqCst);
        assert!(Log::flush(Duration::from_secs(20)));
        let times = times.lock().unwrap().clone();
        assert_eq!(times.len(), 20);
        for (time, (before, after)) in times.iter().zip(&limits) {
            assert!(before <= time && time <= after, "{before} {time} {after}");
        }

        let slabs = || {
            let guard = state().lock().unwrap();
            let queue = guard.dispatcher.as_ref().unwrap().queue.lock();
            let mut all: Vec<usize> = queue.spare.iter().chain(&queue.slabs).map(|slab| slab.memory.as_ptr() as usize).collect();
            all.sort();
            all
        };
        let mut first = Vec::new();
        for round in 0..6 {
            hold.store(true, Ordering::SeqCst);
            for _ in 0..5000 {
                Log::info("short", vec![]);
            }
            hold.store(false, Ordering::SeqCst);
            assert!(Log::flush(Duration::from_secs(20)));
            thread::sleep(Duration::from_millis(20)); // The last slab goes back after the flush
            match round {
                0 => {}
                1 => first = slabs(),
                _ => assert!(slabs().len() <= first.len() + 1 && first.iter().all(|slab| slabs().contains(slab))),
            }
        }
        assert!(first.len() >= 2);
        Log::clear_sinks();

        Log::configure(LogConfig { queue_capacity: 64, when_full: WhenFull::Wait, minimum_level: LogLevel::Trace, ..LogConfig::default() });
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        Log::add_sink(move |r| {
            if r.level == LogLevel::Info {
                Log::debug("from the sink", vec![]);
            }
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let callers: Vec<_> = (0..4).map(|_| thread::spawn(|| (0..2000).for_each(|_| Log::info("full", vec![])))).collect();
        callers.into_iter().for_each(|caller| caller.join().unwrap());
        let started = Instant::now();
        while count.load(Ordering::SeqCst) < 16000 && started.elapsed() < Duration::from_secs(20) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(count.load(Ordering::SeqCst), 16000);
        Log::clear_sinks();
        Log::shutdown();
    }

    #[test]
    fn values_survive_the_queue() {
        let value = LogValue::Map(vec![
            ("Text".into(), "x".repeat(300).into()),
            ("List".into(), LogValue::List(vec![LogValue::Null, true.into(), LogValue::Int(-1), 0.1.into()])),
            ("Q".into(), LogValue::Quantity { kind: "P".into(), si_value: 5.0, display_unit: Some("kPa".into()), standard_uncertainty: Some(0.5) }),
        ]);
        let mut bytes = Vec::new();
        Packer { out: Some(&mut bytes), size: 0 }.value(&value);
        assert_eq!(json_text(&Unpacker(&bytes).value()), json_text(&value));
    }
}
