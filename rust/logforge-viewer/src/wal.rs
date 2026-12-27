//! Segmented, append-only NDJSON disk write-ahead log (WAL) with per-segment Bloom/metadata
//! sidecar indexes (`.idx.json`) and tail-based run sampling compaction.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::gzip::{gzip_compress, gzip_decompress, DEFAULT_MAX_DECOMPRESSED_BYTES};
use crate::json::{parse_json, JsonValue};
use crate::model::{LogEvent, LogSeverity};
use crate::query::{matches_filter, LogFilter};
use crate::redact::sha256;

const PREFIX: &str = "logforge-wal-";
const SUFFIX: &str = ".ndjson";
const GZ_SUFFIX: &str = ".ndjson.gz";
const IDX_SUFFIX: &str = ".idx.json";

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
pub enum WalWriterPriority {
    Lowest,
    BelowNormal,
    Normal,
}

impl Default for WalWriterPriority {
    fn default() -> Self {
        WalWriterPriority::Lowest
    }
}

impl WalWriterPriority {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" | "lowest" => WalWriterPriority::Lowest,
            "below-normal" | "belownormal" | "below_normal" => WalWriterPriority::BelowNormal,
            "normal" => WalWriterPriority::Normal,
            _ => WalWriterPriority::Lowest,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalOptions {
    pub data_dir: PathBuf,
    pub max_segment_bytes: u64,
    pub max_segments: usize,
    pub compress_rotated_segments: bool,
    pub roll_interval: RollInterval,
    pub max_age_days: u32,
    pub max_total_bytes: u64,
    pub circular_max_bytes: u64,
    pub circular_segments: usize,
    pub async_write: bool,
    pub write_queue_capacity: usize,
    pub file_buffer_bytes: usize,
    pub writer_priority: WalWriterPriority,
    pub enable_hash_chain: bool,
    pub enable_segment_index: bool,
    pub tail_sampling_enabled: bool,
    pub tail_slow_stage_ms: f64,
    pub tail_healthy_sample_rate: usize,
}

impl WalOptions {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            max_segment_bytes: 10 * 1024 * 1024,
            max_segments: 10,
            compress_rotated_segments: false,
            roll_interval: RollInterval::None,
            max_age_days: 0,
            max_total_bytes: 0,
            circular_max_bytes: 0,
            circular_segments: 4,
            async_write: true,
            write_queue_capacity: 65536,
            file_buffer_bytes: 64 * 1024,
            writer_priority: WalWriterPriority::Lowest,
            enable_hash_chain: false,
            enable_segment_index: true,
            tail_sampling_enabled: false,
            tail_slow_stage_ms: 1000.0,
            tail_healthy_sample_rate: 10,
        }
    }
}

#[cfg(windows)]
fn set_wal_thread_priority(priority: WalWriterPriority) {
    extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn SetThreadPriority(h_thread: *mut std::ffi::c_void, n_priority: i32) -> i32;
    }
    let level = match priority {
        WalWriterPriority::Lowest => -2,
        WalWriterPriority::BelowNormal => -1,
        WalWriterPriority::Normal => 0,
    };
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), level);
    }
}

#[cfg(target_os = "linux")]
fn set_wal_thread_priority(priority: WalWriterPriority) {
    extern "C" {
        fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
        fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    }
    let nice = match priority {
        WalWriterPriority::Lowest => 15,
        WalWriterPriority::BelowNormal => 10,
        WalWriterPriority::Normal => 0,
    };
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
fn set_wal_thread_priority(_priority: WalWriterPriority) {}

#[derive(Debug, Clone, Default)]
pub struct WalSegmentIndex {
    pub segment_file: String,
    pub min_seq: u64,
    pub max_seq: u64,
    pub min_epoch_ms: Option<i64>,
    pub max_epoch_ms: Option<i64>,
    pub event_count: usize,
    pub error_count: usize,
    pub runs: HashSet<String>,
    pub machines: HashSet<String>,
    pub loggers: HashSet<String>,
    pub levels: HashSet<String>,
    pub token_bloom: u64,
}

impl WalSegmentIndex {
    fn update(&mut self, evt: &LogEvent) {
        self.event_count += 1;
        if evt.sequence_id > 0 {
            self.min_seq = if self.min_seq == 0 {
                evt.sequence_id
            } else {
                self.min_seq.min(evt.sequence_id)
            };
            self.max_seq = self.max_seq.max(evt.sequence_id);
        }
        let ts = evt.timestamp_epoch_ms;
        self.min_epoch_ms = Some(self.min_epoch_ms.map(|m| m.min(ts)).unwrap_or(ts));
        self.max_epoch_ms = Some(self.max_epoch_ms.map(|m| m.max(ts)).unwrap_or(ts));
        if evt.level >= LogSeverity::Error {
            self.error_count += 1;
        }
        self.levels.insert(evt.level.as_str().to_string());
        if let Some(ref r) = evt.run_id {
            if !r.trim().is_empty() {
                self.runs.insert(r.to_ascii_lowercase());
            }
        }
        if !evt.machine.trim().is_empty() {
            self.machines.insert(evt.machine.to_ascii_lowercase());
        }
        if !evt.logger.trim().is_empty() {
            self.loggers.insert(evt.logger.to_ascii_lowercase());
        }
        self.token_bloom |= text_bloom(&evt.message);
        self.token_bloom |= text_bloom(&evt.logger);
        if let Some(ref s) = evt.stage {
            self.token_bloom |= text_bloom(s);
        }
        if let Some(ref r) = evt.run_id {
            self.token_bloom |= text_bloom(r);
        }
    }

    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("segmentFile".into(), JsonValue::Str(self.segment_file.clone()));
        obj.insert("minSeq".into(), JsonValue::Int(self.min_seq as i64));
        obj.insert("maxSeq".into(), JsonValue::Int(self.max_seq as i64));
        if let Some(v) = self.min_epoch_ms {
            obj.insert("minEpochMs".into(), JsonValue::Int(v));
        }
        if let Some(v) = self.max_epoch_ms {
            obj.insert("maxEpochMs".into(), JsonValue::Int(v));
        }
        obj.insert("eventCount".into(), JsonValue::Int(self.event_count as i64));
        obj.insert("errorCount".into(), JsonValue::Int(self.error_count as i64));
        obj.insert("runs".into(), JsonValue::Array(self.runs.iter().cloned().map(JsonValue::Str).collect()));
        obj.insert("machines".into(), JsonValue::Array(self.machines.iter().cloned().map(JsonValue::Str).collect()));
        obj.insert("loggers".into(), JsonValue::Array(self.loggers.iter().cloned().map(JsonValue::Str).collect()));
        obj.insert("levels".into(), JsonValue::Array(self.levels.iter().cloned().map(JsonValue::Str).collect()));
        obj.insert("tokenBloomHex".into(), JsonValue::Str(format!("{:016x}", self.token_bloom)));
        JsonValue::Object(obj)
    }

    fn from_json_value(v: &JsonValue) -> Option<Self> {
        let mut idx = Self::default();
        idx.segment_file = v.get_ci("segmentFile").and_then(|x| x.as_str()).unwrap_or("").to_string();
        idx.min_seq = v.get_ci("minSeq").and_then(|x| x.as_i64()).unwrap_or(0).max(0) as u64;
        idx.max_seq = v.get_ci("maxSeq").and_then(|x| x.as_i64()).unwrap_or(0).max(0) as u64;
        idx.min_epoch_ms = v.get_ci("minEpochMs").and_then(|x| x.as_i64());
        idx.max_epoch_ms = v.get_ci("maxEpochMs").and_then(|x| x.as_i64());
        idx.event_count = v.get_ci("eventCount").and_then(|x| x.as_i64()).unwrap_or(0).max(0) as usize;
        idx.error_count = v.get_ci("errorCount").and_then(|x| x.as_i64()).unwrap_or(0).max(0) as usize;
        for (field, target) in [
            ("runs", &mut idx.runs),
            ("machines", &mut idx.machines),
            ("loggers", &mut idx.loggers),
            ("levels", &mut idx.levels),
        ] {
            if let Some(arr) = v.get_ci(field).and_then(|x| x.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        target.insert(s.to_string());
                    }
                }
            }
        }
        if let Some(hex) = v.get_ci("tokenBloomHex").and_then(|x| x.as_str()) {
            idx.token_bloom = u64::from_str_radix(hex, 16).unwrap_or(0);
        }
        Some(idx)
    }
}

struct WalWriterState {
    writer: BufWriter<File>,
    current_segment_index: u64,
    current_segment_bytes: u64,
    current_bucket: u64,
    current_index: WalSegmentIndex,
    last_chain_hash: String,
}

enum WalMsg {
    Batch(Vec<LogEvent>),
    Flush(SyncSender<()>),
    Shutdown,
}

struct WalInner {
    options: WalOptions,
    eff_max_segment_bytes: u64,
    eff_max_segments: usize,
    eff_max_total_bytes: u64,
    state: Mutex<WalWriterState>,
    bytes_written: AtomicU64,
    corrupt_lines_skipped: AtomicU64,
    dropped_count: AtomicU64,
}

impl WalInner {
    fn write_batch_direct(&self, events: &[LogEvent], flush_after: bool) {
        if events.is_empty() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        let max_bytes = self.eff_max_segment_bytes;
        for evt in events {
            let mut owned;
            let write_evt: &LogEvent = if self.options.enable_hash_chain {
                owned = evt.clone();
                let prev = st.last_chain_hash.clone();
                let hash = compute_chain_hash(&prev, &owned);
                owned.properties.insert("ChainPrevHash".into(), JsonValue::Str(prev));
                owned.properties.insert("ChainHash".into(), JsonValue::Str(hash.clone()));
                st.last_chain_hash = hash;
                &owned
            } else {
                evt
            };

            let now_bucket = current_roll_bucket(self.options.roll_interval);
            let time_roll = self.options.roll_interval != RollInterval::None && now_bucket != st.current_bucket;
            if time_roll && st.current_segment_bytes > 0 {
                self.rotate_segment_locked(&mut st, now_bucket);
            }

            let line = write_evt.to_ndjson_line();
            if st.writer.write_all(line.as_bytes()).is_err() || st.writer.write_all(b"\n").is_err() {
                return;
            }
            let delta = (line.len() + 1) as u64;
            st.current_segment_bytes += delta;
            st.current_index.update(write_evt);
            self.bytes_written.fetch_add(delta, Ordering::Relaxed);
            if st.current_segment_bytes >= max_bytes {
                self.rotate_segment_locked(&mut st, now_bucket);
            }
        }
        if flush_after {
            let _ = st.writer.flush();
            if self.options.enable_segment_index {
                let cur_path = segment_path(&self.options.data_dir, st.current_segment_index);
                save_index(&cur_path, &st.current_index);
            }
        }
    }

    fn flush_locked(&self) {
        let mut st = self.state.lock().unwrap();
        let _ = st.writer.flush();
        if self.options.enable_segment_index {
            let cur_path = segment_path(&self.options.data_dir, st.current_segment_index);
            save_index(&cur_path, &st.current_index);
        }
    }

    fn rotate_segment_locked(&self, st: &mut WalWriterState, new_bucket: u64) {
        let finished_path = segment_path(&self.options.data_dir, st.current_segment_index);
        let _ = st.writer.flush();
        if self.options.enable_segment_index {
            save_index(&finished_path, &st.current_index);
        }
        if self.options.tail_sampling_enabled {
            let _ = compact_single_segment_impl(&self.options, &self.corrupt_lines_skipped, &finished_path);
        }
        if self.options.compress_rotated_segments {
            compress_segment(&finished_path);
        }
        st.current_segment_index += 1;
        st.current_segment_bytes = 0;
        st.current_bucket = new_bucket;
        let next_path = segment_path(&self.options.data_dir, st.current_segment_index);
        st.current_index = WalSegmentIndex {
            segment_file: next_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
            ..WalSegmentIndex::default()
        };
        let buf_bytes = self.options.file_buffer_bytes.clamp(4096, 4 * 1024 * 1024);
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
            st.writer = BufWriter::with_capacity(buf_bytes, file);
        }
        prune_segments(
            &self.options.data_dir,
            self.eff_max_segments,
            self.options.max_age_days,
            self.eff_max_total_bytes,
        );
    }
}

pub struct DiskWal {
    inner: Arc<WalInner>,
    tx: Option<SyncSender<WalMsg>>,
    worker: Option<JoinHandle<()>>,
    shutdown_flag: Arc<AtomicBool>,
}

impl DiskWal {
    pub fn open(options: WalOptions) -> io::Result<Self> {
        fs::create_dir_all(&options.data_dir)?;
        let (eff_max_segment_bytes, eff_max_segments, eff_max_total_bytes) = if options.circular_max_bytes > 0 {
            let segs = options.circular_segments.max(2);
            let slot = (options.circular_max_bytes / segs as u64).max(1024);
            (options.max_segment_bytes.max(1024).min(slot), segs, options.circular_max_bytes)
        } else {
            (options.max_segment_bytes.max(1024), options.max_segments.max(1), options.max_total_bytes)
        };
        let segments = list_segment_files(&options.data_dir)?;
        let mut current_idx = segments
            .last()
            .and_then(|p| parse_segment_index(p))
            .unwrap_or(1);
        if let Some(last) = segments.last() {
            if last.to_string_lossy().ends_with(GZ_SUFFIX) {
                current_idx += 1;
            }
        }
        let cur_path = segment_path(&options.data_dir, current_idx);
        let cur_len = fs::metadata(&cur_path).map(|m| m.len()).unwrap_or(0);
        let initial_bucket = current_roll_bucket(options.roll_interval);
        let cur_index = load_or_init_index(&cur_path);
        let buf_bytes = options.file_buffer_bytes.clamp(4096, 4 * 1024 * 1024);
        let file = OpenOptions::new().create(true).append(true).open(&cur_path)?;
        let async_write = options.async_write;
        let q_cap = options.write_queue_capacity.max(64);
        let prio = options.writer_priority;
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&shutdown_flag);
        let inner = Arc::new(WalInner {
            options,
            eff_max_segment_bytes,
            eff_max_segments,
            eff_max_total_bytes,
            state: Mutex::new(WalWriterState {
                writer: BufWriter::with_capacity(buf_bytes, file),
                current_segment_index: current_idx,
                current_segment_bytes: cur_len,
                current_bucket: initial_bucket,
                current_index: cur_index,
                last_chain_hash: "0000000000000000000000000000000000000000000000000000000000000000".into(),
            }),
            bytes_written: AtomicU64::new(0),
            corrupt_lines_skipped: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
        });

        let (tx, worker) = if async_write {
            let (tx, rx) = mpsc::sync_channel::<WalMsg>(q_cap);
            let bg = Arc::clone(&inner);
            let handle = thread::Builder::new()
                .name("logforge-wal-writer".to_string())
                .spawn(move || {
                    set_wal_thread_priority(prio);
                    while let Ok(msg) = rx.recv() {
                        match msg {
                            WalMsg::Batch(evts) => bg.write_batch_direct(&evts, false),
                            WalMsg::Flush(ack) => {
                                bg.flush_locked();
                                let _ = ack.send(());
                                continue;
                            }
                            WalMsg::Shutdown => break,
                        }
                        for _ in 0..256 {
                            match rx.try_recv() {
                                Ok(WalMsg::Batch(evts)) => bg.write_batch_direct(&evts, false),
                                Ok(WalMsg::Flush(ack)) => {
                                    bg.flush_locked();
                                    let _ = ack.send(());
                                }
                                Ok(WalMsg::Shutdown) => {
                                    set_wal_thread_priority(WalWriterPriority::Normal);
                                    while let Ok(rem) = rx.try_recv() {
                                        if let WalMsg::Batch(evts) = rem {
                                            bg.write_batch_direct(&evts, false);
                                        } else if let WalMsg::Flush(ack) = rem {
                                            bg.flush_locked();
                                            let _ = ack.send(());
                                        }
                                    }
                                    bg.flush_locked();
                                    return;
                                }
                                Err(_) => break,
                            }
                        }
                        bg.flush_locked();
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    // Boost priority temporarily so final WAL drain & index flush are never starved.
                    set_wal_thread_priority(WalWriterPriority::Normal);
                    while let Ok(rem) = rx.try_recv() {
                        if let WalMsg::Batch(evts) = rem {
                            bg.write_batch_direct(&evts, false);
                        } else if let WalMsg::Flush(ack) = rem {
                            bg.flush_locked();
                            let _ = ack.send(());
                        }
                    }
                    bg.flush_locked();
                })
                .ok();
            (Some(tx), handle)
        } else {
            (None, None)
        };

        Ok(Self { inner, tx, worker, shutdown_flag })
    }

    pub fn flush(&self) {
        if let Some(ref tx) = self.tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(WalMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(Duration::from_secs(5));
                return;
            }
        }
        self.inner.flush_locked();
    }

    pub fn dropped_count(&self) -> u64 {
        self.inner.dropped_count.load(Ordering::Relaxed)
    }

    pub fn bytes_written(&self) -> u64 {
        self.inner.bytes_written.load(Ordering::Relaxed)
    }

    pub fn corrupt_lines_skipped(&self) -> u64 {
        self.inner.corrupt_lines_skipped.load(Ordering::Relaxed)
    }

    pub fn replay_all(&self) -> Vec<LogEvent> {
        self.flush();
        let mut events = Vec::new();
        let files = match list_segment_files(&self.inner.options.data_dir) {
            Ok(f) => f,
            Err(_) => return events,
        };
        for file in files {
            self.read_segment_events(&file, &mut events);
        }
        events
    }

    pub fn query_indexed(&self, filter: Option<&LogFilter>, limit: usize) -> Vec<LogEvent> {
        self.flush();
        let mut result = Vec::new();
        let Ok(files) = list_segment_files(&self.inner.options.data_dir) else {
            return result;
        };
        for file in files {
            if let Some(f) = filter {
                if self.inner.options.enable_segment_index && !segment_may_match(&file, f) {
                    continue;
                }
            }
            let mut seg = Vec::new();
            self.read_segment_events(&file, &mut seg);
            for evt in seg {
                if filter.map(|f| matches_filter(&evt, f)).unwrap_or(true) {
                    result.push(evt);
                    if result.len() > limit {
                        result.remove(0);
                    }
                }
            }
        }
        result
    }

    pub fn get_segment_indexes(&self) -> Vec<WalSegmentIndex> {
        self.flush();
        let Ok(files) = list_segment_files(&self.inner.options.data_dir) else {
            return Vec::new();
        };
        files.iter().map(|f| load_or_init_index(f)).collect()
    }

    pub fn compact_with_tail_sampling(&self) -> usize {
        self.flush();
        let cur_idx = {
            let st = self.inner.state.lock().unwrap();
            st.current_segment_index
        };
        let cur_path = segment_path(&self.inner.options.data_dir, cur_idx);
        let Ok(files) = list_segment_files(&self.inner.options.data_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for file in files {
            if file == cur_path {
                continue;
            }
            removed += compact_single_segment_impl(&self.inner.options, &self.inner.corrupt_lines_skipped, &file);
        }
        removed
    }

    fn read_segment_events(&self, file: &Path, dest: &mut Vec<LogEvent>) {
        read_segment_events_impl(&self.inner.corrupt_lines_skipped, file, dest);
    }

    pub fn verify_hash_chain(&self) -> (bool, usize, Option<String>) {
        self.flush();
        let events = self.replay_all();
        let mut expected_prev = "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        let mut verified = 0usize;
        for evt in &events {
            let prev = evt.properties.get("ChainPrevHash").and_then(|v| v.as_str());
            let hash = evt.properties.get("ChainHash").and_then(|v| v.as_str());
            let (Some(prev), Some(hash)) = (prev, hash) else {
                continue;
            };
            if !prev.eq_ignore_ascii_case(&expected_prev) {
                return (
                    false,
                    verified,
                    Some(format!("Chain break at seq #{}: prev mismatch", evt.sequence_id)),
                );
            }
            let recomputed = compute_chain_hash(prev, evt);
            if !hash.eq_ignore_ascii_case(&recomputed) {
                return (
                    false,
                    verified,
                    Some(format!("Chain tamper detected at seq #{}: hash mismatch", evt.sequence_id)),
                );
            }
            expected_prev = hash.to_string();
            verified += 1;
        }
        (true, verified, None)
    }

    pub fn append_batch(&self, events: &[LogEvent]) {
        if events.is_empty() {
            return;
        }
        if let Some(ref tx) = self.tx {
            if let Err(mpsc::TrySendError::Full(_)) = tx.try_send(WalMsg::Batch(events.to_vec())) {
                self.inner.dropped_count.fetch_add(events.len() as u64, Ordering::Relaxed);
            }
            return;
        }
        self.inner.write_batch_direct(events, true);
    }

    pub fn clear(&self) {
        self.flush();
        let mut st = self.inner.state.lock().unwrap();
        let _ = st.writer.flush();
        if let Ok(files) = list_segment_files(&self.inner.options.data_dir) {
            for f in files {
                let _ = fs::remove_file(index_path(&f));
                let _ = fs::remove_file(f);
            }
        }
        st.current_segment_index += 1;
        st.current_segment_bytes = 0;
        let next_path = segment_path(&self.inner.options.data_dir, st.current_segment_index);
        st.current_index = WalSegmentIndex {
            segment_file: next_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
            ..WalSegmentIndex::default()
        };
        let buf_bytes = self.inner.options.file_buffer_bytes.clamp(4096, 4 * 1024 * 1024);
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
            st.writer = BufWriter::with_capacity(buf_bytes, file);
        }
    }
}

impl Drop for DiskWal {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(WalMsg::Shutdown);
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        self.inner.flush_locked();
    }
}

fn read_segment_events_impl(corrupt_counter: &AtomicU64, file: &Path, dest: &mut Vec<LogEvent>) {
    let is_gz = file.to_string_lossy().ends_with(GZ_SUFFIX);
    let content_res = if is_gz {
        fs::read(file)
            .map_err(|e| e.to_string())
            .and_then(|b| gzip_decompress(&b, DEFAULT_MAX_DECOMPRESSED_BYTES))
            .and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
    } else {
        fs::read_to_string(file).map_err(|e| e.to_string())
    };
    match content_res {
        Ok(text) => {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = parse_json(trimmed) {
                    if let Some(evt) = LogEvent::from_json_value(&val) {
                        dest.push(evt);
                        continue;
                    }
                }
                corrupt_counter.fetch_add(1, Ordering::Relaxed);
            }
        }
        Err(_) => {
            corrupt_counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn compact_single_segment_impl(options: &WalOptions, corrupt_counter: &AtomicU64, file: &Path) -> usize {
    let mut events = Vec::new();
    read_segment_events_impl(corrupt_counter, file, &mut events);
    if events.is_empty() {
        return 0;
    }
    let slow_ms = if options.tail_slow_stage_ms > 0.0 {
        options.tail_slow_stage_ms
    } else {
        1000.0
    };
    let sample_n = options.tail_healthy_sample_rate.max(2);
    let mut unhealthy_runs = HashSet::new();
    for e in &events {
        if let Some(ref r) = e.run_id {
            if e.level >= LogSeverity::Error || e.elapsed_ms.map(|m| m >= slow_ms).unwrap_or(false) {
                unhealthy_runs.insert(r.to_ascii_lowercase());
            }
        }
    }
    let mut kept = Vec::with_capacity(events.len());
    let mut counter = 0usize;
    let mut removed = 0usize;
    for e in events {
        let unhealthy = e
            .run_id
            .as_ref()
            .map(|r| unhealthy_runs.contains(&r.to_ascii_lowercase()))
            .unwrap_or(false);
        if unhealthy || e.level >= LogSeverity::Info {
            kept.push(e);
        } else {
            counter += 1;
            if counter % sample_n == 1 {
                kept.push(e);
            } else {
                removed += 1;
            }
        }
    }
    if removed > 0 {
        let mut idx = WalSegmentIndex {
            segment_file: file.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
            ..WalSegmentIndex::default()
        };
        let mut buf = Vec::new();
        for e in &kept {
            buf.extend_from_slice(e.to_ndjson_line().as_bytes());
            buf.push(b'\n');
            idx.update(e);
        }
        if file.to_string_lossy().ends_with(GZ_SUFFIX) {
            let _ = fs::write(file, gzip_compress(&buf));
        } else {
            let _ = fs::write(file, &buf);
        }
        if options.enable_segment_index {
            save_index(file, &idx);
        }
    }
    removed
}

fn segment_may_match(file: &Path, filter: &LogFilter) -> bool {
    let idx_p = index_path(file);
    let Ok(text) = fs::read_to_string(idx_p) else { return true };
    let Ok(val) = parse_json(&text) else { return true };
    let Some(idx) = WalSegmentIndex::from_json_value(&val) else { return true };
    if idx.event_count == 0 {
        return true;
    }
    if let (Some(since), Some(max_ts)) = (filter.since_epoch_ms, idx.max_epoch_ms) {
        if max_ts < since {
            return false;
        }
    }
    if let Some(ref r) = filter.run_id {
        if !idx.runs.is_empty() && !idx.runs.contains(&r.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(ref m) = filter.machine {
        if !idx.machines.is_empty() && !idx.machines.contains(&m.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(ref lvls) = filter.levels {
        if !lvls.is_empty() && !idx.levels.is_empty() {
            if !lvls.iter().any(|l| idx.levels.contains(l.as_str())) {
                return false;
            }
        }
    }
    if let Some(ref q) = filter.search_query {
        if !q.contains(" OR ") {
            for tok in q.split_whitespace() {
                if tok.starts_with('-')
                    || tok.contains(':')
                    || tok.contains('=')
                    || tok.contains('>')
                    || tok.contains('<')
                    || tok.contains('~')
                {
                    continue;
                }
                let clean = tok.trim_matches('"');
                if clean.len() >= 3 {
                    let mask = token_bloom_bit(&clean.to_ascii_lowercase());
                    if (idx.token_bloom & mask) != mask {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn load_or_init_index(seg_path: &Path) -> WalSegmentIndex {
    if let Ok(text) = fs::read_to_string(index_path(seg_path)) {
        if let Ok(val) = parse_json(&text) {
            if let Some(idx) = WalSegmentIndex::from_json_value(&val) {
                return idx;
            }
        }
    }
    WalSegmentIndex {
        segment_file: seg_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
        ..WalSegmentIndex::default()
    }
}

fn save_index(seg_path: &Path, idx: &WalSegmentIndex) {
    let _ = fs::write(index_path(seg_path), idx.to_json_value().to_json_string());
}

fn text_bloom(text: &str) -> u64 {
    let mut bloom = 0u64;
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cur.push(ch.to_ascii_lowercase());
        } else {
            if cur.len() >= 3 {
                bloom |= token_bloom_bit(&cur);
            }
            cur.clear();
        }
    }
    if cur.len() >= 3 {
        bloom |= token_bloom_bit(&cur);
    }
    bloom
}

fn token_bloom_bit(lower: &str) -> u64 {
    let mut h1: u32 = 2166136261;
    let mut h2: u32 = 0x9e3779b9;
    for b in lower.bytes() {
        h1 = (h1 ^ b as u32).wrapping_mul(16777619);
        h2 = (h2.wrapping_add(b as u32)).wrapping_mul(2654435761);
    }
    (1u64 << (h1 & 63)) | (1u64 << (h2 & 63))
}

fn segment_path(dir: &Path, idx: u64) -> PathBuf {
    dir.join(format!("{PREFIX}{idx:010}{SUFFIX}"))
}

fn index_path(seg_path: &Path) -> PathBuf {
    let s = seg_path.to_string_lossy();
    if let Some(stem) = s.strip_suffix(GZ_SUFFIX) {
        PathBuf::from(format!("{stem}{IDX_SUFFIX}"))
    } else if let Some(stem) = s.strip_suffix(SUFFIX) {
        PathBuf::from(format!("{stem}{IDX_SUFFIX}"))
    } else {
        PathBuf::from(format!("{s}{IDX_SUFFIX}"))
    }
}

fn list_segment_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.starts_with(PREFIX) && (name.ends_with(SUFFIX) || name.ends_with(GZ_SUFFIX)) {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

fn parse_segment_index(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let trimmed = name
        .strip_suffix(GZ_SUFFIX)
        .or_else(|| name.strip_suffix(SUFFIX))?;
    trimmed.strip_prefix(PREFIX)?.parse::<u64>().ok()
}

fn current_roll_bucket(interval: RollInterval) -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    match interval {
        RollInterval::None => 0,
        RollInterval::Hourly => secs / 3600,
        RollInterval::Daily => secs / 86400,
    }
}

fn compute_chain_hash(prev_hash: &str, evt: &LogEvent) -> String {
    let payload = format!(
        "{prev_hash}|{}|{}|{}|{}|{}|{}",
        evt.sequence_id,
        evt.timestamp_epoch_ms,
        evt.level.as_str(),
        evt.logger,
        evt.machine,
        evt.message
    );
    let digest = sha256(payload.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in &digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn compress_segment(raw_path: &Path) {
    let Ok(bytes) = fs::read(raw_path) else { return };
    let gz_bytes = gzip_compress(&bytes);
    let gz_path = PathBuf::from(format!("{}.gz", raw_path.to_string_lossy()));
    if fs::write(&gz_path, gz_bytes).is_ok() {
        let idx_p = index_path(raw_path);
        if let Ok(text) = fs::read_to_string(&idx_p) {
            if let Ok(val) = parse_json(&text) {
                if let Some(mut idx) = WalSegmentIndex::from_json_value(&val) {
                    idx.segment_file = gz_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    save_index(&gz_path, &idx);
                }
            }
        }
        let _ = fs::remove_file(raw_path);
    }
}

fn prune_segments(dir: &Path, keep: usize, max_age_days: u32, max_total_bytes: u64) {
    let Ok(mut files) = list_segment_files(dir) else { return };
    // 1. Age-based pruning (never delete the active newest segment)
    if max_age_days > 0 && files.len() > 1 {
        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_secs((max_age_days as u64) * 86400))
            .unwrap_or(UNIX_EPOCH);
        let newest = files.last().cloned();
        files.retain(|f| {
            if Some(f) == newest.as_ref() {
                return true;
            }
            let modified = fs::metadata(f).and_then(|m| m.modified()).unwrap_or(SystemTime::now());
            if modified < cutoff {
                let _ = fs::remove_file(index_path(f));
                let _ = fs::remove_file(f);
                return false;
            }
            true
        });
    }
    // 2. Count-based pruning
    while files.len() > keep {
        let oldest = files.remove(0);
        let _ = fs::remove_file(index_path(&oldest));
        let _ = fs::remove_file(oldest);
    }
    // 3. Total-bytes pruning (keep at least 1 active segment)
    if max_total_bytes > 0 {
        let mut total: u64 = files
            .iter()
            .map(|f| fs::metadata(f).map(|m| m.len()).unwrap_or(0))
            .sum();
        while total > max_total_bytes && files.len() > 1 {
            let oldest = files.remove(0);
            let sz = fs::metadata(&oldest).map(|m| m.len()).unwrap_or(0);
            let _ = fs::remove_file(index_path(&oldest));
            let _ = fs::remove_file(&oldest);
            total = total.saturating_sub(sz);
        }
    }
}
