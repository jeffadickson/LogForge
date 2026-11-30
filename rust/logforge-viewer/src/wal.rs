//! Segmented, append-only NDJSON disk write-ahead log (WAL) with per-segment Bloom/metadata
//! sidecar indexes (`.idx.json`) and tail-based run sampling compaction.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::json::{parse_json, JsonValue};
use crate::model::{LogEvent, LogSeverity};
use crate::query::{matches_filter, LogFilter};

const PREFIX: &str = "logforge-wal-";
const SUFFIX: &str = ".ndjson";
const IDX_SUFFIX: &str = ".idx.json";

#[derive(Debug, Clone)]
pub struct WalOptions {
    pub data_dir: PathBuf,
    pub max_segment_bytes: u64,
    pub max_segments: usize,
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
            enable_segment_index: true,
            tail_sampling_enabled: false,
            tail_slow_stage_ms: 1000.0,
            tail_healthy_sample_rate: 10,
        }
    }
}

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
    current_index: WalSegmentIndex,
}

pub struct DiskWal {
    options: WalOptions,
    state: Mutex<WalWriterState>,
    bytes_written: AtomicU64,
    corrupt_lines_skipped: AtomicU64,
}

impl DiskWal {
    pub fn open(options: WalOptions) -> io::Result<Self> {
        fs::create_dir_all(&options.data_dir)?;
        let segments = list_segment_files(&options.data_dir)?;
        let current_idx = segments
            .last()
            .and_then(|p| parse_segment_index(p))
            .unwrap_or(1);
        let cur_path = segment_path(&options.data_dir, current_idx);
        let cur_len = fs::metadata(&cur_path).map(|m| m.len()).unwrap_or(0);
        let cur_index = load_or_init_index(&cur_path);
        let file = OpenOptions::new().create(true).append(true).open(&cur_path)?;
        Ok(Self {
            options,
            state: Mutex::new(WalWriterState {
                writer: BufWriter::with_capacity(16384, file),
                current_segment_index: current_idx,
                current_segment_bytes: cur_len,
                current_index: cur_index,
            }),
            bytes_written: AtomicU64::new(0),
            corrupt_lines_skipped: AtomicU64::new(0),
        })
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }

    pub fn corrupt_lines_skipped(&self) -> u64 {
        self.corrupt_lines_skipped.load(Ordering::Relaxed)
    }

    pub fn replay_all(&self) -> Vec<LogEvent> {
        let mut events = Vec::new();
        let files = match list_segment_files(&self.options.data_dir) {
            Ok(f) => f,
            Err(_) => return events,
        };
        for file in files {
            self.read_segment_events(&file, &mut events);
        }
        events
    }

    pub fn query_indexed(&self, filter: Option<&LogFilter>, limit: usize) -> Vec<LogEvent> {
        {
            let mut st = self.state.lock().unwrap();
            let _ = st.writer.flush();
        }
        let mut result = Vec::new();
        let Ok(files) = list_segment_files(&self.options.data_dir) else {
            return result;
        };
        for file in files {
            if let Some(f) = filter {
                if self.options.enable_segment_index && !segment_may_match(&file, f) {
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
        let Ok(files) = list_segment_files(&self.options.data_dir) else {
            return Vec::new();
        };
        files.iter().map(|f| load_or_init_index(f)).collect()
    }

    pub fn compact_with_tail_sampling(&self) -> usize {
        let cur_idx = {
            let mut st = self.state.lock().unwrap();
            let _ = st.writer.flush();
            st.current_segment_index
        };
        let cur_path = segment_path(&self.options.data_dir, cur_idx);
        let Ok(files) = list_segment_files(&self.options.data_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for file in files {
            if file == cur_path {
                continue;
            }
            removed += self.compact_single_segment(&file);
        }
        removed
    }

    fn compact_single_segment(&self, file: &Path) -> usize {
        let mut events = Vec::new();
        self.read_segment_events(file, &mut events);
        if events.is_empty() {
            return 0;
        }
        let slow_ms = if self.options.tail_slow_stage_ms > 0.0 {
            self.options.tail_slow_stage_ms
        } else {
            1000.0
        };
        let sample_n = self.options.tail_healthy_sample_rate.max(2);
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
            if let Ok(mut f) = File::create(file) {
                let mut idx = WalSegmentIndex {
                    segment_file: file.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
                    ..WalSegmentIndex::default()
                };
                for e in &kept {
                    let line = e.to_ndjson_line();
                    let _ = f.write_all(line.as_bytes());
                    let _ = f.write_all(b"\n");
                    idx.update(e);
                }
                if self.options.enable_segment_index {
                    save_index(file, &idx);
                }
            }
        }
        removed
    }

    fn read_segment_events(&self, file: &Path, dest: &mut Vec<LogEvent>) {
        match File::open(file) {
            Ok(f) => {
                let reader = BufReader::new(f);
                for line_res in reader.lines() {
                    match line_res {
                        Ok(line) => {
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
                            self.corrupt_lines_skipped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            self.corrupt_lines_skipped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            Err(_) => {
                self.corrupt_lines_skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn append_batch(&self, events: &[LogEvent]) {
        if events.is_empty() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        let max_bytes = self.options.max_segment_bytes.max(1024);
        for evt in events {
            let line = evt.to_ndjson_line();
            if st.writer.write_all(line.as_bytes()).is_err() || st.writer.write_all(b"\n").is_err() {
                return;
            }
            let delta = (line.len() + 1) as u64;
            st.current_segment_bytes += delta;
            st.current_index.update(evt);
            self.bytes_written.fetch_add(delta, Ordering::Relaxed);
            if st.current_segment_bytes >= max_bytes {
                let finished_path = segment_path(&self.options.data_dir, st.current_segment_index);
                let _ = st.writer.flush();
                if self.options.enable_segment_index {
                    save_index(&finished_path, &st.current_index);
                }
                if self.options.tail_sampling_enabled {
                    let _ = self.compact_single_segment(&finished_path);
                }
                st.current_segment_index += 1;
                st.current_segment_bytes = 0;
                let next_path = segment_path(&self.options.data_dir, st.current_segment_index);
                st.current_index = WalSegmentIndex {
                    segment_file: next_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
                    ..WalSegmentIndex::default()
                };
                if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
                    st.writer = BufWriter::with_capacity(16384, file);
                }
                prune_segments(&self.options.data_dir, self.options.max_segments.max(1));
            }
        }
        let _ = st.writer.flush();
        if self.options.enable_segment_index {
            let cur_path = segment_path(&self.options.data_dir, st.current_segment_index);
            save_index(&cur_path, &st.current_index);
        }
    }

    pub fn clear(&self) {
        let mut st = self.state.lock().unwrap();
        let _ = st.writer.flush();
        if let Ok(files) = list_segment_files(&self.options.data_dir) {
            for f in files {
                let _ = fs::remove_file(index_path(&f));
                let _ = fs::remove_file(f);
            }
        }
        st.current_segment_index += 1;
        st.current_segment_bytes = 0;
        let next_path = segment_path(&self.options.data_dir, st.current_segment_index);
        st.current_index = WalSegmentIndex {
            segment_file: next_path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string(),
            ..WalSegmentIndex::default()
        };
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
            st.writer = BufWriter::with_capacity(16384, file);
        }
    }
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
    if let Some(stem) = s.strip_suffix(SUFFIX) {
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
                if name.starts_with(PREFIX) && name.ends_with(SUFFIX) {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

fn parse_segment_index(path: &Path) -> Option<u64> {
    let stem = path.file_stem()?.to_str()?;
    stem.strip_prefix(PREFIX)?.parse::<u64>().ok()
}

fn prune_segments(dir: &Path, keep: usize) {
    if let Ok(mut files) = list_segment_files(dir) {
        while files.len() > keep {
            let oldest = files.remove(0);
            let _ = fs::remove_file(index_path(&oldest));
            let _ = fs::remove_file(oldest);
        }
    }
}
