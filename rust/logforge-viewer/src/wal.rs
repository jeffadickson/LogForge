//! Segmented, append-only NDJSON disk write-ahead log (WAL) for restart persistence.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::json::parse_json;
use crate::model::LogEvent;

const PREFIX: &str = "logforge-wal-";
const SUFFIX: &str = ".ndjson";

#[derive(Debug, Clone)]
pub struct WalOptions {
    pub data_dir: PathBuf,
    pub max_segment_bytes: u64,
    pub max_segments: usize,
}

impl WalOptions {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            max_segment_bytes: 10 * 1024 * 1024,
            max_segments: 10,
        }
    }
}

struct WalWriterState {
    writer: BufWriter<File>,
    current_segment_index: u64,
    current_segment_bytes: u64,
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
        let file = OpenOptions::new().create(true).append(true).open(&cur_path)?;
        Ok(Self {
            options,
            state: Mutex::new(WalWriterState {
                writer: BufWriter::with_capacity(16384, file),
                current_segment_index: current_idx,
                current_segment_bytes: cur_len,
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
            match File::open(&file) {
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
                                        events.push(evt);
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
        events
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
            self.bytes_written.fetch_add(delta, Ordering::Relaxed);
            if st.current_segment_bytes >= max_bytes {
                let _ = st.writer.flush();
                st.current_segment_index += 1;
                st.current_segment_bytes = 0;
                let next_path = segment_path(&self.options.data_dir, st.current_segment_index);
                if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
                    st.writer = BufWriter::with_capacity(16384, file);
                }
                prune_segments(&self.options.data_dir, self.options.max_segments.max(1));
            }
        }
        let _ = st.writer.flush();
    }

    pub fn clear(&self) {
        let mut st = self.state.lock().unwrap();
        let _ = st.writer.flush();
        if let Ok(files) = list_segment_files(&self.options.data_dir) {
            for f in files {
                let _ = fs::remove_file(f);
            }
        }
        st.current_segment_index += 1;
        st.current_segment_bytes = 0;
        let next_path = segment_path(&self.options.data_dir, st.current_segment_index);
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&next_path) {
            st.writer = BufWriter::with_capacity(16384, file);
        }
    }
}

fn segment_path(dir: &Path, idx: u64) -> PathBuf {
    dir.join(format!("{PREFIX}{idx:010}{SUFFIX}"))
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
            let _ = fs::remove_file(oldest);
        }
    }
}
