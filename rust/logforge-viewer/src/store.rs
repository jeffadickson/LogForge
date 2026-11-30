//! Thread-safe bounded ring buffer with monotonic SequenceId, optional disk WAL,
//! operational backpressure counters, and live subscriber channels.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use crate::alerts::AlertEngine;
use crate::model::{default_machine_name, now_utc_iso_and_ms, LogEvent};
use crate::protocol::parse_payload;
use crate::query::{matches_filter, LogFilter};
use crate::redact::RedactionPipeline;
use crate::wal::{DiskWal, WalOptions};

struct StoreInner {
    buffer: VecDeque<LogEvent>,
    capacity: usize,
    next_seq: u64,
    total_ingested: u64,
}

pub struct LogEventStore {
    inner: RwLock<StoreInner>,
    subscribers: Mutex<Vec<SyncSender<LogEvent>>>,
    wal: Option<DiskWal>,
    redactor: RwLock<Option<Arc<RedactionPipeline>>>,
    alerts: RwLock<Option<Arc<AlertEngine>>>,
    started_at: Instant,
    dropped_oversized: AtomicU64,
    dropped_connections: AtomicU64,
    dropped_parse_errors: AtomicU64,
    active_tcp_connections: AtomicI64,
    active_http_connections: AtomicI64,
    active_sse_connections: AtomicI64,
}

impl LogEventStore {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: RwLock::new(StoreInner {
                buffer: VecDeque::with_capacity(cap.min(4096)),
                capacity: cap,
                next_seq: 1,
                total_ingested: 0,
            }),
            subscribers: Mutex::new(Vec::new()),
            wal: None,
            redactor: RwLock::new(None),
            alerts: RwLock::new(None),
            started_at: Instant::now(),
            dropped_oversized: AtomicU64::new(0),
            dropped_connections: AtomicU64::new(0),
            dropped_parse_errors: AtomicU64::new(0),
            active_tcp_connections: AtomicI64::new(0),
            active_http_connections: AtomicI64::new(0),
            active_sse_connections: AtomicI64::new(0),
        }
    }

    pub fn with_wal(capacity: usize, wal_options: WalOptions) -> io::Result<Self> {
        let cap = capacity.max(1);
        let wal = DiskWal::open(wal_options)?;
        let replayed = wal.replay_all();
        let mut inner = StoreInner {
            buffer: VecDeque::with_capacity(cap.min(4096)),
            capacity: cap,
            next_seq: 1,
            total_ingested: 0,
        };
        for mut e in replayed {
            let seq = if e.sequence_id > 0 { e.sequence_id } else { inner.next_seq };
            inner.next_seq = inner.next_seq.max(seq + 1);
            e.sequence_id = seq;
            if e.timestamp_utc.trim().is_empty() {
                let (ts, ms) = now_utc_iso_and_ms();
                e.timestamp_utc = ts;
                e.timestamp_epoch_ms = ms;
            }
            if e.machine.trim().is_empty() {
                e.machine = default_machine_name();
            }
            if e.logger.trim().is_empty() {
                e.logger = "App".to_string();
            }
            if inner.buffer.len() >= inner.capacity {
                inner.buffer.pop_front();
            }
            inner.buffer.push_back(e);
            inner.total_ingested += 1;
        }
        Ok(Self {
            inner: RwLock::new(inner),
            subscribers: Mutex::new(Vec::new()),
            wal: Some(wal),
            redactor: RwLock::new(None),
            alerts: RwLock::new(None),
            started_at: Instant::now(),
            dropped_oversized: AtomicU64::new(0),
            dropped_connections: AtomicU64::new(0),
            dropped_parse_errors: AtomicU64::new(0),
            active_tcp_connections: AtomicI64::new(0),
            active_http_connections: AtomicI64::new(0),
            active_sse_connections: AtomicI64::new(0),
        })
    }

    pub fn set_redactor(&self, redactor: Option<Arc<RedactionPipeline>>) {
        *self.redactor.write().unwrap() = redactor;
    }

    pub fn set_alerts(&self, alerts: Option<Arc<AlertEngine>>) {
        *self.alerts.write().unwrap() = alerts;
    }

    pub fn alerts(&self) -> Option<Arc<AlertEngine>> {
        self.alerts.read().unwrap().clone()
    }

    pub fn wal(&self) -> Option<&DiskWal> {
        self.wal.as_ref()
    }

    pub fn uptime_seconds(&self) -> f64 {
        self.started_at.elapsed().as_secs_f64()
    }

    pub fn dropped_oversized(&self) -> u64 {
        self.dropped_oversized.load(Ordering::Relaxed)
    }

    pub fn dropped_connections(&self) -> u64 {
        self.dropped_connections.load(Ordering::Relaxed)
    }

    pub fn dropped_parse_errors(&self) -> u64 {
        self.dropped_parse_errors.load(Ordering::Relaxed)
    }

    pub fn active_tcp_connections(&self) -> i64 {
        self.active_tcp_connections.load(Ordering::Relaxed).max(0)
    }

    pub fn active_http_connections(&self) -> i64 {
        self.active_http_connections.load(Ordering::Relaxed).max(0)
    }

    pub fn active_sse_connections(&self) -> i64 {
        self.active_sse_connections.load(Ordering::Relaxed).max(0)
    }

    pub fn wal_bytes_written(&self) -> u64 {
        self.wal.as_ref().map(|w| w.bytes_written()).unwrap_or(0)
    }

    pub fn wal_corrupt_lines_skipped(&self) -> u64 {
        self.wal.as_ref().map(|w| w.corrupt_lines_skipped()).unwrap_or(0)
    }

    pub fn inc_dropped_oversized(&self) {
        self.dropped_oversized.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dropped_connections(&self) {
        self.dropped_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dropped_parse_errors(&self) {
        self.dropped_parse_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_active_tcp(&self) -> i64 {
        self.active_tcp_connections.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn dec_active_tcp(&self) {
        self.active_tcp_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_active_http(&self) {
        self.active_http_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_http(&self) {
        self.active_http_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_active_sse(&self) {
        self.active_sse_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_sse(&self) {
        self.active_sse_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn capacity(&self) -> usize {
        self.inner.read().unwrap().capacity
    }

    pub fn count(&self) -> usize {
        self.inner.read().unwrap().buffer.len()
    }

    pub fn latest_sequence_id(&self) -> u64 {
        self.inner.read().unwrap().next_seq.saturating_sub(1)
    }

    pub fn total_ingested(&self) -> u64 {
        self.inner.read().unwrap().total_ingested
    }

    pub fn append(&self, mut evt: LogEvent) -> LogEvent {
        if let Some(ref redactor) = *self.redactor.read().unwrap() {
            redactor.apply(&mut evt);
        }
        let assigned = {
            let mut inner = self.inner.write().unwrap();
            let seq = inner.next_seq;
            inner.next_seq += 1;
            let mut e = evt;
            e.sequence_id = seq;
            if e.timestamp_utc.trim().is_empty() {
                let (ts, ms) = now_utc_iso_and_ms();
                e.timestamp_utc = ts;
                e.timestamp_epoch_ms = ms;
            }
            if e.machine.trim().is_empty() {
                e.machine = default_machine_name();
            }
            if e.logger.trim().is_empty() {
                e.logger = "App".to_string();
            }
            if inner.buffer.len() >= inner.capacity {
                inner.buffer.pop_front();
            }
            inner.buffer.push_back(e.clone());
            inner.total_ingested += 1;
            e
        };

        if let Some(ref wal) = self.wal {
            wal.append_batch(std::slice::from_ref(&assigned));
        }
        if let Some(ref alerts) = *self.alerts.read().unwrap() {
            alerts.evaluate(&assigned);
        }

        self.notify_subscribers(&[assigned.clone()]);
        assigned
    }

    pub fn append_batch(&self, mut events: Vec<LogEvent>) -> Vec<LogEvent> {
        if events.is_empty() {
            return Vec::new();
        }
        if let Some(ref redactor) = *self.redactor.read().unwrap() {
            if redactor.enabled() {
                for e in &mut events {
                    redactor.apply(e);
                }
            }
        }
        let added = {
            let mut inner = self.inner.write().unwrap();
            let mut out = Vec::with_capacity(events.len());
            for mut e in events {
                let seq = inner.next_seq;
                inner.next_seq += 1;
                e.sequence_id = seq;
                if e.timestamp_utc.trim().is_empty() {
                    let (ts, ms) = now_utc_iso_and_ms();
                    e.timestamp_utc = ts;
                    e.timestamp_epoch_ms = ms;
                }
                if e.machine.trim().is_empty() {
                    e.machine = default_machine_name();
                }
                if e.logger.trim().is_empty() {
                    e.logger = "App".to_string();
                }
                if inner.buffer.len() >= inner.capacity {
                    inner.buffer.pop_front();
                }
                inner.buffer.push_back(e.clone());
                inner.total_ingested += 1;
                out.push(e);
            }
            out
        };

        if let Some(ref wal) = self.wal {
            wal.append_batch(&added);
        }
        if let Some(ref alerts) = *self.alerts.read().unwrap() {
            for item in &added {
                alerts.evaluate(item);
            }
        }

        self.notify_subscribers(&added);
        added
    }

    fn notify_subscribers(&self, items: &[LogEvent]) {
        let mut subs = self.subscribers.lock().unwrap();
        if subs.is_empty() {
            return;
        }
        subs.retain(|tx| {
            for item in items {
                match tx.try_send(item.clone()) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(_)) => {}
                    Err(mpsc::TrySendError::Disconnected(_)) => return false,
                }
            }
            true
        });
    }

    pub fn subscribe(&self) -> Receiver<LogEvent> {
        let (tx, rx) = mpsc::sync_channel(4096);
        self.subscribers.lock().unwrap().push(tx);
        rx
    }

    pub fn snapshot(&self) -> Vec<LogEvent> {
        self.inner.read().unwrap().buffer.iter().cloned().collect()
    }

    pub fn events_after(&self, after_seq: u64, limit: Option<usize>) -> Vec<LogEvent> {
        let inner = self.inner.read().unwrap();
        let mut out = Vec::new();
        for evt in &inner.buffer {
            if evt.sequence_id > after_seq {
                out.push(evt.clone());
                if let Some(lim) = limit {
                    if out.len() >= lim {
                        break;
                    }
                }
            }
        }
        out
    }

    pub fn count_after(&self, after_seq: u64) -> usize {
        let inner = self.inner.read().unwrap();
        let mut n = 0;
        for evt in inner.buffer.iter().rev() {
            if evt.sequence_id <= after_seq {
                break;
            }
            n += 1;
        }
        n
    }

    pub fn get_by_sequence_id(&self, seq: u64) -> Option<LogEvent> {
        let inner = self.inner.read().unwrap();
        let slice = inner.buffer.as_slices();
        // Linear or binary search over VecDeque via index
        let len = inner.buffer.len();
        let (mut lo, mut hi) = (0usize, len);
        let _ = slice;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let item = &inner.buffer[mid];
            if item.sequence_id == seq {
                return Some(item.clone());
            } else if item.sequence_id < seq {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    pub fn clear(&self) {
        self.inner.write().unwrap().buffer.clear();
        if let Some(ref wal) = self.wal {
            wal.clear();
        }
    }

    pub fn export_ndjson(&self, filter: Option<&LogFilter>) -> String {
        let snap = self.snapshot();
        let mut out = String::new();
        for evt in snap {
            if let Some(f) = filter {
                if !matches_filter(&evt, f) {
                    continue;
                }
            }
            out.push_str(&evt.to_ndjson_line());
            out.push('\n');
        }
        out
    }

    pub fn import_ndjson(&self, content: &str) -> usize {
        let events = parse_payload(content);
        self.append_batch(events).len()
    }
}
