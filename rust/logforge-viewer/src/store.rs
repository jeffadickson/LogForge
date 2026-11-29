//! Thread-safe bounded ring buffer with monotonic SequenceId and live subscriber channels.

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Mutex, RwLock};

use crate::model::{default_machine_name, now_utc_iso_and_ms, LogEvent};
use crate::protocol::parse_payload;
use crate::query::{matches_filter, LogFilter};

struct StoreInner {
    buffer: VecDeque<LogEvent>,
    capacity: usize,
    next_seq: u64,
    total_ingested: u64,
}

pub struct LogEventStore {
    inner: RwLock<StoreInner>,
    subscribers: Mutex<Vec<SyncSender<LogEvent>>>,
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
        }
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

    pub fn append(&self, evt: LogEvent) -> LogEvent {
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

        self.notify_subscribers(&[assigned.clone()]);
        assigned
    }

    pub fn append_batch(&self, events: Vec<LogEvent>) -> Vec<LogEvent> {
        if events.is_empty() {
            return Vec::new();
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
