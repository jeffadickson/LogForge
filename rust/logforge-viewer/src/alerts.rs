//! Live AlertEngine (with non-blocking HTTP webhook dispatch), AnnotationStore (bookmarks, notes, color rules),
//! and RemoteLevelControlStore for live LOGFORGE_FILTER overrides.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use crate::json::{parse_json, JsonValue};
use crate::model::{now_utc_iso_and_ms, LogEvent};
use crate::query::{matches_filter, LogFilter};

#[derive(Debug, Clone)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub query: String,
    pub threshold_count: usize,
    pub window_seconds: i64,
    pub cooldown_seconds: i64,
    pub webhook_url: Option<String>,
    pub enabled: bool,
}

impl AlertRule {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".into(), JsonValue::Str(self.id.clone()));
        obj.insert("name".into(), JsonValue::Str(self.name.clone()));
        obj.insert("query".into(), JsonValue::Str(self.query.clone()));
        obj.insert("thresholdCount".into(), JsonValue::Int(self.threshold_count as i64));
        obj.insert("windowSeconds".into(), JsonValue::Int(self.window_seconds));
        obj.insert("cooldownSeconds".into(), JsonValue::Int(self.cooldown_seconds));
        if let Some(ref w) = self.webhook_url {
            obj.insert("webhookUrl".into(), JsonValue::Str(w.clone()));
        }
        obj.insert("enabled".into(), JsonValue::Bool(self.enabled));
        JsonValue::Object(obj)
    }

    pub fn from_json_value(v: &JsonValue, seq_id: u64) -> Option<Self> {
        let name = v.get_ci("name")?.as_str()?.trim().to_string();
        if name.is_empty() {
            return None;
        }
        let id = v
            .get_ci("id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| format!("rule-{seq_id}"));
        let query = v
            .get_ci("query")
            .and_then(|x| x.as_str())
            .unwrap_or("level>=error")
            .to_string();
        let threshold_count = v
            .get_ci("thresholdCount")
            .and_then(|x| x.as_i64())
            .unwrap_or(1)
            .max(1) as usize;
        let window_seconds = v
            .get_ci("windowSeconds")
            .and_then(|x| x.as_i64())
            .unwrap_or(60)
            .max(1);
        let cooldown_seconds = v
            .get_ci("cooldownSeconds")
            .and_then(|x| x.as_i64())
            .unwrap_or(30)
            .max(0);
        let webhook_url = v
            .get_ci("webhookUrl")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string());
        let enabled = v
            .get_ci("enabled")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        Some(Self {
            id,
            name,
            query,
            threshold_count,
            window_seconds,
            cooldown_seconds,
            webhook_url,
            enabled,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AlertTrigger {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub triggered_utc: String,
    pub match_count: usize,
    pub sample_seq: u64,
    pub message: String,
    pub query: String,
}

impl AlertTrigger {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".into(), JsonValue::Str(self.id.clone()));
        obj.insert("ruleId".into(), JsonValue::Str(self.rule_id.clone()));
        obj.insert("ruleName".into(), JsonValue::Str(self.rule_name.clone()));
        obj.insert("triggeredUtc".into(), JsonValue::Str(self.triggered_utc.clone()));
        obj.insert("matchCount".into(), JsonValue::Int(self.match_count as i64));
        obj.insert("sampleSeq".into(), JsonValue::Int(self.sample_seq as i64));
        obj.insert("message".into(), JsonValue::Str(self.message.clone()));
        obj.insert("query".into(), JsonValue::Str(self.query.clone()));
        JsonValue::Object(obj)
    }
}

struct AlertState {
    rules: BTreeMap<String, AlertRule>,
    matches: HashMap<String, VecDeque<i64>>,
    last_fired: HashMap<String, i64>,
    history: VecDeque<AlertTrigger>,
}

pub struct AlertEngine {
    state: Mutex<AlertState>,
    subscribers: Mutex<Vec<SyncSender<AlertTrigger>>>,
    next_id: AtomicU64,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AlertState {
                rules: BTreeMap::new(),
                matches: HashMap::new(),
                last_fired: HashMap::new(),
                history: VecDeque::new(),
            }),
            subscribers: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn next_rule_seq(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn get_rules(&self) -> Vec<AlertRule> {
        let st = self.state.lock().unwrap();
        st.rules.values().cloned().collect()
    }

    pub fn upsert_rule(&self, rule: AlertRule) -> AlertRule {
        let mut st = self.state.lock().unwrap();
        st.rules.insert(rule.id.clone(), rule.clone());
        rule
    }

    pub fn delete_rule(&self, id: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        st.matches.remove(id);
        st.last_fired.remove(id);
        st.rules.remove(id).is_some()
    }

    pub fn get_history(&self, limit: usize) -> Vec<AlertTrigger> {
        let st = self.state.lock().unwrap();
        st.history.iter().rev().take(limit.max(1)).cloned().collect()
    }

    pub fn subscribe(&self) -> std::sync::mpsc::Receiver<AlertTrigger> {
        let (tx, rx) = std::sync::mpsc::sync_channel(128);
        self.subscribers.lock().unwrap().push(tx);
        rx
    }

    pub fn evaluate(&self, evt: &LogEvent) -> Vec<AlertTrigger> {
        let rules: Vec<AlertRule> = {
            let st = self.state.lock().unwrap();
            if st.rules.is_empty() {
                return Vec::new();
            }
            st.rules.values().filter(|r| r.enabled).cloned().collect()
        };
        if rules.is_empty() {
            return Vec::new();
        }

        let mut fired = Vec::new();
        let now_ms = evt.timestamp_epoch_ms;

        for rule in rules {
            let filter = LogFilter {
                search_query: Some(rule.query.clone()),
                ..LogFilter::default()
            };
            if !matches_filter(evt, &filter) {
                continue;
            }

            let trigger_opt = {
                let mut st = self.state.lock().unwrap();
                let q = st.matches.entry(rule.id.clone()).or_default();
                q.push_back(now_ms);
                let cutoff = now_ms - rule.window_seconds.max(1) * 1000;
                while let Some(&front) = q.front() {
                    if front < cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }

                let match_count = q.len();
                let should_fire = if match_count >= rule.threshold_count.max(1) {
                    let prev = st.last_fired.get(&rule.id).copied();
                    match prev {
                        Some(p) if (now_ms - p) < rule.cooldown_seconds.max(0) * 1000 => false,
                        _ => true,
                    }
                } else {
                    false
                };

                if should_fire {
                    st.last_fired.insert(rule.id.clone(), now_ms);
                    let (ts, _) = now_utc_iso_and_ms();
                    let tid = format!("alt-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
                    let trig = AlertTrigger {
                        id: tid,
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        triggered_utc: ts,
                        match_count,
                        sample_seq: evt.sequence_id,
                        message: evt.message.clone(),
                        query: rule.query.clone(),
                    };
                    st.history.push_back(trig.clone());
                    while st.history.len() > 500 {
                        st.history.pop_front();
                    }
                    Some(trig)
                } else {
                    None
                }
            };

            if let Some(trig) = trigger_opt {
                if let Some(ref wh) = rule.webhook_url {
                    dispatch_webhook_async(wh.clone(), trig.clone());
                }
                let mut subs = self.subscribers.lock().unwrap();
                subs.retain(|tx| match tx.try_send(trig.clone()) {
                    Ok(()) => true,
                    Err(std::sync::mpsc::TrySendError::Full(_)) => true,
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
                });
                fired.push(trig);
            }
        }
        fired
    }
}

fn dispatch_webhook_async(url: String, trigger: AlertTrigger) {
    if !url.starts_with("http://") {
        return;
    }
    thread::spawn(move || {
        let rest = &url["http://".len()..];
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let addr_str = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let Ok(mut addrs) = addr_str.to_socket_addrs() else { return };
        let Some(addr) = addrs.next() else { return };
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else { return };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let mut body_obj = BTreeMap::new();
        body_obj.insert(
            "text".into(),
            JsonValue::Str(format!(
                "[LogForge Alert] {}: {} matches ({}) — seq #{}: {}",
                trigger.rule_name, trigger.match_count, trigger.query, trigger.sample_seq, trigger.message
            )),
        );
        body_obj.insert("alert".into(), trigger.to_json_value());
        let body = JsonValue::Object(body_obj).to_json_string();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(req.as_bytes());
        let _ = stream.flush();
    });
}

#[derive(Debug, Clone)]
pub struct EventAnnotation {
    pub sequence_id: u64,
    pub bookmarked: bool,
    pub note: Option<String>,
    pub updated_utc: String,
}

impl EventAnnotation {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("sequenceId".into(), JsonValue::Int(self.sequence_id as i64));
        obj.insert("bookmarked".into(), JsonValue::Bool(self.bookmarked));
        if let Some(ref n) = self.note {
            obj.insert("note".into(), JsonValue::Str(n.clone()));
        }
        obj.insert("updatedUtc".into(), JsonValue::Str(self.updated_utc.clone()));
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct ColorRule {
    pub id: String,
    pub name: String,
    pub query: String,
    pub color_hex: String,
}

impl ColorRule {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".into(), JsonValue::Str(self.id.clone()));
        obj.insert("name".into(), JsonValue::Str(self.name.clone()));
        obj.insert("query".into(), JsonValue::Str(self.query.clone()));
        obj.insert("colorHex".into(), JsonValue::Str(self.color_hex.clone()));
        JsonValue::Object(obj)
    }
}

struct AnnState {
    annotations: BTreeMap<u64, EventAnnotation>,
    color_rules: BTreeMap<String, ColorRule>,
}

pub struct AnnotationStore {
    state: Mutex<AnnState>,
    persist_path: Option<PathBuf>,
    next_id: AtomicU64,
}

impl AnnotationStore {
    pub fn new(persist_path: Option<PathBuf>) -> Self {
        let mut ann_map = BTreeMap::new();
        let mut rule_map = BTreeMap::new();
        if let Some(ref p) = persist_path {
            if let Ok(text) = fs::read_to_string(p) {
                if let Ok(val) = parse_json(&text) {
                    if let Some(arr) = val.get_ci("annotations").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let Some(seq) = item.get_ci("sequenceId").and_then(|x| x.as_i64()) {
                                let bm = item.get_ci("bookmarked").and_then(|x| x.as_bool()).unwrap_or(false);
                                let note = item.get_ci("note").and_then(|x| x.as_str()).map(|s| s.to_string());
                                let upd = item.get_ci("updatedUtc").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                ann_map.insert(
                                    seq as u64,
                                    EventAnnotation {
                                        sequence_id: seq as u64,
                                        bookmarked: bm,
                                        note,
                                        updated_utc: upd,
                                    },
                                );
                            }
                        }
                    }
                    if let Some(arr) = val.get_ci("colorRules").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(id), Some(q)) = (
                                item.get_ci("id").and_then(|x| x.as_str()),
                                item.get_ci("query").and_then(|x| x.as_str()),
                            ) {
                                let name = item.get_ci("name").and_then(|x| x.as_str()).unwrap_or(q).to_string();
                                let col = item.get_ci("colorHex").and_then(|x| x.as_str()).unwrap_or("#38bdf8").to_string();
                                rule_map.insert(
                                    id.to_string(),
                                    ColorRule {
                                        id: id.to_string(),
                                        name,
                                        query: q.to_string(),
                                        color_hex: col,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        Self {
            state: Mutex::new(AnnState {
                annotations: ann_map,
                color_rules: rule_map,
            }),
            persist_path,
            next_id: AtomicU64::new(1),
        }
    }

    pub fn get_annotations(&self) -> Vec<EventAnnotation> {
        self.state.lock().unwrap().annotations.values().cloned().collect()
    }

    pub fn upsert_annotation(&self, seq: u64, bookmarked: bool, note: Option<String>) -> EventAnnotation {
        let clean_note = note.and_then(|s| {
            let t = s.trim().to_string();
            if t.is_empty() { None } else { Some(t) }
        });
        let (ts, _) = now_utc_iso_and_ms();
        let entry = EventAnnotation {
            sequence_id: seq,
            bookmarked,
            note: clean_note,
            updated_utc: ts,
        };
        let mut st = self.state.lock().unwrap();
        if !entry.bookmarked && entry.note.is_none() {
            st.annotations.remove(&seq);
        } else {
            st.annotations.insert(seq, entry.clone());
        }
        self.persist_locked(&st);
        entry
    }

    pub fn delete_annotation(&self, seq: u64) -> bool {
        let mut st = self.state.lock().unwrap();
        let removed = st.annotations.remove(&seq).is_some();
        if removed {
            self.persist_locked(&st);
        }
        removed
    }

    pub fn get_color_rules(&self) -> Vec<ColorRule> {
        self.state.lock().unwrap().color_rules.values().cloned().collect()
    }

    pub fn upsert_color_rule(&self, mut rule: ColorRule) -> ColorRule {
        if rule.id.trim().is_empty() {
            rule.id = format!("clr-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        }
        let mut st = self.state.lock().unwrap();
        st.color_rules.insert(rule.id.clone(), rule.clone());
        self.persist_locked(&st);
        rule
    }

    pub fn delete_color_rule(&self, id: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        let removed = st.color_rules.remove(id).is_some();
        if removed {
            self.persist_locked(&st);
        }
        removed
    }

    fn persist_locked(&self, st: &AnnState) {
        let Some(ref p) = self.persist_path else { return };
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            "annotations".into(),
            JsonValue::Array(st.annotations.values().map(|a| a.to_json_value()).collect()),
        );
        obj.insert(
            "colorRules".into(),
            JsonValue::Array(st.color_rules.values().map(|r| r.to_json_value()).collect()),
        );
        let _ = fs::write(p, JsonValue::Object(obj).to_json_string());
    }
}

struct LevelControlInner {
    version: u64,
    default_filter_spec: Option<String>,
    app_specs: BTreeMap<String, String>,
    updated_utc: String,
}

pub struct RemoteLevelControlStore {
    inner: Mutex<LevelControlInner>,
}

impl RemoteLevelControlStore {
    pub fn new() -> Self {
        let (ts, _) = now_utc_iso_and_ms();
        Self {
            inner: Mutex::new(LevelControlInner {
                version: 1,
                default_filter_spec: None,
                app_specs: BTreeMap::new(),
                updated_utc: ts,
            }),
        }
    }

    pub fn snapshot_json(&self, app: Option<&str>) -> JsonValue {
        let st = self.inner.lock().unwrap();
        let effective = app
            .and_then(|a| {
                st.app_specs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(a))
                    .map(|(_, v)| v.clone())
            })
            .or_else(|| st.default_filter_spec.clone());

        let mut apps = BTreeMap::new();
        for (k, v) in &st.app_specs {
            apps.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        let mut obj = BTreeMap::new();
        obj.insert("version".into(), JsonValue::Int(st.version as i64));
        obj.insert(
            "defaultFilterSpec".into(),
            st.default_filter_spec
                .as_ref()
                .map(|s| JsonValue::Str(s.clone()))
                .unwrap_or(JsonValue::Null),
        );
        obj.insert(
            "effectiveFilterSpec".into(),
            effective.map(JsonValue::Str).unwrap_or(JsonValue::Null),
        );
        obj.insert("applicationSpecs".into(), JsonValue::Object(apps));
        obj.insert("updatedUtc".into(), JsonValue::Str(st.updated_utc.clone()));
        JsonValue::Object(obj)
    }

    pub fn update(&self, default_spec: Option<String>, app_specs: Option<BTreeMap<String, String>>) -> JsonValue {
        {
            let mut st = self.inner.lock().unwrap();
            st.default_filter_spec = default_spec.and_then(|s| {
                let t = s.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            });
            if let Some(specs) = app_specs {
                st.app_specs.clear();
                for (k, v) in specs {
                    if !k.trim().is_empty() && !v.trim().is_empty() {
                        st.app_specs.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
            }
            st.version += 1;
            let (ts, _) = now_utc_iso_and_ms();
            st.updated_utc = ts;
        }
        self.snapshot_json(None)
    }
}
