//! Zero-dependency v3 cutting-edge observability engines for Rust:
//! 1. Distributed "Black-Box Flight Recorder" (`FlightRecorderCoordinator`)
//! 2. CLP-inspired template-encoded columnar `.lfcol` codec (`encode_columnar` / `decode_columnar`)
//! 3. EWMA + Z-score streaming change-point anomaly detector, BM25 + 3-gram Jaccard similarity,
//!    and one-call `investigate_incident` dossier
//! 4. Binary-framed Shared-Memory Ring Buffer transport (`SharedMemoryRingTransport`)
//! 5. Incident DVR / Time-Travel Replayer (`load_replay_events` / `replay_into_store`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::alerts::AnnotationStore;
use crate::analyze::{analyze_bubbleup, mine_patterns};
use crate::artifacts::ArtifactPolicy;
use crate::bundle::export_incident_bundle;
use crate::json::{parse_json, JsonValue};
use crate::model::{
    default_machine_name, epoch_ms_to_iso, now_utc_iso_and_ms, LogEvent, LogSeverity,
};
use crate::protocol::parse_payload;
use crate::query::LogFilter;
use crate::store::LogEventStore;

// ============================================================================
// 1. DISTRIBUTED BLACK-BOX FLIGHT RECORDER
// ============================================================================

pub const FLIGHT_RECORDER_PORT: u16 = 4564;
pub const FLIGHT_RECORDER_PROTOCOL: &str = "logforge.flightrecorder.dump.v1";

#[derive(Debug, Clone)]
pub struct FlightRecorderTrigger {
    pub trigger_id: String,
    pub epoch: u64,
    pub reason: String,
    pub source_machine: String,
    pub triggered_utc: String,
    pub snapshot_event_count: usize,
    pub bundle_path: Option<String>,
}

impl FlightRecorderTrigger {
    pub fn to_json_value(&self) -> JsonValue {
        let mut o = BTreeMap::new();
        o.insert("triggerId".into(), JsonValue::Str(self.trigger_id.clone()));
        o.insert("epoch".into(), JsonValue::Int(self.epoch as i64));
        o.insert("reason".into(), JsonValue::Str(self.reason.clone()));
        o.insert(
            "sourceMachine".into(),
            JsonValue::Str(self.source_machine.clone()),
        );
        o.insert(
            "triggeredUtc".into(),
            JsonValue::Str(self.triggered_utc.clone()),
        );
        o.insert(
            "snapshotEventCount".into(),
            JsonValue::Int(self.snapshot_event_count as i64),
        );
        if let Some(ref bp) = self.bundle_path {
            o.insert("bundlePath".into(), JsonValue::Str(bp.clone()));
        }
        JsonValue::Object(o)
    }
}

pub struct FlightRecorderCoordinator {
    state: Mutex<(u64, Vec<FlightRecorderTrigger>)>,
}

impl Default for FlightRecorderCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl FlightRecorderCoordinator {
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, Vec::new())),
        }
    }

    pub fn current_epoch(&self) -> u64 {
        self.state.lock().map(|g| g.0).unwrap_or(0)
    }

    pub fn status_json(&self) -> JsonValue {
        let g = self.state.lock().unwrap();
        let mut o = BTreeMap::new();
        o.insert("epoch".into(), JsonValue::Int(g.0 as i64));
        let hist: Vec<JsonValue> = g.1.iter().rev().take(50).map(|t| t.to_json_value()).collect();
        o.insert("history".into(), JsonValue::Array(hist));
        JsonValue::Object(o)
    }

    pub fn trigger_dump(
        &self,
        reason: &str,
        source_machine: Option<&str>,
        store: &LogEventStore,
        policy: &ArtifactPolicy,
        annotations: Option<&AnnotationStore>,
        udp_broadcast_port: Option<u16>,
        auto_bundle_dir: Option<&Path>,
    ) -> FlightRecorderTrigger {
        let (ts_iso, ts_ms) = now_utc_iso_and_ms();
        let id = format!(
            "{:x}",
            (ts_ms as u64) ^ (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos() as u64)
        );
        let machine = source_machine
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(default_machine_name);
        let clean_reason = if reason.trim().is_empty() {
            "Manual flight-recorder dump".to_string()
        } else {
            reason.trim().to_string()
        };

        let epoch = {
            let mut g = self.state.lock().unwrap();
            g.0 += 1;
            g.0
        };

        if let Some(port) = udp_broadcast_port {
            if port > 0 {
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                    let _ = sock.set_broadcast(true);
                    let mut wire = BTreeMap::new();
                    wire.insert("protocol".into(), JsonValue::Str(FLIGHT_RECORDER_PROTOCOL.into()));
                    wire.insert("triggerId".into(), JsonValue::Str(id.clone()));
                    wire.insert("epoch".into(), JsonValue::Int(epoch as i64));
                    wire.insert("reason".into(), JsonValue::Str(clean_reason.clone()));
                    wire.insert("sourceMachine".into(), JsonValue::Str(machine.clone()));
                    wire.insert("triggeredUtc".into(), JsonValue::Str(ts_iso.clone()));
                    let bytes = JsonValue::Object(wire).to_json_string().into_bytes();
                    let _ = sock.send_to(&bytes, format!("255.255.255.255:{port}"));
                }
            }
        }

        let snap = store.snapshot();
        let mut bundle_path = None;
        if let Some(dir) = auto_bundle_dir {
            if fs::create_dir_all(dir).is_ok() {
                let p = dir.join(format!("blackbox-{epoch}-{id}.lfpack"));
                let res = export_incident_bundle(&snap, None, policy, annotations, "Rust FlightRecorder");
                if fs::write(&p, &res.zip_bytes).is_ok() {
                    bundle_path = Some(p.display().to_string());
                }
            }
        }

        let trig = FlightRecorderTrigger {
            trigger_id: id,
            epoch,
            reason: clean_reason,
            source_machine: machine,
            triggered_utc: ts_iso,
            snapshot_event_count: snap.len(),
            bundle_path,
        };

        let mut g = self.state.lock().unwrap();
        g.1.push(trig.clone());
        if g.1.len() > 200 {
            let excess = g.1.len() - 200;
            g.1.drain(0..excess);
        }
        trig
    }
}

// ============================================================================
// 2. CLP-INSPIRED TEMPLATE-ENCODED COLUMNAR CODEC (.lfcol)
// ============================================================================

const LFCOL_MAGIC: &[u8; 8] = b"LFCOL1\0\0";

#[derive(Debug, Clone)]
pub struct ColumnarEncodeResult {
    pub bytes: Vec<u8>,
    pub event_count: usize,
    pub template_count: usize,
    pub raw_ndjson_bytes: usize,
    pub compression_ratio: f64,
}

fn split_template_and_vars(message: &str) -> (String, Vec<String>) {
    let escaped = if message.contains('\x01') || message.contains('\x02') {
        message.replace('\x02', "\x02\x02").replace('\x01', "\x02\x01")
    } else {
        message.to_string()
    };
    let mut tpl = String::with_capacity(escaped.len());
    let mut vars = Vec::new();
    let bytes = escaped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && c.is_ascii_digit() {
            let start = i;
            if i + 1 < bytes.len() && c == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
            }
            vars.push(escaped[start..i].to_string());
            tpl.push('\x01');
            continue;
        }
        let ch = escaped[i..].chars().next().unwrap();
        tpl.push(ch);
        i += ch.len_utf8();
    }
    (tpl, vars)
}

fn reconstruct_message(template: &str, vars: &[String]) -> String {
    if vars.is_empty() && !template.contains('\x02') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len() + vars.len() * 6);
    let mut vi = 0;
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x02' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else if ch == '\x01' && vi < vars.len() {
            out.push_str(&vars[vi]);
            vi += 1;
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn encode_columnar(events: &[LogEvent]) -> ColumnarEncodeResult {
    let mut raw_bytes = 0usize;
    let mut dict_templates: Vec<String> = Vec::new();
    let mut dict_loggers: Vec<String> = Vec::new();
    let mut dict_machines: Vec<String> = Vec::new();
    let mut dict_runs: Vec<String> = Vec::new();
    let mut dict_stages: Vec<String> = Vec::new();
    let mut tpl_map = HashMap::new();
    let mut log_map = HashMap::new();
    let mut mac_map = HashMap::new();
    let mut run_map = HashMap::new();
    let mut stg_map = HashMap::new();

    fn intern(map: &mut HashMap<String, i64>, dict: &mut Vec<String>, val: Option<&str>) -> i64 {
        let Some(v) = val.filter(|s| !s.is_empty()) else {
            return -1;
        };
        if let Some(&id) = map.get(v) {
            return id;
        }
        let id = dict.len() as i64;
        dict.push(v.to_string());
        map.insert(v.to_string(), id);
        id
    }

    let mut base_ts: i64 = 0;
    let mut prev_ts: i64 = 0;
    let mut delta_ts = Vec::with_capacity(events.len());
    let mut seqs = Vec::with_capacity(events.len());
    let mut levels = Vec::with_capacity(events.len());
    let mut tpl_ids = Vec::with_capacity(events.len());
    let mut tpl_vars = Vec::with_capacity(events.len());
    let mut log_ids = Vec::with_capacity(events.len());
    let mut mac_ids = Vec::with_capacity(events.len());
    let mut run_ids = Vec::with_capacity(events.len());
    let mut stg_ids = Vec::with_capacity(events.len());
    let mut elapseds = Vec::with_capacity(events.len());
    let mut exceptions = Vec::with_capacity(events.len());
    let mut props = Vec::with_capacity(events.len());

    for (i, e) in events.iter().enumerate() {
        raw_bytes += e.to_ndjson_line().len() + 1;
        if i == 0 {
            base_ts = e.timestamp_epoch_ms;
            delta_ts.push(JsonValue::Int(0));
        } else {
            delta_ts.push(JsonValue::Int(e.timestamp_epoch_ms - prev_ts));
        }
        prev_ts = e.timestamp_epoch_ms;

        let (tpl, vars) = split_template_and_vars(&e.message);
        seqs.push(JsonValue::Int(e.sequence_id as i64));
        levels.push(JsonValue::Int(e.level as i64));
        tpl_ids.push(JsonValue::Int(intern(&mut tpl_map, &mut dict_templates, Some(&tpl))));
        tpl_vars.push(JsonValue::Array(vars.into_iter().map(JsonValue::Str).collect()));
        log_ids.push(JsonValue::Int(intern(&mut log_map, &mut dict_loggers, Some(&e.logger))));
        mac_ids.push(JsonValue::Int(intern(&mut mac_map, &mut dict_machines, Some(&e.machine))));
        run_ids.push(JsonValue::Int(intern(&mut run_map, &mut dict_runs, e.run_id.as_deref())));
        stg_ids.push(JsonValue::Int(intern(&mut stg_map, &mut dict_stages, e.stage.as_deref())));
        elapseds.push(match e.elapsed_ms {
            Some(v) => JsonValue::Float(v),
            None => JsonValue::Null,
        });
        exceptions.push(match e.exception {
            Some(ref ex) => JsonValue::Str(ex.clone()),
            None => JsonValue::Null,
        });
        props.push(if e.properties.is_empty() {
            JsonValue::Null
        } else {
            JsonValue::Str(JsonValue::Object(e.properties.clone()).to_json_string())
        });
    }

    let mut root = BTreeMap::new();
    root.insert("version".into(), JsonValue::Int(1));
    root.insert("dictTemplates".into(), JsonValue::Array(dict_templates.iter().cloned().map(JsonValue::Str).collect()));
    root.insert("dictLoggers".into(), JsonValue::Array(dict_loggers.into_iter().map(JsonValue::Str).collect()));
    root.insert("dictMachines".into(), JsonValue::Array(dict_machines.into_iter().map(JsonValue::Str).collect()));
    root.insert("dictRuns".into(), JsonValue::Array(dict_runs.into_iter().map(JsonValue::Str).collect()));
    root.insert("dictStages".into(), JsonValue::Array(dict_stages.into_iter().map(JsonValue::Str).collect()));
    root.insert("baseTimestampMs".into(), JsonValue::Int(base_ts));
    root.insert("deltaTimestampMs".into(), JsonValue::Array(delta_ts));
    root.insert("sequenceIds".into(), JsonValue::Array(seqs));
    root.insert("levels".into(), JsonValue::Array(levels));
    root.insert("templateIds".into(), JsonValue::Array(tpl_ids));
    root.insert("templateVars".into(), JsonValue::Array(tpl_vars));
    root.insert("loggerIds".into(), JsonValue::Array(log_ids));
    root.insert("machineIds".into(), JsonValue::Array(mac_ids));
    root.insert("runIds".into(), JsonValue::Array(run_ids));
    root.insert("stageIds".into(), JsonValue::Array(stg_ids));
    root.insert("elapsedMs".into(), JsonValue::Array(elapseds));
    root.insert("exceptions".into(), JsonValue::Array(exceptions));
    root.insert("propertiesJson".into(), JsonValue::Array(props));

    let json_bytes = JsonValue::Object(root).to_json_string().into_bytes();
    let gz_bytes = crate::gzip::gzip_compress(&json_bytes);
    let mut bytes = Vec::with_capacity(LFCOL_MAGIC.len() + gz_bytes.len());
    bytes.extend_from_slice(LFCOL_MAGIC);
    bytes.extend_from_slice(&gz_bytes);
    let ratio = if !bytes.is_empty() && raw_bytes > 0 {
        raw_bytes as f64 / bytes.len() as f64
    } else {
        1.0
    };
    ColumnarEncodeResult {
        bytes,
        event_count: events.len(),
        template_count: dict_templates.len(),
        raw_ndjson_bytes: raw_bytes,
        compression_ratio: ratio,
    }
}

pub fn decode_columnar(payload: &[u8]) -> Result<Vec<LogEvent>, String> {
    if payload.len() < LFCOL_MAGIC.len() || &payload[..LFCOL_MAGIC.len()] != LFCOL_MAGIC {
        return Err("Invalid .lfcol columnar header.".into());
    }
    let inner = &payload[LFCOL_MAGIC.len()..];
    let decompressed;
    let body_bytes = if inner.len() >= 2 && inner[0] == 0x1F && inner[1] == 0x8B {
        decompressed = crate::gzip::gzip_decompress(inner, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES)?;
        decompressed.as_slice()
    } else {
        inner
    };
    let body = std::str::from_utf8(body_bytes).map_err(|e| e.to_string())?;
    let root = parse_json(body)?;

    let str_dict = |key: &str| -> Vec<String> {
        root.get_ci(key)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default()
    };

    let d_tpl = str_dict("dictTemplates");
    let d_log = str_dict("dictLoggers");
    let d_mac = str_dict("dictMachines");
    let d_run = str_dict("dictRuns");
    let d_stg = str_dict("dictStages");

    let base_ts = root
        .get_ci("baseTimestampMs")
        .or_else(|| root.get_ci("baseTs"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let seqs = root
        .get_ci("sequenceIds")
        .or_else(|| root.get_ci("seqs"))
        .and_then(|v| v.as_array())
        .ok_or("Missing seqs")?;
    let delta_ts = root
        .get_ci("deltaTimestampMs")
        .or_else(|| root.get_ci("deltaTs"))
        .and_then(|v| v.as_array())
        .ok_or("Missing deltaTs")?;
    let levels = root.get_ci("levels").and_then(|v| v.as_array()).ok_or("Missing levels")?;
    let tpl_ids = root
        .get_ci("templateIds")
        .or_else(|| root.get_ci("tplIds"))
        .and_then(|v| v.as_array())
        .ok_or("Missing tplIds")?;
    let tpl_vars = root
        .get_ci("templateVars")
        .or_else(|| root.get_ci("tplVars"))
        .and_then(|v| v.as_array())
        .ok_or("Missing tplVars")?;
    let log_ids = root
        .get_ci("loggerIds")
        .or_else(|| root.get_ci("logIds"))
        .and_then(|v| v.as_array())
        .ok_or("Missing logIds")?;
    let mac_ids = root
        .get_ci("machineIds")
        .or_else(|| root.get_ci("macIds"))
        .and_then(|v| v.as_array())
        .ok_or("Missing macIds")?;
    let run_ids = root
        .get_ci("runIds")
        .and_then(|v| v.as_array())
        .ok_or("Missing runIds")?;
    let stg_ids = root
        .get_ci("stageIds")
        .or_else(|| root.get_ci("stgIds"))
        .and_then(|v| v.as_array())
        .ok_or("Missing stgIds")?;
    let elapseds = root
        .get_ci("elapsedMs")
        .or_else(|| root.get_ci("elapseds"))
        .and_then(|v| v.as_array())
        .ok_or("Missing elapseds")?;
    let exceptions = root.get_ci("exceptions").and_then(|v| v.as_array()).ok_or("Missing exceptions")?;
    let props = root
        .get_ci("propertiesJson")
        .or_else(|| root.get_ci("props"))
        .and_then(|v| v.as_array())
        .ok_or("Missing props")?;

    let count = seqs.len();
    if delta_ts.len() < count
        || levels.len() < count
        || tpl_ids.len() < count
        || tpl_vars.len() < count
        || log_ids.len() < count
        || mac_ids.len() < count
        || run_ids.len() < count
        || stg_ids.len() < count
        || elapseds.len() < count
        || exceptions.len() < count
        || props.len() < count
    {
        return Err("Mismatched column lengths in .lfcol payload.".into());
    }

    let mut ts = base_ts;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let delta = delta_ts[i].as_i64().unwrap_or(0);
        ts = ts
            .checked_add(delta)
            .ok_or_else(|| "Timestamp delta overflow in .lfcol payload.".to_string())?;
        let t_idx = tpl_ids[i].as_i64().unwrap_or(-1);
        let tpl = if t_idx == -1 {
            ""
        } else if t_idx >= 0 && (t_idx as usize) < d_tpl.len() {
            d_tpl[t_idx as usize].as_str()
        } else {
            return Err("Template dictionary index out of range.".into());
        };
        let vars: Vec<String> = tpl_vars[i]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let lookup_checked = |ids: &[JsonValue], dict: &[String]| -> Result<Option<String>, String> {
            let idx = ids[i].as_i64().unwrap_or(-1);
            if idx == -1 {
                Ok(None)
            } else if idx >= 0 && (idx as usize) < dict.len() {
                Ok(Some(dict[idx as usize].clone()))
            } else {
                Err("Column dictionary index out of range.".into())
            }
        };

        let lvl = match &levels[i] {
            JsonValue::Int(n) => match n {
                0 => LogSeverity::Trace,
                1 => LogSeverity::Debug,
                2 => LogSeverity::Info,
                3 => LogSeverity::Warn,
                4 => LogSeverity::Error,
                5 => LogSeverity::Fatal,
                _ => LogSeverity::Info,
            },
            JsonValue::Str(s) => LogSeverity::parse(s).unwrap_or(LogSeverity::Info),
            _ => LogSeverity::Info,
        };

        let evt_props = match &props[i] {
            JsonValue::Object(map) => map.clone(),
            JsonValue::Str(s) if !s.trim().is_empty() => parse_json(s)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            _ => BTreeMap::new(),
        };

        out.push(LogEvent {
            sequence_id: seqs[i].as_i64().unwrap_or(0).max(0) as u64,
            timestamp_utc: epoch_ms_to_iso(ts),
            timestamp_epoch_ms: ts,
            level: lvl,
            message: reconstruct_message(tpl, &vars),
            logger: lookup_checked(log_ids, &d_log)?.unwrap_or_else(|| "Default".into()),
            machine: lookup_checked(mac_ids, &d_mac)?.unwrap_or_else(|| "LOCAL".into()),
            run_id: lookup_checked(run_ids, &d_run)?,
            stage: lookup_checked(stg_ids, &d_stg)?,
            elapsed_ms: elapseds[i].as_f64(),
            exception: exceptions[i].as_str().map(|s| s.to_string()),
            properties: evt_props,
            ..LogEvent::default()
        });
    }
    Ok(out)
}

// ============================================================================
// 3. EWMA CHANGE-POINT ANOMALY DETECTOR + BM25 SIMILARITY + INVESTIGATOR
// ============================================================================

pub fn detect_change_points(events: &[LogEvent], z_threshold: f64, min_warmup: usize) -> JsonValue {
    let mut series: BTreeMap<(String, String), Vec<(&LogEvent, f64)>> = BTreeMap::new();
    for evt in events {
        let scope = evt
            .stage
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&evt.logger)
            .to_string();
        if let Some(ms) = evt.elapsed_ms {
            if ms.is_finite() {
                series.entry(("ElapsedMs".into(), scope.clone())).or_default().push((evt, ms));
            }
        }
        for (k, v) in &evt.properties {
            if let Some(obj) = v.as_object() {
                if let Some(si) = obj.get("siValue").and_then(|x| x.as_f64()) {
                    if si.is_finite() {
                        series.entry((k.clone(), scope.clone())).or_default().push((evt, si));
                    }
                }
            }
        }
    }

    let alpha = 0.25_f64;
    let mut found: Vec<(f64, JsonValue)> = Vec::new();
    for ((metric, scope), pts) in series {
        if pts.len() <= min_warmup {
            continue;
        }
        let mut mean = pts[0].1;
        let mut var = 0.0_f64;
        for (i, &(evt, x)) in pts.iter().enumerate().skip(1) {
            let diff = x - mean;
            let std = var.max(1e-6).sqrt();
            if i >= min_warmup {
                let z = diff.abs() / std;
                if z >= z_threshold && diff.abs() > 1e-4 {
                    let mut o = BTreeMap::new();
                    o.insert("metric".into(), JsonValue::Str(metric.clone()));
                    o.insert("scope".into(), JsonValue::Str(scope.clone()));
                    o.insert("sequenceId".into(), JsonValue::Int(evt.sequence_id as i64));
                    o.insert("timestampUtc".into(), JsonValue::Str(evt.timestamp_utc.clone()));
                    o.insert("observedValue".into(), JsonValue::Float(x));
                    o.insert("baselineMean".into(), JsonValue::Float((mean * 10000.0).round() / 10000.0));
                    o.insert("baselineStdDev".into(), JsonValue::Float((std * 10000.0).round() / 10000.0));
                    o.insert("zScore".into(), JsonValue::Float((z * 100.0).round() / 100.0));
                    o.insert("message".into(), JsonValue::Str(evt.message.clone()));
                    found.push((z, JsonValue::Object(o)));
                }
            }
            mean += alpha * diff;
            var = (1.0 - alpha) * (var + alpha * diff * diff);
        }
    }

    found.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    JsonValue::Array(found.into_iter().take(30).map(|x| x.1).collect())
}

fn tokenize_words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn trigrams(s: &str) -> HashSet<String> {
    let lower: Vec<char> = s.to_ascii_lowercase().chars().collect();
    let mut set = HashSet::new();
    for w in lower.windows(3) {
        if set.len() >= 128 {
            break;
        }
        set.insert(w.iter().collect());
    }
    set
}

pub fn find_similar_events(events: &[LogEvent], target_seq: u64, top_k: usize) -> JsonValue {
    let Some(target) = events.iter().find(|e| e.sequence_id == target_seq) else {
        return JsonValue::Array(Vec::new());
    };
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut docs = Vec::with_capacity(events.len());
    let mut total_len = 0usize;

    for e in events {
        let text = format!(
            "{} {} {} {}",
            e.logger,
            e.stage.as_deref().unwrap_or(""),
            e.message,
            e.exception.as_deref().unwrap_or("")
        );
        let words = tokenize_words(&text);
        let len = words.len().max(1);
        let mut tf: HashMap<String, usize> = HashMap::new();
        for w in words {
            *tf.entry(w).or_insert(0) += 1;
        }
        for k in tf.keys() {
            *df.entry(k.clone()).or_insert(0) += 1;
        }
        let tris = trigrams(&e.message);
        total_len += len;
        docs.push((e, tf, tris, len));
    }

    let n = docs.len() as f64;
    let avg_dl = (total_len as f64 / n.max(1.0)).max(1.0);
    let target_tf = &docs.iter().find(|d| d.0.sequence_id == target_seq).unwrap().1;
    let target_tris = trigrams(&target.message);

    let mut max_bm25 = 1e-9_f64;
    let mut raw_scores = Vec::new();
    for (evt, tf, tris, len) in &docs {
        if evt.sequence_id == target_seq {
            continue;
        }
        let mut bm25 = 0.0_f64;
        for q in target_tf.keys() {
            if let Some(&f) = tf.get(q) {
                let df_val = *df.get(q).unwrap_or(&1) as f64;
                let idf = (1.0 + (n - df_val + 0.5) / (df_val + 0.5)).ln();
                let f64_f = f as f64;
                bm25 += idf * ((f64_f * 2.5) / (f64_f + 1.5 * (0.25 + 0.75 * (*len as f64 / avg_dl))));
            }
        }
        if bm25 > max_bm25 {
            max_bm25 = bm25;
        }
        let inter = target_tris.intersection(tris).count() as f64;
        let union = target_tris.union(tris).count().max(1) as f64;
        let jacc = inter / union;
        raw_scores.push((*evt, bm25, jacc));
    }

    let mut ranked: Vec<(f64, JsonValue)> = raw_scores
        .into_iter()
        .filter_map(|(evt, bm25, jacc)| {
            let blend = 0.65 * (bm25 / max_bm25) + 0.35 * jacc;
            if blend <= 0.05 {
                return None;
            }
            let mut o = BTreeMap::new();
            o.insert("sequenceId".into(), JsonValue::Int(evt.sequence_id as i64));
            o.insert("score".into(), JsonValue::Float((blend * 10000.0).round() / 10000.0));
            o.insert("level".into(), JsonValue::Str(evt.level.as_str().into()));
            o.insert("logger".into(), JsonValue::Str(evt.logger.clone()));
            if let Some(ref st) = evt.stage {
                o.insert("stage".into(), JsonValue::Str(st.clone()));
            }
            o.insert("message".into(), JsonValue::Str(evt.message.clone()));
            Some((blend, JsonValue::Object(o)))
        })
        .collect();

    ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    JsonValue::Array(ranked.into_iter().take(top_k.max(1)).map(|x| x.1).collect())
}

pub fn investigate_incident(events: &[LogEvent]) -> JsonValue {
    let errors = events.iter().filter(|e| e.level == LogSeverity::Error).count();
    let fatals = events.iter().filter(|e| e.level == LogSeverity::Fatal).count();
    let cps = detect_change_points(events, 2.5, 4);

    let mut err_levels = HashSet::new();
    err_levels.insert(LogSeverity::Error);
    err_levels.insert(LogSeverity::Fatal);
    let err_filter = LogFilter {
        levels: Some(err_levels),
        ..LogFilter::default()
    };
    let bubble = analyze_bubbleup(events, Some(&err_filter), None, 6);
    let pats = mine_patterns(events, 25);

    let mut summary = format!("Analyzed {} events ({errors} errors, {fatals} fatals).", events.len());
    if let Some(first_cp) = cps.as_array().and_then(|a| a.first()) {
        let metric = first_cp.get_ci("metric").and_then(|v| v.as_str()).unwrap_or("-");
        let scope = first_cp.get_ci("scope").and_then(|v| v.as_str()).unwrap_or("-");
        let z = first_cp.get_ci("zScore").and_then(|v| v.as_f64()).unwrap_or(0.0);
        summary.push_str(&format!(" Top change-point: {metric} in '{scope}' (z={z:.1})."));
    }
    if let Some(dim) = bubble.get_ci("dimensions").and_then(|v| v.as_array()).and_then(|a| a.first()) {
        let field = dim.get_ci("field").and_then(|v| v.as_str()).unwrap_or("-");
        if let Some(td) = dim.get_ci("topDeltas").and_then(|v| v.as_array()).and_then(|a| a.first()) {
            let val = td.get_ci("value").and_then(|v| v.as_str()).unwrap_or("-");
            summary.push_str(&format!(" Top BubbleUp driver: {field}='{val}'."));
        }
    }

    let mut o = BTreeMap::new();
    o.insert("totalEvents".into(), JsonValue::Int(events.len() as i64));
    o.insert("errorCount".into(), JsonValue::Int(errors as i64));
    o.insert("fatalCount".into(), JsonValue::Int(fatals as i64));
    o.insert("changePoints".into(), cps);
    o.insert(
        "topRootCauseDimensions".into(),
        bubble.get_ci("dimensions").cloned().unwrap_or(JsonValue::Array(Vec::new())),
    );
    o.insert("emergingPatterns".into(), pats);
    o.insert("executiveSummary".into(), JsonValue::Str(summary));
    JsonValue::Object(o)
}

// ============================================================================
// 4. BINARY-FRAMED SHARED-MEMORY RING BUFFER TRANSPORT
// ============================================================================

const SHM_HEADER_BYTES: u64 = 64;
const SHM_MAGIC: u32 = 0x4D52464C; // "LFRM"

pub struct SharedMemoryRingTransport {
    file: File,
    ring_capacity: u64,
    backing_path: std::path::PathBuf,
}

impl SharedMemoryRingTransport {
    pub fn create_or_open(path: &Path, ring_capacity: u64) -> io::Result<Self> {
        const SHM_MAX_CAPACITY: u64 = 256 * 1024 * 1024;
        let mut cap = ring_capacity.clamp(4096, SHM_MAX_CAPACITY);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().read(true).write(true).create(true).open(path)?;
        let total = SHM_HEADER_BYTES
            .checked_add(cap)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SHM capacity overflow"))?;
        if file.metadata()?.len() < total {
            file.set_len(total)?;
        }
        let mut hdr = [0u8; 32];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        if magic != SHM_MAGIC {
            let mut init = [0u8; 64];
            init[0..4].copy_from_slice(&SHM_MAGIC.to_le_bytes());
            init[4..8].copy_from_slice(&1u32.to_le_bytes());
            init[8..16].copy_from_slice(&cap.to_le_bytes());
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&init)?;
            file.flush()?;
        } else {
            let header_cap = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            let file_len = file.metadata()?.len();
            if !(4096..=SHM_MAX_CAPACITY).contains(&header_cap)
                || SHM_HEADER_BYTES.checked_add(header_cap).map_or(true, |req| req > file_len)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid SHM header capacity: {header_cap}"),
                ));
            }
            cap = header_cap;
        }

        Ok(Self {
            file,
            ring_capacity: cap,
            backing_path: path.to_path_buf(),
        })
    }

    pub fn backing_path(&self) -> &Path {
        &self.backing_path
    }

    pub fn try_write_utf8(&mut self, text: &str) -> io::Result<bool> {
        let payload = text.as_bytes();
        let frame_len = 4 + payload.len() as u64;
        if frame_len >= self.ring_capacity {
            return Ok(false);
        }
        let (write_pos, read_pos) = self.read_cursors()?;
        if write_pos < read_pos {
            return Ok(false);
        }
        if (write_pos - read_pos) + frame_len > self.ring_capacity {
            return Ok(false);
        }
        self.write_circular(write_pos, &(payload.len() as u32).to_le_bytes())?;
        self.write_circular(write_pos + 4, payload)?;
        self.file.seek(SeekFrom::Start(16))?;
        self.file.write_all(&(write_pos + frame_len).to_le_bytes())?;
        self.file.flush()?;
        Ok(true)
    }

    pub fn drain_into_store(&mut self, store: &LogEventStore, max_frames: usize) -> io::Result<usize> {
        let (write_pos, mut read_pos) = self.read_cursors()?;
        let mut count = 0usize;
        let mut len_buf = [0u8; 4];
        while count < max_frames && read_pos + 4 <= write_pos {
            self.read_circular(read_pos, &mut len_buf)?;
            let len = u32::from_le_bytes(len_buf) as u64;
            if len == 0 || len > self.ring_capacity || read_pos + 4 + len > write_pos {
                break;
            }
            let mut payload = vec![0u8; len as usize];
            self.read_circular(read_pos + 4, &mut payload)?;
            read_pos += 4 + len;
            let text = String::from_utf8_lossy(&payload);
            for evt in parse_payload(&text) {
                store.append(evt);
            }
            count += 1;
        }
        if count > 0 {
            self.file.seek(SeekFrom::Start(24))?;
            self.file.write_all(&read_pos.to_le_bytes())?;
            self.file.flush()?;
        }
        Ok(count)
    }

    fn read_cursors(&mut self) -> io::Result<(u64, u64)> {
        let mut b = [0u8; 16];
        self.file.seek(SeekFrom::Start(16))?;
        self.file.read_exact(&mut b)?;
        Ok((
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
        ))
    }

    fn write_circular(&mut self, logical_pos: u64, src: &[u8]) -> io::Result<()> {
        let offset = logical_pos % self.ring_capacity;
        let first = src.len().min((self.ring_capacity - offset) as usize);
        self.file.seek(SeekFrom::Start(SHM_HEADER_BYTES + offset))?;
        self.file.write_all(&src[..first])?;
        if first < src.len() {
            self.file.seek(SeekFrom::Start(SHM_HEADER_BYTES))?;
            self.file.write_all(&src[first..])?;
        }
        Ok(())
    }

    fn read_circular(&mut self, logical_pos: u64, dst: &mut [u8]) -> io::Result<()> {
        let offset = logical_pos % self.ring_capacity;
        let first = dst.len().min((self.ring_capacity - offset) as usize);
        self.file.seek(SeekFrom::Start(SHM_HEADER_BYTES + offset))?;
        self.file.read_exact(&mut dst[..first])?;
        if first < dst.len() {
            self.file.seek(SeekFrom::Start(SHM_HEADER_BYTES))?;
            self.file.read_exact(&mut dst[first..])?;
        }
        Ok(())
    }
}

// ============================================================================
// 5. INCIDENT DVR / TIME-TRAVEL REPLAYER (.lfpack / .lfcol / .ndjson)
// ============================================================================

pub fn load_replay_events(path: &Path) -> Result<Vec<LogEvent>, String> {
    let raw = fs::read(path).map_err(|e| format!("Failed to read replay file: {e}"))?;
    let lower = path.display().to_string().to_ascii_lowercase();
    if lower.ends_with(".lfcol") {
        return decode_columnar(&raw);
    }
    if lower.ends_with(".lfpack") || lower.ends_with(".zip") {
        return load_events_from_zip_bytes(&raw);
    }
    if lower.ends_with(".gz") {
        let decomp = crate::gzip::gzip_decompress(&raw, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES)?;
        let text = String::from_utf8_lossy(&decomp);
        return Ok(text.lines().flat_map(parse_payload).collect());
    }
    let text = String::from_utf8_lossy(&raw);
    Ok(text.lines().flat_map(parse_payload).collect())
}

pub fn load_events_from_zip_bytes(raw: &[u8]) -> Result<Vec<LogEvent>, String> {
    if let Some(ndjson) = extract_zip_entry(raw, "events.ndjson")? {
        let text = String::from_utf8_lossy(&ndjson);
        return Ok(text.lines().flat_map(parse_payload).collect());
    }
    Err("No events.ndjson entry found in .lfpack archive.".into())
}

pub fn extract_zip_entry(zip_bytes: &[u8], target_name: &str) -> Result<Option<Vec<u8>>, String> {
    // 1. Try Central Directory first (handles bit 3 data descriptors written by .NET ZipArchive)
    if let Some(eocd_pos) = find_eocd(zip_bytes) {
        let cd_offset = u32::from_le_bytes(zip_bytes[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
        let cd_entries = u16::from_le_bytes([zip_bytes[eocd_pos + 10], zip_bytes[eocd_pos + 11]]) as usize;
        let mut p = cd_offset;
        for _ in 0..cd_entries {
            if p + 46 > zip_bytes.len() || &zip_bytes[p..p + 4] != b"PK\x01\x02" {
                break;
            }
            let method = u16::from_le_bytes([zip_bytes[p + 10], zip_bytes[p + 11]]);
            let comp_sz = u32::from_le_bytes(zip_bytes[p + 20..p + 24].try_into().unwrap()) as usize;
            let name_len = u16::from_le_bytes([zip_bytes[p + 28], zip_bytes[p + 29]]) as usize;
            let extra_len = u16::from_le_bytes([zip_bytes[p + 30], zip_bytes[p + 31]]) as usize;
            let comment_len = u16::from_le_bytes([zip_bytes[p + 32], zip_bytes[p + 33]]) as usize;
            let local_off = u32::from_le_bytes(zip_bytes[p + 42..p + 46].try_into().unwrap()) as usize;
            if p + 46 + name_len > zip_bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&zip_bytes[p + 46..p + 46 + name_len]);
            if name.eq_ignore_ascii_case(target_name) {
                if local_off + 30 > zip_bytes.len() || &zip_bytes[local_off..local_off + 4] != b"PK\x03\x04" {
                    return Err("Corrupt ZIP local file header.".into());
                }
                let l_name_len = u16::from_le_bytes([zip_bytes[local_off + 26], zip_bytes[local_off + 27]]) as usize;
                let l_extra_len = u16::from_le_bytes([zip_bytes[local_off + 28], zip_bytes[local_off + 29]]) as usize;
                let data_start = local_off + 30 + l_name_len + l_extra_len;
                let data_end = data_start.checked_add(comp_sz).ok_or("ZIP entry size overflow.")?;
                if data_end > zip_bytes.len() {
                    return Err("Truncated ZIP entry payload.".into());
                }
                let slice = &zip_bytes[data_start..data_end];
                return match method {
                    0 => Ok(Some(slice.to_vec())),
                    8 => crate::gzip::deflate_decompress(slice, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES).map(Some),
                    other => Err(format!("Unsupported ZIP compression method: {other}")),
                };
            }
            p += 46 + name_len + extra_len + comment_len;
        }
        return Ok(None);
    }

    // 2. Fallback linear local header scan
    let mut pos = 0usize;
    while pos + 30 <= zip_bytes.len() {
        if &zip_bytes[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        let method = u16::from_le_bytes([zip_bytes[pos + 8], zip_bytes[pos + 9]]);
        let comp_sz = u32::from_le_bytes(zip_bytes[pos + 18..pos + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([zip_bytes[pos + 26], zip_bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[pos + 28], zip_bytes[pos + 29]]) as usize;
        let data_start = pos + 30 + name_len + extra_len;
        let Some(data_end) = data_start.checked_add(comp_sz) else { break };
        if data_end > zip_bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&zip_bytes[pos + 30..pos + 30 + name_len]);
        if name.eq_ignore_ascii_case(target_name) {
            let slice = &zip_bytes[data_start..data_end];
            return match method {
                0 => Ok(Some(slice.to_vec())),
                8 => crate::gzip::deflate_decompress(slice, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES).map(Some),
                other => Err(format!("Unsupported ZIP compression method: {other}")),
            };
        }
        pos = data_end;
    }
    Ok(None)
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(65557);
    for i in (min_pos..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            return Some(i);
        }
    }
    None
}

pub fn replay_into_store(
    path: &Path,
    store: &LogEventStore,
    speed_multiplier: f64,
    max_events: Option<usize>,
) -> Result<(usize, usize), String> {
    let events = load_replay_events(path)?;
    let total = events.len();
    let limit = max_events.map(|m| m.min(total)).unwrap_or(total);
    let mut prev_ms: Option<i64> = None;
    let mut replayed = 0usize;
    for mut evt in events.into_iter().take(limit) {
        if speed_multiplier > 0.0 {
            if let Some(p) = prev_ms {
                let delta = ((evt.timestamp_epoch_ms - p) as f64) / speed_multiplier;
                if delta > 1.0 {
                    thread::sleep(Duration::from_millis(delta.min(2000.0) as u64));
                }
            }
        }
        prev_ms = Some(evt.timestamp_epoch_ms);
        evt.sequence_id = 0;
        store.append(evt);
        replayed += 1;
    }
    Ok((total, replayed))
}
