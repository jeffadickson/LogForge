//! Canonical LogEvent, LogSeverity, and LogArtifact models matching the .NET LogForge schema.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogSeverity {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
}

impl LogSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            LogSeverity::Trace => "Trace",
            LogSeverity::Debug => "Debug",
            LogSeverity::Info => "Info",
            LogSeverity::Warn => "Warn",
            LogSeverity::Error => "Error",
            LogSeverity::Fatal => "Fatal",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            LogSeverity::Trace => "TRC",
            LogSeverity::Debug => "DBG",
            LogSeverity::Info => "INF",
            LogSeverity::Warn => "WRN",
            LogSeverity::Error => "ERR",
            LogSeverity::Fatal => "FTL",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TRACE" | "TRC" | "FINEST" | "FINER" | "VERBOSE" | "VRB" => Some(LogSeverity::Trace),
            "DEBUG" | "DBG" | "FINE" => Some(LogSeverity::Debug),
            "INFO" | "INFORMATION" | "INF" => Some(LogSeverity::Info),
            "WARN" | "WARNING" | "WRN" => Some(LogSeverity::Warn),
            "ERROR" | "ERR" | "SEVERE" => Some(LogSeverity::Error),
            "FATAL" | "CRITICAL" | "CRIT" | "FTL" | "EMERGENCY" => Some(LogSeverity::Fatal),
            other => match other.parse::<u8>().ok() {
                Some(0) => Some(LogSeverity::Trace),
                Some(1) => Some(LogSeverity::Debug),
                Some(2) => Some(LogSeverity::Info),
                Some(3) => Some(LogSeverity::Warn),
                Some(4) => Some(LogSeverity::Error),
                Some(5) => Some(LogSeverity::Fatal),
                _ => None,
            },
        }
    }

    pub fn all() -> [LogSeverity; 6] {
        [
            LogSeverity::Trace,
            LogSeverity::Debug,
            LogSeverity::Info,
            LogSeverity::Warn,
            LogSeverity::Error,
            LogSeverity::Fatal,
        ]
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogArtifact {
    pub kind: String,
    pub path: String,
    pub label: Option<String>,
    pub mime_type: Option<String>,
}

impl LogArtifact {
    pub const KIND_SCREENSHOT: &'static str = "screenshot";
    pub const KIND_PLAYWRIGHT_TRACE: &'static str = "playwright_trace";
    pub const KIND_FILE: &'static str = "file";
    pub const KIND_URL: &'static str = "url";

    pub fn infer_mime_type(kind: &str, path: &str) -> &'static str {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".png") {
            "image/png"
        } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
            "image/jpeg"
        } else if lower.ends_with(".webp") {
            "image/webp"
        } else if lower.ends_with(".gif") {
            "image/gif"
        } else if lower.ends_with(".svg") {
            "image/svg+xml"
        } else if lower.ends_with(".zip") {
            "application/zip"
        } else if lower.ends_with(".json") || lower.ends_with(".ndjson") {
            "application/json"
        } else if lower.ends_with(".txt") || lower.ends_with(".log") {
            "text/plain"
        } else if kind == Self::KIND_SCREENSHOT {
            "image/png"
        } else if kind == Self::KIND_PLAYWRIGHT_TRACE {
            "application/zip"
        } else {
            "application/octet-stream"
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("kind".into(), JsonValue::Str(self.kind.clone()));
        obj.insert("path".into(), JsonValue::Str(self.path.clone()));
        if let Some(ref lbl) = self.label {
            obj.insert("label".into(), JsonValue::Str(lbl.clone()));
        }
        if let Some(ref mime) = self.mime_type {
            obj.insert("mimeType".into(), JsonValue::Str(mime.clone()));
        }
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct LogEvent {
    pub sequence_id: u64,
    pub timestamp_utc: String,
    pub timestamp_epoch_ms: i64,
    pub level: LogSeverity,
    pub logger: String,
    pub message: String,
    pub exception: Option<String>,
    pub run_id: Option<String>,
    pub machine: String,
    pub application: Option<String>,
    pub process_id: Option<i64>,
    pub thread_id: Option<String>,
    pub stage: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub properties: BTreeMap<String, JsonValue>,
    pub artifacts: Vec<LogArtifact>,
}

impl Default for LogEvent {
    fn default() -> Self {
        let (ts, ms) = now_utc_iso_and_ms();
        Self {
            sequence_id: 0,
            timestamp_utc: ts,
            timestamp_epoch_ms: ms,
            level: LogSeverity::Info,
            logger: "App".to_string(),
            message: String::new(),
            exception: None,
            run_id: None,
            machine: default_machine_name(),
            application: None,
            process_id: None,
            thread_id: None,
            stage: None,
            elapsed_ms: None,
            properties: BTreeMap::new(),
            artifacts: Vec::new(),
        }
    }
}

impl LogEvent {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("sequenceId".into(), JsonValue::Int(self.sequence_id as i64));
        obj.insert("timestampUtc".into(), JsonValue::Str(self.timestamp_utc.clone()));
        obj.insert("level".into(), JsonValue::Str(self.level.as_str().to_string()));
        obj.insert("logger".into(), JsonValue::Str(self.logger.clone()));
        obj.insert("message".into(), JsonValue::Str(self.message.clone()));
        if let Some(ref ex) = self.exception {
            obj.insert("exception".into(), JsonValue::Str(ex.clone()));
        }
        if let Some(ref run) = self.run_id {
            obj.insert("runId".into(), JsonValue::Str(run.clone()));
        }
        obj.insert("machine".into(), JsonValue::Str(self.machine.clone()));
        if let Some(ref app) = self.application {
            obj.insert("application".into(), JsonValue::Str(app.clone()));
        }
        if let Some(pid) = self.process_id {
            obj.insert("processId".into(), JsonValue::Int(pid));
        }
        if let Some(ref tid) = self.thread_id {
            if let Ok(num) = tid.parse::<i64>() {
                obj.insert("threadId".into(), JsonValue::Int(num));
            }
        }
        if let Some(ref st) = self.stage {
            obj.insert("stage".into(), JsonValue::Str(st.clone()));
        }
        if let Some(ms) = self.elapsed_ms {
            obj.insert("elapsedMs".into(), JsonValue::Float(ms));
        }
        obj.insert("properties".into(), JsonValue::Object(self.properties.clone()));
        obj.insert(
            "artifacts".into(),
            JsonValue::Array(self.artifacts.iter().map(|a| a.to_json_value()).collect()),
        );
        JsonValue::Object(obj)
    }

    pub fn to_ndjson_line(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_value(val: &JsonValue) -> Option<Self> {
        let _ = val.as_object()?;
        let mut evt = LogEvent::default();

        if let Some(seq) = get_any(val, &["sequenceId", "sequence_id"]).and_then(|v| v.as_i64()) {
            if seq > 0 {
                evt.sequence_id = seq as u64;
            }
        }

        if let Some(ts_s) = get_str_any(val, &["timestampUtc", "timestamp", "ts", "@t", "time"]) {
            evt.timestamp_utc = ts_s.to_string();
            if let Some(ms) = parse_iso_to_epoch_ms(ts_s) {
                evt.timestamp_epoch_ms = ms;
            }
        }

        if let Some(lvl_val) = get_any(val, &["level", "lvl", "severity", "@l"]) {
            if let Some(s) = lvl_val.as_str() {
                evt.level = LogSeverity::parse(s).unwrap_or(LogSeverity::Info);
            } else if let Some(n) = lvl_val.as_i64() {
                evt.level = LogSeverity::parse(&n.to_string()).unwrap_or(LogSeverity::Info);
            }
        }

        if let Some(lgr) = get_str_any(val, &["logger", "category", "source", "sourceContext"]) {
            if !lgr.trim().is_empty() {
                evt.logger = lgr.to_string();
            }
        }

        if let Some(msg) = get_str_any(val, &["message", "msg", "@m", "@mt"]) {
            evt.message = msg.to_string();
        }

        evt.exception = get_str_any(val, &["exception", "ex", "error", "@x"]).map(|s| s.to_string());
        evt.run_id = get_str_any(val, &["runId", "run_id", "run"]).map(|s| s.to_string());
        if let Some(m) = get_str_any(val, &["machine", "host", "hostname"]) {
            if !m.trim().is_empty() {
                evt.machine = m.to_string();
            }
        }
        evt.application = get_str_any(val, &["application", "app", "service", "serviceName"])
            .map(|s| s.to_string());
        evt.stage = get_str_any(val, &["stage", "phase"]).map(|s| s.to_string());
        evt.process_id = get_any(val, &["processId", "pid", "process_id"]).and_then(|v| v.as_i64());
        evt.thread_id = get_any(val, &["threadId", "tid", "thread_id"]).map(|v| v.to_display_string());
        evt.elapsed_ms = get_any(val, &["elapsedMs", "elapsed_ms", "durationMs", "duration_ms"])
            .and_then(|v| v.as_f64());

        if let Some(props_val) = get_any(val, &["properties", "props", "fields", "attributes"]) {
            if let Some(obj) = props_val.as_object() {
                for (k, v) in obj {
                    evt.properties.insert(k.clone(), v.clone());
                }
            }
        }

        // Full Serilog CLEF support: @tr, @sp, @mt + root-level CLEF properties
        let is_clef = val.get_ci("@t").is_some()
            || val.get_ci("@mt").is_some()
            || val.get_ci("@l").is_some();
        if let Some(tr) = get_str_any(val, &["@tr", "traceId", "trace_id"]) {
            if !tr.trim().is_empty() {
                evt.properties.entry("TraceId".into()).or_insert_with(|| JsonValue::Str(tr.to_string()));
            }
        }
        if let Some(sp) = get_str_any(val, &["@sp", "spanId", "span_id"]) {
            if !sp.trim().is_empty() {
                evt.properties.entry("SpanId".into()).or_insert_with(|| JsonValue::Str(sp.to_string()));
            }
        }
        let clef_mt = get_str_any(val, &["@mt", "messageTemplate", "message_template"]).map(|s| s.to_string());
        if let Some(ref mt) = clef_mt {
            if !mt.trim().is_empty() {
                evt.properties.entry("MessageTemplate".into()).or_insert_with(|| JsonValue::Str(mt.clone()));
            }
        }
        if is_clef {
            if let Some(obj) = val.as_object() {
                for (k, v) in obj {
                    if !k.starts_with('@') && !is_canonical_envelope_field(k) {
                        evt.properties.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
            let has_rendered = get_str_any(val, &["message", "msg", "@m"]).is_some();
            if !has_rendered {
                if let Some(ref mt) = clef_mt {
                    evt.message = render_message_template(mt, &evt.properties);
                }
            }
        }

        if let Some(arts_val) = get_any(val, &["artifacts", "attachments"]) {
            if let Some(arr) = arts_val.as_array() {
                for item in arr {
                    if let Some(path) = get_str_any(item, &["path", "file", "url", "href"]) {
                        if !path.trim().is_empty() {
                            let kind = get_str_any(item, &["kind", "type"])
                                .map(|s| s.trim().to_ascii_lowercase())
                                .unwrap_or_else(|| LogArtifact::KIND_FILE.to_string());
                            let label = get_str_any(item, &["label", "name", "title"])
                                .map(|s| s.to_string());
                            let mime = get_str_any(item, &["mimeType", "mime_type", "contentType"])
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| {
                                    LogArtifact::infer_mime_type(&kind, path).to_string()
                                });
                            evt.artifacts.push(LogArtifact {
                                kind,
                                path: path.to_string(),
                                label,
                                mime_type: Some(mime),
                            });
                        }
                    }
                }
            }
        }

        Some(evt.normalize_promoted_fields())
    }

    pub fn normalize_promoted_fields(mut self) -> Self {
        if self.run_id.is_none() {
            self.run_id = prop_str(&self.properties, &["RunId", "run_id", "run"]);
        }
        if self.machine.trim().is_empty() {
            self.machine = prop_str(&self.properties, &["Machine", "machine", "Host", "host"])
                .unwrap_or_else(default_machine_name);
        }
        if self.application.is_none() {
            self.application = prop_str(
                &self.properties,
                &["Application", "application", "App", "app", "Service", "service.name"],
            );
        }
        if self.stage.is_none() {
            self.stage = prop_str(&self.properties, &["Stage", "stage", "Phase", "phase"]);
        }
        if self.elapsed_ms.is_none() {
            self.elapsed_ms = prop_f64(
                &self.properties,
                &["ElapsedMs", "elapsed_ms", "DurationMs", "duration_ms"],
            );
        }

        let mut seen: HashSet<String> = self
            .artifacts
            .iter()
            .map(|a| format!("{}|{}", a.kind.to_ascii_lowercase(), a.path.to_ascii_lowercase()))
            .collect();

        let mut try_add = |kind: &str, keys: &[&str], label: &str| {
            if let Some(p) = prop_str(&self.properties, keys) {
                let key = format!("{}|{}", kind.to_ascii_lowercase(), p.to_ascii_lowercase());
                if seen.insert(key) {
                    self.artifacts.push(LogArtifact {
                        kind: kind.to_string(),
                        mime_type: Some(LogArtifact::infer_mime_type(kind, &p).to_string()),
                        path: p,
                        label: Some(label.to_string()),
                    });
                }
            }
        };

        try_add(
            LogArtifact::KIND_SCREENSHOT,
            &["ScreenshotPath", "Screenshot", "screenshot_path", "screenshot", "ImagePath"],
            "Screenshot",
        );
        try_add(
            LogArtifact::KIND_PLAYWRIGHT_TRACE,
            &[
                "PlaywrightTrace",
                "TracePath",
                "PlaywrightTracePath",
                "trace_path",
                "playwright_trace",
            ],
            "Playwright Trace",
        );
        try_add(
            LogArtifact::KIND_FILE,
            &["ArtifactPath", "artifact_path"],
            "Artifact",
        );

        self
    }

    pub fn prop_ci(&self, key: &str) -> Option<&JsonValue> {
        if let Some(v) = self.properties.get(key) {
            return Some(v);
        }
        for (k, v) in &self.properties {
            if k.eq_ignore_ascii_case(key) {
                return Some(v);
            }
        }
        None
    }
}

fn get_any<'a>(val: &'a JsonValue, names: &[&str]) -> Option<&'a JsonValue> {
    for n in names {
        if let Some(v) = val.get_ci(n) {
            if !matches!(v, JsonValue::Null) {
                return Some(v);
            }
        }
    }
    None
}

fn get_str_any<'a>(val: &'a JsonValue, names: &[&str]) -> Option<&'a str> {
    for n in names {
        if let Some(v) = val.get_ci(n) {
            if let Some(s) = v.as_str() {
                return Some(s);
            }
        }
    }
    None
}

fn prop_str(props: &BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<String> {
    for key in keys {
        for (k, v) in props {
            if k.eq_ignore_ascii_case(key) {
                let s = v.to_display_string();
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn prop_f64(props: &BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<f64> {
    for key in keys {
        for (k, v) in props {
            if k.eq_ignore_ascii_case(key) {
                if let Some(n) = v.as_f64() {
                    return Some(n);
                }
                if let Some(s) = v.as_str() {
                    if let Ok(n) = s.trim().parse::<f64>() {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

pub fn default_machine_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "rust-host".to_string())
}

pub fn now_utc_iso_and_ms() -> (String, i64) {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let ms = dur.as_millis() as i64;
    (epoch_ms_to_iso(ms), ms)
}

pub fn epoch_ms_to_iso(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1000);
    let ms = epoch_ms.rem_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z")
}

pub fn parse_iso_to_epoch_ms(ts: &str) -> Option<i64> {
    // Expect YYYY-MM-DDTHH:MM:SS(.fff)Z
    let t = ts.trim();
    if t.len() < 19 {
        return None;
    }
    let year: i64 = t.get(0..4)?.parse().ok()?;
    let month: i64 = t.get(5..7)?.parse().ok()?;
    let day: i64 = t.get(8..10)?.parse().ok()?;
    let hour: i64 = t.get(11..13)?.parse().ok()?;
    let min: i64 = t.get(14..16)?.parse().ok()?;
    let sec: i64 = t.get(17..19)?.parse().ok()?;

    let mut ms: i64 = 0;
    if let Some(dot) = t.find('.') {
        let digits: String = t[dot + 1..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            let padded = format!("{digits:0<3}");
            ms = padded[..3].parse().unwrap_or(0);
        }
    }

    let days = days_from_civil(year, month, day);
    Some((days * 86400 + hour * 3600 + min * 60 + sec) * 1000 + ms)
}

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

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn is_canonical_envelope_field(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "sequenceid" | "sequence_id" | "timestamputc" | "timestamp" | "ts" | "time" |
        "level" | "lvl" | "severity" | "logger" | "category" | "source" | "sourcecontext" |
        "message" | "msg" | "messagetemplate" | "message_template" | "exception" | "ex" | "error" |
        "runid" | "run_id" | "run" | "machine" | "host" | "hostname" |
        "application" | "app" | "service" | "servicename" | "stage" | "phase" |
        "processid" | "pid" | "process_id" | "threadid" | "tid" | "thread_id" |
        "elapsedms" | "elapsed_ms" | "durationms" | "duration_ms" |
        "properties" | "props" | "fields" | "attributes" | "artifacts" | "attachments"
    )
}

fn render_message_template(template: &str, props: &BTreeMap<String, JsonValue>) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            if let Some(close_rel) = template[i + 1..].find('}') {
                let close = i + 1 + close_rel;
                let raw = template[i + 1..close].trim_start_matches('@').trim_start_matches('$');
                let name = raw.split([':', ',']).next().unwrap_or(raw).trim();
                if let Some((_, val)) = props.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                    out.push_str(&val.to_display_string());
                } else {
                    out.push_str(&template[i..=close]);
                }
                i = close + 1;
                continue;
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }
        let ch = template[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
