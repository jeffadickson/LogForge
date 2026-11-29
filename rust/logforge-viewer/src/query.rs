//! Structured query evaluator (with OR, -negation, regex:/.../, numeric predicates),
//! persistent SavedFilterStore, grouping, and Flagship live metrics/histograms.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::json::{parse_json, JsonValue};
use crate::model::{epoch_ms_to_iso, LogArtifact, LogEvent, LogSeverity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupByMode {
    None,
    RunId,
    Machine,
    MachineAndRun,
    Stage,
    Logger,
    Level,
}

impl GroupByMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupByMode::None => "None",
            GroupByMode::RunId => "RunId",
            GroupByMode::Machine => "Machine",
            GroupByMode::MachineAndRun => "MachineAndRun",
            GroupByMode::Stage => "Stage",
            GroupByMode::Logger => "Logger",
            GroupByMode::Level => "Level",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "runid" | "run_id" => GroupByMode::RunId,
            "machine" => GroupByMode::Machine,
            "machineandrun" => GroupByMode::MachineAndRun,
            "stage" => GroupByMode::Stage,
            "logger" => GroupByMode::Logger,
            "level" => GroupByMode::Level,
            _ => GroupByMode::None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            GroupByMode::None => GroupByMode::MachineAndRun,
            GroupByMode::MachineAndRun => GroupByMode::RunId,
            GroupByMode::RunId => GroupByMode::Machine,
            GroupByMode::Machine => GroupByMode::Stage,
            GroupByMode::Stage => GroupByMode::Logger,
            GroupByMode::Logger => GroupByMode::Level,
            GroupByMode::Level => GroupByMode::None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub levels: Option<HashSet<LogSeverity>>,
    pub run_id: Option<String>,
    pub machine: Option<String>,
    pub application: Option<String>,
    pub logger: Option<String>,
    pub stage: Option<String>,
    pub search_query: Option<String>,
    pub only_with_artifacts: bool,
    pub min_elapsed_ms: Option<f64>,
    pub since_epoch_ms: Option<i64>,
    pub group_by: GroupByMode,
}

impl Default for GroupByMode {
    fn default() -> Self {
        GroupByMode::None
    }
}

#[derive(Debug, Clone)]
pub struct SavedFilter {
    pub name: String,
    pub description: Option<String>,
    pub levels: Option<Vec<LogSeverity>>,
    pub run_id: Option<String>,
    pub machine: Option<String>,
    pub stage: Option<String>,
    pub search_query: Option<String>,
    pub only_with_artifacts: bool,
    pub min_elapsed_ms: Option<f64>,
    pub group_by: GroupByMode,
}

impl SavedFilter {
    pub fn to_log_filter(&self) -> LogFilter {
        LogFilter {
            levels: self
                .levels
                .as_ref()
                .filter(|v| !v.is_empty())
                .map(|v| v.iter().copied().collect()),
            run_id: self.run_id.clone(),
            machine: self.machine.clone(),
            application: None,
            logger: None,
            stage: self.stage.clone(),
            search_query: self.search_query.clone(),
            only_with_artifacts: self.only_with_artifacts,
            min_elapsed_ms: self.min_elapsed_ms,
            since_epoch_ms: None,
            group_by: self.group_by,
        }
    }

    pub fn from_log_filter(name: String, f: &LogFilter, description: Option<String>) -> Self {
        Self {
            name,
            description,
            levels: f.levels.as_ref().map(|s| s.iter().copied().collect()),
            run_id: f.run_id.clone(),
            machine: f.machine.clone(),
            stage: f.stage.clone(),
            search_query: f.search_query.clone(),
            only_with_artifacts: f.only_with_artifacts,
            min_elapsed_ms: f.min_elapsed_ms,
            group_by: f.group_by,
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("name".into(), JsonValue::Str(self.name.clone()));
        if let Some(ref d) = self.description {
            obj.insert("description".into(), JsonValue::Str(d.clone()));
        }
        if let Some(ref lvls) = self.levels {
            obj.insert(
                "levels".into(),
                JsonValue::Array(
                    lvls.iter()
                        .map(|l| JsonValue::Str(l.as_str().to_string()))
                        .collect(),
                ),
            );
        }
        if let Some(ref r) = self.run_id {
            obj.insert("runId".into(), JsonValue::Str(r.clone()));
        }
        if let Some(ref m) = self.machine {
            obj.insert("machine".into(), JsonValue::Str(m.clone()));
        }
        if let Some(ref s) = self.stage {
            obj.insert("stage".into(), JsonValue::Str(s.clone()));
        }
        if let Some(ref q) = self.search_query {
            obj.insert("searchQuery".into(), JsonValue::Str(q.clone()));
        }
        obj.insert("onlyWithArtifacts".into(), JsonValue::Bool(self.only_with_artifacts));
        if let Some(ms) = self.min_elapsed_ms {
            obj.insert("minElapsedMs".into(), JsonValue::Float(ms));
        }
        obj.insert("groupBy".into(), JsonValue::Str(self.group_by.as_str().to_string()));
        JsonValue::Object(obj)
    }

    pub fn from_json_value(v: &JsonValue) -> Option<Self> {
        let name = v.get_ci("name")?.as_str()?.trim().to_string();
        if name.is_empty() {
            return None;
        }
        let levels = v.get_ci("levels").and_then(|x| x.as_array()).map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().and_then(LogSeverity::parse))
                .collect::<Vec<_>>()
        });
        Some(Self {
            name,
            description: v.get_ci("description").and_then(|x| x.as_str()).map(|s| s.to_string()),
            levels,
            run_id: v.get_ci("runId").and_then(|x| x.as_str()).map(|s| s.to_string()),
            machine: v.get_ci("machine").and_then(|x| x.as_str()).map(|s| s.to_string()),
            stage: v.get_ci("stage").and_then(|x| x.as_str()).map(|s| s.to_string()),
            search_query: v.get_ci("searchQuery").and_then(|x| x.as_str()).map(|s| s.to_string()),
            only_with_artifacts: v
                .get_ci("onlyWithArtifacts")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            min_elapsed_ms: v.get_ci("minElapsedMs").and_then(|x| x.as_f64()),
            group_by: v
                .get_ci("groupBy")
                .and_then(|x| x.as_str())
                .map(GroupByMode::parse)
                .unwrap_or(GroupByMode::None),
        })
    }
}

pub struct SavedFilterStore {
    file_path: PathBuf,
    filters: Mutex<Vec<SavedFilter>>,
}

impl SavedFilterStore {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        let path = file_path.unwrap_or_else(default_filters_path);
        let store = Self {
            file_path: path,
            filters: Mutex::new(Vec::new()),
        };
        store.load_or_init();
        store
    }

    pub fn get_all(&self) -> Vec<SavedFilter> {
        self.filters.lock().unwrap().clone()
    }

    pub fn save(&self, filter: SavedFilter) {
        let mut guard = self.filters.lock().unwrap();
        if let Some(pos) = guard
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(&filter.name))
        {
            guard[pos] = filter;
        } else {
            guard.push(filter);
        }
        let _ = self.persist_locked(&guard);
    }

    pub fn delete(&self, name: &str) -> bool {
        let mut guard = self.filters.lock().unwrap();
        let before = guard.len();
        guard.retain(|f| !f.name.eq_ignore_ascii_case(name));
        let removed = guard.len() < before;
        if removed {
            let _ = self.persist_locked(&guard);
        }
        removed
    }

    fn load_or_init(&self) {
        let mut guard = self.filters.lock().unwrap();
        if self.file_path.exists() {
            if let Ok(raw) = fs::read_to_string(&self.file_path) {
                if let Ok(JsonValue::Array(arr)) = parse_json(&raw) {
                    let loaded: Vec<SavedFilter> =
                        arr.iter().filter_map(SavedFilter::from_json_value).collect();
                    if !loaded.is_empty() {
                        *guard = loaded;
                        return;
                    }
                }
            }
        }
        *guard = default_presets();
        let _ = self.persist_locked(&guard);
    }

    fn persist_locked(&self, list: &[SavedFilter]) -> std::io::Result<()> {
        if let Some(parent) = Path::new(&self.file_path).parent() {
            fs::create_dir_all(parent)?;
        }
        let json = JsonValue::Array(list.iter().map(|f| f.to_json_value()).collect()).to_pretty_json();
        fs::write(&self.file_path, json)
    }
}

fn default_filters_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("LogForge").join("filters-rust.json")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".config").join("logforge").join("filters-rust.json")
    } else {
        std::env::temp_dir().join("logforge_filters_rust.json")
    }
}

pub fn default_presets() -> Vec<SavedFilter> {
    vec![
        SavedFilter {
            name: "All Events".into(),
            description: Some("Show every incoming event across all levels".into()),
            levels: None,
            run_id: None,
            machine: None,
            stage: None,
            search_query: None,
            only_with_artifacts: false,
            min_elapsed_ms: None,
            group_by: GroupByMode::None,
        },
        SavedFilter {
            name: "Errors & Fatal".into(),
            description: Some("Errors, fatal events, and exceptions".into()),
            levels: Some(vec![LogSeverity::Error, LogSeverity::Fatal]),
            run_id: None,
            machine: None,
            stage: None,
            search_query: None,
            only_with_artifacts: false,
            min_elapsed_ms: None,
            group_by: GroupByMode::None,
        },
        SavedFilter {
            name: "Warnings & Errors".into(),
            description: Some("Warn, Error, and Fatal events".into()),
            levels: Some(vec![LogSeverity::Warn, LogSeverity::Error, LogSeverity::Fatal]),
            run_id: None,
            machine: None,
            stage: None,
            search_query: None,
            only_with_artifacts: false,
            min_elapsed_ms: None,
            group_by: GroupByMode::None,
        },
        SavedFilter {
            name: "Slow Stages (>500ms)".into(),
            description: Some("Operations exceeding 500ms".into()),
            levels: None,
            run_id: None,
            machine: None,
            stage: None,
            search_query: None,
            only_with_artifacts: false,
            min_elapsed_ms: Some(500.0),
            group_by: GroupByMode::None,
        },
        SavedFilter {
            name: "With Screenshots or Traces".into(),
            description: Some("Events carrying screenshot or Playwright trace artifacts".into()),
            levels: None,
            run_id: None,
            machine: None,
            stage: None,
            search_query: None,
            only_with_artifacts: true,
            min_elapsed_ms: None,
            group_by: GroupByMode::None,
        },
    ]
}

pub fn filter_events(events: &[LogEvent], filter: &LogFilter) -> Vec<LogEvent> {
    events
        .iter()
        .filter(|e| matches_filter(e, filter))
        .cloned()
        .collect()
}

pub fn matches_filter(evt: &LogEvent, filter: &LogFilter) -> bool {
    if let Some(ref lvls) = filter.levels {
        if !lvls.is_empty() && !lvls.contains(&evt.level) {
            return false;
        }
    }
    if let Some(ref r) = filter.run_id {
        if !r.trim().is_empty()
            && evt
                .run_id
                .as_deref()
                .map(|x| !x.eq_ignore_ascii_case(r))
                .unwrap_or(true)
        {
            return false;
        }
    }
    if let Some(ref m) = filter.machine {
        if !m.trim().is_empty() && !evt.machine.eq_ignore_ascii_case(m) {
            return false;
        }
    }
    if let Some(ref a) = filter.application {
        if !a.trim().is_empty()
            && evt
                .application
                .as_deref()
                .map(|x| !x.eq_ignore_ascii_case(a))
                .unwrap_or(true)
        {
            return false;
        }
    }
    if let Some(ref l) = filter.logger {
        if !l.trim().is_empty() && !contains_ci(&evt.logger, l) {
            return false;
        }
    }
    if let Some(ref s) = filter.stage {
        if !s.trim().is_empty()
            && evt
                .stage
                .as_deref()
                .map(|x| !x.eq_ignore_ascii_case(s))
                .unwrap_or(true)
        {
            return false;
        }
    }
    if filter.only_with_artifacts && evt.artifacts.is_empty() {
        return false;
    }
    if let Some(min_ms) = filter.min_elapsed_ms {
        match evt.elapsed_ms {
            Some(actual) if actual >= min_ms => {}
            _ => return false,
        }
    }
    if let Some(since_ms) = filter.since_epoch_ms {
        if evt.timestamp_epoch_ms < since_ms {
            return false;
        }
    }

    if let Some(ref q) = filter.search_query {
        if !q.trim().is_empty() {
            let branches = split_or_branches(q);
            let mut any_ok = false;
            for b in branches {
                let tokens = tokenize(&b);
                if tokens.is_empty() {
                    continue;
                }
                if tokens.iter().all(|tok| matches_token(evt, tok)) {
                    any_ok = true;
                    break;
                }
            }
            if !any_ok {
                return false;
            }
        }
    }

    true
}

fn split_or_branches(query: &str) -> Vec<String> {
    let mut branches = Vec::new();
    let chars: Vec<char> = query.chars().collect();
    let mut start = 0;
    let mut in_quotes = false;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes
            && i + 4 <= chars.len()
            && chars[i] == ' '
            && chars[i + 1] == 'O'
            && chars[i + 2] == 'R'
            && chars[i + 3] == ' '
        {
            branches.push(chars[start..i].iter().collect());
            start = i + 4;
            i += 3;
        }
        i += 1;
    }
    branches.push(chars[start..].iter().collect());
    branches
}

fn tokenize(query: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = query.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '"' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            let s: String = chars[start..i].iter().collect();
            if !s.is_empty() {
                tokens.push(s);
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            tokens.push(chars[start..i].iter().collect());
        }
    }
    tokens
}

fn matches_token(evt: &LogEvent, token: &str) -> bool {
    if let Some(rest) = token.strip_prefix('-') {
        if !rest.is_empty() {
            return !matches_token(evt, rest);
        }
    }

    let ops = [">=", "<=", "!=", "=", ">", "<", "~", ":"];
    for op in ops {
        if let Some(idx) = token.find(op) {
            if idx > 0 && idx + op.len() < token.len() {
                let key = token[..idx].trim();
                let val = token[idx + op.len()..].trim().trim_matches('"');
                if let Some(matched) = try_evaluate_predicate(evt, key, op, val) {
                    return matched;
                }
            }
        }
    }

    contains_ci(&evt.message, token)
        || contains_ci(&evt.logger, token)
        || evt.exception.as_deref().map(|s| contains_ci(s, token)).unwrap_or(false)
        || evt.run_id.as_deref().map(|s| contains_ci(s, token)).unwrap_or(false)
        || contains_ci(&evt.machine, token)
        || evt.application.as_deref().map(|s| contains_ci(s, token)).unwrap_or(false)
        || evt.stage.as_deref().map(|s| contains_ci(s, token)).unwrap_or(false)
        || evt
            .properties
            .iter()
            .any(|(k, v)| contains_ci(k, token) || contains_ci(&v.to_display_string(), token))
        || evt.artifacts.iter().any(|a| {
            contains_ci(&a.kind, token)
                || contains_ci(&a.path, token)
                || a.label.as_deref().map(|s| contains_ci(s, token)).unwrap_or(false)
        })
}

fn try_evaluate_predicate(evt: &LogEvent, key: &str, op: &str, value: &str) -> Option<bool> {
    let lower = key.to_ascii_lowercase();
    if lower == "regex" && op == ":" {
        return Some(matches_regex(evt, value));
    }
    if lower == "kind" && matches!(op, ":" | "=" | "~") {
        let m = evt.properties.values().any(|v| {
            extract_quantity(v)
                .map(|(k, _, _)| {
                    if op == "=" {
                        k.eq_ignore_ascii_case(value)
                    } else {
                        contains_ci(&k, value)
                    }
                })
                .unwrap_or(false)
        });
        return Some(m);
    }
    if lower == "has" && op == ":" {
        let m = match value.to_ascii_lowercase().as_str() {
            "artifact" | "artifacts" => !evt.artifacts.is_empty(),
            "screenshot" | "img" | "image" => evt
                .artifacts
                .iter()
                .any(|a| a.kind == LogArtifact::KIND_SCREENSHOT),
            "trace" | "playwright" | "playwright_trace" => evt
                .artifacts
                .iter()
                .any(|a| a.kind == LogArtifact::KIND_PLAYWRIGHT_TRACE),
            "error" | "exception" | "ex" => {
                evt.exception.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                    || evt.level >= LogSeverity::Error
            }
            "elapsed" | "elapsedms" => evt.elapsed_ms.is_some(),
            "quantity" | "unit" | "sharpunits" => evt
                .properties
                .values()
                .any(|v| extract_quantity(v).is_some()),
            _ => evt.prop_ci(value).is_some(),
        };
        return Some(m);
    }

    if matches!(lower.as_str(), "level" | "lvl" | "severity") {
        let target = match LogSeverity::parse(value) {
            Some(l) => l,
            None => return Some(false),
        };
        let m = match op {
            ":" | "=" => evt.level == target,
            "!=" => evt.level != target,
            ">=" => evt.level >= target,
            "<=" => evt.level <= target,
            ">" => evt.level > target,
            "<" => evt.level < target,
            _ => evt.level == target,
        };
        return Some(m);
    }

    if let Some(field_val) = resolve_field(evt, &lower, key) {
        return Some(compare_values(&lower, field_val.as_ref(), op, value));
    }

    if op == ":" {
        return None;
    }
    Some(false)
}

fn resolve_field(evt: &LogEvent, lower: &str, original: &str) -> Option<Option<JsonValue>> {
    match lower {
        "run" | "runid" => Some(evt.run_id.as_ref().map(|s| JsonValue::Str(s.clone()))),
        "machine" | "host" => Some(Some(JsonValue::Str(evt.machine.clone()))),
        "app" | "application" => Some(evt.application.as_ref().map(|s| JsonValue::Str(s.clone()))),
        "logger" | "cat" | "category" => Some(Some(JsonValue::Str(evt.logger.clone()))),
        "stage" => Some(evt.stage.as_ref().map(|s| JsonValue::Str(s.clone()))),
        "elapsed" | "elapsedms" => Some(evt.elapsed_ms.map(JsonValue::Float)),
        "msg" | "message" => Some(Some(JsonValue::Str(evt.message.clone()))),
        "ex" | "exception" => Some(evt.exception.as_ref().map(|s| JsonValue::Str(s.clone()))),
        _ => evt.prop_ci(original).map(|v| Some(v.clone())),
    }
}

fn compare_values(lower_key: &str, actual: Option<&JsonValue>, op: &str, expected: &str) -> bool {
    let val = match actual {
        Some(v) if !matches!(v, JsonValue::Null) => v,
        _ => return op == "!=",
    };

    let is_elapsed = matches!(lower_key, "elapsed" | "elapsedms");
    let qty_opt = extract_quantity(val);

    if matches!(op, ">" | ">=" | "<" | "<=") {
        let a_num = if let Some((_, si, _)) = qty_opt {
            Some(si)
        } else {
            val.as_f64()
                .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
        };
        let e_num = if let Some((si, base_u)) = parse_with_unit(expected) {
            if is_elapsed && base_u == "s" {
                Some(si * 1000.0)
            } else {
                Some(si)
            }
        } else {
            expected.parse::<f64>().ok()
        };
        if let (Some(a), Some(e)) = (a_num, e_num) {
            return match op {
                ">" => a > e,
                ">=" => a >= e,
                "<" => a < e,
                "<=" => a <= e,
                _ => false,
            };
        }
        return false;
    }

    if let Some((kind, si, du)) = qty_opt {
        if let Some((e_si, _)) = parse_with_unit(expected) {
            return match op {
                "=" => (si - e_si).abs() <= 1e-9,
                "!=" => (si - e_si).abs() > 1e-9,
                _ => contains_ci(&format!("{kind} {si} {}", du.as_deref().unwrap_or("")), expected),
            };
        }
        let q_txt = format!("{kind} {si} {}", du.as_deref().unwrap_or(""));
        return match op {
            "=" => kind.eq_ignore_ascii_case(expected)
                || du.as_deref().map(|u| u.eq_ignore_ascii_case(expected)).unwrap_or(false),
            "!=" => !kind.eq_ignore_ascii_case(expected),
            _ => contains_ci(&q_txt, expected),
        };
    }

    let actual_s = val.to_display_string();
    match op {
        "=" => actual_s.eq_ignore_ascii_case(expected),
        "!=" => !actual_s.eq_ignore_ascii_case(expected),
        "~" | ":" => contains_ci(&actual_s, expected),
        _ => false,
    }
}

fn extract_quantity(v: &JsonValue) -> Option<(String, f64, Option<String>)> {
    let kind = v.get_ci("kind")?.as_str()?.to_string();
    let si = v.get_ci("siValue")?.as_f64()?;
    let du = v.get_ci("displayUnit").and_then(|x| x.as_str()).map(|s| s.to_string());
    Some((kind, si, du))
}

fn parse_with_unit(raw: &str) -> Option<(f64, &'static str)> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    let mut split = 0usize;
    while split < bytes.len() {
        let b = bytes[split];
        if b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E') {
            if matches!(b, b'e' | b'E')
                && split + 1 < bytes.len()
                && !bytes[split + 1].is_ascii_digit()
                && !matches!(bytes[split + 1], b'+' | b'-')
            {
                break;
            }
            split += 1;
        } else {
            break;
        }
    }
    if split == 0 {
        return None;
    }
    let num: f64 = t[..split].parse().ok()?;
    let unit = t[split..].trim();
    if unit.is_empty() {
        return None;
    }

    match unit {
        "min" => return Some((num * 60.0, "s")),
        "h" | "hr" => return Some((num * 3600.0, "s")),
        "degC" | "°C" | "℃" | "C" => return Some((num + 273.15, "K")),
        "bar" => return Some((num * 1e5, "Pa")),
        "g" => return Some((num * 1e-3, "kg")),
        "kg" => return Some((num, "kg")),
        "mg" => return Some((num * 1e-6, "kg")),
        "KB" | "KiB" => return Some((num * 1024.0, "B")),
        "MB" | "MiB" => return Some((num * 1024.0 * 1024.0, "B")),
        "GB" | "GiB" => return Some((num * 1024.0 * 1024.0 * 1024.0, "B")),
        "kbps" => return Some((num * 1e3, "bps")),
        "Mbps" => return Some((num * 1e6, "bps")),
        "Gbps" => return Some((num * 1e9, "bps")),
        _ => {}
    }

    if let Some(base) = normalize_base_unit(unit) {
        return Some((num, base));
    }

    let prefixes: [(&str, f64); 11] = [
        ("p", 1e-12),
        ("n", 1e-9),
        ("u", 1e-6),
        ("µ", 1e-6),
        ("μ", 1e-6),
        ("m", 1e-3),
        ("c", 1e-2),
        ("k", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12),
    ];
    for (p, f) in prefixes {
        if let Some(rest) = unit.strip_prefix(p) {
            if let Some(base) = normalize_base_unit(rest) {
                return Some((num * f, base));
            }
        }
    }
    None
}

fn normalize_base_unit(u: &str) -> Option<&'static str> {
    match u {
        "V" => Some("V"),
        "A" => Some("A"),
        "Ohm" | "Ω" | "ohm" => Some("Ohm"),
        "W" => Some("W"),
        "J" => Some("J"),
        "Hz" => Some("Hz"),
        "s" => Some("s"),
        "m" => Some("m"),
        "K" => Some("K"),
        "Pa" => Some("Pa"),
        "F" => Some("F"),
        "H" => Some("H"),
        "N" => Some("N"),
        "B" => Some("B"),
        "bps" => Some("bps"),
        "rad" => Some("rad"),
        _ => None,
    }
}

fn matches_regex(evt: &LogEvent, raw_pat: &str) -> bool {
    let mut pat = raw_pat.trim();
    let mut case_insensitive = true;
    if pat.starts_with('/') && pat.len() > 1 {
        if let Some(last) = pat.rfind('/') {
            if last > 0 {
                let flags = &pat[last + 1..];
                pat = &pat[1..last];
                if flags.contains('c') {
                    case_insensitive = false;
                }
            }
        }
    }
    if pat.is_empty() {
        return true;
    }

    let mut haystacks = vec![evt.message.as_str(), evt.logger.as_str()];
    if let Some(ref ex) = evt.exception {
        haystacks.push(ex.as_str());
    }
    if let Some(ref st) = evt.stage {
        haystacks.push(st.as_str());
    }
    let prop_strings: Vec<String> = evt.properties.values().map(|v| v.to_display_string()).collect();

    for branch in pat.split('|') {
        let target_fn = |text: &str| -> bool {
            if case_insensitive {
                simple_glob_regex_match(&branch.to_ascii_lowercase(), &text.to_ascii_lowercase())
            } else {
                simple_glob_regex_match(branch, text)
            }
        };
        if haystacks.iter().any(|h| target_fn(h)) || prop_strings.iter().any(|p| target_fn(p)) {
            return true;
        }
    }
    false
}

/// Lightweight pure-Rust regex/glob matcher supporting `^`, `$`, `.`, `.*`, `.+`, `\d`, `\s`, `\w`.
fn simple_glob_regex_match(pat: &str, text: &str) -> bool {
    let anchored_start = pat.starts_with('^');
    let anchored_end = pat.ends_with('$');
    let p_trimmed = pat.strip_prefix('^').unwrap_or(pat);
    let p_trimmed = p_trimmed.strip_suffix('$').unwrap_or(p_trimmed);

    let p_chars: Vec<char> = p_trimmed.chars().collect();
    let t_chars: Vec<char> = text.chars().collect();

    if anchored_start {
        match_here(&p_chars, &t_chars, anchored_end)
    } else {
        for start in 0..=t_chars.len() {
            if match_here(&p_chars, &t_chars[start..], anchored_end) {
                return true;
            }
        }
        false
    }
}

fn match_here(pat: &[char], text: &[char], anchored_end: bool) -> bool {
    if pat.is_empty() {
        return !anchored_end || text.is_empty();
    }
    // Check quantifiers '*' or '+'
    if pat.len() >= 2 && (pat[1] == '*' || pat[1] == '+') {
        let q = pat[1];
        let atom = pat[0];
        if q == '+' && (text.is_empty() || !atom_matches(atom, text[0])) {
            return false;
        }
        let mut idx = if q == '+' { 1 } else { 0 };
        while idx <= text.len() {
            if match_here(&pat[2..], &text[idx..], anchored_end) {
                return true;
            }
            if idx == text.len() || !atom_matches(atom, text[idx]) {
                break;
            }
            idx += 1;
        }
        return false;
    }

    if pat[0] == '\\' && pat.len() >= 2 {
        if text.is_empty() {
            return false;
        }
        let ok = match pat[1] {
            'd' => text[0].is_ascii_digit(),
            'w' => text[0].is_ascii_alphanumeric() || text[0] == '_',
            's' => text[0].is_whitespace(),
            lit => text[0] == lit,
        };
        return ok && match_here(&pat[2..], &text[1..], anchored_end);
    }

    if !text.is_empty() && atom_matches(pat[0], text[0]) {
        return match_here(&pat[1..], &text[1..], anchored_end);
    }
    false
}

fn atom_matches(atom: char, ch: char) -> bool {
    atom == '.' || atom == ch
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

// --- Grouping & Metrics ---

pub fn group_key(evt: &LogEvent, mode: GroupByMode) -> String {
    match mode {
        GroupByMode::RunId => evt.run_id.clone().unwrap_or_else(|| "(no-run)".into()),
        GroupByMode::Machine => evt.machine.clone(),
        GroupByMode::MachineAndRun => format!(
            "{} / {}",
            evt.machine,
            evt.run_id.as_deref().unwrap_or("(no-run)")
        ),
        GroupByMode::Stage => evt.stage.clone().unwrap_or_else(|| "(no-stage)".into()),
        GroupByMode::Logger => evt.logger.clone(),
        GroupByMode::Level => evt.level.as_str().to_string(),
        GroupByMode::None => "All".into(),
    }
}

#[derive(Debug, Clone)]
pub struct GroupSummary {
    pub key: String,
    pub machine: String,
    pub run_id: Option<String>,
    pub event_count: usize,
    pub error_count: usize,
    pub warn_count: usize,
    pub artifact_count: usize,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
}

impl GroupSummary {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("key".into(), JsonValue::Str(self.key.clone()));
        obj.insert("machine".into(), JsonValue::Str(self.machine.clone()));
        if let Some(ref r) = self.run_id {
            obj.insert("runId".into(), JsonValue::Str(r.clone()));
        }
        obj.insert("eventCount".into(), JsonValue::Int(self.event_count as i64));
        obj.insert("errorCount".into(), JsonValue::Int(self.error_count as i64));
        obj.insert("warnCount".into(), JsonValue::Int(self.warn_count as i64));
        obj.insert("artifactCount".into(), JsonValue::Int(self.artifact_count as i64));
        obj.insert("firstSeenUtc".into(), JsonValue::Str(self.first_seen_utc.clone()));
        obj.insert("lastSeenUtc".into(), JsonValue::Str(self.last_seen_utc.clone()));
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct MachineRunTree {
    pub machine: String,
    pub event_count: usize,
    pub error_count: usize,
    pub warn_count: usize,
    pub runs: Vec<GroupSummary>,
}

impl MachineRunTree {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("machine".into(), JsonValue::Str(self.machine.clone()));
        obj.insert("eventCount".into(), JsonValue::Int(self.event_count as i64));
        obj.insert("errorCount".into(), JsonValue::Int(self.error_count as i64));
        obj.insert("warnCount".into(), JsonValue::Int(self.warn_count as i64));
        obj.insert(
            "runs".into(),
            JsonValue::Array(self.runs.iter().map(|r| r.to_json_value()).collect()),
        );
        JsonValue::Object(obj)
    }
}

pub fn summarize_groups(events: &[LogEvent], mode: GroupByMode) -> Vec<GroupSummary> {
    if mode == GroupByMode::None {
        return Vec::new();
    }
    let mut buckets: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    for evt in events {
        buckets.entry(group_key(evt, mode)).or_default().push(evt);
    }
    buckets
        .into_iter()
        .map(|(key, items)| {
            let first = items[0];
            let err_c = items.iter().filter(|e| e.level >= LogSeverity::Error).count();
            let wrn_c = items.iter().filter(|e| e.level == LogSeverity::Warn).count();
            let art_c = items.iter().map(|e| e.artifacts.len()).sum();
            let first_ts = items
                .iter()
                .min_by_key(|e| e.timestamp_epoch_ms)
                .map(|e| e.timestamp_utc.clone())
                .unwrap_or_default();
            let last_ts = items
                .iter()
                .max_by_key(|e| e.timestamp_epoch_ms)
                .map(|e| e.timestamp_utc.clone())
                .unwrap_or_default();
            GroupSummary {
                key,
                machine: first.machine.clone(),
                run_id: if matches!(mode, GroupByMode::RunId | GroupByMode::MachineAndRun) {
                    first.run_id.clone()
                } else {
                    None
                },
                event_count: items.len(),
                error_count: err_c,
                warn_count: wrn_c,
                artifact_count: art_c,
                first_seen_utc: first_ts,
                last_seen_utc: last_ts,
            }
        })
        .collect()
}

pub fn build_machine_run_tree(events: &[LogEvent]) -> Vec<MachineRunTree> {
    let mut by_machine: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    for evt in events {
        let m = if evt.machine.trim().is_empty() {
            "(unknown)".to_string()
        } else {
            evt.machine.clone()
        };
        by_machine.entry(m).or_default().push(evt);
    }

    let mut out = Vec::new();
    for (machine, m_events) in by_machine {
        let mut by_run: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
        for evt in &m_events {
            let r = evt
                .run_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("(no-run)")
                .to_string();
            by_run.entry(r).or_default().push(evt);
        }

        let runs = by_run
            .into_iter()
            .map(|(key, items)| GroupSummary {
                run_id: if key == "(no-run)" { None } else { Some(key.clone()) },
                key,
                machine: machine.clone(),
                event_count: items.len(),
                error_count: items.iter().filter(|e| e.level >= LogSeverity::Error).count(),
                warn_count: items.iter().filter(|e| e.level == LogSeverity::Warn).count(),
                artifact_count: items.iter().map(|e| e.artifacts.len()).sum(),
                first_seen_utc: items
                    .iter()
                    .min_by_key(|e| e.timestamp_epoch_ms)
                    .map(|e| e.timestamp_utc.clone())
                    .unwrap_or_default(),
                last_seen_utc: items
                    .iter()
                    .max_by_key(|e| e.timestamp_epoch_ms)
                    .map(|e| e.timestamp_utc.clone())
                    .unwrap_or_default(),
            })
            .collect();

        out.push(MachineRunTree {
            machine,
            event_count: m_events.len(),
            error_count: m_events.iter().filter(|e| e.level >= LogSeverity::Error).count(),
            warn_count: m_events.iter().filter(|e| e.level == LogSeverity::Warn).count(),
            runs,
        });
    }
    out
}

pub struct LogMetrics {
    pub level_counts: BTreeMap<String, usize>,
    pub total_count: usize,
    pub error_rate_pct: f64,
    pub p95_elapsed_ms: f64,
    pub histogram: Vec<(String, usize, usize, usize)>,
    pub top_stages: Vec<(String, usize, usize, f64, f64)>,
    pub top_loggers: Vec<(String, usize, usize)>,
}

pub fn compute_metrics(events: &[LogEvent]) -> LogMetrics {
    let mut level_counts = BTreeMap::new();
    for lvl in LogSeverity::all() {
        level_counts.insert(lvl.as_str().to_string(), 0usize);
    }

    let mut elapsed = Vec::new();
    let mut stage_map: BTreeMap<String, (usize, usize, Vec<f64>)> = BTreeMap::new();
    let mut logger_map: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for evt in events {
        *level_counts.entry(evt.level.as_str().to_string()).or_insert(0) += 1;
        if let Some(ms) = evt.elapsed_ms {
            elapsed.push(ms);
        }
        if let Some(ref st) = evt.stage {
            if !st.trim().is_empty() {
                let entry = stage_map.entry(st.clone()).or_insert((0, 0, Vec::new()));
                entry.0 += 1;
                if evt.level >= LogSeverity::Error {
                    entry.1 += 1;
                }
                if let Some(ms) = evt.elapsed_ms {
                    entry.2.push(ms);
                }
            }
        }
        let lgr = if evt.logger.trim().is_empty() {
            "App".to_string()
        } else {
            evt.logger.clone()
        };
        let l_entry = logger_map.entry(lgr).or_insert((0, 0));
        l_entry.0 += 1;
        if evt.level >= LogSeverity::Error {
            l_entry.1 += 1;
        }
    }

    let p95_elapsed_ms = if elapsed.is_empty() {
        0.0
    } else {
        elapsed.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let idx = ((elapsed.len() as f64 * 0.95).ceil() as usize).saturating_sub(1);
        (elapsed[idx.min(elapsed.len() - 1)] * 100.0).round() / 100.0
    };

    let errors = level_counts.get("Error").copied().unwrap_or(0)
        + level_counts.get("Fatal").copied().unwrap_or(0);
    let error_rate_pct = if events.is_empty() {
        0.0
    } else {
        ((errors as f64 * 100.0 / events.len() as f64) * 100.0).round() / 100.0
    };

    const BUCKETS: usize = 24;
    let mut histogram = Vec::with_capacity(BUCKETS);
    if events.is_empty() {
        for i in 0..BUCKETS {
            histogram.push((i.to_string(), 0, 0, 0));
        }
    } else {
        let mut min_t = events.iter().map(|e| e.timestamp_epoch_ms).min().unwrap_or(0);
        let max_t = events.iter().map(|e| e.timestamp_epoch_ms).max().unwrap_or(0);
        if max_t <= min_t {
            min_t = max_t - 60_000;
        }
        let span = ((max_t - min_t) as f64).max(1.0);
        let mut inf = [0usize; BUCKETS];
        let mut wrn = [0usize; BUCKETS];
        let mut err = [0usize; BUCKETS];
        for evt in events {
            let b = (((evt.timestamp_epoch_ms - min_t) as f64 / span) * (BUCKETS - 1) as f64)
                .floor() as isize;
            let b = b.clamp(0, (BUCKETS - 1) as isize) as usize;
            if evt.level >= LogSeverity::Error {
                err[b] += 1;
            } else if evt.level == LogSeverity::Warn {
                wrn[b] += 1;
            } else {
                inf[b] += 1;
            }
        }
        for i in 0..BUCKETS {
            let ts = min_t + ((span * i as f64) / (BUCKETS - 1) as f64) as i64;
            let iso = epoch_ms_to_iso(ts);
            let lbl = iso.get(11..19).unwrap_or(&iso).to_string();
            histogram.push((lbl, inf[i], wrn[i], err[i]));
        }
    }

    let mut top_stages: Vec<_> = stage_map
        .into_iter()
        .map(|(st, (c, errs, ms))| {
            let avg = if ms.is_empty() {
                0.0
            } else {
                ((ms.iter().sum::<f64>() / ms.len() as f64) * 100.0).round() / 100.0
            };
            let max_m = ms
                .iter()
                .copied()
                .fold(0.0f64, f64::max);
            (st, c, errs, avg, (max_m * 100.0).round() / 100.0)
        })
        .collect();
    top_stages.sort_by(|a, b| b.1.cmp(&a.1));
    top_stages.truncate(12);

    let mut top_loggers: Vec<_> = logger_map
        .into_iter()
        .map(|(l, (c, errs))| (l, c, errs))
        .collect();
    top_loggers.sort_by(|a, b| b.1.cmp(&a.1));
    top_loggers.truncate(12);

    LogMetrics {
        level_counts,
        total_count: events.len(),
        error_rate_pct,
        p95_elapsed_ms,
        histogram,
        top_stages,
        top_loggers,
    }
}

impl LogMetrics {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        let mut lvls = BTreeMap::new();
        for (k, v) in &self.level_counts {
            lvls.insert(k.clone(), JsonValue::Int(*v as i64));
        }
        obj.insert("levelCounts".into(), JsonValue::Object(lvls));
        obj.insert("totalCount".into(), JsonValue::Int(self.total_count as i64));
        obj.insert("errorRatePct".into(), JsonValue::Float(self.error_rate_pct));
        obj.insert("p95ElapsedMs".into(), JsonValue::Float(self.p95_elapsed_ms));

        obj.insert(
            "histogram".into(),
            JsonValue::Array(
                self.histogram
                    .iter()
                    .map(|(lbl, i, w, e)| {
                        let mut b = BTreeMap::new();
                        b.insert("label".into(), JsonValue::Str(lbl.clone()));
                        b.insert("info".into(), JsonValue::Int(*i as i64));
                        b.insert("warn".into(), JsonValue::Int(*w as i64));
                        b.insert("error".into(), JsonValue::Int(*e as i64));
                        JsonValue::Object(b)
                    })
                    .collect(),
            ),
        );

        obj.insert(
            "topStages".into(),
            JsonValue::Array(
                self.top_stages
                    .iter()
                    .map(|(st, c, errs, avg, max_m)| {
                        let mut b = BTreeMap::new();
                        b.insert("stage".into(), JsonValue::Str(st.clone()));
                        b.insert("count".into(), JsonValue::Int(*c as i64));
                        b.insert("errorCount".into(), JsonValue::Int(*errs as i64));
                        b.insert("avgMs".into(), JsonValue::Float(*avg));
                        b.insert("maxMs".into(), JsonValue::Float(*max_m));
                        JsonValue::Object(b)
                    })
                    .collect(),
            ),
        );

        obj.insert(
            "topLoggers".into(),
            JsonValue::Array(
                self.top_loggers
                    .iter()
                    .map(|(l, c, errs)| {
                        let mut b = BTreeMap::new();
                        b.insert("logger".into(), JsonValue::Str(l.clone()));
                        b.insert("count".into(), JsonValue::Int(*c as i64));
                        b.insert("errorCount".into(), JsonValue::Int(*errs as i64));
                        JsonValue::Object(b)
                    })
                    .collect(),
            ),
        );

        JsonValue::Object(obj)
    }
}
