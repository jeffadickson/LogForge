//! Flagship analytics engines: BubbleUp root-cause diff, Run/Stage Gantt Waterfall & Run-vs-Run Diff,
//! Pipe analytics engine (`| stats`, `top`, `sort`, `limit`, `where`), and Drain3-lite pattern mining.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::json::JsonValue;
use crate::model::{epoch_ms_to_iso, LogEvent, LogSeverity};
use crate::query::{extract_quantity, filter_events, matches_filter, LogFilter};

// ============================================================================
// 1. BubbleUp Anomaly Diff
// ============================================================================

pub fn analyze_bubbleup(
    all_events: &[LogEvent],
    anomaly_filter: Option<&LogFilter>,
    baseline_filter: Option<&LogFilter>,
    max_dimensions: usize,
) -> JsonValue {
    let default_anomaly = LogFilter {
        levels: Some([LogSeverity::Error, LogSeverity::Fatal].into_iter().collect()),
        ..LogFilter::default()
    };
    let eff_anomaly = anomaly_filter.unwrap_or(&default_anomaly);

    let mut selection = Vec::new();
    let mut baseline = Vec::new();
    for evt in all_events {
        if matches_filter(evt, eff_anomaly) {
            selection.push(evt);
        } else if baseline_filter.map(|bf| matches_filter(evt, bf)).unwrap_or(true) {
            baseline.push(evt);
        }
    }
    if let Some(bf) = baseline_filter {
        if baseline.is_empty() {
            for evt in all_events {
                if matches_filter(evt, bf) {
                    baseline.push(evt);
                }
            }
        }
    }

    if selection.is_empty() || baseline.is_empty() {
        let mut obj = BTreeMap::new();
        obj.insert("selectionCount".into(), JsonValue::Int(selection.len() as i64));
        obj.insert("baselineCount".into(), JsonValue::Int(baseline.len() as i64));
        obj.insert("dimensions".into(), JsonValue::Array(Vec::new()));
        return JsonValue::Object(obj);
    }

    let mut fields: Vec<String> = vec![
        "Machine".into(),
        "RunId".into(),
        "Stage".into(),
        "Logger".into(),
        "Level".into(),
        "Application".into(),
    ];
    let mut seen_fields: HashSet<String> = fields.iter().map(|s| s.to_ascii_lowercase()).collect();
    for evt in selection.iter().chain(baseline.iter()) {
        for k in evt.properties.keys() {
            if seen_fields.insert(k.to_ascii_lowercase()) {
                fields.push(k.clone());
            }
        }
    }

    struct DimEntry {
        field: String,
        score: f64,
        sel_unique: usize,
        base_unique: usize,
        top_deltas: Vec<JsonValue>,
    }

    let mut dims = Vec::new();
    for field in fields {
        let mut sel_counts: HashMap<String, usize> = HashMap::new();
        let mut base_counts: HashMap<String, usize> = HashMap::new();
        for evt in &selection {
            *sel_counts.entry(extract_bucket_value(evt, &field)).or_insert(0) += 1;
        }
        for evt in &baseline {
            *base_counts.entry(extract_bucket_value(evt, &field)).or_insert(0) += 1;
        }
        let mut all_vals: HashSet<String> = sel_counts.keys().cloned().collect();
        all_vals.extend(base_counts.keys().cloned());
        if all_vals.len() <= 1 && all_vals.contains("(none)") {
            continue;
        }

        let mut jsd = 0.0f64;
        let mut max_abs_delta = 0.0f64;
        let mut rows: Vec<(f64, usize, JsonValue)> = Vec::new();
        for val in all_vals {
            let sc = *sel_counts.get(&val).unwrap_or(&0);
            let bc = *base_counts.get(&val).unwrap_or(&0);
            let p = sc as f64 / selection.len() as f64;
            let q = bc as f64 / baseline.len() as f64;
            let m = 0.5 * (p + q);
            if p > 0.0 && m > 0.0 {
                jsd += 0.5 * p * (p / m).log2();
            }
            if q > 0.0 && m > 0.0 {
                jsd += 0.5 * q * (q / m).log2();
            }
            let delta_pct = (p - q) * 100.0;
            max_abs_delta = max_abs_delta.max(delta_pct.abs());

            let mut d = BTreeMap::new();
            d.insert("value".into(), JsonValue::Str(val));
            d.insert("selectionCount".into(), JsonValue::Int(sc as i64));
            d.insert("baselineCount".into(), JsonValue::Int(bc as i64));
            d.insert("selectionPct".into(), JsonValue::Float((p * 10000.0).round() / 100.0));
            d.insert("baselinePct".into(), JsonValue::Float((q * 10000.0).round() / 100.0));
            d.insert("deltaPct".into(), JsonValue::Float((delta_pct * 100.0).round() / 100.0));
            rows.push((delta_pct.abs(), sc, JsonValue::Object(d)));
        }

        if jsd < 0.005 && max_abs_delta < 2.0 {
            continue;
        }
        rows.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.1.cmp(&a.1))
        });
        let top_deltas: Vec<JsonValue> = rows.into_iter().take(8).map(|x| x.2).collect();
        dims.push(DimEntry {
            field,
            score: (jsd.clamp(0.0, 1.0) * 10000.0).round() / 10000.0,
            sel_unique: sel_counts.len(),
            base_unique: base_counts.len(),
            top_deltas,
        });
    }

    dims.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    dims.truncate(max_dimensions.max(1));

    let dim_json = dims
        .into_iter()
        .map(|d| {
            let mut o = BTreeMap::new();
            o.insert("field".into(), JsonValue::Str(d.field));
            o.insert("divergenceScore".into(), JsonValue::Float(d.score));
            o.insert("selectionUniqueCount".into(), JsonValue::Int(d.sel_unique as i64));
            o.insert("baselineUniqueCount".into(), JsonValue::Int(d.base_unique as i64));
            o.insert("topDeltas".into(), JsonValue::Array(d.top_deltas));
            JsonValue::Object(o)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("selectionCount".into(), JsonValue::Int(selection.len() as i64));
    out.insert("baselineCount".into(), JsonValue::Int(baseline.len() as i64));
    out.insert("dimensions".into(), JsonValue::Array(dim_json));
    JsonValue::Object(out)
}

fn extract_bucket_value(evt: &LogEvent, field: &str) -> String {
    match field.to_ascii_lowercase().as_str() {
        "machine" => return if evt.machine.trim().is_empty() { "(none)".into() } else { evt.machine.clone() },
        "runid" => return evt.run_id.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("(none)").into(),
        "stage" => return evt.stage.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("(none)").into(),
        "logger" => return if evt.logger.trim().is_empty() { "(none)".into() } else { evt.logger.clone() },
        "level" => return evt.level.as_str().into(),
        "application" => return evt.application.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("(none)").into(),
        _ => {}
    }

    let raw = evt
        .properties
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map(|(_, v)| v);
    let Some(val) = raw else {
        return "(none)".into();
    };
    if let Some((_, si, disp)) = extract_quantity(val) {
        return bucket_number(si, disp.as_deref().unwrap_or(""));
    }
    match val {
        JsonValue::Null => "(none)".into(),
        JsonValue::Int(i) => bucket_number(*i as f64, ""),
        JsonValue::Float(f) => bucket_number(*f, ""),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Str(s) => {
            if s.trim().is_empty() {
                "(none)".into()
            } else if s.len() > 48 {
                format!("{}...", &s[..45])
            } else {
                s.clone()
            }
        }
        other => other.to_json_string(),
    }
}

fn bucket_number(val: f64, unit: &str) -> String {
    if !val.is_finite() {
        return "(nan)".into();
    }
    if val.abs() < 1e-9 {
        return format!("0{unit}");
    }
    let mag = 10f64.powf(val.abs().log10().floor());
    let lo = (val / mag).floor() * mag;
    let hi = lo + mag;
    if unit.is_empty() {
        format!("{lo:.3}..{hi:.3}")
    } else {
        format!("{lo:.3}..{hi:.3} {unit}")
    }
}

// ============================================================================
// 2. Run / Stage Gantt Waterfall & Run-vs-Run Diff
// ============================================================================

pub fn build_waterfall(events: &[LogEvent], run_id: Option<&str>, trace_id: Option<&str>) -> JsonValue {
    let mut run_last_ts: HashMap<String, i64> = HashMap::new();
    for e in events {
        if let Some(ref r) = e.run_id {
            if !r.trim().is_empty() {
                let cur = run_last_ts.entry(r.clone()).or_insert(i64::MIN);
                if e.timestamp_epoch_ms > *cur {
                    *cur = e.timestamp_epoch_ms;
                }
            }
        }
    }
    let mut available_runs: Vec<(String, i64)> = run_last_ts.into_iter().collect();
    available_runs.sort_by(|a, b| b.1.cmp(&a.1));
    let avail_names: Vec<String> = available_runs.into_iter().map(|x| x.0).collect();

    let selected_run: Option<String> = match run_id.filter(|s| !s.trim().is_empty()) {
        Some(r) => Some(r.to_string()),
        None if trace_id.filter(|s| !s.trim().is_empty()).is_none() => avail_names.first().cloned(),
        None => None,
    };

    let mut filtered: Vec<&LogEvent> = events
        .iter()
        .filter(|e| {
            if let Some(tid) = trace_id.filter(|s| !s.trim().is_empty()) {
                return e
                    .properties
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("TraceId"))
                    .and_then(|(_, v)| v.as_str())
                    .map(|s| s.eq_ignore_ascii_case(tid))
                    .unwrap_or(false);
            }
            if let Some(ref r) = selected_run {
                return e
                    .run_id
                    .as_deref()
                    .map(|er| er.eq_ignore_ascii_case(r))
                    .unwrap_or(false);
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| {
        a.timestamp_epoch_ms
            .cmp(&b.timestamp_epoch_ms)
            .then_with(|| a.sequence_id.cmp(&b.sequence_id))
    });

    if filtered.is_empty() {
        let mut out = BTreeMap::new();
        out.insert("runId".into(), selected_run.map(JsonValue::Str).unwrap_or(JsonValue::Null));
        out.insert("traceId".into(), trace_id.map(|s| JsonValue::Str(s.to_string())).unwrap_or(JsonValue::Null));
        out.insert("startUtc".into(), JsonValue::Null);
        out.insert("endUtc".into(), JsonValue::Null);
        out.insert("totalDurationMs".into(), JsonValue::Float(0.0));
        out.insert("availableRuns".into(), JsonValue::Array(avail_names.into_iter().map(JsonValue::Str).collect()));
        out.insert("bars".into(), JsonValue::Array(Vec::new()));
        out.insert("gaps".into(), JsonValue::Array(Vec::new()));
        return JsonValue::Object(out);
    }

    let mut groups: Vec<(String, Vec<&LogEvent>)> = Vec::new();
    let mut group_idx: HashMap<String, usize> = HashMap::new();
    let mut prev_stage = String::new();
    let mut seg_ord = 0usize;

    for e in filtered {
        let span_id = get_str_prop(e, "SpanId");
        let stage_name = e
            .stage
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&e.logger)
            .to_string();
        let key = if let Some(sp) = span_id {
            format!("span:{sp}")
        } else {
            if !prev_stage.eq_ignore_ascii_case(&stage_name) {
                seg_ord += 1;
                prev_stage = stage_name.clone();
            }
            format!("stage:{seg_ord}:{stage_name}")
        };
        if let Some(&idx) = group_idx.get(&key) {
            groups[idx].1.push(e);
        } else {
            group_idx.insert(key.clone(), groups.len());
            groups.push((stage_name, vec![e]));
        }
    }

    struct RawBar {
        start_ms: f64,
        end_ms: f64,
        stage: String,
        logger: String,
        machine: String,
        event_count: usize,
        error_count: usize,
        warn_count: usize,
        artifact_count: usize,
        first_seq: u64,
        last_seq: u64,
        span_id: Option<String>,
        parent_span_id: Option<String>,
    }

    let mut raw_bars = Vec::new();
    for (stage_label, items) in groups {
        let mut min_start = items[0].timestamp_epoch_ms as f64;
        let mut max_end = items[items.len() - 1].timestamp_epoch_ms as f64;
        for it in &items {
            let ts = it.timestamp_epoch_ms as f64;
            if let Some(el) = it.elapsed_ms {
                if el > 0.0 {
                    min_start = min_start.min(ts - el);
                }
            }
            min_start = min_start.min(ts);
            max_end = max_end.max(ts);
        }
        if max_end <= min_start {
            max_end = min_start + 1.0;
        }
        let rep = items[items.len() - 1];
        raw_bars.push(RawBar {
            start_ms: min_start,
            end_ms: max_end,
            stage: stage_label,
            logger: rep.logger.clone(),
            machine: rep.machine.clone(),
            event_count: items.len(),
            error_count: items.iter().filter(|x| x.level >= LogSeverity::Error).count(),
            warn_count: items.iter().filter(|x| x.level == LogSeverity::Warn).count(),
            artifact_count: items.iter().map(|x| x.artifacts.len()).sum(),
            first_seq: items.iter().map(|x| x.sequence_id).min().unwrap_or(0),
            last_seq: items.iter().map(|x| x.sequence_id).max().unwrap_or(0),
            span_id: get_str_prop(rep, "SpanId"),
            parent_span_id: get_str_prop(rep, "ParentSpanId"),
        });
    }

    raw_bars.sort_by(|a, b| {
        a.start_ms
            .partial_cmp(&b.start_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.first_seq.cmp(&b.first_seq))
    });

    let global_start = raw_bars.iter().map(|b| b.start_ms).fold(f64::INFINITY, f64::min);
    let global_end = raw_bars.iter().map(|b| b.end_ms).fold(f64::NEG_INFINITY, f64::max);
    let total_ms = (global_end - global_start).max(1.0);

    let mut bars_json = Vec::with_capacity(raw_bars.len());
    let mut bar_intervals: Vec<(f64, f64, String)> = Vec::with_capacity(raw_bars.len());
    for (i, b) in raw_bars.iter().enumerate() {
        let offset = (b.start_ms - global_start).max(0.0);
        let dur = (b.end_ms - b.start_ms).max(1.0);
        bar_intervals.push((offset, dur, b.stage.clone()));

        let mut o = BTreeMap::new();
        o.insert("id".into(), JsonValue::Str(format!("bar-{}", i + 1)));
        o.insert("stage".into(), JsonValue::Str(b.stage.clone()));
        o.insert("logger".into(), JsonValue::Str(b.logger.clone()));
        o.insert("machine".into(), JsonValue::Str(b.machine.clone()));
        o.insert("startUtc".into(), JsonValue::Str(epoch_ms_to_iso(b.start_ms.round() as i64)));
        o.insert("endUtc".into(), JsonValue::Str(epoch_ms_to_iso(b.end_ms.round() as i64)));
        o.insert("startOffsetMs".into(), JsonValue::Float((offset * 100.0).round() / 100.0));
        o.insert("durationMs".into(), JsonValue::Float((dur * 100.0).round() / 100.0));
        o.insert("eventCount".into(), JsonValue::Int(b.event_count as i64));
        o.insert("errorCount".into(), JsonValue::Int(b.error_count as i64));
        o.insert("warnCount".into(), JsonValue::Int(b.warn_count as i64));
        o.insert("artifactCount".into(), JsonValue::Int(b.artifact_count as i64));
        o.insert("firstSeq".into(), JsonValue::Int(b.first_seq as i64));
        o.insert("lastSeq".into(), JsonValue::Int(b.last_seq as i64));
        if let Some(ref sp) = b.span_id {
            o.insert("spanId".into(), JsonValue::Str(sp.clone()));
        }
        if let Some(ref ps) = b.parent_span_id {
            o.insert("parentSpanId".into(), JsonValue::Str(ps.clone()));
        }
        bars_json.push(JsonValue::Object(o));
    }

    let mut gaps_json = Vec::new();
    if let Some((first_off, first_dur, first_stage)) = bar_intervals.first() {
        let mut covered_end = first_off + first_dur;
        let mut prev_st = first_stage.clone();
        for (off, dur, st) in bar_intervals.iter().skip(1) {
            let gap = *off - covered_end;
            if gap > 10.0 && gap > total_ms * 0.05 {
                let mut g = BTreeMap::new();
                g.insert("startOffsetMs".into(), JsonValue::Float((covered_end * 100.0).round() / 100.0));
                g.insert("endOffsetMs".into(), JsonValue::Float((off * 100.0).round() / 100.0));
                g.insert("durationMs".into(), JsonValue::Float((gap * 100.0).round() / 100.0));
                g.insert("betweenStages".into(), JsonValue::Str(format!("{prev_st} -> {st}")));
                gaps_json.push(JsonValue::Object(g));
            }
            if off + dur > covered_end {
                covered_end = off + dur;
                prev_st = st.clone();
            }
        }
    }

    let mut out = BTreeMap::new();
    out.insert("runId".into(), selected_run.map(JsonValue::Str).unwrap_or(JsonValue::Null));
    out.insert("traceId".into(), trace_id.map(|s| JsonValue::Str(s.to_string())).unwrap_or(JsonValue::Null));
    out.insert("startUtc".into(), JsonValue::Str(epoch_ms_to_iso(global_start.round() as i64)));
    out.insert("endUtc".into(), JsonValue::Str(epoch_ms_to_iso(global_end.round() as i64)));
    out.insert("totalDurationMs".into(), JsonValue::Float((total_ms * 100.0).round() / 100.0));
    out.insert("availableRuns".into(), JsonValue::Array(avail_names.into_iter().map(JsonValue::Str).collect()));
    out.insert("bars".into(), JsonValue::Array(bars_json));
    out.insert("gaps".into(), JsonValue::Array(gaps_json));
    JsonValue::Object(out)
}

pub fn diff_runs(events: &[LogEvent], baseline_run_id: &str, target_run_id: &str) -> JsonValue {
    let base_wf = build_waterfall(events, Some(baseline_run_id), None);
    let targ_wf = build_waterfall(events, Some(target_run_id), None);
    let base_total = base_wf.get_ci("totalDurationMs").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let targ_total = targ_wf.get_ci("totalDurationMs").and_then(|v| v.as_f64()).unwrap_or(0.0);

    let base_stats = agg_run_stages(events, baseline_run_id);
    let targ_stats = agg_run_stages(events, target_run_id);

    let mut all_stages: BTreeSet<String> = base_stats.keys().cloned().collect();
    all_stages.extend(targ_stats.keys().cloned());

    let mut rows = Vec::new();
    for stage in all_stages {
        let b = base_stats.get(&stage);
        let t = targ_stats.get(&stage);
        let b_avg = b.map(|x| x.avg_ms).unwrap_or(0.0);
        let t_avg = t.map(|x| x.avg_ms).unwrap_or(0.0);
        let delta = t_avg - b_avg;
        let ratio = if b_avg > 0.01 {
            t_avg / b_avg
        } else if t_avg > 0.0 {
            999.0
        } else {
            1.0
        };
        let b_err = b.map(|x| x.errors).unwrap_or(0);
        let t_err = t.map(|x| x.errors).unwrap_or(0);
        let status = if b.is_none() {
            "Added"
        } else if t.is_none() {
            "Removed"
        } else if t_err > b_err {
            "NewError"
        } else if delta > (b_avg * 0.25).max(20.0) {
            "Regression"
        } else if delta < -(b_avg * 0.20).max(20.0) {
            "Improved"
        } else {
            "Stable"
        };

        let mut row = BTreeMap::new();
        row.insert("stage".into(), JsonValue::Str(stage));
        row.insert("baselineCount".into(), JsonValue::Int(b.map(|x| x.count).unwrap_or(0) as i64));
        row.insert("targetCount".into(), JsonValue::Int(t.map(|x| x.count).unwrap_or(0) as i64));
        row.insert("baselineAvgMs".into(), JsonValue::Float((b_avg * 100.0).round() / 100.0));
        row.insert("targetAvgMs".into(), JsonValue::Float((t_avg * 100.0).round() / 100.0));
        row.insert("baselineMaxMs".into(), JsonValue::Float((b.map(|x| x.max_ms).unwrap_or(0.0) * 100.0).round() / 100.0));
        row.insert("targetMaxMs".into(), JsonValue::Float((t.map(|x| x.max_ms).unwrap_or(0.0) * 100.0).round() / 100.0));
        row.insert("deltaMs".into(), JsonValue::Float((delta * 100.0).round() / 100.0));
        row.insert("ratio".into(), JsonValue::Float((ratio * 100.0).round() / 100.0));
        row.insert("baselineErrors".into(), JsonValue::Int(b_err as i64));
        row.insert("targetErrors".into(), JsonValue::Int(t_err as i64));
        row.insert("status".into(), JsonValue::Str(status.into()));
        rows.push((status == "NewError" || status == "Regression", delta.abs(), JsonValue::Object(row)));
    }

    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut out = BTreeMap::new();
    out.insert("baselineRunId".into(), JsonValue::Str(baseline_run_id.into()));
    out.insert("targetRunId".into(), JsonValue::Str(target_run_id.into()));
    out.insert("baselineTotalMs".into(), JsonValue::Float(base_total));
    out.insert("targetTotalMs".into(), JsonValue::Float(targ_total));
    out.insert("totalDeltaMs".into(), JsonValue::Float(((targ_total - base_total) * 100.0).round() / 100.0));
    out.insert("stages".into(), JsonValue::Array(rows.into_iter().map(|x| x.2).collect()));
    JsonValue::Object(out)
}

struct StageAgg {
    count: usize,
    avg_ms: f64,
    max_ms: f64,
    errors: usize,
}

fn agg_run_stages(events: &[LogEvent], run_id: &str) -> HashMap<String, StageAgg> {
    let mut grouped: HashMap<String, Vec<&LogEvent>> = HashMap::new();
    for e in events {
        if e.run_id.as_deref().map(|r| r.eq_ignore_ascii_case(run_id)).unwrap_or(false) {
            let st = e.stage.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or(&e.logger).to_string();
            grouped.entry(st).or_default().push(e);
        }
    }
    let mut res = HashMap::new();
    for (stage, items) in grouped {
        let el: Vec<f64> = items.iter().filter_map(|x| x.elapsed_ms).collect();
        let avg_ms = if el.is_empty() { 0.0 } else { el.iter().sum::<f64>() / el.len() as f64 };
        let max_ms = el.iter().copied().fold(0.0f64, f64::max);
        let errors = items.iter().filter(|x| x.level >= LogSeverity::Error).count();
        res.insert(stage, StageAgg { count: items.len(), avg_ms, max_ms, errors });
    }
    res
}

fn get_str_prop(evt: &LogEvent, key: &str) -> Option<String> {
    evt.properties
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, v)| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

// ============================================================================
// 3. Pipe Analytics & Aggregation Engine (`| stats`, `top`, `sort`, `limit`, `where`)
// ============================================================================

pub fn execute_pipe_query(events: &[LogEvent], raw_query: &str, base_filter: Option<&LogFilter>) -> JsonValue {
    let stages = split_unquoted_pipes(raw_query);
    let filter_part = stages.first().map(|s| s.trim()).unwrap_or("");
    let mut filter = base_filter.cloned().unwrap_or_default();
    if !filter_part.is_empty() {
        filter.search_query = match filter.search_query {
            Some(prev) if !prev.trim().is_empty() => Some(format!("{prev} {filter_part}")),
            _ => Some(filter_part.to_string()),
        };
    }

    let matched = filter_events(events, &filter);
    if stages.len() <= 1 {
        let cols = ["SequenceId", "TimestampUtc", "Level", "Machine", "RunId", "Stage", "ElapsedMs", "Logger", "Message"];
        let start = matched.len().saturating_sub(200);
        let rows: Vec<JsonValue> = matched[start..].iter().map(event_to_row_json).collect();
        let mut out = BTreeMap::new();
        out.insert("columns".into(), JsonValue::Array(cols.iter().map(|c| JsonValue::Str((*c).into())).collect()));
        out.insert("rows".into(), JsonValue::Array(rows));
        out.insert("matchedEvents".into(), JsonValue::Int(matched.len() as i64));
        out.insert("chartHint".into(), JsonValue::Str("table".into()));
        out.insert("timeBucketMs".into(), JsonValue::Null);
        return JsonValue::Object(out);
    }

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<BTreeMap<String, JsonValue>> = Vec::new();
    let mut chart_hint = "table".to_string();
    let mut time_bucket_ms: Option<i64> = None;
    let mut materialized = false;

    for raw_stage in stages.iter().skip(1) {
        let st = raw_stage.trim();
        if st.is_empty() {
            continue;
        }
        let lower = st.to_ascii_lowercase();
        if lower.starts_with("stats ") {
            let (c, r, tb) = run_stats(&matched, st[6..].trim());
            columns = c;
            rows = r;
            time_bucket_ms = tb;
            chart_hint = if tb.is_some() { "line".into() } else { "bar".into() };
            materialized = true;
        } else if lower.starts_with("top ") {
            let parts: Vec<&str> = st[4..].split_whitespace().collect();
            let mut n = 10usize;
            let mut field = "Logger";
            if parts.len() >= 2 {
                if let Ok(parsed) = parts[0].parse::<usize>() {
                    n = parsed.max(1);
                    field = parts[1];
                }
            } else if parts.len() == 1 {
                field = parts[0];
            }
            let (c, mut r, tb) = run_stats(&matched, &format!("count() as count by {field}"));
            sort_rows_in_place(&mut r, "count", true);
            r.truncate(n);
            columns = c;
            rows = r;
            time_bucket_ms = tb;
            chart_hint = "bar".into();
            materialized = true;
        } else if lower.starts_with("sort ") {
            if !materialized {
                let (c, r) = events_to_rows(&matched);
                columns = c;
                rows = r;
                materialized = true;
            }
            let parts: Vec<&str> = st[5..].split_whitespace().collect();
            if let Some(col_raw) = parts.first() {
                let col = resolve_col(&columns, col_raw);
                let desc = parts.get(1).map(|d| !d.eq_ignore_ascii_case("asc")).unwrap_or(true);
                sort_rows_in_place(&mut rows, &col, desc);
            }
        } else if lower.starts_with("limit ") || lower.starts_with("head ") {
            if !materialized {
                let (c, r) = events_to_rows(&matched);
                columns = c;
                rows = r;
                materialized = true;
            }
            if let Some(n) = st.split_whitespace().nth(1).and_then(|s| s.parse::<usize>().ok()) {
                rows.truncate(n);
            }
        } else if lower.starts_with("where ") {
            if !materialized {
                let (c, r) = events_to_rows(&matched);
                columns = c;
                rows = r;
                materialized = true;
            }
            rows = filter_pipe_rows(rows, st[6..].trim());
        }
    }

    let mut out = BTreeMap::new();
    out.insert("columns".into(), JsonValue::Array(columns.into_iter().map(JsonValue::Str).collect()));
    out.insert("rows".into(), JsonValue::Array(rows.into_iter().map(JsonValue::Object).collect()));
    out.insert("matchedEvents".into(), JsonValue::Int(matched.len() as i64));
    out.insert("chartHint".into(), JsonValue::Str(chart_hint));
    out.insert(
        "timeBucketMs".into(),
        time_bucket_ms.map(JsonValue::Int).unwrap_or(JsonValue::Null),
    );
    JsonValue::Object(out)
}

struct AggSpec {
    func: String,
    field: Option<String>,
    alias: String,
}

fn run_stats(events: &[LogEvent], expr: &str) -> (Vec<String>, Vec<BTreeMap<String, JsonValue>>, Option<i64>) {
    let lower = expr.to_ascii_lowercase();
    let (agg_part, by_part) = match lower.find(" by ") {
        Some(idx) => (expr[..idx].trim(), expr[idx + 4..].trim()),
        None => (expr.trim(), ""),
    };

    let aggs = parse_aggs(agg_part);
    let group_fields: Vec<String> = if by_part.is_empty() {
        Vec::new()
    } else {
        by_part.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    };

    let mut time_bucket_ms: Option<i64> = None;
    for gf in &group_fields {
        let g_low = gf.to_ascii_lowercase();
        if g_low.starts_with("time(") && g_low.ends_with(')') {
            time_bucket_ms = Some(parse_duration_ms(&gf[5..gf.len() - 1]));
        }
    }

    let mut buckets: Vec<(BTreeMap<String, JsonValue>, Vec<&LogEvent>)> = Vec::new();
    let mut bucket_map: HashMap<String, usize> = HashMap::new();

    for evt in events {
        let mut key_vals = BTreeMap::new();
        let mut key_parts = Vec::with_capacity(group_fields.len());
        for gf in &group_fields {
            let g_low = gf.to_ascii_lowercase();
            if g_low.starts_with("time(") && g_low.ends_with(')') {
                let tb = time_bucket_ms.unwrap_or(60_000);
                let b_ms = (evt.timestamp_epoch_ms / tb) * tb;
                let iso = epoch_ms_to_iso(b_ms);
                let short = if iso.len() >= 19 { iso[11..19].to_string() } else { iso };
                key_parts.push(short.clone());
                key_vals.insert("time".into(), JsonValue::Str(short));
            } else {
                let val = resolve_event_json(evt, gf).unwrap_or_else(|| JsonValue::Str("(none)".into()));
                let s = json_as_key(&val);
                key_parts.push(s);
                key_vals.insert(gf.clone(), val);
            }
        }
        let comp = key_parts.join("\x1F");
        if let Some(&idx) = bucket_map.get(&comp) {
            buckets[idx].1.push(evt);
        } else {
            bucket_map.insert(comp, buckets.len());
            buckets.push((key_vals, vec![evt]));
        }
    }

    let mut columns = Vec::new();
    for gf in &group_fields {
        if gf.to_ascii_lowercase().starts_with("time(") {
            columns.push("time".into());
        } else {
            columns.push(gf.clone());
        }
    }
    for a in &aggs {
        columns.push(a.alias.clone());
    }

    let mut rows = Vec::with_capacity(buckets.len());
    for (mut row, items) in buckets {
        for a in &aggs {
            row.insert(a.alias.clone(), compute_agg(a, &items));
        }
        rows.push(row);
    }

    if time_bucket_ms.is_some() && columns.iter().any(|c| c == "time") {
        rows.sort_by(|a, b| {
            let sa = a.get("time").and_then(|v| v.as_str()).unwrap_or("");
            let sb = b.get("time").and_then(|v| v.as_str()).unwrap_or("");
            sa.cmp(sb)
        });
    } else if let Some(first_agg) = aggs.first() {
        sort_rows_in_place(&mut rows, &first_agg.alias, true);
    }

    (columns, rows, time_bucket_ms)
}

fn parse_aggs(part: &str) -> Vec<AggSpec> {
    let mut list = Vec::new();
    for raw in part.split(',') {
        let r = raw.trim();
        if r.is_empty() {
            continue;
        }
        let r_low = r.to_ascii_lowercase();
        let (expr, explicit_alias) = match r_low.find(" as ") {
            Some(i) => (r[..i].trim(), Some(r[i + 4..].trim().to_string())),
            None => (r, None),
        };
        if let (Some(po), Some(pc)) = (expr.find('('), expr.rfind(')')) {
            if pc > po {
                let func = expr[..po].trim().to_ascii_lowercase();
                let fld = expr[po + 1..pc].trim();
                let field = if fld.is_empty() || fld == "*" { None } else { Some(fld.to_string()) };
                let alias = explicit_alias.unwrap_or_else(|| match &field {
                    Some(f) => format!("{func}_{f}"),
                    None => func.clone(),
                });
                list.push(AggSpec { func, field, alias });
                continue;
            }
        }
        list.push(AggSpec {
            func: "count".into(),
            field: None,
            alias: explicit_alias.unwrap_or_else(|| expr.to_string()),
        });
    }
    if list.is_empty() {
        list.push(AggSpec { func: "count".into(), field: None, alias: "count".into() });
    }
    list
}

fn compute_agg(agg: &AggSpec, items: &[&LogEvent]) -> JsonValue {
    if agg.func == "count" {
        return JsonValue::Int(items.len() as i64);
    }
    if agg.func == "uniq" {
        let mut set = HashSet::new();
        for it in items {
            if let Some(ref f) = agg.field {
                if let Some(v) = resolve_event_json(it, f) {
                    set.insert(json_as_key(&v));
                }
            }
        }
        return JsonValue::Int(set.len() as i64);
    }
    let mut nums = Vec::new();
    for it in items {
        if let Some(ref f) = agg.field {
            if let Some(v) = resolve_event_json(it, f) {
                if let Some((_, si, _)) = extract_quantity(&v) {
                    nums.push(si);
                } else if let Some(n) = v.as_f64() {
                    nums.push(n);
                }
            }
        }
    }
    if nums.is_empty() {
        return JsonValue::Null;
    }
    nums.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let val = match agg.func.as_str() {
        "sum" => nums.iter().sum(),
        "avg" => nums.iter().sum::<f64>() / nums.len() as f64,
        "min" => nums[0],
        "max" => nums[nums.len() - 1],
        "p50" => percentile(&nums, 0.50),
        "p95" => percentile(&nums, 0.95),
        "p99" => percentile(&nums, 0.99),
        _ => items.len() as f64,
    };
    JsonValue::Float((val * 10000.0).round() / 10000.0)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p * sorted.len() as f64).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn split_unquoted_pipes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_q = false;
    let mut cur = String::new();
    for ch in s.chars() {
        if ch == '"' {
            in_q = !in_q;
            cur.push(ch);
        } else if !in_q && ch == '|' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

fn parse_duration_ms(raw: &str) -> i64 {
    let t = raw.trim().to_ascii_lowercase();
    if let Some(s) = t.strip_suffix("ms").and_then(|x| x.parse::<i64>().ok()) {
        return s.max(100);
    }
    if let Some(s) = t.strip_suffix('s').and_then(|x| x.parse::<i64>().ok()) {
        return (s * 1000).max(1000);
    }
    if let Some(m) = t.strip_suffix('m').and_then(|x| x.parse::<i64>().ok()) {
        return (m * 60_000).max(1000);
    }
    if let Some(h) = t.strip_suffix('h').and_then(|x| x.parse::<i64>().ok()) {
        return (h * 3_600_000).max(1000);
    }
    60_000
}

fn resolve_event_json(evt: &LogEvent, field: &str) -> Option<JsonValue> {
    match field.to_ascii_lowercase().as_str() {
        "level" | "lvl" => Some(JsonValue::Str(evt.level.as_str().into())),
        "machine" | "host" => Some(JsonValue::Str(evt.machine.clone())),
        "runid" | "run" => evt.run_id.as_ref().map(|s| JsonValue::Str(s.clone())),
        "stage" => evt.stage.as_ref().map(|s| JsonValue::Str(s.clone())),
        "logger" => Some(JsonValue::Str(evt.logger.clone())),
        "application" | "app" => evt.application.as_ref().map(|s| JsonValue::Str(s.clone())),
        "elapsedms" | "elapsed" => evt.elapsed_ms.map(JsonValue::Float),
        "message" | "msg" => Some(JsonValue::Str(evt.message.clone())),
        _ => evt
            .properties
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(field))
            .map(|(_, v)| v.clone()),
    }
}

fn json_as_key(v: &JsonValue) -> String {
    match v {
        JsonValue::Str(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => f.to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Null => "(none)".into(),
        other => other.to_json_string(),
    }
}

fn event_to_row_json(e: &LogEvent) -> JsonValue {
    let mut o = BTreeMap::new();
    o.insert("SequenceId".into(), JsonValue::Int(e.sequence_id as i64));
    o.insert("TimestampUtc".into(), JsonValue::Str(e.timestamp_utc.clone()));
    o.insert("Level".into(), JsonValue::Str(e.level.as_str().into()));
    o.insert("Machine".into(), JsonValue::Str(e.machine.clone()));
    o.insert("RunId".into(), e.run_id.as_ref().map(|s| JsonValue::Str(s.clone())).unwrap_or(JsonValue::Null));
    o.insert("Stage".into(), e.stage.as_ref().map(|s| JsonValue::Str(s.clone())).unwrap_or(JsonValue::Null));
    o.insert("ElapsedMs".into(), e.elapsed_ms.map(JsonValue::Float).unwrap_or(JsonValue::Null));
    o.insert("Logger".into(), JsonValue::Str(e.logger.clone()));
    o.insert("Message".into(), JsonValue::Str(e.message.clone()));
    JsonValue::Object(o)
}

fn events_to_rows(events: &[LogEvent]) -> (Vec<String>, Vec<BTreeMap<String, JsonValue>>) {
    let cols = vec![
        "SequenceId".into(), "TimestampUtc".into(), "Level".into(), "Machine".into(),
        "RunId".into(), "Stage".into(), "ElapsedMs".into(), "Logger".into(), "Message".into(),
    ];
    let rows = events
        .iter()
        .map(|e| match event_to_row_json(e) {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        })
        .collect();
    (cols, rows)
}

fn resolve_col(cols: &[String], raw: &str) -> String {
    cols.iter()
        .find(|c| c.eq_ignore_ascii_case(raw))
        .cloned()
        .unwrap_or_else(|| raw.to_string())
}

fn sort_rows_in_place(rows: &mut [BTreeMap<String, JsonValue>], col: &str, desc: bool) {
    rows.sort_by(|a, b| {
        let va = a.iter().find(|(k, _)| k.eq_ignore_ascii_case(col)).map(|(_, v)| v);
        let vb = b.iter().find(|(k, _)| k.eq_ignore_ascii_case(col)).map(|(_, v)| v);
        let na = va.and_then(|v| v.as_f64());
        let nb = vb.and_then(|v| v.as_f64());
        let ord = match (na, nb) {
            (Some(fa), Some(fb)) => fa.partial_cmp(&fb).unwrap_or(std::cmp::Ordering::Equal),
            _ => {
                let sa = va.map(json_as_key).unwrap_or_default();
                let sb = vb.map(json_as_key).unwrap_or_default();
                sa.cmp(&sb)
            }
        };
        if desc { ord.reverse() } else { ord }
    });
}

fn filter_pipe_rows(rows: Vec<BTreeMap<String, JsonValue>>, cond: &str) -> Vec<BTreeMap<String, JsonValue>> {
    let ops = [">=", "<=", "!=", "=", ">", "<", "~"];
    for op in ops {
        if let Some(idx) = cond.find(op) {
            if idx > 0 && idx + op.len() < cond.len() {
                let key = cond[..idx].trim();
                let exp = cond[idx + op.len()..].trim().trim_matches('"');
                return rows
                    .into_iter()
                    .filter(|r| {
                        let v = r.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v);
                        if matches!(op, ">" | ">=" | "<" | "<=") {
                            if let (Some(a), Ok(b)) = (v.and_then(|x| x.as_f64()), exp.parse::<f64>()) {
                                return match op {
                                    ">" => a > b,
                                    ">=" => a >= b,
                                    "<" => a < b,
                                    "<=" => a <= b,
                                    _ => false,
                                };
                            }
                        }
                        let s = v.map(json_as_key).unwrap_or_default();
                        match op {
                            "=" => s.eq_ignore_ascii_case(exp),
                            "!=" => !s.eq_ignore_ascii_case(exp),
                            "~" => s.to_ascii_lowercase().contains(&exp.to_ascii_lowercase()),
                            _ => false,
                        }
                    })
                    .collect();
            }
        }
    }
    rows
}

// ============================================================================
// 4. Online Drain3-Lite Pattern Miner
// ============================================================================

pub fn mine_patterns(events: &[LogEvent], max_patterns: usize) -> JsonValue {
    if events.is_empty() {
        return JsonValue::Array(Vec::new());
    }
    let min_ts = events.iter().map(|e| e.timestamp_epoch_ms).min().unwrap_or(0);
    let max_ts = events.iter().map(|e| e.timestamp_epoch_ms).max().unwrap_or(0);
    let span = ((max_ts - min_ts) as f64).max(1.0);
    let new_cutoff = min_ts + (span * 0.80) as i64;

    struct Cluster {
        id: String,
        tokens: Vec<String>,
        count: usize,
        error_count: usize,
        first_ms: i64,
        last_ms: i64,
        sample_seq: u64,
        sample_msg: String,
        buckets: [i64; 10],
    }

    let mut clusters: Vec<Cluster> = Vec::new();
    let mut tree: HashMap<(usize, String), Vec<usize>> = HashMap::new();
    let mut next_id = 1usize;

    for evt in events {
        let explicit_mt = evt
            .properties
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("MessageTemplate"))
            .and_then(|(_, v)| v.as_str());
        let src = explicit_mt.filter(|s| !s.trim().is_empty()).unwrap_or(&evt.message);
        let mut tokens: Vec<String> = src.split_whitespace().map(mask_token).collect();
        if tokens.is_empty() {
            tokens.push("(empty)".into());
        }

        let key = (tokens.len(), tokens[0].clone());
        let mut best_idx: Option<usize> = None;
        let mut best_sim = 0.0f64;

        if let Some(cands) = tree.get(&key) {
            for &ci in cands {
                let c = &clusters[ci];
                let mut same = 0usize;
                for i in 0..tokens.len() {
                    if c.tokens[i] == tokens[i] || c.tokens[i] == "<*>" {
                        same += 1;
                    }
                }
                let sim = same as f64 / tokens.len() as f64;
                if sim >= 0.5 && sim > best_sim {
                    best_sim = sim;
                    best_idx = Some(ci);
                }
            }
        }

        let ci = match best_idx {
            Some(i) => {
                let c = &mut clusters[i];
                for j in 0..tokens.len() {
                    if c.tokens[j] != tokens[j] {
                        c.tokens[j] = "<*>".into();
                    }
                }
                c.first_ms = c.first_ms.min(evt.timestamp_epoch_ms);
                c.last_ms = c.last_ms.max(evt.timestamp_epoch_ms);
                i
            }
            None => {
                let idx = clusters.len();
                let id = format!("P{:03}", next_id);
                next_id += 1;
                clusters.push(Cluster {
                    id,
                    tokens,
                    count: 0,
                    error_count: 0,
                    first_ms: evt.timestamp_epoch_ms,
                    last_ms: evt.timestamp_epoch_ms,
                    sample_seq: evt.sequence_id,
                    sample_msg: evt.message.clone(),
                    buckets: [0; 10],
                });
                tree.entry(key).or_default().push(idx);
                idx
            }
        };

        let c = &mut clusters[ci];
        c.count += 1;
        if evt.level >= LogSeverity::Error {
            c.error_count += 1;
        }
        let bi = ((((evt.timestamp_epoch_ms - min_ts) as f64 / span) * 9.99).clamp(0.0, 9.0)) as usize;
        c.buckets[bi] += 1;
    }

    let total = events.len() as f64;
    clusters.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| b.error_count.cmp(&a.error_count)));
    clusters.truncate(max_patterns.max(1));

    let out: Vec<JsonValue> = clusters
        .into_iter()
        .map(|c| {
            let is_new = c.first_ms >= new_cutoff || (c.count <= 2 && c.error_count > 0);
            let pct = ((c.count as f64 / total) * 10000.0).round() / 100.0;
            let mut o = BTreeMap::new();
            o.insert("patternId".into(), JsonValue::Str(c.id));
            o.insert("template".into(), JsonValue::Str(c.tokens.join(" ")));
            o.insert("count".into(), JsonValue::Int(c.count as i64));
            o.insert("errorCount".into(), JsonValue::Int(c.error_count as i64));
            o.insert("percentage".into(), JsonValue::Float(pct));
            o.insert("firstSeenUtc".into(), JsonValue::Str(epoch_ms_to_iso(c.first_ms)));
            o.insert("lastSeenUtc".into(), JsonValue::Str(epoch_ms_to_iso(c.last_ms)));
            o.insert("sampleSeq".into(), JsonValue::Int(c.sample_seq as i64));
            o.insert("sampleMessage".into(), JsonValue::Str(c.sample_msg));
            o.insert("isNew".into(), JsonValue::Bool(is_new));
            o.insert("sparkline".into(), JsonValue::Array(c.buckets.iter().map(|&n| JsonValue::Int(n)).collect()));
            JsonValue::Object(o)
        })
        .collect();
    JsonValue::Array(out)
}

fn mask_token(tok: &str) -> String {
    if tok.starts_with('{') && tok.ends_with('}') {
        return tok.to_string();
    }
    if tok.to_ascii_lowercase().starts_with("0x") && tok.len() > 2 {
        return "<*>".into();
    }
    let clean = tok.trim_end_matches(|c: char| matches!(c, ',' | '.' | ';' | ':'));
    if clean.len() == 36 && clean.chars().filter(|&c| c == '-').count() == 4 {
        return "<*>".into();
    }
    let num_clean = tok.trim_end_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | 'm' | 's' | 'V' | 'A' | 'W' | '%'));
    if !num_clean.is_empty() && num_clean.parse::<f64>().is_ok() {
        return "<*>".into();
    }
    if tok.chars().filter(|&c| c == '.').count() == 3
        && tok.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':')
    {
        return "<*>".into();
    }
    if tok.len() >= 2 && ((tok.starts_with('"') && tok.ends_with('"')) || (tok.starts_with('\'') && tok.ends_with('\''))) {
        return "<*>".into();
    }
    if let Some(eq) = tok.find('=') {
        if eq > 0 && eq + 1 < tok.len() {
            return format!("{}=<*>", &tok[..eq]);
        }
    }
    tok.to_string()
}
