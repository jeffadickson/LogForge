//! Wire protocol parsers: NDJSON, JSON arrays, Apache Chainsaw XML (log4j:event), and OTLP JSON.

use crate::json::{parse_json, JsonValue};
use crate::model::{epoch_ms_to_iso, LogEvent, LogSeverity};

pub fn parse_payload(payload: &str) -> Vec<LogEvent> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if trimmed.starts_with('<') {
        return parse_chainsaw_xml(trimmed);
    }

    if trimmed.starts_with('[') {
        if let Ok(JsonValue::Array(arr)) = parse_json(trimmed) {
            return arr.iter().filter_map(LogEvent::from_json_value).collect();
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('<') {
            out.extend(parse_chainsaw_xml(l));
        } else if let Ok(val) = parse_json(l) {
            if let Some(evt) = LogEvent::from_json_value(&val) {
                out.push(evt);
            }
        }
    }
    out
}

pub fn parse_chainsaw_xml(xml: &str) -> Vec<LogEvent> {
    let mut events = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_ci(rest, "<log4j:event").or_else(|| find_ci(rest, "<event")) {
        let after_start = &rest[start..];
        let tag_end = match after_start.find('>') {
            Some(idx) => idx,
            None => break,
        };
        let attrs_raw = &after_start[..tag_end];
        let close_tag = if after_start.to_ascii_lowercase().starts_with("<log4j:event") {
            "</log4j:event>"
        } else {
            "</event>"
        };
        let end_rel = match find_ci(after_start, close_tag) {
            Some(idx) => idx,
            None => break,
        };
        let body = &after_start[tag_end + 1..end_rel];

        let mut evt = LogEvent::default();
        if let Some(logger) = extract_xml_attr(attrs_raw, "logger") {
            evt.logger = logger;
        }
        if let Some(level) = extract_xml_attr(attrs_raw, "level") {
            evt.level = LogSeverity::parse(&level).unwrap_or(LogSeverity::Info);
        }
        if let Some(ts_raw) = extract_xml_attr(attrs_raw, "timestamp") {
            if let Ok(ms) = ts_raw.parse::<i64>() {
                evt.timestamp_epoch_ms = ms;
                evt.timestamp_utc = epoch_ms_to_iso(ms);
            }
        }
        if let Some(thread) = extract_xml_attr(attrs_raw, "thread") {
            evt.thread_id = Some(thread);
        }

        if let Some(msg) = extract_xml_element(body, "log4j:message")
            .or_else(|| extract_xml_element(body, "message"))
        {
            evt.message = decode_xml_entities(&msg);
        }
        if let Some(thr) = extract_xml_element(body, "log4j:throwable")
            .or_else(|| extract_xml_element(body, "throwable"))
        {
            let decoded = decode_xml_entities(&thr);
            if !decoded.trim().is_empty() {
                evt.exception = Some(decoded);
            }
        }

        // Extract <log4j:data name="..." value="..." />
        let mut prop_scan = body;
        while let Some(d_start) = find_ci(prop_scan, "<log4j:data").or_else(|| find_ci(prop_scan, "<data")) {
            let d_slice = &prop_scan[d_start..];
            let d_end = match d_slice.find('>') {
                Some(i) => i,
                None => break,
            };
            let tag = &d_slice[..d_end];
            if let (Some(name), Some(val)) = (extract_xml_attr(tag, "name"), extract_xml_attr(tag, "value")) {
                evt.properties.insert(
                    decode_xml_entities(&name),
                    JsonValue::Str(decode_xml_entities(&val)),
                );
            }
            prop_scan = &d_slice[d_end + 1..];
        }

        events.push(evt.normalize_promoted_fields());
        rest = &after_start[end_rel + close_tag.len()..];
    }
    events
}

pub fn parse_otlp_json(json_str: &str) -> Result<Vec<LogEvent>, String> {
    let root = parse_json(json_str)?;
    let resource_logs = match root.get_ci("resourceLogs").and_then(|v| v.as_array()) {
        Some(arr) => arr,
        None => return Ok(Vec::new()),
    };

    let mut out = Vec::new();
    for rl in resource_logs {
        let mut res_props = std::collections::BTreeMap::new();
        if let Some(attrs) = rl
            .get_ci("resource")
            .and_then(|r| r.get_ci("attributes"))
            .and_then(|a| a.as_array())
        {
            read_otlp_attrs(attrs, &mut res_props);
        }

        let scope_logs = match rl.get_ci("scopeLogs").and_then(|v| v.as_array()) {
            Some(arr) => arr,
            None => continue,
        };

        for sl in scope_logs {
            let scope_name = sl
                .get_ci("scope")
                .and_then(|s| s.get_ci("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("OTLP")
                .to_string();

            let records = match sl.get_ci("logRecords").and_then(|v| v.as_array()) {
                Some(arr) => arr,
                None => continue,
            };

            for rec in records {
                let mut evt = LogEvent::default();
                evt.logger = scope_name.clone();
                evt.properties = res_props.clone();
                if let Some(attrs) = rec.get_ci("attributes").and_then(|a| a.as_array()) {
                    read_otlp_attrs(attrs, &mut evt.properties);
                }

                if let Some(nano_val) = rec.get_ci("timeUnixNano") {
                    let nanos: i64 = nano_val
                        .as_i64()
                        .or_else(|| nano_val.as_str().and_then(|s| s.parse().ok()))
                        .unwrap_or(0);
                    if nanos > 0 {
                        let ms = nanos / 1_000_000;
                        evt.timestamp_epoch_ms = ms;
                        evt.timestamp_utc = epoch_ms_to_iso(ms);
                    }
                }

                if let Some(sev_txt) = rec.get_ci("severityText").and_then(|v| v.as_str()) {
                    evt.level = LogSeverity::parse(sev_txt).unwrap_or(LogSeverity::Info);
                } else if let Some(sev_num) = rec.get_ci("severityNumber").and_then(|v| v.as_i64()) {
                    evt.level = match sev_num {
                        ..=4 => LogSeverity::Trace,
                        5..=8 => LogSeverity::Debug,
                        9..=12 => LogSeverity::Info,
                        13..=16 => LogSeverity::Warn,
                        17..=20 => LogSeverity::Error,
                        _ => LogSeverity::Fatal,
                    };
                }

                if let Some(body) = rec.get_ci("body") {
                    evt.message = unwrap_any_value(body).to_display_string();
                }
                if let Some(r) = evt.properties.get("run.id") {
                    evt.run_id = Some(r.to_display_string());
                }
                if let Some(h) = evt.properties.get("host.name") {
                    evt.machine = h.to_display_string();
                }
                if let Some(s) = evt.properties.get("service.name") {
                    evt.application = Some(s.to_display_string());
                }

                out.push(evt.normalize_promoted_fields());
            }
        }
    }

    Ok(out)
}

fn read_otlp_attrs(attrs: &[JsonValue], target: &mut std::collections::BTreeMap<String, JsonValue>) {
    for item in attrs {
        if let (Some(k), Some(v)) = (
            item.get_ci("key").and_then(|x| x.as_str()),
            item.get_ci("value"),
        ) {
            target.insert(k.to_string(), unwrap_any_value(v));
        }
    }
}

fn unwrap_any_value(v: &JsonValue) -> JsonValue {
    if let Some(s) = v.get_ci("stringValue").and_then(|x| x.as_str()) {
        return JsonValue::Str(s.to_string());
    }
    if let Some(i) = v.get_ci("intValue") {
        if let Some(n) = i.as_i64().or_else(|| i.as_str().and_then(|s| s.parse().ok())) {
            return JsonValue::Int(n);
        }
    }
    if let Some(d) = v.get_ci("doubleValue").and_then(|x| x.as_f64()) {
        return JsonValue::Float(d);
    }
    if let Some(b) = v.get_ci("boolValue").and_then(|x| x.as_bool()) {
        return JsonValue::Bool(b);
    }
    v.clone()
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .to_ascii_lowercase()
        .find(&needle.to_ascii_lowercase())
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    let pattern = format!("{attr_name}=");
    let lower = tag.to_ascii_lowercase();
    let idx = lower.find(&pattern.to_ascii_lowercase())?;
    let after = tag[idx + pattern.len()..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote)?;
    Some(decode_xml_entities(&rest[..end]))
}

fn extract_xml_element(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = find_ci(body, &open)?;
    let after = &body[start..];
    let gt = after.find('>')?;
    let content_start = &after[gt + 1..];
    let end = find_ci(content_start, &close)?;
    let raw = &content_start[..end];
    let trimmed = raw.trim();
    if let Some(cdata) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        return Some(cdata.to_string());
    }
    Some(trimmed.to_string())
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}
