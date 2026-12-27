//! Zero-dependency ZIP Store (method 0) + CRC32 builder for `.lfpack` forensic incident bundles.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use crate::alerts::AnnotationStore;
use crate::artifacts::ArtifactPolicy;
use crate::json::JsonValue;
use crate::model::{now_utc_iso_and_ms, LogArtifact, LogEvent};
use crate::query::{filter_events, LogFilter};

pub struct BundleExportResult {
    pub zip_bytes: Vec<u8>,
    pub event_count: usize,
    pub bundled_artifacts: usize,
    pub warnings: Vec<String>,
}

pub fn export_incident_bundle(
    all_events: &[LogEvent],
    filter: Option<&LogFilter>,
    artifact_policy: &ArtifactPolicy,
    annotations: Option<&AnnotationStore>,
    engine_name: &str,
) -> BundleExportResult {
    let filtered: Vec<LogEvent> = match filter {
        Some(f) => filter_events(all_events, f),
        None => all_events.to_vec(),
    };

    let mut warnings = Vec::new();
    let mut bundled_artifacts = 0usize;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut rewritten = Vec::with_capacity(filtered.len());

    for evt in &filtered {
        if evt.artifacts.is_empty() {
            rewritten.push(evt.clone());
            continue;
        }
        let mut new_arts = Vec::with_capacity(evt.artifacts.len());
        for (idx, art) in evt.artifacts.iter().enumerate() {
            let lower = art.path.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                new_arts.push(art.clone());
                continue;
            }
            match artifact_policy.validate_local_file(&art.path) {
                Ok(canon) => match fs::read(&canon) {
                    Ok(bytes) => {
                        let fname = Path::new(&canon)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("artifact.bin");
                        let safe = sanitize_filename(fname);
                        let rel = format!("artifacts/{}_{}_{}", evt.sequence_id, idx, safe);
                        if seen_paths.insert(rel.clone()) {
                            entries.push((rel.clone(), bytes));
                            bundled_artifacts += 1;
                        }
                        new_arts.push(LogArtifact {
                            kind: art.kind.clone(),
                            path: rel,
                            label: art.label.clone(),
                            mime_type: art.mime_type.clone(),
                        });
                    }
                    Err(e) => {
                        warnings.push(format!("seq #{} artifact[{idx}] read failed: {e}", evt.sequence_id));
                        new_arts.push(art.clone());
                    }
                },
                Err((_, msg)) => {
                    warnings.push(format!("seq #{} artifact[{idx}] skipped: {msg}", evt.sequence_id));
                    new_arts.push(art.clone());
                }
            }
        }
        let mut copy = evt.clone();
        copy.artifacts = new_arts;
        rewritten.push(copy);
    }

    let mut ndjson = String::new();
    for e in &rewritten {
        ndjson.push_str(&e.to_ndjson_line());
        ndjson.push('\n');
    }
    entries.push(("events.ndjson".to_string(), ndjson.into_bytes()));

    let (now_iso, _) = now_utc_iso_and_ms();
    let mut manifest = BTreeMap::new();
    manifest.insert("format".into(), JsonValue::Str("logforge-lfpack".into()));
    manifest.insert("version".into(), JsonValue::Int(1));
    manifest.insert("exportedAtUtc".into(), JsonValue::Str(now_iso));
    manifest.insert("engine".into(), JsonValue::Str(engine_name.to_string()));
    manifest.insert("eventCount".into(), JsonValue::Int(rewritten.len() as i64));
    manifest.insert("bundledArtifacts".into(), JsonValue::Int(bundled_artifacts as i64));
    manifest.insert(
        "filterQuery".into(),
        filter
            .and_then(|f| f.search_query.as_ref())
            .map(|q| JsonValue::Str(q.clone()))
            .unwrap_or(JsonValue::Null),
    );
    manifest.insert(
        "annotations".into(),
        JsonValue::Array(
            annotations
                .map(|a| a.get_annotations().iter().map(|x| x.to_json_value()).collect())
                .unwrap_or_default(),
        ),
    );
    manifest.insert(
        "colorRules".into(),
        JsonValue::Array(
            annotations
                .map(|a| a.get_color_rules().iter().map(|x| x.to_json_value()).collect())
                .unwrap_or_default(),
        ),
    );
    manifest.insert(
        "warnings".into(),
        JsonValue::Array(warnings.iter().cloned().map(JsonValue::Str).collect()),
    );
    entries.push((
        "manifest.json".to_string(),
        JsonValue::Object(manifest).to_json_string().into_bytes(),
    ));

    entries.push((
        "viewer.html".to_string(),
        build_offline_viewer_html(&rewritten).into_bytes(),
    ));

    let zip_bytes = build_zip_deflated(&entries);
    BundleExportResult {
        zip_bytes,
        event_count: rewritten.len(),
        bundled_artifacts,
        warnings,
    }
}

fn sanitize_filename(name: &str) -> String {
    if name.is_empty() {
        return "artifact.bin".to_string();
    }
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn build_offline_viewer_html(events: &[LogEvent]) -> String {
    let arr = JsonValue::Array(events.iter().map(|e| e.to_json_value()).collect())
        .to_json_string()
        .replace("</", "<\\/");
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /><title>LogForge Incident Bundle (.lfpack)</title>
<style>
  body {{ margin:0; font-family:system-ui,sans-serif; background:#070b14; color:#e2e8f0; }}
  header {{ padding:12px 16px; background:#0d1424; border-bottom:1px solid #1e293b; display:flex; gap:12px; align-items:center; }}
  input {{ background:#10182b; color:#e2e8f0; border:1px solid #334155; border-radius:6px; padding:6px 10px; width:340px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; font-family:ui-monospace,monospace; }}
  th, td {{ text-align:left; padding:5px 8px; border-bottom:1px solid #1e293b; }}
  th {{ background:#10182b; position:sticky; top:0; }}
  .ERR, .FTL {{ color:#f87171; }} .WRN {{ color:#fbbf24; }} .INF {{ color:#34d399; }}
  a {{ color:#38bdf8; }}
</style></head><body>
<header><strong>LogForge Incident Bundle (.lfpack)</strong><span id="cnt"></span><input id="q" placeholder="Filter events..." /></header>
<table><thead><tr><th>#</th><th>Time</th><th>Lvl</th><th>Machine</th><th>Run</th><th>Stage</th><th>ms</th><th>Logger</th><th>Message</th><th>Artifacts</th></tr></thead><tbody id="tb"></tbody></table>
<script>
const EVENTS = {arr};
const tb=document.getElementById('tb'),q=document.getElementById('q'),cnt=document.getElementById('cnt');
function esc(s){{return String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));}}
function render(){{
  const n=q.value.trim().toLowerCase();
  const rows=n?EVENTS.filter(e=>JSON.stringify(e).toLowerCase().includes(n)):EVENTS;
  cnt.textContent=rows.length+' / '+EVENTS.length+' events';
  tb.innerHTML=rows.map(e=>{{
    const arts=(e.artifacts||[]).map(a=>`<a href="${{esc(a.path)}}" target="_blank">${{esc(a.label||a.kind)}}</a>`).join(' ');
    return `<tr class="${{esc((e.level||'').slice(0,3).toUpperCase())}}"><td>${{e.sequenceId}}</td><td>${{esc((e.timestampUtc||'').slice(11,23))}}</td><td>${{esc(e.level)}}</td><td>${{esc(e.machine)}}</td><td>${{esc(e.runId||'')}}</td><td>${{esc(e.stage||'')}}</td><td>${{e.elapsedMs??''}}</td><td>${{esc(e.logger)}}</td><td>${{esc(e.message)}}</td><td>${{arts}}</td></tr>`;
  }}).join('');
}}
q.addEventListener('input',render);render();
</script></body></html>"#
    )
}

pub fn crc32(data: &[u8]) -> u32 {
    crate::gzip::crc32(data)
}

pub fn build_zip_deflated(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    build_zip_impl(entries, true)
}

pub fn build_zip_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    build_zip_impl(entries, false)
}

fn build_zip_impl(entries: &[(String, Vec<u8>)], use_deflate: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let uncomp_size = data.len() as u32;
        let (method, payload_owned): (u16, Option<Vec<u8>>) = if use_deflate && data.len() >= 32 {
            let deflated = crate::gzip::deflate_compress(data);
            if deflated.len() < data.len() {
                (8u16, Some(deflated))
            } else {
                (0u16, None)
            }
        } else {
            (0u16, None)
        };
        let payload: &[u8] = payload_owned.as_deref().unwrap_or(data);
        let comp_size = payload.len() as u32;
        let offset = out.len() as u32;

        // Local file header (30 + name_len)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&uncomp_size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&comp_size.to_le_bytes());
        central.extend_from_slice(&uncomp_size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
