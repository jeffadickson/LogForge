//! Built-in zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server
//! supporting both Streamable HTTP (`POST /mcp`) and stdio (`logforge-rs mcp`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

use crate::analyze::{analyze_bubbleup, build_waterfall, diff_runs, execute_pipe_query, mine_patterns};
use crate::artifacts::ArtifactPolicy;
use crate::json::{parse_json, JsonValue};
use crate::model::LogSeverity;
use crate::query::{filter_events, LogFilter};
use crate::store::LogEventStore;
use crate::v3_engines::{find_similar_events, investigate_incident};

pub struct McpServer {
    store: Arc<LogEventStore>,
    artifact_policy: ArtifactPolicy,
}

impl McpServer {
    pub fn new(store: Arc<LogEventStore>, artifact_policy: ArtifactPolicy) -> Self {
        Self { store, artifact_policy }
    }

    pub fn run_stdio(&self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut out = stdout.lock();
        for line_res in stdin.lock().lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = self.handle_json_rpc(trimmed);
            if !resp.is_empty() {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_json_rpc(&self, body: &str) -> String {
        let req = match parse_json(body) {
            Ok(v) => v,
            Err(e) => return rpc_error(JsonValue::Null, -32700, &format!("Parse error: {e}")),
        };

        let id = req.get_ci("id").cloned().unwrap_or(JsonValue::Null);
        let method = req.get_ci("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get_ci("params").cloned().unwrap_or(JsonValue::Object(BTreeMap::new()));

        match method {
            "notifications/initialized" => String::new(),
            "ping" => {
                let mut o = BTreeMap::new();
                o.insert("ok".into(), JsonValue::Bool(true));
                rpc_result(id, JsonValue::Object(o))
            }
            "initialize" => {
                let mut tools_cap = BTreeMap::new();
                tools_cap.insert("listChanged".into(), JsonValue::Bool(false));
                let mut caps = BTreeMap::new();
                caps.insert("tools".into(), JsonValue::Object(tools_cap));
                let mut info = BTreeMap::new();
                info.insert("name".into(), JsonValue::Str("logforge".into()));
                info.insert("version".into(), JsonValue::Str("2.0.0".into()));
                let mut res = BTreeMap::new();
                res.insert("protocolVersion".into(), JsonValue::Str("2024-11-05".into()));
                res.insert("capabilities".into(), JsonValue::Object(caps));
                res.insert("serverInfo".into(), JsonValue::Object(info));
                rpc_result(id, JsonValue::Object(res))
            }
            "tools/list" => {
                let mut res = BTreeMap::new();
                res.insert("tools".into(), tool_definitions());
                rpc_result(id, JsonValue::Object(res))
            }
            "tools/call" => self.handle_tool_call(id, &params),
            other => rpc_error(id, -32601, &format!("Method not found: {other}")),
        }
    }

    fn handle_tool_call(&self, id: JsonValue, params: &JsonValue) -> String {
        let Some(tool_name) = params.get_ci("name").and_then(|v| v.as_str()) else {
            return rpc_error(id, -32602, "tools/call requires 'name'.");
        };
        let args = params
            .get_ci("arguments")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
        let snap = self.store.snapshot();

        let payload = match tool_name {
            "query_logs" => {
                let query = arg_str(&args, "query");
                let level = arg_str(&args, "level");
                let run_id = arg_str(&args, "runId");
                let limit = arg_usize(&args, "limit", 50).clamp(1, 500);

                let mut filter = LogFilter {
                    search_query: query,
                    run_id,
                    ..LogFilter::default()
                };
                if let Some(lvl_str) = level {
                    let min_lvl = LogSeverity::parse(&lvl_str).unwrap_or(LogSeverity::Info);
                    let set: HashSet<LogSeverity> = LogSeverity::all()
                        .into_iter()
                        .filter(|&l| l >= min_lvl)
                        .collect();
                    filter.levels = Some(set);
                }
                let matches = filter_events(&snap, &filter);
                let start = matches.len().saturating_sub(limit);
                let slice = &matches[start..];
                let mut o = BTreeMap::new();
                o.insert("totalMatched".into(), JsonValue::Int(matches.len() as i64));
                o.insert("returned".into(), JsonValue::Int(slice.len() as i64));
                o.insert("events".into(), JsonValue::Array(slice.iter().map(|e| e.to_json_value()).collect()));
                JsonValue::Object(o)
            }
            "run_pipe_query" => {
                let q = arg_str(&args, "query").unwrap_or_else(|| "| top 10 Logger".into());
                execute_pipe_query(&snap, &q, None)
            }
            "get_error_summary" => {
                let run_id = arg_str(&args, "runId");
                let limit = arg_usize(&args, "limit", 25).clamp(1, 200);
                let filter = LogFilter {
                    run_id,
                    levels: Some([LogSeverity::Error, LogSeverity::Fatal].into_iter().collect()),
                    ..LogFilter::default()
                };
                let errors = filter_events(&snap, &filter);
                let patterns = mine_patterns(&errors, 20);
                let start = errors.len().saturating_sub(limit);
                let mut o = BTreeMap::new();
                o.insert("errorCount".into(), JsonValue::Int(errors.len() as i64));
                o.insert("topPatterns".into(), patterns);
                o.insert(
                    "recentErrors".into(),
                    JsonValue::Array(errors[start..].iter().map(|e| e.to_json_value()).collect()),
                );
                JsonValue::Object(o)
            }
            "get_patterns" => {
                let query = arg_str(&args, "query");
                let max_p = arg_usize(&args, "maxPatterns", 50);
                let filtered = match query {
                    Some(q) if !q.trim().is_empty() => filter_events(
                        &snap,
                        &LogFilter {
                            search_query: Some(q),
                            ..LogFilter::default()
                        },
                    ),
                    _ => snap,
                };
                mine_patterns(&filtered, max_p)
            }
            "bubble_up" => {
                let aq = arg_str(&args, "anomalyQuery").filter(|s| !s.trim().is_empty());
                let bq = arg_str(&args, "baselineQuery").filter(|s| !s.trim().is_empty());
                let af = aq.map(|q| LogFilter { search_query: Some(q), ..LogFilter::default() });
                let bf = bq.map(|q| LogFilter { search_query: Some(q), ..LogFilter::default() });
                analyze_bubbleup(&snap, af.as_ref(), bf.as_ref(), 12)
            }
            "get_run_waterfall" => {
                let run_id = arg_str(&args, "runId");
                let trace_id = arg_str(&args, "traceId");
                build_waterfall(&snap, run_id.as_deref(), trace_id.as_deref())
            }
            "diff_runs" => {
                let Some(b) = arg_str(&args, "baselineRunId") else {
                    return rpc_error(id, -32602, "baselineRunId is required.");
                };
                let Some(t) = arg_str(&args, "targetRunId") else {
                    return rpc_error(id, -32602, "targetRunId is required.");
                };
                diff_runs(&snap, &b, &t)
            }
            "get_artifact_metadata" => {
                let seq = arg_u64(&args, "seq", 0);
                match self.store.get_by_sequence_id(seq) {
                    None => {
                        let mut o = BTreeMap::new();
                        o.insert("found".into(), JsonValue::Bool(false));
                        o.insert("seq".into(), JsonValue::Int(seq as i64));
                        JsonValue::Object(o)
                    }
                    Some(evt) => {
                        let arts: Vec<JsonValue> = evt
                            .artifacts
                            .iter()
                            .enumerate()
                            .map(|(idx, a)| {
                                let mut ao = BTreeMap::new();
                                ao.insert("index".into(), JsonValue::Int(idx as i64));
                                ao.insert("kind".into(), JsonValue::Str(a.kind.clone()));
                                ao.insert("path".into(), JsonValue::Str(a.path.clone()));
                                if let Some(ref l) = a.label {
                                    ao.insert("label".into(), JsonValue::Str(l.clone()));
                                }
                                if let Some(ref m) = a.mime_type {
                                    ao.insert("mimeType".into(), JsonValue::Str(m.clone()));
                                }
                                match self.artifact_policy.validate_local_file(&a.path) {
                                    Ok(canon) => {
                                        ao.insert("policyStatus".into(), JsonValue::Str("Ok".into()));
                                        if let Ok(meta) = fs::metadata(&canon) {
                                            ao.insert("sizeBytes".into(), JsonValue::Int(meta.len() as i64));
                                        }
                                    }
                                    Err((err, msg)) => {
                                        ao.insert("policyStatus".into(), JsonValue::Str(format!("{err:?}")));
                                        ao.insert("error".into(), JsonValue::Str(msg));
                                    }
                                }
                                JsonValue::Object(ao)
                            })
                            .collect();
                        let mut o = BTreeMap::new();
                        o.insert("found".into(), JsonValue::Bool(true));
                        o.insert("seq".into(), JsonValue::Int(seq as i64));
                        if let Some(r) = evt.run_id {
                            o.insert("runId".into(), JsonValue::Str(r));
                        }
                        if let Some(s) = evt.stage {
                            o.insert("stage".into(), JsonValue::Str(s));
                        }
                        o.insert("artifacts".into(), JsonValue::Array(arts));
                        JsonValue::Object(o)
                    }
                }
            }
            "investigate_incident" => investigate_incident(&snap),
            "find_similar_events" => {
                let seq = arg_u64(&args, "seq", 0);
                let top = arg_usize(&args, "top", 10);
                find_similar_events(&snap, seq, top)
            }
            other => return rpc_error(id, -32602, &format!("Unknown MCP tool: {other}")),
        };

        let mut text_item = BTreeMap::new();
        text_item.insert("type".into(), JsonValue::Str("text".into()));
        text_item.insert("text".into(), JsonValue::Str(payload.to_json_string()));
        let mut res = BTreeMap::new();
        res.insert("content".into(), JsonValue::Array(vec![JsonValue::Object(text_item)]));
        rpc_result(id, JsonValue::Object(res))
    }
}

fn tool_definitions() -> JsonValue {
    let defs = [
        ("query_logs", "Query structured LogForge events using LogForge query syntax.", &["query", "level", "runId", "limit"][..]),
        ("run_pipe_query", "Run a pipe aggregation query (e.g. 'level>=warn | stats count(), p95(ElapsedMs) by Machine, Stage').", &["query"]),
        ("get_error_summary", "Summarize Error/Fatal events and clustered failure patterns.", &["runId", "limit"]),
        ("get_patterns", "Cluster log messages into Drain3-lite templates and highlight newly appearing patterns.", &["query", "maxPatterns"]),
        ("bubble_up", "Honeycomb-style BubbleUp root-cause diff comparing anomalyQuery against baseline.", &["anomalyQuery", "baselineQuery"]),
        ("get_run_waterfall", "Build a chronological Gantt stage/span waterfall and detect dead-air gaps.", &["runId", "traceId"]),
        ("diff_runs", "Compare per-stage latencies and errors between baselineRunId and targetRunId.", &["baselineRunId", "targetRunId"]),
        ("get_artifact_metadata", "Inspect attached screenshots, Playwright traces, and ArtifactPolicy status for a SequenceId.", &["seq"]),
        ("investigate_incident", "One-call automated root-cause dossier combining EWMA change-point anomalies, BubbleUp dimensions, and emerging Drain3 patterns.", &[]),
        ("find_similar_events", "Zero-dependency BM25 + 3-gram Jaccard semantic similarity search to find events similar to a target SequenceId.", &["seq", "top"]),
    ];

    let arr: Vec<JsonValue> = defs
        .iter()
        .map(|(name, desc, props_list)| {
            let mut props = BTreeMap::new();
            for &p in *props_list {
                let mut pt = BTreeMap::new();
                let ty = if p == "limit" || p == "maxPatterns" || p == "seq" || p == "top" { "integer" } else { "string" };
                pt.insert("type".into(), JsonValue::Str(ty.into()));
                props.insert(p.to_string(), JsonValue::Object(pt));
            }
            let mut schema = BTreeMap::new();
            schema.insert("type".into(), JsonValue::Str("object".into()));
            schema.insert("properties".into(), JsonValue::Object(props));

            let mut t = BTreeMap::new();
            t.insert("name".into(), JsonValue::Str((*name).into()));
            t.insert("description".into(), JsonValue::Str((*desc).into()));
            t.insert("inputSchema".into(), JsonValue::Object(schema));
            JsonValue::Object(t)
        })
        .collect();
    JsonValue::Array(arr)
}

fn arg_str(args: &JsonValue, name: &str) -> Option<String> {
    args.get_ci(name).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn arg_usize(args: &JsonValue, name: &str, def: usize) -> usize {
    args.get_ci(name).and_then(|v| v.as_i64()).map(|i| i.max(0) as usize).unwrap_or(def)
}

fn arg_u64(args: &JsonValue, name: &str, def: u64) -> u64 {
    args.get_ci(name).and_then(|v| v.as_i64()).map(|i| i.max(0) as u64).unwrap_or(def)
}

fn rpc_result(id: JsonValue, result: JsonValue) -> String {
    let mut o = BTreeMap::new();
    o.insert("jsonrpc".into(), JsonValue::Str("2.0".into()));
    o.insert("id".into(), id);
    o.insert("result".into(), result);
    JsonValue::Object(o).to_json_string()
}

fn rpc_error(id: JsonValue, code: i64, message: &str) -> String {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Int(code));
    err.insert("message".into(), JsonValue::Str(message.to_string()));
    let mut o = BTreeMap::new();
    o.insert("jsonrpc".into(), JsonValue::Str("2.0".into()));
    o.insert("id".into(), id);
    o.insert("error".into(), JsonValue::Object(err));
    JsonValue::Object(o).to_json_string()
}
