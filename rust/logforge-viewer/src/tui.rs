//! Pretty Truecolor + Unicode box-drawing ANSI Terminal UI for LogForge Rust.
//! Works both standalone (`logforge-rs tui`) and embedded (`forge.run_tui()`),
//! with deterministic `render_frame` output for unit testing without a TTY.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::analyze::{build_waterfall, mine_patterns};
use crate::artifacts::open_artifact;
use crate::model::{LogArtifact, LogEvent, LogSeverity};
use crate::query::{
    build_machine_run_tree, compute_metrics, filter_events, group_key, GroupByMode, LogFilter,
    SavedFilter, SavedFilterStore,
};
use crate::store::LogEventStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiInputMode {
    Normal,
    Search,
    SavedFilters,
    SaveFilterName,
    Waterfall,
    Patterns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiDeltaMode {
    Clock,
    DeltaPrev,
    DeltaAnchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiFocusPane {
    Events,
    Sidebar,
}

#[derive(Debug, Clone)]
pub struct TuiOptions {
    pub title: String,
    pub status_banner: Option<String>,
}

impl Default for TuiOptions {
    fn default() -> Self {
        Self {
            title: "LogForge Rust".to_string(),
            status_banner: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SidebarNode {
    pub label: String,
    pub machine: Option<String>,
    pub run_id: Option<String>,
    pub event_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone)]
pub struct TuiState {
    pub filter: LogFilter,
    pub is_paused: bool,
    pub paused_at_seq: u64,
    pub is_following: bool,
    pub show_sidebar: bool,
    pub show_details: bool,
    pub focus: TuiFocusPane,
    pub input_mode: TuiInputMode,
    pub selected_event_index: usize,
    pub event_scroll_offset: usize,
    pub selected_sidebar_index: usize,
    pub selected_filter_index: usize,
    pub input_buffer: String,
    pub status_message: String,
    pub bookmarks: HashSet<u64>,
    pub anchor_seq: Option<u64>,
    pub delta_mode: TuiDeltaMode,
}

impl Default for TuiState {
    fn default() -> Self {
        let mut levels = HashSet::new();
        for l in LogSeverity::all() {
            levels.insert(l);
        }
        Self {
            filter: LogFilter {
                levels: Some(levels),
                ..LogFilter::default()
            },
            is_paused: false,
            paused_at_seq: 0,
            is_following: true,
            show_sidebar: true,
            show_details: true,
            focus: TuiFocusPane::Events,
            input_mode: TuiInputMode::Normal,
            selected_event_index: 0,
            event_scroll_offset: 0,
            selected_sidebar_index: 0,
            selected_filter_index: 0,
            input_buffer: String::new(),
            status_message: "Ready".to_string(),
            bookmarks: HashSet::new(),
            anchor_seq: None,
            delta_mode: TuiDeltaMode::Clock,
        }
    }
}

pub struct TuiRenderResult {
    pub lines: Vec<String>,
    pub visible_events: Vec<LogEvent>,
    pub sidebar_nodes: Vec<SidebarNode>,
}

pub fn render_frame(
    store: &LogEventStore,
    filter_store: &SavedFilterStore,
    state: &mut TuiState,
    width: usize,
    height: usize,
    title: &str,
    use_ansi: bool,
) -> TuiRenderResult {
    let width = width.max(60);
    let height = height.max(14);

    let raw_snapshot: Vec<LogEvent> = if state.is_paused {
        store
            .snapshot()
            .into_iter()
            .filter(|e| e.sequence_id <= state.paused_at_seq)
            .collect()
    } else {
        store.snapshot()
    };

    let buffered_count = if state.is_paused {
        store.count_after(state.paused_at_seq)
    } else {
        0
    };

    let filtered = filter_events(&raw_snapshot, &state.filter);
    let metrics = compute_metrics(&raw_snapshot);
    let sparkline = render_unicode_sparkline(&metrics.histogram);

    let tree = build_machine_run_tree(&raw_snapshot);
    let mut sidebar_nodes = vec![SidebarNode {
        label: "All Events".to_string(),
        machine: None,
        run_id: None,
        event_count: raw_snapshot.len(),
        error_count: raw_snapshot
            .iter()
            .filter(|e| e.level >= LogSeverity::Error)
            .count(),
    }];
    for m in tree {
        sidebar_nodes.push(SidebarNode {
            label: m.machine.clone(),
            machine: Some(m.machine.clone()),
            run_id: None,
            event_count: m.event_count,
            error_count: m.error_count,
        });
        for r in m.runs {
            sidebar_nodes.push(SidebarNode {
                label: format!("  {}", r.key),
                machine: Some(m.machine.clone()),
                run_id: r.run_id,
                event_count: r.event_count,
                error_count: r.error_count,
            });
        }
    }

    if filtered.is_empty() {
        state.selected_event_index = 0;
        state.event_scroll_offset = 0;
    } else {
        if state.is_following && !state.is_paused {
            state.selected_event_index = filtered.len() - 1;
        }
        state.selected_event_index = state.selected_event_index.min(filtered.len() - 1);
    }

    let mut lines = Vec::with_capacity(height);

    // 1. Pretty Truecolor Header Banner with sparkline
    let mode_tag = if state.is_paused {
        format!("⏸ PAUSED (+{buffered_count} buffered)")
    } else if state.is_following {
        "● LIVE FOLLOW".to_string()
    } else {
        "● LIVE".to_string()
    };
    let header_txt = format!(
        " ╭─ {title} ─ {mode_tag} ─ {}/{} events ─ Err:{:.1}% ─ P95:{:.0}ms ─ {sparkline}",
        filtered.len(),
        raw_snapshot.len(),
        metrics.error_rate_pct,
        metrics.p95_elapsed_ms
    );
    let hdr_ansi = if state.is_paused {
        "\x1b[48;2;120;53;15;38;2;254;243;199;1m"
    } else {
        "\x1b[48;2;15;23;42;38;2;56;189;248;1m"
    };
    lines.push(colorize(&pad_or_trim(&header_txt, width), use_ansi, hdr_ansi));

    // 2. Filter & Severity Pill Bar
    let bar2 = match state.input_mode {
        TuiInputMode::Search => format!(
            " │ Search> {}_   (Enter=Apply, Esc=Cancel; supports OR, -neg, regex:/.../, ClipNumber=42)",
            state.input_buffer
        ),
        TuiInputMode::SaveFilterName => format!(
            " │ Save Filter As> {}_   (Enter=Save, Esc=Cancel)",
            state.input_buffer
        ),
        _ => {
            let lvls: Vec<String> = LogSeverity::all()
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let on = state
                        .filter
                        .levels
                        .as_ref()
                        .map(|s| s.contains(l))
                        .unwrap_or(true);
                    let cnt = metrics.level_counts.get(l.as_str()).copied().unwrap_or(0);
                    if on {
                        format!("[{}:{}:{}]", i + 1, l.short_tag(), cnt)
                    } else {
                        format!(" {}:--- ", i + 1)
                    }
                })
                .collect();
            let art_tag = if state.filter.only_with_artifacts {
                " [ART:ON]"
            } else {
                ""
            };
            format!(
                " │ {} | Grp:{}{} | Q:{} | {}",
                lvls.join(" "),
                state.filter.group_by.as_str(),
                art_tag,
                state.filter.search_query.as_deref().unwrap_or("*"),
                state.status_message
            )
        }
    };
    lines.push(colorize(
        &pad_or_trim(&bar2, width),
        use_ansi,
        "\x1b[48;2;17;24;39;38;2;226;232;240m",
    ));

    let footer_rows = 1usize;
    let detail_rows = if state.show_details {
        6usize.min((height / 4).max(5))
    } else {
        0
    };
    let body_rows = height.saturating_sub(2 + detail_rows + footer_rows).max(3);

    let sidebar_w = if state.show_sidebar {
        (width / 4).clamp(22, 32)
    } else {
        0
    };
    let main_w = if state.show_sidebar {
        width.saturating_sub(sidebar_w + 1).max(20)
    } else {
        width
    };

    if !filtered.is_empty() {
        if state.selected_event_index < state.event_scroll_offset {
            state.event_scroll_offset = state.selected_event_index;
        } else if state.selected_event_index >= state.event_scroll_offset + body_rows {
            state.event_scroll_offset = state.selected_event_index - body_rows + 1;
        }
        let max_scroll = filtered.len().saturating_sub(body_rows);
        state.event_scroll_offset = state.event_scroll_offset.min(max_scroll);
    }

    if state.input_mode == TuiInputMode::Waterfall {
        let wf = build_waterfall(&filtered, state.filter.run_id.as_deref(), None);
        let run_lbl = wf.get_ci("runId").and_then(|v| v.as_str()).unwrap_or("*");
        let total_ms = wf.get_ci("totalDurationMs").and_then(|v| v.as_f64()).unwrap_or(0.0).max(1.0);
        let bars = wf.get_ci("bars").and_then(|v| v.as_array()).map(|s| s.to_vec()).unwrap_or_default();
        let gaps_len = wf.get_ci("gaps").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        for row in 0..body_rows {
            if row == 0 {
                lines.push(colorize(
                    &pad_or_trim(&format!(" ╭─ WATERFALL Run={run_lbl} Total={total_ms:.1}ms Gaps={gaps_len} (Esc/v close)"), width),
                    use_ansi,
                    "\x1b[48;2;14;116;144;38;2;248;250;252;1m",
                ));
            } else if let Some(b) = bars.get(row - 1) {
                let stage = b.get_ci("stage").and_then(|v| v.as_str()).unwrap_or("-");
                let off = b.get_ci("startOffsetMs").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let dur = b.get_ci("durationMs").and_then(|v| v.as_f64()).unwrap_or(1.0);
                let errs = b.get_ci("errorCount").and_then(|v| v.as_i64()).unwrap_or(0);
                let bar_area = width.saturating_sub(46).max(10);
                let sc = ((off / total_ms) * bar_area as f64).clamp(0.0, (bar_area - 1) as f64) as usize;
                let lc = ((dur / total_ms) * bar_area as f64).clamp(1.0, (bar_area - sc) as f64) as usize;
                let gantt = format!(
                    "{}{}{}",
                    " ".repeat(sc),
                    "═".repeat(lc),
                    " ".repeat(bar_area.saturating_sub(sc + lc))
                );
                let err_tag = if errs > 0 { format!("!{errs}") } else { "  ".into() };
                let txt = format!(" {} [{gantt}] {dur:>7.1}ms {err_tag}", pad_or_trim(stage, 18));
                let ansi = if errs > 0 { "\x1b[38;2;248;113;113;1m" } else { "\x1b[38;2;56;189;248m" };
                lines.push(colorize(&pad_or_trim(&txt, width), use_ansi, ansi));
            } else {
                lines.push(" ".repeat(width));
            }
        }
    } else if state.input_mode == TuiInputMode::Patterns {
        let pats_val = mine_patterns(&filtered, body_rows.max(10));
        let pats = pats_val.as_array().map(|s| s.to_vec()).unwrap_or_default();
        for row in 0..body_rows {
            if row == 0 {
                lines.push(colorize(
                    &pad_or_trim(&format!(" ╭─ DRAIN3 PATTERNS ({} clusters) (Esc/p close)", pats.len()), width),
                    use_ansi,
                    "\x1b[48;2;14;116;144;38;2;248;250;252;1m",
                ));
            } else if let Some(p) = pats.get(row - 1) {
                let id = p.get_ci("patternId").and_then(|v| v.as_str()).unwrap_or("P?");
                let cnt = p.get_ci("count").and_then(|v| v.as_i64()).unwrap_or(0);
                let pct = p.get_ci("percentage").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let errs = p.get_ci("errorCount").and_then(|v| v.as_i64()).unwrap_or(0);
                let is_new = p.get_ci("isNew").and_then(|v| v.as_bool()).unwrap_or(false);
                let tpl = p.get_ci("template").and_then(|v| v.as_str()).unwrap_or("");
                let tag = if is_new { "NEW" } else { "   " };
                let txt = format!(" {id} {tag} {cnt:>5} ({pct:>5.1}%) err:{errs:<3} │ {tpl}");
                let ansi = if errs > 0 {
                    "\x1b[38;2;248;113;113;1m"
                } else if is_new {
                    "\x1b[38;2;251;191;36m"
                } else {
                    "\x1b[38;2;226;232;240m"
                };
                lines.push(colorize(&pad_or_trim(&txt, width), use_ansi, ansi));
            } else {
                lines.push(" ".repeat(width));
            }
        }
    } else if state.input_mode == TuiInputMode::SavedFilters {
        let saved = filter_store.get_all();
        if !saved.is_empty() {
            state.selected_filter_index = state.selected_filter_index.min(saved.len() - 1);
        } else {
            state.selected_filter_index = 0;
        }
        for row in 0..body_rows {
            if row == 0 {
                lines.push(colorize(
                    &pad_or_trim(
                        " ╭─ SAVED FILTERS (Enter=Apply, d=Delete, Esc=Close) ─────────────────────╮",
                        width,
                    ),
                    use_ansi,
                    "\x1b[38;2;56;189;248;1m",
                ));
            } else if row - 1 < saved.len() {
                let idx = row - 1;
                let f = &saved[idx];
                let prefix = if idx == state.selected_filter_index {
                    " ▸ "
                } else {
                    "   "
                };
                let text = format!(
                    "{prefix}{} — {}",
                    f.name,
                    f.description
                        .as_deref()
                        .or(f.search_query.as_deref())
                        .unwrap_or("")
                );
                if idx == state.selected_filter_index {
                    lines.push(colorize(
                        &pad_or_trim(&text, width),
                        use_ansi,
                        "\x1b[48;2;14;116;144;38;2;248;250;252;1m",
                    ));
                } else {
                    lines.push(pad_or_trim(&text, width));
                }
            } else {
                lines.push(" ".repeat(width));
            }
        }
    } else {
        for row in 0..body_rows {
            let mut row_out = String::with_capacity(width + 32);
            if state.show_sidebar {
                let side_cell = if row < sidebar_nodes.len() {
                    let node = &sidebar_nodes[row];
                    let cnt = if node.error_count > 0 {
                        format!("{}!{}", node.event_count, node.error_count)
                    } else {
                        format!("{}", node.event_count)
                    };
                    let lbl_cap = sidebar_w.saturating_sub(cnt.len() + 2).max(4);
                    let raw = pad_or_trim(&format!("{} {cnt}", pad_or_trim(&node.label, lbl_cap)), sidebar_w);
                    if row == state.selected_sidebar_index {
                        let ansi = if state.focus == TuiFocusPane::Sidebar {
                            "\x1b[48;2;14;116;144;38;2;248;250;252;1m"
                        } else {
                            "\x1b[48;2;30;41;59;38;2;148;163;184m"
                        };
                        colorize(&raw, use_ansi, ansi)
                    } else if node.error_count > 0 {
                        colorize(&raw, use_ansi, "\x1b[38;2;248;113;113m")
                    } else {
                        raw
                    }
                } else {
                    " ".repeat(sidebar_w)
                };
                row_out.push_str(&side_cell);
                row_out.push_str(&colorize("│", use_ansi, "\x1b[38;2;51;65;85m"));
            }

            let evt_idx = state.event_scroll_offset + row;
            if evt_idx < filtered.len() {
                let evt = &filtered[evt_idx];
                let selected = evt_idx == state.selected_event_index;
                let star = if state.bookmarks.contains(&evt.sequence_id) { "★" } else { " " };
                let time_s: String = match state.delta_mode {
                    TuiDeltaMode::DeltaPrev if evt_idx > 0 => {
                        format_delta_ms(evt.timestamp_epoch_ms - filtered[evt_idx - 1].timestamp_epoch_ms)
                    }
                    TuiDeltaMode::DeltaAnchor => state
                        .anchor_seq
                        .and_then(|a| filtered.iter().find(|e| e.sequence_id == a))
                        .map(|a| format_delta_ms(evt.timestamp_epoch_ms - a.timestamp_epoch_ms))
                        .unwrap_or_else(|| evt.timestamp_utc.get(11..23).unwrap_or(&evt.timestamp_utc).to_string()),
                    _ => evt.timestamp_utc.get(11..23).unwrap_or(&evt.timestamp_utc).to_string(),
                };
                let mr = match &evt.run_id {
                    Some(r) => format!("{}/{}", evt.machine, r),
                    None => evt.machine.clone(),
                };
                let grp_prefix = if state.filter.group_by != GroupByMode::None {
                    format!("[{}] ", pad_or_trim(&group_key(evt, state.filter.group_by), 14))
                } else {
                    String::new()
                };
                let ms = evt
                    .elapsed_ms
                    .map(|m| format!("{m:.0}ms"))
                    .unwrap_or_default();
                let art = if evt.artifacts.is_empty() {
                    ""
                } else if evt
                    .artifacts
                    .iter()
                    .any(|a| a.kind == LogArtifact::KIND_PLAYWRIGHT_TRACE)
                {
                    "[IMG/TRC]"
                } else {
                    "[IMG]"
                };
                let line_txt = format!(
                    "{star}{time_s} {} {} {} {:>6} {art} {grp_prefix}{}",
                    evt.level.short_tag(),
                    pad_or_trim(&mr, 20),
                    pad_or_trim(evt.stage.as_deref().unwrap_or("-"), 12),
                    ms,
                    evt.message
                );
                let cell = pad_or_trim(&line_txt, main_w);
                if selected {
                    row_out.push_str(&colorize(
                        &cell,
                        use_ansi,
                        "\x1b[48;2;30;58;138;38;2;248;250;252;1m",
                    ));
                } else {
                    row_out.push_str(&colorize(&cell, use_ansi, level_truecolor(evt.level)));
                }
            } else {
                row_out.push_str(&" ".repeat(main_w));
            }

            lines.push(row_out);
        }
    }

    // 3. Unicode-bordered Inspector Pane
    if state.show_details {
        let sel = if !filtered.is_empty() {
            Some(&filtered[state.selected_event_index])
        } else {
            None
        };
        let detail_lines = build_detail_lines(sel);
        for i in 0..detail_rows {
            let raw = detail_lines.get(i).map(|s| s.as_str()).unwrap_or("");
            let ansi = if i == 0 {
                "\x1b[48;2;15;23;42;38;2;56;189;248;1m"
            } else {
                "\x1b[48;2;11;17;32;38;2;203;213;225m"
            };
            lines.push(colorize(&pad_or_trim(raw, width), use_ansi, ansi));
        }
    }

    // 4. Keybinding Footer
    let footer = " [Space]Pause [f]Follow [/]Query [b]Bm [u/U]JumpBm [e/E]JumpErr [t]Delta [v]Waterfall [p]Patterns [m]Group [o]Open [w]Export [q]Quit";
    lines.push(colorize(
        &pad_or_trim(footer, width),
        use_ansi,
        "\x1b[48;2;15;23;42;38;2;148;163;184m",
    ));

    TuiRenderResult {
        lines,
        visible_events: filtered,
        sidebar_nodes,
    }
}

fn format_delta_ms(ms: i64) -> String {
    let sign = if ms >= 0 { "+" } else { "-" };
    let abs = ms.unsigned_abs();
    if abs < 1000 {
        format!("{sign}{abs:>7}ms")
    } else if abs < 60_000 {
        format!("{sign}{:>7.2}s ", abs as f64 / 1000.0)
    } else {
        format!("{sign}{:>7.2}m ", abs as f64 / 60_000.0)
    }
}

fn render_unicode_sparkline(histogram: &[(String, usize, usize, usize)]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let totals: Vec<usize> = histogram.iter().map(|(_, i, w, e)| i + w + e).collect();
    let max_v = totals.iter().copied().max().unwrap_or(0);
    if max_v == 0 {
        return "▁".repeat(12);
    }
    totals
        .iter()
        .take(16)
        .map(|&v| {
            if v == 0 {
                '▁'
            } else {
                let idx = ((v * 7) / max_v).min(7);
                BARS[idx]
            }
        })
        .collect()
}

fn build_detail_lines(evt: Option<&LogEvent>) -> Vec<String> {
    let Some(e) = evt else {
        return vec![" ├─ Inspector: (no event selected)".to_string()];
    };
    let props = if e.properties.is_empty() {
        "(none)".to_string()
    } else {
        e.properties
            .iter()
            .map(|(k, v)| format!("{k}={}", v.to_display_string()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let arts = if e.artifacts.is_empty() {
        "(none)".to_string()
    } else {
        e.artifacts
            .iter()
            .map(|a| format!("{}:{}", a.kind, a.path))
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let ex = e
        .exception
        .as_deref()
        .map(|s| s.replace(['\r', '\n'], " "))
        .unwrap_or_else(|| "(none)".to_string());

    vec![
        format!(
            " ├─ Inspector #{} | {} | {} | {} | Machine={} Run={} Stage={}",
            e.sequence_id,
            e.timestamp_utc,
            e.level.as_str(),
            e.logger,
            e.machine,
            e.run_id.as_deref().unwrap_or("-"),
            e.stage.as_deref().unwrap_or("-")
        ),
        format!(" │ Message:   {}", e.message),
        format!(" │ Props:     {props}"),
        format!(" │ Artifacts: {arts}"),
        format!(" ╰─ Exc:      {ex}"),
    ]
}

fn level_truecolor(lvl: LogSeverity) -> &'static str {
    match lvl {
        LogSeverity::Trace => "\x1b[38;2;148;163;184m",
        LogSeverity::Debug => "\x1b[38;2;96;165;250m",
        LogSeverity::Info => "\x1b[38;2;52;211;153m",
        LogSeverity::Warn => "\x1b[38;2;251;191;36m",
        LogSeverity::Error => "\x1b[38;2;248;113;113;1m",
        LogSeverity::Fatal => "\x1b[38;2;244;114;182;1m",
    }
}

fn colorize(text: &str, enabled: bool, ansi: &str) -> String {
    if enabled {
        format!("{ansi}{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn pad_or_trim(text: &str, width: usize) -> String {
    let char_count = text.chars().count();
    if char_count == width {
        text.to_string()
    } else if char_count > width {
        if width <= 1 {
            text.chars().take(width).collect()
        } else {
            let mut s: String = text.chars().take(width - 1).collect();
            s.push('…');
            s
        }
    } else {
        let mut s = String::with_capacity(text.len() + (width - char_count));
        s.push_str(text);
        for _ in 0..(width - char_count) {
            s.push(' ');
        }
        s
    }
}

pub fn run_tui(
    store: Arc<LogEventStore>,
    filter_store: Arc<SavedFilterStore>,
    options: TuiOptions,
    stop_flag: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let stop = stop_flag.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let mut state = TuiState::default();
    if let Some(ref banner) = options.status_banner {
        state.status_message = banner.clone();
    }

    let _guard = ConsoleModeGuard::enter();
    let mut stdout = io::stdout();
    write!(stdout, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
    stdout.flush()?;

    let mut last_payload = String::new();
    let mut frame_buf = String::with_capacity(16 * 1024);

    while !stop.load(Ordering::Relaxed) {
        let (w, h) = console_size();
        let frame = render_frame(
            &store,
            &filter_store,
            &mut state,
            w,
            h,
            &options.title,
            true,
        );
        // DECSET 2026 Synchronized Output: atomic tear-free frame swap on GPU terminals
        // (Ghostty, WezTerm, Kitty, Alacritty, Windows Terminal) + unchanged-frame skip
        frame_buf.clear();
        frame_buf.push_str("\x1b[?2026h\x1b[H");
        for (idx, line) in frame.lines.iter().enumerate() {
            frame_buf.push_str(line);
            if idx + 1 < frame.lines.len() {
                frame_buf.push_str("\r\n");
            }
        }
        frame_buf.push_str("\x1b[?2026l");
        if frame_buf != last_payload {
            stdout.write_all(frame_buf.as_bytes())?;
            stdout.flush()?;
            last_payload.clear();
            last_payload.push_str(&frame_buf);
        }

        for _ in 0..5 {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(ev) = poll_key_event() {
                if !handle_key(ev, &store, &filter_store, &mut state, &frame, h) {
                    write!(stdout, "\x1b[?25h\x1b[?1049l\x1b[0m")?;
                    stdout.flush()?;
                    return Ok(());
                }
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    write!(stdout, "\x1b[?25h\x1b[?1049l\x1b[0m")?;
    stdout.flush()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvt {
    Char(char),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Esc,
    Backspace,
    Tab,
}

/// Cross-platform ANSI/VT escape byte decoder used by POSIX terminal input (and unit tests).
pub fn parse_ansi_key_bytes(buf: &[u8]) -> Option<KeyEvt> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        0x0D | 0x0A => Some(KeyEvt::Enter),
        0x09 => Some(KeyEvt::Tab),
        0x7F | 0x08 => Some(KeyEvt::Backspace),
        0x1B => {
            if buf.len() == 1 {
                return Some(KeyEvt::Esc);
            }
            if buf.len() >= 3 && buf[1] == b'[' {
                match buf[2] {
                    b'A' => return Some(KeyEvt::Up),
                    b'B' => return Some(KeyEvt::Down),
                    b'H' => return Some(KeyEvt::Home),
                    b'F' => return Some(KeyEvt::End),
                    b'5' if buf.get(3) == Some(&b'~') => return Some(KeyEvt::PageUp),
                    b'6' if buf.get(3) == Some(&b'~') => return Some(KeyEvt::PageDown),
                    b'1' | b'7' if buf.get(3) == Some(&b'~') => return Some(KeyEvt::Home),
                    b'4' | b'8' if buf.get(3) == Some(&b'~') => return Some(KeyEvt::End),
                    _ => {}
                }
            } else if buf.len() >= 3 && buf[1] == b'O' {
                match buf[2] {
                    b'A' => return Some(KeyEvt::Up),
                    b'B' => return Some(KeyEvt::Down),
                    b'H' => return Some(KeyEvt::Home),
                    b'F' => return Some(KeyEvt::End),
                    _ => {}
                }
            }
            Some(KeyEvt::Esc)
        }
        b if (0x20..=0x7E).contains(&b) => Some(KeyEvt::Char(b as char)),
        _ => std::str::from_utf8(buf).ok().and_then(|s| s.chars().next()).map(KeyEvt::Char),
    }
}

fn handle_key(
    key: KeyEvt,
    store: &LogEventStore,
    filter_store: &SavedFilterStore,
    state: &mut TuiState,
    frame: &TuiRenderResult,
    height: usize,
) -> bool {
    if matches!(state.input_mode, TuiInputMode::Search | TuiInputMode::SaveFilterName) {
        match key {
            KeyEvt::Esc => {
                state.input_mode = TuiInputMode::Normal;
                state.input_buffer.clear();
            }
            KeyEvt::Enter => {
                if state.input_mode == TuiInputMode::Search {
                    state.filter.search_query = if state.input_buffer.trim().is_empty() {
                        None
                    } else {
                        Some(state.input_buffer.clone())
                    };
                    state.status_message = match &state.filter.search_query {
                        Some(q) => format!("Query: {q}"),
                        None => "Query cleared".to_string(),
                    };
                } else if !state.input_buffer.trim().is_empty() {
                    let sf = SavedFilter::from_log_filter(
                        state.input_buffer.trim().to_string(),
                        &state.filter,
                        Some("Saved from LogForge Rust TUI".into()),
                    );
                    let name = sf.name.clone();
                    filter_store.save(sf);
                    state.status_message = format!("Saved filter '{name}'");
                }
                state.input_mode = TuiInputMode::Normal;
                state.input_buffer.clear();
            }
            KeyEvt::Backspace => {
                state.input_buffer.pop();
            }
            KeyEvt::Char(c) if !c.is_control() => {
                state.input_buffer.push(c);
            }
            _ => {}
        }
        return true;
    }

    if matches!(state.input_mode, TuiInputMode::Waterfall | TuiInputMode::Patterns) {
        if matches!(key, KeyEvt::Esc | KeyEvt::Char('v') | KeyEvt::Char('p')) {
            state.input_mode = TuiInputMode::Normal;
        }
        return true;
    }

    if state.input_mode == TuiInputMode::SavedFilters {
        let filters = filter_store.get_all();
        match key {
            KeyEvt::Esc => state.input_mode = TuiInputMode::Normal,
            KeyEvt::Up => state.selected_filter_index = state.selected_filter_index.saturating_sub(1),
            KeyEvt::Down if !filters.is_empty() => {
                state.selected_filter_index = (state.selected_filter_index + 1).min(filters.len() - 1);
            }
            KeyEvt::Enter if !filters.is_empty() => {
                let chosen = &filters[state.selected_filter_index.min(filters.len() - 1)];
                state.filter = chosen.to_log_filter();
                if state.filter.levels.is_none() {
                    state.filter.levels = Some(LogSeverity::all().into_iter().collect());
                }
                state.status_message = format!("Applied '{}'", chosen.name);
                state.input_mode = TuiInputMode::Normal;
            }
            KeyEvt::Char('d') if !filters.is_empty() => {
                let del = &filters[state.selected_filter_index.min(filters.len() - 1)];
                filter_store.delete(&del.name);
                state.status_message = format!("Deleted '{}'", del.name);
            }
            _ => {}
        }
        return true;
    }

    match key {
        KeyEvt::Char('q') | KeyEvt::Char('Q') => return false,
        KeyEvt::Char(' ') => {
            if !state.is_paused {
                state.is_paused = true;
                state.paused_at_seq = store.latest_sequence_id();
                state.status_message = "Paused — incoming events still buffering".into();
            } else {
                state.is_paused = false;
                state.status_message = "Resumed live stream".into();
            }
        }
        KeyEvt::Char('f') => {
            state.is_following = !state.is_following;
            state.status_message = if state.is_following {
                "Follow ON".into()
            } else {
                "Follow OFF".into()
            };
        }
        KeyEvt::Char('g') => state.show_sidebar = !state.show_sidebar,
        KeyEvt::Char('d') => state.show_details = !state.show_details,
        KeyEvt::Char('a') => {
            state.filter.only_with_artifacts = !state.filter.only_with_artifacts;
        }
        KeyEvt::Tab => {
            state.focus = if state.focus == TuiFocusPane::Events {
                TuiFocusPane::Sidebar
            } else {
                TuiFocusPane::Events
            };
        }
        KeyEvt::Char('m') => {
            state.filter.group_by = state.filter.group_by.next();
            state.status_message = format!("GroupBy: {}", state.filter.group_by.as_str());
        }
        KeyEvt::Char('b') => {
            if !frame.visible_events.is_empty() {
                let seq = frame.visible_events[state.selected_event_index.min(frame.visible_events.len() - 1)].sequence_id;
                if !state.bookmarks.remove(&seq) {
                    state.bookmarks.insert(seq);
                    state.anchor_seq = Some(seq);
                    state.status_message = format!("Bookmarked #{seq}");
                } else {
                    state.status_message = format!("Removed bookmark #{seq}");
                }
            }
        }
        KeyEvt::Char('u') => jump_bookmark(state, &frame.visible_events, true),
        KeyEvt::Char('U') => jump_bookmark(state, &frame.visible_events, false),
        KeyEvt::Char('e') => jump_error(state, &frame.visible_events, true),
        KeyEvt::Char('E') => jump_error(state, &frame.visible_events, false),
        KeyEvt::Char('t') => {
            state.delta_mode = match state.delta_mode {
                TuiDeltaMode::Clock => TuiDeltaMode::DeltaPrev,
                TuiDeltaMode::DeltaPrev => TuiDeltaMode::DeltaAnchor,
                TuiDeltaMode::DeltaAnchor => TuiDeltaMode::Clock,
            };
            state.status_message = format!("Time mode: {:?}", state.delta_mode);
        }
        KeyEvt::Char('v') => {
            state.input_mode = if state.input_mode == TuiInputMode::Waterfall {
                TuiInputMode::Normal
            } else {
                TuiInputMode::Waterfall
            };
        }
        KeyEvt::Char('p') => {
            state.input_mode = if state.input_mode == TuiInputMode::Patterns {
                TuiInputMode::Normal
            } else {
                TuiInputMode::Patterns
            };
        }
        KeyEvt::Char('s') => state.input_mode = TuiInputMode::SavedFilters,
        KeyEvt::Char('S') => {
            state.input_buffer.clear();
            state.input_mode = TuiInputMode::SaveFilterName;
        }
        KeyEvt::Char('/') => {
            state.input_buffer = state.filter.search_query.clone().unwrap_or_default();
            state.input_mode = TuiInputMode::Search;
        }
        KeyEvt::Char('c') => {
            store.clear();
            state.selected_event_index = 0;
            state.status_message = "Cleared store".into();
        }
        KeyEvt::Char('w') => {
            let p = std::env::temp_dir().join("logforge-rust-export.ndjson");
            let data = store.export_ndjson(Some(&state.filter));
            let _ = fs::write(&p, data);
            state.status_message = format!("Exported: {}", p.display());
        }
        KeyEvt::Char('o') => {
            if !frame.visible_events.is_empty() {
                let evt = &frame.visible_events
                    [state.selected_event_index.min(frame.visible_events.len() - 1)];
                if let Some(art) = evt.artifacts.first() {
                    let res = open_artifact(art);
                    state.status_message = res.message;
                } else {
                    state.status_message = "Selected event has no artifacts".into();
                }
            }
        }
        KeyEvt::Up | KeyEvt::Char('k') => {
            if state.focus == TuiFocusPane::Sidebar {
                state.selected_sidebar_index = state.selected_sidebar_index.saturating_sub(1);
                apply_sidebar(state, &frame.sidebar_nodes);
            } else {
                state.is_following = false;
                state.selected_event_index = state.selected_event_index.saturating_sub(1);
            }
        }
        KeyEvt::Down | KeyEvt::Char('j') => {
            if state.focus == TuiFocusPane::Sidebar && !frame.sidebar_nodes.is_empty() {
                state.selected_sidebar_index =
                    (state.selected_sidebar_index + 1).min(frame.sidebar_nodes.len() - 1);
                apply_sidebar(state, &frame.sidebar_nodes);
            } else if !frame.visible_events.is_empty() {
                state.is_following = false;
                state.selected_event_index =
                    (state.selected_event_index + 1).min(frame.visible_events.len() - 1);
            }
        }
        KeyEvt::PageUp => {
            state.is_following = false;
            state.selected_event_index =
                state.selected_event_index.saturating_sub((height / 2).max(5));
        }
        KeyEvt::PageDown if !frame.visible_events.is_empty() => {
            state.is_following = false;
            state.selected_event_index = (state.selected_event_index + (height / 2).max(5))
                .min(frame.visible_events.len() - 1);
        }
        KeyEvt::Home => {
            state.is_following = false;
            state.selected_event_index = 0;
        }
        KeyEvt::End if !frame.visible_events.is_empty() => {
            state.selected_event_index = frame.visible_events.len() - 1;
        }
        KeyEvt::Char(c @ '1'..='6') => {
            let idx = (c as u8 - b'1') as usize;
            let lvl = LogSeverity::all()[idx];
            let set = state
                .filter
                .levels
                .get_or_insert_with(|| LogSeverity::all().into_iter().collect());
            if !set.remove(&lvl) {
                set.insert(lvl);
            }
        }
        _ => {}
    }
    true
}

fn jump_bookmark(state: &mut TuiState, visible: &[LogEvent], forward: bool) {
    if visible.is_empty() || state.bookmarks.is_empty() {
        state.status_message = "No bookmarks set (press b to bookmark)".into();
        return;
    }
    state.is_following = false;
    let cur = state.selected_event_index.min(visible.len() - 1);
    for step in 1..=visible.len() {
        let idx = if forward {
            (cur + step) % visible.len()
        } else {
            (cur + visible.len() - (step % visible.len())) % visible.len()
        };
        if state.bookmarks.contains(&visible[idx].sequence_id) {
            state.selected_event_index = idx;
            state.status_message = format!("Jumped to bookmark #{}", visible[idx].sequence_id);
            return;
        }
    }
}

fn jump_error(state: &mut TuiState, visible: &[LogEvent], forward: bool) {
    if visible.is_empty() {
        return;
    }
    state.is_following = false;
    let cur = state.selected_event_index.min(visible.len() - 1);
    for step in 1..=visible.len() {
        let idx = if forward {
            (cur + step) % visible.len()
        } else {
            (cur + visible.len() - (step % visible.len())) % visible.len()
        };
        if visible[idx].level >= LogSeverity::Error {
            state.selected_event_index = idx;
            state.status_message = format!("Jumped to error #{}", visible[idx].sequence_id);
            return;
        }
    }
    state.status_message = "No errors in current view".into();
}

fn apply_sidebar(state: &mut TuiState, nodes: &[SidebarNode]) {
    if nodes.is_empty() {
        return;
    }
    let node = &nodes[state.selected_sidebar_index.min(nodes.len() - 1)];
    state.filter.machine = node.machine.clone();
    state.filter.run_id = node.run_id.clone();
    state.status_message = match &node.machine {
        Some(m) => format!("Filtered: {m} / {}", node.run_id.as_deref().unwrap_or("*")),
        None => "Showing all machines/runs".into(),
    };
}

// --- Windows Console FFI (zero external crates) ---

#[cfg(windows)]
mod win_con {
    use super::KeyEvt;

    type Handle = *mut core::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const KEY_EVENT: u16 = 0x0001;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct ConsoleScreenBufferInfo {
        size: Coord,
        cursor_pos: Coord,
        attrs: u16,
        window: SmallRect,
        max_window_size: Coord,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct KeyEventRecord {
        b_key_down: i32,
        w_repeat_count: u16,
        w_virtual_key_code: u16,
        w_virtual_scan_code: u16,
        u_char: u16,
        dw_control_key_state: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    union EventUnion {
        key_event: KeyEventRecord,
        _padding: [u32; 4],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct InputRecord {
        event_type: u16,
        _pad: u16,
        event: EventUnion,
    }

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(
            h_console_output: Handle,
            lp_info: *mut ConsoleScreenBufferInfo,
        ) -> i32;
        fn GetNumberOfConsoleInputEvents(h_console_input: Handle, lpc_num_events: *mut u32) -> i32;
        fn ReadConsoleInputW(
            h_console_input: Handle,
            lp_buffer: *mut InputRecord,
            n_length: u32,
            lp_num_read: *mut u32,
        ) -> i32;
    }

    pub struct ConsoleModeGuard {
        out_handle: Handle,
        orig_out_mode: Option<u32>,
    }

    impl ConsoleModeGuard {
        pub fn enter() -> Self {
            unsafe {
                let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut mode: u32 = 0;
                let orig = if GetConsoleMode(h_out, &mut mode) != 0 {
                    let _ = SetConsoleMode(h_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                    Some(mode)
                } else {
                    None
                };
                Self {
                    out_handle: h_out,
                    orig_out_mode: orig,
                }
            }
        }
    }

    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            if let Some(m) = self.orig_out_mode {
                unsafe {
                    let _ = SetConsoleMode(self.out_handle, m);
                }
            }
        }
    }

    pub fn console_size() -> (usize, usize) {
        unsafe {
            let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut info = ConsoleScreenBufferInfo::default();
            if GetConsoleScreenBufferInfo(h_out, &mut info) != 0 {
                let w = (info.window.right - info.window.left + 1).max(60) as usize;
                let h = (info.window.bottom - info.window.top + 1).max(16) as usize;
                return (w, h);
            }
        }
        (120, 32)
    }

    pub fn poll_key_event() -> Option<KeyEvt> {
        unsafe {
            let h_in = GetStdHandle(STD_INPUT_HANDLE);
            let mut count: u32 = 0;
            if GetNumberOfConsoleInputEvents(h_in, &mut count) == 0 || count == 0 {
                return None;
            }
            let mut rec = std::mem::zeroed::<InputRecord>();
            let mut read: u32 = 0;
            if ReadConsoleInputW(h_in, &mut rec, 1, &mut read) == 0 || read == 0 {
                return None;
            }
            if rec.event_type != KEY_EVENT {
                return None;
            }
            let ke = rec.event.key_event;
            if ke.b_key_down == 0 {
                return None;
            }
            match ke.w_virtual_key_code {
                0x08 => Some(KeyEvt::Backspace),
                0x09 => Some(KeyEvt::Tab),
                0x0D => Some(KeyEvt::Enter),
                0x1B => Some(KeyEvt::Esc),
                0x21 => Some(KeyEvt::PageUp),
                0x22 => Some(KeyEvt::PageDown),
                0x23 => Some(KeyEvt::End),
                0x24 => Some(KeyEvt::Home),
                0x26 => Some(KeyEvt::Up),
                0x28 => Some(KeyEvt::Down),
                _ => {
                    let ch = char::from_u32(ke.u_char as u32)?;
                    if ch == '\0' {
                        None
                    } else {
                        Some(KeyEvt::Char(ch))
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod win_con {
    use super::{parse_ansi_key_bytes, KeyEvt};

    const STDIN_FILENO: i32 = 0;
    const STDOUT_FILENO: i32 = 1;
    const TCSANOW: i32 = 0;
    const POLLIN: i16 = 0x0001;

    #[cfg(target_os = "macos")]
    const TIOCGWINSZ: u64 = 0x40087468;
    #[cfg(all(unix, not(target_os = "macos")))]
    const TIOCGWINSZ: u64 = 0x5413;

    #[cfg(target_os = "macos")]
    type TcFlag = u64;
    #[cfg(all(unix, not(target_os = "macos")))]
    type TcFlag = u32;

    #[cfg(target_os = "macos")]
    const NCCS: usize = 20;
    #[cfg(all(unix, not(target_os = "macos")))]
    const NCCS: usize = 32;

    #[cfg(target_os = "macos")]
    const ICANON: TcFlag = 0x0000_0100;
    #[cfg(all(unix, not(target_os = "macos")))]
    const ICANON: TcFlag = 0x0000_0002;

    #[cfg(target_os = "macos")]
    const ECHO: TcFlag = 0x0000_0008;
    #[cfg(all(unix, not(target_os = "macos")))]
    const ECHO: TcFlag = 0x0000_0008;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Termios {
        c_iflag: TcFlag,
        c_oflag: TcFlag,
        c_cflag: TcFlag,
        c_lflag: TcFlag,
        #[cfg(not(target_os = "macos"))]
        c_line: u8,
        c_cc: [u8; NCCS],
        c_ispeed: TcFlag,
        c_ospeed: TcFlag,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct WinSize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    extern "C" {
        fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    }

    pub struct ConsoleModeGuard {
        orig: Option<Termios>,
    }

    impl ConsoleModeGuard {
        pub fn enter() -> Self {
            unsafe {
                let mut orig: Termios = std::mem::zeroed();
                if tcgetattr(STDIN_FILENO, &mut orig) == 0 {
                    let mut raw = orig;
                    raw.c_lflag &= !(ICANON | ECHO);
                    raw.c_cc[6] = 0; // VMIN
                    raw.c_cc[5] = 0; // VTIME
                    let _ = tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                    Self { orig: Some(orig) }
                } else {
                    Self { orig: None }
                }
            }
        }
    }

    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            if let Some(ref orig) = self.orig {
                unsafe {
                    let _ = tcsetattr(STDIN_FILENO, TCSANOW, orig);
                }
            }
        }
    }

    pub fn console_size() -> (usize, usize) {
        unsafe {
            let mut ws = WinSize::default();
            if ioctl(STDOUT_FILENO, TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
                return ((ws.ws_col as usize).max(60), (ws.ws_row as usize).max(16));
            }
        }
        (120, 32)
    }

    pub fn poll_key_event() -> Option<KeyEvt> {
        unsafe {
            let mut pfd = PollFd {
                fd: STDIN_FILENO,
                events: POLLIN,
                revents: 0,
            };
            if poll(&mut pfd, 1, 0) <= 0 || (pfd.revents & POLLIN) == 0 {
                return None;
            }
            let mut buf = [0u8; 8];
            let n = read(STDIN_FILENO, buf.as_mut_ptr(), buf.len());
            if n <= 0 {
                return None;
            }
            parse_ansi_key_bytes(&buf[..n as usize])
        }
    }
}

use win_con::{console_size, poll_key_event, ConsoleModeGuard};
