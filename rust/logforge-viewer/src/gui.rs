//! Zero-dependency native Rust Desktop GUI (`logforge-rs gui`).
//!
//! - **Windows**: Genuine native Win32 + double-buffered GDI dark-mode desktop window
//!   with all 7 v2 tabs (`Events`, `Waterfall`, `Timeline`, `Patterns`, `BubbleUp`,
//!   `Analytics`, `Alerts & Control`), Activity Sparkline, native query input,
//!   virtualized log table, and event inspector — zero external crates.
//! - **macOS**: Native Cocoa (`NSWindow`) + `WKWebView` desktop window via the
//!   Objective-C runtime (`AppKit` + `WebKit` system frameworks) hosting the live
//!   7-tab LogForge engine.
//! - **Linux**: Launches the embedded collector and opens a desktop app window
//!   (`--app=` chromeless mode when Chromium/Chrome is installed, else `xdg-open`).

use std::collections::HashSet;
use std::sync::Arc;

use crate::alerts::{AlertEngine, AlertRule, RemoteLevelControlStore};
use crate::analyze::{
    analyze_bubbleup, build_waterfall, execute_pipe_query, mine_patterns,
};
use crate::artifacts::ArtifactPolicy;
use crate::bundle::export_incident_bundle;
use crate::demo::emit_demo_burst;
use crate::json::JsonValue;
use crate::model::{LogEvent, LogSeverity};
use crate::query::{compute_metrics, filter_events, LogFilter};
use crate::store::LogEventStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiTab {
    Events = 0,
    Waterfall = 1,
    Timeline = 2,
    Patterns = 3,
    BubbleUp = 4,
    Analytics = 5,
    AlertsControl = 6,
}

impl GuiTab {
    pub const ALL: [GuiTab; 7] = [
        GuiTab::Events,
        GuiTab::Waterfall,
        GuiTab::Timeline,
        GuiTab::Patterns,
        GuiTab::BubbleUp,
        GuiTab::Analytics,
        GuiTab::AlertsControl,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GuiTab::Events => "1:Events",
            GuiTab::Waterfall => "2:Waterfall",
            GuiTab::Timeline => "3:Timeline",
            GuiTab::Patterns => "4:Patterns",
            GuiTab::BubbleUp => "5:BubbleUp",
            GuiTab::Analytics => "6:Analytics",
            GuiTab::AlertsControl => "7:Alerts & Control",
        }
    }

    pub fn from_index(idx: usize) -> Self {
        Self::ALL.get(idx).copied().unwrap_or(GuiTab::Events)
    }
}

#[derive(Debug, Clone)]
pub struct GuiOptions {
    pub title: String,
    pub endpoints_summary: String,
    pub web_url: Option<String>,
}

impl Default for GuiOptions {
    fn default() -> Self {
        Self {
            title: "LogForge Rust Desktop".into(),
            endpoints_summary: String::new(),
            web_url: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuiState {
    pub active_tab: GuiTab,
    pub is_paused: bool,
    pub is_following: bool,
    pub paused_at_seq: u64,
    pub delta_mode: u8, // 0=UTC, 1=DeltaPrev, 2=DeltaAnchor
    pub anchor_seq: Option<u64>,
    pub bookmarks: HashSet<u64>,
    pub search_query: String,
    pub bubbleup_query: String,
    pub analytics_query: String,
    pub scroll_offset: usize,
    pub selected_index: usize,
    pub status_message: String,
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            active_tab: GuiTab::Events,
            is_paused: false,
            is_following: true,
            paused_at_seq: 0,
            delta_mode: 0,
            anchor_seq: None,
            bookmarks: HashSet::new(),
            search_query: String::new(),
            bubbleup_query: "level>=error".into(),
            analytics_query: "| stats count(), avg(ElapsedMs), p95(ElapsedMs) by Stage | sort count desc".into(),
            scroll_offset: 0,
            selected_index: 0,
            status_message: "LogForge Rust Native GUI ready (Keys: 1-7 tabs, Space pause, D demo, B bookmark, T time mode)".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SparkBucket {
    pub info: usize,
    pub warn: usize,
    pub error: usize,
}

#[derive(Debug, Clone)]
pub struct GuiSnapshot {
    pub total_events: usize,
    pub filtered_events: Vec<LogEvent>,
    pub buffered_while_paused: usize,
    pub error_rate_pct: f64,
    pub p95_ms: f64,
    pub sparkline: Vec<SparkBucket>,
    pub waterfall: JsonValue,
    pub patterns: JsonValue,
    pub bubbleup: JsonValue,
    pub analytics: JsonValue,
}

impl GuiState {
    pub fn cycle_delta_mode(&mut self) {
        self.delta_mode = (self.delta_mode + 1) % 3;
        self.status_message = match self.delta_mode {
            1 => "Timestamp mode: Δprev".into(),
            2 => "Timestamp mode: Δanchor".into(),
            _ => "Timestamp mode: UTC".into(),
        };
    }

    pub fn delta_mode_label(&self) -> &'static str {
        match self.delta_mode {
            1 => "Time: dPrev",
            2 => "Time: dAnchor",
            _ => "Time: UTC",
        }
    }

    pub fn toggle_pause(&mut self, store: &LogEventStore) {
        self.is_paused = !self.is_paused;
        if self.is_paused {
            self.paused_at_seq = store.latest_sequence_id();
            self.status_message = format!("Paused at seq #{}", self.paused_at_seq);
        } else {
            self.status_message = "Resumed live stream".into();
        }
    }

    pub fn toggle_bookmark(&mut self, events: &[LogEvent]) {
        if let Some(evt) = events.get(self.selected_index) {
            let seq = evt.sequence_id;
            if self.bookmarks.remove(&seq) {
                self.status_message = format!("Removed bookmark #{seq}");
            } else {
                self.bookmarks.insert(seq);
                self.anchor_seq = Some(seq);
                self.status_message = format!("Bookmarked #{seq} (set as Δanchor)");
            }
        }
    }

    pub fn format_time_for(&self, evt: &LogEvent, prev: Option<&LogEvent>, all: &[LogEvent]) -> String {
        let base = match self.delta_mode {
            1 => match prev {
                Some(p) => format_delta_ms((evt.timestamp_epoch_ms - p.timestamp_epoch_ms) as f64),
                None => "+0.0ms".into(),
            },
            2 => match self.anchor_seq.and_then(|s| all.iter().find(|e| e.sequence_id == s)) {
                Some(a) => format_delta_ms((evt.timestamp_epoch_ms - a.timestamp_epoch_ms) as f64),
                None => format_hms_ms(evt.timestamp_epoch_ms),
            },
            _ => format_hms_ms(evt.timestamp_epoch_ms),
        };
        if self.bookmarks.contains(&evt.sequence_id) {
            format!("* {base}")
        } else {
            base
        }
    }

    pub fn build_snapshot(&mut self, store: &LogEventStore) -> GuiSnapshot {
        let mut all = store.snapshot();
        let total_events = all.len();
        let buffered_while_paused = if self.is_paused {
            all.retain(|e| e.sequence_id <= self.paused_at_seq);
            store.count_after(self.paused_at_seq)
        } else {
            0
        };

        let filter = LogFilter {
            search_query: if self.search_query.trim().is_empty() {
                None
            } else {
                Some(self.search_query.clone())
            },
            ..LogFilter::default()
        };
        let filtered_events = filter_events(&all, &filter);
        let metrics = compute_metrics(&filtered_events);
        let err_count = metrics.level_counts.get("Error").copied().unwrap_or(0)
            + metrics.level_counts.get("Fatal").copied().unwrap_or(0);
        let error_rate_pct = if filtered_events.is_empty() {
            0.0
        } else {
            100.0 * (err_count as f64) / (filtered_events.len() as f64)
        };

        if filtered_events.is_empty() {
            self.selected_index = 0;
            self.scroll_offset = 0;
        } else {
            if self.selected_index >= filtered_events.len() {
                self.selected_index = filtered_events.len() - 1;
            }
            if self.is_following && !self.is_paused {
                self.selected_index = filtered_events.len() - 1;
            }
        }

        let sparkline = build_sparkline(&filtered_events, 40);
        let selected_run = filtered_events
            .get(self.selected_index)
            .and_then(|e| e.run_id.as_deref());

        let waterfall = match self.active_tab {
            GuiTab::Waterfall => build_waterfall(&filtered_events, selected_run, None),
            _ => JsonValue::Null,
        };
        let patterns = match self.active_tab {
            GuiTab::Patterns => mine_patterns(&filtered_events, 40),
            _ => JsonValue::Null,
        };
        let bubbleup = match self.active_tab {
            GuiTab::BubbleUp => {
                let af = LogFilter {
                    search_query: Some(self.bubbleup_query.clone()),
                    ..LogFilter::default()
                };
                analyze_bubbleup(&all, Some(&af), None, 12)
            }
            _ => JsonValue::Null,
        };
        let analytics = match self.active_tab {
            GuiTab::Analytics => execute_pipe_query(&all, &self.analytics_query, None),
            _ => JsonValue::Null,
        };

        GuiSnapshot {
            total_events,
            filtered_events,
            buffered_while_paused,
            error_rate_pct,
            p95_ms: metrics.p95_elapsed_ms,
            sparkline,
            waterfall,
            patterns,
            bubbleup,
            analytics,
        }
    }
}

pub fn build_sparkline(events: &[LogEvent], buckets: usize) -> Vec<SparkBucket> {
    let mut out = vec![
        SparkBucket {
            info: 0,
            warn: 0,
            error: 0,
        };
        buckets
    ];
    if events.is_empty() || buckets == 0 {
        return out;
    }
    let min_t = events.first().map(|e| e.timestamp_epoch_ms).unwrap_or(0);
    let max_t = events.last().map(|e| e.timestamp_epoch_ms).unwrap_or(min_t);
    let span = (max_t - min_t).max(1);
    for (i, evt) in events.iter().enumerate() {
        let b = if span <= 1 {
            (i * buckets) / events.len().max(1)
        } else {
            (((evt.timestamp_epoch_ms - min_t) as usize) * (buckets - 1)) / (span as usize)
        }
        .min(buckets - 1);
        match evt.level {
            LogSeverity::Error | LogSeverity::Fatal => out[b].error += 1,
            LogSeverity::Warn => out[b].warn += 1,
            _ => out[b].info += 1,
        }
    }
    out
}

fn format_hms_ms(epoch_ms: i64) -> String {
    let total_ms = epoch_ms.rem_euclid(86_400_000);
    let hours = total_ms / 3_600_000;
    let mins = (total_ms % 3_600_000) / 60_000;
    let secs = (total_ms % 60_000) / 1_000;
    let ms = total_ms % 1_000;
    format!("{hours:02}:{mins:02}:{secs:02}.{ms:03}")
}

fn format_delta_ms(ms: f64) -> String {
    let sign = if ms >= 0.0 { "+" } else { "-" };
    let abs = ms.abs();
    if abs < 1000.0 {
        format!("{sign}{abs:.1}ms")
    } else if abs < 60_000.0 {
        format!("{sign}{:.2}s", abs / 1000.0)
    } else {
        format!("{sign}{:.2}m", abs / 60_000.0)
    }
}

/// Launch the native Rust Desktop GUI for the given store, alert engine, and remote level control.
pub fn run_gui(
    store: Arc<LogEventStore>,
    alerts: Arc<AlertEngine>,
    level_control: Arc<RemoteLevelControlStore>,
    options: GuiOptions,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        win32_gui::run_win32_gui(store, alerts, level_control, options)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (store, alerts, level_control);
        macos_gui::run_macos_gui(options)
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = (store, alerts, level_control);
        linux_gui::run_linux_gui(options)
    }
}

// ============================================================================
// WINDOWS NATIVE WIN32 + DOUBLE-BUFFERED GDI DARK-MODE DESKTOP GUI (0 CRATES)
// ============================================================================
#[cfg(target_os = "windows")]
mod win32_gui {
    use super::*;
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type HWND = *mut c_void;
    type HDC = *mut c_void;
    type HINSTANCE = *mut c_void;
    type HBRUSH = *mut c_void;
    type HPEN = *mut c_void;
    type HFONT = *mut c_void;
    type HBITMAP = *mut c_void;
    type HGDIOBJ = *mut c_void;
    type HICON = *mut c_void;
    type HCURSOR = *mut c_void;
    type HMENU = *mut c_void;
    type LPARAM = isize;
    type WPARAM = usize;
    type LRESULT = isize;
    type UINT = u32;
    type DWORD = u32;
    type BOOL = i32;
    type COLORREF = u32;

    const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF0000;
    const WS_VISIBLE: DWORD = 0x10000000;
    const WS_CHILD: DWORD = 0x40000000;
    const WS_BORDER: DWORD = 0x00800000;
    const ES_AUTOHSCROLL: DWORD = 0x0080;
    const CW_USEDEFAULT: i32 = -2147483648;
    const SW_SHOW: i32 = 5;
    const CS_HREDRAW: UINT = 0x0002;
    const CS_VREDRAW: UINT = 0x0001;
    const IDC_ARROW: usize = 32512;

    const WM_CREATE: UINT = 0x0001;
    const WM_DESTROY: UINT = 0x0002;
    const WM_SIZE: UINT = 0x0005;
    const WM_PAINT: UINT = 0x000F;
    const WM_ERASEBKGND: UINT = 0x0014;
    const WM_KEYDOWN: UINT = 0x0100;
    const WM_COMMAND: UINT = 0x0111;
    const WM_TIMER: UINT = 0x0113;
    const WM_CTLCOLOREDIT: UINT = 0x0133;
    const WM_LBUTTONDOWN: UINT = 0x0201;
    const WM_MOUSEWHEEL: UINT = 0x020A;

    const EN_CHANGE: u16 = 0x0300;
    const IDC_QUERY_EDIT: usize = 1001;
    const TIMER_POLL: usize = 1;

    const VK_UP: usize = 0x26;
    const VK_DOWN: usize = 0x28;
    const VK_PRIOR: usize = 0x21;
    const VK_NEXT: usize = 0x22;
    const VK_SPACE: usize = 0x20;

    const TRANSPARENT: i32 = 1;
    const SRCCOPY: DWORD = 0x00CC0020;
    const PS_SOLID: i32 = 0;
    const FW_NORMAL: i32 = 400;
    const FW_BOLD: i32 = 700;
    const DEFAULT_CHARSET: DWORD = 1;
    const OUT_DEFAULT_PRECIS: DWORD = 0;
    const CLIP_DEFAULT_PRECIS: DWORD = 0;
    const CLEARTYPE_QUALITY: DWORD = 5;
    const DEFAULT_PITCH: DWORD = 0;
    const DT_LEFT: UINT = 0x0000;
    const DT_VCENTER: UINT = 0x0004;
    const DT_SINGLELINE: UINT = 0x0020;
    const DT_END_ELLIPSIS: UINT = 0x8000;
    const DT_WORDBREAK: UINT = 0x0010;

    #[repr(C)]
    struct WNDCLASSEXW {
        cb_size: UINT,
        style: UINT,
        lpfn_wnd_proc: extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: HINSTANCE,
        h_icon: HICON,
        h_cursor: HCURSOR,
        hbr_background: HBRUSH,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: HICON,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct MSG {
        hwnd: HWND,
        message: UINT,
        w_param: WPARAM,
        l_param: LPARAM,
        time: DWORD,
        pt: POINT,
    }

    #[repr(C)]
    struct PAINTSTRUCT {
        hdc: HDC,
        f_erase: BOOL,
        rc_paint: RECT,
        f_restore: BOOL,
        f_inc_update: BOOL,
        rgb_reserved: [u8; 32],
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: DWORD,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: DWORD,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: HWND,
            h_menu: HMENU,
            h_instance: HINSTANCE,
            lp_param: *mut c_void,
        ) -> HWND;
        fn ShowWindow(h_wnd: HWND, n_cmd_show: i32) -> BOOL;
        fn UpdateWindow(h_wnd: HWND) -> BOOL;
        fn GetMessageW(lp_msg: *mut MSG, h_wnd: HWND, w_msg_filter_min: UINT, w_msg_filter_max: UINT) -> BOOL;
        fn TranslateMessage(lp_msg: *const MSG) -> BOOL;
        fn DispatchMessageW(lp_msg: *const MSG) -> LRESULT;
        fn DefWindowProcW(h_wnd: HWND, msg: UINT, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
        fn PostQuitMessage(n_exit_code: i32);
        fn LoadCursorW(h_instance: HINSTANCE, lp_cursor_name: *const u16) -> HCURSOR;
        fn BeginPaint(h_wnd: HWND, lp_paint: *mut PAINTSTRUCT) -> HDC;
        fn EndPaint(h_wnd: HWND, lp_paint: *const PAINTSTRUCT) -> BOOL;
        fn GetClientRect(h_wnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn InvalidateRect(h_wnd: HWND, lp_rect: *const RECT, b_erase: BOOL) -> BOOL;
        fn SetTimer(h_wnd: HWND, n_id_event: usize, u_elapse: UINT, lp_timer_func: *const c_void) -> usize;
        fn KillTimer(h_wnd: HWND, u_id_event: usize) -> BOOL;
        fn FillRect(hdc: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
        fn DrawTextW(hdc: HDC, lpch_text: *const u16, cch_text: i32, lprc: *mut RECT, format: UINT) -> i32;
        fn MoveWindow(h_wnd: HWND, x: i32, y: i32, n_width: i32, n_height: i32, b_repaint: BOOL) -> BOOL;
        fn GetWindowTextW(h_wnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn SetWindowTextW(h_wnd: HWND, lp_string: *const u16) -> BOOL;
        fn SendMessageW(h_wnd: HWND, msg: UINT, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
        fn SetFocus(h_wnd: HWND) -> HWND;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: COLORREF) -> HBRUSH;
        fn CreatePen(i_style: i32, c_width: i32, color: COLORREF) -> HPEN;
        fn CreateCompatibleDC(hdc: HDC) -> HDC;
        fn CreateCompatibleBitmap(hdc: HDC, cx: i32, cy: i32) -> HBITMAP;
        fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
        fn DeleteObject(ho: HGDIOBJ) -> BOOL;
        fn DeleteDC(hdc: HDC) -> BOOL;
        fn BitBlt(hdc: HDC, x: i32, y: i32, cx: i32, cy: i32, hdc_src: HDC, x1: i32, y1: i32, rop: DWORD) -> BOOL;
        fn SetBkMode(hdc: HDC, mode: i32) -> i32;
        fn SetBkColor(hdc: HDC, color: COLORREF) -> COLORREF;
        fn SetTextColor(hdc: HDC, color: COLORREF) -> COLORREF;
        fn MoveToEx(hdc: HDC, x: i32, y: i32, lppt: *mut POINT) -> BOOL;
        fn LineTo(hdc: HDC, x: i32, y: i32) -> BOOL;
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: DWORD,
            b_underline: DWORD,
            b_strike_out: DWORD,
            i_char_set: DWORD,
            i_out_precision: DWORD,
            i_clip_precision: DWORD,
            i_quality: DWORD,
            i_pitch_and_family: DWORD,
            psz_face_name: *const u16,
        ) -> HFONT;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
    }

    const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[derive(Clone)]
    struct HitButton {
        rect: RECT,
        action: ButtonAction,
    }

    #[derive(Clone, Copy)]
    enum ButtonAction {
        Tab(GuiTab),
        ToggleFollow,
        TogglePause,
        CycleDelta,
        Bookmark,
        EmitDemo,
        ExportBundle,
        OpenWeb,
        Clear,
        AddAlertRule,
        DeleteLastAlertRule,
        ApplyRemoteFilter,
    }

    struct AppContext {
        store: Arc<LogEventStore>,
        alerts: Arc<AlertEngine>,
        level_control: Arc<RemoteLevelControlStore>,
        options: GuiOptions,
        state: GuiState,
        snapshot: GuiSnapshot,
        query_edit: HWND,
        edit_bg_brush: HBRUSH,
        brush_cache: std::collections::HashMap<COLORREF, HBRUSH>,
        font_ui: HFONT,
        font_bold: HFONT,
        font_mono: HFONT,
        buttons: Vec<HitButton>,
        table_top: i32,
        table_bottom: i32,
        row_height: i32,
        updating_edit: bool,
        last_rendered_seq: u64,
        last_total_count: usize,
    }

    thread_local! {
        static CTX: RefCell<Option<AppContext>> = const { RefCell::new(None) };
    }

    pub fn run_win32_gui(
        store: Arc<LogEventStore>,
        alerts: Arc<AlertEngine>,
        level_control: Arc<RemoteLevelControlStore>,
        options: GuiOptions,
    ) -> Result<(), String> {
        let mut state = GuiState::default();
        let snapshot = state.build_snapshot(&store);

        unsafe {
            let h_instance = GetModuleHandleW(null());
            let class_name = wide("LogForgeRustDesktopClass");
            let title = wide(&options.title);

            let wc = WNDCLASSEXW {
                cb_size: std::mem::size_of::<WNDCLASSEXW>() as UINT,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance,
                h_icon: null_mut(),
                h_cursor: LoadCursorW(null_mut(), IDC_ARROW as *const u16),
                hbr_background: null_mut(),
                lpsz_menu_name: null(),
                lpsz_class_name: class_name.as_ptr(),
                h_icon_sm: null_mut(),
            };
            let _ = RegisterClassExW(&wc);

            let edit_bg_brush = CreateSolidBrush(rgb(9, 14, 26));
            let ui_face = wide("Segoe UI");
            let mono_face = wide("Consolas");
            let font_ui = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, ui_face.as_ptr());
            let font_bold = CreateFontW(-14, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, ui_face.as_ptr());
            let font_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, mono_face.as_ptr());

            CTX.with(|cell| {
                let latest = store.latest_sequence_id();
                let count = store.count();
                *cell.borrow_mut() = Some(AppContext {
                    store,
                    alerts,
                    level_control,
                    options,
                    state,
                    snapshot,
                    query_edit: null_mut(),
                    edit_bg_brush,
                    brush_cache: std::collections::HashMap::new(),
                    font_ui,
                    font_bold,
                    font_mono,
                    buttons: Vec::new(),
                    table_top: 136,
                    table_bottom: 520,
                    row_height: 22,
                    updating_edit: false,
                    last_rendered_seq: latest,
                    last_total_count: count,
                });
            });

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                1360,
                840,
                null_mut(),
                null_mut(),
                h_instance,
                null_mut(),
            );
            if hwnd.is_null() {
                return Err("Win32 CreateWindowExW failed".into());
            }

            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            CTX.with(|cell| {
                if let Some(ctx) = cell.borrow_mut().take() {
                    for (_, br) in ctx.brush_cache {
                        DeleteObject(br);
                    }
                    DeleteObject(ctx.edit_bg_brush);
                    DeleteObject(ctx.font_ui);
                    DeleteObject(ctx.font_bold);
                    DeleteObject(ctx.font_mono);
                }
            });
        }
        Ok(())
    }

    extern "system" fn wnd_proc(hwnd: HWND, msg: UINT, w_param: WPARAM, l_param: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_CREATE => {
                    let h_instance = GetModuleHandleW(null());
                    let edit_cls = wide("EDIT");
                    let edit = CreateWindowExW(
                        0,
                        edit_cls.as_ptr(),
                        wide("").as_ptr(),
                        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                        72,
                        48,
                        600,
                        24,
                        hwnd,
                        IDC_QUERY_EDIT as HMENU,
                        h_instance,
                        null_mut(),
                    );
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            ctx.query_edit = edit;
                            const WM_SETFONT: UINT = 0x0030;
                            SendMessageW(edit, WM_SETFONT, ctx.font_mono as WPARAM, 1);
                        }
                    });
                    SetTimer(hwnd, TIMER_POLL, 120, null());
                    0
                }
                WM_SIZE => {
                    let w = (l_param & 0xFFFF) as i32;
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow().as_ref() {
                            if !ctx.query_edit.is_null() {
                                MoveWindow(ctx.query_edit, 76, 46, (w - 92).max(160), 24, 1);
                            }
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                    0
                }
                WM_CTLCOLOREDIT => {
                    let hdc = w_param as HDC;
                    SetTextColor(hdc, rgb(226, 232, 240));
                    SetBkColor(hdc, rgb(9, 14, 26));
                    CTX.with(|cell| {
                        cell.borrow()
                            .as_ref()
                            .map(|c| c.edit_bg_brush as LRESULT)
                            .unwrap_or(0)
                    })
                }
                WM_COMMAND => {
                    let id = w_param & 0xFFFF;
                    let code = ((w_param >> 16) & 0xFFFF) as u16;
                    if id == IDC_QUERY_EDIT && code == EN_CHANGE {
                        CTX.with(|cell| {
                            if let Some(ctx) = cell.borrow_mut().as_mut() {
                                if !ctx.updating_edit && !ctx.query_edit.is_null() {
                                    let mut buf = vec![0u16; 1024];
                                    let len = GetWindowTextW(ctx.query_edit, buf.as_mut_ptr(), buf.len() as i32) as usize;
                                    let txt = String::from_utf16_lossy(&buf[..len]);
                                    match ctx.state.active_tab {
                                        GuiTab::BubbleUp => ctx.state.bubbleup_query = txt,
                                        GuiTab::Analytics => ctx.state.analytics_query = txt,
                                        _ => ctx.state.search_query = txt,
                                    }
                                    ctx.snapshot = ctx.state.build_snapshot(&ctx.store);
                                }
                            }
                        });
                        InvalidateRect(hwnd, null(), 0);
                    }
                    0
                }
                WM_TIMER => {
                    let mut needs_paint = false;
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            let cur_seq = ctx.store.latest_sequence_id();
                            let cur_cnt = ctx.store.count();
                            if cur_seq != ctx.last_rendered_seq || cur_cnt != ctx.last_total_count {
                                ctx.last_rendered_seq = cur_seq;
                                ctx.last_total_count = cur_cnt;
                                ctx.snapshot = ctx.state.build_snapshot(&ctx.store);
                                needs_paint = true;
                            }
                        }
                    });
                    if needs_paint {
                        InvalidateRect(hwnd, null(), 0);
                    }
                    0
                }
                WM_KEYDOWN => {
                    let mut handled = true;
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            match w_param {
                                b if (b'1' as usize..=b'7' as usize).contains(&b) => {
                                    switch_tab(ctx, GuiTab::from_index(b - b'1' as usize));
                                }
                                VK_UP => {
                                    ctx.state.is_following = false;
                                    ctx.state.selected_index = ctx.state.selected_index.saturating_sub(1);
                                }
                                VK_DOWN => {
                                    ctx.state.is_following = false;
                                    let max_i = ctx.snapshot.filtered_events.len().saturating_sub(1);
                                    ctx.state.selected_index = (ctx.state.selected_index + 1).min(max_i);
                                }
                                VK_PRIOR => {
                                    ctx.state.is_following = false;
                                    ctx.state.selected_index = ctx.state.selected_index.saturating_sub(15);
                                }
                                VK_NEXT => {
                                    ctx.state.is_following = false;
                                    let max_i = ctx.snapshot.filtered_events.len().saturating_sub(1);
                                    ctx.state.selected_index = (ctx.state.selected_index + 15).min(max_i);
                                }
                                VK_SPACE => {
                                    let store = Arc::clone(&ctx.store);
                                    ctx.state.toggle_pause(&store);
                                }
                                x if x == b'D' as usize => {
                                    emit_demo_burst(&ctx.store, None);
                                    ctx.state.status_message = "Emitted demo burst + PNG & Playwright trace".into();
                                }
                                x if x == b'B' as usize => {
                                    let evts = ctx.snapshot.filtered_events.clone();
                                    ctx.state.toggle_bookmark(&evts);
                                }
                                x if x == b'T' as usize => {
                                    ctx.state.cycle_delta_mode();
                                }
                                _ => handled = false,
                            }
                            if handled {
                                ctx.snapshot = ctx.state.build_snapshot(&ctx.store);
                            }
                        }
                    });
                    if handled {
                        InvalidateRect(hwnd, null(), 0);
                        return 0;
                    }
                    DefWindowProcW(hwnd, msg, w_param, l_param)
                }
                WM_MOUSEWHEEL => {
                    let delta = ((w_param >> 16) as i16) as i32;
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            ctx.state.is_following = false;
                            if delta > 0 {
                                ctx.state.scroll_offset = ctx.state.scroll_offset.saturating_sub(3);
                            } else {
                                let max_s = ctx.snapshot.filtered_events.len().saturating_sub(1);
                                ctx.state.scroll_offset = (ctx.state.scroll_offset + 3).min(max_s);
                            }
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                    0
                }
                WM_LBUTTONDOWN => {
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    SetFocus(hwnd);
                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            let hit = ctx
                                .buttons
                                .iter()
                                .find(|b| x >= b.rect.left && x <= b.rect.right && y >= b.rect.top && y <= b.rect.bottom)
                                .map(|b| b.action);
                            if let Some(action) = hit {
                                match action {
                                    ButtonAction::Tab(t) => switch_tab(ctx, t),
                                    ButtonAction::ToggleFollow => {
                                        ctx.state.is_following = !ctx.state.is_following;
                                        ctx.state.status_message = if ctx.state.is_following {
                                            "Follow tail: ON".into()
                                        } else {
                                            "Follow tail: OFF".into()
                                        };
                                    }
                                    ButtonAction::TogglePause => {
                                        let store = Arc::clone(&ctx.store);
                                        ctx.state.toggle_pause(&store);
                                    }
                                    ButtonAction::CycleDelta => ctx.state.cycle_delta_mode(),
                                    ButtonAction::Bookmark => {
                                        let evts = ctx.snapshot.filtered_events.clone();
                                        ctx.state.toggle_bookmark(&evts);
                                    }
                                    ButtonAction::EmitDemo => {
                                        emit_demo_burst(&ctx.store, None);
                                        ctx.state.status_message = "Emitted demo burst + PNG & Playwright trace".into();
                                    }
                                    ButtonAction::ExportBundle => {
                                        let all = ctx.store.snapshot();
                                        let res = export_incident_bundle(
                                            &all,
                                            None,
                                            &ArtifactPolicy::default(),
                                            None,
                                            "Rust Native Desktop",
                                        );
                                        let path = "logforge-incident.lfpack";
                                        match std::fs::write(path, &res.zip_bytes) {
                                            Ok(_) => {
                                                ctx.state.status_message = format!(
                                                    "Exported {path} ({} events, {} artifacts)",
                                                    res.event_count, res.bundled_artifacts
                                                );
                                            }
                                            Err(e) => {
                                                ctx.state.status_message = format!("Export failed: {e}");
                                            }
                                        }
                                    }
                                    ButtonAction::OpenWeb => {
                                        if let Some(ref url) = ctx.options.web_url {
                                            let _ = std::process::Command::new("cmd")
                                                .args(["/C", "start", "", url])
                                                .spawn();
                                            ctx.state.status_message = format!("Opened Web SPA: {url}");
                                        }
                                    }
                                    ButtonAction::Clear => {
                                        ctx.store.clear();
                                        ctx.state.status_message = "Cleared log buffer".into();
                                    }
                                    ButtonAction::AddAlertRule => {
                                        let q = if ctx.state.search_query.trim().is_empty() {
                                            "level>=error".to_string()
                                        } else {
                                            ctx.state.search_query.trim().to_string()
                                        };
                                        let seq = ctx.alerts.next_rule_seq();
                                        let rule = AlertRule {
                                            id: format!("r{seq}"),
                                            name: format!("Rule #{seq}"),
                                            query: q.clone(),
                                            threshold_count: 1,
                                            window_seconds: 60,
                                            cooldown_seconds: 30,
                                            webhook_url: None,
                                            enabled: true,
                                        };
                                        ctx.alerts.upsert_rule(rule);
                                        ctx.state.status_message = format!("Added alert rule #{seq} ({q})");
                                    }
                                    ButtonAction::DeleteLastAlertRule => {
                                        if let Some(last) = ctx.alerts.get_rules().last() {
                                            ctx.alerts.delete_rule(&last.id);
                                            ctx.state.status_message = format!("Deleted alert rule '{}'", last.name);
                                        }
                                    }
                                    ButtonAction::ApplyRemoteFilter => {
                                        let spec = if ctx.state.search_query.trim().is_empty() {
                                            "info".to_string()
                                        } else {
                                            ctx.state.search_query.trim().to_string()
                                        };
                                        ctx.level_control.update(Some(spec.clone()), None);
                                        ctx.state.status_message = format!("Applied remote LOGFORGE_FILTER='{spec}'");
                                    }
                                }
                                ctx.snapshot = ctx.state.build_snapshot(&ctx.store);
                            } else if ctx.state.active_tab == GuiTab::Events
                                && y >= ctx.table_top
                                && y < ctx.table_bottom
                            {
                                let rel = ((y - ctx.table_top) / ctx.row_height) as usize;
                                let idx = ctx.state.scroll_offset + rel;
                                if idx < ctx.snapshot.filtered_events.len() {
                                    ctx.state.selected_index = idx;
                                    ctx.state.is_following = false;
                                }
                            }
                        }
                    });
                    InvalidateRect(hwnd, null(), 0);
                    0
                }
                WM_ERASEBKGND => 1,
                WM_PAINT => {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut ps);
                    let mut rc = RECT::default();
                    GetClientRect(hwnd, &mut rc);
                    let w = (rc.right - rc.left).max(1);
                    let h = (rc.bottom - rc.top).max(1);

                    let mem_dc = CreateCompatibleDC(hdc);
                    let bmp = CreateCompatibleBitmap(hdc, w, h);
                    let old_bmp = SelectObject(mem_dc, bmp);

                    CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow_mut().as_mut() {
                            paint_window(ctx, mem_dc, w, h);
                        }
                    });

                    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    SelectObject(mem_dc, old_bmp);
                    DeleteObject(bmp);
                    DeleteDC(mem_dc);
                    EndPaint(hwnd, &ps);
                    0
                }
                WM_DESTROY => {
                    KillTimer(hwnd, TIMER_POLL);
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, w_param, l_param),
            }
        }
    }

    unsafe fn switch_tab(ctx: &mut AppContext, tab: GuiTab) {
        ctx.state.active_tab = tab;
        if !ctx.query_edit.is_null() {
            ctx.updating_edit = true;
            let text = match tab {
                GuiTab::BubbleUp => ctx.state.bubbleup_query.as_str(),
                GuiTab::Analytics => ctx.state.analytics_query.as_str(),
                _ => ctx.state.search_query.as_str(),
            };
            SetWindowTextW(ctx.query_edit, wide(text).as_ptr());
            ctx.updating_edit = false;
        }
    }

    unsafe fn fill_rect_cached(cache: &mut std::collections::HashMap<COLORREF, HBRUSH>, hdc: HDC, l: i32, t: i32, r: i32, b: i32, color: COLORREF) {
        let br = *cache.entry(color).or_insert_with(|| CreateSolidBrush(color));
        let rc = RECT { left: l, top: t, right: r, bottom: b };
        FillRect(hdc, &rc, br);
    }

    unsafe fn fill_rect(hdc: HDC, l: i32, t: i32, r: i32, b: i32, color: COLORREF) {
        let rc = RECT { left: l, top: t, right: r, bottom: b };
        let br = CreateSolidBrush(color);
        FillRect(hdc, &rc, br);
        DeleteObject(br);
    }

    unsafe fn draw_text(hdc: HDC, text: &str, l: i32, t: i32, r: i32, b: i32, color: COLORREF, font: HFONT, flags: UINT) {
        SelectObject(hdc, font);
        SetTextColor(hdc, color);
        SetBkMode(hdc, TRANSPARENT);
        let mut rc = RECT { left: l, top: t, right: r, bottom: b };
        let w = wide(text);
        DrawTextW(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut rc, flags);
    }

    unsafe fn paint_window(ctx: &mut AppContext, hdc: HDC, w: i32, h: i32) {
        ctx.buttons.clear();

        // Background
        fill_rect(hdc, 0, 0, w, h, rgb(11, 17, 32));

        // 1. Header Bar (0..38)
        fill_rect(hdc, 0, 0, w, 38, rgb(15, 23, 42));
        fill_rect(hdc, 0, 38, w, 39, rgb(30, 41, 59));
        draw_text(hdc, "LogForge Rust", 12, 0, 145, 38, rgb(248, 250, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let (badge_bg, badge_fg, badge_txt) = if ctx.state.is_paused {
            (rgb(120, 53, 15), rgb(253, 230, 138), format!("PAUSED (+{})", ctx.snapshot.buffered_while_paused))
        } else {
            (rgb(6, 78, 59), rgb(110, 231, 183), "LIVE".into())
        };
        fill_rect(hdc, 132, 8, 238, 30, badge_bg);
        draw_text(hdc, &badge_txt, 138, 8, 234, 30, badge_fg, ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let stats = format!(
            "{}/{} evts  |  {:.1}% err  |  P95 {:.0}ms",
            ctx.snapshot.filtered_events.len(),
            ctx.snapshot.total_events,
            ctx.snapshot.error_rate_pct,
            ctx.snapshot.p95_ms
        );
        draw_text(hdc, &stats, 248, 0, 580, 38, rgb(148, 163, 184), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Right-aligned toolbar buttons
        let follow_lbl = if ctx.state.is_following { "Follow: ON" } else { "Follow: OFF" };
        let pause_lbl = if ctx.state.is_paused { "Resume" } else { "Pause" };
        let delta_lbl = ctx.state.delta_mode_label();
        let btns: [(&str, i32, ButtonAction, COLORREF); 8] = [
            (follow_lbl, 82, ButtonAction::ToggleFollow, rgb(226, 232, 240)),
            (pause_lbl, 60, ButtonAction::TogglePause, rgb(226, 232, 240)),
            (delta_lbl, 92, ButtonAction::CycleDelta, rgb(125, 211, 252)),
            ("Bookmark", 72, ButtonAction::Bookmark, rgb(251, 191, 36)),
            ("Demo", 54, ButtonAction::EmitDemo, rgb(110, 231, 183)),
            (".lfpack", 62, ButtonAction::ExportBundle, rgb(196, 181, 253)),
            ("Web SPA", 68, ButtonAction::OpenWeb, rgb(125, 211, 252)),
            ("Clear", 50, ButtonAction::Clear, rgb(252, 165, 165)),
        ];
        let mut bx = w - 10;
        for (label, bw, action, fg) in btns.iter().rev() {
            bx -= *bw + 4;
            let rc = RECT { left: bx, top: 6, right: bx + *bw, bottom: 32 };
            fill_rect_cached(&mut ctx.brush_cache, hdc, rc.left, rc.top, rc.right, rc.bottom, rgb(23, 32, 51));
            draw_text(hdc, label, rc.left + 6, rc.top, rc.right - 4, rc.bottom, *fg, ctx.font_ui, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            ctx.buttons.push(HitButton { rect: rc, action: *action });
        }

        // 2. Query Bar (39..76)
        fill_rect(hdc, 0, 39, w, 76, rgb(17, 24, 39));
        let q_lbl = match ctx.state.active_tab {
            GuiTab::BubbleUp => "Anomaly:",
            GuiTab::Analytics => "Pipe:",
            _ => "Query:",
        };
        draw_text(hdc, q_lbl, 12, 39, 72, 76, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // 3. Tab Bar (76..106)
        fill_rect(hdc, 0, 76, w, 106, rgb(15, 23, 42));
        fill_rect(hdc, 0, 106, w, 107, rgb(30, 41, 59));
        let mut tx = 10;
        for tab in GuiTab::ALL {
            let tw = if tab == GuiTab::AlertsControl { 145 } else { 102 };
            let active = ctx.state.active_tab == tab;
            let rc = RECT { left: tx, top: 79, right: tx + tw, bottom: 105 };
            fill_rect(hdc, rc.left, rc.top, rc.right, rc.bottom, if active { rgb(30, 58, 138) } else { rgb(23, 32, 51) });
            draw_text(
                hdc,
                tab.label(),
                rc.left + 8,
                rc.top,
                rc.right - 4,
                rc.bottom,
                if active { rgb(248, 250, 252) } else { rgb(148, 163, 184) },
                if active { ctx.font_bold } else { ctx.font_ui },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            ctx.buttons.push(HitButton { rect: rc, action: ButtonAction::Tab(tab) });
            tx += tw + 4;
        }

        // 4. Activity Sparkline (107..134)
        fill_rect(hdc, 0, 107, w, 134, rgb(15, 23, 42));
        fill_rect(hdc, 0, 134, w, 135, rgb(30, 41, 59));
        draw_text(hdc, "ACTIVITY", 12, 107, 78, 134, rgb(100, 116, 139), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let max_tot = ctx
            .snapshot
            .sparkline
            .iter()
            .map(|b| b.info + b.warn + b.error)
            .max()
            .unwrap_or(1)
            .max(1);
        let sp_x = 84;
        let sp_w = (w - sp_x - 16).max(40);
        let n_b = ctx.snapshot.sparkline.len().max(1) as i32;
        let bw = (sp_w / n_b).max(3);
        for (i, b) in ctx.snapshot.sparkline.iter().enumerate() {
            let x = sp_x + (i as i32) * bw;
            let mut y = 132;
            let bar_w = (bw - 2).max(1);
            let tot = b.info + b.warn + b.error;
            if tot == 0 {
                fill_rect(hdc, x, 130, x + bar_w, 132, rgb(51, 65, 85));
                continue;
            }
            for (cnt, col) in [(b.info, rgb(52, 211, 153)), (b.warn, rgb(251, 191, 36)), (b.error, rgb(248, 113, 113))] {
                if cnt > 0 {
                    let bh = ((cnt as f64 / max_tot as f64) * 22.0).ceil() as i32;
                    let ny = (y - bh).max(109);
                    fill_rect(hdc, x, ny, x + bar_w, y, col);
                    y = ny;
                }
            }
        }

        // 5. Main Content Area (135 .. h-24)
        let content_top = 135;
        let content_bottom = (h - 24).max(content_top + 60);
        match ctx.state.active_tab {
            GuiTab::Events => paint_events_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::Waterfall => paint_waterfall_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::Timeline => paint_timeline_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::Patterns => paint_patterns_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::BubbleUp => paint_bubbleup_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::Analytics => paint_analytics_tab(ctx, hdc, w, content_top, content_bottom),
            GuiTab::AlertsControl => paint_alerts_tab(ctx, hdc, w, content_top, content_bottom),
        }

        // 6. Footer Bar (h-24 .. h)
        fill_rect(hdc, 0, h - 24, w, h, rgb(9, 14, 26));
        fill_rect(hdc, 0, h - 24, w, h - 23, rgb(30, 41, 59));
        draw_text(hdc, &ctx.state.status_message, 10, h - 24, w / 2 + 120, h, rgb(148, 163, 184), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        draw_text(hdc, &ctx.options.endpoints_summary, w / 2 + 130, h - 24, w - 10, h, rgb(100, 116, 139), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    unsafe fn paint_events_tab(ctx: &mut AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        let inspector_h = 190.min((bottom - top) / 3);
        let table_hdr_bottom = top + 22;
        let table_bottom = bottom - inspector_h;
        ctx.table_top = table_hdr_bottom;
        ctx.table_bottom = table_bottom;

        // Column headers
        fill_rect(hdc, 0, top, w, table_hdr_bottom, rgb(15, 23, 42));
        draw_text(hdc, "#", 8, top, 56, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "Time", 58, top, 156, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "Lvl", 160, top, 206, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "Machine / Run", 210, top, 390, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "Stage", 394, top, 510, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "ms", 514, top, 574, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        draw_text(hdc, "Message", 580, top, w - 10, table_hdr_bottom, rgb(148, 163, 184), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let visible_rows = ((table_bottom - table_hdr_bottom) / ctx.row_height).max(1) as usize;
        let total = ctx.snapshot.filtered_events.len();
        if ctx.state.is_following && total > visible_rows {
            ctx.state.scroll_offset = total - visible_rows;
        } else if ctx.state.selected_index < ctx.state.scroll_offset {
            ctx.state.scroll_offset = ctx.state.selected_index;
        } else if ctx.state.selected_index >= ctx.state.scroll_offset + visible_rows {
            ctx.state.scroll_offset = ctx.state.selected_index + 1 - visible_rows;
        }

        let evts = &ctx.snapshot.filtered_events;
        for row in 0..visible_rows {
            let idx = ctx.state.scroll_offset + row;
            if idx >= evts.len() {
                break;
            }
            let evt = &evts[idx];
            let prev = if idx > 0 { Some(&evts[idx - 1]) } else { None };
            let ry = table_hdr_bottom + (row as i32) * ctx.row_height;
            let selected = idx == ctx.state.selected_index;
            let row_bg = if selected {
                rgb(30, 58, 138)
            } else if idx % 2 == 1 {
                rgb(15, 23, 42)
            } else {
                rgb(11, 17, 32)
            };
            fill_rect(hdc, 0, ry, w, ry + ctx.row_height, row_bg);

            let lvl_col = match evt.level {
                LogSeverity::Trace => rgb(148, 163, 184),
                LogSeverity::Debug => rgb(96, 165, 250),
                LogSeverity::Info => rgb(52, 211, 153),
                LogSeverity::Warn => rgb(251, 191, 36),
                LogSeverity::Error => rgb(248, 113, 113),
                LogSeverity::Fatal => rgb(232, 121, 249),
            };

            let seq_s = evt.sequence_id.to_string();
            let time_s = ctx.state.format_time_for(evt, prev, evts);
            let mr = match &evt.run_id {
                Some(r) if !r.is_empty() => format!("{} / {}", evt.machine, r),
                _ => evt.machine.clone(),
            };
            let stage = evt.stage.as_deref().unwrap_or("-");
            let ms = evt.elapsed_ms.map(|v| format!("{v:.1}")).unwrap_or_default();

            draw_text(hdc, &seq_s, 8, ry, 56, ry + ctx.row_height, rgb(148, 163, 184), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            draw_text(hdc, &time_s, 58, ry, 156, ry + ctx.row_height, rgb(203, 213, 225), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            draw_text(hdc, evt.level.short_tag(), 160, ry, 206, ry + ctx.row_height, lvl_col, ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            draw_text(hdc, &mr, 210, ry, 390, ry + ctx.row_height, rgb(125, 211, 252), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            draw_text(hdc, stage, 394, ry, 510, ry + ctx.row_height, rgb(203, 213, 225), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            draw_text(hdc, &ms, 514, ry, 574, ry + ctx.row_height, rgb(253, 230, 138), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            draw_text(hdc, &evt.message, 580, ry, w - 10, ry + ctx.row_height, rgb(241, 245, 249), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        // Bottom Inspector Pane
        fill_rect(hdc, 0, table_bottom, w, table_bottom + 2, rgb(30, 41, 59));
        fill_rect(hdc, 0, table_bottom + 2, w, bottom, rgb(15, 23, 42));
        if let Some(evt) = evts.get(ctx.state.selected_index) {
            let hdr = format!(
                "INSPECTOR  #{}  [{}]  {}  |  Stage: {}  |  Elapsed: {}  |  Artifacts: {}",
                evt.sequence_id,
                evt.level.short_tag(),
                evt.logger,
                evt.stage.as_deref().unwrap_or("-"),
                evt.elapsed_ms.map(|v| format!("{v:.2}ms")).unwrap_or_else(|| "-".into()),
                evt.artifacts.len()
            );
            draw_text(hdc, &hdr, 12, table_bottom + 6, w - 12, table_bottom + 26, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            let mut body = evt.message.clone();
            if let Some(ref ex) = evt.exception {
                body.push_str("\r\nException: ");
                body.push_str(ex);
            }
            if !evt.properties.is_empty() {
                body.push_str("\r\nProperties: ");
                for (i, (k, v)) in evt.properties.iter().take(10).enumerate() {
                    if i > 0 { body.push_str("  |  "); }
                    body.push_str(&format!("{k}={}", v.to_json_string()));
                }
            }
            draw_text(hdc, &body, 12, table_bottom + 30, w - 12, bottom - 6, rgb(226, 232, 240), ctx.font_mono, DT_LEFT | DT_WORDBREAK);
        } else {
            draw_text(hdc, "No events yet. Click 'Emit Demo' or stream logs to TCP/UDP/HTTP.", 12, table_bottom + 14, w - 12, bottom - 6, rgb(100, 116, 139), ctx.font_mono, DT_LEFT | DT_SINGLELINE);
        }
    }

    unsafe fn paint_waterfall_tab(ctx: &AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        let wf = &ctx.snapshot.waterfall;
        let run_id = wf.get_ci("runId").and_then(|v| v.as_str()).unwrap_or("*");
        let total_ms = wf.get_ci("totalDurationMs").and_then(|v| v.as_f64()).unwrap_or(1.0).max(1.0);
        let summary = format!("WATERFALL  Run: {run_id}  |  Total: {total_ms:.1} ms");
        draw_text(hdc, &summary, 14, top + 8, w - 14, top + 30, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let mut y = top + 38;
        if let Some(bars) = wf.get_ci("bars").and_then(|v| v.as_array()) {
            let track_x = 240;
            let track_w = (w - track_x - 24).max(100);
            for bar in bars.iter().take(24) {
                if y + 24 > bottom { break; }
                let stage = bar.get_ci("stage").and_then(|v| v.as_str()).unwrap_or("-");
                let off = bar.get_ci("startOffsetMs").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let dur = bar.get_ci("durationMs").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let errs = bar.get_ci("errorCount").and_then(|v| v.as_i64()).unwrap_or(0);
                let lbl = format!("{stage} ({dur:.1}ms)");
                draw_text(hdc, &lbl, 14, y, 232, y + 20, rgb(226, 232, 240), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                fill_rect(hdc, track_x, y + 3, track_x + track_w, y + 17, rgb(15, 23, 42));
                let bx = track_x + ((off / total_ms) * track_w as f64) as i32;
                let bw = (((dur / total_ms) * track_w as f64).max(6.0)) as i32;
                let col = if errs > 0 { rgb(248, 113, 113) } else { rgb(56, 189, 248) };
                fill_rect(hdc, bx, y + 3, (bx + bw).min(track_x + track_w), y + 17, col);
                y += 26;
            }
        }
    }

    unsafe fn paint_timeline_tab(ctx: &AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        draw_text(hdc, "TIMELINE — Latency (ElapsedMs) across filtered events", 14, top + 8, w - 14, top + 30, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let pts: Vec<(i64, f64, LogSeverity)> = ctx
            .snapshot
            .filtered_events
            .iter()
            .filter_map(|e| e.elapsed_ms.map(|ms| (e.timestamp_epoch_ms, ms, e.level)))
            .collect();
        if pts.is_empty() {
            draw_text(hdc, "No ElapsedMs samples in current view.", 14, top + 40, w - 14, top + 64, rgb(100, 116, 139), ctx.font_mono, DT_LEFT | DT_SINGLELINE);
            return;
        }
        let max_v = pts.iter().map(|p| p.1).fold(1.0_f64, f64::max);
        let pl = 24;
        let pr = w - 24;
        let pt = top + 40;
        let pb = bottom - 28;
        fill_rect(hdc, pl, pt, pr, pb, rgb(9, 14, 26));
        let pen = CreatePen(PS_SOLID, 2, rgb(56, 189, 248));
        let old_pen = SelectObject(hdc, pen);
        for (i, &(_, val, lvl)) in pts.iter().enumerate() {
            let fx = if pts.len() <= 1 { 0.5 } else { i as f64 / (pts.len() - 1) as f64 };
            let fy = val / max_v;
            let x = pl + 8 + (fx * (pr - pl - 16) as f64) as i32;
            let y = pb - 8 - (fy * (pb - pt - 16) as f64) as i32;
            if i == 0 {
                MoveToEx(hdc, x, y, null_mut());
            } else {
                LineTo(hdc, x, y);
            }
            let dot_col = if matches!(lvl, LogSeverity::Error | LogSeverity::Fatal) { rgb(248, 113, 113) } else { rgb(125, 211, 252) };
            fill_rect(hdc, x - 3, y - 3, x + 3, y + 3, dot_col);
        }
        SelectObject(hdc, old_pen);
        DeleteObject(pen);
    }

    unsafe fn paint_patterns_tab(ctx: &AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        draw_text(hdc, "DRAIN3-LITE MINED LOG PATTERNS", 14, top + 8, w - 14, top + 30, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let mut y = top + 36;
        if let Some(arr) = ctx.snapshot.patterns.as_array() {
            for p in arr.iter().take(28) {
                if y + 22 > bottom { break; }
                let id = p.get_ci("patternId").and_then(|v| v.as_str()).unwrap_or("-");
                let cnt = p.get_ci("count").and_then(|v| v.as_i64()).unwrap_or(0);
                let pct = p.get_ci("percentage").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let errs = p.get_ci("errorCount").and_then(|v| v.as_i64()).unwrap_or(0);
                let is_new = p.get_ci("isNew").and_then(|v| v.as_bool()).unwrap_or(false);
                let tpl = p.get_ci("template").and_then(|v| v.as_str()).unwrap_or("");
                let line = format!("{id:<6}  {cnt:>5} ({pct:>4.1}%)  err:{errs:<4} {}  {tpl}", if is_new { "[NEW]" } else { "     " });
                draw_text(hdc, &line, 14, y, w - 14, y + 20, if errs > 0 { rgb(252, 165, 165) } else { rgb(226, 232, 240) }, ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                y += 22;
            }
        }
    }

    unsafe fn paint_bubbleup_tab(ctx: &AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        let bu = &ctx.snapshot.bubbleup;
        let sel = bu.get_ci("selectionCount").and_then(|v| v.as_i64()).unwrap_or(0);
        let base = bu.get_ci("baselineCount").and_then(|v| v.as_i64()).unwrap_or(0);
        let hdr = format!("BUBBLEUP ANOMALY DIFF  Selection: {sel} vs Baseline: {base} (edit Anomaly query above)");
        draw_text(hdc, &hdr, 14, top + 8, w - 14, top + 30, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let mut y = top + 38;
        if let Some(dims) = bu.get_ci("dimensions").and_then(|v| v.as_array()) {
            for dim in dims.iter().take(12) {
                let field = dim.get_ci("field").and_then(|v| v.as_str()).unwrap_or("-");
                let div = dim.get_ci("divergenceScore").and_then(|v| v.as_f64()).unwrap_or(0.0);
                if let Some(deltas) = dim.get_ci("topDeltas").and_then(|v| v.as_array()) {
                    for d in deltas.iter().take(2) {
                        if y + 22 > bottom { break; }
                        let val = d.get_ci("value").and_then(|v| v.as_str()).unwrap_or("-");
                        let sp = d.get_ci("selectionPct").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let bp = d.get_ci("baselinePct").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let dp = d.get_ci("deltaPct").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let line = format!("{field:<16} {val:<28} sel:{sp:>5.1}%  base:{bp:>5.1}%  delta:{dp:>+6.1}%  div:{div:.3}");
                        draw_text(hdc, &line, 14, y, w - 14, y + 20, if dp > 0.0 { rgb(252, 165, 165) } else { rgb(110, 231, 183) }, ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                        y += 22;
                    }
                }
            }
        }
    }

    unsafe fn paint_analytics_tab(ctx: &AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        let an = &ctx.snapshot.analytics;
        let matched = an.get_ci("matchedEvents").and_then(|v| v.as_i64()).unwrap_or(0);
        let hint = an.get_ci("chartHint").and_then(|v| v.as_str()).unwrap_or("table");
        let hdr = format!("PIPE ANALYTICS  Matched: {matched} events  |  Chart: {hint} (edit Pipe query above)");
        draw_text(hdc, &hdr, 14, top + 8, w - 14, top + 30, rgb(125, 211, 252), ctx.font_bold, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let mut y = top + 38;
        if let Some(rows) = an.get_ci("rows").and_then(|v| v.as_array()) {
            for row in rows.iter().take(28) {
                if y + 22 > bottom { break; }
                let s = row.to_json_string();
                draw_text(hdc, &s, 14, y, w - 14, y + 20, rgb(226, 232, 240), ctx.font_mono, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                y += 22;
            }
        }
    }

    unsafe fn paint_alerts_tab(ctx: &mut AppContext, hdc: HDC, w: i32, top: i32, bottom: i32) {
        let rules = ctx.alerts.get_rules();
        let history = ctx.alerts.get_history(15);
        let ctrl = ctx.level_control.snapshot_json(None);
        let ctrl_ver = ctrl.get_ci("version").and_then(|v| v.as_i64()).unwrap_or(1);
        let ctrl_def = ctrl
            .get_ci("defaultFilterSpec")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        draw_text(
            hdc,
            &format!("ALERTS ({} rules, {} triggers)  &  REMOTE LEVEL CONTROL (v{ctrl_ver})", rules.len(), history.len()),
            14,
            top + 8,
            w - 420,
            top + 30,
            rgb(125, 211, 252),
            ctx.font_bold,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        // Interactive Alert & Remote Filter Action Buttons (use top Query box as input)
        let action_btns = [
            ("+ Add Alert", 104, ButtonAction::AddAlertRule, rgb(110, 231, 183)),
            ("Del Last Rule", 108, ButtonAction::DeleteLastAlertRule, rgb(252, 165, 165)),
            ("Apply Filter Spec", 132, ButtonAction::ApplyRemoteFilter, rgb(125, 211, 252)),
        ];
        let mut bx = w - 14;
        for (lbl, bw, act, fg) in action_btns.iter().rev() {
            bx -= *bw + 6;
            let rc = RECT { left: bx, top: top + 6, right: bx + *bw, bottom: top + 30 };
            fill_rect_cached(&mut ctx.brush_cache, hdc, rc.left, rc.top, rc.right, rc.bottom, rgb(23, 32, 51));
            draw_text(hdc, lbl, rc.left + 8, rc.top, rc.right - 4, rc.bottom, *fg, ctx.font_ui, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            ctx.buttons.push(HitButton { rect: rc, action: *act });
        }
        let mut y = top + 38;
        draw_text(
            hdc,
            &format!("Default LOGFORGE_FILTER: {ctrl_def}"),
            14,
            y,
            w - 14,
            y + 20,
            rgb(110, 231, 183),
            ctx.font_mono,
            DT_LEFT | DT_SINGLELINE,
        );
        y += 26;
        for r in rules.iter().take(10) {
            if y + 22 > bottom { break; }
            let line = format!("[RULE] {}  query=\"{}\"  thr={}  win={}s", r.name, r.query, r.threshold_count, r.window_seconds);
            draw_text(hdc, &line, 14, y, w - 14, y + 20, rgb(226, 232, 240), ctx.font_mono, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += 22;
        }
        y += 10;
        for h in history.iter().take(10) {
            if y + 22 > bottom { break; }
            let line = format!("[ALERT] {}  count={}  seq=#{}  {}", h.rule_name, h.match_count, h.sample_seq, h.message);
            draw_text(hdc, &line, 14, y, w - 14, y + 20, rgb(252, 165, 165), ctx.font_mono, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += 22;
        }
    }
}

// ============================================================================
// MACOS NATIVE COCOA (NSWindow + WKWebView) DESKTOP GUI (0 EXTERNAL CRATES)
// ============================================================================
#[cfg(target_os = "macos")]
mod macos_gui {
    use super::GuiOptions;
    use std::ffi::{c_char, c_void, CString};

    type Id = *mut c_void;
    type Sel = *mut c_void;
    type Class = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSRect {
        origin: NSPoint,
        size: NSSize,
    }

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> Class;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
    }

    #[link(name = "Cocoa", kind = "framework")]
    extern "C" {}

    #[link(name = "WebKit", kind = "framework")]
    extern "C" {}

    unsafe fn cls(name: &str) -> Class {
        let c = CString::new(name).unwrap();
        objc_getClass(c.as_ptr())
    }

    unsafe fn sel(name: &str) -> Sel {
        let c = CString::new(name).unwrap();
        sel_registerName(c.as_ptr())
    }

    unsafe fn msg0(obj: Id, s: Sel) -> Id {
        let f: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const ());
        f(obj, s)
    }

    unsafe fn msg1_id(obj: Id, s: Sel, a1: Id) -> Id {
        let f: extern "C" fn(Id, Sel, Id) -> Id = std::mem::transmute(objc_msgSend as *const ());
        f(obj, s, a1)
    }

    unsafe fn msg1_cstr(obj: Id, s: Sel, a1: *const c_char) -> Id {
        let f: extern "C" fn(Id, Sel, *const c_char) -> Id = std::mem::transmute(objc_msgSend as *const ());
        f(obj, s, a1)
    }

    unsafe fn msg1_i64(obj: Id, s: Sel, a1: i64) -> i64 {
        let f: extern "C" fn(Id, Sel, i64) -> i64 = std::mem::transmute(objc_msgSend as *const ());
        f(obj, s, a1)
    }

    unsafe fn msg1_bool(obj: Id, s: Sel, a1: i8) {
        let f: extern "C" fn(Id, Sel, i8) = std::mem::transmute(objc_msgSend as *const ());
        f(obj, s, a1);
    }

    unsafe fn nsstring(s: &str) -> Id {
        let c = CString::new(s).unwrap();
        msg1_cstr(cls("NSString"), sel("stringWithUTF8String:"), c.as_ptr())
    }

    pub fn run_macos_gui(options: GuiOptions) -> Result<(), String> {
        let url_str = options
            .web_url
            .ok_or_else(|| "macOS native GUI requires an active local Web SPA URL".to_string())?;
        unsafe {
            let pool = msg0(msg0(cls("NSAutoreleasePool"), sel("alloc")), sel("init"));
            let app = msg0(cls("NSApplication"), sel("sharedApplication"));
            msg1_i64(app, sel("setActivationPolicy:"), 0); // NSApplicationActivationPolicyRegular

            let rect = NSRect {
                origin: NSPoint { x: 120.0, y: 120.0 },
                size: NSSize { width: 1380.0, height: 860.0 },
            };
            let style: u64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3); // Titled|Closable|Miniaturizable|Resizable
            let win_alloc = msg0(cls("NSWindow"), sel("alloc"));
            let init_win: extern "C" fn(Id, Sel, NSRect, u64, u64, i8) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let window = init_win(win_alloc, sel("initWithContentRect:styleMask:backing:defer:"), rect, style, 2, 0);
            msg1_id(window, sel("setTitle:"), nsstring(&options.title));

            // Create WKWebView filling the content rect
            let wv_alloc = msg0(cls("WKWebView"), sel("alloc"));
            let init_wv: extern "C" fn(Id, Sel, NSRect) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let webview = init_wv(wv_alloc, sel("initWithFrame:"), rect);

            let ns_url = msg1_id(cls("NSURL"), sel("URLWithString:"), nsstring(&url_str));
            let ns_req = msg1_id(cls("NSURLRequest"), sel("requestWithURL:"), ns_url);
            msg1_id(webview, sel("loadRequest:"), ns_req);

            msg1_id(window, sel("setContentView:"), webview);
            msg0(window, sel("center"));
            msg1_id(window, sel("makeKeyAndOrderFront:"), std::ptr::null_mut());
            msg1_bool(app, sel("activateIgnoringOtherApps:"), 1);
            msg0(app, sel("run"));
            msg0(pool, sel("drain"));
        }
        Ok(())
    }
}

// ============================================================================
// LINUX DESKTOP GUI LAUNCHER (CHROMELESS APP WINDOW FALLBACK, 0 CRATES)
// ============================================================================
#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
mod linux_gui {
    use super::GuiOptions;
    use std::process::Command;

    pub fn run_linux_gui(options: GuiOptions) -> Result<(), String> {
        let url = options
            .web_url
            .ok_or_else(|| "Linux GUI requires an active local Web SPA URL".to_string())?;
        let app_arg = format!("--app={url}");
        let mut launched = false;
        for browser in ["chromium", "chromium-browser", "google-chrome", "brave-browser"] {
            if Command::new(browser).arg(&app_arg).spawn().is_ok() {
                launched = true;
                break;
            }
        }
        if !launched {
            let _ = Command::new("xdg-open").arg(&url).spawn();
        }
        println!("LogForge Rust Desktop GUI running at {url} (Press Ctrl+C to stop)");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}
