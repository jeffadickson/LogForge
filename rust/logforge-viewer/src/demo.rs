//! Pure-Rust valid PNG & Playwright trace .zip generator + multi-machine LiveBarn demo burst.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::json::JsonValue;
use crate::model::{epoch_ms_to_iso, now_utc_iso_and_ms, LogArtifact, LogEvent, LogSeverity};
use crate::store::LogEventStore;

pub fn emit_demo_burst(store: &LogEventStore, artifact_dir: Option<&Path>) -> Vec<LogEvent> {
    let dir = artifact_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("LogForgeRustDemo"));
    let _ = fs::create_dir_all(&dir);

    let (_, now_ms) = now_utc_iso_and_ms();
    let png1 = dir.join(format!("rust-clip-42-{now_ms}.png"));
    let png2 = dir.join(format!("rust-clip-43-{now_ms}.png"));
    let trace1 = dir.join(format!("rust-trace-42-{now_ms}.zip"));

    let _ = create_valid_png(&png1, 320, 180, 56, 189, 248);
    let _ = create_valid_png(&png2, 320, 180, 248, 113, 113);
    let _ = create_valid_playwright_trace_zip(&trace1, "run-livebarn-rs-001", 42);

    let mk = |offset_ms: i64,
              level: LogSeverity,
              logger: &str,
              msg: &str,
              run_id: &str,
              machine: &str,
              app: &str,
              stage: &str,
              elapsed: Option<f64>,
              ex: Option<&str>,
              props: Vec<(&str, JsonValue)>,
              arts: Vec<LogArtifact>| {
        let ts_ms = now_ms + offset_ms;
        let mut pmap = BTreeMap::new();
        for (k, v) in props {
            pmap.insert(k.to_string(), v);
        }
        LogEvent {
            sequence_id: 0,
            timestamp_utc: epoch_ms_to_iso(ts_ms),
            timestamp_epoch_ms: ts_ms,
            level,
            logger: logger.to_string(),
            message: msg.to_string(),
            exception: ex.map(|s| s.to_string()),
            run_id: Some(run_id.to_string()),
            machine: machine.to_string(),
            application: Some(app.to_string()),
            process_id: Some(std::process::id() as i64),
            thread_id: Some("1".to_string()),
            stage: Some(stage.to_string()),
            elapsed_ms: elapsed,
            properties: pmap,
            artifacts: arts,
        }
    };

    let events = vec![
        mk(
            -6000,
            LogSeverity::Info,
            "LiveBarn.Orchestrator",
            "Initialized Playwright browser context for rink capture",
            "run-livebarn-rs-001",
            "WIN-RUST-01",
            "LiveBarn.RustWorker",
            "BrowserInit",
            Some(142.3),
            None,
            vec![
                ("ClipNumber", JsonValue::Int(42)),
                ("PageId", JsonValue::Str("page-rink-a".into())),
                ("RequestId", JsonValue::Str("req-1001".into())),
                ("Language", JsonValue::Str("rust".into())),
            ],
            Vec::new(),
        ),
        mk(
            -4500,
            LogSeverity::Debug,
            "LiveBarn.Navigation",
            "Navigated to stream playback page",
            "run-livebarn-rs-001",
            "WIN-RUST-01",
            "LiveBarn.RustWorker",
            "Navigate",
            Some(321.8),
            None,
            vec![
                ("ClipNumber", JsonValue::Int(42)),
                ("PageId", JsonValue::Str("page-rink-a".into())),
                ("RequestId", JsonValue::Str("req-1002".into())),
            ],
            Vec::new(),
        ),
        mk(
            -3000,
            LogSeverity::Info,
            "LiveBarn.Capture",
            "Captured clip 42 screenshot and Playwright trace",
            "run-livebarn-rs-001",
            "WIN-RUST-01",
            "LiveBarn.RustWorker",
            "CaptureClip",
            Some(214.6),
            None,
            vec![
                ("ClipNumber", JsonValue::Int(42)),
                ("PageId", JsonValue::Str("page-rink-a".into())),
                ("RequestId", JsonValue::Str("req-1003".into())),
                ("Resolution", JsonValue::Str("1920x1080".into())),
                ("SupplyVoltage", quantity_json("si.voltage", 3.31, "V", 0.01)),
                ("RailCurrent", quantity_json("si.current", 0.42, "A", 0.005)),
            ],
            vec![
                LogArtifact {
                    kind: LogArtifact::KIND_SCREENSHOT.into(),
                    path: png1.display().to_string(),
                    label: Some("Clip 42 Frame".into()),
                    mime_type: Some("image/png".into()),
                },
                LogArtifact {
                    kind: LogArtifact::KIND_PLAYWRIGHT_TRACE.into(),
                    path: trace1.display().to_string(),
                    label: Some("Clip 42 Playwright Trace".into()),
                    mime_type: Some("application/zip".into()),
                },
            ],
        ),
        mk(
            -2000,
            LogSeverity::Warn,
            "LiveBarn.Transcoder",
            "HLS segment download exceeded 500ms budget",
            "run-livebarn-rs-002",
            "WIN-CAPTURE-02",
            "LiveBarn.Transcoder",
            "DownloadSegment",
            Some(742.9),
            None,
            vec![
                ("ClipNumber", JsonValue::Int(43)),
                ("PageId", JsonValue::Str("page-rink-b".into())),
                ("RequestId", JsonValue::Str("req-2001".into())),
                ("RetryCount", JsonValue::Int(1)),
            ],
            Vec::new(),
        ),
        mk(
            -1000,
            LogSeverity::Error,
            "LiveBarn.Capture",
            "Video element stalled waiting for keyframe on Clip 43",
            "run-livebarn-rs-002",
            "WIN-CAPTURE-02",
            "LiveBarn.Transcoder",
            "WaitForKeyframe",
            Some(1502.3),
            Some("TimeoutError: wait_for_keyframe timed out after 1500ms"),
            vec![
                ("ClipNumber", JsonValue::Int(43)),
                ("PageId", JsonValue::Str("page-rink-b".into())),
                ("RequestId", JsonValue::Str("req-2002".into())),
            ],
            vec![LogArtifact {
                kind: LogArtifact::KIND_SCREENSHOT.into(),
                path: png2.display().to_string(),
                label: Some("Clip 43 Timeout Frame".into()),
                mime_type: Some("image/png".into()),
            }],
        ),
    ];

    store.append_batch(events)
}

fn quantity_json(kind: &str, si_value: f64, display_unit: &str, unc: f64) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("version".into(), JsonValue::Int(1));
    m.insert("kind".into(), JsonValue::Str(kind.into()));
    m.insert("siValue".into(), JsonValue::Float(si_value));
    m.insert("displayUnit".into(), JsonValue::Str(display_unit.into()));
    m.insert("standardUncertainty".into(), JsonValue::Float(unc));
    JsonValue::Object(m)
}

/// Writes a valid 24-bit RGB PNG using uncompressed RFC 1950 zlib blocks + Adler-32 + CRC-32.
pub fn create_valid_png(
    path: &Path,
    width: u32,
    height: u32,
    accent_r: u8,
    accent_g: u8,
    accent_b: u8,
) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let stride = 1 + (width as usize * 3);
    let mut raw = vec![0u8; stride * height as usize];
    for y in 0..height {
        let row_start = y as usize * stride;
        raw[row_start] = 0;
        for x in 0..width {
            let px = row_start + 1 + (x as usize * 3);
            let border = x < 4 || y < 4 || x >= width - 4 || y >= height - 4;
            let banner = (24..52).contains(&y) && (20..260).contains(&x);
            let grid = (x % 32 == 0) || (y % 32 == 0);
            if border || banner {
                raw[px] = accent_r;
                raw[px + 1] = accent_g;
                raw[px + 2] = accent_b;
            } else if grid {
                raw[px] = 38;
                raw[px + 1] = 48;
                raw[px + 2] = 66;
            } else {
                raw[px] = 15;
                raw[px + 1] = 23;
                raw[px + 2] = 42;
            }
        }
    }

    // Wrap raw scanlines in valid zlib stream (CMF=0x78, FLG=0x01 + uncompressed DEFLATE blocks + Adler-32)
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_final = pos + chunk_len == raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        let nlen = !len_u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&nlen.to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    let adler = adler32(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut f = File::create(path)?;
    f.write_all(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])?;

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    write_png_chunk(&mut f, b"IHDR", &ihdr)?;
    write_png_chunk(&mut f, b"IDAT", &zlib)?;
    write_png_chunk(&mut f, b"IEND", &[])?;
    Ok(())
}

fn write_png_chunk(w: &mut impl Write, chunk_type: &[u8; 4], data: &[u8]) -> std::io::Result<()> {
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(chunk_type)?;
    w.write_all(data)?;
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, chunk_type);
    crc = crc32_update(crc, data);
    crc ^= 0xFFFF_FFFFu32;
    w.write_all(&crc.to_be_bytes())
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Writes a valid stored (method 0) ZIP archive containing `trace.trace` for Playwright Trace Viewer.
pub fn create_valid_playwright_trace_zip(
    path: &Path,
    run_id: &str,
    clip_number: i64,
) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let name = b"trace.trace";
    let body = format!(
        "{{\"type\":\"context-options\",\"version\":6,\"browserName\":\"chromium\",\"title\":\"{run_id} clip {clip_number}\"}}\n\
         {{\"type\":\"before\",\"callId\":\"call@1\",\"apiName\":\"page.goto\",\"params\":{{\"url\":\"https://livebarn.example/clip/{clip_number}\"}}}}\n\
         {{\"type\":\"after\",\"callId\":\"call@1\"}}\n"
    );
    let data = body.as_bytes();
    let crc = crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF;

    let mut f = File::create(path)?;
    // Local file header
    f.write_all(&0x0403_4B50u32.to_le_bytes())?;
    f.write_all(&20u16.to_le_bytes())?; // version needed
    f.write_all(&0u16.to_le_bytes())?; // flags
    f.write_all(&0u16.to_le_bytes())?; // method: store
    f.write_all(&0u16.to_le_bytes())?; // time
    f.write_all(&0u16.to_le_bytes())?; // date
    f.write_all(&crc.to_le_bytes())?;
    f.write_all(&(data.len() as u32).to_le_bytes())?;
    f.write_all(&(data.len() as u32).to_le_bytes())?;
    f.write_all(&(name.len() as u16).to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?; // extra len
    f.write_all(name)?;
    f.write_all(data)?;

    let cd_offset = 30 + name.len() + data.len();
    // Central directory header
    f.write_all(&0x0201_4B50u32.to_le_bytes())?;
    f.write_all(&20u16.to_le_bytes())?;
    f.write_all(&20u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&crc.to_le_bytes())?;
    f.write_all(&(data.len() as u32).to_le_bytes())?;
    f.write_all(&(data.len() as u32).to_le_bytes())?;
    f.write_all(&(name.len() as u16).to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?; // local header offset
    f.write_all(name)?;

    let cd_size = 46 + name.len();
    // End of central directory
    f.write_all(&0x0605_4B50u32.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&(cd_size as u32).to_le_bytes())?;
    f.write_all(&(cd_offset as u32).to_le_bytes())?;
    f.write_all(&0u16.to_le_bytes())?;
    Ok(())
}
