//! Zero-dependency parallel fuzz & live soak harness for LogForge Rust engine.
//! Usage: `logforge_fuzz [duration_seconds]` (defaults to 300s).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use logforge_viewer::json::{parse_json, JsonValue};
use logforge_viewer::otlp_proto::{parse_otlp_protobuf, unwrap_grpc_frame};
use logforge_viewer::protocol::{parse_otlp_json, parse_payload};
use logforge_viewer::query::{matches_filter, LogFilter};
use logforge_viewer::regex::Regex;
use logforge_viewer::{EmbeddedOptions, LogEvent, LogForgeEmbedded, LogSeverity};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn next_range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next() as usize) % max
        }
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next() & 0xFF) as u8;
        }
    }
}

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(300)
        .clamp(1, 3600);

    println!("[Fuzz-Rust] Starting {secs}s parallel fuzz & soak harness...");

    let wal_dir = std::env::temp_dir().join(format!(
        "logforge_rs_fuzz_wal_{}",
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));

    let forge = Arc::new(
        LogForgeEmbedded::start(EmbeddedOptions {
            store_capacity: 20_000,
            web_port: Some(0),
            tcp_port: Some(0),
            udp_port: None,
            data_dir: Some(wal_dir.clone()),
            wal_max_segment_bytes: 64 * 1024,
            wal_max_segments: 4,
            max_tcp_line_bytes: 4096,
            max_tcp_connections: 32,
            attach_static_logger: false,
            ..EmbeddedOptions::default()
        })
        .expect("Failed to start embedded Rust collector for soak"),
    );

    let stop = Arc::new(AtomicBool::new(false));
    let parser_ops = Arc::new(AtomicU64::new(0));
    let regex_query_ops = Arc::new(AtomicU64::new(0));
    let soak_ops = Arc::new(AtomicU64::new(0));

    let start = Instant::now();

    // Thread 1: JSON + Chainsaw XML + OTLP JSON + OTLP Protobuf parser fuzzing
    let t1 = {
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&parser_ops);
        thread::spawn(move || {
            let mut rng = Rng(0xDEAD_BEEF_1111_0001);
            let mut buf = [0u8; 512];
            while !stop.load(Ordering::Relaxed) {
                let len = rng.next_range(buf.len());
                rng.fill_bytes(&mut buf[..len]);
                let raw_str = String::from_utf8_lossy(&buf[..len]);
                let mutated = match rng.next_range(5) {
                    0 => format!("{{\"message\":\"fuzz-{}\",\"level\":\"Warn\",\"x\":{raw_str}}}", rng.next()),
                    1 => format!("<log4j:event logger=\"Fuzz\" level=\"ERROR\"><log4j:message><![CDATA[{raw_str}]]></log4j:message></log4j:event>"),
                    2 => format!("{{\"resourceLogs\":[{{\"scopeLogs\":[{{\"logRecords\":[{{\"body\":{{\"stringValue\":\"{}\"}}}}]}}]}}]}}", len),
                    _ => raw_str.into_owned(),
                };

                let _ = parse_json(&mutated);
                let _ = parse_payload(&mutated);
                let _ = parse_otlp_json(&mutated);
                let _ = unwrap_grpc_frame(&buf[..len]);
                let _ = parse_otlp_protobuf(&buf[..len]);
                ops.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    // Thread 2: Thompson NFA Regex + SharpUnits Query Evaluator fuzzing
    let t2 = {
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&regex_query_ops);
        thread::spawn(move || {
            let mut rng = Rng(0xCAFE_BABE_2222_0002);
            let sample = build_sample_events();
            let regex_pats = [
                r"[a-z0-9_-]{1,8}",
                r"(timeout|stall)+",
                r"\bclip\s+\d+",
                r"(a+)+b",
                r"[^0-9]+",
                r"(?i)voltage",
                r"(((((nested)))))",
                r"[unclosed",
                r"x{999}",
            ];
            let q_tokens = [
                "SupplyVoltage>3000mV",
                "ElapsedMs>=50ms",
                "OR",
                "has:quantity",
                "kind:si.voltage",
                "regex:/timeout.*clip/i",
                "-Logger~Noise",
                "\"unbalanced",
                "level>=warn",
            ];
            let mut raw = [0u8; 64];
            while !stop.load(Ordering::Relaxed) {
                let p = if rng.next_range(2) == 0 {
                    regex_pats[rng.next_range(regex_pats.len())].to_string()
                } else {
                    let n = rng.next_range(raw.len());
                    rng.fill_bytes(&mut raw[..n]);
                    String::from_utf8_lossy(&raw[..n]).into_owned()
                };
                if let Ok(rx) = Regex::compile(&p, true) {
                    let _ = rx.is_match("aaaaaaaaaaaaaaaaaaaaaaaaa! clip 42 timeout SupplyVoltage");
                }

                let mut q = String::new();
                for i in 0..rng.next_range(5) + 1 {
                    if i > 0 {
                        q.push(' ');
                    }
                    q.push_str(q_tokens[rng.next_range(q_tokens.len())]);
                }
                let f = LogFilter {
                    search_query: Some(q),
                    ..LogFilter::default()
                };
                for evt in &sample {
                    let _ = matches_filter(evt, &f);
                }
                ops.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    // Thread 3: Live TCP bounded + HTTP/1.1 Keep-Alive + Chunked + WAL + /metrics soak
    let t3 = {
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&soak_ops);
        let forge = Arc::clone(&forge);
        thread::spawn(move || {
            let tcp_port = forge.tcp_port().unwrap();
            let web_port = forge.web_port().unwrap();
            let mut tcp = TcpStream::connect(format!("127.0.0.1:{tcp_port}")).unwrap();
            let mut tick = 0u64;

            while !stop.load(Ordering::Relaxed) {
                tick += 1;
                let line = match tick % 12 {
                    0 => format!("{}\n", "Z".repeat(5200)), // deliberately oversized (> 4096)
                    1 => "{broken json\n".to_string(),
                    _ => format!("{{\"message\":\"rs-soak-{tick}\",\"level\":\"Info\"}}\n"),
                };
                let _ = tcp.write_all(line.as_bytes());

                if tick % 25 == 0 {
                    if let Ok(mut http) = TcpStream::connect(format!("127.0.0.1:{web_port}")) {
                        let _ = http.set_read_timeout(Some(Duration::from_secs(2)));
                        let payload = "{\"message\":\"chunked-soak\",\"level\":\"Warn\"}\n";
                        let req = format!(
                            "POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:X}\r\n{payload}\r\n0\r\n\r\nGET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = http.write_all(req.as_bytes());
                        let mut dump = Vec::new();
                        let _ = http.read_to_end(&mut dump);
                    }
                }
                ops.fetch_add(1, Ordering::Relaxed);
                if tick % 10 == 0 {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        })
    };

    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);

    t1.join().expect("Parser fuzz thread panicked!");
    t2.join().expect("Regex/Query fuzz thread panicked!");
    t3.join().expect("TCP/HTTP/WAL soak thread panicked!");

    let elapsed = start.elapsed().as_secs_f64();
    let stored = forge.store().count();
    let dropped_ov = forge.store().dropped_oversized();
    let wal_bytes = forge.store().wal_bytes_written();
    drop(forge);
    let _ = std::fs::remove_dir_all(&wal_dir);

    println!(
        "[Fuzz-Rust] Completed {:.2}s | ParserOps={} | RegexQueryOps={} | SoakOps={} | Stored={} | DroppedOversized={} | WalBytes={} | Panics=0",
        elapsed,
        parser_ops.load(Ordering::Relaxed),
        regex_query_ops.load(Ordering::Relaxed),
        soak_ops.load(Ordering::Relaxed),
        stored,
        dropped_ov,
        wal_bytes
    );
}

fn build_sample_events() -> Vec<LogEvent> {
    (0..16)
        .map(|i| {
            let mut evt = LogEvent {
                sequence_id: i + 1,
                level: LogSeverity::Warn,
                logger: format!("RustWorker.{i}"),
                message: format!("clip {i} timeout check"),
                elapsed_ms: Some((i as f64) * 50.0),
                ..LogEvent::default()
            };
            let mut q = std::collections::BTreeMap::new();
            q.insert("version".into(), JsonValue::Int(1));
            q.insert("kind".into(), JsonValue::Str("si.voltage".into()));
            q.insert("siValue".into(), JsonValue::Float(3.31));
            q.insert("displayUnit".into(), JsonValue::Str("V".into()));
            evt.properties.insert("SupplyVoltage".into(), JsonValue::Object(q));
            evt
        })
        .collect()
}
