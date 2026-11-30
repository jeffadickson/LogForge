//! Zero-dependency parallel fuzz & live soak harness for LogForge Rust engine.
//! Usage: `logforge_fuzz [duration_seconds]` (defaults to 300s).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use logforge::{lf_every_n, lf_first_n, lf_info, serialize_record, Log, LogConfig, LogLevel, LogValue};
use logforge_viewer::json::{parse_json, JsonValue};
use logforge_viewer::model::epoch_ms_to_iso;
use logforge_viewer::otlp_proto::{parse_otlp_protobuf, unwrap_grpc_frame};
use logforge_viewer::protocol::{parse_otlp_json, parse_payload};
use logforge_viewer::query::{matches_filter, LogFilter};
use logforge_viewer::redact::{RedactionConfig, RedactionMode, RedactionPipeline};
use logforge_viewer::regex::Regex;
use logforge_viewer::v3_engines::{
    decode_columnar, detect_change_points, encode_columnar, find_similar_events,
    investigate_incident, SharedMemoryRingTransport,
};
use logforge_viewer::{EmbeddedOptions, LogEvent, LogEventStore, LogForgeEmbedded, LogSeverity};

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
    let v3_ops = Arc::new(AtomicU64::new(0));
    let sdk_ops = Arc::new(AtomicU64::new(0));
    let failures = Arc::new(AtomicU64::new(0));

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

    // Thread 4: v3 engines (.lfcol codec, SHM ring, EWMA/BM25/investigate, RedactionPipeline)
    let t4 = {
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&v3_ops);
        let fails = Arc::clone(&failures);
        let shm_path = wal_dir.join("fuzz_rust_shm.ring");
        thread::spawn(move || {
            let mut rng = Rng(0xABCD_EF01_4444_0004);
            let canary = "CANARY_RUST_V3_SECRET_777";
            let redactors = [
                RedactionPipeline::new(RedactionConfig {
                    enabled: true,
                    mode: RedactionMode::Erase,
                    ..RedactionConfig::default()
                }),
                RedactionPipeline::new(RedactionConfig {
                    enabled: true,
                    mode: RedactionMode::Mask,
                    ..RedactionConfig::default()
                }),
                RedactionPipeline::new(RedactionConfig {
                    enabled: true,
                    mode: RedactionMode::HmacHash,
                    hmac_key: "rs-fuzz-hmac".into(),
                    ..RedactionConfig::default()
                }),
            ];
            let mut shm = SharedMemoryRingTransport::create_or_open(&shm_path, 8192)
                .expect("Failed to open fuzz SHM ring");
            let shm_store = LogEventStore::new(128);
            let mut corrupt = [0u8; 256];

            while !stop.load(Ordering::Relaxed) {
                let mut batch = Vec::with_capacity(4);
                let mut ts = 1_764_500_000_000i64;
                for idx in 0..4u64 {
                    ts += (rng.next_range(400) + 1) as i64;
                    batch.push(LogEvent {
                        sequence_id: idx + 1,
                        timestamp_epoch_ms: ts,
                        timestamp_utc: epoch_ms_to_iso(ts),
                        level: if idx == 3 { LogSeverity::Error } else { LogSeverity::Info },
                        logger: format!("FuzzRs.{}", idx % 2),
                        machine: "FUZZ-RS".into(),
                        stage: Some("StageV3".into()),
                        elapsed_ms: Some(((rng.next_range(900) + 1) as f64) * 1.1),
                        message: format!("ctrl\x01mid\x02num {} hex 0x{:x}", rng.next(), rng.next() & 0xFFFF),
                        ..LogEvent::default()
                    });
                }
                let col = encode_columnar(&batch);
                match decode_columnar(&col.bytes) {
                    Ok(dec) => {
                        if dec.len() != batch.len()
                            || dec[3].message != batch[3].message
                            || dec[3].timestamp_epoch_ms != batch[3].timestamp_epoch_ms
                        {
                            fails.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        fails.fetch_add(1, Ordering::Relaxed);
                    }
                }

                // Corrupt payload & magic must return Err cleanly (never panic)
                let len = rng.next_range(corrupt.len());
                rng.fill_bytes(&mut corrupt[..len]);
                let _ = decode_columnar(&corrupt[..len]);
                if col.bytes.len() > 10 {
                    let mut flipped = col.bytes.clone();
                    let pos = rng.next_range(flipped.len());
                    flipped[pos] ^= 0xFF;
                    let _ = decode_columnar(&flipped);
                }

                // Redaction zero-canary-leak invariant
                let mut re = LogEvent {
                    message: format!("Req Bearer {canary} api_key={canary}"),
                    exception: Some(format!("secret={canary}")),
                    ..LogEvent::default()
                };
                re.properties.insert("password".into(), JsonValue::Str(canary.into()));
                redactors[rng.next_range(redactors.len())].apply(&mut re);
                let line = re.to_ndjson_line();
                if line.contains(canary) {
                    fails.fetch_add(1, Ordering::Relaxed);
                }

                let _ = shm.try_write_utf8("{\"message\":\"rs-shm-fuzz\",\"level\":\"Info\"}");
                let _ = shm.drain_into_store(&shm_store, 16);
                let _ = detect_change_points(&batch, 2.5, 2);
                let _ = find_similar_events(&batch, 4, 3);
                let _ = investigate_incident(&batch);
                ops.fetch_add(1, Ordering::Relaxed);
            }
            let _ = std::fs::remove_file(&shm_path);
        })
    };

    // Thread 5: logforge Rust Static SDK concurrent fuzz
    let t5 = {
        let stop = Arc::clone(&stop);
        let ops = Arc::clone(&sdk_ops);
        let fails = Arc::clone(&failures);
        thread::spawn(move || {
            let sdk_canary = "CANARY_RUST_SDK_XYZ_555";
            Log::clear_sinks();
            Log::clear_patchers();
            Log::configure(LogConfig {
                application: "RustSdkFuzz".into(),
                minimum_level: LogLevel::Warn,
                redact_enabled: true,
                sampling_initial: 4,
                sampling_thereafter: 2,
                ..LogConfig::default()
            });
            Log::enable_backtrace(8, LogLevel::Debug, true);
            let f_sink = Arc::clone(&fails);
            Log::add_sink(move |rec| {
                for sk in ["password", "token", "api_key", "secret"] {
                    if let Some(LogValue::Text(s)) = rec.properties.get(sk) {
                        if s.contains(sdk_canary) {
                            f_sink.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let json = serialize_record(rec);
                if parse_json(&json).is_err() {
                    f_sink.fetch_add(1, Ordering::Relaxed);
                }
            });

            let mut rng = Rng(0x55AA_1234_5555_0005);
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let act = rng.next_range(7);
                let b = Log::bind([
                    ("password", LogValue::Text(sdk_canary.into())),
                    ("BadF", LogValue::Float(f64::NAN)),
                    ("InfF", LogValue::Float(f64::INFINITY)),
                    ("Seq", LogValue::Int(n as i64)),
                ]);
                match act {
                    0 => b.debug("bt-dbg", vec![("Idx", LogValue::Int(n as i64))]),
                    1 => b.error("fuzz-err", Some("boom"), vec![("api_key", LogValue::Text(sdk_canary.into()))]),
                    2 => {
                        lf_every_n!(5, LogLevel::Warn, "rs-ev5");
                        lf_first_n!(3, LogLevel::Warn, "rs-fn3");
                    }
                    3 => {
                        Log::set_filter_spec(Some(if n % 2 == 0 { "auth=off,warn" } else { "warn,Worker=debug" }));
                    }
                    4 => {
                        Log::add_patcher(move |r| {
                            r.properties.insert("token".into(), LogValue::Text(sdk_canary.into()));
                        });
                        if n % 8 == 0 {
                            Log::clear_patchers();
                        }
                    }
                    _ => lf_info!("info-msg", "Val" => f64::NAN),
                }
                ops.fetch_add(1, Ordering::Relaxed);
            }
            Log::clear_patchers();
            Log::clear_sinks();
            Log::disable_backtrace();
            Log::shutdown();
        })
    };

    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);

    t1.join().expect("Parser fuzz thread panicked!");
    t2.join().expect("Regex/Query fuzz thread panicked!");
    t3.join().expect("TCP/HTTP/WAL soak thread panicked!");
    t4.join().expect("v3 engine fuzz thread panicked!");
    t5.join().expect("Rust SDK fuzz thread panicked!");

    let elapsed = start.elapsed().as_secs_f64();
    let stored = forge.store().count();
    let dropped_ov = forge.store().dropped_oversized();
    let wal_bytes = forge.store().wal_bytes_written();
    let fail_cnt = failures.load(Ordering::Relaxed);
    drop(forge);
    let _ = std::fs::remove_dir_all(&wal_dir);

    println!(
        "[Fuzz-Rust] Completed {:.2}s | ParserOps={} | RegexQueryOps={} | SoakOps={} | V3Ops={} | SdkOps={} | Stored={} | DroppedOversized={} | WalBytes={} | Failures={} | Panics=0",
        elapsed,
        parser_ops.load(Ordering::Relaxed),
        regex_query_ops.load(Ordering::Relaxed),
        soak_ops.load(Ordering::Relaxed),
        v3_ops.load(Ordering::Relaxed),
        sdk_ops.load(Ordering::Relaxed),
        stored,
        dropped_ov,
        wal_bytes,
        fail_cnt
    );
    if fail_cnt > 0 {
        std::process::exit(1);
    }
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
