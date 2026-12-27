//! Flagship zero-dependency Rust standalone and embeddable LogForge viewer.

pub mod alerts;
pub mod analyze;
pub mod artifacts;
pub mod bundle;
pub mod demo;
pub mod embedded;
pub mod gui;
pub mod gzip;
pub mod ingest;
pub mod json;
pub mod mcp;
pub mod model;
pub mod otlp_proto;
pub mod protocol;
pub mod query;
pub mod redact;
pub mod regex;
pub mod store;
pub mod transports;
pub mod tui;
pub mod v3_engines;
pub mod wal;
pub mod web;

pub use embedded::{EmbeddedOptions, LogForgeEmbedded};
pub use gui::{run_gui, GuiOptions, GuiSnapshot, GuiState, GuiTab};
pub use model::{LogArtifact, LogEvent, LogSeverity};
pub use query::{GroupByMode, LogFilter, SavedFilter, SavedFilterStore};
pub use store::LogEventStore;
pub use tui::{render_frame, run_tui, TuiOptions, TuiState};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use crate::protocol::{parse_otlp_json, parse_payload};
    use crate::query::{compute_metrics, filter_events, matches_filter};
    use logforge::{lf_info, Log, LogConfig};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_temp_file(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}_{nanos}.json"))
    }

    #[test]
    fn store_ring_buffer_pause_and_subscribe() {
        let store = LogEventStore::new(4);
        for i in 1..=7 {
            store.append(LogEvent {
                message: format!("msg-{i}"),
                machine: "M1".into(),
                run_id: Some("run-1".into()),
                ..LogEvent::default()
            });
        }
        assert_eq!(store.count(), 4);
        assert_eq!(store.total_ingested(), 7);
        assert_eq!(store.latest_sequence_id(), 7);
        assert_eq!(store.count_after(5), 2);
        let catchup = store.events_after(5, None);
        assert_eq!(catchup.len(), 2);
        assert_eq!(catchup[0].sequence_id, 6);

        let rx = store.subscribe();
        store.append(LogEvent {
            message: "live-ping".into(),
            ..LogEvent::default()
        });
        let got = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(got.message, "live-ping");
    }

    #[test]
    fn query_or_regex_predicates_and_saved_filters() {
        let mut evt = LogEvent {
            level: LogSeverity::Warn,
            logger: "LiveBarn.Capture".into(),
            message: "Slow frame timeout on rink 2".into(),
            run_id: Some("run-42".into()),
            machine: "WIN-RUST-01".into(),
            stage: Some("CaptureClip".into()),
            elapsed_ms: Some(820.5),
            artifacts: vec![LogArtifact {
                kind: LogArtifact::KIND_SCREENSHOT.into(),
                path: "shot.png".into(),
                label: None,
                mime_type: Some("image/png".into()),
            }],
            ..LogEvent::default()
        };
        evt.properties
            .insert("ClipNumber".into(), json::JsonValue::Int(42));

        assert!(matches_filter(
            &evt,
            &LogFilter {
                search_query: Some("ClipNumber=42 ElapsedMs>500 has:screenshot level>=warn".into()),
                ..LogFilter::default()
            }
        ));
        assert!(matches_filter(
            &evt,
            &LogFilter {
                search_query: Some("ClipNumber=999 OR regex:/timeout.*rink/i".into()),
                ..LogFilter::default()
            }
        ));
        assert!(!matches_filter(
            &evt,
            &LogFilter {
                search_query: Some("-has:screenshot".into()),
                ..LogFilter::default()
            }
        ));

        let tmp = unique_temp_file("logforge_rs_filters");
        let fs1 = SavedFilterStore::new(Some(tmp.clone()));
        assert!(fs1.get_all().len() >= 5);
        fs1.save(SavedFilter {
            name: "CustomClip".into(),
            description: None,
            levels: Some(vec![LogSeverity::Warn]),
            run_id: None,
            machine: None,
            stage: None,
            search_query: Some("ClipNumber=42".into()),
            only_with_artifacts: false,
            min_elapsed_ms: None,
            group_by: GroupByMode::None,
        });
        let fs2 = SavedFilterStore::new(Some(tmp.clone()));
        assert!(fs2.get_all().iter().any(|f| f.name == "CustomClip"));
        assert!(fs2.delete("CustomClip"));
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn chainsaw_xml_and_otlp_parsers() {
        let xml = r#"<log4j:event logger="LiveBarn.Log4Net" timestamp="1764432000000" level="ERROR" thread="9">
            <log4j:message>Clip failed &amp; stalled</log4j:message>
            <log4j:throwable>IOException: Disk full</log4j:throwable>
            <log4j:properties>
                <log4j:data name="RunId" value="run-xml-1" />
                <log4j:data name="ScreenshotPath" value="C:\temp\shot.png" />
            </log4j:properties>
        </log4j:event>"#;
        let parsed = parse_payload(xml);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].level, LogSeverity::Error);
        assert_eq!(parsed[0].run_id.as_deref(), Some("run-xml-1"));
        assert_eq!(parsed[0].message, "Clip failed & stalled");
        assert_eq!(parsed[0].artifacts[0].kind, LogArtifact::KIND_SCREENSHOT);

        let otlp = r#"{
            "resourceLogs": [{
                "resource": { "attributes": [
                    { "key": "service.name", "value": { "stringValue": "OtlpWorker" } },
                    { "key": "host.name", "value": { "stringValue": "OTLP-RS" } }
                ]},
                "scopeLogs": [{
                    "scope": { "name": "ScopeA" },
                    "logRecords": [{
                        "severityText": "WARN",
                        "body": { "stringValue": "OTLP slow" },
                        "attributes": [{ "key": "run.id", "value": { "stringValue": "run-otlp-rs" } }]
                    }]
                }]
            }]
        }"#;
        let otlp_events = parse_otlp_json(otlp).unwrap();
        assert_eq!(otlp_events.len(), 1);
        assert_eq!(otlp_events[0].level, LogSeverity::Warn);
        assert_eq!(otlp_events[0].run_id.as_deref(), Some("run-otlp-rs"));
    }

    #[test]
    fn embedded_web_tcp_udp_sse_metrics_and_tui() {
        let filter_tmp = unique_temp_file("logforge_rs_emb_filters");
        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: Some(0),
            udp_port: Some(0),
            filter_store_path: Some(filter_tmp.clone()),
            attach_static_logger: true,
            emit_demo_data: true,
            ..EmbeddedOptions::default()
        })
        .unwrap();

        // In-process Rust static logger bridge
        Log::configure(LogConfig {
            application: "EmbeddedRustApp".into(),
            machine: "RUST-LOCAL".into(),
            run_id: Some("run-inproc".into()),
            ..LogConfig::default()
        });
        lf_info!("Hello from embedded Rust macro", "ClipNumber" => 55, "Stage" => "CaptureClip");

        // TCP ingestion
        let tcp_port = forge.tcp_port().unwrap();
        {
            let mut tcp = TcpStream::connect(format!("127.0.0.1:{tcp_port}")).unwrap();
            tcp.write_all(b"{\"message\":\"tcp-rust-evt\",\"runId\":\"run-tcp\",\"level\":\"Error\"}\n")
                .unwrap();
            tcp.flush().unwrap();
        }

        // UDP ingestion
        let udp_port = forge.udp_port().unwrap();
        {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.send_to(
                b"{\"message\":\"udp-rust-evt\",\"runId\":\"run-udp\",\"level\":\"Warn\"}\n",
                format!("127.0.0.1:{udp_port}"),
            )
            .unwrap();
        }

        for _ in 0..50 {
            if forge.store().count() >= 8 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(forge.store().count() >= 8);

        // HTTP GET /api/health, /api/metrics, /api/artifacts/file (valid PNG + 404 invalid)
        let web_port = forge.web_port().unwrap();
        let health_body = http_get(web_port, "/api/health");
        let health_json = parse_json(&health_body).unwrap();
        assert_eq!(health_json.get_ci("engine").and_then(|v| v.as_str()), Some("Rust"));

        let metrics_body = http_get(web_port, "/api/metrics");
        let metrics_json = parse_json(&metrics_body).unwrap();
        assert!(metrics_json.get_ci("histogram").and_then(|v| v.as_array()).map(|a| a.len()) == Some(24));

        // Verify valid PNG artifact bytes
        let shot_evt = forge
            .store()
            .snapshot()
            .into_iter()
            .find(|e| e.artifacts.iter().any(|a| a.kind == LogArtifact::KIND_SCREENSHOT))
            .unwrap();
        let (status, png_bytes) = http_get_raw(
            web_port,
            &format!("/api/artifacts/file?seq={}&index=0", shot_evt.sequence_id),
        );
        assert!(status.contains("200 OK"));
        assert!(png_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]));

        let (bad_status, _) = http_get_raw(
            web_port,
            &format!("/api/artifacts/file?seq={}&index=99", shot_evt.sequence_id),
        );
        assert!(bad_status.contains("404"));

        // Verify SSE /api/stream pushes live events
        {
            let mut sse = TcpStream::connect(format!("127.0.0.1:{web_port}")).unwrap();
            sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET /api/stream?afterSeq={} HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\n\r\n",
                forge.store().latest_sequence_id()
            );
            sse.write_all(req.as_bytes()).unwrap();
            let mut reader = BufReader::new(sse);
            let mut line = String::new();
            // Drain initial headers + ": connected"
            for _ in 0..8 {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.starts_with(": connected") {
                    break;
                }
            }
            forge.store().append(LogEvent {
                message: "sse-rust-live".into(),
                ..LogEvent::default()
            });
            let mut found = false;
            for _ in 0..10 {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.contains("sse-rust-live") {
                    found = true;
                    break;
                }
            }
            assert!(found, "SSE did not stream live event");
        }

        // Verify Pretty TUI rendering in paused mode
        let mut tui_state = TuiState {
            is_paused: true,
            paused_at_seq: 3,
            ..TuiState::default()
        };
        let frame = render_frame(
            &forge.store(),
            &forge.filter_store(),
            &mut tui_state,
            130,
            26,
            "LogForge Rust",
            false,
        );
        assert_eq!(frame.lines.len(), 26);
        assert!(frame.lines[0].contains("PAUSED (+"));
        assert_eq!(frame.visible_events.len(), 3);

        let metrics = compute_metrics(&filter_events(&forge.store().snapshot(), &LogFilter::default()));
        assert!(metrics.total_count >= 9);
        let _ = std::fs::remove_file(filter_tmp);
    }

    #[test]
    fn json_edge_cases_and_invalid_input() {
        let v = parse_json(r#"{"u":"\u0041","neg":-42,"exp":1.5e2,"arr":[true,false,null]}"#).unwrap();
        assert_eq!(v.get_ci("u").and_then(|x| x.as_str()), Some("A"));
        assert_eq!(v.get_ci("neg").and_then(|x| x.as_i64()), Some(-42));
        assert!(parse_json("{\"broken\":").is_err());
        assert!(parse_json("{\"a\":1} trailing").is_err());
    }

    #[test]
    fn store_concurrent_stress_and_capacity_one() {
        let s1 = LogEventStore::new(1);
        s1.append(LogEvent { message: "a".into(), ..LogEvent::default() });
        s1.append(LogEvent { message: "b".into(), ..LogEvent::default() });
        assert_eq!(s1.count(), 1);
        assert!(s1.get_by_sequence_id(1).is_none());
        assert_eq!(s1.get_by_sequence_id(2).unwrap().message, "b");

        let store = std::sync::Arc::new(LogEventStore::new(5000));
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let st = std::sync::Arc::clone(&store);
                thread::spawn(move || {
                    for i in 0..250 {
                        st.append(LogEvent {
                            message: format!("t{t}-{i}"),
                            ..LogEvent::default()
                        });
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.count(), 2000);
        let snap = store.snapshot();
        for w in snap.windows(2) {
            assert_eq!(w[1].sequence_id, w[0].sequence_id + 1);
        }
    }

    #[test]
    fn sharpunits_unit_aware_queries() {
        let mut q = std::collections::BTreeMap::new();
        q.insert("version".into(), json::JsonValue::Int(1));
        q.insert("kind".into(), json::JsonValue::Str("si.voltage".into()));
        q.insert("siValue".into(), json::JsonValue::Float(3.31));
        q.insert("displayUnit".into(), json::JsonValue::Str("V".into()));

        let mut evt = LogEvent {
            message: "Power telemetry".into(),
            elapsed_ms: Some(750.0),
            ..LogEvent::default()
        };
        evt.properties.insert("SupplyVoltage".into(), json::JsonValue::Object(q));

        assert!(matches_filter(&evt, &LogFilter { search_query: Some("has:quantity kind:si.voltage".into()), ..LogFilter::default() }));
        assert!(matches_filter(&evt, &LogFilter { search_query: Some("SupplyVoltage>3000mV SupplyVoltage<4V".into()), ..LogFilter::default() }));
        assert!(matches_filter(&evt, &LogFilter { search_query: Some("ElapsedMs>0.5s".into()), ..LogFilter::default() }));
        assert!(!matches_filter(&evt, &LogFilter { search_query: Some("SupplyVoltage>5V".into()), ..LogFilter::default() }));
    }

    #[test]
    fn file_tailer_append_and_truncation() {
        let path = unique_temp_file("logforge_rs_tail").with_extension("ndjson");
        std::fs::write(&path, "{\"message\":\"initial-very-long-line-for-rotation-test\"}\n").unwrap();
        let store = std::sync::Arc::new(LogEventStore::new(100));
        let _tailer = crate::ingest::NdjsonFileTailer::start(std::sync::Arc::clone(&store), path.clone()).unwrap();

        for _ in 0..40 {
            if store.count() >= 1 { break; }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(store.count(), 1);

        // Truncate and write shorter line
        std::fs::write(&path, "{\"message\":\"rotated-short\"}\n").unwrap();
        for _ in 0..40 {
            if store.count() >= 2 { break; }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(store.snapshot().iter().any(|e| e.message == "rotated-short"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn saved_filter_corrupt_recovery_and_http_crud_export() {
        let tmp = unique_temp_file("logforge_rs_corrupt");
        std::fs::write(&tmp, "{broken json").unwrap();
        let fs = SavedFilterStore::new(Some(tmp.clone()));
        assert!(fs.get_all().len() >= 5);

        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: None,
            udp_port: None,
            filter_store_path: Some(tmp.clone()),
            attach_static_logger: false,
            emit_demo_data: false,
            ..EmbeddedOptions::default()
        })
        .unwrap();

        let p = forge.web_port().unwrap();
        let (_, ingest_res) = http_req(p, "POST", "/api/ingest", "{\"message\":\"http-ingested\",\"level\":\"Warn\"}\n");
        assert!(String::from_utf8_lossy(&ingest_res).contains("\"ingested\":1"));

        let (_, save_res) = http_req(p, "POST", "/api/filters", "{\"name\":\"RustApiFilter\",\"searchQuery\":\"http-ingested\"}");
        assert!(String::from_utf8_lossy(&save_res).contains("RustApiFilter"));

        let (_, exp_res) = http_req(p, "GET", "/api/export", "");
        assert!(String::from_utf8_lossy(&exp_res).contains("http-ingested"));

        let (_, del_res) = http_req(p, "DELETE", "/api/filters/RustApiFilter", "");
        assert!(String::from_utf8_lossy(&del_res).contains("\"deleted\":true"));

        let (_, clr_res) = http_req(p, "POST", "/api/clear", "");
        assert!(String::from_utf8_lossy(&clr_res).contains("\"cleared\":true"));
        assert_eq!(forge.store().count(), 0);

        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn tui_saved_filters_modal_and_narrow_wide() {
        let store = LogEventStore::new(100);
        crate::demo::emit_demo_burst(&store, None);
        let tmp = unique_temp_file("logforge_rs_tui_m");
        let fs = SavedFilterStore::new(Some(tmp.clone()));
        let mut st = TuiState {
            input_mode: crate::tui::TuiInputMode::SavedFilters,
            ..TuiState::default()
        };
        let f1 = render_frame(&store, &fs, &mut st, 72, 18, "Rust", false);
        assert_eq!(f1.lines.len(), 18);
        assert!(f1.lines.iter().any(|l| l.contains("SAVED FILTERS")));

        st.input_mode = crate::tui::TuiInputMode::Search;
        st.input_buffer = "SupplyVoltage>3000mV".into();
        let f2 = render_frame(&store, &fs, &mut st, 150, 36, "Rust", true);
        assert_eq!(f2.lines.len(), 36);
        assert!(f2.lines[1].contains("SupplyVoltage>3000mV"));
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn regex_nfa_features_and_redos_resistance() {
        use crate::regex::Regex;

        let rx1 = Regex::compile(r"\bclip-[a-z0-9]{2,4}\b", false).unwrap();
        assert!(rx1.is_match("captured clip-a9f on cam1"));
        assert!(!rx1.is_match("captured clip-TOOLONG on cam1"));
        assert!(!rx1.is_match("myclip-a9f"));

        let rx2 = Regex::compile(r"^ERR:(timeout|stall|drop)[0-9]+$", true).unwrap();
        assert!(rx2.is_match("err:TIMEOUT42"));
        assert!(!rx2.is_match("prefix err:TIMEOUT42"));

        let rx_plus = Regex::compile(r"^a+$", false).unwrap();
        assert!(!rx_plus.is_match(""));
        assert!(rx_plus.is_match("a"));
        assert!(rx_plus.is_match("aaa"));

        // Classic ReDoS trap (a+)+b runs in linear O(N * states) time without backtracking blowup
        let start = std::time::Instant::now();
        let rx_redos = Regex::compile("(a+)+b", false).unwrap();
        let evil = format!("{}!", "a".repeat(2500));
        assert!(!rx_redos.is_match(&evil));
        assert!(start.elapsed() < Duration::from_millis(150));
    }

    #[test]
    fn wal_disk_persistence_rotation_and_corrupt_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "logforge_rs_wal_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let mut opts = crate::wal::WalOptions::new(dir.clone());
        opts.max_segment_bytes = 1024;
        opts.max_segments = 3;
        {
            let store = LogEventStore::with_wal(100, opts.clone()).unwrap();
            for i in 0..40 {
                store.append(LogEvent {
                    message: format!("rust-wal-msg-{i:02}-padding-for-segment-rollover"),
                    ..LogEvent::default()
                });
            }
            if let Some(w) = store.wal() {
                w.flush();
            }
            assert!(store.wal_bytes_written() > 1024);
        }

        let mut segs: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ndjson"))
            .collect();
        segs.sort();
        assert!(!segs.is_empty() && segs.len() <= 4);
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(segs.last().unwrap()).unwrap();
            writeln!(f, "{{corrupt_truncated_json").unwrap();
        }

        {
            let reloaded = LogEventStore::with_wal(100, opts).unwrap();
            assert!(reloaded.count() > 0);
            assert_eq!(reloaded.wal_corrupt_lines_skipped(), 1);
            let next = reloaded.append(LogEvent {
                message: "after-reload".into(),
                ..LogEvent::default()
            });
            assert!(next.sequence_id > 40);
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn otlp_protobuf_decoder_all_types() {
        let proto = build_sample_otlp_protobuf("RustProtoSvc", "rust-pb-msg");
        let events = crate::otlp_proto::parse_otlp_protobuf(&proto).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message, "rust-pb-msg");
        assert_eq!(events[0].application.as_deref(), Some("RustProtoSvc"));
        assert_eq!(events[0].level, LogSeverity::Error);
    }

    #[test]
    fn artifact_policy_scoping_and_extensions() {
        use crate::artifacts::{ArtifactPolicy, ArtifactValidationError};
        let root = std::env::temp_dir().join(format!(
            "lf_rs_root_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let outside = std::env::temp_dir().join(format!(
            "lf_rs_out_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let ok_png = root.join("ok.png");
        let bad_exe = root.join("bad.exe");
        let out_png = outside.join("out.png");
        crate::demo::create_valid_png(&ok_png, 8, 8, 1, 2, 3).unwrap();
        crate::demo::create_valid_png(&out_png, 8, 8, 1, 2, 3).unwrap();
        std::fs::write(&bad_exe, b"MZ").unwrap();

        let mut policy = ArtifactPolicy::default();
        policy.allowed_roots = vec![root.clone()];
        policy.require_allowed_roots = true;

        assert!(policy.validate_local_file(&ok_png.display().to_string()).is_ok());
        assert_eq!(
            policy.validate_local_file(&bad_exe.display().to_string()).unwrap_err().0,
            ArtifactValidationError::ExtensionBlocked
        );
        assert_eq!(
            policy.validate_local_file(&out_png.display().to_string()).unwrap_err().0,
            ArtifactValidationError::OutsideAllowedRoots
        );

        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn tcp_bounded_line_and_connection_limit() {
        let store = std::sync::Arc::new(LogEventStore::new(100));
        let tcp = crate::ingest::TcpNdjsonListener::start_with_options(
            std::sync::Arc::clone(&store),
            "127.0.0.1",
            0,
            crate::ingest::TcpIngestOptions {
                max_line_bytes: 512,
                max_connections: 1,
            },
        )
        .unwrap();

        let mut s1 = TcpStream::connect(format!("127.0.0.1:{}", tcp.bound_port())).unwrap();
        let huge = format!("{}\n{{\"message\":\"after-oversized\",\"level\":\"Info\"}}\n", "X".repeat(2000));
        s1.write_all(huge.as_bytes()).unwrap();
        s1.flush().unwrap();

        for _ in 0..40 {
            if store.count() > 0 && store.dropped_oversized() > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(store.dropped_oversized(), 1);
        assert_eq!(store.snapshot()[0].message, "after-oversized");

        let _s2 = TcpStream::connect(format!("127.0.0.1:{}", tcp.bound_port()));
        for _ in 0..20 {
            if store.dropped_connections() > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(store.dropped_connections() >= 1);
    }

    #[test]
    fn web_keepalive_chunked_auth_cors_metrics_and_remote_guard() {
        // Remote bind guard
        let err = crate::web::WebServer::start_with_options(
            std::sync::Arc::new(LogEventStore::new(10)),
            std::sync::Arc::new(SavedFilterStore::new(None)),
            "0.0.0.0",
            0,
            None,
            None,
            crate::web::WebServerOptions::default(),
        );
        assert!(err.is_err());

        let mut web_opts = crate::web::WebServerOptions::default();
        web_opts.api_token = Some("rust-secret-rc1".into());
        web_opts.cors_allowed_origins = vec!["https://console.logforge.local".into()];

        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: None,
            udp_port: None,
            attach_static_logger: false,
            web_options: web_opts,
            ..EmbeddedOptions::default()
        })
        .unwrap();
        let p = forge.web_port().unwrap();

        // 401 without token
        let (st_unauth, _) = http_get_raw(p, "/api/health");
        assert!(st_unauth.contains("401"));

        // Keep-alive: 2 requests over single TCP socket (chunked POST + /metrics GET)
        let mut s = TcpStream::connect(format!("127.0.0.1:{p}")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let chunk_payload = "{\"message\":\"chunked-rust\",\"level\":\"Warn\"}\n";
        let req1 = format!(
            "POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer rust-secret-rc1\r\nOrigin: https://console.logforge.local\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:X}\r\n{chunk_payload}\r\n0\r\n\r\n",
            chunk_payload.len()
        );
        s.write_all(req1.as_bytes()).unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let (hdr1, body1) = read_one_http_response(&mut reader);
        assert!(hdr1.contains("200 OK"), "hdr1={hdr1}");
        assert!(hdr1.contains("Access-Control-Allow-Origin: https://console.logforge.local"));
        assert!(String::from_utf8_lossy(&body1).contains("\"ingested\":1"));

        let req2 = format!(
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-LogForge-Token: rust-secret-rc1\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req2.as_bytes()).unwrap();
        let (hdr2, body2) = read_one_http_response(&mut reader);
        assert!(hdr2.contains("200 OK"));
        let prom = String::from_utf8_lossy(&body2);
        assert!(prom.contains("logforge_events_ingested_total 1"));
        assert!(prom.contains("logforge_events_by_severity{severity=\"Warn\"} 1"));
    }

    #[test]
    fn tui_ansi_key_decoder() {
        use crate::tui::{parse_ansi_key_bytes, KeyEvt};
        assert_eq!(parse_ansi_key_bytes(b"\x1b[A"), Some(KeyEvt::Up));
        assert_eq!(parse_ansi_key_bytes(b"\x1b[B"), Some(KeyEvt::Down));
        assert_eq!(parse_ansi_key_bytes(b"\x1b[5~"), Some(KeyEvt::PageUp));
        assert_eq!(parse_ansi_key_bytes(b"\x1b[6~"), Some(KeyEvt::PageDown));
        assert_eq!(parse_ansi_key_bytes(b"\x1b"), Some(KeyEvt::Esc));
        assert_eq!(parse_ansi_key_bytes(b"\x7f"), Some(KeyEvt::Backspace));
        assert_eq!(parse_ansi_key_bytes(b" "), Some(KeyEvt::Char(' ')));
        assert_eq!(parse_ansi_key_bytes(b"/"), Some(KeyEvt::Char('/')));
    }

    fn read_one_http_response(reader: &mut BufReader<TcpStream>) -> (String, Vec<u8>) {
        let mut hdr = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Content-Length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            hdr.push_str(&line);
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        (hdr, body)
    }

    fn build_sample_otlp_protobuf(service_name: &str, body_msg: &str) -> Vec<u8> {
        fn write_varint(dst: &mut Vec<u8>, mut v: u64) {
            while v >= 0x80 {
                dst.push(((v & 0x7F) | 0x80) as u8);
                v >>= 7;
            }
            dst.push(v as u8);
        }
        fn tag_len(field: u32, inner: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            write_varint(&mut out, ((field as u64) << 3) | 2);
            write_varint(&mut out, inner.len() as u64);
            out.extend_from_slice(inner);
            out
        }
        fn kv_str(k: &str, v: &str) -> Vec<u8> {
            let any = tag_len(1, v.as_bytes());
            let mut kv = Vec::new();
            kv.extend(tag_len(1, k.as_bytes()));
            kv.extend(tag_len(2, &any));
            kv
        }

        let mut rec = Vec::new();
        write_varint(&mut rec, (2 << 3) | 0);
        write_varint(&mut rec, 17); // ERROR
        rec.extend(tag_len(5, &tag_len(1, body_msg.as_bytes())));
        let scope = tag_len(1, b"RustProtoLogger");
        let mut sl = Vec::new();
        sl.extend(tag_len(1, &scope));
        sl.extend(tag_len(2, &rec));
        let res = tag_len(1, &kv_str("service.name", service_name));
        let mut rl = Vec::new();
        rl.extend(tag_len(1, &res));
        rl.extend(tag_len(2, &sl));
        tag_len(1, &rl)
    }

    fn http_req(port: u16, method: &str, path: &str, body: &str) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (String::from_utf8_lossy(&raw[..sep]).into_owned(), raw[sep + 4..].to_vec())
    }

    fn http_req_auth(port: u16, method: &str, path: &str, body: &str, token: Option<&str>) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        let auth_hdr = match token {
            Some(t) => format!("Authorization: Bearer {t}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (String::from_utf8_lossy(&raw[..sep]).into_owned(), raw[sep + 4..].to_vec())
    }

    fn http_get(port: u16, path: &str) -> String {
        let (_, body) = http_get_raw(port, path);
        String::from_utf8_lossy(&body).into_owned()
    }

    fn http_get_raw(port: u16, path: &str) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes())
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let header = String::from_utf8_lossy(&raw[..sep]).into_owned();
        let body = raw[sep + 4..].to_vec();
        (header, body)
    }

    #[test]
    fn v2_redaction_and_universal_parsers() {
        use crate::redact::{RedactionConfig, RedactionMode, RedactionPipeline};

        let make_evt = || {
            let mut evt = LogEvent {
                level: LogSeverity::Info,
                logger: "Auth".into(),
                message: "Login using ghp_1234567890abcdefghij123456 and jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345".into(),
                ..LogEvent::default()
            };
            evt.properties.insert("password".into(), json::JsonValue::Str("hunter2".into()));
            evt.properties.insert("api_key".into(), json::JsonValue::Str("secret-xyz-9999".into()));
            evt.properties.insert("safe_field".into(), json::JsonValue::Str("ok".into()));
            evt
        };

        // Erase
        let erase = RedactionPipeline::new(RedactionConfig {
            enabled: true,
            mode: RedactionMode::Erase,
            ..RedactionConfig::default()
        });
        let mut e1 = make_evt();
        erase.apply(&mut e1);
        assert_eq!(e1.properties.get("password").and_then(|v| v.as_str()), Some("[REDACTED]"));
        assert_eq!(e1.properties.get("safe_field").and_then(|v| v.as_str()), Some("ok"));
        assert!(!e1.message.contains("ghp_1234567890"));
        assert!(!e1.message.contains("eyJhbGci"));

        // Mask
        let mask = RedactionPipeline::new(RedactionConfig {
            enabled: true,
            mode: RedactionMode::Mask,
            ..RedactionConfig::default()
        });
        let mut e2 = make_evt();
        mask.apply(&mut e2);
        let masked_api = e2.properties.get("api_key").and_then(|v| v.as_str()).unwrap();
        assert!(masked_api.contains("***") && masked_api.ends_with("9999"), "got {masked_api}");

        // HmacHash (deterministic)
        let hmac = RedactionPipeline::new(RedactionConfig {
            enabled: true,
            mode: RedactionMode::HmacHash,
            hmac_key: "test-hmac-key".into(),
            ..RedactionConfig::default()
        });
        let mut e3a = make_evt();
        let mut e3b = make_evt();
        hmac.apply(&mut e3a);
        hmac.apply(&mut e3b);
        let h1 = e3a.properties.get("password").and_then(|v| v.as_str()).unwrap();
        let h2 = e3b.properties.get("password").and_then(|v| v.as_str()).unwrap();
        assert!(h1.starts_with("hmac:"), "got {h1}");
        assert_eq!(h1, h2);

        // Universal formats: Serilog CLEF, logfmt, RFC 5424 Syslog
        let clef = r#"{"@t":"2026-01-01T00:00:00Z","@mt":"Order {Id} failed","@l":"Error","@tr":"abc123","@sp":"def456","Id":42}"#;
        let clef_evts = parse_payload(clef);
        assert_eq!(clef_evts.len(), 1);
        assert_eq!(clef_evts[0].level, LogSeverity::Error);
        assert_eq!(clef_evts[0].message, "Order 42 failed");
        assert_eq!(clef_evts[0].properties.get("TraceId").and_then(|v| v.as_str()), Some("abc123"));
        assert_eq!(clef_evts[0].properties.get("SpanId").and_then(|v| v.as_str()), Some("def456"));
        assert_eq!(clef_evts[0].properties.get("Id").and_then(|v| v.as_i64()), Some(42));

        let logfmt_evts = parse_payload(r#"ts=2026-01-01T00:00:00Z level=warn logger=DiskMon msg="disk slow" latency_ms=150"#);
        assert_eq!(logfmt_evts.len(), 1);
        assert_eq!(logfmt_evts[0].level, LogSeverity::Warn);
        assert_eq!(logfmt_evts[0].message, "disk slow");
        assert_eq!(logfmt_evts[0].logger, "DiskMon");
        assert_eq!(logfmt_evts[0].properties.get("latency_ms").and_then(|v| v.as_i64()), Some(150));

        let syslog_evts = parse_payload("<131>1 2026-01-01T00:00:00Z dbhost pg 123 - - Connection pool exhausted");
        assert_eq!(syslog_evts.len(), 1);
        assert_eq!(syslog_evts[0].level, LogSeverity::Error);
        assert_eq!(syslog_evts[0].machine, "dbhost");
        assert_eq!(syslog_evts[0].logger, "pg");
        assert!(syslog_evts[0].message.contains("Connection pool exhausted"));
    }

    #[test]
    fn v2_indexed_wal_and_tail_sampling() {
        let dir = std::env::temp_dir().join(format!(
            "logforge_rs_wal_v2_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let mut opts = crate::wal::WalOptions::new(dir.clone());
        opts.max_segment_bytes = 900;
        opts.max_segments = 12;
        opts.enable_segment_index = true;
        opts.tail_sampling_enabled = false;
        opts.tail_healthy_sample_rate = 5;

        let wal = crate::wal::DiskWal::open(opts).unwrap();
        let mut batch = Vec::new();
        for i in 0..30u64 {
            let is_err = i == 15;
            batch.push(LogEvent {
                sequence_id: i + 1,
                level: if is_err { LogSeverity::Error } else { LogSeverity::Debug },
                logger: "WalWorker".into(),
                run_id: Some(if is_err { "run-err".into() } else { "run-healthy".into() }),
                message: if is_err {
                    "needle_crash_token occurred here".into()
                } else {
                    format!("healthy debug padding line number {i:03} abcdefghijklmnop")
                },
                ..LogEvent::default()
            });
        }
        wal.append_batch(&batch);

        let idxs = wal.get_segment_indexes();
        assert!(!idxs.is_empty(), "expected segment index sidecars");
        let idx_files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".idx.json"))
            .collect();
        assert!(!idx_files.is_empty(), "expected .idx.json sidecar files");

        let hits = wal.query_indexed(
            Some(&LogFilter {
                search_query: Some("needle_crash_token".into()),
                ..LogFilter::default()
            }),
            50,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].level, LogSeverity::Error);

        let before = wal.replay_all().len();
        let removed = wal.compact_with_tail_sampling();
        let after = wal.replay_all();
        assert!(removed > 0, "expected tail sampling compaction to prune healthy debug events");
        assert!(after.len() < before);
        assert!(
            after.iter().any(|e| e.level == LogSeverity::Error && e.message.contains("needle_crash_token")),
            "Error event must be preserved after compaction"
        );
        drop(wal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_analytics_bubbleup_waterfall_pipe_and_patterns() {
        let mut events = Vec::new();
        let base_ts = 1_700_000_000_000i64;
        // Baseline healthy run-a
        for i in 0..8 {
            let mut e = LogEvent {
                sequence_id: (i + 1) as u64,
                timestamp_epoch_ms: base_ts + i * 100,
                level: LogSeverity::Info,
                machine: "WIN-01".into(),
                logger: "Pipeline".into(),
                run_id: Some("run-a".into()),
                stage: Some(if i < 4 { "Fetch" } else { "Encode" }.into()),
                elapsed_ms: Some(if i == 7 { 50.0 } else { 20.0 }),
                message: format!("User {} processed", 100 + i),
                ..LogEvent::default()
            };
            e.properties.insert("Codec".into(), json::JsonValue::Str("h264".into()));
            events.push(e);
        }
        // Failing regressed run-b
        for i in 0..6 {
            let is_err = i >= 2;
            let mut e = LogEvent {
                sequence_id: (20 + i) as u64,
                timestamp_epoch_ms: base_ts + 5000 + i * 200,
                level: if is_err { LogSeverity::Error } else { LogSeverity::Info },
                machine: "WIN-02".into(),
                logger: "Pipeline".into(),
                run_id: Some("run-b".into()),
                stage: Some("Encode".into()),
                elapsed_ms: Some(if is_err { 250.0 } else { 40.0 }),
                message: format!("User {} failed on gpu", 200 + i),
                ..LogEvent::default()
            };
            e.properties.insert("Codec".into(), json::JsonValue::Str("av1".into()));
            events.push(e);
        }

        // BubbleUp
        let bu = crate::analyze::analyze_bubbleup(&events, None, None, 10);
        assert_eq!(bu.get_ci("selectionCount").and_then(|v| v.as_i64()), Some(4));
        assert!(bu.get_ci("baselineCount").and_then(|v| v.as_i64()).unwrap_or(0) >= 8);
        let dims = bu.get_ci("dimensions").and_then(|v| v.as_array()).unwrap();
        assert!(!dims.is_empty());
        assert!(dims.iter().any(|d| d.get_ci("field").and_then(|v| v.as_str()) == Some("Codec")));

        // Waterfall & RunDiff
        let wf = crate::analyze::build_waterfall(&events, Some("run-a"), None);
        assert_eq!(wf.get_ci("runId").and_then(|v| v.as_str()), Some("run-a"));
        assert!(!wf.get_ci("bars").and_then(|v| v.as_array()).unwrap().is_empty());

        let diff = crate::analyze::diff_runs(&events, "run-a", "run-b");
        let stages = diff.get_ci("stages").and_then(|v| v.as_array()).unwrap();
        assert!(stages.iter().any(|s| s.get_ci("stage").and_then(|v| v.as_str()) == Some("Encode")));

        // Pipe query
        let stats = crate::analyze::execute_pipe_query(
            &events,
            "level>=Info | stats count(), avg(elapsedMs) by logger | sort count desc | limit 5",
            None,
        );
        assert_eq!(stats.get_ci("chartHint").and_then(|v| v.as_str()), Some("bar"));
        let rows = stats.get_ci("rows").and_then(|v| v.as_array()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_ci("count").and_then(|v| v.as_i64()), Some(14));

        let top_res = crate::analyze::execute_pipe_query(&events, "| top 3 machine", None);
        assert_eq!(top_res.get_ci("rows").and_then(|v| v.as_array()).unwrap().len(), 2);

        // Drain3-lite patterns
        let pats = crate::analyze::mine_patterns(&events, 20);
        let pat_arr = pats.as_array().unwrap();
        assert!(!pat_arr.is_empty());
        assert!(pat_arr.iter().any(|p| p.get_ci("template").and_then(|v| v.as_str()).unwrap_or("").contains("<*>")));
        assert!(pat_arr.iter().any(|p| p.get_ci("isNew").and_then(|v| v.as_bool()) == Some(true)));
    }

    #[test]
    fn v2_alerts_annotations_levels_bundle_and_mcp_http() {
        let dir = std::env::temp_dir().join(format!(
            "logforge_rs_v2_http_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let allowed_img = dir.join("shot.png");
        std::fs::write(&allowed_img, b"\x89PNG\r\n\x1a\n").unwrap();

        let outside_file = std::env::temp_dir().join(format!(
            "logforge_outside_{}.png",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::write(&outside_file, b"\x89PNG\r\n\x1a\n").unwrap();

        let mut web_opts = crate::web::WebServerOptions::default();
        web_opts.api_token = Some("v2tok".into());
        web_opts.artifact_policy.allowed_roots = vec![dir.clone()];
        web_opts.artifact_policy.require_allowed_roots = true;

        let mut opts = EmbeddedOptions::default();
        opts.bind_ip = "127.0.0.1".into();
        opts.web_port = Some(0);
        opts.tcp_port = None;
        opts.udp_port = None;
        opts.data_dir = Some(dir.clone());
        opts.attach_static_logger = false;
        opts.web_options = web_opts;

        let forge = LogForgeEmbedded::start(opts).unwrap();
        let port = forge.web_port().unwrap();
        let tok = Some("v2tok");

        // Auth guard
        let (unauth_hdr, _) = http_req_auth(port, "GET", "/api/analyze/patterns", "", None);
        assert!(unauth_hdr.contains("401"), "expected 401 for patterns: {unauth_hdr}");
        let (unauth_mcp, _) = http_req_auth(port, "POST", "/mcp", r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#, None);
        assert!(unauth_mcp.contains("401"), "expected 401 for mcp: {unauth_mcp}");

        // Alerts create & fire
        let (al_hdr, _) = http_req_auth(
            port,
            "POST",
            "/api/alerts",
            r#"{"name":"CriticalErrors","query":"level>=error","thresholdCount":1,"windowSeconds":60,"cooldownSeconds":1}"#,
            tok,
        );
        assert!(al_hdr.contains("200"), "POST /api/alerts failed: {al_hdr}");

        // Ingest CLEF + attach both allowed and disallowed artifacts on store event
        let clef = r#"{"@t":"2026-01-01T00:00:00Z","@mt":"Order {Id} boom","@l":"Error","@tr":"tr1","@sp":"sp1","Id":99}"#;
        let (clef_hdr, _) = http_req_auth(port, "POST", "/ingest/clef", clef, tok);
        assert!(clef_hdr.contains("200"), "POST /ingest/clef failed: {clef_hdr}");
        forge.store().append(LogEvent {
            level: LogSeverity::Info,
            logger: "Media".into(),
            run_id: Some("run-1".into()),
            stage: Some("Capture".into()),
            elapsed_ms: Some(45.0),
            message: "Saved frame".into(),
            artifacts: vec![
                LogArtifact {
                    kind: "screenshot".into(),
                    path: allowed_img.display().to_string(),
                    label: Some("Ok".into()),
                    mime_type: Some("image/png".into()),
                },
                LogArtifact {
                    kind: "screenshot".into(),
                    path: outside_file.display().to_string(),
                    label: Some("Outside".into()),
                    mime_type: Some("image/png".into()),
                },
            ],
            ..LogEvent::default()
        });

        let (_, rules_body) = http_req_auth(port, "GET", "/api/alerts", "", tok);
        let rules_json = parse_json(&String::from_utf8_lossy(&rules_body)).unwrap();
        assert!(!rules_json.as_array().unwrap().is_empty());

        let (_, hist_body) = http_req_auth(port, "GET", "/api/alerts/history", "", tok);
        let hist_json = parse_json(&String::from_utf8_lossy(&hist_body)).unwrap();
        assert!(!hist_json.as_array().unwrap().is_empty(), "expected fired alert in /api/alerts/history");

        // Annotations & Color rules
        let (ann_put, _) = http_req_auth(port, "POST", "/api/annotations", r#"{"sequenceId":1,"bookmarked":true,"note":"root cause"}"#, tok);
        assert!(ann_put.contains("200"), "POST /api/annotations failed: {ann_put}");
        let (cr_post, _) = http_req_auth(port, "POST", "/api/color-rules", r##"{"name":"Slow","query":"level>=warn","colorHex":"#ff0000"}"##, tok);
        assert!(cr_post.contains("200"), "POST /api/color-rules failed: {cr_post}");
        let (_, ann_get) = http_req_auth(port, "GET", "/api/annotations", "", tok);
        let ann_json = parse_json(&String::from_utf8_lossy(&ann_get)).unwrap();
        assert!(!ann_json.as_array().unwrap().is_empty(), "expected annotation");

        // Remote level control
        let (lvl_put, _) = http_req_auth(port, "POST", "/api/control/levels", r#"{"defaultFilterSpec":"info,Net=debug"}"#, tok);
        assert!(lvl_put.contains("200"), "POST /api/control/levels failed: {lvl_put}");
        let (_, lvl_get) = http_req_auth(port, "GET", "/api/control/levels", "", tok);
        let lvl_json = parse_json(&String::from_utf8_lossy(&lvl_get)).unwrap();
        assert_eq!(lvl_json.get_ci("effectiveFilterSpec").and_then(|v| v.as_str()), Some("info,Net=debug"));

        // Analyze routes
        let (_, wf_body) = http_req_auth(port, "GET", "/api/analyze/waterfall", "", tok);
        assert!(parse_json(&String::from_utf8_lossy(&wf_body)).unwrap().get_ci("bars").is_some());
        let (_, pipe_body) = http_req_auth(port, "POST", "/api/analyze/pipe", r#"{"query":"| stats count() by level"}"#, tok);
        assert!(!parse_json(&String::from_utf8_lossy(&pipe_body)).unwrap().get_ci("rows").and_then(|v| v.as_array()).unwrap().is_empty());
        let (_, pat_body) = http_req_auth(port, "GET", "/api/analyze/patterns", "", tok);
        assert!(!parse_json(&String::from_utf8_lossy(&pat_body)).unwrap().as_array().unwrap().is_empty());

        // .lfpack ZIP bundle
        let (bnd_hdr, bnd_bytes) = http_req_auth(port, "GET", "/api/export/bundle", "", tok);
        assert!(bnd_hdr.contains("200") && bnd_bytes.starts_with(b"PK\x03\x04"));
        let bnd_str = String::from_utf8_lossy(&bnd_bytes);
        assert!(bnd_str.contains("manifest.json") && bnd_str.contains("events.ndjson"));

        // MCP JSON-RPC 2.0 (initialize, tools/list -> 10 tools, tools/call)
        let (_, mcp_list) = http_req_auth(port, "POST", "/mcp", r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, tok);
        let mcp_list_json = parse_json(&String::from_utf8_lossy(&mcp_list)).unwrap();
        let tools = mcp_list_json.get_ci("result").and_then(|r| r.get_ci("tools")).and_then(|t| t.as_array()).unwrap();
        assert_eq!(tools.len(), 10);

        let (_, mcp_call) = http_req_auth(
            port,
            "POST",
            "/mcp",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_pipe_query","arguments":{"query":"| stats count() by level"}}}"#,
            tok,
        );
        let call_json = parse_json(&String::from_utf8_lossy(&mcp_call)).unwrap();
        assert!(call_json.get_ci("result").and_then(|r| r.get_ci("content")).is_some());

        drop(forge);
        let _ = std::fs::remove_file(&outside_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_tui_bookmarks_delta_and_overlays() {
        let store = LogEventStore::new(16);
        store.append(LogEvent {
            level: LogSeverity::Info,
            logger: "App".into(),
            run_id: Some("run-tui".into()),
            stage: Some("Init".into()),
            elapsed_ms: Some(12.0),
            message: "First tui line".into(),
            ..LogEvent::default()
        });
        store.append(LogEvent {
            level: LogSeverity::Warn,
            logger: "App".into(),
            run_id: Some("run-tui".into()),
            stage: Some("Run".into()),
            elapsed_ms: Some(42.0),
            message: "Second tui line".into(),
            ..LogEvent::default()
        });
        let fstore = SavedFilterStore::new(None);
        let mut st = TuiState::default();
        st.bookmarks.insert(1);
        st.delta_mode = crate::tui::TuiDeltaMode::DeltaPrev;
        let normal = render_frame(&store, &fstore, &mut st, 100, 24, "TuiV2", false);
        assert!(normal.lines.iter().any(|l| l.contains("First tui line")));

        st.input_mode = crate::tui::TuiInputMode::Waterfall;
        let wf = render_frame(&store, &fstore, &mut st, 100, 24, "TuiV2", false);
        assert!(!wf.lines.is_empty());

        st.input_mode = crate::tui::TuiInputMode::Patterns;
        let pat = render_frame(&store, &fstore, &mut st, 100, 24, "TuiV2", false);
        assert!(!pat.lines.is_empty());
    }

    #[test]
    fn v2_rust_gui_state_all_seven_tabs_and_triage() {
        let store = LogEventStore::new(64);
        crate::demo::emit_demo_burst(&store, None);
        let mut gui = GuiState::default();
        let snap = gui.build_snapshot(&store);
        assert!(snap.total_events >= 5);
        assert_eq!(snap.sparkline.len(), 40);

        gui.toggle_bookmark(&snap.filtered_events);
        assert!(!gui.bookmarks.is_empty());
        gui.cycle_delta_mode();
        assert_eq!(gui.delta_mode, 1);

        gui.toggle_pause(&store);
        store.append(LogEvent {
            message: "buffered-while-paused".into(),
            level: LogSeverity::Error,
            ..LogEvent::default()
        });
        let paused_snap = gui.build_snapshot(&store);
        assert_eq!(paused_snap.buffered_while_paused, 1);
        gui.toggle_pause(&store);

        for tab in GuiTab::ALL {
            gui.active_tab = tab;
            let s = gui.build_snapshot(&store);
            assert!(s.total_events >= 6);
            match tab {
                GuiTab::Waterfall => assert!(s.waterfall.get_ci("bars").is_some()),
                GuiTab::Patterns => assert!(s.patterns.as_array().is_some()),
                GuiTab::BubbleUp => assert!(s.bubbleup.get_ci("selectionCount").is_some()),
                GuiTab::Analytics => assert!(s.analytics.get_ci("rows").is_some()),
                _ => {}
            }
        }
    }

    #[test]
    fn v2_extended_transports_discovery_ipc_and_serial() {
        use crate::transports::{
            discover_collectors, ingest_serial_reader, parse_serial_spec, send_ipc_payload,
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        #[cfg(windows)]
        let ipc_ep = format!("logforge_rs_ipc_{nanos}");
        #[cfg(not(windows))]
        let ipc_ep = std::env::temp_dir()
            .join(format!("logforge_rs_ipc_{nanos}.sock"))
            .display()
            .to_string();

        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: Some(0),
            udp_port: Some(0),
            ipc_endpoint: Some(ipc_ep.clone()),
            discovery_port: Some(0),
            attach_static_logger: false,
            ..EmbeddedOptions::default()
        })
        .unwrap();

        // 1. LAN Auto-Discovery
        let dp = forge.discovery_port().unwrap();
        let found = discover_collectors(dp, Duration::from_millis(600), Some("127.0.0.1")).unwrap();
        assert!(!found.is_empty(), "Expected LAN discovery beacon");
        assert_eq!(found[0].engine, "Rust");
        assert_eq!(found[0].tcp_port, forge.tcp_port());

        // 2. Local IPC (Named Pipe on Windows / Unix Domain Socket on Unix)
        thread::sleep(Duration::from_millis(40));
        send_ipc_payload(&ipc_ep, "{\"message\":\"rust-ipc-ok\",\"level\":\"Warn\"}").unwrap();
        for _ in 0..40 {
            if forge.store().count() >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(forge.store().snapshot().iter().any(|e| e.message == "rust-ipc-ok"));

        // 3. Serial / UART parsing & ingestion
        assert_eq!(parse_serial_spec("COM7@921600", 115200), ("COM7".into(), 921600));
        assert_eq!(parse_serial_spec("/dev/ttyUSB0:57600", 115200), ("/dev/ttyUSB0".into(), 57600));
        let uart = b"\0{\"message\":\"rust-uart-json\",\"level\":\"Info\"}\r\nE (42) sensor: timeout\r\n";
        let ingested = ingest_serial_reader(&forge.store(), "COM9", 115200, &uart[..]);
        assert_eq!(ingested, 2);
        let snap = forge.store().snapshot();
        assert!(snap.iter().any(|e| e.message == "rust-uart-json" && e.properties.contains_key("SerialPort")));
        assert!(snap.iter().any(|e| e.message.contains("timeout") && e.level == LogSeverity::Error));
    }

    #[test]
    fn v3_flight_recorder_columnar_anomaly_similarity_shm_replay_and_mcp() {
        use crate::v3_engines::{
            decode_columnar, detect_change_points, encode_columnar, find_similar_events,
            investigate_incident, replay_into_store, SharedMemoryRingTransport,
        };
        let dir = std::env::temp_dir().join(format!(
            "lf_rs_v3_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: None,
            udp_port: None,
            attach_static_logger: false,
            ..EmbeddedOptions::default()
        })
        .unwrap();

        for i in 0..10 {
            forge.store().append(LogEvent {
                level: LogSeverity::Info,
                logger: "CaptureWorker".into(),
                machine: "RIG-RS".into(),
                run_id: Some("run-rs-v3".into()),
                stage: Some("Encode".into()),
                elapsed_ms: Some(10.0 + (i % 2) as f64),
                message: format!("Encoded frame {} in {}ms", 100 + i, 10 + (i % 2)),
                ..LogEvent::default()
            });
        }
        let err1 = forge.store().append(LogEvent {
            level: LogSeverity::Error,
            logger: "CaptureWorker".into(),
            machine: "RIG-RS".into(),
            run_id: Some("run-rs-v3".into()),
            stage: Some("Encode".into()),
            elapsed_ms: Some(450.0),
            message: "NVENC encoder timeout while encoding frame 111".into(),
            ..LogEvent::default()
        });
        forge.store().append(LogEvent {
            level: LogSeverity::Error,
            logger: "CaptureWorker".into(),
            machine: "RIG-RS".into(),
            run_id: Some("run-rs-v3".into()),
            stage: Some("Upload".into()),
            elapsed_ms: Some(20.0),
            message: "NVENC encoder timeout while encoding frame 112".into(),
            ..LogEvent::default()
        });

        // Give events distinct timestamps to validate exact delta timestamp round-trip
        for i in 0..5 {
            forge.store().append(LogEvent {
                timestamp_epoch_ms: 1_764_500_000_000 + (i as i64) * 350,
                timestamp_utc: crate::model::epoch_ms_to_iso(1_764_500_000_000 + (i as i64) * 350),
                level: LogSeverity::Info,
                logger: "CtrlWorker".into(),
                machine: "RIG-RS".into(),
                message: format!("ctrl\x01mid\x02num {} end", 500 + i),
                ..LogEvent::default()
            });
        }

        let snap = forge.store().snapshot();
        // 1. Columnar .lfcol encode/decode (+ delta timestamps, sentinel chars, malformed rejection)
        let col = encode_columnar(&snap);
        assert_eq!(col.event_count, snap.len());
        let dec = decode_columnar(&col.bytes).unwrap();
        assert_eq!(dec.len(), snap.len());
        assert_eq!(dec[10].message, err1.message);
        for (orig, rec) in snap.iter().zip(dec.iter()) {
            assert_eq!(rec.timestamp_epoch_ms, orig.timestamp_epoch_ms);
            assert_eq!(rec.message, orig.message);
        }
        let mut bad_magic = col.bytes.clone();
        bad_magic[0] = b'X';
        assert!(decode_columnar(&bad_magic).is_err());
        let lfcol_path = dir.join("rust.lfcol");
        std::fs::write(&lfcol_path, &col.bytes).unwrap();

        // 2. Change-point anomalies + BM25 similarity + investigate_incident
        let cps = detect_change_points(&snap, 2.5, 4);
        assert!(!cps.as_array().unwrap().is_empty());
        let sim = find_similar_events(&snap, err1.sequence_id, 5);
        assert!(!sim.as_array().unwrap().is_empty());
        let inv = investigate_incident(&snap);
        assert!(inv.get_ci("executiveSummary").and_then(|v| v.as_str()).unwrap().contains("change-point"));

        // 3. Flight recorder trigger + bundle
        let trig = forge.flight_recorder().trigger_dump(
            "Rust spike",
            Some("RIG-RS"),
            &forge.store(),
            &crate::artifacts::ArtifactPolicy::default(),
            None,
            None,
            Some(&dir),
        );
        assert_eq!(trig.epoch, 1);
        let bundle_path = trig.bundle_path.unwrap();
        assert!(std::path::Path::new(&bundle_path).exists());

        // 4. Shared memory ring buffer + corrupt header guard
        let shm_path = dir.join("rust.shm");
        {
            let mut shm = SharedMemoryRingTransport::create_or_open(&shm_path, 65536).unwrap();
            assert!(shm.try_write_utf8("{\"message\":\"rust-shm-ok\",\"level\":\"Warn\"}").unwrap());
            let drained = shm.drain_into_store(&forge.store(), 100).unwrap();
            assert_eq!(drained, 1);
            assert!(forge.store().snapshot().iter().any(|e| e.message == "rust-shm-ok"));
        }
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut raw = std::fs::OpenOptions::new().write(true).open(&shm_path).unwrap();
            raw.seek(SeekFrom::Start(8)).unwrap();
            raw.write_all(&u64::MAX.to_le_bytes()).unwrap();
            assert!(SharedMemoryRingTransport::create_or_open(&shm_path, 65536).is_err());
        }

        // 5. DVR Replay from .lfcol and .lfpack
        let rep_store = LogEventStore::new(100);
        let (_, r1) = replay_into_store(&lfcol_path, &rep_store, 0.0, None).unwrap();
        assert_eq!(r1, snap.len());
        let (_, r2) = replay_into_store(std::path::Path::new(&bundle_path), &rep_store, 0.0, None).unwrap();
        assert_eq!(r2, snap.len());

        // 6. Web API + 10-tool MCP
        let p = forge.web_port().unwrap();
        let inv_http = http_get(p, "/api/analyze/investigate");
        assert!(inv_http.contains("executiveSummary"));
        let anom_http = http_get(p, "/api/analyze/anomalies");
        assert!(anom_http.contains("zScore"));
        let sim_http = http_get(p, &format!("/api/analyze/similar?seq={}", err1.sequence_id));
        assert!(sim_http.contains("NVENC encoder timeout"));
        let (col_hdr, _) = http_get_raw(p, "/api/export/columnar");
        assert!(col_hdr.contains("200 OK") && col_hdr.contains("X-Compression-Ratio"));
        let (_, fr_body) = http_req(p, "POST", "/api/flight-recorder/trigger", "{\"reason\":\"rs-http\"}");
        assert!(String::from_utf8_lossy(&fr_body).contains("\"epoch\":2"));
        let (_, mcp_list) = http_req(p, "POST", "/mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        let mcp_s = String::from_utf8_lossy(&mcp_list);
        assert!(mcp_s.contains("investigate_incident") && mcp_s.contains("find_similar_events"));
        let (_, mcp_call) = http_req(p, "POST", "/mcp", "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"investigate_incident\",\"arguments\":{}}}");
        assert!(String::from_utf8_lossy(&mcp_call).contains("executiveSummary"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gzip_interop_wal_hashchain_glob_tailer_and_archive_import() {
        use crate::gzip::{deflate_compress, deflate_decompress, gzip_compress, gzip_decompress};
        use crate::wal::{DiskWal, RollInterval, WalOptions};

        // 1. Zero-dep DEFLATE + GZip round-trip + CRC32 tamper detection
        let sample = "LogForge repeated NDJSON telemetry payload! ".repeat(200);
        let def = deflate_compress(sample.as_bytes());
        assert!(def.len() < sample.len() / 2);
        let inf = deflate_decompress(&def, 1024 * 1024).unwrap();
        assert_eq!(inf, sample.as_bytes());

        let mut gz = gzip_compress(sample.as_bytes());
        assert_eq!(gzip_decompress(&gz, 1024 * 1024).unwrap(), sample.as_bytes());
        let last = gz.len() - 5;
        gz[last] ^= 0xFF;
        assert!(gzip_decompress(&gz, 1024 * 1024).is_err());

        // 2. Compressed .lfcol header verification
        let evts = vec![
            LogEvent {
                sequence_id: 1,
                timestamp_epoch_ms: 1_765_000_000_000,
                timestamp_utc: crate::model::epoch_ms_to_iso(1_765_000_000_000),
                level: LogSeverity::Warn,
                logger: "Codec".into(),
                machine: "M1".into(),
                message: "Repeated frame 42 encoded".into(),
                ..LogEvent::default()
            },
            LogEvent {
                sequence_id: 2,
                timestamp_epoch_ms: 1_765_000_000_500,
                timestamp_utc: crate::model::epoch_ms_to_iso(1_765_000_000_500),
                level: LogSeverity::Error,
                logger: "Codec".into(),
                machine: "M1".into(),
                message: "Repeated frame 43 encoded".into(),
                ..LogEvent::default()
            },
        ];
        let col = crate::v3_engines::encode_columnar(&evts);
        assert_eq!(&col.bytes[8..10], &[0x1F, 0x8B]); // GZip magic inside .lfcol
        let dec = crate::v3_engines::decode_columnar(&col.bytes).unwrap();
        assert_eq!(dec.len(), 2);
        assert_eq!(dec[1].level, LogSeverity::Error);
        assert_eq!(dec[1].timestamp_epoch_ms, 1_765_000_000_500);

        // 3. WAL gzip rotation, total-bytes pruning, and SHA-256 hash chain verification
        let dir = unique_temp_file("logforge_rs_wal_gz");
        let _ = std::fs::remove_file(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut opts = WalOptions::new(dir.clone());
        opts.max_segment_bytes = 1024;
        opts.max_segments = 10;
        opts.compress_rotated_segments = true;
        opts.roll_interval = RollInterval::Hourly;
        opts.enable_hash_chain = true;
        {
            let wal = DiskWal::open(opts).unwrap();
            let batch: Vec<LogEvent> = (0..25)
                .map(|i| LogEvent {
                    sequence_id: i + 1,
                    timestamp_epoch_ms: 1_765_000_000_000 + (i as i64) * 100,
                    timestamp_utc: crate::model::epoch_ms_to_iso(1_765_000_000_000 + (i as i64) * 100),
                    level: LogSeverity::Info,
                    logger: "Chain".into(),
                    machine: "W1".into(),
                    message: format!("chained-wal-event-{i:02}-padding-{}", "X".repeat(80)),
                    ..LogEvent::default()
                })
                .collect();
            wal.append_batch(&batch);
            wal.flush();
            let gz_count = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".ndjson.gz"))
                .count();
            assert!(gz_count >= 1, "Expected compressed .ndjson.gz WAL segments");
            assert_eq!(wal.replay_all().len(), 25);
            let (valid, verified, err) = wal.verify_hash_chain();
            assert!(valid && verified == 25, "Hash chain failed: {err:?}");

            // Tamper with a WAL segment (.ndjson or .ndjson.gz) and verify detection
            let mut tampered = false;
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.ends_with(".ndjson") {
                    if let Ok(txt) = std::fs::read_to_string(&p) {
                        if txt.contains("chained-wal-event-") {
                            let mod_txt = txt.replacen("chained-wal-event-", "TAMPER-wal-event-", 1);
                            std::fs::write(&p, mod_txt).unwrap();
                            tampered = true;
                            break;
                        }
                    }
                } else if name.ends_with(".ndjson.gz") {
                    if let Ok(raw) = std::fs::read(&p) {
                        if let Ok(dec) = gzip_decompress(&raw, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES) {
                            if let Ok(txt) = String::from_utf8(dec) {
                                if txt.contains("chained-wal-event-") {
                                    let mod_txt = txt.replacen("chained-wal-event-", "TAMPER-wal-event-", 1);
                                    std::fs::write(&p, gzip_compress(mod_txt.as_bytes())).unwrap();
                                    tampered = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            assert!(tampered, "Expected to find chained-wal-event- segment to tamper");
            let (tamper_valid, _, _) = wal.verify_hash_chain();
            assert!(!tamper_valid, "Tampered Rust WAL hash chain must fail verification");
        }
        let _ = std::fs::remove_dir_all(&dir);

        // 4. Glob + .gz file tailer
        let tail_dir = unique_temp_file("logforge_rs_glob_tail");
        let _ = std::fs::remove_file(&tail_dir);
        std::fs::create_dir_all(&tail_dir).unwrap();
        let gz_file = tail_dir.join("app-1.ndjson.gz");
        std::fs::write(&gz_file, gzip_compress(b"{\"message\":\"gz-tailed\",\"level\":\"Warn\"}\n")).unwrap();
        let t_store = std::sync::Arc::new(LogEventStore::new(50));
        let _tailer = crate::ingest::NdjsonFileTailer::start(std::sync::Arc::clone(&t_store), tail_dir.join("app-*.gz")).unwrap();
        for _ in 0..40 {
            if t_store.count() >= 1 { break; }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(t_store.snapshot().iter().any(|e| e.message == "gz-tailed"));
        let _ = std::fs::remove_dir_all(&tail_dir);

        // 5. POST /api/import/archive (.lfcol & .gz)
        let forge = LogForgeEmbedded::start(EmbeddedOptions {
            web_port: Some(0),
            tcp_port: None,
            udp_port: None,
            attach_static_logger: false,
            ..EmbeddedOptions::default()
        }).unwrap();
        let p = forge.web_port().unwrap();
        let req = format!(
            "POST /api/import/archive?filename=test.lfcol HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            col.bytes.len()
        );
        let mut s = TcpStream::connect(format!("127.0.0.1:{p}")).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(&col.bytes).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let rs = String::from_utf8_lossy(&resp);
        assert!(rs.contains("200 OK") && rs.contains("\"imported\":2"), "Archive import failed: {rs}");
    }

    #[test]
    fn wal_async_low_priority_circular_budget() {
        let dir = unique_temp_file("logforge_rs_wal_circ");
        let _ = std::fs::remove_file(&dir);
        let mut opts = crate::wal::WalOptions::new(&dir);
        opts.circular_max_bytes = 6144;
        opts.circular_segments = 3;
        opts.async_write = true;
        opts.write_queue_capacity = 4096;
        opts.file_buffer_bytes = 64 * 1024;
        let wal = crate::wal::DiskWal::open(opts).unwrap();
        for i in 0..40 {
            let evt = LogEvent {
                sequence_id: i + 1,
                level: LogSeverity::Info,
                logger: "CircWal".into(),
                message: format!("rs-wal-circ-{i:03}-{}", "W".repeat(260)),
                ..LogEvent::default()
            };
            wal.append_batch(std::slice::from_ref(&evt));
        }
        wal.flush();
        let replayed = wal.replay_all();
        assert!(replayed.iter().any(|e| e.message.contains("rs-wal-circ-039")), "newest circular WAL event missing");
        drop(wal);

        let segs: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                n.starts_with("logforge-wal-") && (n.ends_with(".ndjson") || n.ends_with(".ndjson.gz"))
            })
            .collect();
        assert!(segs.len() <= 3, "expected <= 3 circular WAL segments, got {}", segs.len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
