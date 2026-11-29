//! Flagship zero-dependency Rust standalone and embeddable LogForge viewer.

pub mod artifacts;
pub mod demo;
pub mod embedded;
pub mod ingest;
pub mod json;
pub mod model;
pub mod otlp_proto;
pub mod protocol;
pub mod query;
pub mod regex;
pub mod store;
pub mod tui;
pub mod wal;
pub mod web;

pub use embedded::{EmbeddedOptions, LogForgeEmbedded};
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
        let opts = crate::wal::WalOptions {
            data_dir: dir.clone(),
            max_segment_bytes: 1024,
            max_segments: 3,
        };
        {
            let store = LogEventStore::with_wal(100, opts.clone()).unwrap();
            for i in 0..40 {
                store.append(LogEvent {
                    message: format!("rust-wal-msg-{i:02}-padding-for-segment-rollover"),
                    ..LogEvent::default()
                });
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
}
