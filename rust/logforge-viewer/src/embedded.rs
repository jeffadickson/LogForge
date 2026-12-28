//! One-call embeddable Rust LogForge component (`LogForgeEmbedded`) that owns the
//! in-memory ring buffer, TCP/UDP/File ingest, Web UI server, SavedFilterStore,
//! and zero-copy in-process bridge from `logforge::Log`.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use logforge::{Log, LogRecord, LogValue};

use crate::alerts::{AlertEngine, AnnotationStore, RemoteLevelControlStore};
use crate::demo::emit_demo_burst;
use crate::gui::{run_gui, GuiOptions};
use crate::ingest::{IngestService, TcpIngestOptions, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_LINE_BYTES};
use crate::json::JsonValue;
use crate::model::{LogArtifact, LogEvent, LogSeverity};
use crate::query::SavedFilterStore;
use crate::redact::{RedactionConfig, RedactionPipeline};
use crate::store::LogEventStore;
use crate::transports::{
    parse_serial_spec, IpcListener, LanDiscoveryBeacon, LanDiscoveryResponder, SerialLogReader,
    DISCOVERY_PROTOCOL,
};
use crate::tui::{run_tui, TuiOptions};
use crate::v3_engines::FlightRecorderCoordinator;
use crate::wal::{WalOptions, WalWriterPriority};
use crate::web::{WebServer, WebServerOptions};

#[derive(Debug, Clone)]
pub struct EmbeddedOptions {
    pub store_capacity: usize,
    pub bind_ip: String,
    pub web_port: Option<u16>,
    pub tcp_port: Option<u16>,
    pub udp_port: Option<u16>,
    pub ipc_endpoint: Option<String>,
    pub discovery_port: Option<u16>,
    pub serial_ports: Vec<String>,
    pub filter_store_path: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub wal_max_segment_bytes: u64,
    pub wal_max_segments: usize,
    pub wal_circular_max_bytes: u64,
    pub wal_writer_priority: WalWriterPriority,
    pub tail_sampling_enabled: bool,
    pub redaction_config: RedactionConfig,
    pub max_tcp_line_bytes: usize,
    pub max_tcp_connections: usize,
    pub web_options: WebServerOptions,
    pub tail_files: Vec<PathBuf>,
    pub attach_static_logger: bool,
    pub emit_demo_data: bool,
}

impl Default for EmbeddedOptions {
    fn default() -> Self {
        Self {
            store_capacity: 100_000,
            bind_ip: "127.0.0.1".to_string(),
            web_port: Some(5178),
            tcp_port: Some(4560),
            udp_port: Some(4561),
            ipc_endpoint: None,
            discovery_port: None,
            serial_ports: Vec::new(),
            filter_store_path: None,
            data_dir: None,
            wal_max_segment_bytes: 10 * 1024 * 1024,
            wal_max_segments: 10,
            wal_circular_max_bytes: 0,
            wal_writer_priority: WalWriterPriority::Lowest,
            tail_sampling_enabled: false,
            redaction_config: RedactionConfig::default(),
            max_tcp_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_tcp_connections: DEFAULT_MAX_CONNECTIONS,
            web_options: WebServerOptions::default(),
            tail_files: Vec::new(),
            attach_static_logger: true,
            emit_demo_data: false,
        }
    }
}

pub struct LogForgeEmbedded {
    store: Arc<LogEventStore>,
    filter_store: Arc<SavedFilterStore>,
    alerts: Arc<AlertEngine>,
    annotations: Arc<AnnotationStore>,
    level_control: Arc<RemoteLevelControlStore>,
    flight_recorder: Arc<FlightRecorderCoordinator>,
    ingest: IngestService,
    ipc: Option<IpcListener>,
    discovery: Option<LanDiscoveryResponder>,
    _serial_readers: Vec<SerialLogReader>,
    web: Option<WebServer>,
    bridge_active: Arc<AtomicBool>,
}

impl LogForgeEmbedded {
    pub fn start(opts: EmbeddedOptions) -> io::Result<Self> {
        let store = match opts.data_dir {
            Some(ref dir) => Arc::new(LogEventStore::with_wal(
                opts.store_capacity,
                WalOptions {
                    data_dir: dir.clone(),
                    max_segment_bytes: opts.wal_max_segment_bytes,
                    max_segments: opts.wal_max_segments,
                    circular_max_bytes: opts.wal_circular_max_bytes,
                    writer_priority: opts.wal_writer_priority,
                    enable_segment_index: true,
                    tail_sampling_enabled: opts.tail_sampling_enabled,
                    tail_slow_stage_ms: 1000.0,
                    tail_healthy_sample_rate: 10,
                    ..WalOptions::new(dir.clone())
                },
            )?),
            None => Arc::new(LogEventStore::new(opts.store_capacity)),
        };

        let alerts = Arc::new(AlertEngine::new());
        let annotations = Arc::new(AnnotationStore::new(
            opts.data_dir.as_ref().map(|d| d.join("annotations.json")),
        ));
        let level_control = Arc::new(RemoteLevelControlStore::new());
        let flight_recorder = Arc::new(FlightRecorderCoordinator::new());
        if opts.redaction_config.enabled {
            store.set_redactor(Some(Arc::new(RedactionPipeline::new(opts.redaction_config))));
        }
        store.set_alerts(Some(Arc::clone(&alerts)));

        let filter_store = Arc::new(SavedFilterStore::new(opts.filter_store_path));

        let ingest = IngestService::start_with_options(
            Arc::clone(&store),
            &opts.bind_ip,
            opts.tcp_port,
            opts.udp_port,
            &opts.tail_files,
            TcpIngestOptions {
                max_line_bytes: opts.max_tcp_line_bytes,
                max_connections: opts.max_tcp_connections,
            },
        )?;

        let mut web_opts = opts.web_options;
        if web_opts.alerts.is_none() {
            web_opts.alerts = Some(Arc::clone(&alerts));
        }
        if web_opts.annotations.is_none() {
            web_opts.annotations = Some(Arc::clone(&annotations));
        }
        if web_opts.level_control.is_none() {
            web_opts.level_control = Some(Arc::clone(&level_control));
        }
        if web_opts.flight_recorder.is_none() {
            web_opts.flight_recorder = Some(Arc::clone(&flight_recorder));
        }

        let web = match opts.web_port {
            Some(p) => Some(WebServer::start_with_options(
                Arc::clone(&store),
                Arc::clone(&filter_store),
                &opts.bind_ip,
                p,
                ingest.tcp_port(),
                ingest.udp_port(),
                web_opts,
            )?),
            None => None,
        };

        let bridge_active = Arc::new(AtomicBool::new(opts.attach_static_logger));
        if opts.attach_static_logger {
            let store_c = Arc::clone(&store);
            let active_c = Arc::clone(&bridge_active);
            Log::add_sink(move |rec| {
                if !active_c.load(Ordering::Relaxed) {
                    return;
                }
                store_c.append(convert_static_record(rec));
            });
        }

        if opts.emit_demo_data {
            emit_demo_burst(&store, None);
        }

        let ipc = match opts.ipc_endpoint {
            Some(ref ep) if !ep.trim().is_empty() => Some(IpcListener::start(Arc::clone(&store), ep)?),
            _ => None,
        };

        let mut serial_readers = Vec::new();
        for spec in &opts.serial_ports {
            if spec.trim().is_empty() {
                continue;
            }
            let (port_name, baud) = parse_serial_spec(spec, 115200);
            serial_readers.push(SerialLogReader::start(Arc::clone(&store), &port_name, baud)?);
        }

        let discovery = match opts.discovery_port {
            Some(dp) => {
                let machine = std::env::var("COMPUTERNAME")
                    .or_else(|_| std::env::var("HOSTNAME"))
                    .unwrap_or_else(|_| "LOCAL".into());
                let beacon = LanDiscoveryBeacon {
                    protocol: DISCOVERY_PROTOCOL.into(),
                    engine: "Rust".into(),
                    machine,
                    tcp_port: ingest.tcp_port(),
                    tls_tcp_port: None,
                    udp_port: ingest.udp_port(),
                    web_port: web.as_ref().map(|w| w.bound_port()),
                    ipc_endpoint: ipc.as_ref().map(|i| i.display_endpoint().to_string()),
                    host_address: None,
                };
                Some(LanDiscoveryResponder::start(dp, beacon)?)
            }
            None => None,
        };

        Ok(Self {
            store,
            filter_store,
            alerts,
            annotations,
            level_control,
            flight_recorder,
            ingest,
            ipc,
            discovery,
            _serial_readers: serial_readers,
            web,
            bridge_active,
        })
    }

    pub fn store(&self) -> Arc<LogEventStore> {
        Arc::clone(&self.store)
    }

    pub fn filter_store(&self) -> Arc<SavedFilterStore> {
        Arc::clone(&self.filter_store)
    }

    pub fn alerts(&self) -> Arc<AlertEngine> {
        Arc::clone(&self.alerts)
    }

    pub fn annotations(&self) -> Arc<AnnotationStore> {
        Arc::clone(&self.annotations)
    }

    pub fn level_control(&self) -> Arc<RemoteLevelControlStore> {
        Arc::clone(&self.level_control)
    }

    pub fn flight_recorder(&self) -> Arc<FlightRecorderCoordinator> {
        Arc::clone(&self.flight_recorder)
    }

    pub fn web_url(&self) -> Option<&str> {
        self.web.as_ref().map(|w| w.url())
    }

    pub fn web_port(&self) -> Option<u16> {
        self.web.as_ref().map(|w| w.bound_port())
    }

    pub fn tcp_port(&self) -> Option<u16> {
        self.ingest.tcp_port()
    }

    pub fn udp_port(&self) -> Option<u16> {
        self.ingest.udp_port()
    }

    pub fn ipc_endpoint(&self) -> Option<&str> {
        self.ipc.as_ref().map(|i| i.display_endpoint())
    }

    pub fn discovery_port(&self) -> Option<u16> {
        self.discovery.as_ref().map(|d| d.bound_port())
    }

    pub fn emit_demo(&self) -> Vec<LogEvent> {
        emit_demo_burst(&self.store, None)
    }

    pub fn run_tui(&self, options: Option<TuiOptions>) -> io::Result<()> {
        let mut opts = options.unwrap_or_default();
        if opts.status_banner.is_none() {
            opts.status_banner = Some(format!(
                "TCP:{} UDP:{} Web:{}",
                self.tcp_port().map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                self.udp_port().map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                self.web_url().unwrap_or("-")
            ));
        }
        run_tui(Arc::clone(&self.store), Arc::clone(&self.filter_store), opts, None)
    }

    pub fn run_gui(&self, options: Option<GuiOptions>) -> Result<(), String> {
        let mut opts = options.unwrap_or_default();
        if opts.endpoints_summary.is_empty() {
            opts.endpoints_summary = format!(
                "TCP:{}  UDP:{}  Web:{}",
                self.tcp_port().map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                self.udp_port().map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                self.web_url().unwrap_or("-")
            );
        }
        if opts.web_url.is_none() {
            opts.web_url = self.web_url().map(|s| s.to_string());
        }
        run_gui(
            Arc::clone(&self.store),
            Arc::clone(&self.alerts),
            Arc::clone(&self.level_control),
            opts,
        )
    }
}

impl Drop for LogForgeEmbedded {
    fn drop(&mut self) {
        self.bridge_active.store(false, Ordering::Relaxed);
    }
}

fn convert_value(value: &LogValue) -> JsonValue {
    match value {
        LogValue::Null => JsonValue::Null,
        LogValue::Bool(b) => JsonValue::Bool(*b),
        LogValue::Int(i) => JsonValue::Int(*i),
        LogValue::Float(f) => JsonValue::Float(*f),
        LogValue::Text(s) => JsonValue::Str(s.clone()),
        LogValue::Quantity {
            kind,
            si_value,
            display_unit,
            standard_uncertainty,
        } => {
            let mut m = BTreeMap::new();
            m.insert("version".into(), JsonValue::Int(1));
            m.insert("kind".into(), JsonValue::Str(kind.clone()));
            m.insert("siValue".into(), JsonValue::Float(*si_value));
            if let Some(ref du) = display_unit {
                m.insert("displayUnit".into(), JsonValue::Str(du.clone()));
            }
            if let Some(unc) = standard_uncertainty {
                m.insert("standardUncertainty".into(), JsonValue::Float(*unc));
            }
            JsonValue::Object(m)
        }
        LogValue::List(items) => JsonValue::Array(items.iter().map(convert_value).collect()),
        LogValue::Map(items) => {
            JsonValue::Object(items.iter().map(|(k, v)| (k.clone(), convert_value(v))).collect())
        }
    }
}

fn convert_static_record(rec: &LogRecord) -> LogEvent {
    let props = rec.properties.iter().map(|(k, v)| (k.clone(), convert_value(v))).collect();

    let artifacts = rec
        .artifacts
        .iter()
        .map(|a| LogArtifact {
            kind: a.kind.clone(),
            path: a.path.clone(),
            label: a.label.clone(),
            mime_type: a
                .mime_type
                .clone()
                .or_else(|| Some(LogArtifact::infer_mime_type(&a.kind, &a.path).to_string())),
        })
        .collect();

    let level = match rec.level {
        logforge::LogLevel::Trace => LogSeverity::Trace,
        logforge::LogLevel::Debug => LogSeverity::Debug,
        logforge::LogLevel::Info => LogSeverity::Info,
        logforge::LogLevel::Warn => LogSeverity::Warn,
        logforge::LogLevel::Error => LogSeverity::Error,
        logforge::LogLevel::Fatal | logforge::LogLevel::Off => LogSeverity::Fatal,
    };

    LogEvent {
        sequence_id: 0,
        timestamp_utc: rec.timestamp_utc.clone(),
        timestamp_epoch_ms: crate::model::parse_iso_to_epoch_ms(&rec.timestamp_utc)
            .unwrap_or_else(|| crate::model::now_utc_iso_and_ms().1),
        level,
        logger: rec.logger.clone(),
        message: rec.message.clone(),
        exception: rec.exception.clone(),
        run_id: rec.run_id.clone(),
        machine: rec.machine.clone(),
        application: Some(rec.application.clone()),
        process_id: Some(rec.process_id as i64),
        thread_id: Some(rec.thread_id.clone()),
        stage: rec.stage.clone(),
        elapsed_ms: rec.elapsed_ms,
        properties: props,
        artifacts,
    }
    .normalize_promoted_fields()
}
