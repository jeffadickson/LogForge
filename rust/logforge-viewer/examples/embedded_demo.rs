use logforge::{lf_info, Log, LogConfig, LogValue};
use logforge_viewer::{EmbeddedOptions, LogForgeEmbedded};
use std::thread;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let forge = LogForgeEmbedded::start(EmbeddedOptions {
        web_port: Some(0),
        tcp_port: Some(0),
        udp_port: None,
        attach_static_logger: true,
        emit_demo_data: true,
        ..EmbeddedOptions::default()
    })?;

    Log::configure(LogConfig {
        application: "MyRustService".into(),
        machine: "WIN-RUST-APP".into(),
        run_id: Some("run-embedded-demo".into()),
        ..LogConfig::default()
    });

    {
        let _corr = Log::correlation(None, None);
        let _scope = Log::scope([("ClipNumber", LogValue::from(42)), ("PageId", LogValue::from("page-1"))]);
        let _stage = Log::stage("ProcessClip", [("RequestId", "req-demo-1")]);
        thread::sleep(Duration::from_millis(12));
        lf_info!("Processed clip inside embedded Rust host", "Language" => "rust");
        Log::metric("Throughput", 128.5, Some("MB/s"), vec![]);
    }

    println!(
        "Embedded LogForge Rust Web UI: {} | Store events: {}",
        forge.web_url().unwrap_or("-"),
        forge.store().count()
    );
    Ok(())
}
