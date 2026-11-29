use logforge::{Log, LogConfig, LogValue};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let endpoint = args
        .windows(2)
        .find(|w| w[0] == "--tcp")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "127.0.0.1:4560".to_string());

    let png_path = args
        .windows(2)
        .find(|w| w[0] == "--screenshot")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "rust-demo.png".to_string());

    Log::configure(LogConfig {
        application: "RustWorker".to_string(),
        machine: "WIN-RUST-01".to_string(),
        run_id: Some("run-rust-e2e".to_string()),
        tcp_endpoint: Some(endpoint),
        ..LogConfig::default()
    });

    let _scope = Log::scope([
        ("Language", LogValue::Text("rust".to_string())),
        ("PageId", LogValue::Text("page-rust-1".to_string())),
        ("ClipNumber", LogValue::Int(88)),
    ]);

    {
        let mut st = Log::stage("RustDecode", [("RequestId", "req-rs-88")]);
        std::thread::sleep(Duration::from_millis(12));
        st.attach_artifact("screenshot", png_path, Some("Rust Frame"));
    }
    Log::info("Rust worker completed clip", vec![("ClipNumber", LogValue::Int(88))]);
    Log::flush(Duration::from_secs(3));
    Log::shutdown();
}
