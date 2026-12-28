//! Runs a script of tests/same_behavior/run.py with the Rust version. The format is described there.

use logforge::{Log, LogConfig, LogLevel, LogValue, RedactionMode, WhenFull};
use std::time::Duration;

fn level_of(name: &str) -> LogLevel {
    use LogLevel::*;
    [Trace, Debug, Info, Warn, Error, Fatal].into_iter().find(|l| l.as_str() == name).expect("a level")
}

fn value_of(kind: &str, text: &str) -> LogValue {
    match kind {
        "text" => LogValue::Text(text.into()),
        "int" => LogValue::Int(text.parse().unwrap()),
        "number" => LogValue::Float(text.parse().unwrap()),
        "bool" => LogValue::Bool(text == "true"),
        "null" => LogValue::Null,
        "quantity" => {
            let parts: Vec<&str> = text.split('|').collect();
            LogValue::Quantity {
                kind: parts[0].into(),
                si_value: parts[1].parse().unwrap(),
                display_unit: Some(parts[2].into()),
                standard_uncertainty: None,
            }
        }
        "nested" => LogValue::Map(vec![
            ("user".into(), "ann".into()),
            ("password".into(), "hunter2".into()),
            ("list".into(), LogValue::List(vec![1.into(), LogValue::Map(vec![("Token".into(), "abc".into())])])),
        ]),
        _ => panic!("unknown type {kind}"),
    }
}

fn fields_of<'a>(words: &[&'a str]) -> Vec<(&'a str, LogValue)> {
    words.chunks(3).map(|w| (w[0], value_of(w[1], w[2]))).collect()
}

fn set(config: &mut LogConfig, key: &str, value: &str) {
    match key {
        "file_path" => config.file_path = Some(value.into()),
        "http_endpoint" => config.http_endpoint = Some(value.into()),
        "tcp_endpoint" => config.tcp_endpoint = Some(value.into()),
        "spool_dir" => config.spool_dir = Some(value.into()),
        "run_id" => config.run_id = Some(value.into()),
        "filter" => config.filter_spec = Some(value.into()),
        "minimum_level" => config.minimum_level = level_of(value),
        "queue_capacity" => config.queue_capacity = value.parse().unwrap(),
        "queue_max_bytes" => config.queue_max_bytes = value.parse().unwrap(),
        "when_full" => config.when_full = if value == "wait" { WhenFull::Wait } else { WhenFull::DropOldest },
        "redact_mode" => config.redact_mode = if value == "mask" { RedactionMode::Mask } else { RedactionMode::HmacHash },
        "sampling_initial" => config.sampling_initial = value.parse().unwrap(),
        "sampling_thereafter" => config.sampling_thereafter = value.parse().unwrap(),
        "max_file_bytes" => config.max_file_bytes = value.parse().unwrap(),
        "file_retention" => config.file_retention = value.parse().unwrap(),
        "compress" => {
            config.compress_rotated_files = true;
            config.file_compression = value.into();
        }
        _ => panic!("unknown setting {key}"),
    }
}

fn main() {
    let script = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let mut config = LogConfig { application: "app".into(), machine: "machine".into(), ..LogConfig::default() };
    let mut scopes = Vec::new();
    for line in script.lines() {
        let words: Vec<&str> = line.split('\t').collect();
        match words[0] {
            "config" => set(&mut config, words[1], words[2]),
            "configure" => Log::configure(config.clone()),
            "log" => {
                for _ in 0..words[1].parse::<usize>().unwrap() {
                    let logger = Some(words[3]).filter(|name| !name.is_empty());
                    Log::emit_with_logger(level_of(words[2]), words[4], None, logger, fields_of(&words[5..]));
                }
            }
            "count" => {
                for i in 0..words[1].parse::<i64>().unwrap() {
                    Log::info(words[2], vec![("I", i.into())]);
                }
            }
            "global" => Log::set_global_property(words[1], value_of(words[2], words[3])),
            "scope" => scopes.push(Log::scope(fields_of(&words[1..]))),
            "end_scope" => drop(scopes.pop()),
            "sink" => drop(Log::add_sink(|_| {})),
            "slow_sink" => drop(Log::add_sink(|_| std::thread::sleep(Duration::from_millis(300)))),
            "template" => Log::log_template(LogLevel::Info, words[1], fields_of(&words[2..])),
            "set_enabled" => Log::set_enabled(words[1] == "true"),
            "disable" => Log::disable(words[1]),
            "enable" => Log::enable(words[1]),
            "flush" => assert!(Log::flush(Duration::from_secs(20))),
            "sleep" => std::thread::sleep(Duration::from_secs(1)),
            "print_dropped" => println!("dropped {}", Log::dropped_count()),
            "wait" => {
                println!("waiting");
                std::io::stdin().read_line(&mut String::new()).unwrap();
            }
            _ => panic!("unknown command {line}"),
        }
    }
}
