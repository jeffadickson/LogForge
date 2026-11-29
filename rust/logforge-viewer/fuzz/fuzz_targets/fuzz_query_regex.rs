#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = logforge_viewer::regex::Regex::compile(s, true);
        let evt = logforge_viewer::LogEvent::default();
        let f = logforge_viewer::LogFilter {
            search_query: Some(s.to_string()),
            ..Default::default()
        };
        let _ = logforge_viewer::query::matches_filter(&evt, &f);
    }
});
