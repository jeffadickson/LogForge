#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = logforge_viewer::otlp_proto::unwrap_grpc_frame(data);
    let _ = logforge_viewer::otlp_proto::parse_otlp_protobuf(data);
});
