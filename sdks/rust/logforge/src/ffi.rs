//! The C interface of LogForge's C++ library: sdks/c/include/logforge_c.h, declaration by declaration.

use std::ffi::c_void;
use std::marker::PhantomData;

pub const ABI_VERSION: i32 = 1;
pub const SINK_IN_CALLER: i32 = 1;

pub const NULL: i32 = 0;
pub const BOOL: i32 = 1;
pub const INT: i32 = 2;
pub const FLOAT: i32 = 3;
pub const TEXT: i32 = 4;
pub const QUANTITY: i32 = 5;

/// `lf_string`. No data means "not given".
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Text<'a> {
    pub data: *const u8,
    pub size: usize,
    borrowed: PhantomData<&'a str>,
}

impl<'a> Text<'a> {
    pub const NONE: Text<'static> = Text { data: std::ptr::null(), size: 0, borrowed: PhantomData };

    pub fn new(text: &'a str) -> Self {
        Text { data: text.as_ptr(), size: text.len(), borrowed: PhantomData }
    }

    pub fn optional(text: Option<&'a str>) -> Self {
        text.map_or(Text::NONE, Text::new)
    }

    /// # Safety
    /// `data` must be null or point to `size` bytes.
    pub unsafe fn bytes(&self) -> Option<&'a [u8]> {
        (!self.data.is_null()).then(|| std::slice::from_raw_parts(self.data, self.size))
    }

    /// # Safety
    /// As for `bytes`.
    pub unsafe fn to_owned(self) -> Option<String> {
        self.bytes().map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

#[repr(C)]
pub struct Quantity<'a> {
    pub kind: Text<'a>,
    pub display_unit: Text<'a>,
    pub si_value: f64,
    pub standard_uncertainty: f64,
    pub has_uncertainty: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union Value<'a> {
    pub i: i64,
    pub f: f64,
    pub text: Text<'a>,
    pub quantity: *const Quantity<'a>,
}

#[repr(C)]
pub struct Field<'a> {
    pub key: Text<'a>,
    pub kind: i32,
    pub value: Value<'a>,
}

#[repr(C)]
pub struct Artifact<'a> {
    pub kind: Text<'a>,
    pub path: Text<'a>,
    pub label: Text<'a>,
    pub mime_type: Text<'a>,
}

#[repr(C)]
pub struct Event<'a> {
    pub level: i32,
    pub has_elapsed: i32,
    pub elapsed_ms: f64,
    pub message: Text<'a>,
    pub exception: Text<'a>,
    pub logger: Text<'a>,
    pub stage: Text<'a>,
    pub fields: *const Field<'a>,
    pub field_count: usize,
    pub artifacts: *const Artifact<'a>,
    pub artifact_count: usize,
}

#[repr(C)]
pub struct Record<'a> {
    pub level: i32,
    pub has_elapsed: i32,
    pub process_id: i64,
    pub elapsed_ms: f64,
    pub timestamp_utc: Text<'a>,
    pub logger: Text<'a>,
    pub message: Text<'a>,
    pub exception: Text<'a>,
    pub run_id: Text<'a>,
    pub machine: Text<'a>,
    pub application: Text<'a>,
    pub stage: Text<'a>,
    pub fields: *const Field<'a>,
    pub field_count: usize,
    pub artifacts: *const Artifact<'a>,
    pub artifact_count: usize,
}

#[repr(C)]
pub struct Config<'a> {
    pub struct_size: usize,
    pub application: Text<'a>,
    pub machine: Text<'a>,
    pub run_id: Text<'a>,
    pub file_path: Text<'a>,
    pub spool_dir: Text<'a>,
    pub tcp_endpoint: Text<'a>,
    pub udp_endpoint: Text<'a>,
    pub http_endpoint: Text<'a>,
    pub filter_spec: Text<'a>,
    pub redact_hmac_key: Text<'a>,
    pub redact_keys: *const Text<'a>,
    pub redact_key_count: usize,
    pub max_file_bytes: u64,
    pub file_retention: u64,
    pub max_total_bytes: u64,
    pub circular_max_bytes: u64,
    pub circular_segments: u64,
    pub max_spool_bytes: u64,
    pub queue_capacity: u64,
    pub queue_max_bytes: u64,
    pub file_buffer_bytes: u64,
    pub sampling_initial: u64,
    pub sampling_thereafter: u64,
    pub max_age_days: u32,
    pub flush_interval_ms: u32,
    pub minimum_level: i32,
    pub roll_interval: i32,
    pub writer_priority: i32,
    pub when_full: i32,
    pub redact_mode: i32,
    pub enabled: i32,
    pub console_enabled: i32,
    pub console_pretty: i32,
    pub console_colorize: i32,
    pub compress_rotated_files: i32,
    pub redact_enabled: i32,
    pub flush_on_exit: i32,
}

/// Belongs to the library; valid only while the patcher runs.
#[repr(C)]
pub struct RecordRef {
    _private: [u8; 0],
}

pub type SinkFn = unsafe extern "C" fn(user: *mut c_void, record: *const Record);
pub type PatcherFn = unsafe extern "C" fn(user: *mut c_void, record: *const Record, target: *mut RecordRef);
pub type DropFn = unsafe extern "C" fn(user: *mut c_void);

// build.rs decides how the library is linked. A Windows DLL needs no import library this way.
#[cfg_attr(logforge_raw_dylib, link(name = "logforge_c", kind = "raw-dylib"))]
extern "C" {
    pub fn lf_abi_version() -> i32;
    pub fn lf_configure(config: *const Config) -> i32;
    pub fn lf_set_enabled(enabled: i32);
    pub fn lf_set_minimum_level(level: i32);
    pub fn lf_set_run_id(run_id: Text);
    pub fn lf_set_global_property(field: *const Field);
    pub fn lf_level_address() -> *const i32;
    pub fn lf_log(event: *const Event);
    pub fn lf_scope_push(fields: *const Field, field_count: usize);
    pub fn lf_scope_pop();
    pub fn lf_flush(timeout_ms: u32) -> i32;
    pub fn lf_shutdown();
    pub fn lf_dropped_count() -> u64;
    pub fn lf_set_filter(spec: Text);
    pub fn lf_disable(module: Text);
    pub fn lf_enable(module: Text);
    pub fn lf_clear_filters();
    pub fn lf_add_sink(sink: SinkFn, user: *mut c_void, drop: Option<DropFn>, min_level: i32, thread: i32) -> u64;
    pub fn lf_remove_sink(id: u64) -> i32;
    pub fn lf_clear_sinks();
    pub fn lf_add_patcher(patcher: PatcherFn, user: *mut c_void, drop: Option<DropFn>) -> u64;
    pub fn lf_clear_patchers();
    pub fn lf_replace_record(target: *mut RecordRef, record: *const Record);
    pub fn lf_enable_backtrace(capacity: usize, max_level: i32, dump_on_error: i32);
    pub fn lf_disable_backtrace();
    pub fn lf_dump_backtrace() -> usize;
    pub fn lf_record_to_json(record: *const Record) -> Text<'static>;
    pub fn lf_gzip(data: *const u8, size: usize) -> Text<'static>;
    pub fn lf_free(text: Text);
    pub fn lf_crc32(data: *const u8, size: usize) -> u32;
}
