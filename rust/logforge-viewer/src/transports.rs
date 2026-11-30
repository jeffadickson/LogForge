//! Zero-dependency extended transports for LogForge Rust:
//! 1. Ethernet/LAN Auto-Discovery (UDP broadcast beacon & client probe, wire-compatible with .NET 11)
//! 2. Local IPC Ingest: Windows Named Pipes (`\\.\pipe\<name>`) & Unix Domain Sockets (`/tmp/logforge.sock`)
//! 3. Serial / UART Ingest: Windows Win32 COM ports (`COMx@115200`) & Unix TTY (`/dev/ttyUSB0@115200`)

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::json::{parse_json, JsonValue};
use crate::model::{LogEvent, LogSeverity};
use crate::protocol::parse_payload;
use crate::store::LogEventStore;

pub const DEFAULT_DISCOVERY_PORT: u16 = 4562;
pub const DISCOVERY_QUERY: &str = "LOGFORGE_DISCOVER_V1";
pub const DISCOVERY_PROTOCOL: &str = "logforge.discover.v1";

#[derive(Debug, Clone)]
pub struct LanDiscoveryBeacon {
    pub protocol: String,
    pub engine: String,
    pub machine: String,
    pub tcp_port: Option<u16>,
    pub tls_tcp_port: Option<u16>,
    pub udp_port: Option<u16>,
    pub web_port: Option<u16>,
    pub ipc_endpoint: Option<String>,
    pub host_address: Option<String>,
}

impl LanDiscoveryBeacon {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("protocol".into(), JsonValue::Str(self.protocol.clone()));
        obj.insert("engine".into(), JsonValue::Str(self.engine.clone()));
        obj.insert("machine".into(), JsonValue::Str(self.machine.clone()));
        if let Some(p) = self.tcp_port {
            obj.insert("tcpPort".into(), JsonValue::Int(p as i64));
        }
        if let Some(p) = self.tls_tcp_port {
            obj.insert("tlsTcpPort".into(), JsonValue::Int(p as i64));
        }
        if let Some(p) = self.udp_port {
            obj.insert("udpPort".into(), JsonValue::Int(p as i64));
        }
        if let Some(p) = self.web_port {
            obj.insert("webPort".into(), JsonValue::Int(p as i64));
        }
        if let Some(ref ipc) = self.ipc_endpoint {
            obj.insert("ipcEndpoint".into(), JsonValue::Str(ipc.clone()));
        }
        if let Some(ref host) = self.host_address {
            obj.insert("hostAddress".into(), JsonValue::Str(host.clone()));
        }
        JsonValue::Object(obj)
    }

    pub fn from_json(v: &JsonValue, host_address: Option<String>) -> Option<Self> {
        let protocol = v.get_ci("protocol")?.as_str()?.to_string();
        if !protocol.to_ascii_lowercase().starts_with("logforge.discover") {
            return None;
        }
        Some(Self {
            protocol,
            engine: v.get_ci("engine").and_then(|x| x.as_str()).unwrap_or("Unknown").into(),
            machine: v.get_ci("machine").and_then(|x| x.as_str()).unwrap_or("UNKNOWN").into(),
            tcp_port: v.get_ci("tcpPort").and_then(|x| x.as_i64()).map(|p| p as u16),
            tls_tcp_port: v.get_ci("tlsTcpPort").and_then(|x| x.as_i64()).map(|p| p as u16),
            udp_port: v.get_ci("udpPort").and_then(|x| x.as_i64()).map(|p| p as u16),
            web_port: v.get_ci("webPort").and_then(|x| x.as_i64()).map(|p| p as u16),
            ipc_endpoint: v.get_ci("ipcEndpoint").and_then(|x| x.as_str()).map(|s| s.to_string()),
            host_address,
        })
    }
}

pub struct LanDiscoveryResponder {
    bound_port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LanDiscoveryResponder {
    pub fn start(port: u16, beacon: LanDiscoveryBeacon) -> io::Result<Self> {
        let sock = UdpSocket::bind(format!("0.0.0.0:{port}"))?;
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
        let bound_port = sock.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let payload = beacon.to_json_value().to_json_string().into_bytes();

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_c.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let txt = String::from_utf8_lossy(&buf[..n]);
                        let t = txt.trim();
                        if t.eq_ignore_ascii_case(DISCOVERY_QUERY)
                            || t.to_ascii_lowercase().contains("logforge.discover")
                        {
                            let _ = sock.send_to(&payload, peer);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {
                        if stop_c.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            bound_port,
            stop,
            handle: Some(handle),
        })
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }
}

impl Drop for LanDiscoveryResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Broadcasts (or unicasts when `target_ip` is provided) a LAN discovery probe and returns responding collectors.
pub fn discover_collectors(
    port: u16,
    timeout: Duration,
    target_ip: Option<&str>,
) -> io::Result<Vec<LanDiscoveryBeacon>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let target = format!("{}:{port}", target_ip.unwrap_or("255.255.255.255"));
    sock.send_to(DISCOVERY_QUERY.as_bytes(), &target)?;

    let deadline = Instant::now() + timeout;
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let s = String::from_utf8_lossy(&buf[..n]);
                if let Ok(v) = parse_json(&s) {
                    if let Some(b) = LanDiscoveryBeacon::from_json(&v, Some(peer.ip().to_string())) {
                        let key = format!("{}:{:?}:{:?}", peer.ip(), b.tcp_port, b.web_port);
                        if seen.insert(key) {
                            found.push(b);
                        }
                    }
                }
            }
            Err(_) => {}
        }
    }
    Ok(found)
}

// ============================================================================
// LOCAL IPC LISTENER: NAMED PIPES (WINDOWS) / UNIX DOMAIN SOCKETS (UNIX)
// ============================================================================

pub fn normalize_ipc_endpoint(endpoint: &str) -> String {
    #[cfg(windows)]
    {
        let trimmed = endpoint.trim();
        let name = trimmed
            .strip_prefix(r"\\.\pipe\")
            .or_else(|| trimmed.strip_prefix(r"\\.\PIPE\"))
            .unwrap_or(if trimmed.is_empty() { "logforge" } else { trimmed });
        format!(r"\\.\pipe\{name}")
    }
    #[cfg(not(windows))]
    {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            "/tmp/logforge.sock".into()
        } else {
            trimmed.into()
        }
    }
}

pub struct IpcListener {
    display_endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl IpcListener {
    pub fn start(store: Arc<LogEventStore>, endpoint: &str) -> io::Result<Self> {
        let display_endpoint = normalize_ipc_endpoint(endpoint);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let ep_c = display_endpoint.clone();

        #[cfg(windows)]
        let handle = thread::spawn(move || {
            win_ipc::run_pipe_server(store, &ep_c, stop_c);
        });

        #[cfg(unix)]
        let handle = {
            let _ = std::fs::remove_file(&ep_c);
            let listener = std::os::unix::net::UnixListener::bind(&ep_c)?;
            listener.set_nonblocking(true)?;
            thread::spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&store);
                            thread::spawn(move || {
                                let reader = io::BufReader::new(stream);
                                for line in reader.lines().flatten() {
                                    if !line.trim().is_empty() {
                                        for evt in parse_payload(&line) {
                                            st.append(evt);
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
                let _ = std::fs::remove_file(&ep_c);
            })
        };

        Ok(Self {
            display_endpoint,
            stop,
            handle: Some(handle),
        })
    }

    pub fn display_endpoint(&self) -> &str {
        &self.display_endpoint
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(windows)]
        {
            // Poke pipe once to unblock ConnectNamedPipe if waiting
            let _ = std::fs::OpenOptions::new().write(true).open(&self.display_endpoint);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn send_ipc_payload(endpoint: &str, payload: &str) -> io::Result<()> {
    let norm = normalize_ipc_endpoint(endpoint);
    let data = if payload.ends_with('\n') {
        payload.to_string()
    } else {
        format!("{payload}\n")
    };
    #[cfg(windows)]
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(&norm)?;
        f.write_all(data.as_bytes())?;
        f.flush()?;
        Ok(())
    }
    #[cfg(unix)]
    {
        let mut stream = std::os::unix::net::UnixStream::connect(&norm)?;
        stream.write_all(data.as_bytes())?;
        stream.flush()?;
        Ok(())
    }
}

#[cfg(windows)]
mod win_ipc {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    type HANDLE = *mut c_void;
    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
    const PIPE_ACCESS_INBOUND: u32 = 0x00000001;
    const PIPE_TYPE_BYTE: u32 = 0x00000000;
    const PIPE_READMODE_BYTE: u32 = 0x00000000;
    const PIPE_WAIT: u32 = 0x00000000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut c_void,
        ) -> HANDLE;
        fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut c_void) -> i32;
        fn ReadFile(
            h_file: HANDLE,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
        fn CloseHandle(h_object: HANDLE) -> i32;
    }

    pub fn run_pipe_server(store: Arc<LogEventStore>, pipe_path: &str, stop: Arc<AtomicBool>) {
        let wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
        while !stop.load(Ordering::Relaxed) {
            unsafe {
                let h = CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    null_mut(),
                );
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let _ = ConnectNamedPipe(h, null_mut());
                if stop.load(Ordering::Relaxed) {
                    DisconnectNamedPipe(h);
                    CloseHandle(h);
                    break;
                }
                let mut accum = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let mut read_bytes = 0u32;
                    let ok = ReadFile(
                        h,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read_bytes,
                        null_mut(),
                    );
                    if ok == 0 || read_bytes == 0 {
                        break;
                    }
                    accum.extend_from_slice(&chunk[..read_bytes as usize]);
                    while let Some(nl) = accum.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = accum.drain(..=nl).collect();
                        let line = String::from_utf8_lossy(&line_bytes);
                        if !line.trim().is_empty() {
                            for evt in parse_payload(line.trim()) {
                                store.append(evt);
                            }
                        }
                    }
                }
                if !accum.is_empty() {
                    let line = String::from_utf8_lossy(&accum);
                    if !line.trim().is_empty() {
                        for evt in parse_payload(line.trim()) {
                            store.append(evt);
                        }
                    }
                }
                DisconnectNamedPipe(h);
                CloseHandle(h);
            }
        }
    }
}

// ============================================================================
// SERIAL / UART LOG INGESTOR (WINDOWS COM PORTS & UNIX TTY, 0 EXTERNAL CRATES)
// ============================================================================

pub fn parse_serial_spec(spec: &str, default_baud: u32) -> (String, u32) {
    let s = spec.trim();
    if let Some(idx) = s.rfind('@') {
        if let Ok(b) = s[idx + 1..].parse::<u32>() {
            if b >= 300 {
                return (s[..idx].trim().to_string(), b);
            }
        }
    }
    if !s.contains(":\\") {
        if let Some(idx) = s.rfind(':') {
            if let Ok(b) = s[idx + 1..].parse::<u32>() {
                if b >= 300 {
                    return (s[..idx].trim().to_string(), b);
                }
            }
        }
    }
    (s.to_string(), default_baud)
}

pub fn sanitize_serial_line(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\0' && c != '\r' && (c >= ' ' || c == '\t'))
        .collect()
}

pub fn ingest_serial_line(store: &LogEventStore, port_name: &str, baud_rate: u32, raw_line: &str) {
    let cleaned = sanitize_serial_line(raw_line);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return;
    }

    if trimmed.starts_with('{') || trimmed.starts_with('<') || trimmed.contains('=') {
        let parsed = parse_payload(trimmed);
        if !parsed.is_empty() {
            for mut e in parsed {
                e.properties
                    .entry("SerialPort".into())
                    .or_insert_with(|| JsonValue::Str(port_name.into()));
                e.properties
                    .entry("BaudRate".into())
                    .or_insert_with(|| JsonValue::Int(baud_rate as i64));
                if e.logger.is_empty() || e.logger == "Default" {
                    e.logger = format!("Serial.{port_name}");
                }
                store.append(e);
            }
            return;
        }
    }

    let upper = trimmed.to_ascii_uppercase();
    let level = if upper.contains("FATAL") || upper.contains("PANIC") {
        LogSeverity::Fatal
    } else if upper.contains("ERROR") || trimmed.starts_with("E (") {
        LogSeverity::Error
    } else if upper.contains("WARN") || trimmed.starts_with("W (") {
        LogSeverity::Warn
    } else if upper.contains("DEBUG") || trimmed.starts_with("D (") {
        LogSeverity::Debug
    } else if upper.contains("TRACE") || trimmed.starts_with("V (") {
        LogSeverity::Trace
    } else {
        LogSeverity::Info
    };

    let mut evt = LogEvent {
        level,
        logger: format!("Serial.{port_name}"),
        message: trimmed.to_string(),
        ..LogEvent::default()
    };
    evt.properties
        .insert("SerialPort".into(), JsonValue::Str(port_name.into()));
    evt.properties
        .insert("BaudRate".into(), JsonValue::Int(baud_rate as i64));
    store.append(evt);
}

pub fn ingest_serial_reader<R: BufRead>(
    store: &LogEventStore,
    port_name: &str,
    baud_rate: u32,
    reader: R,
) -> usize {
    let mut count = 0;
    for line in reader.lines().flatten() {
        let before = store.total_ingested();
        ingest_serial_line(store, port_name, baud_rate, &line);
        if store.total_ingested() > before {
            count += 1;
        }
    }
    count
}

pub struct SerialLogReader {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl SerialLogReader {
    pub fn start(store: Arc<LogEventStore>, port_name: &str, baud_rate: u32) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let port = port_name.to_string();

        #[cfg(windows)]
        let handle = {
            let h_file = win_serial::open_com_port(&port, baud_rate)?;
            thread::spawn(move || {
                win_serial::read_loop(h_file, store, &port, baud_rate, stop_c);
            })
        };

        #[cfg(not(windows))]
        let handle = {
            let flag = if cfg!(target_os = "macos") { "-f" } else { "-F" };
            let _ = std::process::Command::new("stty")
                .args([flag, &port, &baud_rate.to_string(), "cs8", "-cstopb", "-parenb", "raw", "-echo"])
                .status();
            let file = std::fs::File::open(&port)?;
            thread::spawn(move || {
                let mut reader = io::BufReader::new(file);
                let mut line = String::new();
                while !stop_c.load(Ordering::Relaxed) {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => thread::sleep(Duration::from_millis(25)),
                        Ok(_) => ingest_serial_line(&store, &port, baud_rate, &line),
                        Err(_) => break,
                    }
                }
            })
        };

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for SerialLogReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(windows)]
mod win_serial {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    type HANDLE = *mut c_void;
    pub struct SendHandle(HANDLE);
    unsafe impl Send for SendHandle {}

    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
    const GENERIC_READ: u32 = 0x80000000;
    const OPEN_EXISTING: u32 = 3;

    #[repr(C)]
    struct DCB {
        dcb_length: u32,
        baud_rate: u32,
        flags: u32,
        w_reserved: u16,
        xon_lim: u16,
        xoff_lim: u16,
        byte_size: u8,
        parity: u8,
        stop_bits: u8,
        xon_char: i8,
        xoff_char: i8,
        error_char: i8,
        eof_char: i8,
        evt_char: i8,
        w_reserved1: u16,
    }

    #[repr(C)]
    struct COMMTIMEOUTS {
        read_interval_timeout: u32,
        read_total_timeout_multiplier: u32,
        read_total_timeout_constant: u32,
        write_total_timeout_multiplier: u32,
        write_total_timeout_constant: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: HANDLE,
        ) -> HANDLE;
        fn GetCommState(h_file: HANDLE, lp_dcb: *mut DCB) -> i32;
        fn SetCommState(h_file: HANDLE, lp_dcb: *const DCB) -> i32;
        fn SetCommTimeouts(h_file: HANDLE, lp_comm_timeouts: *const COMMTIMEOUTS) -> i32;
        fn ReadFile(
            h_file: HANDLE,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: HANDLE) -> i32;
    }

    pub fn open_com_port(port: &str, baud_rate: u32) -> io::Result<SendHandle> {
        let path = if port.starts_with(r"\\.\") {
            port.to_string()
        } else {
            format!(r"\\.\{port}")
        };
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let h = CreateFileW(wide.as_ptr(), GENERIC_READ, 0, null_mut(), OPEN_EXISTING, 0, null_mut());
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut dcb: DCB = std::mem::zeroed();
            dcb.dcb_length = std::mem::size_of::<DCB>() as u32;
            if GetCommState(h, &mut dcb) != 0 {
                dcb.baud_rate = baud_rate;
                dcb.byte_size = 8;
                dcb.parity = 0;
                dcb.stop_bits = 0;
                SetCommState(h, &dcb);
            }
            let timeouts = COMMTIMEOUTS {
                read_interval_timeout: 50,
                read_total_timeout_multiplier: 0,
                read_total_timeout_constant: 200,
                write_total_timeout_multiplier: 0,
                write_total_timeout_constant: 0,
            };
            SetCommTimeouts(h, &timeouts);
            Ok(SendHandle(h))
        }
    }

    pub fn read_loop(handle: SendHandle, store: Arc<LogEventStore>, port: &str, baud: u32, stop: Arc<AtomicBool>) {
        let h = handle.0;
        let mut accum = Vec::new();
        let mut buf = [0u8; 1024];
        while !stop.load(Ordering::Relaxed) {
            let mut n = 0u32;
            let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut n, null_mut()) };
            if ok == 0 {
                break;
            }
            if n == 0 {
                continue;
            }
            accum.extend_from_slice(&buf[..n as usize]);
            while let Some(nl) = accum.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = accum.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&line_bytes);
                ingest_serial_line(&store, port, baud, &line);
            }
        }
        unsafe {
            CloseHandle(h);
        }
    }
}
