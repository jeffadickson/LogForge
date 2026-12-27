//! Bounded TCP NDJSON/Chainsaw-XML listener, UDP listener, and rotating NDJSON file tailer.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::protocol::parse_payload;
use crate::store::LogEventStore;

pub const DEFAULT_MAX_LINE_BYTES: usize = 1_048_576; // 1 MiB
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

#[derive(Debug, Clone, Copy)]
pub struct TcpIngestOptions {
    pub max_line_bytes: usize,
    pub max_connections: usize,
}

impl Default for TcpIngestOptions {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

pub struct TcpNdjsonListener {
    bound_port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TcpNdjsonListener {
    pub fn start(store: Arc<LogEventStore>, bind_ip: &str, port: u16) -> io::Result<Self> {
        Self::start_with_options(store, bind_ip, port, TcpIngestOptions::default())
    }

    pub fn start_with_options(
        store: Arc<LogEventStore>,
        bind_ip: &str,
        port: u16,
        options: TcpIngestOptions,
    ) -> io::Result<Self> {
        let addr: SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound_port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let max_line = options.max_line_bytes.max(256);
        let max_conns = options.max_connections.max(1);

        let handle = thread::Builder::new()
            .name("logforge-rs-tcp".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                            if prev >= max_conns {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                store.inc_dropped_connections();
                                drop(stream);
                                continue;
                            }
                            let s_clone = Arc::clone(&store);
                            let st_clone = Arc::clone(&stop_c);
                            let conns_clone = Arc::clone(&active_conns);
                            thread::spawn(move || {
                                handle_tcp_client(stream, s_clone, st_clone, conns_clone, max_line);
                            });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;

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

impl Drop for TcpNdjsonListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ActiveTcpGuard<'a> {
    store: &'a LogEventStore,
    local_count: &'a AtomicUsize,
}

impl<'a> Drop for ActiveTcpGuard<'a> {
    fn drop(&mut self) {
        self.local_count.fetch_sub(1, Ordering::AcqRel);
        self.store.dec_active_tcp();
    }
}

enum BoundedLine {
    Data(String),
    Oversized,
    Eof,
}

fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
    stop: &AtomicBool,
) -> io::Result<BoundedLine> {
    let mut buf = Vec::with_capacity(1024);
    let mut oversized = false;

    while !stop.load(Ordering::Relaxed) {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if buf.is_empty() && !oversized {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "idle read timeout"));
                }
                continue;
            }
            Err(e) => return Err(e),
        };

        if avail.is_empty() {
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Data(String::from_utf8_lossy(&buf).into_owned()));
        }

        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized {
                if buf.len() + nl_pos > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&avail[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Data(String::from_utf8_lossy(&buf).into_owned()));
        }

        let len = avail.len();
        if !oversized {
            if buf.len() + len > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }

    Ok(BoundedLine::Eof)
}

fn handle_tcp_client(
    stream: TcpStream,
    store: Arc<LogEventStore>,
    stop: Arc<AtomicBool>,
    local_conns: Arc<AtomicUsize>,
    max_line_bytes: usize,
) {
    store.inc_active_tcp();
    let _guard = ActiveTcpGuard {
        store: &store,
        local_count: &local_conns,
    };

    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut reader = BufReader::with_capacity(16384, stream);
    let mut xml_buf = String::new();
    let mut inside_xml = false;

    while !stop.load(Ordering::Relaxed) {
        match read_bounded_line(&mut reader, max_line_bytes, &stop) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::Oversized) => {
                store.inc_dropped_oversized();
                xml_buf.clear();
                inside_xml = false;
                continue;
            }
            Ok(BoundedLine::Data(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if inside_xml || trimmed.to_ascii_lowercase().starts_with("<log4j:event") {
                    if xml_buf.len() + line.len() + 1 > max_line_bytes {
                        store.inc_dropped_oversized();
                        xml_buf.clear();
                        inside_xml = false;
                        continue;
                    }
                    xml_buf.push_str(&line);
                    xml_buf.push('\n');
                    inside_xml = true;
                    if trimmed.to_ascii_lowercase().contains("</log4j:event>") {
                        let events = parse_payload(&xml_buf);
                        if !events.is_empty() {
                            store.append_batch(events);
                        } else {
                            store.inc_dropped_parse_errors();
                        }
                        xml_buf.clear();
                        inside_xml = false;
                    }
                    continue;
                }
                let events = parse_payload(trimmed);
                if !events.is_empty() {
                    store.append_batch(events);
                } else {
                    store.inc_dropped_parse_errors();
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    if !xml_buf.trim().is_empty() {
        let events = parse_payload(&xml_buf);
        if !events.is_empty() {
            store.append_batch(events);
        } else {
            store.inc_dropped_parse_errors();
        }
    }
}

pub struct UdpLogListener {
    bound_port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UdpLogListener {
    pub fn start(store: Arc<LogEventStore>, bind_ip: &str, port: u16) -> io::Result<Self> {
        let addr: SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let sock = UdpSocket::bind(addr)?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let bound_port = sock.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("logforge-rs-udp".to_string())
            .spawn(move || {
                let mut buf = [0u8; 65536];
                while !stop_c.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, _)) => {
                            if let Ok(text) = std::str::from_utf8(&buf[..n]) {
                                let events = parse_payload(text);
                                if !events.is_empty() {
                                    store.append_batch(events);
                                } else if !text.trim().is_empty() {
                                    store.inc_dropped_parse_errors();
                                }
                            } else {
                                store.inc_dropped_parse_errors();
                            }
                        }
                        Err(ref e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            })?;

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

impl Drop for UdpLogListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub struct NdjsonFileTailer {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl NdjsonFileTailer {
    pub fn start(store: Arc<LogEventStore>, path: PathBuf) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("logforge-rs-tail".to_string())
            .spawn(move || {
                let mut offsets: std::collections::HashMap<PathBuf, u64> = std::collections::HashMap::new();
                let mut remainders: std::collections::HashMap<PathBuf, String> = std::collections::HashMap::new();
                let mut gz_lengths: std::collections::HashMap<PathBuf, u64> = std::collections::HashMap::new();

                while !stop_c.load(Ordering::Relaxed) {
                    let targets = resolve_tail_targets(&path);
                    for target in targets {
                        let lower = target.to_string_lossy().to_ascii_lowercase();
                        if lower.ends_with(".gz") {
                            if let Ok(meta) = fs::metadata(&target) {
                                let len = meta.len();
                                let prev = gz_lengths.get(&target).copied().unwrap_or(u64::MAX);
                                if len > 0 && len != prev {
                                    gz_lengths.insert(target.clone(), len);
                                    if let Ok(raw) = fs::read(&target) {
                                        if let Ok(decomp) = crate::gzip::gzip_decompress(&raw, crate::gzip::DEFAULT_MAX_DECOMPRESSED_BYTES) {
                                            let text = String::from_utf8_lossy(&decomp);
                                            let events = parse_payload(&text);
                                            if !events.is_empty() {
                                                store.append_batch(events);
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }

                        if let Ok(meta) = fs::metadata(&target) {
                            let offset = offsets.entry(target.clone()).or_insert(0);
                            let remainder = remainders.entry(target.clone()).or_default();
                            if meta.len() < *offset {
                                *offset = 0;
                                remainder.clear();
                            }
                            if meta.len() > *offset {
                                if let Ok(mut f) = File::open(&target) {
                                    if f.seek(SeekFrom::Start(*offset)).is_ok() {
                                        let mut chunk = String::new();
                                        if f.read_to_string(&mut chunk).is_ok() {
                                            *offset += chunk.len() as u64;
                                            let combined = format!("{remainder}{chunk}");
                                            if let Some(last_nl) = combined.rfind('\n') {
                                                let complete = &combined[..=last_nl];
                                                *remainder = combined[last_nl + 1..].to_string();
                                                let events = parse_payload(complete);
                                                if !events.is_empty() {
                                                    store.append_batch(events);
                                                }
                                            } else {
                                                *remainder = combined;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(120));
                }
            })?;

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

fn resolve_tail_targets(spec: &Path) -> Vec<PathBuf> {
    let s = spec.to_string_lossy();
    if s.contains('*') || s.contains('?') {
        let dir = spec.parent().unwrap_or_else(|| Path::new("."));
        let pat = spec.file_name().and_then(|x| x.to_str()).unwrap_or("*").to_ascii_lowercase();
        let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
        let mut out: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|x| x.to_str())
                        .map(|n| simple_glob_match(&n.to_ascii_lowercase(), &pat))
                        .unwrap_or(false)
            })
            .collect();
        out.sort();
        return out;
    }
    if spec.is_dir() {
        let Ok(rd) = fs::read_dir(spec) else { return Vec::new() };
        let mut out: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                if !p.is_file() {
                    return false;
                }
                let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                n.ends_with(".ndjson") || n.ends_with(".log") || n.ends_with(".gz")
            })
            .collect();
        out.sort();
        return out;
    }
    vec![spec.to_path_buf()]
}

fn simple_glob_match(text: &str, pat: &str) -> bool {
    let tb = text.as_bytes();
    let pb = pat.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == b'?' || pb[pi] == tb[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

impl Drop for NdjsonFileTailer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub struct IngestService {
    tcp: Option<TcpNdjsonListener>,
    udp: Option<UdpLogListener>,
    _tailers: Vec<NdjsonFileTailer>,
}

impl IngestService {
    pub fn start(
        store: Arc<LogEventStore>,
        bind_ip: &str,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        tail_files: &[PathBuf],
    ) -> io::Result<Self> {
        Self::start_with_options(
            store,
            bind_ip,
            tcp_port,
            udp_port,
            tail_files,
            TcpIngestOptions::default(),
        )
    }

    pub fn start_with_options(
        store: Arc<LogEventStore>,
        bind_ip: &str,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        tail_files: &[PathBuf],
        tcp_options: TcpIngestOptions,
    ) -> io::Result<Self> {
        let tcp = match tcp_port {
            Some(p) => Some(TcpNdjsonListener::start_with_options(
                Arc::clone(&store),
                bind_ip,
                p,
                tcp_options,
            )?),
            None => None,
        };
        let udp = match udp_port {
            Some(p) => Some(UdpLogListener::start(Arc::clone(&store), bind_ip, p)?),
            None => None,
        };
        let mut tailers = Vec::new();
        for path in tail_files {
            tailers.push(NdjsonFileTailer::start(Arc::clone(&store), path.clone())?);
        }
        Ok(Self {
            tcp,
            udp,
            _tailers: tailers,
        })
    }

    pub fn tcp_port(&self) -> Option<u16> {
        self.tcp.as_ref().map(|t| t.bound_port())
    }

    pub fn udp_port(&self) -> Option<u16> {
        self.udp.as_ref().map(|u| u.bound_port())
    }
}
