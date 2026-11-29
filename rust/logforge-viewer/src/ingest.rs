//! TCP NDJSON/Chainsaw-XML listener, UDP listener, and rotating NDJSON file tailer.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::protocol::parse_payload;
use crate::store::LogEventStore;

pub struct TcpNdjsonListener {
    bound_port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TcpNdjsonListener {
    pub fn start(store: Arc<LogEventStore>, bind_ip: &str, port: u16) -> io::Result<Self> {
        let addr: SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound_port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("logforge-rs-tcp".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let s_clone = Arc::clone(&store);
                            let st_clone = Arc::clone(&stop_c);
                            thread::spawn(move || handle_tcp_client(stream, s_clone, st_clone));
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

fn handle_tcp_client(stream: TcpStream, store: Arc<LogEventStore>, stop: Arc<AtomicBool>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut reader = BufReader::new(stream);
    let mut xml_buf = String::new();
    let mut inside_xml = false;
    let mut line = String::new();

    while !stop.load(Ordering::Relaxed) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if inside_xml || trimmed.to_ascii_lowercase().starts_with("<log4j:event") {
                    xml_buf.push_str(&line);
                    inside_xml = true;
                    if trimmed.to_ascii_lowercase().contains("</log4j:event>") {
                        let events = parse_payload(&xml_buf);
                        if !events.is_empty() {
                            store.append_batch(events);
                        }
                        xml_buf.clear();
                        inside_xml = false;
                    }
                    continue;
                }
                let events = parse_payload(trimmed);
                if !events.is_empty() {
                    store.append_batch(events);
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
                                }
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
                let mut offset: u64 = 0;
                let mut remainder = String::new();
                while !stop_c.load(Ordering::Relaxed) {
                    if let Ok(meta) = fs::metadata(&path) {
                        if meta.len() < offset {
                            offset = 0;
                            remainder.clear();
                        }
                        if meta.len() > offset {
                            if let Ok(mut f) = File::open(&path) {
                                if f.seek(SeekFrom::Start(offset)).is_ok() {
                                    let mut chunk = String::new();
                                    if f.read_to_string(&mut chunk).is_ok() {
                                        offset += chunk.len() as u64;
                                        let combined = format!("{remainder}{chunk}");
                                        if let Some(last_nl) = combined.rfind('\n') {
                                            let complete = &combined[..=last_nl];
                                            remainder = combined[last_nl + 1..].to_string();
                                            let events = parse_payload(complete);
                                            if !events.is_empty() {
                                                store.append_batch(events);
                                            }
                                        } else {
                                            remainder = combined;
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
        let tcp = match tcp_port {
            Some(p) => Some(TcpNdjsonListener::start(Arc::clone(&store), bind_ip, p)?),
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
