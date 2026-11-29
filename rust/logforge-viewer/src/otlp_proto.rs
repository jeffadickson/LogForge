//! Zero-dependency Protobuf binary wire decoder for OpenTelemetry ExportLogsServiceRequest
//! (`POST /v1/logs` with `application/x-protobuf` and OTLP/gRPC Export frames).

use std::collections::BTreeMap;

use crate::json::JsonValue;
use crate::model::{default_machine_name, epoch_ms_to_iso, LogEvent, LogSeverity};

const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
const WIRE_BYTES: u64 = 2;
const WIRE_FIXED32: u64 = 5;

pub const EMPTY_GRPC_RESPONSE: [u8; 5] = [0, 0, 0, 0, 0];

pub fn unwrap_grpc_frame(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 5 || frame[0] != 0 {
        return None;
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if 5usize.saturating_add(len) > frame.len() {
        return None;
    }
    Some(&frame[5..5 + len])
}

pub fn parse_otlp_protobuf(payload: &[u8]) -> Result<Vec<LogEvent>, String> {
    let mut out = Vec::new();
    let mut r = ProtoReader::new(payload);
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            let rl = r.read_bytes()?;
            parse_resource_logs(rl, &mut out)?;
        } else {
            r.skip(wire)?;
        }
    }
    Ok(out)
}

fn parse_resource_logs(data: &[u8], out: &mut Vec<LogEvent>) -> Result<(), String> {
    let mut res_props = BTreeMap::new();
    let mut pass1 = ProtoReader::new(data);
    while let Some((field, wire)) = pass1.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            parse_resource(pass1.read_bytes()?, &mut res_props)?;
        } else {
            pass1.skip(wire)?;
        }
    }

    let mut pass2 = ProtoReader::new(data);
    while let Some((field, wire)) = pass2.read_tag()? {
        if field == 2 && wire == WIRE_BYTES {
            parse_scope_logs(pass2.read_bytes()?, &res_props, out)?;
        } else {
            pass2.skip(wire)?;
        }
    }
    Ok(())
}

fn parse_resource(data: &[u8], props: &mut BTreeMap<String, JsonValue>) -> Result<(), String> {
    let mut r = ProtoReader::new(data);
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            parse_kv(r.read_bytes()?, props)?;
        } else {
            r.skip(wire)?;
        }
    }
    Ok(())
}

fn parse_scope_logs(
    data: &[u8],
    res_props: &BTreeMap<String, JsonValue>,
    out: &mut Vec<LogEvent>,
) -> Result<(), String> {
    let mut scope_name = "OTLP".to_string();
    let mut pass1 = ProtoReader::new(data);
    while let Some((field, wire)) = pass1.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            if let Some(name) = parse_scope_name(pass1.read_bytes()?)? {
                if !name.trim().is_empty() {
                    scope_name = name;
                }
            }
        } else {
            pass1.skip(wire)?;
        }
    }

    let mut pass2 = ProtoReader::new(data);
    while let Some((field, wire)) = pass2.read_tag()? {
        if field == 2 && wire == WIRE_BYTES {
            out.push(parse_log_record(pass2.read_bytes()?, &scope_name, res_props)?);
        } else {
            pass2.skip(wire)?;
        }
    }
    Ok(())
}

fn parse_scope_name(data: &[u8]) -> Result<Option<String>, String> {
    let mut r = ProtoReader::new(data);
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            let b = r.read_bytes()?;
            return Ok(Some(String::from_utf8_lossy(b).into_owned()));
        } else {
            r.skip(wire)?;
        }
    }
    Ok(None)
}

fn parse_log_record(
    data: &[u8],
    scope_name: &str,
    res_props: &BTreeMap<String, JsonValue>,
) -> Result<LogEvent, String> {
    let mut evt = LogEvent {
        logger: scope_name.to_string(),
        properties: res_props.clone(),
        ..LogEvent::default()
    };

    let mut nanos: u64 = 0;
    let mut observed_nanos: u64 = 0;
    let mut sev_num: i64 = 0;
    let mut sev_text: Option<String> = None;

    let mut r = ProtoReader::new(data);
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WIRE_FIXED64) => nanos = r.read_fixed64()?,
            (11, WIRE_FIXED64) => observed_nanos = r.read_fixed64()?,
            (2, WIRE_VARINT) => sev_num = r.read_varint()? as i64,
            (3, WIRE_BYTES) => {
                sev_text = Some(String::from_utf8_lossy(r.read_bytes()?).into_owned());
            }
            (5, WIRE_BYTES) => {
                evt.message = parse_any_value(r.read_bytes()?)?.to_display_string();
            }
            (6, WIRE_BYTES) => {
                parse_kv(r.read_bytes()?, &mut evt.properties)?;
            }
            (9, WIRE_BYTES) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    evt.properties.insert("TraceId".into(), JsonValue::Str(to_hex(b)));
                }
            }
            (10, WIRE_BYTES) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    evt.properties.insert("SpanId".into(), JsonValue::Str(to_hex(b)));
                }
            }
            _ => r.skip(wire)?,
        }
    }

    let chosen_nanos = if nanos > 0 { nanos } else { observed_nanos };
    if chosen_nanos > 0 {
        let ms = (chosen_nanos / 1_000_000) as i64;
        evt.timestamp_epoch_ms = ms;
        evt.timestamp_utc = epoch_ms_to_iso(ms);
    }

    if let Some(ref st) = sev_text {
        evt.level = LogSeverity::parse(st).unwrap_or(LogSeverity::Info);
    } else if sev_num > 0 {
        evt.level = match sev_num {
            ..=4 => LogSeverity::Trace,
            5..=8 => LogSeverity::Debug,
            9..=12 => LogSeverity::Info,
            13..=16 => LogSeverity::Warn,
            17..=20 => LogSeverity::Error,
            _ => LogSeverity::Fatal,
        };
    }

    if let Some(r_id) = evt.properties.get("run.id") {
        evt.run_id = Some(r_id.to_display_string());
    }
    if let Some(h) = evt.properties.get("host.name") {
        evt.machine = h.to_display_string();
    } else if evt.machine.trim().is_empty() {
        evt.machine = default_machine_name();
    }
    if let Some(s) = evt.properties.get("service.name") {
        evt.application = Some(s.to_display_string());
    }

    Ok(evt.normalize_promoted_fields())
}

fn parse_kv(data: &[u8], target: &mut BTreeMap<String, JsonValue>) -> Result<(), String> {
    let mut key: Option<String> = None;
    let mut val = JsonValue::Null;
    let mut r = ProtoReader::new(data);
    while let Some((field, wire)) = r.read_tag()? {
        if field == 1 && wire == WIRE_BYTES {
            key = Some(String::from_utf8_lossy(r.read_bytes()?).into_owned());
        } else if field == 2 && wire == WIRE_BYTES {
            val = parse_any_value(r.read_bytes()?)?;
        } else {
            r.skip(wire)?;
        }
    }
    if let Some(k) = key {
        if !k.trim().is_empty() {
            target.insert(k, val);
        }
    }
    Ok(())
}

fn parse_any_value(data: &[u8]) -> Result<JsonValue, String> {
    let mut r = ProtoReader::new(data);
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WIRE_BYTES) => {
                return Ok(JsonValue::Str(String::from_utf8_lossy(r.read_bytes()?).into_owned()));
            }
            (2, WIRE_VARINT) => return Ok(JsonValue::Bool(r.read_varint()? != 0)),
            (3, WIRE_VARINT) => return Ok(JsonValue::Int(r.read_varint()? as i64)),
            (4, WIRE_FIXED64) => return Ok(JsonValue::Float(f64::from_bits(r.read_fixed64()?))),
            (5, WIRE_BYTES) => {
                let mut arr = Vec::new();
                let mut sub = ProtoReader::new(r.read_bytes()?);
                while let Some((sf, sw)) = sub.read_tag()? {
                    if sf == 1 && sw == WIRE_BYTES {
                        arr.push(parse_any_value(sub.read_bytes()?)?);
                    } else {
                        sub.skip(sw)?;
                    }
                }
                return Ok(JsonValue::Array(arr));
            }
            (6, WIRE_BYTES) => {
                let mut map = BTreeMap::new();
                let mut sub = ProtoReader::new(r.read_bytes()?);
                while let Some((sf, sw)) = sub.read_tag()? {
                    if sf == 1 && sw == WIRE_BYTES {
                        parse_kv(sub.read_bytes()?, &mut map)?;
                    } else {
                        sub.skip(sw)?;
                    }
                }
                return Ok(JsonValue::Object(map));
            }
            (7, WIRE_BYTES) => return Ok(JsonValue::Str(to_hex(r.read_bytes()?))),
            _ => r.skip(wire)?,
        }
    }
    Ok(JsonValue::Null)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u64)>, String> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let field = (tag >> 3) as u32;
        let wire = tag & 0x07;
        if field == 0 {
            return Err("Invalid protobuf field number 0".into());
        }
        Ok(Some((field, wire)))
    }

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut res = 0u64;
        let mut shift = 0u32;
        while shift < 64 {
            if self.pos >= self.buf.len() {
                return Err("Truncated protobuf varint".into());
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            res |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(res);
            }
            shift += 7;
        }
        Err("Malformed protobuf varint (>10 bytes)".into())
    }

    fn read_fixed64(&mut self) -> Result<u64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err("Truncated protobuf fixed64".into());
        }
        let b = &self.buf[self.pos..self.pos + 8];
        self.pos += 8;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len_u = self.read_varint()?;
        let rem = (self.buf.len() - self.pos) as u64;
        if len_u > rem {
            return Err("Truncated protobuf length-delimited field".into());
        }
        let len = len_u as usize;
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn skip(&mut self, wire: u64) -> Result<(), String> {
        match wire {
            WIRE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_FIXED64 => {
                if self.pos + 8 > self.buf.len() {
                    return Err("Truncated protobuf fixed64 skip".into());
                }
                self.pos += 8;
                Ok(())
            }
            WIRE_BYTES => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WIRE_FIXED32 => {
                if self.pos + 4 > self.buf.len() {
                    return Err("Truncated protobuf fixed32 skip".into());
                }
                self.pos += 4;
                Ok(())
            }
            other => Err(format!("Unsupported protobuf wire type {other}")),
        }
    }
}
