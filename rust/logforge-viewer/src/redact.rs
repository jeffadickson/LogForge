//! Zero-dependency PII & secret redaction pipeline with RFC 6234 SHA-256 & HMAC-SHA256.

use std::collections::BTreeMap;

use crate::json::JsonValue;
use crate::model::LogEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionMode {
    Erase,
    Mask,
    HmacHash,
}

impl Default for RedactionMode {
    fn default() -> Self {
        RedactionMode::Erase
    }
}

#[derive(Debug, Clone)]
pub struct RedactionConfig {
    pub enabled: bool,
    pub mode: RedactionMode,
    pub field_patterns: Vec<String>,
    pub scan_secrets_in_messages: bool,
    pub hmac_key: String,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: RedactionMode::Erase,
            field_patterns: [
                "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
                "authorization", "cookie", "credit_card", "creditcard", "ssn", "private_key",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            scan_secrets_in_messages: true,
            hmac_key: "logforge-default-redaction-key".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RedactionPipeline {
    config: RedactionConfig,
    hmac_key_bytes: Vec<u8>,
}

impl RedactionPipeline {
    pub fn new(config: RedactionConfig) -> Self {
        let key = if config.hmac_key.is_empty() {
            b"logforge-default-redaction-key".to_vec()
        } else {
            config.hmac_key.as_bytes().to_vec()
        };
        Self {
            config,
            hmac_key_bytes: key,
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn apply(&self, evt: &mut LogEvent) {
        if !self.config.enabled {
            return;
        }
        if self.config.scan_secrets_in_messages {
            evt.message = self.redact_message_text(&evt.message);
            if let Some(ref ex) = evt.exception {
                evt.exception = Some(self.redact_message_text(ex));
            }
        }
        if !evt.properties.is_empty() {
            let mut next = BTreeMap::new();
            for (k, v) in &evt.properties {
                next.insert(k.clone(), self.redact_prop(k, v));
            }
            evt.properties = next;
        }
    }

    fn redact_prop(&self, path: &str, val: &JsonValue) -> JsonValue {
        if self.matches_field_pattern(path) {
            let raw = match val {
                JsonValue::Str(s) => s.clone(),
                other => other.to_json_string(),
            };
            return JsonValue::Str(self.format_redacted(&raw));
        }

        match val {
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    let sub_path = format!("{path}.{k}");
                    out.insert(k.clone(), self.redact_prop(&sub_path, v));
                }
                JsonValue::Object(out)
            }
            JsonValue::Array(arr) => {
                JsonValue::Array(arr.iter().map(|v| self.redact_prop(path, v)).collect())
            }
            JsonValue::Str(s) if self.config.scan_secrets_in_messages => {
                JsonValue::Str(self.redact_message_text(s))
            }
            other => other.clone(),
        }
    }

    fn matches_field_pattern(&self, path: &str) -> bool {
        let leaf = path.rsplit('.').next().unwrap_or(path);
        for pat in &self.config.field_patterns {
            let p = pat.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(suffix) = p.strip_prefix("*.") {
                if leaf.eq_ignore_ascii_case(suffix)
                    || path
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
                {
                    return true;
                }
            } else if path.eq_ignore_ascii_case(p) || leaf.eq_ignore_ascii_case(p) {
                return true;
            }
        }
        false
    }

    pub fn redact_message_text(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let mut out = text.to_string();
        // Redact Bearer tokens
        out = self.redact_after_prefix(&out, "Bearer ");
        out = self.redact_after_prefix(&out, "bearer ");
        // Redact known token prefixes
        for prefix in ["sk-", "ghp_", "AKIA", "eyJ"] {
            out = self.redact_prefixed_tokens(&out, prefix);
        }
        // Redact key=value / key:value secrets
        for key in ["password=", "passwd=", "secret=", "api_key=", "apikey=", "token="] {
            out = self.redact_kv_secret(&out, key);
        }
        out
    }

    fn redact_after_prefix(&self, s: &str, prefix: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(pos) = rest.find(prefix) {
            out.push_str(&rest[..pos + prefix.len()]);
            let after = &rest[pos + prefix.len()..];
            let end = after
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '\'')
                .unwrap_or(after.len());
            if end > 0 {
                out.push_str(&self.format_redacted(&after[..end]));
            }
            rest = &after[end..];
        }
        out.push_str(rest);
        out
    }

    fn redact_prefixed_tokens(&self, s: &str, prefix: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(pos) = rest.find(prefix) {
            let valid_boundary = pos == 0
                || !rest[..pos]
                    .chars()
                    .last()
                    .map(|c| c.is_ascii_alphanumeric() || c == '_')
                    .unwrap_or(false);
            if !valid_boundary {
                out.push_str(&rest[..pos + prefix.len()]);
                rest = &rest[pos + prefix.len()..];
                continue;
            }
            let cand = &rest[pos..];
            let end = cand
                .find(|c: char| {
                    !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
                })
                .unwrap_or(cand.len());
            let tok = &cand[..end];
            let is_match = if prefix == "eyJ" {
                tok.len() > 20 && tok.matches('.').count() >= 2
            } else {
                tok.len() >= 16
            };
            if is_match {
                out.push_str(&rest[..pos]);
                out.push_str(&self.format_redacted(tok));
                rest = &cand[end..];
            } else {
                out.push_str(&rest[..pos + prefix.len()]);
                rest = &rest[pos + prefix.len()..];
            }
        }
        out.push_str(rest);
        out
    }

    fn redact_kv_secret(&self, s: &str, key_eq: &str) -> String {
        let lower = s.to_ascii_lowercase();
        let mut out = String::with_capacity(s.len());
        let mut idx = 0;
        while let Some(rel) = lower[idx..].find(key_eq) {
            let pos = idx + rel;
            out.push_str(&s[idx..pos + key_eq.len()]);
            let after = &s[pos + key_eq.len()..];
            let end = after
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '\'')
                .unwrap_or(after.len());
            if end > 0 {
                out.push_str(&self.format_redacted(&after[..end]));
            }
            idx = pos + key_eq.len() + end;
        }
        out.push_str(&s[idx..]);
        out
    }

    pub fn format_redacted(&self, raw: &str) -> String {
        match self.config.mode {
            RedactionMode::Erase => "[REDACTED]".to_string(),
            RedactionMode::Mask => {
                let chars: Vec<char> = raw.chars().collect();
                if chars.len() <= 4 {
                    "****".to_string()
                } else {
                    let tail: String = chars[chars.len() - 4..].iter().collect();
                    format!("***{tail}")
                }
            }
            RedactionMode::HmacHash => {
                let mac = hmac_sha256(&self.hmac_key_bytes, raw.as_bytes());
                let mut hex = String::with_capacity(16);
                for b in &mac[..8] {
                    hex.push_str(&format!("{b:02x}"));
                }
                format!("hmac:{hex}")
            }
        }
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(add[i]);
        }
    }

    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}
