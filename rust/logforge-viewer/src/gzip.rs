//! Zero-dependency RFC 1951 (DEFLATE) and RFC 1952 (GZip) compression & decompression.
//! Encoder: LZ77 hash-chain + Fixed Huffman (BTYPE=1).
//! Decoder: Full inflate supporting Stored (0), Fixed Huffman (1), and Dynamic Huffman (2)
//! so `.NET` `GZipStream`/`ZipArchive` and Python `gzip`/`zipfile` payloads interoperate cleanly.

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ============================================================================
// ENCODER (LZ77 + Fixed Huffman BTYPE=1)
// ============================================================================

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    bits: u32,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn write_bits_lsb(&mut self, val: u32, count: u32) {
        self.buf |= (val as u64) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }

    #[inline]
    fn write_bits_msb(&mut self, val: u32, count: u32) {
        let mut rev = 0u32;
        let mut v = val;
        for _ in 0..count {
            rev = (rev << 1) | (v & 1);
            v >>= 1;
        }
        self.write_bits_lsb(rev, count);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
        }
        self.out
    }
}

#[inline]
fn write_fixed_litlen(bw: &mut BitWriter, sym: u16) {
    if sym <= 143 {
        bw.write_bits_msb(0x30 + sym as u32, 8);
    } else if sym <= 255 {
        bw.write_bits_msb(0x190 + (sym as u32 - 144), 9);
    } else if sym <= 279 {
        bw.write_bits_msb(sym as u32 - 256, 7);
    } else {
        bw.write_bits_msb(0xC0 + (sym as u32 - 280), 8);
    }
}

#[inline]
fn write_len_dist(bw: &mut BitWriter, len: usize, dist: usize) {
    // Length symbol 257..=285
    let mut l_idx = 0usize;
    for i in (0..LENGTH_BASE.len()).rev() {
        if len >= LENGTH_BASE[i] as usize {
            l_idx = i;
            break;
        }
    }
    write_fixed_litlen(bw, (257 + l_idx) as u16);
    let l_extra = LENGTH_EXTRA[l_idx];
    if l_extra > 0 {
        bw.write_bits_lsb((len - LENGTH_BASE[l_idx] as usize) as u32, l_extra as u32);
    }

    // Distance symbol 0..=29
    let mut d_idx = 0usize;
    for i in (0..DIST_BASE.len()).rev() {
        if dist >= DIST_BASE[i] as usize {
            d_idx = i;
            break;
        }
    }
    bw.write_bits_msb(d_idx as u32, 5);
    let d_extra = DIST_EXTRA[d_idx];
    if d_extra > 0 {
        bw.write_bits_lsb((dist - DIST_BASE[d_idx] as usize) as u32, d_extra as u32);
    }
}

#[inline]
fn hash3(b: &[u8], i: usize) -> usize {
    let v = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | (b[i + 2] as usize);
    ((v.wrapping_mul(2654435761)) >> 19) & 0x1FFF
}

pub fn deflate_compress(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(data.len() / 2 + 16);
    // BFINAL=1, BTYPE=01 (Fixed Huffman)
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);

    const HASH_SIZE: usize = 8192;
    const WIN_SIZE: usize = 32768;
    const WIN_MASK: usize = WIN_SIZE - 1;
    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; WIN_SIZE];

    let n = data.len();
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if i + 3 <= n {
            let h = hash3(data, i);
            let mut cand = head[h];
            let mut steps = 0usize;
            let max_len = (n - i).min(258);
            while cand != usize::MAX && i > cand && (i - cand) <= WIN_SIZE && steps < 16 {
                let mut m = 0usize;
                while m < max_len && data[cand + m] == data[i + m] {
                    m += 1;
                }
                if m >= 3 && m > best_len {
                    best_len = m;
                    best_dist = i - cand;
                    if best_len >= 64 {
                        break;
                    }
                }
                let next_c = prev[cand & WIN_MASK];
                if next_c >= cand {
                    break;
                }
                cand = next_c;
                steps += 1;
            }
            prev[i & WIN_MASK] = head[h];
            head[h] = i;
        }

        if best_len >= 3 {
            write_len_dist(&mut bw, best_len, best_dist);
            let end = (i + best_len).min(n);
            for k in (i + 1)..end {
                if k + 3 <= n {
                    let h = hash3(data, k);
                    prev[k & WIN_MASK] = head[h];
                    head[h] = k;
                }
            }
            i += best_len;
        } else {
            write_fixed_litlen(&mut bw, data[i] as u16);
            i += 1;
        }
    }

    // End-of-block symbol 256
    write_fixed_litlen(&mut bw, 256);
    bw.finish()
}

pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = deflate_compress(data);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    // RFC 1952 header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=255 (unknown)
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

// ============================================================================
// DECODER (Stored BTYPE=0, Fixed Huffman BTYPE=1, Dynamic Huffman BTYPE=2)
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, needed: u32) -> Result<(), String> {
        while self.bits < needed {
            if self.pos >= self.data.len() {
                return Err("Unexpected end of DEFLATE stream.".into());
            }
            self.buf |= (self.data[self.pos] as u64) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, count: u32) -> Result<u32, String> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure_bits(count)?;
        let mask = (1u64 << count) - 1;
        let val = (self.buf & mask) as u32;
        self.buf >>= count;
        self.bits -= count;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bits & 7;
        if discard > 0 {
            self.buf >>= discard;
            self.bits -= discard;
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        self.align_to_byte();
        let mut out = Vec::with_capacity(len);
        while out.len() < len && self.bits >= 8 {
            out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
        let rem = len - out.len();
        if self.pos + rem > self.data.len() {
            return Err("Unexpected end of stored DEFLATE block.".into());
        }
        out.extend_from_slice(&self.data[self.pos..self.pos + rem]);
        self.pos += rem;
        Ok(out)
    }

    fn bytes_consumed(&self) -> usize {
        self.pos - ((self.bits as usize) / 8)
    }
}

struct HuffTable {
    max_bits: u8,
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        for &l in lengths {
            if l > 15 {
                return Err("Huffman code length exceeds 15 bits.".into());
            }
            if l > 0 {
                counts[l as usize] += 1;
                if l > max_bits {
                    max_bits = l;
                }
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                max_bits: 0,
                counts,
                symbols: Vec::new(),
            });
        }
        let mut offsets = [0usize; 16];
        let mut sum = 0usize;
        for bits in 1..=15 {
            offsets[bits] = sum;
            sum += counts[bits] as usize;
        }
        let mut symbols = vec![0u16; sum];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize];
                symbols[idx] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self {
            max_bits,
            counts,
            symbols,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        if self.max_bits == 0 {
            return Err("Empty Huffman table.".into());
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=self.max_bits {
            let bit = br.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len as usize] as i32;
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("Invalid Huffman code in DEFLATE stream.".into())
    }
}

fn build_fixed_tables() -> Result<(HuffTable, HuffTable), String> {
    let mut lit_lens = [0u8; 288];
    for l in &mut lit_lens[0..=143] {
        *l = 8;
    }
    for l in &mut lit_lens[144..=255] {
        *l = 9;
    }
    for l in &mut lit_lens[256..=279] {
        *l = 7;
    }
    for l in &mut lit_lens[280..=287] {
        *l = 8;
    }
    let dist_lens = [5u8; 32];
    Ok((
        HuffTable::from_lengths(&lit_lens)?,
        HuffTable::from_lengths(&dist_lens)?,
    ))
}

fn build_dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffTable, HuffTable), String> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("Invalid dynamic Huffman table dimensions.".into());
    }

    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffTable::from_lengths(&cl_lens)?;

    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                if lens.is_empty() {
                    return Err("Repeat code 16 with no previous length.".into());
                }
                let repeat = br.read_bits(2)? as usize + 3;
                let prev = *lens.last().unwrap();
                for _ in 0..repeat {
                    if lens.len() >= total {
                        break;
                    }
                    lens.push(prev);
                }
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                for _ in 0..repeat {
                    if lens.len() >= total {
                        break;
                    }
                    lens.push(0);
                }
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                for _ in 0..repeat {
                    if lens.len() >= total {
                        break;
                    }
                    lens.push(0);
                }
            }
            _ => return Err("Invalid code-length symbol.".into()),
        }
    }

    let lit_table = HuffTable::from_lengths(&lens[..hlit])?;
    let dist_table = HuffTable::from_lengths(&lens[hlit..])?;
    Ok((lit_table, dist_table))
}

fn inflate_huffman_block(
    br: &mut BitReader<'_>,
    lit_table: &HuffTable,
    dist_table: &HuffTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), String> {
    loop {
        let sym = lit_table.decode(br)?;
        if sym < 256 {
            if out.len() >= max_output {
                return Err("DEFLATE output exceeds maximum allowed size.".into());
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else if sym <= 285 {
            let l_idx = (sym - 257) as usize;
            let len = LENGTH_BASE[l_idx] as usize + br.read_bits(LENGTH_EXTRA[l_idx] as u32)? as usize;
            let d_sym = dist_table.decode(br)? as usize;
            if d_sym >= DIST_BASE.len() {
                return Err("Invalid DEFLATE distance symbol.".into());
            }
            let dist = DIST_BASE[d_sym] as usize + br.read_bits(DIST_EXTRA[d_sym] as u32)? as usize;
            if dist == 0 || dist > out.len() {
                return Err("Invalid DEFLATE back-reference distance.".into());
            }
            if out.len().saturating_add(len) > max_output {
                return Err("DEFLATE output exceeds maximum allowed size.".into());
            }
            for _ in 0..len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        } else {
            return Err("Invalid DEFLATE literal/length symbol.".into());
        }
    }
}

pub fn deflate_decompress_with_pos(data: &[u8], max_output: usize) -> Result<(Vec<u8>, usize), String> {
    let mut br = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_to_byte();
                let hdr = br.read_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err("Corrupt stored DEFLATE block length.".into());
                }
                if out.len().saturating_add(len as usize) > max_output {
                    return Err("DEFLATE output exceeds maximum allowed size.".into());
                }
                let raw = br.read_bytes(len as usize)?;
                out.extend_from_slice(&raw);
            }
            1 => {
                let (lt, dt) = build_fixed_tables()?;
                inflate_huffman_block(&mut br, &lt, &dt, &mut out, max_output)?;
            }
            2 => {
                let (lt, dt) = build_dynamic_tables(&mut br)?;
                inflate_huffman_block(&mut br, &lt, &dt, &mut out, max_output)?;
            }
            _ => return Err("Reserved DEFLATE block type 3.".into()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok((out, br.bytes_consumed()))
}

pub fn deflate_decompress(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    deflate_decompress_with_pos(data, max_output).map(|(v, _)| v)
}

pub fn gzip_decompress(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    if data.is_empty() {
        return Err("Empty GZip input.".into());
    }
    while offset < data.len() {
        let rem = &data[offset..];
        if rem.len() < 18 || rem[0] != 0x1F || rem[1] != 0x8B || rem[2] != 0x08 {
            return Err("Invalid GZip header.".into());
        }
        let flg = rem[3];
        let mut p = 10usize;
        if (flg & 0x04) != 0 {
            // FEXTRA
            if p + 2 > rem.len() {
                return Err("Truncated GZip FEXTRA header.".into());
            }
            let xlen = u16::from_le_bytes([rem[p], rem[p + 1]]) as usize;
            p += 2 + xlen;
        }
        if (flg & 0x08) != 0 {
            // FNAME
            while p < rem.len() && rem[p] != 0 {
                p += 1;
            }
            p += 1;
        }
        if (flg & 0x10) != 0 {
            // FCOMMENT
            while p < rem.len() && rem[p] != 0 {
                p += 1;
            }
            p += 1;
        }
        if (flg & 0x02) != 0 {
            // FHCRC
            p += 2;
        }
        if p >= rem.len() {
            return Err("Truncated GZip header.".into());
        }

        let remaining_cap = max_output.saturating_sub(out.len());
        let (member, consumed) = deflate_decompress_with_pos(&rem[p..], remaining_cap)?;
        let trailer_pos = p + consumed;
        if trailer_pos + 8 > rem.len() {
            return Err("Truncated GZip trailer.".into());
        }
        let expected_crc = u32::from_le_bytes(rem[trailer_pos..trailer_pos + 4].try_into().unwrap());
        let expected_size = u32::from_le_bytes(rem[trailer_pos + 4..trailer_pos + 8].try_into().unwrap());
        let actual_crc = crc32(&member);
        if actual_crc != expected_crc {
            return Err(format!(
                "GZip CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})."
            ));
        }
        if (member.len() as u32) != expected_size {
            return Err("GZip ISIZE mismatch.".into());
        }
        out.extend_from_slice(&member);
        offset += trailer_pos + 8;
        if offset < data.len() && !(data[offset] == 0x1F && offset + 1 < data.len() && data[offset + 1] == 0x8B) {
            break;
        }
    }
    Ok(out)
}
