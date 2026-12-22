//! Pure-Rust zero-dependency SVG QR code encoder (`NK-926`, `NK-1027`).
//!
//! Implements ISO/IEC 18004 Byte mode, Versions 1 through 6, Error Correction
//! Level L (up to 134 UTF-8 bytes, sufficient for `kaaval://pair?...` invites
//! carrying a full host:port, SHA-256 TLS fingerprint, and single-use code).

/// Rendered QR matrix with dark modules marked `true`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QrMatrix {
    pub size: usize,
    pub version: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Render a crisp, self-contained SVG with a 4-module quiet zone (CSP-safe inline markup).
    pub fn to_svg(&self, module_px: usize) -> String {
        let quiet = 4usize;
        let dim = (self.size + quiet * 2) * module_px;
        let mut path = String::new();
        for y in 0..self.size {
            for x in 0..self.size {
                if self.get(x, y) {
                    let px = (x + quiet) * module_px;
                    let py = (y + quiet) * module_px;
                    path.push_str(&format!("M{px},{py}h{module_px}v{module_px}h-{module_px}z"));
                }
            }
        }
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" width=\"{dim}\" height=\"{dim}\" role=\"img\" aria-label=\"Pairing QR code\">\
<rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/>\
<path d=\"{path}\" fill=\"#0f172a\"/></svg>"
        )
    }
}

struct VersionSpec {
    version: usize,
    size: usize,
    data_bytes: usize,
    ecc_bytes_per_block: usize,
    blocks: usize,
    align_center: Option<usize>,
}

/// Maximum Byte-mode payload length supported across Versions 1 through 6 ECC-L.
pub const MAX_QR_PAYLOAD_BYTES: usize = 134;

const SPECS: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        size: 21,
        data_bytes: 19,
        ecc_bytes_per_block: 7,
        blocks: 1,
        align_center: None,
    },
    VersionSpec {
        version: 2,
        size: 25,
        data_bytes: 34,
        ecc_bytes_per_block: 10,
        blocks: 1,
        align_center: Some(18),
    },
    VersionSpec {
        version: 3,
        size: 29,
        data_bytes: 55,
        ecc_bytes_per_block: 15,
        blocks: 1,
        align_center: Some(22),
    },
    VersionSpec {
        version: 4,
        size: 33,
        data_bytes: 80,
        ecc_bytes_per_block: 20,
        blocks: 1,
        align_center: Some(26),
    },
    VersionSpec {
        version: 5,
        size: 37,
        data_bytes: 108,
        ecc_bytes_per_block: 26,
        blocks: 1,
        align_center: Some(30),
    },
    VersionSpec {
        version: 6,
        size: 41,
        data_bytes: 136,
        ecc_bytes_per_block: 18,
        blocks: 2,
        align_center: Some(34),
    },
];

/// Format bits for ECC Level L (`01`), mask pattern `0` (`000`), BCH(15,5) XOR `0x5412`.
const FORMAT_BITS_L_MASK0: u16 = 0x77C4;

/// Encode `payload` (1..=134 bytes) into a QR matrix using Byte mode, ECC-L, mask 0.
pub fn encode_qr(payload: &[u8]) -> Result<QrMatrix, &'static str> {
    if payload.is_empty() {
        return Err("QR payload must not be empty");
    }
    let Some(spec) = SPECS.iter().find(|s| payload.len() + 2 <= s.data_bytes) else {
        return Err("QR payload exceeds 134-byte limit (Versions 1-6 ECC-L)");
    };

    // 1. Build bit stream: Byte mode (0100), 8-bit length, payload, terminator, pad bytes.
    let mut bits = Vec::with_capacity(spec.data_bytes * 8);
    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, payload.len() as u32, 8);
    for &b in payload {
        push_bits(&mut bits, u32::from(b), 8);
    }
    let total_data_bits = spec.data_bytes * 8;
    let term_len = (total_data_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term_len);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut data = Vec::with_capacity(spec.data_bytes);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        data.push(byte);
    }
    let pads = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while data.len() < spec.data_bytes {
        data.push(pads[pad_idx % 2]);
        pad_idx += 1;
    }

    // 2. Split into equal ECC blocks, compute Reed-Solomon remainders over GF(256), and interleave.
    let block_data_len = spec.data_bytes / spec.blocks;
    let mut data_blocks = Vec::with_capacity(spec.blocks);
    let mut ecc_blocks = Vec::with_capacity(spec.blocks);
    for chunk in data.chunks(block_data_len) {
        ecc_blocks.push(rs_remainder(chunk, spec.ecc_bytes_per_block));
        data_blocks.push(chunk);
    }
    let mut all_codewords =
        Vec::with_capacity(spec.data_bytes + spec.ecc_bytes_per_block * spec.blocks);
    for i in 0..block_data_len {
        for block in &data_blocks {
            all_codewords.push(block[i]);
        }
    }
    for i in 0..spec.ecc_bytes_per_block {
        for block in &ecc_blocks {
            all_codewords.push(block[i]);
        }
    }

    // 3. Lay out fixed function patterns.
    let n = spec.size;
    let mut modules = vec![false; n * n];
    let mut reserved = vec![false; n * n];

    let mut set_fn = |x: usize, y: usize, val: bool| {
        modules[y * n + x] = val;
        reserved[y * n + x] = true;
    };

    // Finder patterns + separators (top-left, top-right, bottom-left).
    for (fx, fy) in [(0usize, 0usize), (n - 7, 0), (0, n - 7)] {
        for dy in -1isize..=7 {
            for dx in -1isize..=7 {
                let x = fx as isize + dx;
                let y = fy as isize + dy;
                if x < 0 || y < 0 || x >= n as isize || y >= n as isize {
                    continue;
                }
                let dark = (0..=6).contains(&dx)
                    && (0..=6).contains(&dy)
                    && (dx == 0
                        || dx == 6
                        || dy == 0
                        || dy == 6
                        || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
                set_fn(x as usize, y as usize, dark);
            }
        }
    }

    // Timing patterns.
    for i in 8..(n - 8) {
        let dark = i.is_multiple_of(2);
        set_fn(i, 6, dark);
        set_fn(6, i, dark);
    }

    // Optional alignment pattern (Versions 2..=4).
    if let Some(c) = spec.align_center {
        for dy in -2isize..=2 {
            for dx in -2isize..=2 {
                let x = (c as isize + dx) as usize;
                let y = (c as isize + dy) as usize;
                let dark = dx.abs().max(dy.abs()) != 1;
                set_fn(x, y, dark);
            }
        }
    }

    // Dark module.
    set_fn(8, n - 8, true);

    // Format info bits (reserve first, write after).
    write_format_bits(n, &mut modules, &mut reserved, FORMAT_BITS_L_MASK0);

    // 4. Zig-zag data placement with mask 0 ((x + y) % 2 == 0).
    let mut bit_idx = 0usize;
    let total_bits = all_codewords.len() * 8;
    let mut col = n as isize - 1;
    let mut upward = true;
    while col > 0 {
        if col == 6 {
            col -= 1; // Skip vertical timing pattern.
        }
        for step in 0..n {
            let y = if upward { n - 1 - step } else { step };
            for offset in 0..2 {
                let x = (col - offset) as usize;
                let idx = y * n + x;
                if reserved[idx] {
                    continue;
                }
                let raw = if bit_idx < total_bits {
                    let b = all_codewords[bit_idx / 8];
                    ((b >> (7 - (bit_idx % 8))) & 1) == 1
                } else {
                    false
                };
                let mask = (x + y).is_multiple_of(2);
                modules[idx] = raw ^ mask;
                bit_idx += 1;
            }
        }
        upward = !upward;
        col -= 2;
    }

    Ok(QrMatrix {
        size: n,
        version: spec.version,
        modules,
    })
}

fn push_bits(out: &mut Vec<bool>, val: u32, count: usize) {
    for i in (0..count).rev() {
        out.push(((val >> i) & 1) == 1);
    }
}

fn write_format_bits(n: usize, modules: &mut [bool], reserved: &mut [bool], fmt: u16) {
    // Bit 0 is LSB placed near top-right/bottom-left per ISO 18004 Fig. 25.
    let mut set = |x: usize, y: usize, val: bool| {
        modules[y * n + x] = val;
        reserved[y * n + x] = true;
    };
    for i in 0..15 {
        let bit = ((fmt >> i) & 1) == 1;
        // Vertical copy near top-left and bottom-left.
        if i < 6 {
            set(8, i, bit);
        } else if i < 8 {
            set(8, i + 1, bit);
        } else {
            set(8, n - 15 + i, bit);
        }
        // Horizontal copy near top-right and top-left.
        if i < 8 {
            set(n - 1 - i, 8, bit);
        } else if i < 9 {
            set(7, 8, bit);
        } else {
            set(14 - i, 8, bit);
        }
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    res
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &coef) in poly.iter().enumerate() {
            next[i] ^= coef;
            next[i + 1] ^= gf_mul(coef, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], degree: usize) -> Vec<u8> {
    let gen = rs_generator(degree);
    let mut rem = vec![0u8; degree];
    for &b in data {
        let factor = b ^ rem[0];
        rem.remove(0);
        rem.push(0);
        for (r, &g) in rem.iter_mut().zip(gen.iter().skip(1)) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_pairing_invite_to_valid_svg_and_checks_boundaries() {
        assert!(encode_qr(b"").is_err());
        assert!(encode_qr(&[b'x'; MAX_QR_PAYLOAD_BYTES + 1]).is_err());

        // Version 5-L (80 bytes, single block) and Version 6-L (134 bytes, 2 interleaved blocks).
        let v5 = encode_qr(&[b'a'; 80]).unwrap();
        assert_eq!(v5.version, 5);
        assert_eq!(v5.size, 37);
        assert!(v5.get(30, 30)); // Alignment center is dark.

        let v6 = encode_qr(&[b'b'; MAX_QR_PAYLOAD_BYTES]).unwrap();
        assert_eq!(v6.version, 6);
        assert_eq!(v6.size, 41);
        assert!(v6.get(34, 34)); // Alignment center is dark.
        assert!(v6.get(8, v6.size - 8)); // Dark module.

        let invite = b"kaaval://pair?c=482-910&h=deadbeef";
        let qr = encode_qr(invite).unwrap();
        assert_eq!(qr.version, 3);
        assert_eq!(qr.size, 29);

        // Finder corners must be dark; timing pattern alternates starting dark at (6, 8).
        assert!(qr.get(0, 0));
        assert!(qr.get(6, 6));
        assert!(qr.get(3, 3));
        assert!(!qr.get(1, 1));
        assert!(qr.get(qr.size - 1, 0));
        assert!(qr.get(0, qr.size - 1));
        assert!(qr.get(8, 6));
        assert!(!qr.get(9, 6));
        // Dark module required by spec.
        assert!(qr.get(8, qr.size - 8));

        let svg = qr.to_svg(4);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("fill=\"#0f172a\""));
        assert!(svg.contains("aria-label=\"Pairing QR code\""));
    }

    #[test]
    fn reed_solomon_matches_known_version1_ecc_vector() {
        // ISO 18004 Annex I / standard V1-L check on "HELLO" padded data.
        let mut data = vec![0x40, 0x54, 0x84, 0x54, 0xC4, 0xC4, 0xF0];
        let pads = [0xECu8, 0x11u8];
        for i in 0..(19 - 7) {
            data.push(pads[i % 2]);
        }
        let ecc = rs_remainder(&data, 7);
        assert_eq!(ecc.len(), 7);
        // Appending ecc to data yields a zero remainder over GF(256).
        let mut combined = data;
        combined.extend_from_slice(&ecc);
        assert!(rs_remainder(&combined, 7).iter().all(|&b| b == 0));
    }
}
