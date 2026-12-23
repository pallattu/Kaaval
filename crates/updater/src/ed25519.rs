//! Pure-Rust RFC 8032 Ed25519 signature verification (`NK-952`, `NK-966`, `NK-914`).
//!
//! Zero external dependencies (`NK-962`), `#![forbid(unsafe_code)]`.
//! Implements SHA-512 (FIPS 180-4) and exact Edwards25519 group arithmetic
//! using unsigned 256-bit limbs.

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Compute FIPS 180-4 SHA-512 over `data`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = SHA512_IV;
    let bit_len = (data.len() as u128) * 8;
    let mut msg = Vec::with_capacity(data.len() + 144);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() + 16) % 128 != 0 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for chunk in msg.as_chunks::<128>().0 {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let b: [u8; 8] = chunk[i * 8..(i + 1) * 8].try_into().expect("8 bytes");
            *slot = u64::from_be_bytes(b);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Unsigned 256-bit integer in little-endian `[u64; 4]` limbs.
type U256 = [u64; 4];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];

/// p = 2^255 - 19
const P: U256 = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];

/// Subgroup order L = 2^252 + 27742317777372353535851937790883648493
const L: U256 = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// d = -121665 / 121666 mod p
const D: U256 = [
    0x75eb4dca135978a3,
    0x00700a4d4141d8ab,
    0x8cc740797779e898,
    0x52036cee2b6ffe73,
];

/// 2 * d mod p
const D2: U256 = [
    0xebd69b9426b2f159,
    0x00e0149a8283b156,
    0x198e80f2eef3d130,
    0x2406d9dc56dffce7,
];

/// sqrt(-1) = 2^((p - 1) / 4) mod p
const SQRT_M1: U256 = [
    0xc4ee1b274a0ea0b0,
    0x2f431806ad2fe478,
    0x2b4d00993dfbd7a7,
    0x2b8324804fc1df0b,
];

/// Base point B = (BX, BY, 1, BT)
const BX: U256 = [
    0xc9562d608f25d51a,
    0x692cc7609525a7b2,
    0xc0a4e231fdd6dc5c,
    0x216936d3cd6e53fe,
];
const BY: U256 = [
    0x6666666666666658,
    0x6666666666666666,
    0x6666666666666666,
    0x6666666666666666,
];
const BT: U256 = [
    0x6dde8ab3a5b7dda3,
    0x20f09f80775152f5,
    0x66ea4e8e64abe37d,
    0x67875f0fd78b7665,
];

fn u256_gte(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u256_sub_raw(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
    }
    (out, borrow != 0)
}

fn u256_from_le_bytes(b: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let chunk: [u8; 8] = b[i * 8..(i + 1) * 8].try_into().expect("8 bytes");
        *slot = u64::from_le_bytes(chunk);
    }
    out
}

fn u256_to_le_bytes(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in a.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn fe_reduce_once(mut a: U256) -> U256 {
    if u256_gte(&a, &P) {
        a = u256_sub_raw(&a, &P).0;
    }
    a
}

fn fe_add(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    // Fold carry * 2^256 ≡ carry * 38 (mod p).
    if carry != 0 {
        let mut c = carry * 38;
        for slot in &mut out {
            let sum = (*slot as u128) + c;
            *slot = sum as u64;
            c = sum >> 64;
        }
    }
    fe_reduce_once(fe_reduce_once(out))
}

fn fe_sub(a: &U256, b: &U256) -> U256 {
    let (diff, borrow) = u256_sub_raw(a, b);
    if !borrow {
        return fe_reduce_once(diff);
    }
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (diff[i] as u128) + (P[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    fe_reduce_once(out)
}

fn fe_neg(a: &U256) -> U256 {
    if *a == ZERO {
        ZERO
    } else {
        u256_sub_raw(&P, a).0
    }
}

fn fe_mul(a: &U256, b: &U256) -> U256 {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    // Since 2^256 ≡ 38 (mod p): result ≡ lo + 38 * hi (mod p).
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let cur = (prod[i] as u128) + (prod[i + 4] as u128) * 38 + carry;
        out[i] = cur as u64;
        carry = cur >> 64;
    }
    while carry != 0 {
        let mut c = carry * 38;
        for slot in &mut out {
            let cur = (*slot as u128) + c;
            *slot = cur as u64;
            c = cur >> 64;
        }
        carry = c;
    }
    fe_reduce_once(fe_reduce_once(out))
}

fn fe_sq(a: &U256) -> U256 {
    fe_mul(a, a)
}

/// Raise `a` to the power `exp` (big-endian bytes).
fn fe_pow(a: &U256, exp: &[u8; 32]) -> U256 {
    let mut result = ONE;
    for &byte in exp {
        for bit in (0..8).rev() {
            result = fe_sq(&result);
            if ((byte >> bit) & 1) == 1 {
                result = fe_mul(&result, a);
            }
        }
    }
    result
}

/// Modular inverse: a^(p - 2) mod p.
fn fe_inv(a: &U256) -> U256 {
    let mut exp = [0xffu8; 32];
    exp[0] = 0x7f;
    exp[31] = 0xeb;
    fe_pow(a, &exp)
}

/// a^((p + 3) / 8) mod p = a^(2^252 - 2) mod p.
fn fe_pow_p3_div_8(a: &U256) -> U256 {
    let mut exp = [0xffu8; 32];
    exp[0] = 0x0f;
    exp[31] = 0xfe;
    fe_pow(a, &exp)
}

fn reduce_mod_l(h: &[u8; 64]) -> U256 {
    let mut rem = ZERO;
    for byte_idx in (0..64).rev() {
        let byte = h[byte_idx];
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            let mut carry = bit;
            for slot in &mut rem {
                let next_carry = *slot >> 63;
                *slot = (*slot << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 || u256_gte(&rem, &L) {
                rem = u256_sub_raw(&rem, &L).0;
            }
        }
    }
    rem
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: U256,
    y: U256,
    z: U256,
    t: U256,
}

const IDENTITY: ExtPoint = ExtPoint {
    x: ZERO,
    y: ONE,
    z: ONE,
    t: ZERO,
};

const BASEPOINT: ExtPoint = ExtPoint {
    x: BX,
    y: BY,
    z: ONE,
    t: BT,
};

/// RFC 8032 Section 5.1.4 unified extended twisted Edwards addition.
fn point_add(p: &ExtPoint, q: &ExtPoint) -> ExtPoint {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &D2);
    let d_term = fe_mul(&fe_add(&p.z, &p.z), &q.z);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d_term, &c);
    let g = fe_add(&d_term, &c);
    let h = fe_add(&b, &a);
    ExtPoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn scalar_mul(s: &U256, point: &ExtPoint) -> ExtPoint {
    let mut acc = IDENTITY;
    let mut base = *point;
    for &limb in s {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                acc = point_add(&acc, &base);
            }
            base = point_add(&base, &base);
        }
    }
    acc
}

fn point_compress(p: &ExtPoint) -> [u8; 32] {
    let z_inv = fe_inv(&p.z);
    let x = fe_mul(&p.x, &z_inv);
    let y = fe_mul(&p.y, &z_inv);
    let mut bytes = u256_to_le_bytes(&y);
    bytes[31] |= (x[0] as u8 & 1) << 7;
    bytes
}

/// RFC 8032 Section 5.1.3 strict point decoding.
fn point_decompress(bytes: &[u8; 32]) -> Option<ExtPoint> {
    let sign = (bytes[31] >> 7) & 1;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    let y = u256_from_le_bytes(&y_bytes);
    if u256_gte(&y, &P) {
        return None;
    }
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &ONE);
    let v = fe_add(&fe_mul(&D, &y2), &ONE);
    let v_inv = fe_inv(&v);
    let x2 = fe_mul(&u, &v_inv);
    let mut x = fe_pow_p3_div_8(&x2);
    let check = fe_sq(&x);
    if check != x2 {
        if fe_neg(&check) == x2 {
            x = fe_mul(&x, &SQRT_M1);
        } else {
            return None;
        }
    }
    if x == ZERO && sign == 1 {
        return None;
    }
    if (x[0] as u8 & 1) != sign {
        x = fe_neg(&x);
    }
    Some(ExtPoint {
        x,
        y,
        z: ONE,
        t: fe_mul(&x, &y),
    })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = trimmed.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verify an RFC 8032 Ed25519 signature over `message`.
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let r_bytes: [u8; 32] = signature[..32].try_into().expect("32 bytes");
    let s_bytes: [u8; 32] = signature[32..].try_into().expect("32 bytes");
    let s = u256_from_le_bytes(&s_bytes);
    // Reject non-canonical scalars S >= L.
    if u256_gte(&s, &L) {
        return false;
    }
    let Some(a_pt) = point_decompress(public_key) else {
        return false;
    };
    let Some(r_pt) = point_decompress(&r_bytes) else {
        return false;
    };

    let mut hash_input = Vec::with_capacity(64 + message.len());
    hash_input.extend_from_slice(&r_bytes);
    hash_input.extend_from_slice(public_key);
    hash_input.extend_from_slice(message);
    let h = sha512(&hash_input);
    let k = reduce_mod_l(&h);

    let lhs = scalar_mul(&s, &BASEPOINT);
    let rhs = point_add(&r_pt, &scalar_mul(&k, &a_pt));
    ct_eq(&point_compress(&lhs), &point_compress(&rhs))
}

/// Verify a hex-encoded Ed25519 signature (128 hex chars) against a hex-encoded public key (64 hex chars).
pub fn verify_ed25519_hex(pubkey_hex: &str, message: &[u8], sig_hex: &str) -> bool {
    let Some(pk) = decode_hex::<32>(pubkey_hex) else {
        return false;
    };
    let Some(sig) = decode_hex::<64>(sig_hex) else {
        return false;
    };
    verify_ed25519(&pk, message, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn sha512_matches_fips_180_4_vector() {
        assert_eq!(
            to_hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn verifies_rfc8032_section_7_1_vectors() {
        // Test 1: empty message
        let pk1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig1 = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_ed25519_hex(pk1, b"", sig1));
        assert!(!verify_ed25519_hex(pk1, b"x", sig1));

        // Test 2: 1-byte message 0x72
        let pk2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        let sig2 = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
        assert!(verify_ed25519_hex(pk2, &[0x72], sig2));
        assert!(!verify_ed25519_hex(pk2, &[0x73], sig2));

        // Test 3: 2-byte message 0xaf82
        let pk3 = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
        let sig3 = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";
        assert!(verify_ed25519_hex(pk3, &[0xaf, 0x82], sig3));

        // Flip a bit in signature and in public key.
        let mut bad_sig = decode_hex::<64>(sig1).unwrap();
        bad_sig[0] ^= 0x01;
        assert!(!verify_ed25519(&decode_hex(pk1).unwrap(), b"", &bad_sig));

        let mut bad_pk = decode_hex::<32>(pk1).unwrap();
        bad_pk[10] ^= 0x80;
        assert!(!verify_ed25519(&bad_pk, b"", &decode_hex(sig1).unwrap()));

        // Reject non-canonical S >= L.
        let mut non_canon = decode_hex::<64>(sig1).unwrap();
        non_canon[32..].copy_from_slice(&u256_to_le_bytes(&L));
        assert!(!verify_ed25519(&decode_hex(pk1).unwrap(), b"", &non_canon));

        // Reject invalid hex lengths.
        assert!(!verify_ed25519_hex("abcd", b"", sig1));
        assert!(!verify_ed25519_hex(pk1, b"", "abcd"));
    }
}
