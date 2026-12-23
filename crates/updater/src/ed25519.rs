//! RFC 8032 Ed25519 signature verification and SHA-512 backed by `ring` (`NK-952`, `NK-966`, `NK-1041`).
//!
//! Reuses the workspace-approved `ring` crate already present in `Cargo.lock` via `rustls`
//! (zero new third-party dependencies, `#![forbid(unsafe_code)]`).

use ring::digest::{digest, SHA512};
use ring::signature::{UnparsedPublicKey, ED25519};

/// Compute FIPS 180-4 SHA-512 over `data` using `ring`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let d = digest(&SHA512, data);
    let mut out = [0u8; 64];
    out.copy_from_slice(d.as_ref());
    out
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

/// Verify an RFC 8032 Ed25519 signature over `message` using `ring`.
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    // Reject obvious identity / all-zero public keys explicitly alongside ring's strict checks.
    if public_key.iter().all(|&b| b == 0)
        || (public_key[0] == 1 && public_key[1..].iter().all(|&b| b == 0))
    {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .is_ok()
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
    fn verifies_rfc8032_section_7_1_vectors_and_rejects_small_order_keys() {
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
        let l_le: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut non_canon = decode_hex::<64>(sig1).unwrap();
        non_canon[32..].copy_from_slice(&l_le);
        assert!(!verify_ed25519(&decode_hex(pk1).unwrap(), b"", &non_canon));

        // Reject all-zero and identity small-order public keys.
        let zero_pk = [0u8; 32];
        let mut id_pk = [0u8; 32];
        id_pk[0] = 1;
        assert!(!verify_ed25519(&zero_pk, b"", &decode_hex(sig1).unwrap()));
        assert!(!verify_ed25519(&id_pk, b"", &decode_hex(sig1).unwrap()));

        // Reject invalid hex lengths.
        assert!(!verify_ed25519_hex("abcd", b"", sig1));
        assert!(!verify_ed25519_hex(pk1, b"", "abcd"));
    }
}
