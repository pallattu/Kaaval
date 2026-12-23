# ADR 0005: Device sign-in (Touch ID / Keychain and WebAuthn passkeys)

Status: Accepted (Option A implemented; Option B foundation added)
Date: 2026-12-20

## Context

Administrators want passwordless device sign-in (Touch ID, Face ID, Windows Hello, Android biometrics) while keeping the local admin password as a reliable fallback.

## Decisions

### Option A: Native macOS Touch ID / Mac password (implemented)
- Uses Apple's `LocalAuthentication` (`LAContext.evaluatePolicy(.deviceOwnerAuthentication, ...)`) and `Security` Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) inside `apps/macos/Sources/KaavalMenuBar.swift`.
- Submits the real authenticated `/login` form inside `WKWebView`, preserving server-side sessions and CSRF protection with zero new Rust dependencies and no auth bypasses.

### Option B: Browser Passkeys / WebAuthn
- **Browser requirements:** WebAuthn strictly requires a secure context and a domain hostname RP ID (`localhost` or a hostname such as `netkaaval.home` over trusted HTTPS). Browsers reject WebAuthn on raw IP addresses (for example `192.168.68.51`) and on untrusted self-signed certificates.
- **Fallback invariant:** Password login stays enabled permanently so losing a phone or laptop never locks out the household administrator.
- **Storage:** Passkey records (`credential_id`, `label`, `rp_id`, `public_key_b64`, `sign_count`, `created_unix`) live in SQLite `settings` under `passkeys_v1`. Challenges live strictly in memory with a 120-second single-use TTL and replay protection.
- **Dependency decision:** ES256 (`ECDSA_P256_SHA256_ASN1`) assertion verification, `rpIdHash`, User Presence flag, `clientDataJSON` checks, and `sign_count` clone detection are implemented in `crates/web/src/passkeys.rs` using the workspace-existing `ring` crate (`NK-1041`, zero new external crates). End-to-end live browser verification over trusted HTTPS remains the final gate before exposing browser registration in production.
