# Mobile Companion Guide (iOS & Android)

Kaaval's mobile apps are optional administration companions for home Wi-Fi (`NK-926`, `NK-927`, `NK-1027` through `NK-1035`). Desktop administration and household DNS filtering always keep working without either mobile app.

## Home Wi-Fi QR pairing & certificate pinning

1. Enable LAN HTTPS on your Kaaval host (`web_allow_lan = true`, `web_tls_cert`, `web_tls_key`; see [lan-https.md](lan-https.md)). You do not need a public CA or a system-wide root certificate installed on your phone.
2. Open **Settings > Health & DNS** (`/status#mobile-pairing`) on the desktop dashboard and click **Generate phone pairing QR**.
3. Scan the QR code (`kaaval://pair?h=<host:port>&f=<sha256-hex>&c=<code>`) in the Kaaval mobile app.
4. The app pins the exact SHA-256 fingerprint of the host's leaf TLS certificate for all API calls and the embedded dashboard WebView. If the certificate changes unexpectedly, the app refuses the connection.
5. Only a SHA-256 hash of the phone's bearer token is stored on the host (never the raw token). Revoke a lost phone anytime from `/status#mobile-pairing`.

Paired phones are strictly administration companions (`enrolled_as_resolver = false`).

## Away-from-home access (optional, no cloud relay)

Kaaval does not run a required cloud relay or account service. If you want to manage your home Kaaval instance while away from home Wi-Fi, connect your phone back to your home network over your own encrypted tunnel:

- **WireGuard** (self-hosted on your router, Raspberry Pi, or Linux mini PC)
- **Tailscale** (private mesh VPN between your phone and home Kaaval host)

Once the tunnel is active, the mobile app reaches your home Kaaval host over its pinned TLS fingerprint just like on home Wi-Fi. Never expose the Kaaval dashboard port directly to the public internet via router port forwarding.

### Self-hosted WireGuard split-DNS and Linux gateway enforcement (`NK-1051`)

To keep only DNS queries routed back to your home Kaaval resolver without sending all phone traffic through your home connection, `kaaval-firewall::wireguard::WireGuardSplitDnsConfig` renders a minimal WireGuard client profile:

- Sets `DNS = <kaaval_dns_ip>` and `AllowedIPs = <kaaval_dns_ip>/32` (or `/128` for IPv6).
- Emits `<CLIENT_PRIVATE_KEY>` when no private key is supplied so secrets never need to be stored or logged.
- Accepts only private, CGNAT, or ULA tunnel addresses and validates WireGuard base64 keys and endpoint hosts.

On Linux gateway deployments, `kaaval-firewall::gateway::GatewayController` manages a scoped `inet kaaval_gateway` `nftables` table (never running `flush ruleset` and never modifying the `input` chain) with optional port 53 LAN redirection (exempting Kaaval's own LAN IP), optional forwarded port 853 DoT blocking, expiring per-device quarantine sets, and automatic rollback if a post-change health check fails.

## Optional phone DNS protection away from home

The companion app does not run a local DNS server on your phone. To use encrypted DNS while on cellular or public Wi-Fi:

- **Android (9+):** Open **Settings > Network & internet > Private DNS**, select **Private DNS provider hostname**, and enter a protective DNS-over-TLS hostname (for example `dns.quad9.net` or `security.cloudflare-dns.com`).
- **iOS (14+):** Install a trusted DNS-over-TLS / DNS-over-HTTPS `.mobileconfig` configuration profile from your chosen protective DNS provider under **Settings > General > VPN & Device Management**.

## Store disclosures & permission justifications (`NK-1035`)

- **iOS Camera (`NSCameraUsageDescription`):** Used solely to scan the local pairing QR code from the desktop dashboard. Manual URI entry is available when no camera is present.
- **Android QR pairing (no `CAMERA` permission):** Uses `kaaval://pair` deep links scanned by the phone's built-in Camera app, plus manual URI paste. Works on Play Store and de-Googled Android with zero third-party QR libraries.
- **Biometrics (`NSFaceIDUsageDescription` / `USE_BIOMETRIC`):** Protects access to paired-host credentials stored in the OS Keychain / Keystore.
- **Local Network (`NSLocalNetworkUsageDescription` / `ACCESS_NETWORK_STATE`):** Required to reach the paired Kaaval host on the user's home Wi-Fi.
- **App Review note:** Because reviewers cannot reach a private home LAN, include a short screen recording showing QR pairing, quick pause, and revocation (or provide a clearly labeled offline synthetic-data demo toggle in a dedicated review build).
