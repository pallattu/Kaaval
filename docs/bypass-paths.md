# Bypass paths and coverage gaps (NK-407)

NetKaaval DNS filtering sees only lookups sent to its resolver. Devices may bypass it without breaking normal browsing when any of the following paths are available:

| Bypass path | How it happens | What NetKaaval can report | Mitigation |
| --- | --- | --- | --- |
| Alternative / hardcoded DNS | Device sends plain UDP/TCP port 53 directly to another resolver (for example `8.8.8.8`). | Coverage stays `Discovered` or `Unknown` instead of `DNS observed`. | Redirect or block outbound port 53 on a routed Linux gateway. |
| Encrypted DNS (DoH / DoT / DoQ) | Browser or OS uses DNS-over-HTTPS (`443`), DNS-over-TLS (`853`), or Private Relay. | Per-profile `bypass-protection` group blocks well-known canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`). | Never inspect private TLS payloads. Combine canary blocking with gateway port 853 filtering and client policies. |
| Consumer VPNs | Device creates an encrypted tunnel and sends all DNS inside it. | Device stops generating local DNS lookups. | Address through household policy or managed device settings. |
| Independent Wi-Fi / guest SSID | A second router or guest network hands out ISP DNS instead of NetKaaval. | Devices on that SSID are absent from local scans. | Configure DHCP DNS on every SSID/VLAN or deploy a peer resolver. |
| Cellular data | Phone switches off Wi-Fi or uses Wi-Fi Assist. | Device goes silent on the LAN. | DNS filtering covers only the home network; use OS controls on mobile devices. |

NetKaaval intentionally does not perform TLS interception or install root certificates on family devices.
