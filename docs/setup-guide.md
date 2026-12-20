# NetKaaval Setup Guide

This guide covers trying NetKaaval safely on a single device first, then optionally pointing your home router's DHCP settings at it. Keep your original DNS settings written down so you can restore them offline at any time.

## 1. Save your current DNS settings first

Before changing any device or router setting:

1. Open your test device's network settings and note whether DNS is automatic (DHCP) or manual.
2. If manual, write down every IPv4 and IPv6 DNS server address listed.
3. On your router (if you plan to configure DHCP later), take a screenshot or note the current IPv4 **Primary/Secondary DNS** and IPv6 **DNS** fields, plus the router's LAN subnet and DHCP range.

To restore connectivity later even if NetKaaval is stopped, simply switch the device (or router DHCP fields) back to **Automatic** or re-enter the saved addresses, then toggle Wi-Fi off and on.

## 2. One-device trial (recommended first step)

Start by verifying NetKaaval with a single test laptop or phone. Leave your router untouched.

1. Reserve or note a fixed LAN IP address for the computer running NetKaaval (for example, `192.0.2.20` for IPv4 or a stable IPv6 ULA address).
2. Create a config file (for example, `netkaaval.conf`) and verify it with:
   ```sh
   netkaaval check --config netkaaval.conf
   ```
3. Note on port selection:
   - The unprivileged v0.1 loopback prototype binds to `127.0.0.1` on a high port (`>= 1024`, default `5353`) so it can be tested locally with no administrator rights.
   - Other devices on your network expect DNS on **port 53** over your LAN interface. Configure LAN binding and port 53 only after reviewing [packaging.md](packaging.md) and [security.md](../specs/security.md).
4. Start NetKaaval:
   ```sh
   netkaaval start --config netkaaval.conf
   ```
5. Point **one test device** at NetKaaval:
   - **macOS:** System Settings -> Network -> your active Wi-Fi/Ethernet -> Details -> DNS -> replace the list with NetKaaval's address.
   - **Linux (NetworkManager):** `nmcli` or Settings -> Network -> IPv4/IPv6 -> disable Automatic DNS and enter NetKaaval's address.
   - **iPhone / iPad:** Settings -> Wi-Fi -> `(i)` next to your network -> Configure DNS -> Manual -> add NetKaaval's address.
   - **Android:** Settings -> Network & internet -> Wi-Fi -> network settings -> IP settings -> Static (or test on a laptop first if you prefer not to set a static client IP). Remember Android's Private DNS (DoT) can bypass local DNS filtering.
6. Test with synthetic domains (`video.example`, `school.example`) or a blocked test rule and confirm an unrelated site still resolves.
7. When finished testing, restore the test device's DNS setting to **Automatic** and verify browsing works with NetKaaval stopped.

## 3. Assign a fixed address to the NetKaaval host

Before configuring router-wide DHCP, give the machine running NetKaaval a static/reserved address so clients never lose their resolver after a reboot:

- In your router's **Address Reservation** (DHCP reservation) page, bind the NetKaaval host's MAC address to a fixed IPv4 address outside or reserved within your DHCP pool.
- Avoid using a randomized/private Wi-Fi MAC address on the machine running NetKaaval. On wired Ethernet, hardware MACs stay stable.
- For IPv6, prefer a stable link-local or Unique Local Address (ULA, `fd00::/8`) rather than a temporary privacy address that rotates.

## 4. Optional router DHCP configuration (IPv4 and IPv6)

Only move to router-wide DNS after the single-device trial works reliably.

### TP-Link Deco in Router Mode

1. Open the Deco app -> **More** -> **Advanced** -> **IPv4**.
2. Set **DHCP Server** -> **Primary DNS** to your NetKaaval host's fixed IPv4 address.
3. Leave **Secondary DNS** blank if you only run one NetKaaval node. Entering an unfiltered public resolver as Secondary DNS lets devices bypass filtering whenever they pick the second server.
4. For **IPv6** (under **Advanced** -> **IPv6**):
   - If your ISP provides IPv6 DNS via DHCPv6/SLAAC, clients will often prefer IPv6 DNS over your IPv4 DNS rule.
   - Either set the IPv6 DNS server to your NetKaaval host's stable IPv6 address (once NetKaaval listens on IPv6), or temporarily disable IPv6 LAN DNS advertisement on the Deco during initial single-stack IPv4 testing.
5. Save settings, then reconnect a test client (or wait for its DHCP lease to renew) to pick up the new DNS server.

### TP-Link Deco in Access Point (AP) Mode

When Deco runs in **Access Point Mode**, it does **not** hand out DHCP leases or DNS settings. Changing DNS inside the Deco app will not cover your household.

Instead:

1. Log in to your **upstream ISP modem/router** (the device actually running DHCP).
2. Configure **DHCP Address Reservation** for the NetKaaval host there.
3. Update the upstream router's **LAN DHCP DNS** fields for IPv4 (and IPv6 RDNSS/DHCPv6 if enabled) to point at NetKaaval.
4. Keep the Deco in AP mode so all Wi-Fi clients bridge directly to the upstream router's DHCP server.

### What DNS filtering does and does not cover

- **Existing connections & caches:** Devices may keep using cached DNS records or already-open video streams until TTLs expire or connections close.
- **Encrypted DNS & VPNs:** Browser DNS-over-HTTPS (DoH), OS Private DNS (DoT), iCloud Private Relay, or VPN apps can bypass local DNS filtering.
- **Hardcoded DNS:** Some smart TVs and IoT devices ignore DHCP DNS and query public resolvers directly. Blocking or pausing those requires the planned Linux gateway mode (v0.4).

## 5. Offline recovery (restoring prior DNS)

If the NetKaaval host goes offline or you want to undo changes:

1. On the **single device** (if only testing locally): switch DNS back to **Automatic** in network settings.
2. On the **router** (Deco in Router Mode, or your upstream router in AP Mode): restore the saved Primary/Secondary IPv4 and IPv6 DNS values (or set back to Automatic/ISP defaults).
3. Renew DHCP on affected devices by toggling Wi-Fi off and on, or restarting the router briefly if a device clings to an old lease.
4. NetKaaval can be stopped or uninstalled independently using the steps in [packaging.md](packaging.md).
