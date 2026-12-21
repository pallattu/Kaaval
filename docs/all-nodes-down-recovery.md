# All-nodes-down DNS recovery (`NK-307`)

If every Kaaval DNS server in your home is powered off, asleep, or unreachable, devices pointing to Kaaval will be unable to resolve new domain names. Follow these steps to restore internet access **without needing the Kaaval dashboard**.

## Important bypass warning

Switching a router or device back to ISP/automatic DNS or a public resolver (`9.9.9.9`, `1.1.1.1`) restores internet immediately, **but bypasses Kaaval's family schedules, blocklists, and local activity logging** until Kaaval is back online.

## Restore access on each platform

1. **Single Mac:** Open **System Settings -> Network -> Wi-Fi -> Details -> DNS**, remove the Kaaval server address, and click **OK** (or click **Restore Previous Wi-Fi DNS…** in the Kaaval menu-bar shield).
2. **iPhone / iPad:** Open **Settings -> Wi-Fi -> (i) next to your network -> Configure DNS -> Automatic -> Save**.
3. **Android:** Open **Settings -> Network & internet -> Wi-Fi -> your network -> Edit -> IP settings / DNS -> Automatic**.
4. **Linux (NetworkManager):** Run `nmcli con mod "<connection>" ipv4.ignore-auto-dns no ipv4.dns "" && nmcli con up "<connection>"`.
5. **Router (TP-Link Deco / whole home):** Open the router app -> **More -> Advanced -> DHCP Server**, clear the custom Primary/Secondary DNS pointing to Kaaval (back to automatic ISP DNS), and save. Disconnect/reconnect Wi-Fi on devices that still hold the cached DNS lease.

## Bring Kaaval back cleanly

1. Confirm at least one Kaaval node passes `kaaval check --config <path>` and answers a local test lookup (`dig @127.0.0.1 example.com +short`).
2. Re-enable Kaaval DNS on one test device first and confirm allowed and blocked domains behave as expected before re-pointing the router.
