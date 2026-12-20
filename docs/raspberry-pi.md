# Running NetKaaval on a Raspberry Pi (NK-504, NK-112)

A Raspberry Pi is ideal for always-on household DNS because it stays awake 24/7, draws only a few watts, and never drops lookups when your laptop lid closes.

## Recommended hardware

| Model | OS | Notes |
| --- | --- | --- |
| Raspberry Pi Zero 2 W | Raspberry Pi OS Lite (64-bit) | Fine for small homes with a USB-Ethernet adapter or strong Wi-Fi. |
| Raspberry Pi 3B+ | Raspberry Pi OS Lite (64-bit) | Reliable wired DNS node for typical households. |
| Raspberry Pi 4 / Pi 5 | Raspberry Pi OS Lite (64-bit) | Recommended for large blocklists, LAN HTTPS dashboard, or future gateway roles. |

> **SD-card longevity:** NetKaaval keeps the 24-hour DNS activity log and security alerts strictly in memory rather than writing every lookup to disk.

## Quick install

1. Flash **Raspberry Pi OS Lite (64-bit)** using Raspberry Pi Imager and reserve a static IP for your Pi in your router DHCP settings (for example `192.168.68.10`).
2. Download `netkaaval-rpi-<version>-arm64.tar.gz` (and `.sha256`) from GitHub Releases, verify the checksum, and extract it:
   ```sh
   sha256sum -c netkaaval-rpi-*-arm64.tar.gz.sha256
   tar -xzf netkaaval-rpi-*-arm64.tar.gz
   cd netkaaval-rpi-*-arm64
   sudo ./install-pi.sh
   ```
3. The installer creates a dedicated unprivileged `netkaaval` user, uses `AmbientCapabilities=CAP_NET_BIND_SERVICE` so port `53` runs **without** full root privileges, starts `systemd`, and prints your Pi's LAN IP.

## Enable whole-home DNS on the Pi

Edit `/etc/netkaaval/netkaaval.conf` (replace the IP and subnet with your own):

```ini
dns_listen = 192.168.68.10:53
allow_lan = true
allow_privileged_port = true
allowed_clients = 127.0.0.0/8, 192.168.68.0/22
```

For phone/browser administration over HTTPS on your home Wi-Fi, see [lan-https.md](lan-https.md). Then restart:

```sh
sudo netkaaval check --config /etc/netkaaval/netkaaval.conf
sudo systemctl restart netkaaval
```

Set your router DHCP Primary DNS to the Pi's fixed IP (see [setup-guide.md](setup-guide.md) for TP-Link Deco router vs. access point mode).

## Building the Pi bundle from source

From a Linux ARM64 host or a machine with the `aarch64-unknown-linux-gnu` cross-linker installed:

```sh
rustup target add aarch64-unknown-linux-gnu
./packaging/raspberry-pi/build-pi-bundle.sh --target aarch64-unknown-linux-gnu
```

For 32-bit Raspberry Pi OS, use `--target armv7-unknown-linux-gnueabihf`. GitHub Actions builds the `arm64` bundle automatically on every release tag (`v*`).

## Operations & safe uninstall

- **Status:** `sudo systemctl status netkaaval`
- **Logs:** `sudo journalctl -u netkaaval -f`
- **Backup:** `sudo -u netkaaval netkaaval backup --config /etc/netkaaval/netkaaval.conf --out /var/lib/netkaaval/backup.db`
- **Uninstall:** Restore your router DHCP DNS back to Automatic first, then run:
  ```sh
  sudo ./uninstall-pi.sh
  ```
  (Pass `--purge` to delete `/etc/netkaaval` and `/var/lib/netkaaval`.)
