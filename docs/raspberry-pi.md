# Running Kaaval on a Raspberry Pi (NK-504, NK-507, NK-112)

A Raspberry Pi is ideal for always-on household DNS because it stays awake 24/7, draws only a few watts, and never drops lookups when your laptop lid closes.

## Recommended hardware

| Model | OS | Notes |
| --- | --- | --- |
| Raspberry Pi Zero 2 W | Raspberry Pi OS Lite (64-bit) | Fine for small homes with a USB-Ethernet adapter or strong Wi-Fi. |
| Raspberry Pi 3B+ | Raspberry Pi OS Lite (64-bit) | Reliable wired DNS node for typical households. |
| Raspberry Pi 4 / Pi 5 | Raspberry Pi OS Lite (64-bit) | Recommended for large blocklists, LAN HTTPS dashboard, or future gateway roles. |

> **SD-card longevity:** Recent DNS activity is kept in a local bounded SQLite database (`activity.db`, WAL mode, 24-hour retention / 10,000-row cap) so restarts keep recent history while policy backups never include browsing history.

## One-command install (recommended)

Flash **Raspberry Pi OS Lite (64-bit)** using Raspberry Pi Imager and reserve a static IP for your Pi in your router DHCP settings (for example `192.168.68.10`). Then run:

```sh
curl -fsSL https://kaaval.pallattu.dev/install.sh | bash
```

To inspect the script before running it:

```sh
curl -fsSL https://kaaval.pallattu.dev/install.sh -o install-kaaval.sh
less install-kaaval.sh
bash install-kaaval.sh --platform rpi
```

What the installer does:

1. Detects OS and CPU architecture (fails cleanly on unsupported systems before downloading or calling `sudo`).
2. Fetches the latest compatible published release bundle and `.sha256` file from GitHub Releases.
3. Verifies the SHA-256 checksum (and SLSA build provenance via `gh attestation verify` when GitHub CLI `gh` is installed, or a GPG signature if published) strictly before requesting `sudo`. Pass `--require-signature` to abort if no signature or provenance verifier is available.
4. Validates archive paths and runs `install-pi.sh` as a least-privilege `kaaval` user with `AmbientCapabilities=CAP_NET_BIND_SERVICE` so port `53` works without full root privileges.
5. Preserves existing `/etc/kaaval/kaaval.conf` settings on reruns, verifies `systemctl is-active kaaval`, leaves host and router DNS untouched, and prints dashboard access plus uninstall commands.

Open the loopback dashboard from a laptop using an SSH tunnel:

```sh
ssh -L 8080:127.0.0.1:8080 <user>@<pi-ip>
# Then browse to http://127.0.0.1:8080
```

## Manual install

1. Download `kaaval-rpi-<version>-arm64.tar.gz` (and `.sha256`) from GitHub Releases, verify the checksum, and extract it:
   ```sh
   sha256sum -c kaaval-rpi-*-arm64.tar.gz.sha256
   tar -xzf kaaval-rpi-*-arm64.tar.gz
   cd kaaval-rpi-*-arm64
   sudo ./install-pi.sh
   ```
2. The installer creates the dedicated unprivileged `kaaval` user, starts `systemd`, checks service health, and prints your Pi's LAN IP.

## Enable whole-home DNS on the Pi

Edit `/etc/kaaval/kaaval.conf` (replace the IP and subnet with your own):

```ini
dns_listen = 192.168.68.10:53
allow_lan = true
allow_privileged_port = true
allowed_clients = 127.0.0.0/8, 192.168.68.0/22
```

For phone/browser administration over HTTPS on your home Wi-Fi, see [lan-https.md](lan-https.md). Then restart:

```sh
sudo kaaval check --config /etc/kaaval/kaaval.conf
sudo systemctl restart kaaval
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

- **Status:** `sudo systemctl status kaaval`
- **Logs:** `sudo journalctl -u kaaval -f`
- **Backup:** `sudo -u kaaval kaaval backup --config /etc/kaaval/kaaval.conf --out /var/lib/kaaval/backup.db`
- **Uninstall:** Restore your router DHCP DNS back to Automatic first, then run:
  ```sh
  sudo /usr/local/share/kaaval/uninstall-kaaval.sh
  ```
  (Pass `--purge` to delete `/etc/kaaval` and `/var/lib/kaaval`.)
