# Native Packaging and Service Setup

NetKaaval builds to a single, self-contained native executable per OS and architecture. End users do **not** need Rust, Cargo, Node.js, or an external SQLite installation.

## Target matrix

| Platform | Rust target triple | Notes |
| --- | --- | --- |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | Primary macOS target |
| macOS (Intel) | `x86_64-apple-darwin` | Supported where CI/hardware runners are available |
| Linux (x86-64) | `x86_64-unknown-linux-gnu` | Mini PCs, desktops, servers |
| Linux (ARM64) | `aarch64-unknown-linux-gnu` | Raspberry Pi 4/5 and 64-bit ARM SBCs |

Build a release binary from source:

```sh
cargo build --release --locked --bin netkaaval
```

When publishing a release, build each target on its native runner (or cross-compile with the target C toolchain for bundled SQLite), attach SHA-256 checksums, and verify `netkaaval --version` and `netkaaval check --config <sample>` on the target machine.

## Port 53 conflicts and restricted binding

By default, the v0.1 CLI validates loopback-only binds on unprivileged ports (`0` or `>= 1024`, default `5353`) so no administrator rights are needed for local trials.

When moving to household DNS on port 53:

- **Linux `systemd-resolved` conflict:** Ubuntu and many Linux distros bind `127.0.0.53:53` via `systemd-resolved`.
  - Check what holds port 53: `sudo ss -lulpn 'sport = :53'`
  - Either bind NetKaaval to your specific LAN IP (not `0.0.0.0`) so it does not collide with `127.0.0.53`, or disable the stub listener in `/etc/systemd/resolved.conf.d/netkaaval.conf`:
    ```ini
    [Resolve]
    DNSStubListener=no
    ```
    (Only change `/etc/resolv.conf` after confirming NetKaaval or another resolver is answering.)
- **macOS:** macOS does not run a global DNS listener on port 53 by default unless Internet Sharing or another resolver (such as `dnsmasq`) is enabled. Check with `sudo lsof -iUDP:53 -iTCP:53`.
- **Avoiding root privileges for port 53:**
  - On Linux, use `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the systemd unit instead of running as `root`.
  - On macOS, launchd can activate a privileged socket or bind safely, though unprivileged high-port testing is recommended during v0.1.
- **Keep the dashboard unprivileged:** Never expose the admin dashboard to the public internet. Keep administration on loopback unless LAN access is explicitly enabled with authentication and TLS.

## Linux (`systemd`)

1. Copy the binary to `/usr/local/bin/netkaaval` (`chmod 0755`).
2. Create `/etc/netkaaval/netkaaval.conf` and `/var/lib/netkaaval/` owned by the service user.
3. Install [netkaaval.service](../packaging/systemd/netkaaval.service) to `/etc/systemd/system/netkaaval.service`.
4. Verify config before starting:
   ```sh
   netkaaval check --config /etc/netkaaval/netkaaval.conf
   ```
5. Enable and start:
   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now netkaaval
   sudo systemctl status netkaaval
   ```

### Clean removal on Linux

Restore router/client DNS settings first (see [setup-guide.md](setup-guide.md)), then:

```sh
sudo systemctl disable --now netkaaval
sudo rm -f /etc/systemd/system/netkaaval.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/netkaaval
# Optional: remove config and SQLite database if you do not want a backup
# sudo rm -rf /etc/netkaaval /var/lib/netkaaval
```

## macOS (`launchd`)

1. Copy the binary to `/usr/local/bin/netkaaval` (`chmod 0755`).
2. Create your config directory (for example, `~/Library/Application Support/NetKaaval/`) and verify:
   ```sh
   netkaaval check --config "$HOME/Library/Application Support/NetKaaval/netkaaval.conf"
   ```
3. Copy [dev.pallattu.netkaaval.plist](../packaging/launchd/dev.pallattu.netkaaval.plist) to `~/Library/LaunchAgents/dev.pallattu.netkaaval.plist`, updating the placeholder user path.
4. Load and start:
   ```sh
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/dev.pallattu.netkaaval.plist
   launchctl print "gui/$(id -u)/dev.pallattu.netkaaval"
   ```

### Clean removal on macOS

Restore device/router DNS settings first (see [setup-guide.md](setup-guide.md)), then:

```sh
launchctl bootout "gui/$(id -u)/dev.pallattu.netkaaval"
rm -f ~/Library/LaunchAgents/dev.pallattu.netkaaval.plist
sudo rm -f /usr/local/bin/netkaaval
# Optional: remove config and SQLite database if you do not want a backup
# rm -rf "$HOME/Library/Application Support/NetKaaval"
```
