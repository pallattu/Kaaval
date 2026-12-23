# Native Packaging and Service Setup

Kaaval builds to a single, self-contained native executable per OS and architecture. End users do **not** need Rust, Cargo, Node.js, or an external SQLite installation.

## Target matrix

| Platform | Rust target triple | Notes |
| --- | --- | --- |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | Primary macOS target |
| macOS (Intel) | `x86_64-apple-darwin` | Menu-bar app targets macOS 13.0+; CLI targets 10.12+ |
| Windows (x86-64) | `x86_64-pc-windows-msvc` | CLI + web dashboard + PowerShell task scripts (`v0.0.4`+) |
| Linux (x86-64) | `x86_64-unknown-linux-gnu` | Mini PCs, desktops, servers |
| Linux (ARM64) | `aarch64-unknown-linux-gnu` | Raspberry Pi 4/5 and 64-bit ARM SBCs |

Build a release binary from source:

```sh
cargo build --release --locked --bin kaaval
```

When publishing a release, build each target on its native runner (or cross-compile with the target C toolchain for bundled SQLite), attach SHA-256 checksums, and verify `kaaval --version` and `kaaval check --config <sample>` on the target machine.

## Port 53 conflicts and restricted binding

By default, the v0.1 CLI validates loopback-only binds on unprivileged ports (`0` or `>= 1024`, default `5353`) so no administrator rights are needed for local trials.

When moving to household DNS on port 53:

- **Linux `systemd-resolved` conflict:** Ubuntu and many Linux distros bind `127.0.0.53:53` via `systemd-resolved`.
  - Check what holds port 53: `sudo ss -lulpn 'sport = :53'`
  - Either bind Kaaval to your specific LAN IP (not `0.0.0.0`) so it does not collide with `127.0.0.53`, or disable the stub listener in `/etc/systemd/resolved.conf.d/kaaval.conf`:
    ```ini
    [Resolve]
    DNSStubListener=no
    ```
    (Only change `/etc/resolv.conf` after confirming Kaaval or another resolver is answering.)
- **macOS:** macOS does not run a global DNS listener on port 53 by default unless Internet Sharing or another resolver (such as `dnsmasq`) is enabled. Check with `sudo lsof -iUDP:53 -iTCP:53`.
- **Avoiding root privileges for port 53:**
  - On Linux, use `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the systemd unit instead of running as `root`.
  - On macOS, launchd can activate a privileged socket or bind safely, though unprivileged high-port testing is recommended during v0.1.
- **Keep the dashboard unprivileged:** Never expose the admin dashboard to the public internet. Keep administration on loopback unless LAN access is explicitly enabled with authentication and TLS.

## Linux (`systemd`)

1. Copy the binary to `/usr/local/bin/kaaval` (`chmod 0755`).
2. Create `/etc/kaaval/kaaval.conf` and `/var/lib/kaaval/` owned by the service user.
3. Install [kaaval.service](../packaging/systemd/kaaval.service) to `/etc/systemd/system/kaaval.service`.
4. Verify config before starting:
   ```sh
   kaaval check --config /etc/kaaval/kaaval.conf
   ```
5. Enable and start:
   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now kaaval
   sudo systemctl status kaaval
   ```

### Clean removal on Linux

Restore router/client DNS settings first (see [setup-guide.md](setup-guide.md)), then:

```sh
sudo systemctl disable --now kaaval
sudo rm -f /etc/systemd/system/kaaval.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/kaaval
# Optional: remove config and SQLite database if you do not want a backup
# sudo rm -rf /etc/kaaval /var/lib/kaaval
```

## macOS (`launchd`)

### Hardened system LaunchDaemon (recommended for port 53)

`packaging/launchd/install-macos.sh` supports hardened daemon placement and privilege separation flags:

- `--system-dir`: stores daemon-owned configuration and state under `/Library/Application Support/Kaaval` (`0700` directory, `0600` `kaaval.conf`) instead of a user-writable home directory.
- `--service-user <user>`: sets `<key>UserName</key>` in the generated plist so the daemon drops privileges to a dedicated service user.
- Generated plists enforce `<key>Umask</key><integer>63</integer>` (`0077`) so newly created databases and logs stay private.
- At startup, `kaaval` rejects world-writable config files unconditionally and rejects group-writable or non-root-owned config files when running as root. For legacy user-directory installs, `install-macos.sh` sets `KAAVAL_ALLOW_USER_CONFIG=1` in the plist only when `--system-dir` and `--service-user` are omitted.
- **Planned helper upgrade:** The menu-bar app currently invokes bundled scripts through the standard macOS password prompt (`NSAppleScript`). Replacing that elevation path with a signed macOS 13+ `SMAppService` helper and code-signed XPC interface is planned alongside Developer ID notarization (`NK-1043`).

### User-scoped LaunchAgent (unprivileged testing)

1. Copy the binary to `/usr/local/bin/kaaval` (`chmod 0755`).
2. Create your config directory (for example, `~/Library/Application Support/Kaaval/`) and verify:
   ```sh
   kaaval check --config "$HOME/Library/Application Support/Kaaval/kaaval.conf"
   ```
3. Copy [dev.pallattu.kaaval.plist](../packaging/launchd/dev.pallattu.kaaval.plist) to `~/Library/LaunchAgents/dev.pallattu.kaaval.plist`, updating the placeholder user path.
4. Load and start:
   ```sh
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/dev.pallattu.kaaval.plist
   launchctl print "gui/$(id -u)/dev.pallattu.kaaval"
   ```

### Clean removal on macOS

Restore device/router DNS settings first (see [setup-guide.md](setup-guide.md)), then:

```sh
launchctl bootout "gui/$(id -u)/dev.pallattu.kaaval"
rm -f ~/Library/LaunchAgents/dev.pallattu.kaaval.plist
sudo rm -f /usr/local/bin/kaaval
# Optional: remove config and SQLite database if you do not want a backup
# rm -rf "$HOME/Library/Application Support/Kaaval"
```

## Windows (PowerShell / Scheduled Task)

1. Extract `kaaval-windows-x86_64.zip`.
2. From an elevated (Administrator) PowerShell prompt, run:
   ```powershell
   .\install-windows.ps1
   ```
   Pass `-LoopbackOnly` to bind to `127.0.0.1:5353` for local testing instead of household LAN mode.
3. Open `http://127.0.0.1:8080` to complete setup. System DNS settings are **not** modified automatically.

### Clean removal on Windows

Restore router and adapter DNS settings to Automatic first, then run from an Administrator PowerShell prompt:

```powershell
.\uninstall-windows.ps1
```

Existing settings and backups in `%ProgramData%\Kaaval` are preserved unless you pass `-PurgeData`.
