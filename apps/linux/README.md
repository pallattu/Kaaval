# Kaaval Ubuntu desktop wrapper (NK-919)

A minimal `WebKitGTK` window that opens the local Kaaval server-rendered dashboard from the desktop application menu while `systemd` continues owning the Rust DNS service independently (`NK-920`).

## Prerequisites (Ubuntu / Debian)

```sh
sudo apt install python3-gi gir1.2-webkit2gtk-4.1
```

## Run directly

```sh
python3 apps/linux/kaaval-desktop.py
```

Set `KAAVAL_DASHBOARD_URL` to override auto-detection from `~/.config/kaaval/kaaval.conf` or `/etc/kaaval/kaaval.conf`. Navigation is restricted to the configured dashboard host and port (`NK-917`).

## Install menu shortcut

```sh
sudo install -Dm755 apps/linux/kaaval-desktop.py /usr/local/share/kaaval/kaaval-desktop.py
sudo install -Dm644 apps/linux/kaaval.desktop /usr/local/share/applications/kaaval.desktop
```

## Verification status

- Syntax-checked with `python3 -m py_compile` and host-restriction logic verified.
- Live Ubuntu desktop accessibility (Orca screen reader + keyboard navigation) and `.deb` signing remain pending (`NK-919`, `NK-921`).
