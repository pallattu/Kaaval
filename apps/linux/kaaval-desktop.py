#!/usr/bin/env python3
"""Thin native WebKitGTK desktop window for the Kaaval dashboard (NK-919, NK-922).

Reuses the existing local server-rendered Axum/Askama dashboard without a
JavaScript build step. Restricts navigation to the configured dashboard host
and port (NK-917), and keeps the systemd service independent of this window
(NK-920). Privileged actions use pkexec with explicit confirmation dialogs
(NK-904, NK-911).
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse


DESKTOP_UA_TOKEN = "KaavalDesktop/1.0"
ALLOWED_ACTIONS = {
    "install-service",
    "apply-dns",
    "restore-dns",
    "uninstall-service",
    "pick-scan-folder",
    "reset-password",
}


def resolve_dashboard_url() -> str:
    env_url = os.environ.get("KAAVAL_DASHBOARD_URL", "").strip()
    if env_url:
        return env_url
    cfg_candidates = [
        Path.home() / ".config" / "kaaval" / "kaaval.conf",
        Path("/etc/kaaval/kaaval.conf"),
    ]
    web_listen = "127.0.0.1:8080"
    use_tls = False
    for path in cfg_candidates:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.split("#", 1)[0].strip()
            if "=" not in clean:
                continue
            key, val = [part.strip() for part in clean.split("=", 1)]
            if key == "web_listen" and val:
                web_listen = val
            elif key == "web_tls_cert" and val:
                use_tls = True
        break
    scheme = "https" if use_tls else "http"
    return f"{scheme}://{web_listen}/"


def read_dns_listen() -> tuple[str, int] | None:
    cfg_candidates = [
        Path.home() / ".config" / "kaaval" / "kaaval.conf",
        Path("/etc/kaaval/kaaval.conf"),
    ]
    for path in cfg_candidates:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.split("#", 1)[0].strip()
            if "=" not in clean:
                continue
            key, val = [part.strip() for part in clean.split("=", 1)]
            if key in ("listen", "dns_listen") and ":" in val:
                host, port_str = val.rsplit(":", 1)
                clean_host = host.strip("[]")
                if clean_host in ("0.0.0.0", "::"):
                    clean_host = "127.0.0.1"
                try:
                    return clean_host, int(port_str)
                except ValueError:
                    return None
    return None


def find_host_dns_helper() -> str | None:
    candidates = [
        Path("/usr/local/share/kaaval/host-dns.sh"),
        Path(__file__).resolve().parents[2] / "packaging" / "helpers" / "host-dns.sh",
    ]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def detect_default_interface() -> str | None:
    if not shutil.which("ip"):
        return None
    res = subprocess.run(
        ["ip", "-o", "route", "show", "default"],
        capture_output=True,
        text=True,
        timeout=3,
        check=False,
    )
    tokens = res.stdout.strip().split()
    if "dev" in tokens:
        idx = tokens.index("dev")
        if idx + 1 < len(tokens):
            return tokens[idx + 1]
    return None


def is_allowed_navigation(target_url: str, base_url: str) -> bool:
    target = urlparse(target_url)
    base = urlparse(base_url)
    if target.scheme not in ("http", "https"):
        return False
    return (
        (target.hostname or "").lower() == (base.hostname or "").lower()
        and (target.port or (443 if target.scheme == "https" else 80))
        == (base.port or (443 if base.scheme == "https" else 80))
    )


def parse_desktop_action(uri: str) -> str | None:
    parsed = urlparse(uri)
    if parsed.scheme.lower() != "kaaval-app":
        return None
    action = (parsed.hostname or "").lower()
    return action if action in ALLOWED_ACTIONS else None


def find_kaaval_config() -> Path | None:
    env_cfg = os.environ.get("KAAVAL_CONFIG", "").strip()
    candidates = ([Path(env_cfg)] if env_cfg else []) + [
        Path.home() / ".config" / "kaaval" / "kaaval.conf",
        Path("/etc/kaaval/kaaval.conf"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def find_kaaval_binary() -> str | None:
    env_bin = os.environ.get("KAAVAL_BIN", "").strip()
    if env_bin and os.access(env_bin, os.X_OK):
        return env_bin
    on_path = shutil.which("kaaval")
    if on_path:
        return on_path
    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        Path("/usr/local/bin/kaaval"),
        Path("/usr/bin/kaaval"),
        repo_root / "target" / "release" / "kaaval",
        repo_root / "target" / "debug" / "kaaval",
    ]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def validate_new_password(new_password: str, confirm_password: str) -> str | None:
    if not new_password or len(new_password) < 12:
        return "Use at least 12 characters. Dashboard access was not changed."
    if new_password != confirm_password:
        return "New password and confirmation do not match. Dashboard access was not changed."
    return None


def needs_privilege_for_config(cfg: Path) -> bool:
    return not os.access(cfg, os.W_OK) and not os.access(cfg.parent, os.W_OK)


def default_verify_os_admin() -> bool:
    if not shutil.which("pkexec"):
        return False
    res = subprocess.run(["pkexec", "true"], capture_output=True, text=True, check=False)
    return res.returncode == 0


def run_local_password_reset(
    new_password: str,
    confirm_password: str,
    *,
    config_path: Path | None = None,
    binary: str | None = None,
    verify_os_admin=None,
    run_cmd=None,
) -> tuple[bool, str]:
    """Verify OS admin first, then reset via `kaaval reset-password --password-stdin`."""
    verifier = verify_os_admin or default_verify_os_admin
    if not verifier():
        return (False, "Administrator verification canceled or failed. Dashboard access is unchanged.")
    err = validate_new_password(new_password, confirm_password)
    if err is not None:
        return (False, err)
    cfg = config_path or find_kaaval_config()
    if cfg is None:
        return (False, "Could not locate kaaval.conf. Dashboard access is unchanged.")
    bin_path = binary or find_kaaval_binary()
    if not bin_path:
        return (False, "Could not locate the kaaval binary. Dashboard access is unchanged.")
    argv = [bin_path, "reset-password", "--config", str(cfg), "--password-stdin"]
    if needs_privilege_for_config(cfg) and shutil.which("pkexec"):
        argv = ["pkexec", *argv]
    runner = run_cmd or (
        lambda cmd, **kw: subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)
    )
    res = runner(argv, input=f"{new_password}\n")
    if res.returncode == 0:
        return (True, "Password updated.")
    detail = (res.stderr or res.stdout or "").strip() or "Reset command failed."
    return (False, f"{detail} Dashboard access is unchanged.")


def build_pkexec_command(action: str) -> tuple[str, str, list[str]] | None:
    """Return (title, message, argv) for a confirmed polkit action."""
    if action == "install-service":
        return (
            "Enable background service?",
            "This enables and starts the Kaaval systemd service so protection stays active after you close this window.",
            ["pkexec", "systemctl", "enable", "--now", "kaaval"],
        )
    if action == "uninstall-service":
        return (
            "Disable background service?",
            "Restore your router or device DNS back to Automatic first so browsing continues smoothly.",
            ["pkexec", "systemctl", "disable", "--now", "kaaval"],
        )
    helper = find_host_dns_helper()
    if not helper:
        return None
    backup_dir = Path.home() / ".config" / "kaaval"
    backup_json = backup_dir / "dns-backup.json"
    backup_legacy = backup_dir / "dns-backup.txt"
    if action == "apply-dns":
        iface = detect_default_interface()
        dns = read_dns_listen()
        if not iface or not dns or dns[1] != 53:
            return None
        return (
            f"Route {iface} DNS through Kaaval?",
            "Your current DNS settings are backed up first and automatically restored if verification fails.",
            ["pkexec", helper, "apply", "--service", iface, "--dns", dns[0], "--backup-file", str(backup_json)],
        )
    if action == "restore-dns":
        backup_file = backup_json if backup_json.exists() else backup_legacy
        saved_iface = None
        if backup_file == backup_json and backup_json.exists():
            try:
                import json as _json
                data = _json.loads(backup_json.read_text(encoding="utf-8"))
                saved_iface = str(data.get("service", "")).strip() or None
            except Exception:
                saved_iface = None
        iface = saved_iface or detect_default_interface()
        if not iface:
            return None
        return (
            f"Restore previous DNS for {iface}?",
            "This restores your backed-up DNS settings on the original interface (leaving other interfaces untouched).",
            ["pkexec", helper, "restore", "--service", iface, "--backup-file", str(backup_file)],
        )
    return None


def main() -> int:
    url = resolve_dashboard_url()
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        from gi.repository import Gdk, Gtk, WebKit2
    except Exception as exc:
        print(
            f"WebKitGTK (gir1.2-webkit2gtk-4.1) is required to launch the desktop window: {exc}\n"
            f"Install it with: sudo apt install python3-gi gir1.2-webkit2gtk-4.1\n"
            f"Or open {url} directly in your browser.",
            file=sys.stderr,
        )
        return 1

    window = Gtk.Window(title="Kaaval")
    window.set_default_size(1120, 760)
    # Closing the window never stops the background systemd service (NK-920).
    window.connect("destroy", Gtk.main_quit)

    webview = WebKit2.WebView()
    settings = webview.get_settings()
    settings.set_user_agent(f"{settings.get_user_agent()} {DESKTOP_UA_TOKEN}")

    def confirm_and_run(action: str) -> None:
        spec = build_pkexec_command(action)
        if not spec or not shutil.which("pkexec"):
            msg = Gtk.MessageDialog(
                transient_for=window,
                flags=0,
                message_type=Gtk.MessageType.INFO,
                buttons=Gtk.ButtonsType.OK,
                text="Action unavailable",
            )
            msg.format_secondary_text(
                "Ensure pkexec and the Kaaval systemd service/helper are installed, and dns_listen uses port 53 for host DNS setup."
            )
            msg.run()
            msg.destroy()
            return
        title, body, argv = spec
        dlg = Gtk.MessageDialog(
            transient_for=window,
            flags=0,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.OK_CANCEL,
            text=title,
        )
        dlg.format_secondary_text(body)
        resp = dlg.run()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK:
            subprocess.Popen(argv)

    def pick_scan_folder() -> None:
        import json

        dlg = Gtk.FileChooserDialog(
            title="Select a folder to scan",
            transient_for=window,
            action=Gtk.FileChooserAction.SELECT_FOLDER,
        )
        dlg.add_buttons(
            Gtk.STOCK_CANCEL,
            Gtk.ResponseType.CANCEL,
            Gtk.STOCK_OPEN,
            Gtk.ResponseType.OK,
        )
        if dlg.run() == Gtk.ResponseType.OK:
            chosen = dlg.get_filename()
            if chosen:
                js = f"var el = document.getElementById('scan-path'); if (el) el.value = {json.dumps(chosen)};"
                webview.evaluate_javascript(js, -1, None, None, None, None, None)
        dlg.destroy()

    def show_info(title: str, body: str) -> None:
        msg = Gtk.MessageDialog(
            transient_for=window,
            flags=0,
            message_type=Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.OK,
            text=title,
        )
        msg.format_secondary_text(body)
        msg.run()
        msg.destroy()

    def reset_password_with_os_prompt() -> None:
        if not default_verify_os_admin():
            show_info(
                "Administrator verification canceled",
                "Dashboard password was not changed.",
            )
            return
        dlg = Gtk.Dialog(
            title="Reset Kaaval dashboard password",
            transient_for=window,
            flags=0,
        )
        dlg.add_buttons(
            Gtk.STOCK_CANCEL,
            Gtk.ResponseType.CANCEL,
            "Reset password",
            Gtk.ResponseType.OK,
        )
        dlg.set_default_response(Gtk.ResponseType.OK)
        box = dlg.get_content_area()
        box.set_spacing(8)
        intro = Gtk.Label(
            label="Enter and confirm a new dashboard password (12+ characters). Computer credentials are never sent to the dashboard."
        )
        intro.set_line_wrap(True)
        intro.set_xalign(0.0)
        new_label = Gtk.Label(label="New dashboard password (12+ characters)")
        new_label.set_xalign(0.0)
        new_entry = Gtk.Entry()
        new_entry.set_visibility(False)
        new_entry.set_activates_default(True)
        confirm_label = Gtk.Label(label="Confirm new password")
        confirm_label.set_xalign(0.0)
        confirm_entry = Gtk.Entry()
        confirm_entry.set_visibility(False)
        confirm_entry.set_activates_default(True)
        for widget in (intro, new_label, new_entry, confirm_label, confirm_entry):
            box.pack_start(widget, False, False, 0)
        dlg.show_all()
        new_entry.grab_focus()
        resp = dlg.run()
        new_pw = new_entry.get_text()
        confirm_pw = confirm_entry.get_text()
        dlg.destroy()
        if resp != Gtk.ResponseType.OK:
            return
        ok, message = run_local_password_reset(
            new_pw,
            confirm_pw,
            verify_os_admin=lambda: True,
        )
        if not ok:
            show_info("Password reset failed", message)
            return
        webview.load_uri(f"{url.rstrip('/')}/login?reset=ok")

    def on_decide_policy(_view, decision, decision_type):
        if decision_type == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
            req = decision.get_navigation_action().get_request()
            uri = req.get_uri()
            action = parse_desktop_action(uri)
            if action is not None:
                decision.ignore()
                if action == "pick-scan-folder":
                    pick_scan_folder()
                elif action == "reset-password":
                    reset_password_with_os_prompt()
                else:
                    confirm_and_run(action)
                return True
            if not is_allowed_navigation(uri, url):
                decision.ignore()
                return True
        return False

    def on_key_press(_win, event):
        if event.state & Gdk.ModifierType.CONTROL_MASK:
            key = Gdk.keyval_name(event.keyval)
            if key == "bracketleft" and webview.can_go_back():
                webview.go_back()
                return True
            if key == "bracketright" and webview.can_go_forward():
                webview.go_forward()
                return True
            if key in ("r", "R"):
                webview.reload()
                return True
            if key in ("w", "W"):
                window.close()
                return True
        return False

    webview.connect("decide-policy", on_decide_policy)
    window.connect("key-press-event", on_key_press)
    webview.load_uri(url)
    window.add(webview)
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
