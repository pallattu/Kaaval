#!/usr/bin/env python3
"""Thin native WebKitGTK desktop window for the NetKaaval dashboard (NK-919).

Reuses the existing local server-rendered Axum/Askama dashboard without a
JavaScript build step. Restricts navigation to the configured dashboard host
and port (NK-917).
"""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse


def resolve_dashboard_url() -> str:
    env_url = os.environ.get("NETKAAVAL_DASHBOARD_URL", "").strip()
    if env_url:
        return env_url
    cfg_candidates = [
        Path.home() / ".config" / "netkaaval" / "netkaaval.conf",
        Path("/etc/netkaaval/netkaaval.conf"),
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


def main() -> int:
    url = resolve_dashboard_url()
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        from gi.repository import Gtk, WebKit2
    except Exception as exc:
        print(
            f"WebKitGTK (gir1.2-webkit2gtk-4.1) is required to launch the desktop window: {exc}\n"
            f"Install it with: sudo apt install python3-gi gir1.2-webkit2gtk-4.1\n"
            f"Or open {url} directly in your browser.",
            file=sys.stderr,
        )
        return 1

    window = Gtk.Window(title="NetKaaval Dashboard")
    window.set_default_size(1120, 760)
    window.connect("destroy", Gtk.main_quit)

    webview = WebKit2.WebView()

    def on_decide_policy(_view, decision, decision_type):
        if decision_type == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
            req = decision.get_navigation_action().get_request()
            if not is_allowed_navigation(req.get_uri(), url):
                decision.ignore()
                return True
        return False

    webview.connect("decide-policy", on_decide_policy)
    webview.load_uri(url)
    window.add(webview)
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
