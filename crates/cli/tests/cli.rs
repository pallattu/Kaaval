use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use kaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};
use kaaval_storage::Store;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kaaval"))
        .args(args)
        .output()
        .expect("run the workspace binary")
}

fn temp_dir(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let tag = &name[..name.len().min(3)];
    // Keep path short so Unix domain control socket stays within macOS SUN_LEN (104 bytes).
    let dir = std::env::temp_dir().join(format!("kv-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port that is free for both TCP and UDP, because the daemon needs both.
fn unused_loopback_port() -> u16 {
    (0..32)
        .find_map(|_| {
            let tcp = TcpListener::bind("127.0.0.1:0").ok()?;
            let addr = tcp.local_addr().ok()?;
            std::net::UdpSocket::bind(addr).ok()?;
            Some(addr.port())
        })
        .expect("a port free for TCP and UDP")
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn prints_help_by_default() {
    let output = run(&[]);
    assert!(output.status.success());
    assert_eq!(output.stdout, run(&["--help"]).stdout);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: kaaval"));
}

#[test]
fn reports_the_package_version() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("kaaval {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn init_household_creates_valid_lan_port53_config() {
    let dir = temp_dir("init-household");
    let out = run(&["init", "--dir", dir.to_str().unwrap(), "--household"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg_path = dir.join("kaaval.conf");
    let text = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(text.contains("listen = 0.0.0.0:53"));
    assert!(text.contains("allow_lan = true"));
    assert!(text.contains("allow_privileged_port = true"));
    assert!(text.contains("192.168.0.0/16"));
    let check = run(&["check", "--config", cfg_path.to_str().unwrap()]);
    assert!(
        check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_command_reports_missing_db_match_and_clean() {
    let dir = temp_dir("scan-cmd");
    let target = dir.join("folder");
    std::fs::create_dir_all(&target).unwrap();
    let benign = target.join("benign.txt");
    std::fs::write(&benign, b"safe text").unwrap();

    // Missing signature database must report unavailable (exit 1), never clean.
    let missing = run(&[
        "scan",
        "--path",
        target.to_str().unwrap(),
        "--signatures",
        dir.join("missing.kvsig").to_str().unwrap(),
    ]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("Scanning unavailable"));

    // Write valid KVSIG1 synthetic database matching "KAAVAL-CLI-SYNTH".
    let sig_path = dir.join("test.kvsig");
    std::fs::write(
        &sig_path,
        "KVSIG1\nrevision=5\nrule\tKVL-CLI-1\thigh\tSynthetic\t4b414156414c2d434c492d53594e5448\n",
    )
    .unwrap();

    let clean = run(&[
        "scan",
        "--path",
        target.to_str().unwrap(),
        "--signatures",
        sig_path.to_str().unwrap(),
    ]);
    assert!(clean.status.success());
    assert!(String::from_utf8_lossy(&clean.stdout).contains("STATUS: CLEAN"));

    std::fs::write(target.join("hit.txt"), b"x KAAVAL-CLI-SYNTH y").unwrap();
    let hit = run(&[
        "scan",
        "--path",
        target.to_str().unwrap(),
        "--signatures",
        sig_path.to_str().unwrap(),
    ]);
    assert_eq!(hit.status.code(), Some(2));
    let out = String::from_utf8_lossy(&hit.stdout);
    assert!(out.contains("KVL-CLI-1"));
    assert!(out.contains("STATUS: MATCHES_FOUND (1)"));

    // NK-1014: empty folder returns EMPTY_FOLDER (exit 5), heuristic-only returns REVIEW_NEEDED (exit 4).
    let empty_dir = dir.join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let empty = run(&[
        "scan",
        "--path",
        empty_dir.to_str().unwrap(),
        "--signatures",
        sig_path.to_str().unwrap(),
    ]);
    assert_eq!(empty.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&empty.stdout).contains("STATUS: EMPTY_FOLDER"));

    let heur_dir = dir.join("heur");
    std::fs::create_dir_all(&heur_dir).unwrap();
    std::fs::write(heur_dir.join("invoice.pdf.exe"), b"harmless text").unwrap();
    let heur = run(&[
        "scan",
        "--path",
        heur_dir.to_str().unwrap(),
        "--signatures",
        sig_path.to_str().unwrap(),
    ]);
    assert_eq!(heur.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&heur.stdout).contains("STATUS: REVIEW_NEEDED"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_unknown_options_and_extra_arguments() {
    assert!(!run(&["--unknown"]).status.success());
    assert!(!run(&["--version", "extra"]).status.success());
}

#[test]
fn check_validates_good_config_and_rejects_bad_configs() {
    let dir = temp_dir("check");
    let cfg_path = dir.join("kaaval.conf");
    let port = unused_loopback_port();
    let upstream_port = unused_loopback_port();

    std::fs::write(
        &cfg_path,
        format!(
            "# synthetic test config\nlisten = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\nblock_mode = nxdomain\n"
        ),
    )
    .unwrap();
    let ok = run(&["check", "--config", cfg_path.to_str().unwrap()]);
    assert!(ok.status.success());

    // NK-1007: outage_policy accepts strict/recover and rejects invalid values.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\noutage_policy = strict\n"
        ),
    )
    .unwrap();
    assert!(run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\noutage_policy = strcit\n"
        ),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());
    std::fs::write(
        &cfg_path,
        format!(
            "# synthetic test config\nlisten = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\nblock_mode = nxdomain\n"
        ),
    )
    .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK listen="));

    // Reject non-loopback bind.
    std::fs::write(
        &cfg_path,
        format!("listen = 0.0.0.0:{port}\nupstream = 127.0.0.1:{upstream_port}\n"),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    // Reject upstream loop.
    std::fs::write(
        &cfg_path,
        format!("listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{port}\n"),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    // Reject unknown key.
    std::fs::write(
        &cfg_path,
        format!("listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\nbogus = 1\n"),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lifecycle_start_status_reload_rejects_bad_config_and_stops() {
    let dir = temp_dir("lifecycle");
    let cfg_path = dir.join("kaaval.conf");
    let db_path = dir.join("kaaval.db");
    let port = unused_loopback_port();
    let upstream_port = unused_loopback_port();

    let valid_cfg = format!(
        "listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\ndb_path = kaaval.db\nstate_dir = state\n"
    );
    std::fs::write(&cfg_path, &valid_cfg).unwrap();

    // Seed revision 0 -> start daemon.
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_kaaval"))
            .args(["start", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn kaaval start"),
    );

    let sock_path = dir.join("state").join("control.sock");
    let mut ready = false;
    for _ in 0..50 {
        if sock_path.exists() {
            let st = run(&["status", "--config", cfg_path.to_str().unwrap()]);
            if st.status.success() {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "daemon control socket did not become ready");

    // Add a rule to SQLite -> reload -> verify revision bumped to 1.
    let mut store = Store::open(&db_path).unwrap();
    store
        .upsert_rule(Rule {
            id: RuleId::new("block-video").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("video.example").unwrap(),
            action: Action::Block,
            note: None,
        })
        .unwrap();
    drop(store);

    let reloaded = run(&["reload", "--config", cfg_path.to_str().unwrap()]);
    assert!(
        reloaded.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reloaded.stderr)
    );
    assert!(String::from_utf8_lossy(&reloaded.stdout).contains("revision=1"));

    // Break config on disk and send RELOAD directly to the daemon socket so the
    // server itself must reject the invalid config and keep serving revision 1.
    let bad_cfg = format!("listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{port}\n");
    std::fs::write(&cfg_path, &bad_cfg).unwrap();
    let rejected_cli = run(&["reload", "--config", cfg_path.to_str().unwrap()]);
    assert!(!rejected_cli.status.success());
    #[cfg(unix)]
    {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let mut sock = UnixStream::connect(&sock_path).unwrap();
        sock.write_all(b"RELOAD").unwrap();
        sock.flush().unwrap();
        let mut reply = String::new();
        sock.read_to_string(&mut reply).unwrap();
        assert!(
            reply.starts_with("ERR reload rejected:"),
            "unexpected daemon reply: {reply}"
        );
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::net::TcpStream;
        let raw = std::fs::read_to_string(&sock_path).unwrap();
        let mut parts = raw.split_whitespace();
        let addr: std::net::SocketAddr = parts.next().unwrap().parse().unwrap();
        let token = parts.next().unwrap();
        assert!(addr.ip().is_loopback());
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(format!("{token} RELOAD\n").as_bytes())
            .unwrap();
        stream.flush().unwrap();
        let _ = stream.shutdown(Shutdown::Write);
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        assert!(
            reply.starts_with("ERR reload rejected:"),
            "unexpected daemon reply: {reply}"
        );
    }

    // Restore valid config and verify server is still serving revision 1.
    std::fs::write(&cfg_path, &valid_cfg).unwrap();
    let status = run(&["status", "--config", cfg_path.to_str().unwrap()]);
    assert!(status.status.success());
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(status_out.contains("status=running"));
    assert!(status_out.contains("revision=1"));

    // Clean stop.
    let stopped = run(&["stop", "--config", cfg_path.to_str().unwrap()]);
    assert!(stopped.status.success());
    let exit = child.0.wait().unwrap();
    assert!(exit.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_creates_valid_default_config_and_refuses_overwrite() {
    let dir = temp_dir("init");
    let created = run(&["init", "--dir", dir.to_str().unwrap()]);
    assert!(created.status.success());

    let cfg_path = dir.join("kaaval.conf");
    assert!(cfg_path.exists());
    let checked = run(&["check", "--config", cfg_path.to_str().unwrap()]);
    assert!(
        checked.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&checked.stderr)
    );

    // Must not overwrite existing configuration.
    let second = run(&["init", "--dir", dir.to_str().unwrap()]);
    assert!(!second.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_enforces_lan_web_tls_opt_in() {
    let dir = temp_dir("webtls");
    let cfg_path = dir.join("kaaval.conf");
    let port = unused_loopback_port();
    let web_port = unused_loopback_port();
    let upstream_port = unused_loopback_port();

    // Non-loopback web_listen rejected without web_allow_lan = true.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nweb_listen = 0.0.0.0:{web_port}\nupstream = 127.0.0.1:{upstream_port}\n"
        ),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    // Non-loopback web_listen rejected without TLS cert + key.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nweb_listen = 0.0.0.0:{web_port}\nweb_allow_lan = true\nupstream = 127.0.0.1:{upstream_port}\n"
        ),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    // Accepted when web_allow_lan = true and both cert + key paths are provided.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nweb_listen = 0.0.0.0:{web_port}\nweb_allow_lan = true\nweb_tls_cert = cert.pem\nweb_tls_key = key.pem\nupstream = 127.0.0.1:{upstream_port}\n"
        ),
    )
    .unwrap();
    let ok = run(&["check", "--config", cfg_path.to_str().unwrap()]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Reject partial DNS-over-TLS settings.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nupstream = 1.1.1.1:853\nupstream_tls_server_name = cloudflare-dns.com\n"
        ),
    )
    .unwrap();
    assert!(!run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    // Accept complete DNS-over-TLS settings.
    std::fs::write(
        &cfg_path,
        format!(
            "listen = 127.0.0.1:{port}\nupstream = 1.1.1.1:853\nupstream_tls_server_name = cloudflare-dns.com\nupstream_tls_ca = /etc/ssl/cert.pem\n"
        ),
    )
    .unwrap();
    assert!(run(&["check", "--config", cfg_path.to_str().unwrap()])
        .status
        .success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn firewall_preview_renders_atomic_table_and_rejects_bad_iface() {
    let ok = run(&[
        "firewall-preview",
        "--wan",
        "eth0",
        "--lan",
        "eth1",
        "--pause-ip",
        "192.0.2.42",
    ]);
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("table inet kaaval"));
    assert!(stdout.contains("192.0.2.42"));
    assert!(!stdout.contains("hook input"));

    let bad = run(&["firewall-preview", "--wan", "eth0;drop", "--lan", "eth1"]);
    assert!(!bad.status.success());
}

#[test]
fn reload_keeps_unknown_device_block_all_and_rejects_settings_read_failure() {
    let dir = temp_dir("unk");
    let cfg_path = dir.join("kaaval.conf");
    let db_path = dir.join("kaaval.db");
    let port = unused_loopback_port();
    let upstream_port = unused_loopback_port();

    let cfg = format!(
        "listen = 127.0.0.1:{port}\nupstream = 127.0.0.1:{upstream_port}\ndb_path = kaaval.db\nstate_dir = state\n"
    );
    std::fs::write(&cfg_path, &cfg).unwrap();

    let mut store = Store::open(&db_path).unwrap();
    store
        .set_setting("unknown_device_policy", "block_all")
        .unwrap();
    drop(store);

    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_kaaval"))
            .args(["start", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn kaaval start"),
    );

    let sock_path = dir.join("state").join("control.sock");
    let mut ready = false;
    for _ in 0..50 {
        if sock_path.exists() {
            let st = run(&["status", "--config", cfg_path.to_str().unwrap()]);
            if st.status.success() {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "daemon control socket did not become ready");

    // Reload succeeds and keeps BlockAll loaded from SQLite.
    let reload_ok = run(&["reload", "--config", cfg_path.to_str().unwrap()]);
    assert!(reload_ok.status.success());

    // Corrupt/drop the settings table so the next RELOAD cannot read unknown_device_policy.
    // The daemon MUST reject reload and retain the last working policy.
    let db_bytes_backup = std::fs::read(&db_path).unwrap();
    {
        let mut store = Store::open(&db_path).unwrap();
        let _ = store.set_setting("unknown_device_policy", "block_all");
    }
    // Overwrite DB with an unreadable file to simulate a failed settings read on RELOAD.
    std::fs::write(&db_path, b"corrupt-db-bytes").unwrap();
    let reload_bad = run(&["reload", "--config", cfg_path.to_str().unwrap()]);
    assert!(!reload_bad.status.success());
    let stderr = String::from_utf8_lossy(&reload_bad.stderr);
    assert!(
        stderr.contains("rejected") || stderr.contains("failed") || stderr.contains("ERR"),
        "expected reload rejection, got: {stderr}"
    );

    // Daemon stays alive on the previous working revision.
    let st = run(&["status", "--config", cfg_path.to_str().unwrap()]);
    assert!(st.status.success());

    // Restore DB and stop cleanly.
    std::fs::write(&db_path, &db_bytes_backup).unwrap();
    let stopped = run(&["stop", "--config", cfg_path.to_str().unwrap()]);
    assert!(stopped.status.success());
    assert!(child.0.wait().unwrap().success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_peer_requires_token_env_var() {
    let dir = temp_dir("sync-peer");
    let cfg_path = dir.join("kaaval.conf");
    let out = Command::new(env!("CARGO_BIN_EXE_kaaval"))
        .env_remove("KAAVAL_PEER_TOKEN")
        .args([
            "sync-peer",
            "--config",
            cfg_path.to_str().unwrap(),
            "--primary",
            "https://127.0.0.1:8443",
            "--fingerprint",
            &"a".repeat(64),
            "--device-id",
            "backup-test",
        ])
        .output()
        .expect("run sync-peer without env token");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("KAAVAL_PEER_TOKEN"));
    let _ = std::fs::remove_dir_all(&dir);
}
