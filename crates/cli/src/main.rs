//! Entry point for the Kaaval CLI.

mod config;
mod control;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use config::AppConfig;
use control::{bind_control_socket, send_command, serve_control, ControlState};
use kaaval_dns::{DnsServer, DynamicProfileResolver, SystemClock, SystemWallClock, WallClock};
use kaaval_storage::Store;
use kaaval_web::{
    apply_runtime_policy_state, build_router, load_runtime_policy_state, WebConfig, WebState,
    DEFAULT_SESSION_TTL,
};

const HELP: &str = "Kaaval | Local network controls
Usage: kaaval [--help | --version]
       kaaval init           --dir <path> [--household]
       kaaval check          --config <path>
       kaaval start          --config <path>
       kaaval status         --config <path>
       kaaval pause          --config <path> --minutes <0|5|15|60> (family restrictions only; security stays active)
       kaaval reload         --config <path>
       kaaval stop           --config <path>
       kaaval backup         --config <path> --out <file>
       kaaval restore        --config <path> --from <file>
       kaaval reset-password --config <path> --password-stdin
       kaaval scan           --path <dir> --signatures <file>
       kaaval update-defs    --db <active> --payload <file> --sha256 <hex> --revision <n>
       kaaval quarantine     list|restore|delete --dir <dir> [--id <id>]
       kaaval sync-peer      --config <path> --primary <https://host:port> --fingerprint <sha256> --device-id <id>
       kaaval firewall-preview --wan <if> --lan <if> [--pause-ip <ip>]

Local-first DNS filtering service. Plain init defaults to loopback; pass --household for full LAN port-53 protection.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--version" || flag == "-V" => {
            println!("kaaval {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [cmd, flag, path] if cmd == "init" && flag == "--dir" => run_init(Path::new(path), false),
        [cmd, flag, path, mode] if cmd == "init" && flag == "--dir" && mode == "--household" => {
            run_init(Path::new(path), true)
        }
        [cmd, flag, path] if flag == "--config" => {
            let config_path = PathBuf::from(path);
            match cmd.as_str() {
                "check" => run_check(&config_path),
                "start" => run_start(&config_path),
                "status" => run_control_cmd(&config_path, "STATUS"),
                "reload" => run_control_cmd(&config_path, "RELOAD"),
                "stop" => run_control_cmd(&config_path, "STOP"),
                _ => reject_args(),
            }
        }
        [cmd, cfg_flag, cfg_path, extra_flag, extra_val]
            if cmd == "pause" && cfg_flag == "--config" && extra_flag == "--minutes" =>
        {
            run_control_cmd(&PathBuf::from(cfg_path), &format!("PAUSE {extra_val}"))
        }
        [cmd, cfg_flag, cfg_path, extra_flag, extra_val]
            if cmd == "backup" && cfg_flag == "--config" && extra_flag == "--out" =>
        {
            run_backup(Path::new(cfg_path), Path::new(extra_val))
        }
        [cmd, cfg_flag, cfg_path, extra_flag, extra_val]
            if cmd == "restore" && cfg_flag == "--config" && extra_flag == "--from" =>
        {
            run_restore(Path::new(cfg_path), Path::new(extra_val))
        }
        [cmd, cfg_flag, cfg_path, stdin_flag]
            if cmd == "reset-password"
                && cfg_flag == "--config"
                && stdin_flag == "--password-stdin" =>
        {
            run_reset_password(Path::new(cfg_path))
        }
        [cmd, path_flag, target, sig_flag, sig_path]
            if cmd == "scan" && path_flag == "--path" && sig_flag == "--signatures" =>
        {
            run_scan(Path::new(target), Path::new(sig_path))
        }
        [cmd, db_flag, db_path, p_flag, payload_path, h_flag, sha, r_flag, rev]
            if cmd == "update-defs"
                && db_flag == "--db"
                && p_flag == "--payload"
                && h_flag == "--sha256"
                && r_flag == "--revision" =>
        {
            run_update_defs(Path::new(db_path), Path::new(payload_path), sha, rev)
        }
        [cmd, action, d_flag, dir]
            if cmd == "quarantine" && action == "list" && d_flag == "--dir" =>
        {
            run_quarantine_list(Path::new(dir))
        }
        [cmd, action, d_flag, dir, id_flag, id]
            if cmd == "quarantine"
                && (action == "restore" || action == "delete")
                && d_flag == "--dir"
                && id_flag == "--id" =>
        {
            run_quarantine_action(action, Path::new(dir), id)
        }
        [cmd, w_flag, wan, l_flag, lan]
            if cmd == "firewall-preview" && w_flag == "--wan" && l_flag == "--lan" =>
        {
            run_firewall_preview(wan, lan, None)
        }
        [cmd, w_flag, wan, l_flag, lan, p_flag, ip]
            if cmd == "firewall-preview"
                && w_flag == "--wan"
                && l_flag == "--lan"
                && p_flag == "--pause-ip" =>
        {
            run_firewall_preview(wan, lan, Some(ip))
        }
        [cmd, cfg_f, cfg_p, pri_f, pri_u, fp_f, fp_v, dev_f, dev_id]
            if cmd == "sync-peer"
                && cfg_f == "--config"
                && pri_f == "--primary"
                && fp_f == "--fingerprint"
                && dev_f == "--device-id" =>
        {
            run_sync_peer(Path::new(cfg_p), pri_u, fp_v, dev_id)
        }
        _ => reject_args(),
    }
}

fn run_firewall_preview(wan: &str, lan: &str, pause_ip: Option<&str>) -> ExitCode {
    let mut set = kaaval_firewall::PauseRuleset::new(wan, lan);
    if let Some(raw_ip) = pause_ip {
        let Ok(ip) = raw_ip.parse::<std::net::IpAddr>() else {
            eprintln!("Invalid IP address: {raw_ip}");
            return ExitCode::from(1);
        };
        set.pause_ip(ip);
    }
    match set.render_nft_script() {
        Ok(script) => {
            print!("{script}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Firewall preview failed: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_scan(target: &Path, signatures_path: &Path) -> ExitCode {
    let db = match kaaval_signatures::SignatureDb::load_file(signatures_path) {
        Ok(db) => db,
        Err(err) => {
            eprintln!("Scanning unavailable: {err}");
            return ExitCode::from(1);
        }
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let report = kaaval_scanner::scan_path(
        target,
        &db,
        &kaaval_scanner::ScanLimits::default(),
        &cancel,
        |_| {},
    );
    println!(
        "Scanned {} file(s) with signature database revision {}.",
        report.files_scanned, report.db_revision
    );
    for m in &report.matches {
        println!(
            "MATCH rule={} severity={:?} path={}",
            m.finding.rule_id,
            m.finding.severity,
            m.path.display()
        );
    }
    let mut heuristic_count = 0usize;
    let scan_limits = kaaval_scanner::ScanLimits::default();
    if !report.cancelled {
        let mut h_stack = vec![target.to_path_buf()];
        let mut h_seen = 0usize;
        while let Some(h_path) = h_stack.pop() {
            if h_seen >= 200 || heuristic_count >= 50 {
                break;
            }
            let Ok(meta) = std::fs::symlink_metadata(&h_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&h_path) {
                    for e in entries.flatten() {
                        if h_stack.len() >= 1_000 {
                            break;
                        }
                        h_stack.push(e.path());
                    }
                }
                continue;
            }
            if !meta.is_file() || meta.len() > scan_limits.max_file_bytes {
                continue;
            }
            h_seen += 1;
            if let Ok(bytes) = std::fs::read(&h_path) {
                for h in kaaval_heuristics::inspect(&h_path, &bytes) {
                    heuristic_count += 1;
                    println!(
                        "HEURISTIC (uncertain) code={} confidence={:?} path={} reason={}",
                        h.code,
                        h.confidence,
                        h_path.display(),
                        h.reason
                    );
                    if heuristic_count >= 50 {
                        break;
                    }
                }
            }
        }
    }
    for s in &report.skipped {
        println!("SKIPPED path={} reason={:?}", s.path.display(), s.reason);
    }
    let status = kaaval_scanner::classify_scan_status(
        report.files_scanned,
        report.matches.len(),
        heuristic_count,
        report.skipped.len(),
        report.incomplete,
        report.cancelled,
    );
    match status.cli_label {
        "MATCHES_FOUND" => println!("STATUS: MATCHES_FOUND ({})", report.matches.len()),
        "REVIEW_NEEDED" => println!("STATUS: REVIEW_NEEDED (heuristics={heuristic_count})"),
        "INCOMPLETE" => println!(
            "STATUS: INCOMPLETE (skipped={}, cancelled={})",
            report.skipped.len(),
            report.cancelled
        ),
        other => println!("STATUS: {other}"),
    }
    ExitCode::from(status.cli_exit_code)
}

fn run_update_defs(
    db_path: &Path,
    payload_path: &Path,
    sha256: &str,
    revision_raw: &str,
) -> ExitCode {
    let Ok(revision) = revision_raw.parse::<u64>() else {
        eprintln!("Invalid --revision '{revision_raw}'");
        return ExitCode::from(2);
    };
    let payload = match std::fs::read(payload_path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("Failed to read payload '{}': {err}", payload_path.display());
            return ExitCode::from(1);
        }
    };
    let updater = kaaval_updater::DefinitionUpdater::new(db_path);
    let manifest = kaaval_updater::UpdateManifest {
        revision,
        sha256_hex: sha256.to_owned(),
        format: kaaval_signatures::FORMAT_MAGIC.to_owned(),
        expires_unix: None,
    };
    match updater.apply_update(&payload, &manifest) {
        Ok(out) => {
            println!(
                "OK updated definitions rev={} rules={} (previous={:?})",
                out.active_revision, out.rule_count, out.previous_revision
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Definition update rejected: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_quarantine_list(dir: &Path) -> ExitCode {
    let store = match kaaval_quarantine::QuarantineStore::open(dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Quarantine error: {err}");
            return ExitCode::from(1);
        }
    };
    match store.list() {
        Ok(entries) => {
            for e in entries {
                println!(
                    "{}\trule={}\tbytes={}\tpath={}",
                    e.id,
                    e.rule_id,
                    e.byte_len,
                    e.original_path.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Quarantine error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_quarantine_action(action: &str, dir: &Path, id: &str) -> ExitCode {
    let store = match kaaval_quarantine::QuarantineStore::open(dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Quarantine error: {err}");
            return ExitCode::from(1);
        }
    };
    let now = SystemWallClock.unix_secs();
    let res = if action == "restore" {
        store
            .restore(id, now)
            .map(|p| format!("OK restored {}", p.display()))
    } else {
        store
            .delete_permanently(id, now)
            .map(|()| format!("OK deleted {id}"))
    };
    match res {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Quarantine error: {err}");
            ExitCode::from(1)
        }
    }
}

fn reject_args() -> ExitCode {
    eprintln!("Unsupported arguments. Run kaaval --help.");
    ExitCode::from(2)
}

fn run_init(dir: &Path, household: bool) -> ExitCode {
    if let Err(err) = std::fs::create_dir_all(dir) {
        eprintln!("Failed to create directory '{}': {err}", dir.display());
        return ExitCode::from(1);
    }
    let cfg_path = dir.join("kaaval.conf");
    if cfg_path.exists() {
        eprintln!(
            "Config '{}' already exists; leaving unchanged.",
            cfg_path.display()
        );
        return ExitCode::from(1);
    }
    let template = if household {
        "\
# Kaaval household configuration (generated by kaaval init --household)
# Protects your Mac and private home LAN devices on standard DNS port 53.
# Dashboard stays private on loopback (127.0.0.1:8080) until LAN HTTPS is enabled.
# Protective upstream DNS defaults to Quad9 (blocks known malware, phishing, and botnets).
listen = 0.0.0.0:53
web_listen = 127.0.0.1:8080
upstream = 9.9.9.9:53
block_mode = nxdomain
db_path = kaaval.db
state_dir = state
allow_lan = true
allow_privileged_port = true
allowed_clients = 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
"
    } else {
        "\
# Kaaval configuration (generated by kaaval init)
# Safe defaults: loopback-only DNS on high port 5354 (avoids mDNS on 5353), dashboard on 8080.
# Protective upstream DNS defaults to Quad9 (blocks known malware, phishing, and botnets).
# Alternatives:
#   Cloudflare Security (malware): 1.1.1.2:53
#   Cloudflare Family (malware + adult): 1.1.1.3:53
#   Standard unfiltered (custom): 1.1.1.1:53
listen = 127.0.0.1:5354
web_listen = 127.0.0.1:8080
upstream = 9.9.9.9:53
block_mode = nxdomain
db_path = kaaval.db
state_dir = state

# Optional LAN/port-53 mode (uncomment only after saving your original router DNS):
# allow_lan = true
# allow_privileged_port = true
# allowed_clients = 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
"
    };
    if let Err(err) = std::fs::write(&cfg_path, template) {
        eprintln!("Failed to write '{}': {err}", cfg_path.display());
        return ExitCode::from(1);
    }
    println!(
        "OK initialized config={} (start with: kaaval start --config {})",
        cfg_path.display(),
        cfg_path.display()
    );
    ExitCode::SUCCESS
}

fn run_check(config_path: &Path) -> ExitCode {
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let snapshot = match store.load_active_snapshot() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Policy invalid: {err}");
            return ExitCode::from(1);
        }
    };
    println!(
        "OK listen={} upstreams={} revision={} rules={}",
        cfg.listen,
        cfg.upstreams.len(),
        snapshot.revision(),
        snapshot.rules().len()
    );
    ExitCode::SUCCESS
}

fn run_backup(config_path: &Path, dest: &Path) -> ExitCode {
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database error: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = store.backup_to(dest) {
        eprintln!("Backup failed: {err}");
        return ExitCode::from(1);
    }
    println!("OK backup={}", dest.display());
    ExitCode::SUCCESS
}

fn run_restore(config_path: &Path, src: &Path) -> ExitCode {
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let mut store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database error: {err}");
            return ExitCode::from(1);
        }
    };
    match kaaval_web::restore_backup(&mut store, src) {
        Ok(snap) => {
            println!("OK restored revision={}", snap.revision());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Restore failed: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_reset_password(config_path: &Path) -> ExitCode {
    use std::io::Read;
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let mut input = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("Failed to read password from stdin: {err}");
        return ExitCode::from(1);
    }
    let password = input.trim_end_matches(&['\r', '\n'][..]);
    let store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database error: {err}");
            return ExitCode::from(1);
        }
    };
    let state = WebState::new(store, DEFAULT_SESSION_TTL, false);
    if let Err(err) = state.reset_admin_password(password) {
        eprintln!("Password reset failed: {err}");
        return ExitCode::from(1);
    }
    // Notify any running daemon immediately so in-memory sessions drop right away (NK-1026).
    let sock = cfg.control_socket_path();
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        let _ = rt.block_on(send_command(&sock, "CLEAR_SESSIONS"));
    }
    println!("OK password_reset");
    ExitCode::SUCCESS
}

fn run_sync_peer(
    config_path: &Path,
    primary_url: &str,
    fingerprint: &str,
    device_id: &str,
) -> ExitCode {
    let bearer_token = match std::env::var("KAAVAL_PEER_TOKEN") {
        Ok(val) if !val.trim().is_empty() => val,
        _ => {
            eprintln!("KAAVAL_PEER_TOKEN environment variable is required for sync-peer.");
            return ExitCode::from(1);
        }
    };
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database error: {err}");
            return ExitCode::from(1);
        }
    };
    let state = WebState::new(store, DEFAULT_SESSION_TTL, false);
    let sync_cfg = kaaval_web::peer_sync::PeerSyncConfig {
        primary_url: primary_url.to_owned(),
        pinned_fingerprint_hex: fingerprint.to_owned(),
        bearer_token,
        device_id: device_id.to_owned(),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize runtime: {err}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(kaaval_web::peer_sync::sync_from_primary_once(
        &state, &sync_cfg,
    )) {
        Ok(outcome) => {
            if outcome.updated {
                let _ = rt.block_on(send_command(&cfg.control_socket_path(), "RELOAD"));
            }
            println!(
                "OK synced rev={} rules={} updated={}",
                outcome.applied_revision, outcome.rule_count, outcome.updated
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Peer sync failed: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_control_cmd(config_path: &Path, command: &str) -> ExitCode {
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize runtime: {err}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(send_command(&cfg.control_socket_path(), command)) {
        Ok(reply) if reply.starts_with("OK") => {
            println!("{reply}");
            ExitCode::SUCCESS
        }
        Ok(reply) => {
            eprintln!("{reply}");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn role_starts_dns(role: Option<&str>) -> bool {
    !matches!(role.map(str::trim), Some("endpoint") | Some("connect"))
}

fn run_start(config_path: &Path) -> ExitCode {
    let cfg = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Configuration invalid: {err}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&cfg.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Database error: {err}");
            return ExitCode::from(1);
        }
    };
    let initial_runtime = match load_runtime_policy_state(&store, None) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Policy error: {err}");
            return ExitCode::from(1);
        }
    };
    let initial_role = store.get_setting("kaaval_role_v1").ok().flatten();
    let starts_dns = role_starts_dns(initial_role.as_deref());
    let initial_rev = initial_runtime.revision();
    let socket_path = cfg.control_socket_path();
    let db_path = cfg.db_path.clone();
    let web_listen = cfg.web_listen;
    let web_allow_lan = cfg.web_allow_lan;
    let web_tls_cert = cfg.web_tls_cert.clone();
    let web_tls_key = cfg.web_tls_key.clone();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let result = rt.block_on(async move {
        if !starts_dns {
            let role_name = initial_role.as_deref().unwrap_or("endpoint").trim();
            let Some(addr) = web_listen else {
                println!(
                    "Role '{role_name}' does not run the local DNS resolver and no web_listen is configured; exiting."
                );
                return Ok::<(), String>(());
            };
            let tls_configured = web_tls_cert.is_some() && web_tls_key.is_some();
            let mut web_cfg = WebConfig::loopback(addr.port());
            web_cfg.bind_addr = addr;
            web_cfg.allow_lan_admin = web_allow_lan;
            web_cfg.tls_configured = tls_configured;
            web_cfg
                .validate()
                .map_err(|e| format!("invalid dashboard configuration: {e}"))?;
            let web_store =
                Store::open(&db_path).map_err(|e| format!("dashboard database error: {e}"))?;
            let web_state = Arc::new(
                WebState::with_dependencies(
                    web_store,
                    DEFAULT_SESSION_TTL,
                    tls_configured,
                    Arc::new(SystemClock),
                    None,
                )
                .with_lan_admin(web_allow_lan)
                .with_tls_cert_path(web_tls_cert.clone())
            .with_endpoint_dir(
                    db_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join("endpoint"),
                ),
            );
            web_state.spawn_defs_updater(std::time::Duration::from_secs(6 * 3600));
            web_state.spawn_endpoint_scheduler(std::time::Duration::from_secs(60));
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("failed to bind dashboard listener {addr}: {e}"))?;
            let node_id = web_state.node_id.clone();
            let router = build_router(web_state);
            if let (Some(cert), Some(key)) = (web_tls_cert, web_tls_key) {
                println!("Role '{role_name}': DNS resolver skipped; dashboard listening on https://{addr}");
                let mdns_task = if web_allow_lan {
                    kaaval_web::mdns::spawn_mdns_advertiser(node_id, addr)
                } else {
                    None
                };
                let web_task = tokio::spawn(async move {
                    if let Err(err) =
                        kaaval_web::serve_tls_listener(listener, router, &cert, &key).await
                    {
                        eprintln!("Dashboard TLS error: {err}");
                    }
                });
                tokio::select! {
                    _ = web_task => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
                if let Some(mt) = mdns_task {
                    mt.abort();
                }
            } else {
                println!("Role '{role_name}': DNS resolver skipped; dashboard listening on http://{addr}");
                let web_task = tokio::spawn(async move {
                    let _ = kaaval_web::serve_listener(listener, router).await;
                });
                tokio::select! {
                    _ = web_task => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            return Ok::<(), String>(());
        }

        let profile_resolver = Arc::new(DynamicProfileResolver::new(
            initial_runtime.device_registry.clone(),
        ));
        let server = DnsServer::bind_with(
            cfg.to_dns_config(),
            initial_runtime.snapshot.clone(),
            profile_resolver.clone(),
            Arc::new(SystemClock),
        )
        .await
        .map_err(|e| format!("failed to bind DNS listener: {e}"))?;
        let handle = server.handle();
        apply_runtime_policy_state(initial_runtime, &handle, Some(&profile_resolver));
        let control_listener = bind_control_socket(&socket_path)
            .map_err(|e| format!("failed to bind control socket: {e}"))?;

        let mut control_web_state: Option<Arc<WebState>> = None;
        let mut mdns_task: Option<tokio::task::JoinHandle<()>> = None;
        let web_task = if let Some(addr) = web_listen {
            let tls_configured = web_tls_cert.is_some() && web_tls_key.is_some();
            let mut web_cfg = WebConfig::loopback(addr.port());
            web_cfg.bind_addr = addr;
            web_cfg.allow_lan_admin = web_allow_lan;
            web_cfg.tls_configured = tls_configured;
            web_cfg
                .validate()
                .map_err(|e| format!("invalid dashboard configuration: {e}"))?;
            let web_store =
                Store::open(&db_path).map_err(|e| format!("dashboard database error: {e}"))?;
            let activity_db_path = db_path.with_file_name("activity.db");
            let mut web_state = WebState::with_dependencies(
                web_store,
                DEFAULT_SESSION_TTL,
                tls_configured,
                Arc::new(SystemClock),
                Some(handle.clone()),
            )
            .with_profile_resolver(profile_resolver.clone())
            .with_lan_admin(web_allow_lan)
            .with_tls_cert_path(web_tls_cert.clone())
            .with_endpoint_dir(
                db_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join("endpoint"),
            );
            if let Ok(mut act_store) = kaaval_storage::ActivityStore::open(&activity_db_path) {
                if handle.activity_log_enabled() {
                    let now_unix = SystemWallClock.unix_secs();
                    if let Ok(rows) = act_store.recent(
                        now_unix,
                        kaaval_storage::DEFAULT_ACTIVITY_RETENTION_SECS,
                        kaaval_dns::MAX_ACTIVITY_LOG_ENTRIES,
                    ) {
                        let seeded = rows
                            .into_iter()
                            .filter_map(|r| {
                                let ip = r.client_ip.parse::<std::net::IpAddr>().ok()?;
                                let action = match r.action.as_str() {
                                    "allow" => kaaval_core::Action::Allow,
                                    "block" => kaaval_core::Action::Block,
                                    _ => return None,
                                };
                                let profile_id =
                                    r.profile_id.and_then(|p| kaaval_core::ProfileId::new(&p));
                                Some(kaaval_dns::ActivityEntry {
                                    timestamp_unix: r.timestamp_unix,
                                    client_ip: ip,
                                    profile_id,
                                    domain: r.domain,
                                    action,
                                    reason: r.reason,
                                })
                            })
                            .collect();
                        handle.seed_activity_log(seeded);
                    }
                }
                web_state = web_state.with_activity_store(act_store);
            }
            let web_state = Arc::new(web_state);
            control_web_state = Some(Arc::clone(&web_state));
            web_state.sync_live_state();
            // NK-931: Apply persisted dashboard upstream preset on startup when not pinned to DoT.
            if handle.upstream_summary().tls_server_name.is_none() {
                if let Some(preset) = web_state.store.lock().ok().and_then(|s| {
                    s.get_setting(kaaval_web::UPSTREAM_PRESET_SETTING)
                        .ok()
                        .flatten()
                }) {
                    if let Some((_label, addrs)) = kaaval_web::upstream_preset_servers(&preset) {
                        let _ = handle.update_upstream_servers(addrs);
                    }
                }
            }
            web_state.spawn_background_scanner(std::time::Duration::from_secs(300));
            web_state.spawn_feed_refresher(std::time::Duration::from_secs(300));
            web_state.spawn_activity_flusher(std::time::Duration::from_secs(10));
            web_state.spawn_defs_updater(std::time::Duration::from_secs(6 * 3600));
            web_state.spawn_endpoint_scheduler(std::time::Duration::from_secs(60));
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("failed to bind dashboard listener {addr}: {e}"))?;
            let node_id = web_state.node_id.clone();
            let router = build_router(web_state);
            if let (Some(cert), Some(key)) = (web_tls_cert, web_tls_key) {
                println!("Dashboard listening on https://{addr}");
                if web_allow_lan {
                    mdns_task = kaaval_web::mdns::spawn_mdns_advertiser(node_id, addr);
                }
                Some(tokio::spawn(async move {
                    if let Err(err) =
                        kaaval_web::serve_tls_listener(listener, router, &cert, &key).await
                    {
                        eprintln!("Dashboard TLS error: {err}");
                    }
                }))
            } else {
                println!("Dashboard listening on http://{addr}");
                Some(tokio::spawn(async move {
                    let _ = kaaval_web::serve_listener(listener, router).await;
                }))
            }
        } else {
            None
        };

        let control_state = Arc::new(ControlState {
            config_path: config_path.to_path_buf(),
            active_revision: AtomicU64::new(initial_rev),
            dns_handle: handle.clone(),
            profile_resolver,
            web_state: control_web_state,
        });

        println!(
            "Listening on {} (revision {})",
            handle.local_addr(),
            initial_rev
        );

        let mut dot_task: Option<tokio::task::JoinHandle<()>> = None;
        if let (Some(dot_addr), Some(cert), Some(key)) = (
            cfg.dot_listen,
            cfg.web_tls_cert.clone(),
            cfg.web_tls_key.clone(),
        ) {
            let dot_listener = tokio::net::TcpListener::bind(dot_addr)
                .await
                .map_err(|e| format!("failed to bind DoT listener {dot_addr}: {e}"))?;
            let dot_handle = handle.clone();
            println!("DNS-over-TLS listening on tls://{dot_addr}");
            dot_task = Some(tokio::spawn(async move {
                if let Err(err) = dot_handle
                    .serve_dot_listener(dot_listener, &cert, &key)
                    .await
                {
                    eprintln!("DoT server error: {err}");
                }
            }));
        }

        let ctrl_task = tokio::spawn(serve_control(control_listener, control_state));
        let dns_task = tokio::spawn(server.serve());

        let stop_handle = handle.clone();
        tokio::select! {
            _ = dns_task => {}
            _ = tokio::signal::ctrl_c() => {
                stop_handle.shutdown();
            }
        }
        if let Some(dt) = dot_task {
            dt.abort();
        }
        ctrl_task.abort();
        if let Some(wt) = web_task {
            wt.abort();
        }
        if let Some(mt) = mdns_task {
            mt.abort();
        }
        let _ = std::fs::remove_file(&socket_path);
        Ok::<(), String>(())
    });

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod role_tests {
    use super::role_starts_dns;

    #[test]
    fn starts_dns_only_for_network_both_or_legacy_unset_roles() {
        assert!(!role_starts_dns(Some("endpoint")));
        assert!(!role_starts_dns(Some("connect")));
        assert!(!role_starts_dns(Some(" endpoint ")));
        assert!(role_starts_dns(Some("network")));
        assert!(role_starts_dns(Some("both")));
        assert!(role_starts_dns(None));
        assert!(role_starts_dns(Some("")));
    }
}
