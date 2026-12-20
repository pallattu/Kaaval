//! Entry point for the NetKaaval CLI.

mod config;
mod control;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use config::AppConfig;
use control::{bind_control_socket, send_command, serve_control, ControlState};
use netkaaval_dns::DnsServer;
use netkaaval_storage::Store;
use netkaaval_web::{build_router, WebConfig, WebState, DEFAULT_SESSION_TTL};

const HELP: &str = "NetKaaval | Local network controls
Usage: netkaaval [--help | --version]
       netkaaval check          --config <path>
       netkaaval start          --config <path>
       netkaaval status         --config <path>
       netkaaval reload         --config <path>
       netkaaval stop           --config <path>
       netkaaval backup         --config <path> --out <file>
       netkaaval restore        --config <path> --from <file>
       netkaaval reset-password --config <path> --password-stdin

Local-first DNS filtering service. Defaults to loopback only.";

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
            println!("netkaaval {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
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
        _ => reject_args(),
    }
}

fn reject_args() -> ExitCode {
    eprintln!("Unsupported arguments. Run netkaaval --help.");
    ExitCode::from(2)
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
    match store.restore_from(src) {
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
    println!("OK password_reset");
    ExitCode::SUCCESS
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
    let snapshot = match store.load_active_snapshot() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Policy error: {err}");
            return ExitCode::from(1);
        }
    };
    let initial_rev = snapshot.revision();
    let socket_path = cfg.control_socket_path();
    let db_path = cfg.db_path.clone();
    let web_listen = cfg.web_listen;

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
        let server = DnsServer::bind(cfg.to_dns_config(), snapshot)
            .await
            .map_err(|e| format!("failed to bind DNS listener: {e}"))?;
        let handle = server.handle();
        let control_listener = bind_control_socket(&socket_path)
            .map_err(|e| format!("failed to bind control socket: {e}"))?;

        let web_task = if let Some(addr) = web_listen {
            let mut web_cfg = WebConfig::loopback(addr.port());
            web_cfg.bind_addr = addr;
            web_cfg
                .validate()
                .map_err(|e| format!("invalid dashboard configuration: {e}"))?;
            let web_store =
                Store::open(&db_path).map_err(|e| format!("dashboard database error: {e}"))?;
            let web_state = Arc::new(WebState::with_dependencies(
                web_store,
                DEFAULT_SESSION_TTL,
                false,
                Arc::new(netkaaval_dns::SystemClock),
                Some(handle.clone()),
            ));
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("failed to bind dashboard listener {addr}: {e}"))?;
            println!("Dashboard listening on http://{addr}");
            Some(tokio::spawn(async move {
                let _ = netkaaval_web::serve_listener(listener, build_router(web_state)).await;
            }))
        } else {
            None
        };

        let control_state = Arc::new(ControlState {
            config_path: config_path.to_path_buf(),
            active_revision: AtomicU64::new(initial_rev),
            dns_handle: handle.clone(),
        });

        println!(
            "Listening on {} (revision {})",
            handle.local_addr(),
            initial_rev
        );

        let ctrl_task = tokio::spawn(serve_control(control_listener, control_state));
        let dns_task = tokio::spawn(server.serve());

        let stop_handle = handle.clone();
        tokio::select! {
            _ = dns_task => {}
            _ = tokio::signal::ctrl_c() => {
                stop_handle.shutdown();
            }
        }
        ctrl_task.abort();
        if let Some(wt) = web_task {
            wt.abort();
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
