//! Automated single-client acceptance test matching `tests/README.md` (NK-113).
//!
//! Runs strictly on loopback using synthetic `.example` domains and a local fake upstream.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use kaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};
use kaaval_storage::Store;
use tokio::net::UdpSocket;
use tokio::time::timeout;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let tag = &name[..name.len().min(3)];
    // Keep path short so Unix domain control socket stays within macOS SUN_LEN (104 bytes).
    let dir = std::env::temp_dir().join(format!("nk-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port that is free for both TCP and UDP, because the daemon needs both.
fn unused_port() -> u16 {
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

fn encode(msg: &Message) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = BinEncoder::new(&mut buf);
    msg.emit(&mut enc).unwrap();
    buf
}

fn make_query(id: u16, name: &str) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut q = Query::new();
    q.set_name(Name::from_str(name).unwrap());
    q.set_query_type(RecordType::A);
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);
    encode(&msg)
}

async fn query_udp(addr: SocketAddr, id: u16, name: &str) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&make_query(id, name), addr).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (len, _) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_bytes(&buf[..len]).unwrap()
}

async fn spawn_fake_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = seen.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(req) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first() else {
                continue;
            };
            seen_bg.lock().unwrap().push(q.name.to_utf8());
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_desired = true;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name.clone(),
                60,
                RData::A(A(Ipv4Addr::new(198, 51, 100, 42))),
            ));
            let _ = sock.send_to(&encode(&resp), peer).await;
        }
    });

    (addr, seen)
}

fn start_daemon(cfg_path: &Path, sock_path: &Path) -> ChildGuard {
    let log_path = cfg_path.with_extension("log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut guard = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_kaaval"))
            .args(["start", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn kaaval start"),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut exited = None;
    while exited.is_none() && Instant::now() < deadline {
        if sock_path.exists() {
            let st = Command::new(env!("CARGO_BIN_EXE_kaaval"))
                .args(["status", "--config", cfg_path.to_str().unwrap()])
                .output()
                .unwrap();
            if st.status.success() {
                return guard;
            }
        }
        exited = guard.0.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "kaaval daemon did not become ready (exit: {exited:?}): {}",
        std::fs::read_to_string(&log_path).unwrap_or_default()
    );
}

fn stop_daemon(cfg_path: &Path, mut guard: ChildGuard) {
    let out = Command::new(env!("CARGO_BIN_EXE_kaaval"))
        .args(["stop", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(guard.0.wait().unwrap().success());
}

#[tokio::test]
async fn single_client_acceptance_flow() {
    let (upstream_addr, seen) = spawn_fake_upstream().await;
    let dir = temp_dir("flow");
    let cfg_path = dir.join("kaaval.conf");
    let db_path = dir.join("kaaval.db");
    let sock_path = dir.join("state").join("control.sock");
    let port = unused_port();
    let dns_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    std::fs::write(
        &cfg_path,
        format!(
            "listen = {dns_addr}\nupstream = {upstream_addr}\ndb_path = kaaval.db\nstate_dir = state\n"
        ),
    )
    .unwrap();

    // Step 1: Both video.example and school.example resolve via the fake upstream.
    let daemon = start_daemon(&cfg_path, &sock_path);
    assert_eq!(
        query_udp(dns_addr, 1, "video.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );
    assert_eq!(
        query_udp(dns_addr, 2, "school.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );

    // Step 2: Deny video.example in SQLite and reload. Confirm block + no new upstream hit,
    // while school.example still resolves.
    seen.lock().unwrap().clear();
    {
        let mut store = Store::open(&db_path).unwrap();
        store
            .upsert_rule(Rule {
                id: RuleId::new("deny-video").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("video.example").unwrap(),
                action: Action::Block,
                note: Some("acceptance test".to_owned()),
            })
            .unwrap();
    }
    let reload = Command::new(env!("CARGO_BIN_EXE_kaaval"))
        .args(["reload", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(reload.status.success());

    // Even though video.example was cached in Step 1, policy runs before cache!
    assert_eq!(
        query_udp(dns_addr, 3, "video.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "blocked video.example must not reach upstream"
    );
    assert_eq!(
        query_udp(dns_addr, 4, "school.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );

    // Step 3: Restart the service and verify the block rule persists.
    stop_daemon(&cfg_path, daemon);
    let daemon = start_daemon(&cfg_path, &sock_path);
    assert_eq!(
        query_udp(dns_addr, 5, "video.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );

    // Step 4: Remove the rule, reload, and verify video.example resolves again.
    {
        let mut store = Store::open(&db_path).unwrap();
        store
            .delete_rule(&RuleId::new("deny-video").unwrap())
            .unwrap()
            .unwrap();
    }
    let reload2 = Command::new(env!("CARGO_BIN_EXE_kaaval"))
        .args(["reload", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(reload2.status.success());
    assert_eq!(
        query_udp(dns_addr, 6, "video.example.")
            .await
            .metadata
            .response_code,
        ResponseCode::NoError
    );

    stop_daemon(&cfg_path, daemon);
    let _ = std::fs::remove_dir_all(&dir);
}
