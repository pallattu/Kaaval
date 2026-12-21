//! First acceptance test from BACKLOG.md (NK-801 & NK-821):
//! security threat blocking must stay active before family allow rules,
//! during a 15-minute family pause, after expiry, and over cached entries.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use kaaval_core::{Action, DomainName, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_dns::{DnsConfig, DnsServer, ProfileResolver, SystemClock, WallClock};
use kaaval_policy::security::{SecuritySnapshot, ThreatCategory};
use kaaval_policy::{PolicySnapshot, ProfilePolicy};
use tokio::net::UdpSocket;

struct ManualWallClock(AtomicI64);

impl WallClock for ManualWallClock {
    fn unix_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct PortProfileResolver {
    child_port: u16,
    child_profile: ProfileId,
}

impl ProfileResolver for PortProfileResolver {
    fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
        if client.port() == self.child_port {
            Some(self.child_profile.clone())
        } else {
            None
        }
    }
}

async fn spawn_fake_upstream() -> (SocketAddr, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = hits.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let Ok(req) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let q = req.queries[0].clone();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_desired = true;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name,
                300,
                RData::A(A(Ipv4Addr::new(203, 0, 113, 42))),
            ));
            let mut wire = Vec::new();
            let mut enc = BinEncoder::new(&mut wire);
            resp.emit(&mut enc).unwrap();
            let _ = sock.send_to(&wire, peer).await;
        }
    });
    (addr, hits, task)
}

async fn query_a(client: &UdpSocket, server: SocketAddr, domain: &str) -> ResponseCode {
    let mut msg = Message::new(0x4242, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(
        Name::from_ascii(domain).unwrap(),
        RecordType::A,
    ));
    let mut wire = Vec::new();
    let mut enc = BinEncoder::new(&mut wire);
    msg.emit(&mut enc).unwrap();
    client.send_to(&wire, server).await.unwrap();
    let mut buf = [0u8; 2048];
    let (len, _) = client.recv_from(&mut buf).await.unwrap();
    let resp = Message::from_bytes(&buf[..len]).unwrap();
    resp.metadata.response_code
}

#[tokio::test]
async fn first_acceptance_test_security_beats_family_pause_and_allow_rules() {
    let (upstream_addr, upstream_hits, upstream_task) = spawn_fake_upstream().await;
    let wall_clock = Arc::new(ManualWallClock(AtomicI64::new(10_000)));
    let child_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let adult_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let child_port = child_sock.local_addr().unwrap().port();
    let child_profile = ProfileId::new("child").unwrap();

    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        vec![ProfilePolicy {
            id: child_profile.clone(),
            default_action: Action::Allow,
        }],
        vec![
            Rule {
                id: RuleId::new("child-block-game").unwrap(),
                scope: RuleScope::Profile(child_profile.clone()),
                pattern: DomainPattern::parse("game.example").unwrap(),
                action: Action::Block,
                note: None,
            },
            // Explicitly add a family allow rule for threat.example; security must still win.
            Rule {
                id: RuleId::new("family-allow-threat").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("threat.example").unwrap(),
                action: Action::Allow,
                note: None,
            },
        ],
    )
    .unwrap();

    let resolver = Arc::new(PortProfileResolver {
        child_port,
        child_profile,
    });
    let cfg = DnsConfig::loopback(0, vec![upstream_addr]);
    let server = DnsServer::bind_with_clocks(
        cfg,
        policy,
        resolver,
        Arc::new(SystemClock),
        wall_clock.clone(),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let server_addr = handle.local_addr();
    let server_task = tokio::spawn(server.serve());

    // Warm cache with threat.example BEFORE adding it to the security snapshot,
    // verifying security overrides even cached benign answers.
    assert_eq!(
        query_a(&adult_sock, server_addr, "threat.example.").await,
        ResponseCode::NoError
    );

    let mut security = SecuritySnapshot::empty();
    security.insert_threat(
        &DomainName::parse("threat.example").unwrap(),
        ThreatCategory::Malware,
        "synthetic-threat-list",
        1,
    );
    handle.update_security(security);
    let hits_before_blocked = upstream_hits.load(Ordering::SeqCst);

    // 1. Before family pause.
    assert_eq!(
        query_a(&child_sock, server_addr, "game.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "game.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );

    // 2. During a 15-minute family restrictions pause (10_000 .. 10_900).
    handle.pause_filtering_until(10_900);
    wall_clock.0.store(10_300, Ordering::SeqCst);
    assert_eq!(
        query_a(&child_sock, server_addr, "game.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "game.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );

    // 3. After expiry (exact deadline 10_900).
    wall_clock.0.store(10_900, Ordering::SeqCst);
    assert_eq!(
        query_a(&child_sock, server_addr, "game.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "game.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&child_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&adult_sock, server_addr, "school.example.").await,
        ResponseCode::NoError
    );

    // Verify local rewrite also cannot bypass a security block and threat.example never hits upstream.
    let hits_before_threat = upstream_hits.load(Ordering::SeqCst);
    let mut rewrites = std::collections::BTreeMap::new();
    rewrites.insert(
        "threat.example".to_owned(),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
    );
    handle.update_local_rewrites(rewrites);
    assert_eq!(
        query_a(&adult_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    // Verify security-blocked queries incremented security_blocks and never hit upstream.
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_threat);
    assert!(handle.metrics().security_blocks >= 7);
    let _ = hits_before_blocked;

    handle.shutdown();
    let _ = server_task.await;
    upstream_task.abort();
}

async fn query_type(
    client: &UdpSocket,
    server: SocketAddr,
    domain: &str,
    rtype: RecordType,
) -> ResponseCode {
    let mut msg = Message::new(0x5151, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), rtype));
    let mut wire = Vec::new();
    let mut enc = BinEncoder::new(&mut wire);
    msg.emit(&mut enc).unwrap();
    client.send_to(&wire, server).await.unwrap();
    let mut buf = [0u8; 2048];
    let (len, _) = client.recv_from(&mut buf).await.unwrap();
    Message::from_bytes(&buf[..len])
        .unwrap()
        .metadata
        .response_code
}

#[tokio::test]
async fn malware_phishing_botnet_and_paused_logging_preserve_protection() {
    let (upstream_addr, upstream_hits, upstream_task) = spawn_fake_upstream().await;
    let wall_clock = Arc::new(ManualWallClock(AtomicI64::new(50_000)));
    let tv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut security = SecuritySnapshot::empty();
    security.insert_threat(
        &DomainName::parse("drop.malware.example").unwrap(),
        ThreatCategory::Malware,
        "malware-feed",
        2,
    );
    security.insert_threat(
        &DomainName::parse("login.phish.example").unwrap(),
        ThreatCategory::Phishing,
        "phish-feed",
        4,
    );
    security.insert_threat(
        &DomainName::parse("c2.botnet.example").unwrap(),
        ThreatCategory::Botnet,
        "botnet-feed",
        9,
    );

    let cfg = DnsConfig::loopback(0, vec![upstream_addr]);
    let server = DnsServer::bind_with_clocks(
        cfg,
        PolicySnapshot::allow_all(),
        Arc::new(kaaval_dns::StaticProfileResolver::default()),
        Arc::new(SystemClock),
        wall_clock.clone(),
    )
    .await
    .unwrap();
    let handle = server.handle();
    handle.update_security(security);
    let server_addr = handle.local_addr();
    let server_task = tokio::spawn(server.serve());

    // NK-802: Malware blocked for both A and AAAA with zero upstream hits; benign sibling allowed.
    let hits_start = upstream_hits.load(Ordering::SeqCst);
    assert_eq!(
        query_type(
            &tv_sock,
            server_addr,
            "drop.malware.example.",
            RecordType::A
        )
        .await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_type(
            &tv_sock,
            server_addr,
            "drop.malware.example.",
            RecordType::AAAA
        )
        .await,
        ResponseCode::NXDomain
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_start);
    assert_eq!(
        query_type(
            &tv_sock,
            server_addr,
            "docs.malware.example.",
            RecordType::A
        )
        .await,
        ResponseCode::NoError
    );

    // NK-803: Phishing matches case-insensitively with distinct label boundaries.
    assert_eq!(
        query_type(&tv_sock, server_addr, "LOGIN.PHISH.EXAMPLE.", RecordType::A).await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_type(
            &tv_sock,
            server_addr,
            "mylogin.phish.example.",
            RecordType::A
        )
        .await,
        ResponseCode::NoError
    );

    // NK-804 & NK-862: Repeated botnet callbacks from a smart TV produce one grouped alert.
    for i in 0..5 {
        wall_clock.0.store(50_000 + i * 30, Ordering::SeqCst);
        assert_eq!(
            query_type(&tv_sock, server_addr, "c2.botnet.example.", RecordType::A).await,
            ResponseCode::NXDomain
        );
    }
    let botnet_alert = handle
        .security_alerts()
        .into_iter()
        .find(|a| a.domain == "c2.botnet.example")
        .unwrap();
    assert_eq!(botnet_alert.category, ThreatCategory::Botnet);
    assert_eq!(botnet_alert.count, 5);
    assert_eq!(botnet_alert.source, "botnet-feed");
    assert_eq!(botnet_alert.revision, 9);

    // NK-863: Pausing activity logging clears/suppresses identifiable history while keeping blocking active.
    handle.set_activity_log_enabled(false);
    handle.clear_security_alerts();
    let sec_blocks_before = handle.metrics().security_blocks;
    assert_eq!(
        query_type(
            &tv_sock,
            server_addr,
            "drop.malware.example.",
            RecordType::A
        )
        .await,
        ResponseCode::NXDomain
    );
    assert_eq!(handle.metrics().security_blocks, sec_blocks_before + 1);
    assert!(handle.security_alerts().is_empty());
    assert!(handle.activity_log().is_empty());

    handle.shutdown();
    let _ = server_task.await;
    upstream_task.abort();
}

#[tokio::test]
async fn tracker_exception_allows_site_while_threat_stays_blocked() {
    // NK-957: Reversible tracker exception lets a site work again while threat blocking stays active.
    let (upstream_addr, _hits, upstream_task) = spawn_fake_upstream().await;
    let wall_clock = Arc::new(ManualWallClock(AtomicI64::new(50_000)));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut security = SecuritySnapshot::empty();
    security.insert_threat(
        &DomainName::parse("threat.example").unwrap(),
        ThreatCategory::Malware,
        "threat-feed",
        1,
    );

    let tracker_policy = PolicySnapshot::new(
        1,
        Action::Allow,
        vec![],
        vec![Rule {
            id: RuleId::new("block-tracker").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("tracker.example").unwrap(),
            action: Action::Block,
            note: Some("optional tracker pack".to_owned()),
        }],
    )
    .unwrap();

    let resolver = Arc::new(PortProfileResolver {
        child_port: 0,
        child_profile: ProfileId::new("unused").unwrap(),
    });
    let server = DnsServer::bind_with_clocks(
        DnsConfig::loopback(0, vec![upstream_addr]),
        tracker_policy,
        resolver,
        Arc::new(SystemClock),
        wall_clock,
    )
    .await
    .unwrap();
    let handle = server.handle();
    handle.update_security(security);
    let server_addr = handle.local_addr();
    let server_task = tokio::spawn(server.serve());

    // Initially both tracker and threat are blocked.
    assert_eq!(
        query_a(&client, server_addr, "tracker.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&client, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );

    // Reversible exception allows tracker.example while threat.example remains blocked.
    handle.update_policy(
        PolicySnapshot::new(
            2,
            Action::Allow,
            vec![],
            vec![
                Rule {
                    id: RuleId::new("allow-tracker-exc").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("tracker.example").unwrap(),
                    action: Action::Allow,
                    note: Some("reversible exception".to_owned()),
                },
                Rule {
                    id: RuleId::new("family-allow-threat").unwrap(),
                    scope: RuleScope::Household,
                    pattern: DomainPattern::parse("threat.example").unwrap(),
                    action: Action::Allow,
                    note: Some("must not bypass security".to_owned()),
                },
            ],
        )
        .unwrap(),
    );

    assert_eq!(
        query_a(&client, server_addr, "tracker.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&client, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );

    handle.shutdown();
    let _ = server_task.await;
    upstream_task.abort();
}

#[tokio::test]
async fn tracker_exception_is_scoped_to_one_profile_while_threats_stay_blocked() {
    // NK-957: With two profiles (kids, adults), an exception on adults restores tracker.example
    // only for adults while kids keeps blocking tracker.example and both keep blocking threat.example.
    struct DualProfileResolver {
        kids_port: u16,
        adults_port: u16,
        kids: ProfileId,
        adults: ProfileId,
    }
    impl ProfileResolver for DualProfileResolver {
        fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
            if client.port() == self.kids_port {
                Some(self.kids.clone())
            } else if client.port() == self.adults_port {
                Some(self.adults.clone())
            } else {
                None
            }
        }
    }

    let (upstream_addr, _hits, upstream_task) = spawn_fake_upstream().await;
    let kids_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let adults_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let kids_id = ProfileId::new("kids").unwrap();
    let adults_id = ProfileId::new("adults").unwrap();

    let mut security = SecuritySnapshot::empty();
    security.insert_threat(
        &DomainName::parse("threat.example").unwrap(),
        ThreatCategory::Malware,
        "threat-feed",
        1,
    );

    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        vec![
            ProfilePolicy {
                id: kids_id.clone(),
                default_action: Action::Allow,
            },
            ProfilePolicy {
                id: adults_id.clone(),
                default_action: Action::Allow,
            },
        ],
        vec![
            Rule {
                id: RuleId::new("hh-block-tracker").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("tracker.example").unwrap(),
                action: Action::Block,
                note: Some("tracker pack".to_owned()),
            },
            Rule {
                id: RuleId::new("adults-allow-tracker").unwrap(),
                scope: RuleScope::Profile(adults_id.clone()),
                pattern: DomainPattern::parse("tracker.example").unwrap(),
                action: Action::Allow,
                note: Some("per-profile tracker exception".to_owned()),
            },
            Rule {
                id: RuleId::new("adults-allow-threat").unwrap(),
                scope: RuleScope::Profile(adults_id.clone()),
                pattern: DomainPattern::parse("threat.example").unwrap(),
                action: Action::Allow,
                note: Some("must not bypass threat security".to_owned()),
            },
        ],
    )
    .unwrap();

    let resolver = Arc::new(DualProfileResolver {
        kids_port: kids_sock.local_addr().unwrap().port(),
        adults_port: adults_sock.local_addr().unwrap().port(),
        kids: kids_id,
        adults: adults_id,
    });
    let server = DnsServer::bind_with_clocks(
        DnsConfig::loopback(0, vec![upstream_addr]),
        policy,
        resolver,
        Arc::new(SystemClock),
        Arc::new(ManualWallClock(AtomicI64::new(60_000))),
    )
    .await
    .unwrap();
    let handle = server.handle();
    handle.update_security(security);
    let server_addr = handle.local_addr();
    let server_task = tokio::spawn(server.serve());

    assert_eq!(
        query_a(&adults_sock, server_addr, "tracker.example.").await,
        ResponseCode::NoError
    );
    assert_eq!(
        query_a(&kids_sock, server_addr, "tracker.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&adults_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );
    assert_eq!(
        query_a(&kids_sock, server_addr, "threat.example.").await,
        ResponseCode::NXDomain
    );

    handle.shutdown();
    let _ = server_task.await;
    upstream_task.abort();
}
