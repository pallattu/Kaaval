use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};
use kaaval_core::{Action, DomainName, DomainPattern, ProfileId, Rule, RuleId, RuleScope};
use kaaval_dns::{
    BlockResponseMode, CacheKey, Clock, DnsCache, DnsConfig, DnsError, DnsServer, ProfileResolver,
    StaticProfileResolver, UpstreamConfig,
};
use kaaval_policy::{PolicySnapshot, ProfilePolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Clone)]
struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    fn new(start: Instant) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    fn advance(&self, duration: Duration) {
        *self.now.lock().unwrap() += duration;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }
}

struct FakeUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    tcp_hits: Arc<AtomicUsize>,
    seen_names: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone)]
struct FakeUpstreamBehavior {
    truncate_udp: bool,
    delay: Duration,
    ttl: u32,
    large_txt: bool,
}

impl Default for FakeUpstreamBehavior {
    fn default() -> Self {
        Self {
            truncate_udp: false,
            delay: Duration::ZERO,
            ttl: 60,
            large_txt: false,
        }
    }
}

impl FakeUpstream {
    async fn start(behavior: FakeUpstreamBehavior) -> Self {
        // Retry ephemeral port selection if another parallel test already holds TCP on the port.
        let (udp, tcp, addr) = {
            let mut bound = None;
            for _ in 0..16 {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = udp.local_addr().unwrap();
                if let Ok(tcp) = TcpListener::bind(addr).await {
                    bound = Some((udp, tcp, addr));
                    break;
                }
            }
            bound.expect("bind matching UDP+TCP loopback ephemeral port")
        };

        let hits = Arc::new(AtomicUsize::new(0));
        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let seen_names = Arc::new(Mutex::new(Vec::new()));

        let udp_hits = hits.clone();
        let udp_seen = seen_names.clone();
        let udp_behavior = behavior.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                udp_hits.fetch_add(1, Ordering::SeqCst);
                let Ok(req) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                if let Some(q) = req.queries.first() {
                    udp_seen.lock().unwrap().push(q.name.to_utf8());
                }
                if !udp_behavior.delay.is_zero() {
                    tokio::time::sleep(udp_behavior.delay).await;
                }
                let resp = build_fake_response(&req, &udp_behavior, false);
                let encoded = encode(&resp);
                let _ = udp.send_to(&encoded, peer).await;
            }
        });

        let t_hits = hits.clone();
        let t_tcp_hits = tcp_hits.clone();
        let t_seen = seen_names.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                let b = behavior.clone();
                let h = t_hits.clone();
                let th = t_tcp_hits.clone();
                let s = t_seen.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let n = u16::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; n];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    th.fetch_add(1, Ordering::SeqCst);
                    let Ok(req) = Message::from_bytes(&body) else {
                        return;
                    };
                    if let Some(q) = req.queries.first() {
                        s.lock().unwrap().push(q.name.to_utf8());
                    }
                    if !b.delay.is_zero() {
                        tokio::time::sleep(b.delay).await;
                    }
                    let resp = build_fake_response(&req, &b, true);
                    let encoded = encode(&resp);
                    let out_len = (encoded.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&out_len).await;
                    let _ = stream.write_all(&encoded).await;
                    let _ = stream.flush().await;
                });
            }
        });

        Self {
            addr,
            hits,
            tcp_hits,
            seen_names,
        }
    }
}

fn build_fake_response(req: &Message, behavior: &FakeUpstreamBehavior, is_tcp: bool) -> Message {
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;

    let Some(q) = req.queries.first() else {
        return resp;
    };
    resp.add_query(q.clone());

    if behavior.truncate_udp && !is_tcp {
        resp.metadata.truncation = true;
        return resp;
    }

    match q.query_type {
        RecordType::A => {
            resp.add_answer(Record::from_rdata(
                q.name.clone(),
                behavior.ttl,
                RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
            ));
        }
        RecordType::AAAA => {
            resp.add_answer(Record::from_rdata(
                q.name.clone(),
                behavior.ttl,
                RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10))),
            ));
        }
        RecordType::TXT if behavior.large_txt => {
            for i in 0..8 {
                let chunk = format!("payload-{i}-{}", "x".repeat(90));
                resp.add_answer(Record::from_rdata(
                    q.name.clone(),
                    behavior.ttl,
                    RData::TXT(TXT::try_new([chunk.into_bytes()].into_iter()).unwrap()),
                ));
            }
        }
        _ => {}
    }
    resp
}

fn encode(msg: &Message) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut encoder = BinEncoder::new(&mut buf);
    msg.emit(&mut encoder).unwrap();
    buf
}

fn make_query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let mut query = Query::new();
    query.set_name(Name::from_str(name).unwrap());
    query.set_query_type(qtype);
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);
    encode(&msg)
}

async fn send_udp(server: SocketAddr, bind_ip: IpAddr, payload: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await.unwrap();
    sock.send_to(payload, server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf[..len].to_vec()
}

async fn send_tcp(server: SocketAddr, bind_ip: IpAddr, payload: &[u8]) -> Vec<u8> {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let mut stream: TcpStream = sock.connect(server).await.unwrap();
    let len_bytes = (payload.len() as u16).to_be_bytes();
    stream.write_all(&len_bytes).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut rlen = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut rlen))
        .await
        .unwrap()
        .unwrap();
    let n = u16::from_be_bytes(rlen) as usize;
    let mut resp = vec![0u8; n];
    timeout(Duration::from_secs(3), stream.read_exact(&mut resp))
        .await
        .unwrap()
        .unwrap();
    resp
}

#[test]
fn config_validation_enforces_loopback_high_port_and_loop_detection() {
    let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, 10053));

    let mut non_loopback = DnsConfig::loopback(5353, vec![upstream]);
    non_loopback.bind_addr = SocketAddr::from(([0, 0, 0, 0], 5353));
    assert!(matches!(
        non_loopback.validate(),
        Err(DnsError::NonLoopbackBind(_))
    ));

    let priv_port = DnsConfig::loopback(53, vec![upstream]);
    assert!(matches!(
        priv_port.validate(),
        Err(DnsError::PrivilegedPort(53))
    ));

    let no_up = DnsConfig::loopback(5353, vec![]);
    assert_eq!(no_up.validate(), Err(DnsError::NoUpstreams));

    let self_loop = DnsConfig::loopback(10053, vec![upstream]);
    assert_eq!(self_loop.validate(), Err(DnsError::UpstreamLoop(upstream)));

    let mut too_many_retries = DnsConfig::loopback(5353, vec![upstream]);
    too_many_retries.upstream.max_retries = 6;
    assert!(matches!(
        too_many_retries.validate(),
        Err(DnsError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn forwards_a_and_aaaa_and_falls_back_to_tcp_on_truncation() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior {
        truncate_udp: true,
        ..Default::default()
    })
    .await;

    let server = DnsServer::bind(
        DnsConfig::loopback(0, vec![upstream.addr]),
        PolicySnapshot::allow_all(),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    let a_raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(1, "school.example.", RecordType::A),
    )
    .await;
    let a_msg = Message::from_bytes(&a_raw).unwrap();
    assert_eq!(a_msg.metadata.id, 1);
    assert_eq!(a_msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(a_msg.answers.len(), 1);
    assert_eq!(
        a_msg.answers[0].data,
        RData::A(A(Ipv4Addr::new(198, 51, 100, 10)))
    );
    assert!(upstream.tcp_hits.load(Ordering::SeqCst) >= 1);

    let aaaa_raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(2, "school.example.", RecordType::AAAA),
    )
    .await;
    let aaaa_msg = Message::from_bytes(&aaaa_raw).unwrap();
    assert_eq!(aaaa_msg.metadata.id, 2);
    assert_eq!(aaaa_msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        aaaa_msg.answers[0].data,
        RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10)))
    );

    assert!(handle.metrics().tcp_fallbacks >= 2);
    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn truncates_large_udp_responses_and_serves_full_response_over_tcp() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior {
        large_txt: true,
        ..Default::default()
    })
    .await;

    let server = DnsServer::bind(
        DnsConfig::loopback(0, vec![upstream.addr]),
        PolicySnapshot::allow_all(),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    let udp_raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(10, "large.example.", RecordType::TXT),
    )
    .await;
    let udp_msg = Message::from_bytes(&udp_raw).unwrap();
    assert!(udp_msg.metadata.truncation);

    let tcp_raw = send_tcp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(11, "large.example.", RecordType::TXT),
    )
    .await;
    let tcp_msg = Message::from_bytes(&tcp_raw).unwrap();
    assert!(!tcp_msg.metadata.truncation);
    assert_eq!(tcp_msg.answers.len(), 8);

    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn handles_timeouts_invalid_packets_and_keeps_filtering_when_upstream_fails() {
    let slow_upstream = FakeUpstream::start(FakeUpstreamBehavior {
        delay: Duration::from_millis(400),
        ..Default::default()
    })
    .await;

    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        [],
        [Rule {
            id: RuleId::new("block-video").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("video.example").unwrap(),
            action: Action::Block,
            note: None,
        }],
    )
    .unwrap();

    let mut cfg = DnsConfig::loopback(0, vec![slow_upstream.addr]);
    cfg.upstream = UpstreamConfig {
        servers: vec![slow_upstream.addr],
        timeout: Duration::from_millis(80),
        max_retries: 0,
        retry_backoff: Duration::ZERO,
        tls: None,
    };

    let server = DnsServer::bind(cfg, policy).await.unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    // Allowed query times out -> SERVFAIL.
    let timeout_raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(20, "school.example.", RecordType::A),
    )
    .await;
    let timeout_msg = Message::from_bytes(&timeout_raw).unwrap();
    assert_eq!(timeout_msg.metadata.response_code, ResponseCode::ServFail);

    // Blocked query MUST still return NXDOMAIN even while upstream is failing.
    let blocked_raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(21, "video.example.", RecordType::A),
    )
    .await;
    let blocked_msg = Message::from_bytes(&blocked_raw).unwrap();
    assert_eq!(blocked_msg.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        !blocked_upstream_seen(&slow_upstream, "video.example."),
        "blocked domain must never reach upstream"
    );

    // Short garbage packet is dropped without crashing the server.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(b"bad", addr).await.unwrap();

    // Follow-up valid blocked query proves server survived malformed packet.
    let still_alive = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(22, "video.example.", RecordType::A),
    )
    .await;
    assert_eq!(
        Message::from_bytes(&still_alive)
            .unwrap()
            .metadata
            .response_code,
        ResponseCode::NXDomain
    );
    assert!(handle.metrics().malformed_queries >= 1);
    assert!(handle.metrics().upstream_failures >= 1);

    handle.shutdown();
    let _ = task.await;
}

fn blocked_upstream_seen(upstream: &FakeUpstream, name: &str) -> bool {
    upstream
        .seen_names
        .lock()
        .unwrap()
        .iter()
        .any(|seen| seen.eq_ignore_ascii_case(name))
}

#[tokio::test]
async fn falls_over_to_second_explicit_upstream() {
    let dead_upstream = FakeUpstream::start(FakeUpstreamBehavior {
        delay: Duration::from_millis(500),
        ..Default::default()
    })
    .await;
    let healthy_upstream = FakeUpstream::start(FakeUpstreamBehavior::default()).await;

    let mut cfg = DnsConfig::loopback(0, vec![dead_upstream.addr, healthy_upstream.addr]);
    cfg.upstream.timeout = Duration::from_millis(80);
    cfg.upstream.max_retries = 0;

    let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
        .await
        .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    let raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(30, "school.example.", RecordType::A),
    )
    .await;
    let msg = Message::from_bytes(&raw).unwrap();
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(healthy_upstream.hits.load(Ordering::SeqCst), 1);

    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn applies_policy_before_cache_isolates_profiles_and_respects_ttl() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior {
        ttl: 30,
        ..Default::default()
    })
    .await;

    // Use distinct client source ports on 127.0.0.1 so the test works on macOS
    // (where 127.0.0.2+ are not configured on lo0 by default) and Linux alike.
    struct SocketMapResolver(HashMap<SocketAddr, ProfileId>);
    impl ProfileResolver for SocketMapResolver {
        fn profile_for_client(&self, client: SocketAddr) -> Option<ProfileId> {
            self.0.get(&client).cloned()
        }
    }

    let kids = ProfileId::new("kids").unwrap();
    let adults = ProfileId::new("adults").unwrap();
    let adult_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let kid_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut map = HashMap::new();
    map.insert(kid_sock.local_addr().unwrap(), kids.clone());
    map.insert(adult_sock.local_addr().unwrap(), adults.clone());
    let resolver = Arc::new(SocketMapResolver(map));

    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        [
            ProfilePolicy {
                id: kids.clone(),
                default_action: Action::Allow,
            },
            ProfilePolicy {
                id: adults.clone(),
                default_action: Action::Allow,
            },
        ],
        [Rule {
            id: RuleId::new("kids-block-video").unwrap(),
            scope: RuleScope::Profile(kids),
            pattern: DomainPattern::parse("video.example").unwrap(),
            action: Action::Block,
            note: None,
        }],
    )
    .unwrap();

    let clock = Arc::new(ManualClock::new(Instant::now()));
    let mut cfg = DnsConfig::loopback(0, vec![upstream.addr]);
    cfg.block_mode = BlockResponseMode::NxDomain;

    let server = DnsServer::bind_with(cfg, policy, resolver, clock.clone())
        .await
        .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    async fn exchange(sock: &UdpSocket, server: SocketAddr, payload: &[u8]) -> Message {
        sock.send_to(payload, server).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (len, _) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        Message::from_bytes(&buf[..len]).unwrap()
    }

    // 1. Adult query misses cache and hits upstream once.
    let adult_1 = exchange(
        &adult_sock,
        addr,
        &make_query(40, "video.example.", RecordType::A),
    )
    .await;
    assert_eq!(adult_1.metadata.response_code, ResponseCode::NoError);
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);

    // 2. Adult repeat query after 10s hits cache with decremented TTL.
    clock.advance(Duration::from_secs(10));
    let adult_2 = exchange(
        &adult_sock,
        addr,
        &make_query(41, "VIDEO.EXAMPLE.", RecordType::A),
    )
    .await;
    assert_eq!(adult_2.metadata.response_code, ResponseCode::NoError);
    assert_eq!(adult_2.answers[0].ttl, 20);
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    assert_eq!(handle.metrics().cache_hits, 1);

    // 3. Kid query for the SAME cached name MUST STILL be blocked!
    let kid_1 = exchange(
        &kid_sock,
        addr,
        &make_query(42, "video.example.", RecordType::A),
    )
    .await;
    assert_eq!(kid_1.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);

    // 4. Advance past TTL (30s total) -> adult query re-fetches from upstream.
    clock.advance(Duration::from_secs(21));
    let adult_3 = exchange(
        &adult_sock,
        addr,
        &make_query(43, "video.example.", RecordType::A),
    )
    .await;
    assert_eq!(adult_3.metadata.response_code, ResponseCode::NoError);
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);

    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn supports_unspecified_ip_block_mode_and_policy_reload() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior::default()).await;
    let mut cfg = DnsConfig::loopback(0, vec![upstream.addr]);
    cfg.block_mode = BlockResponseMode::UnspecifiedIp;

    let server = DnsServer::bind_with(
        cfg,
        PolicySnapshot::allow_all(),
        Arc::new(StaticProfileResolver::default()),
        Arc::new(ManualClock::new(Instant::now())),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    // Initially allowed -> upstream returns 198.51.100.10.
    let allowed = Message::from_bytes(
        &send_udp(
            addr,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &make_query(50, "game.example.", RecordType::A),
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        allowed.answers[0].data,
        RData::A(A(Ipv4Addr::new(198, 51, 100, 10)))
    );

    // Reload policy to block game.example -> even though cached, it MUST return 0.0.0.0!
    let updated = PolicySnapshot::new(
        2,
        Action::Allow,
        [],
        [Rule {
            id: RuleId::new("block-game").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("game.example").unwrap(),
            action: Action::Block,
            note: None,
        }],
    )
    .unwrap();
    handle.update_policy(updated);

    let blocked = Message::from_bytes(
        &send_udp(
            addr,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &make_query(51, "game.example.", RecordType::A),
        )
        .await,
    )
    .unwrap();
    assert_eq!(blocked.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);

    handle.shutdown();
    let _ = task.await;
}

#[test]
fn cache_skips_zero_ttl_and_evicts_when_bounded() {
    let start = Instant::now();
    let mut cache = DnsCache::new(2, Duration::from_secs(300));

    let make_entry = |name: &str, ttl: u32| {
        let domain = DomainName::parse(name).unwrap();
        let key = CacheKey {
            name: domain.clone(),
            record_type: RecordType::A,
            dns_class: DNSClass::IN,
        };
        let rec = Record::from_rdata(
            Name::from_str(&domain.to_fqdn()).unwrap(),
            ttl,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        );
        (key, vec![rec])
    };

    let (k0, r0) = make_entry("zero.example", 0);
    cache.insert(k0.clone(), r0, start);
    assert!(cache.is_empty());
    assert!(cache.get(&k0, start).is_none());

    let (k1, r1) = make_entry("one.example", 10);
    let (k2, r2) = make_entry("two.example", 60);
    let (k3, r3) = make_entry("three.example", 60);
    cache.insert(k1.clone(), r1, start);
    cache.insert(k2.clone(), r2, start);
    assert_eq!(cache.len(), 2);

    // After 11s, inserting k3 should evict expired k1 first.
    cache.insert(k3.clone(), r3, start + Duration::from_secs(11));
    assert_eq!(cache.len(), 2);
    assert!(cache.get(&k1, start + Duration::from_secs(11)).is_none());
    assert!(cache.get(&k2, start + Duration::from_secs(11)).is_some());
    assert!(cache.get(&k3, start + Duration::from_secs(11)).is_some());
}

#[tokio::test]
async fn forwards_and_filters_underscore_and_other_non_hostname_queries() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior::default()).await;
    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        [],
        [Rule {
            id: RuleId::new("block").unwrap(),
            scope: RuleScope::Household,
            pattern: DomainPattern::parse("*.blocked.example").unwrap(),
            action: Action::Block,
            note: None,
        }],
    )
    .unwrap();
    let server = DnsServer::bind(DnsConfig::loopback(0, vec![upstream.addr]), policy)
        .await
        .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    for (name, qtype) in [
        ("_sip._tcp.school.example.", RecordType::SRV),
        ("_dmarc.school.example.", RecordType::TXT),
        ("my_host.school.example.", RecordType::A),
        ("r1---sn-.school.example.", RecordType::A),
        (".", RecordType::NS),
    ] {
        let raw = send_udp(
            addr,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &make_query(1, name, qtype),
        )
        .await;
        let msg = Message::from_bytes(&raw).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError, "{name}");
        assert!(blocked_upstream_seen(&upstream, name), "{name}");
    }

    // Unusual names must not slip past a rule for their parent domain.
    for name in ["_x.blocked.example.", "x-.blocked.example."] {
        let raw = send_udp(
            addr,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &make_query(2, name, RecordType::A),
        )
        .await;
        assert!(Message::from_bytes(&raw).unwrap().answers.is_empty());
        assert!(!blocked_upstream_seen(&upstream, name), "{name}");
    }

    handle.shutdown();
    let _ = task.await;
}

/// An upstream that answers each UDP question with the messages `script` returns.
async fn scripted_upstream(
    script: impl Fn(&Message) -> Vec<Message> + Send + 'static,
) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            for reply in script(&Message::from_bytes(&buf[..len]).unwrap()) {
                let _ = sock.send_to(&encode(&reply), peer).await;
            }
        }
    });
    addr
}

fn address_reply(req: &Message) -> Message {
    build_fake_response(req, &FakeUpstreamBehavior::default(), false)
}

async fn ask(addr: SocketAddr, name: &str, qtype: RecordType) -> Message {
    let raw = send_udp(
        addr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &make_query(7, name, qtype),
    )
    .await;
    Message::from_bytes(&raw).unwrap()
}

#[tokio::test]
async fn forged_replies_are_ignored_and_upstream_ids_are_unpredictable() {
    let ids = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&ids);
    let upstream = scripted_upstream(move |req| {
        seen.lock().unwrap().push(req.metadata.id);
        let good = address_reply(req);
        let mut wrong_id = good.clone();
        wrong_id.metadata.id ^= 1;
        let mut wrong_name = good.clone();
        wrong_name.queries[0].name = Name::from_str("other.example.").unwrap();
        vec![wrong_id, wrong_name, good]
    })
    .await;
    let server = DnsServer::bind(
        DnsConfig::loopback(0, vec![upstream]),
        PolicySnapshot::allow_all(),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let task = tokio::spawn(server.serve());
    for i in 0..8 {
        let msg = ask(
            handle.local_addr(),
            &format!("host{i}.example."),
            RecordType::A,
        )
        .await;
        assert_eq!(msg.answers.len(), 1);
    }
    let ids = ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 8, "no retry was needed");
    // Eight random IDs in a row have a one in 2^112 chance of being sequential.
    assert!(!ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));
    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn aliases_of_blocked_names_are_blocked_also_from_the_cache() {
    use kaaval_policy::security::{SecuritySnapshot, ThreatCategory};
    // `x.site.example` is an alias of `x.target.example`.
    let upstream = scripted_upstream(|req| {
        let name = req.queries[0].name.clone();
        let alias = name
            .to_ascii()
            .to_ascii_lowercase()
            .replace(".site.", ".target.");
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.add_query(req.queries[0].clone());
        let alias = Name::from_str(&alias).unwrap();
        resp.add_answer(Record::from_rdata(
            name,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(alias.clone())),
        ));
        resp.add_answer(Record::from_rdata(
            alias,
            60,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
        ));
        vec![resp]
    })
    .await;
    let rule = |id: &str, pattern: &str, action| Rule {
        id: RuleId::new(id).unwrap(),
        scope: RuleScope::Household,
        pattern: DomainPattern::parse(pattern).unwrap(),
        action,
        note: None,
    };
    let policy = PolicySnapshot::new(
        1,
        Action::Allow,
        [],
        [
            rule("no-ads", "ads.target.example", Action::Block),
            rule("ok", "allowed.site.example", Action::Allow),
        ],
    )
    .unwrap();
    let server = DnsServer::bind(DnsConfig::loopback(0, vec![upstream]), policy)
        .await
        .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());
    let blocked = |msg: Message| msg.metadata.response_code == ResponseCode::NXDomain;

    handle.update_blocklist_domains(
        ["adult.target.example", "allowed.target.example"]
            .map(str::to_owned)
            .into(),
    );
    assert!(blocked(ask(addr, "ads.site.example.", RecordType::A).await));
    assert!(blocked(
        ask(addr, "adult.site.example.", RecordType::A).await
    ));
    // An allow rule for the requested name also covers what it points to.
    assert!(!blocked(
        ask(addr, "allowed.site.example.", RecordType::A).await
    ));
    assert!(!blocked(
        ask(addr, "news.site.example.", RecordType::A).await
    ));

    // The cached answer is checked against a list that changed later.
    let mut security = SecuritySnapshot::empty();
    security.insert_threat(
        &DomainName::parse("news.target.example").unwrap(),
        ThreatCategory::Malware,
        "test".to_owned(),
        1,
    );
    handle.update_security(security);
    assert!(blocked(
        ask(addr, "news.site.example.", RecordType::A).await
    ));
    assert_eq!(handle.metrics().cache_hits, 1);

    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn safe_search_returns_addresses_and_leaves_other_record_types() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior::default()).await;
    let kid = ProfileId::new("kid").unwrap();
    struct Everyone(ProfileId);
    impl ProfileResolver for Everyone {
        fn profile_for_client(&self, _: SocketAddr) -> Option<ProfileId> {
            Some(self.0.clone())
        }
    }
    let server = DnsServer::bind_with(
        DnsConfig::loopback(0, vec![upstream.addr]),
        PolicySnapshot::allow_all(),
        Arc::new(Everyone(kid.clone())),
        Arc::new(ManualClock::new(Instant::now())),
    )
    .await
    .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    handle.update_safe_search_profiles([kid].into());
    let task = tokio::spawn(server.serve());

    for _ in 0..2 {
        let msg = ask(addr, "www.google.com.", RecordType::A).await;
        assert_eq!(msg.queries[0].name.to_ascii(), "www.google.com.");
        assert!(matches!(&msg.answers[0].data, RData::CNAME(target)
            if target.0.to_ascii() == "forcesafesearch.google.com."));
        assert!(matches!(msg.answers[1].data, RData::A(_)));
    }
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1, "second from cache");
    assert!(!blocked_upstream_seen(&upstream, "www.google.com."));

    let https = ask(addr, "www.google.com.", RecordType::HTTPS).await;
    assert_eq!(https.metadata.response_code, ResponseCode::NoError);
    assert!(https.answers.is_empty());
    assert!(!blocked_upstream_seen(&upstream, "www.google.com."));
    let txt = ask(addr, "www.google.com.", RecordType::TXT).await;
    assert!(txt.answers.is_empty());
    assert!(blocked_upstream_seen(&upstream, "www.google.com."));

    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn local_limits_are_not_reported_as_upstream_failures() {
    let upstream = FakeUpstream::start(FakeUpstreamBehavior {
        delay: Duration::from_millis(300),
        ..Default::default()
    })
    .await;
    let mut cfg = DnsConfig::loopback(0, vec![upstream.addr]);
    cfg.max_in_flight = 1;
    let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
        .await
        .unwrap();
    let handle = server.handle();
    let addr = handle.local_addr();
    let task = tokio::spawn(server.serve());

    let (a, b) = tokio::join!(
        ask(addr, "one.example.", RecordType::A),
        ask(addr, "two.example.", RecordType::A)
    );
    let failed = [a, b]
        .iter()
        .filter(|m| m.metadata.response_code == ResponseCode::ServFail)
        .count();
    assert_eq!(failed, 1);
    let metrics = handle.metrics();
    assert_eq!(
        (metrics.overloaded_queries, metrics.upstream_failures),
        (1, 0)
    );

    // One client cannot hold every TCP connection.
    let mut open = Vec::new();
    for _ in 0..70 {
        open.push(TcpStream::connect(addr).await.unwrap());
    }
    for _ in 0..100 {
        if handle.metrics().overloaded_queries >= 7 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.metrics().overloaded_queries, 7);

    handle.shutdown();
    let _ = task.await;
}
