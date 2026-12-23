//! Deterministic mutation fuzzing and corpus stress suite for untrusted parsers (`NK-1044`).
//!
//! Runs completely offline with zero third-party dependencies (`NK-962`) and verifies
//! malformed, truncated, oversized, and control-character inputs never panic.

use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use kaaval_cluster::enrollment::EnrollmentRegistry;
use kaaval_cluster::pairing::{parse_pairing_uri, AdminPairingRegistry};
use kaaval_core::{DomainName, DomainPattern};
use kaaval_dns::{DnsConfig, DnsServer};
use kaaval_policy::PolicySnapshot;
use kaaval_signatures::SignatureDb;
use kaaval_web::https_feed::{decode_http_response_for_fuzz, parse_https_url};
use kaaval_web::passkeys::{deserialize_passkeys, is_passkey_rp_host_eligible, strip_host_port};
use tokio::net::UdpSocket;
use tokio::time::timeout;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
        let base = seeds[(self.next() as usize) % seeds.len()];
        let mut out = base.to_vec();
        let ops = 1 + (self.next() as usize % 6);
        for _ in 0..ops {
            match self.next() % 5 {
                0 if !out.is_empty() => {
                    let idx = (self.next() as usize) % out.len();
                    out[idx] ^= (self.next() as u8) | 1;
                }
                1 if out.len() < max_len => {
                    let idx = (self.next() as usize) % (out.len() + 1);
                    let byte = match self.next() % 8 {
                        0 => b'\t',
                        1 => b'\n',
                        2 => b'\r',
                        3 => 0x00,
                        4 => 0xff,
                        5 => b'\\',
                        _ => self.next() as u8,
                    };
                    out.insert(idx, byte);
                }
                2 if !out.is_empty() => {
                    let idx = (self.next() as usize) % out.len();
                    out.remove(idx);
                }
                3 if !out.is_empty() => {
                    let new_len = (self.next() as usize) % (out.len() + 1);
                    out.truncate(new_len);
                }
                _ => {
                    let extra = (self.next() as usize) % 16;
                    for _ in 0..extra {
                        if out.len() >= max_len {
                            break;
                        }
                        out.push(self.next() as u8);
                    }
                }
            }
        }
        out
    }
}

#[test]
fn fuzz_signature_http_cluster_passkey_and_domain_parsers_never_panic() {
    let mut rng = XorShift64(0x5eed_cafe_1044_2026);

    let kvsig_seeds: &[&[u8]] = &[
        b"KVSIG1\nrevision=1\nupdated=2026-12-23T00:00:00Z\n",
        b"KVSIG1\nrevision=99999999999999999999\nrule\tR1\thigh\tLab\t4142\nh\t",
        b"KVSIG1\nrevision=2\nsha256\tID\tcritical\tDesc\t0000\n",
    ];
    let http_seeds: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
    ];
    let url_seeds: &[&[u8]] = &[
        b"https://feeds.example:8443/path/to/list.txt",
        b"https://[::1]:443/a",
        b"http://evil.example/",
        b"https://user:pass@feeds.example/",
    ];
    let uri_seeds: &[&[u8]] = &[
        b"kaaval://pair?h=192.168.1.5:8443&f=0123456789abcdef&c=ABCDEF123456",
        b"kaaval://pair?h=[::1]:443&f=a&c=b&c=d",
    ];
    let reg_seeds: &[&[u8]] = &[
        b"I\tCODE\thost\tfp\t1000\t0\t2\nD\tdev\tlbl\thash\t0\n",
        b"REV\t10\nDEV\td1\tendpoint\t0.0.5\t10\t999\tfalse\thash\nTOK\tc1\tadmin\t500\tfalse\n",
        b"id\tlbl\tkaaval.home\tMFkw\t7\t1700000000\n",
    ];
    let domain_seeds: &[&[u8]] = &[
        b"example.com",
        b"*.sub.example.com",
        b"xn--bcher-kva.example",
        b"a..b.-c.",
    ];

    for _ in 0..1_500 {
        let s = rng.mutate(kvsig_seeds, 512);
        let text = String::from_utf8_lossy(&s);
        let _ = SignatureDb::parse(&text);

        let h = rng.mutate(http_seeds, 512);
        let _ = decode_http_response_for_fuzz(&h);

        let u = rng.mutate(url_seeds, 256);
        let _ = parse_https_url(&String::from_utf8_lossy(&u));

        let p = rng.mutate(uri_seeds, 256);
        let _ = parse_pairing_uri(&String::from_utf8_lossy(&p));

        let r = rng.mutate(reg_seeds, 512);
        let rtext = String::from_utf8_lossy(&r);
        let _ = AdminPairingRegistry::deserialize(&rtext);
        let _ = EnrollmentRegistry::deserialize(&rtext);
        let _ = deserialize_passkeys(&rtext);

        let d = rng.mutate(domain_seeds, 300);
        let dtext = String::from_utf8_lossy(&d);
        let _ = DomainName::parse(&dtext);
        let _ = DomainPattern::parse(&dtext);
        let _ = strip_host_port(&dtext);
        let _ = is_passkey_rp_host_eligible(&dtext);
    }
}

#[tokio::test]
async fn fuzz_dns_wire_decoder_and_loopback_listener_survive_malformed_packets() {
    let mut rng = XorShift64(0xd150_beef_9988_7766);
    let seeds: &[&[u8]] = &[
        &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ],
        &[
            0xff, 0xff, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        ],
        &[0x00],
    ];

    for _ in 0..1_500 {
        let pkt = rng.mutate(seeds, 512);
        let _ = Message::from_bytes(&pkt);
    }

    // Verify a live loopback DNS listener stays responsive after malformed UDP bursts.
    let cfg = DnsConfig::loopback(0, vec!["127.0.0.1:9".parse().unwrap()]);
    let server = DnsServer::bind(cfg, PolicySnapshot::allow_all())
        .await
        .unwrap();
    let handle = server.handle();
    let srv_addr = handle.local_addr();
    let srv_task = tokio::spawn(async move { server.serve().await });

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..100 {
        let pkt = rng.mutate(seeds, 256);
        let _ = client.send_to(&pkt, srv_addr).await;
    }

    // Send a well-formed query afterward; server must still respond cleanly (not crashed).
    let good = seeds[0];
    client.send_to(good, srv_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let resp = timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await;
    assert!(
        resp.is_ok(),
        "DNS listener stopped responding after fuzz burst"
    );

    handle.shutdown();
    let _ = srv_task.await;
}
