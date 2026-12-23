//! Minimal zero-dependency RFC 6762 / RFC 6763 mDNS `_kaaval._tcp.local.` advertiser (`NK-1033`).
//!
//! Advertises only the node label, LAN IPv4, HTTPS dashboard port, and non-sensitive TXT hints
//! (`v=1`, `tls=1`, `path=/`). Never advertises bearer tokens, TLS fingerprints, or loopback binds.
//! Mobile apps treat mDNS strictly as a read-only discovery hint and still require QR/URI pinning.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;

/// Standard mDNS IPv4 multicast address (RFC 6762).
pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// Standard mDNS UDP port (RFC 6762).
pub const MDNS_PORT: u16 = 5353;
/// DNS-SD service type browsed by iOS (`NWBrowser`) and Android (`NsdManager`).
pub const KAAVAL_SERVICE_TYPE: &str = "_kaaval._tcp.local";

const DEFAULT_ANNOUNCE_TTL_SECS: u32 = 120;
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
const CLASS_IN_FLUSH: u16 = 0x8001;

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.is_ascii()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn push_name(buf: &mut Vec<u8>, labels: &[&str]) -> Result<(), &'static str> {
    for &label in labels {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err("invalid DNS label length or encoding");
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    Ok(())
}

fn push_rr_header(buf: &mut Vec<u8>, rr_type: u16, rr_class: u16, ttl_secs: u32) {
    buf.extend_from_slice(&rr_type.to_be_bytes());
    buf.extend_from_slice(&rr_class.to_be_bytes());
    buf.extend_from_slice(&ttl_secs.to_be_bytes());
}

fn push_txt_string(buf: &mut Vec<u8>, entry: &str) {
    let bytes = entry.as_bytes();
    let len = bytes.len().min(255);
    buf.push(len as u8);
    buf.extend_from_slice(&bytes[..len]);
}

/// Build an unsolicited RFC 6762 / 6763 announcement (or goodbye packet when `ttl_secs == 0`).
pub fn build_mdns_announcement(
    instance_label: &str,
    host_label: &str,
    ipv4: Ipv4Addr,
    port: u16,
    ttl_secs: u32,
) -> Result<Vec<u8>, &'static str> {
    if !is_valid_dns_label(instance_label) {
        return Err("invalid mDNS instance label");
    }
    if !is_valid_dns_label(host_label) {
        return Err("invalid mDNS host label");
    }
    if port == 0 {
        return Err("mDNS service port must be non-zero");
    }

    let mut pkt = Vec::with_capacity(256);
    // Header: ID=0, Flags=0x8400 (QR=1, AA=1), QD=0, AN=4, NS=0, AR=0.
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    let svc_name = ["_kaaval", "_tcp", "local"];
    let inst_name = [instance_label, "_kaaval", "_tcp", "local"];
    let host_name = [host_label, "local"];

    // 1. PTR _kaaval._tcp.local. -> <instance>._kaaval._tcp.local.
    push_name(&mut pkt, &svc_name)?;
    push_rr_header(&mut pkt, TYPE_PTR, CLASS_IN, ttl_secs);
    let mut ptr_rdata = Vec::new();
    push_name(&mut ptr_rdata, &inst_name)?;
    pkt.extend_from_slice(&(ptr_rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&ptr_rdata);

    // 2. SRV <instance>._kaaval._tcp.local. -> priority=0, weight=0, port, <host>.local.
    push_name(&mut pkt, &inst_name)?;
    push_rr_header(&mut pkt, TYPE_SRV, CLASS_IN_FLUSH, ttl_secs);
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    push_name(&mut srv_rdata, &host_name)?;
    pkt.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&srv_rdata);

    // 3. TXT <instance>._kaaval._tcp.local. -> non-secret metadata only.
    push_name(&mut pkt, &inst_name)?;
    push_rr_header(&mut pkt, TYPE_TXT, CLASS_IN_FLUSH, ttl_secs);
    let mut txt_rdata = Vec::new();
    push_txt_string(&mut txt_rdata, "v=1");
    push_txt_string(&mut txt_rdata, "tls=1");
    push_txt_string(&mut txt_rdata, "path=/");
    pkt.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&txt_rdata);

    // 4. A <host>.local. -> ipv4.
    push_name(&mut pkt, &host_name)?;
    push_rr_header(&mut pkt, TYPE_A, CLASS_IN_FLUSH, ttl_secs);
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&ipv4.octets());

    Ok(pkt)
}

/// Return `true` when `packet` is a DNS query (`QR=0`) asking for `_kaaval._tcp.local.`
/// or `_services._dns-sd._udp.local.`.
pub fn is_kaaval_ptr_query(packet: &[u8]) -> bool {
    if packet.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return false;
    }
    let mut offset = 12usize;
    let mut labels = Vec::new();
    while offset < packet.len() {
        let len = packet[offset] as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || offset + len > packet.len() {
            return false;
        }
        let Ok(s) = std::str::from_utf8(&packet[offset..offset + len]) else {
            return false;
        };
        labels.push(s.to_ascii_lowercase());
        offset += len;
    }
    let name = labels.join(".");
    name == KAAVAL_SERVICE_TYPE || name == "_services._dns-sd._udp.local"
}

/// Choose the IPv4 address to advertise, returning `None` for loopback or unresolvable binds.
pub fn resolve_advertise_ipv4(
    listen_addr: SocketAddr,
    fallback_lan: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if listen_addr.ip().is_loopback() {
        return None;
    }
    match listen_addr.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => fallback_lan.filter(|ip| !ip.is_loopback() && !ip.is_unspecified()),
    }
}

fn sanitize_mdns_label(prefix: &str, node_id: &str) -> String {
    let clean: String = node_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(24)
        .collect();
    if clean.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}-{clean}")
    }
}

/// Spawn a best-effort LAN mDNS advertiser for the HTTPS dashboard when bound to a non-loopback address.
pub fn spawn_mdns_advertiser(
    node_id: String,
    listen_addr: SocketAddr,
) -> Option<tokio::task::JoinHandle<()>> {
    let ipv4 = resolve_advertise_ipv4(listen_addr, kaaval_devices::detect_primary_lan_ipv4())?;
    let instance_label = sanitize_mdns_label("kaaval", &node_id);
    let host_label = sanitize_mdns_label("kaaval-host", &node_id);
    let packet = build_mdns_announcement(
        &instance_label,
        &host_label,
        ipv4,
        listen_addr.port(),
        DEFAULT_ANNOUNCE_TTL_SECS,
    )
    .ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));

    Some(tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return;
        };
        let _ = sock.send_to(&packet, target).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = sock.send_to(&packet, target).await;
        let mut interval = tokio::time::interval(REFRESH_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = sock.send_to(&packet, target).await;
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(labels: &[&str]) -> Vec<u8> {
        let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        push_name(&mut q, labels).unwrap();
        q.extend_from_slice(&TYPE_PTR.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn builds_valid_mdns_announcement_and_goodbye_packets() {
        let ip = Ipv4Addr::new(192, 0, 2, 51);
        let pkt = build_mdns_announcement("kaaval-home", "kaaval-host-home", ip, 8443, 120)
            .expect("valid packet");
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 0x8400);
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 4);
        assert!(pkt.windows(7).any(|w| w == b"_kaaval"));
        assert!(pkt.windows(5).any(|w| w == b"tls=1"));
        assert!(pkt.windows(2).any(|w| w == 8443u16.to_be_bytes()));
        assert!(pkt.ends_with(&ip.octets()));

        let goodbye = build_mdns_announcement("kaaval-home", "kaaval-host-home", ip, 8443, 0)
            .expect("valid goodbye");
        assert_eq!(u16::from_be_bytes([goodbye[6], goodbye[7]]), 4);
        assert!(goodbye.windows(4).any(|w| w == 0u32.to_be_bytes()));
    }

    #[test]
    fn rejects_invalid_labels_and_zero_port() {
        let ip = Ipv4Addr::new(192, 0, 2, 51);
        assert!(build_mdns_announcement("", "host", ip, 8443, 120).is_err());
        assert!(build_mdns_announcement("bad label", "host", ip, 8443, 120).is_err());
        let too_long = "a".repeat(64);
        assert!(build_mdns_announcement(&too_long, "host", ip, 8443, 120).is_err());
        assert!(build_mdns_announcement("ok", "host", ip, 0, 120).is_err());
    }

    #[test]
    fn recognizes_only_kaaval_and_dnssd_ptr_queries() {
        assert!(is_kaaval_ptr_query(&build_query(&[
            "_kaaval", "_tcp", "local"
        ])));
        assert!(is_kaaval_ptr_query(&build_query(&[
            "_services",
            "_dns-sd",
            "_udp",
            "local"
        ])));
        assert!(!is_kaaval_ptr_query(&build_query(&[
            "_http", "_tcp", "local"
        ])));
        let mut resp = build_query(&["_kaaval", "_tcp", "local"]);
        resp[2] = 0x84;
        assert!(!is_kaaval_ptr_query(&resp));
        assert!(!is_kaaval_ptr_query(&[]));
    }

    #[test]
    fn resolve_advertise_ipv4_skips_loopback_and_handles_unspecified() {
        let lan = Ipv4Addr::new(192, 0, 2, 20);
        assert_eq!(
            resolve_advertise_ipv4("127.0.0.1:8443".parse().unwrap(), Some(lan)),
            None
        );
        assert_eq!(
            resolve_advertise_ipv4("[::1]:8443".parse().unwrap(), Some(lan)),
            None
        );
        assert_eq!(
            resolve_advertise_ipv4("192.0.2.51:8443".parse().unwrap(), Some(lan)),
            Some(Ipv4Addr::new(192, 0, 2, 51))
        );
        assert_eq!(
            resolve_advertise_ipv4("0.0.0.0:8443".parse().unwrap(), Some(lan)),
            Some(lan)
        );
        assert_eq!(
            resolve_advertise_ipv4("0.0.0.0:8443".parse().unwrap(), None),
            None
        );
    }
}
