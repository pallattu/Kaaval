//! Local RFC 8484 DNS-over-HTTPS (`/dns-query`) and Apple `.mobileconfig` profile export (`NK-1046`).
//!
//! Routes all DoH queries straight through `DnsHandle::process_wire_query` so security rules,
//! family profiles, schedules, rebinding protection, RRL, anomaly detection, and caching match
//! UDP/TCP/DoT identically.

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::client::ClientAddr;
use crate::{AuthenticatedAdmin, WebState};

const MAX_DOH_QUERY_BYTES: usize = 65_535;
const MAX_DOH_GET_BYTES: usize = 4_096;
const DNS_MESSAGE_MIME: &str = "application/dns-message";

#[derive(Default, serde::Deserialize)]
pub(crate) struct DohGetQuery {
    #[serde(default)]
    dns: String,
}

fn decode_base64url_nopad(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut vals = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b'=' {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push((b << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Some(out)
}

fn dns_wire_response(resp: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, DNS_MESSAGE_MIME),
            (header::CACHE_CONTROL, "no-store"),
        ],
        resp,
    )
        .into_response()
}

/// Answer as the connected device, so its profile, limits and activity apply (`NK-1122`).
async fn answer_query(handle: &kaaval_dns::DnsHandle, client: ClientAddr, wire: &[u8]) -> Response {
    let Some(peer) = client.0 else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Client address unknown").into_response();
    };
    match handle.process_wire_query(peer, wire).await {
        Some(resp) => dns_wire_response(resp),
        None => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// `POST /dns-query`: RFC 8484 DNS-over-HTTPS binary wire query.
pub(crate) async fn doh_post_handler(
    State(state): State<Arc<WebState>>,
    client: ClientAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ref handle) = state.dns_handle else {
        return (StatusCode::SERVICE_UNAVAILABLE, "DNS resolver not attached").into_response();
    };
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(DNS_MESSAGE_MIME) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/dns-message",
        )
            .into_response();
    }
    if body.is_empty() || body.len() > MAX_DOH_QUERY_BYTES {
        return (StatusCode::BAD_REQUEST, "Invalid DNS message length").into_response();
    }
    answer_query(handle, client, &body).await
}

/// `GET /dns-query?dns=<base64url>`: RFC 8484 DNS-over-HTTPS GET query.
pub(crate) async fn doh_get_handler(
    State(state): State<Arc<WebState>>,
    client: ClientAddr,
    Query(query): Query<DohGetQuery>,
) -> Response {
    let Some(ref handle) = state.dns_handle else {
        return (StatusCode::SERVICE_UNAVAILABLE, "DNS resolver not attached").into_response();
    };
    let Some(wire) = decode_base64url_nopad(&query.dns) else {
        return (StatusCode::BAD_REQUEST, "Invalid base64url dns parameter").into_response();
    };
    if wire.is_empty() || wire.len() > MAX_DOH_GET_BYTES {
        return (StatusCode::BAD_REQUEST, "Invalid DNS message length").into_response();
    }
    answer_query(handle, client, &wire).await
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn is_valid_dns_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !host.starts_with('.')
        && !host.ends_with('.')
}

/// Generate a valid Apple `.mobileconfig` encrypted DNS profile (`com.apple.dnsSettings.managed`).
pub fn build_apple_dns_mobileconfig(
    server_name: &str,
    server_ips: &[IpAddr],
    doh_url: Option<&str>,
) -> Result<String, String> {
    let host = server_name.trim().to_ascii_lowercase();
    if !is_valid_dns_hostname(&host) {
        return Err("Server name must be a valid DNS hostname (not a raw IP address).".to_owned());
    }
    if let Some(url) = doh_url {
        let u = url.trim();
        if !u.starts_with("https://") {
            return Err("DoH ServerURL must use https://.".to_owned());
        }
    }
    let mut addrs_xml = String::new();
    for ip in server_ips {
        addrs_xml.push_str(&format!(
            "                <string>{}</string>\n",
            xml_escape(&ip.to_string())
        ));
    }
    let proto_block = match doh_url {
        Some(url) => format!(
            "                <key>DNSProtocol</key>\n                <string>HTTPS</string>\n                <key>ServerURL</key>\n                <string>{}</string>\n",
            xml_escape(url.trim())
        ),
        None => format!(
            "                <key>DNSProtocol</key>\n                <string>TLS</string>\n                <key>ServerName</key>\n                <string>{}</string>\n",
            xml_escape(&host)
        ),
    };
    let addrs_block = if addrs_xml.is_empty() {
        String::new()
    } else {
        format!(
            "                <key>ServerAddresses</key>\n                <array>\n{addrs_xml}                </array>\n"
        )
    };
    let esc_host = xml_escape(&host);
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNSSettings</key>
            <dict>
{proto_block}{addrs_block}            </dict>
            <key>PayloadDescription</key>
            <string>Routes DNS lookups securely through Kaaval ({esc_host}).</string>
            <key>PayloadDisplayName</key>
            <string>Kaaval Encrypted DNS</string>
            <key>PayloadIdentifier</key>
            <string>dev.pallattu.kaaval.dns.{esc_host}</string>
            <key>PayloadType</key>
            <string>com.apple.dnsSettings.managed</string>
            <key>PayloadUUID</key>
            <string>4E91E2A7-42B6-4A8D-9E6D-0B5E2A1C1046</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>Kaaval Encrypted DNS ({esc_host})</string>
    <key>PayloadIdentifier</key>
    <string>dev.pallattu.kaaval.profile.{esc_host}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>A23C8D14-7F02-4E81-8C44-9D0A5B7C1046</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#
    ))
}

/// Authenticated download of an Apple `.mobileconfig` profile matching the current host.
pub(crate) async fn mobileconfig_download_handler(
    AuthenticatedAdmin(_session): AuthenticatedAdmin,
    headers: HeaderMap,
) -> Response {
    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("kaaval.home");
    let host = crate::passkeys::strip_host_port(raw_host);
    let doh_url = format!("https://{raw_host}/dns-query");
    match build_apple_dns_mobileconfig(&host, &[], Some(&doh_url)) {
        Ok(xml) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/x-apple-aspen-config; charset=utf-8",
                ),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"kaaval-dns.mobileconfig\"",
                ),
            ],
            xml,
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, WebState, DEFAULT_SESSION_TTL};
    use kaaval_core::{Action, DomainPattern, Rule, RuleId, RuleScope};
    use kaaval_dns::{DnsConfig, DnsServer};
    use kaaval_policy::PolicySnapshot;
    use kaaval_storage::Store;
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn build_query_wire(domain: &str) -> Vec<u8> {
        let mut pkt = vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        pkt
    }

    fn b64url_nopad(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
        }
        out
    }

    async fn send_raw(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req).await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        out
    }

    fn split_http(raw: &[u8]) -> (String, &[u8]) {
        let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            String::from_utf8_lossy(&raw[..pos]).into_owned(),
            &raw[pos + 4..],
        )
    }

    #[tokio::test]
    async fn doh_post_and_get_enforce_policy_and_errors() {
        // Detached mode returns 503.
        let det_store = Store::open_in_memory().unwrap();
        let det_state = Arc::new(WebState::new(det_store, DEFAULT_SESSION_TTL, false));
        let det_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let det_addr = det_listener.local_addr().unwrap();
        let det_srv = tokio::spawn(async move {
            let _ = axum::serve(det_listener, build_router(det_state)).await;
        });
        let q = build_query_wire("blocked.example");
        let q_b64 = b64url_nopad(&q);
        let r503 = send_raw(
            det_addr,
            format!("GET /dns-query?dns={q_b64} HTTP/1.1\r\nHost: {det_addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(split_http(&r503).0.starts_with("HTTP/1.1 503"));
        det_srv.abort();

        // Attached live DNS resolver enforces block rules and local rewrites over DoH.
        let mut store = Store::open_in_memory().unwrap();
        store
            .upsert_rule(Rule {
                id: RuleId::new("blk-1").unwrap(),
                scope: RuleScope::Household,
                pattern: DomainPattern::parse("blocked.example").unwrap(),
                action: Action::Block,
                note: None,
            })
            .unwrap();
        let snap = store.load_effective_snapshot().unwrap();
        let cfg = DnsConfig::loopback(0, vec!["127.0.0.1:9".parse().unwrap()]);
        let dns_server = DnsServer::bind(cfg, snap).await.unwrap();
        let dns_handle = dns_server.handle();
        let mut rewrites = std::collections::BTreeMap::new();
        rewrites.insert(
            "nas.home".to_owned(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        );
        dns_handle.update_local_rewrites(rewrites);
        let dns_task = tokio::spawn(async move { dns_server.serve().await });

        let state = Arc::new(WebState::with_dependencies(
            store,
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(dns_handle.clone()),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let web_srv = tokio::spawn(async move {
            let _ = crate::serve_listener(listener, build_router(state)).await;
        });

        // POST blocked.example -> 200 application/dns-message with NXDOMAIN (rcode 3).
        let mut post_req = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            q.len()
        )
        .into_bytes();
        post_req.extend_from_slice(&q);
        let post_raw = send_raw(addr, &post_req).await;
        let (post_head, post_body) = split_http(&post_raw);
        assert!(post_head.starts_with("HTTP/1.1 200"), "{post_head}");
        assert!(post_head
            .to_ascii_lowercase()
            .contains("application/dns-message"));
        assert_eq!(post_body[3] & 0x0f, 3);

        // GET nas.home -> 200 NOERROR (rcode 0).
        let nas_b64 = b64url_nopad(&build_query_wire("nas.home"));
        let get_raw = send_raw(
            addr,
            format!("GET /dns-query?dns={nas_b64} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        let (get_head, get_body) = split_http(&get_raw);
        assert!(get_head.starts_with("HTTP/1.1 200"), "{get_head}");
        assert_eq!(get_body[3] & 0x0f, 0);

        // Wrong Content-Type -> 415.
        let r415 = send_raw(
            addr,
            format!("POST /dns-query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").as_bytes(),
        )
        .await;
        assert!(split_http(&r415).0.starts_with("HTTP/1.1 415"));

        // Invalid base64url -> 400.
        let r400 = send_raw(
            addr,
            format!("GET /dns-query?dns=!!! HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(split_http(&r400).0.starts_with("HTTP/1.1 400"));

        let _ = PolicySnapshot::allow_all();
        web_srv.abort();
        dns_handle.shutdown();
        let _ = dns_task.await;
    }

    /// Blocks every client and records which ones the resolver was asked about.
    #[derive(Default)]
    struct BlockAndRecord(std::sync::Mutex<Vec<SocketAddr>>);

    impl kaaval_dns::ProfileResolver for BlockAndRecord {
        fn profile_for_client(&self, _: SocketAddr) -> Option<kaaval_core::ProfileId> {
            None
        }
        fn is_client_blocked(&self, client: SocketAddr) -> bool {
            self.0.lock().unwrap().push(client);
            true
        }
    }

    /// NK-1122: device policy must see the connected client, not the dashboard's own address.
    #[tokio::test]
    async fn doh_queries_use_the_connected_client_address() {
        let seen = Arc::new(BlockAndRecord::default());
        let server = DnsServer::bind_with(
            DnsConfig::loopback(0, vec!["127.0.0.1:9".parse().unwrap()]),
            PolicySnapshot::allow_all(),
            seen.clone(),
            Arc::new(kaaval_dns::SystemClock),
        )
        .await
        .unwrap();
        let state = Arc::new(WebState::with_dependencies(
            Store::open_in_memory().unwrap(),
            DEFAULT_SESSION_TTL,
            false,
            Arc::new(kaaval_dns::SystemClock),
            Some(server.handle()),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(Arc::clone(&state));
        let web = tokio::spawn(crate::serve_listener(listener, app));

        let query = b64url_nopad(&build_query_wire("site.example"));
        let request = format!(
            "GET /dns-query?dns={query} HTTP/1.1\r\nHost: {addr}\r\nX-Forwarded-For: 192.0.2.1\r\nConnection: close\r\n\r\n"
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let client = stream.local_addr().unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        assert!(split_http(&raw).0.starts_with("HTTP/1.1 200"));
        {
            let seen = seen.0.lock().unwrap();
            assert!(
                !seen.is_empty() && seen.iter().all(|a| *a == client),
                "{seen:?}"
            );
        }
        web.abort();

        // Without a recorded address the query is refused instead of treated as local.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let web = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let raw = send_raw(addr, request.as_bytes()).await;
        assert!(split_http(&raw).0.starts_with("HTTP/1.1 500"));
        web.abort();
    }

    #[test]
    fn mobileconfig_generator_validates_host_and_escapes_xml() {
        assert!(build_apple_dns_mobileconfig("192.168.1.5", &[], None).is_err());
        assert!(build_apple_dns_mobileconfig("evil<script>", &[], None).is_err());
        assert!(
            build_apple_dns_mobileconfig("kaaval.home", &[], Some("http://bad/dns-query")).is_err()
        );

        let dot =
            build_apple_dns_mobileconfig("kaaval.home", &["192.0.2.53".parse().unwrap()], None)
                .unwrap();
        assert!(dot.contains("<string>TLS</string>"));
        assert!(dot.contains("<string>kaaval.home</string>"));
        assert!(dot.contains("<string>192.0.2.53</string>"));

        let doh = build_apple_dns_mobileconfig(
            "kaaval.home",
            &[],
            Some("https://kaaval.home/dns-query?a=1&b=2"),
        )
        .unwrap();
        assert!(doh.contains("<string>HTTPS</string>"));
        assert!(doh.contains("https://kaaval.home/dns-query?a=1&amp;b=2"));
    }
}
