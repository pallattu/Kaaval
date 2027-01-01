//! Opt-in LAN exposure and router hygiene checks (`NK-1050`).
//!
//! Strictly disabled by default (`LanHygieneConfig::opt_in == false`). Refuses
//! to probe public internet addresses and uses short, bounded TCP timeouts.
//! Automated tests run only against loopback (`127.0.0.1:0`) mock listeners.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_TARGETS_LIMIT: usize = 256;
const MAX_BANNER_BYTES: usize = 256;
const MAX_HTTP_HEAD_BYTES: usize = 1024;
const MAX_UPNP_DESC_BYTES: usize = 2048;

pub const DEFAULT_HYGIENE_PORTS: &[u16] = &[
    23, 80, 445, 554, 1234, 1883, 2375, 3000, 5000, 8000, 8123, 8188, 11434, 49152,
];

/// Targets probed at once. Every probe has its own time limit, so this bounds the whole scan.
const SCAN_WORKERS: usize = 8;

/// Well-known Smart-TV and IoT telemetry / Automatic Content Recognition (ACR)
/// domain suffixes used for per-device outbound "phone-home" visibility (`NK-1064`).
pub const SMART_TV_IOT_TELEMETRY_DOMAINS: &[&str] = &[
    "samsungcloudsolution.com",
    "samsungacr.com",
    "logs.netflix.com",
    "lgsmartad.com",
    "smartclip.net",
    "lgtvcommon.com",
    "scribe.logs.roku.com",
    "cooper.logs.roku.com",
    "ads.roku.com",
    "metrics.icloud.com",
    "telemetry.sonos.com",
    "device-metrics-us.amazon.com",
    "fls-na.amazon.com",
    "mads.amazon-adsystem.com",
    "api.amplitude.com",
    "events.data.microsoft.com",
];

/// Aggregate per-device Smart-TV / IoT telemetry summary (`NK-1064`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceTelemetrySummary {
    pub telemetry_hits: usize,
    pub matched_domains: Vec<(String, usize)>,
}

/// Summarize observed DNS domains matching known Smart-TV / IoT telemetry suffixes.
pub fn summarize_iot_telemetry(observed_domains: &[String]) -> DeviceTelemetrySummary {
    use std::collections::BTreeMap;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;
    for raw in observed_domains {
        let dom = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let is_telemetry = SMART_TV_IOT_TELEMETRY_DOMAINS
            .iter()
            .any(|suffix| dom == *suffix || dom.ends_with(&format!(".{suffix}")));
        if is_telemetry {
            total += 1;
            *counts.entry(dom).or_insert(0) += 1;
        }
    }
    let mut matched: Vec<(String, usize)> = counts.into_iter().collect();
    matched.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    DeviceTelemetrySummary {
        telemetry_hits: total,
        matched_domains: matched,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanHygieneConfig {
    pub opt_in: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub max_targets: usize,
    /// Loopback probing stays disabled by default and is enabled explicitly in tests.
    pub allow_loopback: bool,
}

impl Default for LanHygieneConfig {
    fn default() -> Self {
        Self {
            opt_in: false,
            connect_timeout: Duration::from_millis(300),
            read_timeout: Duration::from_millis(400),
            max_targets: 64,
            allow_loopback: false,
        }
    }
}

impl LanHygieneConfig {
    fn effective_connect_timeout(&self) -> Duration {
        self.connect_timeout.min(MAX_TIMEOUT)
    }

    fn effective_read_timeout(&self) -> Duration {
        self.read_timeout.min(MAX_TIMEOUT)
    }

    fn effective_max_targets(&self) -> usize {
        self.max_targets.min(MAX_TARGETS_LIMIT)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeRole {
    Telnet,
    HttpAdmin,
    Smb,
    UpnpIgd,
    Rtsp,
    Onvif,
    Mqtt,
    Ollama,
    OpenWebUi,
    ComfyUi,
    LmStudio,
    HomeAssistant,
    DockerApi,
}

impl ProbeRole {
    pub fn for_port(port: u16) -> Option<Self> {
        match port {
            23 => Some(Self::Telnet),
            80 => Some(Self::HttpAdmin),
            445 => Some(Self::Smb),
            554 => Some(Self::Rtsp),
            1234 => Some(Self::LmStudio),
            1883 => Some(Self::Mqtt),
            2375 => Some(Self::DockerApi),
            3000 => Some(Self::OpenWebUi),
            5000 | 49152 => Some(Self::UpnpIgd),
            8000 => Some(Self::Onvif),
            8123 => Some(Self::HomeAssistant),
            8188 => Some(Self::ComfyUi),
            11434 => Some(Self::Ollama),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortProbe {
    pub port: u16,
    pub role: ProbeRole,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HygieneTarget {
    pub ip: IpAddr,
    pub label: String,
    pub is_router: bool,
    pub ports: Vec<u16>,
}

impl HygieneTarget {
    pub fn new(ip: IpAddr, label: impl Into<String>, is_router: bool) -> Self {
        Self {
            ip,
            label: label.into(),
            is_router,
            ports: DEFAULT_HYGIENE_PORTS.to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HygieneFindingKind {
    ExposedRouterHttpAdmin,
    ExposedTelnet,
    ExposedSmb,
    ExposedUpnpIgd,
    ExposedRtsp,
    ExposedOnvif,
    ExposedMqtt,
    ExposedLocalAiOrHomelab,
    RogueDhcpServer,
    RogueDnsServer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum HygieneSeverity {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HygieneFinding {
    pub target_ip: IpAddr,
    pub kind: HygieneFindingKind,
    pub severity: HygieneSeverity,
    pub port: Option<u16>,
    pub detail: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HygieneError {
    OptInRequired,
    PublicAddressDisallowed(IpAddr),
    TooManyTargets {
        count: usize,
        max: usize,
    },
    /// A check crashed, so a device without findings may not be clean.
    Incomplete,
}

impl fmt::Display for HygieneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => {
                f.write_str("a check failed unexpectedly, so the results are incomplete")
            }
            Self::OptInRequired => {
                f.write_str("LAN hygiene scanning is opt-in and disabled by default")
            }
            Self::PublicAddressDisallowed(ip) => {
                write!(f, "refusing to scan non-private address {ip}")
            }
            Self::TooManyTargets { count, max } => {
                write!(f, "target count {count} exceeds limit {max}")
            }
        }
    }
}

impl std::error::Error for HygieneError {}

/// Return true only for private, link-local, or ULA LAN addresses (and loopback when opted in).
pub fn is_allowed_scan_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_allowed_ipv6(v6, allow_loopback),
    }
}

fn is_allowed_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    ip.is_private() || ip.is_link_local()
}

fn is_allowed_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    let seg0 = ip.segments()[0];
    // ULA fc00::/7 or link-local fe80::/10.
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

/// Run opt-in hygiene probes across explicitly supplied LAN targets.
pub fn scan_lan_hygiene(
    config: &LanHygieneConfig,
    targets: &[HygieneTarget],
) -> Result<Vec<HygieneFinding>, HygieneError> {
    if !config.opt_in {
        return Err(HygieneError::OptInRequired);
    }
    let max_targets = config.effective_max_targets();
    if targets.len() > max_targets {
        return Err(HygieneError::TooManyTargets {
            count: targets.len(),
            max: max_targets,
        });
    }
    for target in targets {
        if !is_allowed_scan_ip(target.ip, config.allow_loopback) {
            return Err(HygieneError::PublicAddressDisallowed(target.ip));
        }
    }

    let results = crate::parallel_map(targets, SCAN_WORKERS, |target| {
        let probes: Vec<PortProbe> = target
            .ports
            .iter()
            .filter_map(|&port| ProbeRole::for_port(port).map(|role| PortProbe { port, role }))
            .collect();
        probe_target_with_roles(config, target.ip, &target.label, target.is_router, &probes)
    });
    let mut findings = Vec::new();
    for result in results {
        findings.extend(result.ok_or(HygieneError::Incomplete)??);
    }
    Ok(findings)
}

/// Run explicit port-role probes against one validated target.
pub fn probe_target_with_roles(
    config: &LanHygieneConfig,
    ip: IpAddr,
    label: &str,
    is_router: bool,
    probes: &[PortProbe],
) -> Result<Vec<HygieneFinding>, HygieneError> {
    if !config.opt_in {
        return Err(HygieneError::OptInRequired);
    }
    if !is_allowed_scan_ip(ip, config.allow_loopback) {
        return Err(HygieneError::PublicAddressDisallowed(ip));
    }
    let connect_timeout = config.effective_connect_timeout();
    let read_timeout = config.effective_read_timeout();
    let mut findings = Vec::new();

    for probe in probes {
        let addr = SocketAddr::new(ip, probe.port);
        match probe.role {
            ProbeRole::Telnet => {
                if let Some(banner) = probe_telnet(addr, connect_timeout, read_timeout) {
                    let note = if banner.is_empty() {
                        String::new()
                    } else {
                        " (responded with plaintext banner)".to_owned()
                    };
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedTelnet,
                        severity: HygieneSeverity::High,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes unencrypted Telnet on port {}{note}.",
                            probe.port
                        ),
                        remediation: "Disable Telnet and use SSH or HTTPS administration instead."
                            .to_owned(),
                    });
                }
            }
            ProbeRole::HttpAdmin => {
                if let Some(status) = probe_http_admin(addr, ip, connect_timeout, read_timeout) {
                    let severity = if is_router {
                        HygieneSeverity::High
                    } else {
                        HygieneSeverity::Medium
                    };
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedRouterHttpAdmin,
                        severity,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} serves plaintext HTTP admin (HTTP {status}) on port {} without redirecting to HTTPS.",
                            probe.port
                        ),
                        remediation:
                            "Enable HTTPS-only administration and restrict access to trusted LAN hosts."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::Smb => {
                if TcpStream::connect_timeout(&addr, connect_timeout).is_ok() {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedSmb,
                        severity: HygieneSeverity::Medium,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes SMB file sharing on port {}.",
                            probe.port
                        ),
                        remediation:
                            "Disable SMBv1 and turn off file sharing on routers or IoT devices that do not need it."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::UpnpIgd => {
                if probe_upnp_igd(addr, ip, connect_timeout, read_timeout) {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedUpnpIgd,
                        severity: HygieneSeverity::High,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes a UPnP Internet Gateway Device control endpoint on port {}.",
                            probe.port
                        ),
                        remediation:
                            "Disable UPnP on the router so devices cannot open unsolicited inbound port forwards."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::Rtsp => {
                if probe_rtsp(addr, connect_timeout, read_timeout) {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedRtsp,
                        severity: HygieneSeverity::High,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} accepts unauthenticated RTSP OPTIONS requests on port {}.",
                            probe.port
                        ),
                        remediation:
                            "Enable RTSP authentication on the camera or place it on a LAN-Only VLAN."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::Onvif => {
                if probe_onvif(addr, ip, connect_timeout, read_timeout) {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedOnvif,
                        severity: HygieneSeverity::Medium,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes an ONVIF device service endpoint on port {}.",
                            probe.port
                        ),
                        remediation:
                            "Disable ONVIF if unused or enforce strong credentials and isolate cameras."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::Mqtt => {
                if probe_mqtt_unauth(addr, connect_timeout, read_timeout) {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedMqtt,
                        severity: HygieneSeverity::High,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes an unauthenticated plaintext MQTT broker on port {}.",
                            probe.port
                        ),
                        remediation:
                            "Require username/password authentication and TLS (port 8883) or bind MQTT to loopback."
                                .to_owned(),
                    });
                }
            }
            ProbeRole::Ollama
            | ProbeRole::OpenWebUi
            | ProbeRole::ComfyUi
            | ProbeRole::LmStudio
            | ProbeRole::HomeAssistant
            | ProbeRole::DockerApi => {
                let (service_name, path, severity, remediation) = match probe.role {
                    ProbeRole::Ollama => (
                        "Ollama",
                        "/api/tags",
                        HygieneSeverity::High,
                        "Set OLLAMA_HOST=127.0.0.1:11434 or place it behind an authenticated reverse proxy.",
                    ),
                    ProbeRole::OpenWebUi => (
                        "Open WebUI",
                        "/api/v1/auths",
                        HygieneSeverity::High,
                        "Bind Open WebUI to 127.0.0.1 or require authentication before LAN exposure.",
                    ),
                    ProbeRole::ComfyUi => (
                        "ComfyUI",
                        "/system_stats",
                        HygieneSeverity::High,
                        "Start ComfyUI with --listen 127.0.0.1 unless LAN access is protected.",
                    ),
                    ProbeRole::LmStudio => (
                        "LM Studio",
                        "/v1/models",
                        HygieneSeverity::Medium,
                        "Restrict the LM Studio local server to loopback (127.0.0.1).",
                    ),
                    ProbeRole::HomeAssistant => (
                        "Home Assistant",
                        "/api/",
                        HygieneSeverity::High,
                        "Require Home Assistant authentication and avoid exposing unauthenticated API endpoints.",
                    ),
                    ProbeRole::DockerApi => (
                        "Docker API",
                        "/_ping",
                        HygieneSeverity::High,
                        "Disable unauthenticated TCP port 2375 immediately; use the local Unix socket or mutual TLS.",
                    ),
                    _ => unreachable!(),
                };
                if probe_http_unauth_ok(addr, ip, path, connect_timeout, read_timeout) {
                    findings.push(HygieneFinding {
                        target_ip: ip,
                        kind: HygieneFindingKind::ExposedLocalAiOrHomelab,
                        severity,
                        port: Some(probe.port),
                        detail: format!(
                            "{label} exposes unauthenticated {service_name} ({path}) on port {}.",
                            probe.port
                        ),
                        remediation: remediation.to_owned(),
                    });
                }
            }
        }
    }

    Ok(findings)
}

/// Pure classifier flagging unexpected DHCP servers or DNS resolvers on the LAN.
pub fn detect_rogue_network_services(
    expected_dns: &[IpAddr],
    observed_dns: &[IpAddr],
    expected_dhcp: &[IpAddr],
    observed_dhcp: &[IpAddr],
) -> Vec<HygieneFinding> {
    let mut findings = Vec::new();
    for ip in observed_dhcp {
        if !expected_dhcp.contains(ip) {
            findings.push(HygieneFinding {
                target_ip: *ip,
                kind: HygieneFindingKind::RogueDhcpServer,
                severity: HygieneSeverity::High,
                port: Some(67),
                detail: format!(
                    "Unexpected DHCP server observed at {ip} (not in expected router list)."
                ),
                remediation:
                    "Identify this device and confirm it is not handing out unauthorized gateway or DNS leases."
                        .to_owned(),
            });
        }
    }
    for ip in observed_dns {
        if !expected_dns.contains(ip) {
            findings.push(HygieneFinding {
                target_ip: *ip,
                kind: HygieneFindingKind::RogueDnsServer,
                severity: HygieneSeverity::Medium,
                port: Some(53),
                detail: format!(
                    "Unexpected DNS resolver {ip} is active on the network (expected Kaaval/approved list)."
                ),
                remediation:
                    "Check router DHCP DNS options and ensure clients are not bypassing Kaaval."
                        .to_owned(),
            });
        }
    }
    findings
}

fn probe_telnet(
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout).ok()?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let mut buf = [0u8; MAX_BANNER_BYTES];
    let n = stream.read(&mut buf).unwrap_or(0);
    let clean: String = buf[..n]
        .iter()
        .copied()
        .filter(|b| b.is_ascii_graphic() || *b == b' ')
        .map(char::from)
        .collect();
    Some(clean)
}

fn probe_http_admin(
    addr: SocketAddr,
    ip: IpAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout).ok()?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let req = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return None;
    }
    let mut buf = vec![0u8; MAX_HTTP_HEAD_BYTES];
    let n = read_bounded(&mut stream, &mut buf, read_timeout);
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let status = parse_http_status(&text)?;
    if matches!(status, 301 | 302 | 307 | 308) {
        let redirects_to_https = text.lines().any(|line| {
            let lower = line.trim().to_ascii_lowercase();
            lower
                .strip_prefix("location:")
                .is_some_and(|loc| loc.trim().starts_with("https://"))
        });
        if redirects_to_https {
            return None;
        }
    }
    matches!(status, 200 | 401).then_some(status)
}

fn probe_upnp_igd(
    addr: SocketAddr,
    ip: IpAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let req = format!("GET /rootDesc.xml HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = vec![0u8; MAX_UPNP_DESC_BYTES];
    let n = read_bounded(&mut stream, &mut buf, read_timeout);
    if n == 0 {
        return false;
    }
    let body = String::from_utf8_lossy(&buf[..n]);
    body.contains("urn:schemas-upnp-org:device:InternetGatewayDevice")
        || body.contains("WANIPConnection")
}

fn probe_rtsp(addr: SocketAddr, connect_timeout: Duration, read_timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let req = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    if stream.write_all(req).is_err() {
        return false;
    }
    let mut buf = [0u8; MAX_BANNER_BYTES];
    let n = read_bounded(&mut stream, &mut buf, read_timeout);
    if n == 0 {
        return false;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    text.starts_with("RTSP/1.0 200")
}

fn probe_onvif(
    addr: SocketAddr,
    ip: IpAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let req =
        format!("GET /onvif/device_service HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = vec![0u8; MAX_HTTP_HEAD_BYTES];
    let n = read_bounded(&mut stream, &mut buf, read_timeout);
    if n == 0 {
        return false;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let lower = text.to_ascii_lowercase();
    matches!(parse_http_status(&text), Some(200))
        && (lower.contains("onvif") || lower.contains("soap") || lower.contains("xml"))
}

fn probe_mqtt_unauth(addr: SocketAddr, connect_timeout: Duration, read_timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    // Minimal MQTT 3.1.1 CONNECT packet (CleanSession=1, KeepAlive=60s, ClientId="kavl", no creds).
    let connect_pkt: [u8; 18] = [
        0x10, 0x10, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x04, b'k',
        b'a', b'v', b'l',
    ];
    if stream.write_all(&connect_pkt).is_err() {
        return false;
    }
    let mut resp = [0u8; 4];
    let n = stream.read(&mut resp).unwrap_or(0);
    // CONNACK packet with Return Code 0x00 means anonymous connection accepted.
    n >= 4 && resp[0] == 0x20 && resp[1] == 0x02 && resp[3] == 0x00
}

fn probe_http_unauth_ok(
    addr: SocketAddr,
    ip: IpAddr,
    path: &str,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));
    let req = format!("GET {path} HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    // Read status line only; never inspect private prompts or payloads (NK-1068).
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return false;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    matches!(parse_http_status(&head), Some(200))
}

/// Read until `buf` is full, the peer closes or `limit` passes in total, so a device that sends
/// one byte at a time cannot hold up the scan.
fn read_bounded(stream: &mut TcpStream, buf: &mut [u8], limit: Duration) -> usize {
    let deadline = Instant::now() + limit;
    let mut total = 0usize;
    while total < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    total
}

fn parse_http_status(response: &str) -> Option<u16> {
    let first = response.lines().next()?;
    let mut parts = first.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_one_shot_responder(payload: &'static [u8], read_request: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                if read_request {
                    let mut req = [0u8; 512];
                    let _ = sock.read(&mut req);
                }
                let _ = sock.write_all(payload);
                let _ = sock.flush();
            }
        });
        port
    }

    #[test]
    fn refuses_scan_without_explicit_opt_in() {
        let cfg = LanHygieneConfig::default();
        let target = HygieneTarget::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), "router", true);
        assert_eq!(
            scan_lan_hygiene(&cfg, &[target]),
            Err(HygieneError::OptInRequired)
        );
    }

    #[test]
    fn refuses_public_internet_addresses() {
        let cfg = LanHygieneConfig {
            opt_in: true,
            allow_loopback: true,
            ..LanHygieneConfig::default()
        };
        let public_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let target = HygieneTarget::new(public_ip, "external", false);
        assert_eq!(
            scan_lan_hygiene(&cfg, &[target]),
            Err(HygieneError::PublicAddressDisallowed(public_ip))
        );
        assert!(!is_allowed_scan_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            false
        ));
        assert!(is_allowed_scan_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true
        ));
        assert!(is_allowed_scan_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
            false
        ));
        assert!(is_allowed_scan_ip(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            false
        ));
    }

    #[test]
    fn detects_plaintext_router_http_admin_telnet_and_upnp_igd_on_loopback() {
        let http_plain_port =
            spawn_one_shot_responder(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n", true);
        let http_redirect_port = spawn_one_shot_responder(
            b"HTTP/1.0 301 Moved Permanently\r\nLocation: https://router.local/\r\n\r\n",
            true,
        );
        let telnet_port = spawn_one_shot_responder(b"Welcome to MockRouter\r\nlogin: ", false);
        let upnp_port = spawn_one_shot_responder(
            b"HTTP/1.0 200 OK\r\nContent-Type: text/xml\r\n\r\n<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>",
            true,
        );
        let smb_port = spawn_one_shot_responder(b"", false);

        let cfg = LanHygieneConfig {
            opt_in: true,
            allow_loopback: true,
            connect_timeout: Duration::from_millis(500),
            read_timeout: Duration::from_millis(500),
            ..LanHygieneConfig::default()
        };
        let probes = [
            PortProbe {
                port: http_plain_port,
                role: ProbeRole::HttpAdmin,
            },
            PortProbe {
                port: http_redirect_port,
                role: ProbeRole::HttpAdmin,
            },
            PortProbe {
                port: telnet_port,
                role: ProbeRole::Telnet,
            },
            PortProbe {
                port: upnp_port,
                role: ProbeRole::UpnpIgd,
            },
            PortProbe {
                port: smb_port,
                role: ProbeRole::Smb,
            },
        ];

        let findings = probe_target_with_roles(
            &cfg,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "mock-router",
            true,
            &probes,
        )
        .expect("probe loopback");

        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::ExposedRouterHttpAdmin
                && f.port == Some(http_plain_port)
                && f.severity == HygieneSeverity::High
        }));
        assert!(!findings.iter().any(|f| f.port == Some(http_redirect_port)));
        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedTelnet && f.port == Some(telnet_port)));
        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedUpnpIgd && f.port == Some(upnp_port)));
        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedSmb && f.port == Some(smb_port)));
    }

    #[test]
    fn detects_rogue_dhcp_and_dns_servers() {
        let router = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let kaaval = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let rogue_dhcp = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200));
        let rogue_dns = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 201));

        let findings = detect_rogue_network_services(
            &[kaaval],
            &[kaaval, rogue_dns],
            &[router],
            &[router, rogue_dhcp],
        );
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::RogueDhcpServer
                && f.target_ip == rogue_dhcp
                && f.severity == HygieneSeverity::High
        }));
        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::RogueDnsServer
                && f.target_ip == rogue_dns
                && f.severity == HygieneSeverity::Medium
        }));
    }

    #[test]
    fn detects_rtsp_onvif_and_unauth_mqtt_and_ignores_auth_required_mqtt() {
        let rtsp_open = spawn_one_shot_responder(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", true);
        let rtsp_auth =
            spawn_one_shot_responder(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n", true);
        let onvif_open = spawn_one_shot_responder(
            b"HTTP/1.0 200 OK\r\nContent-Type: application/soap+xml\r\n\r\n<Envelope>onvif</Envelope>",
            true,
        );
        let mqtt_open = spawn_one_shot_responder(&[0x20, 0x02, 0x00, 0x00], true);
        let mqtt_auth = spawn_one_shot_responder(&[0x20, 0x02, 0x00, 0x05], true);

        let cfg = LanHygieneConfig {
            opt_in: true,
            allow_loopback: true,
            connect_timeout: Duration::from_millis(500),
            read_timeout: Duration::from_millis(500),
            ..LanHygieneConfig::default()
        };
        let probes = [
            PortProbe {
                port: rtsp_open,
                role: ProbeRole::Rtsp,
            },
            PortProbe {
                port: rtsp_auth,
                role: ProbeRole::Rtsp,
            },
            PortProbe {
                port: onvif_open,
                role: ProbeRole::Onvif,
            },
            PortProbe {
                port: mqtt_open,
                role: ProbeRole::Mqtt,
            },
            PortProbe {
                port: mqtt_auth,
                role: ProbeRole::Mqtt,
            },
        ];

        let findings = probe_target_with_roles(
            &cfg,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "mock-cam",
            false,
            &probes,
        )
        .expect("probe camera/iot");

        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedRtsp && f.port == Some(rtsp_open)));
        assert!(!findings.iter().any(|f| f.port == Some(rtsp_auth)));
        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedOnvif && f.port == Some(onvif_open)));
        assert!(findings
            .iter()
            .any(|f| f.kind == HygieneFindingKind::ExposedMqtt && f.port == Some(mqtt_open)));
        assert!(!findings.iter().any(|f| f.port == Some(mqtt_auth)));
    }

    #[test]
    fn summarizes_smart_tv_and_iot_telemetry_domains() {
        let domains = vec![
            "scribe.logs.roku.com".to_owned(),
            "sub.samsungacr.com".to_owned(),
            "scribe.logs.roku.com.".to_owned(),
            "example.com".to_owned(),
        ];
        let summary = summarize_iot_telemetry(&domains);
        assert_eq!(summary.telemetry_hits, 3);
        assert_eq!(
            summary.matched_domains[0],
            ("scribe.logs.roku.com".to_owned(), 2)
        );
        assert_eq!(
            summary.matched_domains[1],
            ("sub.samsungacr.com".to_owned(), 1)
        );
    }

    #[test]
    fn detects_unauthenticated_local_ai_and_homelab_services_and_ignores_401() {
        let ollama_open = spawn_one_shot_responder(b"HTTP/1.0 200 OK\r\n\r\n", true);
        let docker_open = spawn_one_shot_responder(b"HTTP/1.0 200 OK\r\n\r\nOK", true);
        let ha_auth = spawn_one_shot_responder(b"HTTP/1.0 401 Unauthorized\r\n\r\n", true);
        let comfy_open = spawn_one_shot_responder(b"HTTP/1.0 200 OK\r\n\r\n", true);

        let cfg = LanHygieneConfig {
            opt_in: true,
            allow_loopback: true,
            connect_timeout: Duration::from_millis(500),
            read_timeout: Duration::from_millis(500),
            ..LanHygieneConfig::default()
        };
        let probes = [
            PortProbe {
                port: ollama_open,
                role: ProbeRole::Ollama,
            },
            PortProbe {
                port: docker_open,
                role: ProbeRole::DockerApi,
            },
            PortProbe {
                port: ha_auth,
                role: ProbeRole::HomeAssistant,
            },
            PortProbe {
                port: comfy_open,
                role: ProbeRole::ComfyUi,
            },
        ];

        let findings = probe_target_with_roles(
            &cfg,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "homelab-host",
            false,
            &probes,
        )
        .expect("probe homelab");

        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::ExposedLocalAiOrHomelab
                && f.port == Some(ollama_open)
                && f.detail.contains("Ollama")
        }));
        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::ExposedLocalAiOrHomelab
                && f.port == Some(docker_open)
                && f.detail.contains("Docker API")
        }));
        assert!(findings.iter().any(|f| {
            f.kind == HygieneFindingKind::ExposedLocalAiOrHomelab
                && f.port == Some(comfy_open)
                && f.detail.contains("ComfyUI")
        }));
        assert!(!findings.iter().any(|f| f.port == Some(ha_auth)));
    }

    #[test]
    fn default_ports_cover_every_probe() {
        let target = HygieneTarget::new("192.168.1.5".parse().unwrap(), "Server", false);
        for port in [1234, 2375, 3000, 8123, 8188, 11434] {
            assert!(target.ports.contains(&port), "{port}");
        }
        assert!(target
            .ports
            .iter()
            .all(|p| ProbeRole::for_port(*p).is_some()));
    }

    #[test]
    fn a_device_that_drips_bytes_cannot_stall_a_probe() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let drip = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            while peer.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let started = Instant::now();
        let n = read_bounded(&mut stream, &mut [0u8; 1024], Duration::from_millis(200));
        assert!(n > 0 && n < 1024);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(stream);
        drip.join().unwrap();
    }
}
