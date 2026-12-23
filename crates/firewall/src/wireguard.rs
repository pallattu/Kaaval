//! Self-hosted WireGuard split-DNS client profile generation (`NK-1051`).
//!
//! Generates minimal client configs routing only DNS traffic to the user's home
//! Kaaval resolver (`AllowedIPs = <kaaval_dns_ip>/32` or `/128`). Never uses a
//! third-party cloud relay and never stores or logs private keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Placeholder emitted when the caller omits a private key.
pub const CLIENT_PRIVATE_KEY_PLACEHOLDER: &str = "<CLIENT_PRIVATE_KEY>";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireGuardSplitDnsConfig {
    pub client_name: String,
    /// Optional client private key; defaults to `<CLIENT_PRIVATE_KEY>` when `None`.
    pub client_private_key: Option<String>,
    /// Client tunnel address with prefix length (for example `10.66.0.2/32`).
    pub client_tunnel_cidr: String,
    /// Private/tunnel IP address of the home Kaaval DNS resolver.
    pub kaaval_dns_ip: IpAddr,
    /// Server WireGuard public key (standard base64, 44 characters).
    pub server_public_key: String,
    /// Public hostname or IP address of the user's home WireGuard endpoint.
    pub server_endpoint_host: String,
    /// UDP port for the home WireGuard endpoint (typically `51820`).
    pub server_endpoint_port: u16,
    /// Optional keepalive interval in seconds for NAT traversal.
    pub persistent_keepalive_secs: Option<u16>,
}

/// Validate a standard base64-encoded 32-byte WireGuard key (44 characters ending in `=`).
pub fn validate_wg_key(raw: &str) -> bool {
    if raw.len() != 44 || !raw.ends_with('=') {
        return false;
    }
    raw.bytes()
        .take(43)
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

impl WireGuardSplitDnsConfig {
    /// Render a split-DNS-only WireGuard client profile.
    pub fn render_client_profile(&self) -> Result<String, String> {
        validate_label(&self.client_name, "client_name")?;
        validate_tunnel_cidr(&self.client_tunnel_cidr)?;
        if !is_private_or_tunnel_ip(self.kaaval_dns_ip) {
            return Err(format!(
                "kaaval_dns_ip {} must be a private, CGNAT, or ULA tunnel address",
                self.kaaval_dns_ip
            ));
        }
        if !validate_wg_key(&self.server_public_key) {
            return Err("server_public_key must be a valid 44-character base64 key".to_owned());
        }
        let priv_key = match &self.client_private_key {
            Some(k) => {
                if !validate_wg_key(k) {
                    return Err(
                        "client_private_key must be a valid 44-character base64 key".to_owned()
                    );
                }
                k.as_str()
            }
            None => CLIENT_PRIVATE_KEY_PLACEHOLDER,
        };
        validate_endpoint_host(&self.server_endpoint_host)?;
        if self.server_endpoint_port == 0 {
            return Err("server_endpoint_port must be non-zero".to_owned());
        }

        let allowed_prefix = match self.kaaval_dns_ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let endpoint = if self.server_endpoint_host.contains(':') {
            format!(
                "[{}]:{}",
                self.server_endpoint_host, self.server_endpoint_port
            )
        } else {
            format!(
                "{}:{}",
                self.server_endpoint_host, self.server_endpoint_port
            )
        };

        let mut out = String::new();
        out.push_str(&format!(
            "# Kaaval split-DNS WireGuard profile for {}\n",
            self.client_name
        ));
        out.push_str("[Interface]\n");
        out.push_str(&format!("PrivateKey = {priv_key}\n"));
        out.push_str(&format!("Address = {}\n", self.client_tunnel_cidr));
        out.push_str(&format!("DNS = {}\n", self.kaaval_dns_ip));
        out.push('\n');
        out.push_str("[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", self.server_public_key));
        out.push_str(&format!(
            "AllowedIPs = {}/{allowed_prefix}\n",
            self.kaaval_dns_ip
        ));
        out.push_str(&format!("Endpoint = {endpoint}\n"));
        if let Some(secs) = self.persistent_keepalive_secs {
            out.push_str(&format!("PersistentKeepalive = {secs}\n"));
        }
        Ok(out)
    }
}

/// Render a matching `[Peer]` stanza for the home WireGuard server configuration.
pub fn render_server_peer_stanza(
    client_public_key: &str,
    client_tunnel_cidr: &str,
) -> Result<String, String> {
    if !validate_wg_key(client_public_key) {
        return Err("client_public_key must be a valid 44-character base64 key".to_owned());
    }
    validate_tunnel_cidr(client_tunnel_cidr)?;
    Ok(format!(
        "[Peer]\nPublicKey = {client_public_key}\nAllowedIPs = {client_tunnel_cidr}\n"
    ))
}

fn is_private_or_tunnel_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || is_cgnat_ipv4(v4),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 100 && (64..=127).contains(&oct[1])
}

fn validate_label(raw: &str, field: &str) -> Result<(), String> {
    if raw.trim().is_empty() || raw.len() > 64 {
        return Err(format!("{field} must be 1 to 64 characters"));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c == '\r' || c == '\n')
    {
        return Err(format!("{field} contains disallowed control characters"));
    }
    Ok(())
}

fn validate_endpoint_host(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("server_endpoint_host must be 1 to 253 characters".to_owned());
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err("server_endpoint_host contains disallowed characters".to_owned());
    }
    Ok(())
}

fn validate_tunnel_cidr(cidr: &str) -> Result<(), String> {
    let (addr_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| "tunnel CIDR must include /prefix".to_owned())?;
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|_| "tunnel CIDR contains invalid IP address".to_owned())?;
    if !is_private_or_tunnel_ip(addr) {
        return Err("tunnel CIDR must use a private, CGNAT, or ULA address".to_owned());
    }
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| "tunnel CIDR contains invalid prefix length".to_owned())?;
    match addr {
        IpAddr::V4(_) if prefix <= 32 => Ok(()),
        IpAddr::V6(v6) if prefix <= 128 && !Ipv6Addr::is_loopback(&v6) => Ok(()),
        _ => Err("tunnel CIDR prefix length is out of range".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SAMPLE_CLIENT_KEY: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    #[test]
    fn renders_split_dns_ipv4_and_ipv6_profiles_with_placeholder() {
        let v4 = WireGuardSplitDnsConfig {
            client_name: "family-phone".to_owned(),
            client_private_key: None,
            client_tunnel_cidr: "10.66.0.2/32".to_owned(),
            kaaval_dns_ip: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
            server_public_key: SAMPLE_KEY.to_owned(),
            server_endpoint_host: "home.example.net".to_owned(),
            server_endpoint_port: 51820,
            persistent_keepalive_secs: Some(25),
        };
        let rendered = v4.render_client_profile().expect("render v4 profile");
        assert!(rendered.contains("PrivateKey = <CLIENT_PRIVATE_KEY>"));
        assert!(rendered.contains("DNS = 10.66.0.1"));
        assert!(rendered.contains("AllowedIPs = 10.66.0.1/32"));
        assert!(rendered.contains("Endpoint = home.example.net:51820"));
        assert!(rendered.contains("PersistentKeepalive = 25"));

        let v6 = WireGuardSplitDnsConfig {
            client_tunnel_cidr: "fd00:66::2/128".to_owned(),
            kaaval_dns_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x66, 0, 0, 0, 0, 0, 1)),
            server_endpoint_host: "2001:db8::1".to_owned(),
            ..v4
        };
        let rendered_v6 = v6.render_client_profile().expect("render v6 profile");
        assert!(rendered_v6.contains("AllowedIPs = fd00:66::1/128"));
        assert!(rendered_v6.contains("Endpoint = [2001:db8::1]:51820"));

        let peer = render_server_peer_stanza(SAMPLE_CLIENT_KEY, "10.66.0.2/32")
            .expect("render peer stanza");
        assert!(peer.contains(&format!("PublicKey = {SAMPLE_CLIENT_KEY}")));
        assert!(peer.contains("AllowedIPs = 10.66.0.2/32"));
    }

    #[test]
    fn rejects_invalid_keys_newline_injection_zero_port_and_public_dns_ip() {
        let base = WireGuardSplitDnsConfig {
            client_name: "laptop".to_owned(),
            client_private_key: None,
            client_tunnel_cidr: "10.66.0.3/32".to_owned(),
            kaaval_dns_ip: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
            server_public_key: SAMPLE_KEY.to_owned(),
            server_endpoint_host: "home.example.net".to_owned(),
            server_endpoint_port: 51820,
            persistent_keepalive_secs: Some(25),
        };

        let mut bad_key = base.clone();
        bad_key.server_public_key = "not-a-valid-key".to_owned();
        assert!(bad_key.render_client_profile().is_err());

        let mut bad_host = base.clone();
        bad_host.server_endpoint_host = "home.example.net\nAllowedIPs = 0.0.0.0/0".to_owned();
        assert!(bad_host.render_client_profile().is_err());

        let mut bad_port = base.clone();
        bad_port.server_endpoint_port = 0;
        assert!(bad_port.render_client_profile().is_err());

        let mut public_dns = base;
        public_dns.kaaval_dns_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53));
        assert!(public_dns.render_client_profile().is_err());
    }
}
