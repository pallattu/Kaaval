//! Minimal zero-new-dependency CA-pinned HTTPS GET client for opt-in threat feeds (NK-805).
//!
//! Strictly refuses plaintext `http://` URLs, verifies TLS hostname and pinned CA PEM,
//! reads optional Bearer credentials strictly from environment variables (never stored
//! in SQLite, logs, or backups), and caps downloads at 8 MiB.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Locate the platform's standard TLS root CA bundle without extra dependencies.
pub fn default_system_ca_bundle() -> Option<&'static Path> {
    const CANDIDATES: &[&str] = &[
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ];
    CANDIDATES.iter().map(Path::new).find(|p| p.is_file())
}

/// Parsed components of an `https://` feed URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Strictly parse an `https://` URL, refusing plaintext `http://` and embedded credentials.
pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("Only https:// URLs are permitted (no plaintext http:// fallback).".to_owned());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(
            "Embedded URL credentials are not allowed; use a Bearer token env var.".to_owned(),
        );
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let Some(end) = h.find(']') else {
            return Err("Invalid IPv6 host in URL.".to_owned());
        };
        let ipv6 = &h[..end];
        let after = &h[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "Invalid port in URL.".to_owned())?
        } else if after.is_empty() {
            443
        } else {
            return Err("Invalid authority in URL.".to_owned());
        };
        (ipv6.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "Invalid port in URL.".to_owned())?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 443)
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err("Invalid host in HTTPS URL.".to_owned());
    }
    let path = if path_part.is_empty() || !path_part.starts_with('/') {
        "/".to_owned()
    } else {
        path_part.to_owned()
    };
    Ok(ParsedHttpsUrl { host, port, path })
}

/// Download a threat feed over verified TLS using a pinned CA certificate PEM file.
pub async fn fetch_https_feed_with_ca(
    url: &str,
    ca_cert_path: &Path,
    bearer_token_env: Option<&str>,
) -> Result<Vec<u8>, String> {
    let parsed = parse_https_url(url)?;
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_cert_path)
        .map_err(|e| format!("Failed reading CA bundle {}: {e}", ca_cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid PEM certificate in {}: {e}", ca_cert_path.display()))?;
    if certs.is_empty() {
        return Err("CA bundle contains no certificates.".to_owned());
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("Invalid CA certificate: {e}"))?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| format!("Invalid TLS server name '{}'.", parsed.host))?;

    let host_header = if parsed.port == 443 {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Kaaval/0.1\r\nConnection: close\r\n",
        parsed.path
    );
    if let Some(env_name) = bearer_token_env.filter(|s| !s.trim().is_empty()) {
        let token = std::env::var(env_name.trim())
            .map_err(|_| format!("Bearer token environment variable '{env_name}' is not set."))?;
        if token.contains('\r') || token.contains('\n') {
            return Err("Invalid Bearer token characters.".to_owned());
        }
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");

    let target = format!("{}:{}", parsed.host, parsed.port);
    let body = timeout(FETCH_TIMEOUT, async move {
        let tcp = TcpStream::connect(&target)
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Request write failed: {e}"))?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = tls
                .read(&mut buf)
                .await
                .map_err(|e| format!("Response read failed: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_FEED_BYTES + 16_384 {
                return Err("Feed response exceeds 8 MiB safety limit.".to_owned());
            }
            raw.extend_from_slice(&buf[..n]);
        }
        extract_http_ok_body(&raw)
    })
    .await
    .map_err(|_| "HTTPS feed request timed out.".to_owned())??;

    Ok(body)
}

/// Public entry point for deterministic fuzz/corpus testing of HTTP response and chunked decoding.
pub fn decode_http_response_for_fuzz(raw: &[u8]) -> Result<Vec<u8>, String> {
    extract_http_ok_body(raw)
}

fn extract_http_ok_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response (missing header terminator).".to_owned())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "Malformed HTTP response headers.".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
        return Err(format!("Unexpected HTTP status: {status_line}"));
    }
    let body_raw = &raw[split + 4..];
    let is_chunked = head.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    if body.len() > MAX_FEED_BYTES {
        return Err("Feed body exceeds 8 MiB safety limit.".to_owned());
    }
    Ok(body)
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP response.".to_owned());
        };
        let size_line = std::str::from_utf8(&input[..pos])
            .map_err(|_| "Malformed chunk size header.".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .map_err(|_| "Invalid chunk size hex.".to_owned())?;
        input = &input[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if size > MAX_FEED_BYTES
            || out.len().saturating_add(size) > MAX_FEED_BYTES
            || input.len() < size.saturating_add(2)
        {
            return Err("Truncated or oversized chunked HTTP body.".to_owned());
        }
        if &input[size..size + 2] != b"\r\n" {
            return Err("Malformed chunk terminator.".to_owned());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_urls_and_refuses_plaintext_or_embedded_creds() {
        let p = parse_https_url("https://feeds.example:8443/lists/malware.txt").unwrap();
        assert_eq!(p.host, "feeds.example");
        assert_eq!(p.port, 8443);
        assert_eq!(p.path, "/lists/malware.txt");

        assert!(parse_https_url("http://feeds.example/malware.txt").is_err());
        assert!(parse_https_url("https://user:pass@feeds.example/malware.txt").is_err());
        assert!(parse_https_url("file:///tmp/list.txt").is_err());
    }

    #[test]
    fn extract_http_ok_body_accepts_200_and_rejects_errors() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nbad.example\n";
        assert_eq!(extract_http_ok_body(ok).unwrap(), b"bad.example\n");
        let err = b"HTTP/1.1 403 Forbidden\r\n\r\nnope";
        assert!(extract_http_ok_body(err).is_err());

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nKVSIG1\r\n1\r\n\n\r\n0\r\n\r\n";
        assert_eq!(extract_http_ok_body(chunked).unwrap(), b"KVSIG1\n");
    }
}
