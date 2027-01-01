//! Optional TLS listener for secured LAN administration from phones and tablets.

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Load a PEM certificate chain and private key into a rustls [`ServerConfig`].
pub fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| {
            format!(
                "failed to read TLS certificate '{}': {e}",
                cert_path.display()
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate '{}': {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "TLS certificate file '{}' contains no certificates",
            cert_path.display()
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        format!(
            "failed to read TLS private key '{}': {e}",
            key_path.display()
        )
    })?;

    // Use ring rather than aws-lc-rs to avoid requiring CMake/NASM toolchains for portable builds.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocols: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate and key do not match: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Compute the lowercase hex SHA-256 fingerprint of the leaf TLS certificate (DER bytes).
/// Used for QR-code certificate pinning with mobile companion apps (`NK-1029`).
pub fn cert_sha256_fingerprint(cert_path: &Path) -> Result<String, String> {
    let mut iter = CertificateDer::pem_file_iter(cert_path).map_err(|e| {
        format!(
            "failed to read TLS certificate '{}': {e}",
            cert_path.display()
        )
    })?;
    let Some(first) = iter.next() else {
        return Err(format!(
            "TLS certificate file '{}' contains no certificates",
            cert_path.display()
        ));
    };
    let cert =
        first.map_err(|e| format!("invalid PEM certificate '{}': {e}", cert_path.display()))?;
    Ok(kaaval_signatures::sha256_hex(cert.as_ref()))
}

/// Serve the dashboard router over HTTPS (TLS 1.2/1.3) on an already-bound listener.
pub async fn serve_tls_listener(
    listener: TcpListener,
    router: Router,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), String> {
    let tls_config = load_tls_config(cert_path, key_path)?;
    let acceptor = TlsAcceptor::from(tls_config);

    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(
            router
                .clone()
                .layer(axum::Extension(axum::extract::ConnectInfo(peer))),
        );
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            let io = TokioIo::new(tls_stream);
            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_tls_config_rejects_missing_files() {
        let missing_cert = Path::new("/nonexistent/kaaval-test-cert.pem");
        let missing_key = Path::new("/nonexistent/kaaval-test-key.pem");
        let err = load_tls_config(missing_cert, missing_key).unwrap_err();
        assert!(err.contains("failed to read TLS certificate"), "{err}");
    }

    #[test]
    fn cert_sha256_fingerprint_hashes_leaf_der_bytes() {
        let dir = std::env::temp_dir().join(format!("kaaval-tls-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        // Synthetic DER payload ("hello") base64-encoded as a PEM CERTIFICATE block.
        std::fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let fp = cert_sha256_fingerprint(&cert_path).unwrap();
        assert_eq!(fp, kaaval_signatures::sha256_hex(b"hello"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
