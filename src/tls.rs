//! TLS 1.3 set-up for both sides. The server makes its own certificate; the app
//! trusts exactly that certificate (by its SHA-256 fingerprint from the pairing
//! code) and nothing else.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::sync::Arc;

pub fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A new self-signed certificate and key (DER).
pub fn generate_cert(names: Vec<String>) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ck = rcgen::generate_simple_self_signed(names).map_err(|e| e.to_string())?;
    Ok((ck.cert.der().to_vec(), ck.signing_key.serialize_der()))
}

pub fn fingerprint(der: &[u8]) -> String {
    crate::proto::sha256_hex(der)
}

pub fn server_config(cert: &[u8], key: &[u8], alpn: &[&[u8]]) -> Result<rustls::ServerConfig, String> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(cfg)
}

/// Short, readable form of a fingerprint (to compare by eye if wanted).
pub fn short_fingerprint(fp: &str) -> String {
    fp.chars().take(16).collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-").to_uppercase()
}

/// Trust exactly the certificate with fingerprint `fp`. With an empty `fp`
/// (the very first contact), any certificate is accepted and its fingerprint is
/// written to `seen`, so it can be remembered and required from then on.
pub fn client_config(fp: &str, alpn: &[&[u8]]) -> Result<rustls::ClientConfig, String> {
    client_config_seen(fp, alpn, None)
}

pub fn client_config_seen(fp: &str, alpn: &[&[u8]], seen: Option<Arc<std::sync::Mutex<Option<String>>>>) -> Result<rustls::ClientConfig, String> {
    let verifier = Arc::new(Pinned { fp: fp.to_lowercase(), provider: provider(), seen });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(cfg)
}

#[derive(Debug)]
struct Pinned {
    fp: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
    seen: Option<Arc<std::sync::Mutex<Option<String>>>>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity.as_ref());
        if let Some(seen) = &self.seen {
            if let Ok(mut s) = seen.lock() {
                *s = Some(got.clone());
            }
        }
        if self.fp.is_empty() || got == self.fp {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("this isn't the server you signed in to before (its certificate changed)".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
