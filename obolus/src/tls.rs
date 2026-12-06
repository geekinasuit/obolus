//! Outbound TLS: the gateway as a client of an `https://` facilitator (#35) or backend (#144).
//!
//! The posture, written down because #35 asked for it to be chosen rather than inherited:
//!
//! * **Trust anchors are compiled in.** The roots are Mozilla's set as shipped in `webpki-roots`,
//!   fixed at build time. The host's trust store is not read, so a host with no CA bundle (a slim
//!   container) behaves the same as any other, and a CA added to the host is not trusted here. The
//!   cost is that the set only changes when the binary is rebuilt.
//! * **Verification cannot be turned off.** There is no setting that skips the certificate or
//!   hostname check, and no setting that adds a CA. Either can be added when a deployment needs it;
//!   neither is built ahead of that.
//! * **The crypto is ring**, chosen explicitly rather than through rustls's process-wide default.
//!   `jsonwebtoken` already builds ring, and the default provider (aws-lc-rs) is a C build.
//! * **TLS 1.2 and 1.3**, rustls's safe defaults; nothing older is offered.
//! * **No revocation checking.** No CRL is supplied and rustls does no OCSP, so a revoked but
//!   otherwise valid certificate is accepted until it expires.
//!
//! This is outbound only. The gateway still serves plain HTTP and holds no private key; inbound TLS
//! is terminated in front of it (see `docs/exposure.md`).

use std::sync::Arc;

use hyper_util::client::legacy::connect::HttpConnector;
use rustls::{ClientConfig, RootCertStore};

use crate::arming::legible;

/// The connector the facilitator and upstream clients are built on. It speaks `https://` with the
/// posture above and plain `http://` as before, chosen per request by the URL's scheme.
pub(crate) type HttpsConnector = hyper_rustls::HttpsConnector<HttpConnector>;

/// A connector that trusts the compiled-in roots. What every shipped client uses.
pub(crate) fn connector() -> HttpsConnector {
    connector_trusting(built_in_roots())
}

/// A connector that trusts exactly `roots`. Shipped code passes [`built_in_roots`]; tests pass a CA
/// they minted, so the trusted, untrusted and wrong-name cases run against a real handshake.
pub(crate) fn connector_trusting(roots: RootCertStore) -> HttpsConnector {
    hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(config_trusting(roots))
        .https_or_http()
        .enable_http1()
        .build()
}

fn built_in_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

fn config_trusting(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// A client error and its causes, outermost first, the causes quoted through [`legible`].
///
/// The client's own message is only `client error (Connect)`. The reason an operator can act on —
/// an unknown certificate issuer, a name the certificate does not cover, a refused connection — is
/// in the causes, so without them every TLS failure reads the same. The causes come from the TLS
/// and socket layers, and a certificate's names are the remote's to choose, so they are quoted
/// rather than printed raw, and each is cut at [`MAX_CAUSE_LEN`] characters: a certificate for
/// another name lists every name it presents. None of them carries the request URL.
pub(crate) fn with_causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let whole = next.to_string();
        let mut shown: String = whole.chars().take(MAX_CAUSE_LEN).collect();
        if shown.len() < whole.len() {
            shown.push_str("[cut]");
        }
        text.push_str(": ");
        text.push_str(&legible(&shown));
        cause = next.source();
    }
    text
}

/// The longest single cause [`with_causes`] logs, in characters. Long enough for any rustls or
/// socket message about a certificate with a handful of names.
const MAX_CAUSE_LEN: usize = 300;

/// A certificate authority and a TLS server for tests that need a real handshake.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use axum::Router;
    use tokio::net::TcpListener;

    use super::HttpsConnector;

    /// A certificate authority minted for one test, and nothing else trusts it.
    pub(crate) struct TestCa {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        der: rustls::pki_types::CertificateDer<'static>,
    }

    impl TestCa {
        pub(crate) fn new() -> Self {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.distinguished_name.push(rcgen::DnType::CommonName, "obolus test CA");
            let key = rcgen::KeyPair::generate().unwrap();
            let der = params.self_signed(&key).unwrap().der().clone();
            Self { params, key, der }
        }

        /// A connector that trusts this CA and nothing else.
        pub(crate) fn connector(&self) -> HttpsConnector {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.der.clone()).unwrap();
            super::connector_trusting(roots)
        }

        /// A server certificate this CA signs, covering `names` (DNS names or IP literals).
        fn server_config(&self, names: &[&str]) -> rustls::ServerConfig {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let key = rcgen::KeyPair::generate().unwrap();
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let cert = rcgen::CertificateParams::new(names).unwrap().signed_by(&key, &issuer).unwrap();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap()
        }
    }

    /// Serve `app` over TLS on 127.0.0.1, presenting a certificate `ca` signs for `names`, and
    /// return the `https://<host>:<port>` origin, `host` being how the client names the server (an
    /// IP literal, or `localhost` to go through DNS-name matching). A connection whose handshake
    /// fails never reaches `app`.
    pub(crate) async fn serve_tls(ca: &TestCa, names: &[&str], host: &str, app: Router) -> String {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(ca.server_config(names)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    // A refused handshake is the point of some tests; it ends this connection only.
                    let Ok(stream) = acceptor.accept(tcp).await else { return };
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        format!("https://{host}:{}", addr.port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_roots_are_not_empty() {
        // An empty store would refuse every https facilitator with an "unknown issuer" that looks
        // like the facilitator's fault.
        assert!(built_in_roots().len() > 100, "got {} roots", built_in_roots().len());
    }
}
