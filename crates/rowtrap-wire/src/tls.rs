use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::frame::{SSL_REQUEST_CODE, WireError};

/// Sees a copy of the bytes crossing a [`PgStream`]. It cannot change, delay or add to them.
pub trait WireObserver: Send + Sync {
    /// Bytes received from the peer.
    fn on_read(&mut self, bytes: &[u8]);
    /// Bytes delivered to the peer.
    fn on_write(&mut self, bytes: &[u8]);
}

/// A stream with a passive observer attached (`rowtrap ci-gate` only).
pub struct ObservedStream {
    inner: PgStream,
    observer: Box<dyn WireObserver>,
}

/// Unified PostgreSQL transport stream, without dynamic dispatch unless it is observed.
pub enum PgStream {
    Plain(TcpStream),
    ClientTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    ServerTls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    Observed(Box<ObservedStream>),
}

impl PgStream {
    #[inline]
    pub fn is_tls(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::ClientTls(_) | Self::ServerTls(_) => true,
            Self::Observed(s) => s.inner.is_tls(),
        }
    }

    /// Attaches `observer` to every byte from here on. `already_read` holds bytes that were taken
    /// off this stream earlier but not processed yet.
    pub fn observed(self, mut observer: Box<dyn WireObserver>, already_read: &[u8]) -> Self {
        observer.on_read(already_read);
        Self::Observed(Box::new(ObservedStream {
            inner: self,
            observer,
        }))
    }
}

impl AsyncRead for PgStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::ServerTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Observed(s) => {
                let start = buf.filled().len();
                let res = Pin::new(&mut s.inner).poll_read(cx, buf);
                if matches!(res, Poll::Ready(Ok(()))) {
                    s.observer.on_read(&buf.filled()[start..]);
                }
                res
            }
        }
    }
}

impl AsyncWrite for PgStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::ServerTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Observed(s) => {
                let res = Pin::new(&mut s.inner).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = res {
                    s.observer.on_write(&buf[..n]);
                }
                res
            }
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::ServerTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Observed(s) => Pin::new(&mut s.inner).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::ServerTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Observed(s) => Pin::new(&mut s.inner).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamTlsMode {
    Disable,
    /// `Prefer` for a client that uses TLS itself, `Disable` for one that doesn't.
    Mirror,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

#[derive(Clone)]
pub struct UpstreamTlsConfig {
    pub mode: UpstreamTlsMode,
    pub server_name: String,
    /// A connection on which TLS turns out not to work may be made again without it.
    pub plaintext_retry: bool,
    connector: Option<TlsConnector>,
}

impl UpstreamTlsConfig {
    pub fn disabled() -> Self {
        Self {
            mode: UpstreamTlsMode::Disable,
            server_name: "localhost".to_owned(),
            plaintext_retry: false,
            connector: None,
        }
    }

    pub fn build(
        mode: UpstreamTlsMode,
        server_name: String,
        ca_pem_path: Option<&Path>,
    ) -> Result<Self, WireError> {
        if mode == UpstreamTlsMode::Disable {
            return Ok(Self::disabled());
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(ca_path) = ca_pem_path {
            let file = File::open(ca_path).map_err(|e| {
                WireError::Protocol(format!("failed to open upstream CA '{}': {e}", ca_path.display()))
            })?;
            let mut reader = BufReader::new(file);
            for cert_res in rustls_pemfile::certs(&mut reader) {
                let cert = cert_res.map_err(|e| {
                    WireError::Protocol(format!("invalid PEM cert in '{}': {e}", ca_path.display()))
                })?;
                roots.add(cert).map_err(|e| {
                    WireError::Protocol(format!("failed to add CA cert: {e}"))
                })?;
            }
        }

        let client_cfg = match mode {
            UpstreamTlsMode::Disable => unreachable!(),
            UpstreamTlsMode::VerifyFull => ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| WireError::Protocol(format!("TLS protocol config error: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            UpstreamTlsMode::VerifyCa => {
                let webpki_verifier =
                    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                        .build()
                        .map_err(|e| WireError::Protocol(format!("WebPki verifier error: {e}")))?;
                let verifier = Arc::new(CaOnlyCertVerifier {
                    inner: webpki_verifier,
                });
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| WireError::Protocol(format!("TLS protocol config error: {e}")))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            }
            UpstreamTlsMode::Mirror | UpstreamTlsMode::Prefer | UpstreamTlsMode::Require => {
                if ca_pem_path.is_some() {
                    let webpki_verifier = WebPkiServerVerifier::builder_with_provider(
                        Arc::new(roots),
                        provider.clone(),
                    )
                    .build()
                    .map_err(|e| WireError::Protocol(format!("WebPki verifier error: {e}")))?;
                    let verifier = Arc::new(CaOnlyCertVerifier {
                        inner: webpki_verifier,
                    });
                    ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .map_err(|e| WireError::Protocol(format!("TLS protocol config error: {e}")))?
                        .dangerous()
                        .with_custom_certificate_verifier(verifier)
                        .with_no_client_auth()
                } else {
                    let verifier = Arc::new(EncryptOnlyCertVerifier {
                        provider: provider.clone(),
                    });
                    ClientConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .map_err(|e| WireError::Protocol(format!("TLS protocol config error: {e}")))?
                        .dangerous()
                        .with_custom_certificate_verifier(verifier)
                        .with_no_client_auth()
                }
            }
        };

        Ok(Self {
            mode,
            server_name,
            plaintext_retry: false,
            connector: Some(TlsConnector::from(Arc::new(client_cfg))),
        })
    }

    pub fn wants_tls(&self, client_is_tls: bool) -> bool {
        match self.mode {
            UpstreamTlsMode::Disable => false,
            UpstreamTlsMode::Mirror => client_is_tls,
            _ => true,
        }
    }

    /// Negotiates PostgreSQL `SSLRequest` (`0x04d2162f`) on an open upstream `TcpStream`
    /// and upgrades it to `PgStream::ClientTls` (or keeps `PgStream::Plain` when permitted).
    pub async fn connect_upstream(&self, mut tcp: TcpStream, client_is_tls: bool) -> Result<PgStream, WireError> {
        let _ = tcp.set_nodelay(true);
        if !self.wants_tls(client_is_tls) {
            return Ok(PgStream::Plain(tcp));
        }

        let mut ssl_req = [0u8; 8];
        ssl_req[0..4].copy_from_slice(&8i32.to_be_bytes());
        ssl_req[4..8].copy_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        tcp.write_all(&ssl_req).await?;
        tcp.flush().await?;

        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply).await?;

        match reply[0] {
            b'S' => {
                let connector = self
                    .connector
                    .as_ref()
                    .ok_or_else(|| WireError::Protocol("missing upstream TlsConnector".to_owned()))?;
                let sni = ServerName::try_from(self.server_name.clone()).map_err(|_| {
                    WireError::Protocol(format!("invalid TLS server name '{}'", self.server_name))
                })?;
                let tls_stream = connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| WireError::UpstreamTls(e.to_string()))?;
                Ok(PgStream::ClientTls(Box::new(tls_stream)))
            }
            b'N' if matches!(self.mode, UpstreamTlsMode::Mirror | UpstreamTlsMode::Prefer) => Ok(PgStream::Plain(tcp)),
            b'N' => Err(WireError::Protocol(format!(
                "upstream PostgreSQL refused SSLRequest ('N') under {:?} mode",
                self.mode
            ))),
            other => Err(WireError::Protocol(format!(
                "unexpected upstream SSLRequest response byte: 0x{other:02x}"
            ))),
        }
    }
}

/// TLS for clients that ask for it but don't check who answers, as with `sslmode=require`: a new key
/// and self-signed certificate that exist only in the memory of this process.
pub fn ephemeral_frontend_tls_acceptor() -> Result<TlsAcceptor, WireError> {
    let failed = |e: rcgen::Error| WireError::Protocol(format!("could not make a TLS certificate: {e}"));
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let names = ["localhost", "127.0.0.1", "::1"].map(str::to_owned);
    let mut params = rcgen::CertificateParams::new(names).map_err(failed)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, "Rowtrap test tap");
    let certificate = params.self_signed(&key).map_err(failed)?;
    let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let mut config = frontend_config(vec![certificate.der().clone()], key)?;
    // PostgreSQL sends no session tickets either.
    config.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub fn build_frontend_tls_acceptor(
    cert_pem_path: &Path,
    key_pem_path: &Path,
) -> Result<TlsAcceptor, WireError> {
    let cert_file = File::open(cert_pem_path).map_err(|e| {
        WireError::Protocol(format!(
            "failed to open frontend TLS cert '{}': {e}",
            cert_pem_path.display()
        ))
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for c in rustls_pemfile::certs(&mut cert_reader) {
        certs.push(c.map_err(|e| WireError::Protocol(format!("invalid frontend PEM cert: {e}")))?);
    }
    if certs.is_empty() {
        return Err(WireError::Protocol(
            "no certificates found in frontend --tls-cert file".to_owned(),
        ));
    }

    let key_file = File::open(key_pem_path).map_err(|e| {
        WireError::Protocol(format!(
            "failed to open frontend TLS key '{}': {e}",
            key_pem_path.display()
        ))
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| WireError::Protocol(format!("invalid frontend PEM private key: {e}")))?
        .ok_or_else(|| {
            WireError::Protocol("no private key found in frontend --tls-key file".to_owned())
        })?;

    Ok(TlsAcceptor::from(Arc::new(frontend_config(certs, key)?)))
}

fn frontend_config(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<ServerConfig, WireError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| WireError::Protocol(format!("frontend TLS protocol config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| WireError::Protocol(format!("frontend TLS cert/key mismatch: {e}")))
}

#[derive(Debug)]
struct CaOnlyCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for CaOnlyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct EncryptOnlyCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EncryptOnlyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A server that answers `SSLRequest` with `answer`, and then says what the first byte was and whether
    /// it came over TLS.
    async fn server(answer: &'static [u8]) -> (TcpStream, tokio::task::JoinHandle<(u8, bool)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            tcp.peek(&mut request).await.unwrap();
            if request[4..] != SSL_REQUEST_CODE.to_be_bytes() {
                return (tcp.read_u8().await.unwrap(), false);
            }
            tcp.read_exact(&mut request).await.unwrap();
            tcp.write_all(answer).await.unwrap();
            if answer == b"N" {
                return (tcp.read_u8().await.unwrap(), false);
            }
            let mut tls = ephemeral_frontend_tls_acceptor().unwrap().accept(tcp).await.unwrap();
            (tls.read_u8().await.unwrap(), true)
        });
        (TcpStream::connect(addr).await.unwrap(), task)
    }

    #[tokio::test]
    async fn the_server_side_follows_the_client_and_what_the_server_offers() {
        use UpstreamTlsMode::{Disable, Mirror, Prefer, Require};
        for (mode, client_is_tls, answer, expected) in [
            (Mirror, true, b"S", Some(true)),
            (Mirror, true, b"N", Some(false)),
            (Mirror, false, b"S", Some(false)),
            (Prefer, false, b"S", Some(true)),
            (Prefer, false, b"N", Some(false)),
            (Require, false, b"S", Some(true)),
            (Require, true, b"N", None),
            (Disable, true, b"S", Some(false)),
        ] {
            let what = format!("{mode:?}, client TLS {client_is_tls}, server says {}", char::from(answer[0]));
            let (tcp, task) = server(answer).await;
            let config = UpstreamTlsConfig::build(mode, "localhost".to_owned(), None).unwrap();
            let connected = config.connect_upstream(tcp, client_is_tls).await;
            let Some(tls) = expected else {
                assert!(connected.is_err(), "{what}");
                continue;
            };
            let mut stream = connected.unwrap();
            assert_eq!(stream.is_tls(), tls, "{what}");
            stream.write_all(b"12345678").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(task.await.unwrap(), (b'1', tls), "{what}");
        }
    }

    #[tokio::test]
    async fn a_client_that_checks_certificates_refuses_the_ephemeral_one() {
        for mode in [UpstreamTlsMode::VerifyCa, UpstreamTlsMode::VerifyFull] {
            let (tcp, _task) = server(b"S").await;
            let config = UpstreamTlsConfig::build(mode, "localhost".to_owned(), None).unwrap();
            let refused = config.connect_upstream(tcp, true).await;
            assert!(matches!(refused, Err(WireError::UpstreamTls(_))), "{mode:?}");
        }
    }
}
