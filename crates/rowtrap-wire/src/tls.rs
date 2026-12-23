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
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

#[derive(Clone)]
pub struct UpstreamTlsConfig {
    pub mode: UpstreamTlsMode,
    pub server_name: String,
    connector: Option<TlsConnector>,
}

impl UpstreamTlsConfig {
    pub fn disabled() -> Self {
        Self {
            mode: UpstreamTlsMode::Disable,
            server_name: "localhost".to_owned(),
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
            UpstreamTlsMode::Prefer | UpstreamTlsMode::Require => {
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
            connector: Some(TlsConnector::from(Arc::new(client_cfg))),
        })
    }

    /// Negotiates PostgreSQL `SSLRequest` (`0x04d2162f`) on an open upstream `TcpStream`
    /// and upgrades it to `PgStream::ClientTls` (or keeps `PgStream::Plain` when permitted).
    pub async fn connect_upstream(&self, mut tcp: TcpStream) -> Result<PgStream, WireError> {
        let _ = tcp.set_nodelay(true);
        if self.mode == UpstreamTlsMode::Disable {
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
                let tls_stream = connector.connect(sni, tcp).await.map_err(|e| {
                    WireError::Protocol(format!("upstream TLS handshake failed: {e}"))
                })?;
                Ok(PgStream::ClientTls(Box::new(tls_stream)))
            }
            b'N' if self.mode == UpstreamTlsMode::Prefer => Ok(PgStream::Plain(tcp)),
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

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| WireError::Protocol(format!("frontend TLS protocol config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| WireError::Protocol(format!("frontend TLS cert/key mismatch: {e}")))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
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
