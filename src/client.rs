use crate::padding::PaddingFactory;
use crate::session::Session;
use crate::socks::{read_socks_addr, write_socks_addr};
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::rustls::client::danger::{ServerCertVerifier, ServerCertVerified, HandshakeSignatureValid};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, SignatureScheme, DigitallySignedStruct};
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

pub struct Client {
    listen_addr: String,
    server_addr: String,
    server_name: String,
    password_hash: Vec<u8>,
    padding_factory: Arc<RwLock<PaddingFactory>>,
    tls_config: Arc<ClientConfig>,
    session: Arc<RwLock<Option<Arc<Session>>>>,
}

impl Client {
    pub fn new(
        listen_addr: String,
        server_addr: String,
        server_name: String,
        password: &str,
        insecure: bool,
        padding_factory: Arc<RwLock<PaddingFactory>>,
    ) -> Result<Self> {
        let config = if insecure {
             ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth()
        } else {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        let password_hash = hasher.finalize().to_vec();

        Ok(Self {
            listen_addr,
            server_addr,
            server_name,
            password_hash,
            padding_factory,
            tls_config: Arc::new(config),
            session: Arc::new(RwLock::new(None)),
        })
    }

    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(&self.listen_addr).await?;
        info!("Client listening on SOCKS5 {}", self.listen_addr);

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    error!("Accept error: {}", e);
                    continue;
                }
            };

            let client_clone = self.clone();
            tokio::spawn(async move {
                if let Err(e) = client_clone.handle_socks_connection(stream).await {
                     warn!("SOCKS connection from {} error: {}", peer_addr, e);
                }
            });
        }
    }

    fn clone(&self) -> Self {
        Self {
            listen_addr: self.listen_addr.clone(),
            server_addr: self.server_addr.clone(),
            server_name: self.server_name.clone(),
            password_hash: self.password_hash.clone(),
            padding_factory: self.padding_factory.clone(),
            tls_config: self.tls_config.clone(),
            session: self.session.clone(),
        }
    }

    async fn handle_socks_connection(&self, mut stream: TcpStream) -> Result<()> {
        // SOCKS5 Handshake
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await?;
        if buf[0] != 0x05 {
            return Err(anyhow!("Unsupported SOCKS version: {}", buf[0]));
        }
        let nmethods = buf[1] as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        // Reply: No Auth (0x00)
        stream.write_all(&[0x05, 0x00]).await?;

        // Request
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        let cmd = head[1];

        if cmd != 0x01 { // Connect
             return Err(anyhow!("Unsupported command: {}", cmd));
        }

        let dest_addr = read_socks_addr(&mut stream).await?;

        let session = self.get_or_create_session().await?;
        let mut proxy_stream = match session.create_stream().await {
            Ok(s) => s,
            Err(_) => {
                *self.session.write().await = None;
                let session = self.get_or_create_session().await?;
                session.create_stream().await?
            }
        };

        // Reply Success
        stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0]).await?;

        write_socks_addr(&mut proxy_stream, &dest_addr).await?;

        let (mut ri, mut wi) = tokio::io::split(stream);
        let (mut ro, mut wo) = tokio::io::split(proxy_stream);

        let client_to_server = tokio::io::copy(&mut ri, &mut wo);
        let server_to_client = tokio::io::copy(&mut ro, &mut wi);

        let _ = tokio::try_join!(client_to_server, server_to_client);

        Ok(())
    }

    async fn get_or_create_session(&self) -> Result<Arc<Session>> {
        {
            let lock = self.session.read().await;
            if let Some(s) = &*lock {
                return Ok(s.clone());
            }
        }

        let mut lock = self.session.write().await;
        if let Some(s) = &*lock {
            return Ok(s.clone());
        }

        info!("Creating new session to {}", self.server_addr);
        let stream = TcpStream::connect(&self.server_addr).await?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let domain = ServerName::try_from(self.server_name.clone())
            .map_err(|e| anyhow!("Invalid server name: {}", e))?;

        let mut stream = connector.connect(domain, stream).await?;

        // Auth
        stream.write_all(&self.password_hash).await?;

        let pf = self.padding_factory.read().await;
        let sizes = pf.generate_record_payload_sizes(0);
        let padding_len: u16 = if !sizes.is_empty() && sizes[0] > 0 {
             sizes[0] as u16
        } else {
            0
        };

        stream.write_u16(padding_len).await?;
        if padding_len > 0 {
            let padding = vec![0u8; padding_len as usize];
            stream.write_all(&padding).await?;
        }

        let session = Arc::new(Session::new(stream, true, self.padding_factory.clone()).await);
        *lock = Some(session.clone());

        Ok(session)
    }
}
