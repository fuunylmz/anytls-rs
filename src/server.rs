use crate::padding::PaddingFactory;
use crate::session::Session;
use crate::socks::{read_socks_addr, SocksAddr};
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

pub struct Server {
    listen_addr: String,
    password_hash: Vec<u8>,
    tls_config: Arc<ServerConfig>,
    padding_factory: Arc<RwLock<PaddingFactory>>,
}

impl Server {
    pub fn new(
        listen_addr: String,
        password: &str,
        cert_path: &str,
        key_path: &str,
        padding_factory: Arc<RwLock<PaddingFactory>>,
    ) -> Result<Self> {
        let certs = load_certs(cert_path)?;
        let key = load_keys(key_path)?;

        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow!("TLS error: {}", e))?;

        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        let password_hash = hasher.finalize().to_vec();

        Ok(Self {
            listen_addr,
            password_hash,
            tls_config: Arc::new(config),
            padding_factory,
        })
    }

    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(&self.listen_addr).await?;
        info!("Server listening on {}", self.listen_addr);

        let acceptor = TlsAcceptor::from(self.tls_config.clone());

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    error!("Accept error: {}", e);
                    continue;
                }
            };

            let acceptor = acceptor.clone();
            let password_hash = self.password_hash.clone();
            let padding_factory = self.padding_factory.clone();

            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, acceptor, password_hash, padding_factory).await {
                    warn!("Connection from {} error: {}", peer_addr, e);
                }
            });
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    password_hash: Vec<u8>,
    padding_factory: Arc<RwLock<PaddingFactory>>,
) -> Result<()> {
    let mut stream = acceptor.accept(stream).await?;

    // Auth
    let mut auth_buf = vec![0u8; 32];
    stream.read_exact(&mut auth_buf).await?;

    if auth_buf != password_hash {
        // Fallback or just close
        return Err(anyhow!("Authentication failed"));
    }

    let padding_len = stream.read_u16().await?;
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len as usize];
        stream.read_exact(&mut padding).await?;
    }

    // Start Session
    let session = Session::new(stream, false, padding_factory).await;

    // Accept streams
    while let Some(mut proxy_stream) = session.accept_stream().await {
        tokio::spawn(async move {
            if let Err(_e) = handle_proxy_stream(&mut proxy_stream).await {
                 // debug!("Proxy stream error: {}", e);
                 // expected when connection closes
            }
        });
    }

    Ok(())
}

async fn handle_proxy_stream(stream: &mut crate::session::Stream) -> Result<()> {
    let addr = read_socks_addr(stream).await?;

    // Check for udp-over-tcp
    if let SocksAddr::Domain(ref d, _) = addr {
        if d.contains("udp-over-tcp.arpa") {
             warn!("UDP over TCP requested but not implemented: {}", d);
             return Err(anyhow!("UDP over TCP not implemented"));
        }
    }

    let target_stream = match &addr {
        SocksAddr::V4(a) => TcpStream::connect(a).await?,
        SocksAddr::V6(a) => TcpStream::connect(a).await?,
        SocksAddr::Domain(d, p) => TcpStream::connect(format!("{}:{}", d, p)).await?,
    };

    let (mut ri, mut wi) = tokio::io::split(target_stream);
    let (mut ro, mut wo) = tokio::io::split(stream);

    let client_to_server = tokio::io::copy(&mut ro, &mut wi);
    let server_to_client = tokio::io::copy(&mut ri, &mut wo);

    let _ = tokio::try_join!(client_to_server, server_to_client);

    Ok(())
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(certs)
}

fn load_keys(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut keys = rustls_pemfile::pkcs8_private_keys(&mut reader)
        .map(|k| k.map(PrivateKeyDer::Pkcs8))
        .collect::<Result<Vec<_>, _>>()?;

    if keys.is_empty() {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
         keys = rustls_pemfile::rsa_private_keys(&mut reader)
        .map(|k| k.map(PrivateKeyDer::Pkcs1))
        .collect::<Result<Vec<_>, _>>()?;
    }

    keys.into_iter()
        .next()
        .ok_or_else(|| anyhow!("No private key found"))
}
