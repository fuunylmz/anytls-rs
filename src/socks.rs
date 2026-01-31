use anyhow::{anyhow, Result};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone)]
pub enum SocksAddr {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
    Domain(String, u16),
}

impl std::fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocksAddr::V4(a) => write!(f, "{}", a),
            SocksAddr::V6(a) => write!(f, "{}", a),
            SocksAddr::Domain(d, p) => write!(f, "{}:{}", d, p),
        }
    }
}

pub async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<SocksAddr> {
    let mut buf = [0u8; 1];
    reader.read_exact(&mut buf).await?;
    let addr_type = buf[0];

    match addr_type {
        1 => { // IPv4
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::from(buf);
            let port = reader.read_u16().await?;
            Ok(SocksAddr::V4(SocketAddrV4::new(ip, port)))
        }
        3 => { // Domain
            let len = reader.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf)?;
            let port = reader.read_u16().await?;
            Ok(SocksAddr::Domain(domain, port))
        }
        4 => { // IPv6
            let mut buf = [0u8; 16];
            reader.read_exact(&mut buf).await?;
            let ip = Ipv6Addr::from(buf);
            let port = reader.read_u16().await?;
            Ok(SocksAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
        }
        _ => Err(anyhow!("Unknown address type: {}", addr_type)),
    }
}

pub async fn write_socks_addr<W: AsyncWrite + Unpin>(writer: &mut W, addr: &SocksAddr) -> Result<()> {
    match addr {
        SocksAddr::V4(sa) => {
            writer.write_u8(1).await?;
            writer.write_all(&sa.ip().octets()).await?;
            writer.write_u16(sa.port()).await?;
        }
        SocksAddr::Domain(d, p) => {
            writer.write_u8(3).await?;
            let bytes = d.as_bytes();
            writer.write_u8(bytes.len() as u8).await?;
            writer.write_all(bytes).await?;
            writer.write_u16(*p).await?;
        }
        SocksAddr::V6(sa) => {
            writer.write_u8(4).await?;
            writer.write_all(&sa.ip().octets()).await?;
            writer.write_u16(sa.port()).await?;
        }
    }
    Ok(())
}
