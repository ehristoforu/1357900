use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mimify_userspace::{connect_protected, ProtectHook};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub struct SmartDnsConfig {
    pub mode: String,
    pub doh_url: String,
    pub dot_server: String,
    pub upstreams: Vec<SocketAddr>,
}

impl Default for SmartDnsConfig {
    fn default() -> Self {
        Self {
            mode: "udp".to_owned(),
            doh_url: "https://1.1.1.1/dns-query".to_owned(),
            dot_server: "1.1.1.1:853".to_owned(),
            upstreams: Vec::new(),
        }
    }
}

pub async fn resolve(
    query: Vec<u8>,
    config: SmartDnsConfig,
    protect: Option<ProtectHook>,
    timeout: Duration,
) -> Option<Vec<u8>> {
    match config.mode.to_ascii_lowercase().as_str() {
        "doh" => {
            if let Ok(Some(response)) =
                tokio::time::timeout(timeout, query_doh(&config.doh_url, &query, protect.clone()))
                    .await
            {
                return Some(response);
            }
        }
        "dot" => {
            if let Ok(Some(response)) = tokio::time::timeout(
                timeout,
                query_dot(&config.dot_server, &query, protect.clone()),
            )
            .await
            {
                return Some(response);
            }
        }
        _ => {}
    }
    for upstream in config.upstreams {
        if let Ok(Some(response)) =
            tokio::time::timeout(timeout, query_udp(upstream, &query, protect.clone())).await
        {
            return Some(response);
        }
    }
    None
}

async fn query_udp(
    upstream: SocketAddr,
    query: &[u8],
    protect: Option<ProtectHook>,
) -> Option<Vec<u8>> {
    let socket = crate::udp_connect_protected(upstream, protect).await.ok()?;
    socket.send(query).await.ok()?;
    let mut buffer = vec![0u8; 4096];
    let n = socket.recv(&mut buffer).await.ok()?;
    if n == 0 {
        return None;
    }
    buffer.truncate(n);
    Some(buffer)
}

#[allow(deprecated)]
fn tls_config() -> Option<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(Arc::new(config))
}

struct ParsedUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_https_url(url: &str) -> Option<ParsedUrl> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(']') => (host, port.parse::<u16>().ok()?),
        _ => (authority, 443),
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        host: host.to_owned(),
        port,
        path,
    })
}

async fn resolve_host(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port)).await.ok()?.next()
}

async fn query_doh(url: &str, query: &[u8], protect: Option<ProtectHook>) -> Option<Vec<u8>> {
    let parsed = parse_https_url(url)?;
    let addr = resolve_host(&parsed.host, parsed.port).await?;
    let stream = connect_protected(addr, protect, Duration::from_secs(5))
        .await
        .ok()?;
    let server_name = ServerName::try_from(parsed.host.clone()).ok()?;
    let connector = TlsConnector::from(tls_config()?);
    let mut tls = connector.connect(server_name, stream).await.ok()?;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.path,
        parsed.host,
        query.len()
    );
    tls.write_all(request.as_bytes()).await.ok()?;
    tls.write_all(query).await.ok()?;
    tls.flush().await.ok()?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.ok()?;
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?
        + 4;
    let head = String::from_utf8_lossy(&response[..header_end]);
    let status = head.lines().next()?.split_whitespace().nth(1)?;
    if status != "200" {
        return None;
    }
    let body = response[header_end..].to_vec();
    if body.is_empty() {
        None
    } else {
        Some(body)
    }
}

async fn query_dot(server: &str, query: &[u8], protect: Option<ProtectHook>) -> Option<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return None;
    }
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) if !host.contains(']') => (host, port.parse::<u16>().ok()?),
        _ => (server, 853),
    };
    let addr = resolve_host(host, port).await?;
    let stream = connect_protected(addr, protect, Duration::from_secs(5))
        .await
        .ok()?;
    let server_name = ServerName::try_from(host.to_owned()).ok()?;
    let connector = TlsConnector::from(tls_config()?);
    let mut tls = connector.connect(server_name, stream).await.ok()?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    tls.write_all(&frame).await.ok()?;
    tls.flush().await.ok()?;
    let mut length = [0u8; 2];
    tls.read_exact(&mut length).await.ok()?;
    let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
    tls.read_exact(&mut body).await.ok()?;
    Some(body)
}
