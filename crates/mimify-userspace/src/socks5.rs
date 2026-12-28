use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mimify_core::{classify_payload, Engine, RuleMode, Stats, TransportKind};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::plan::{build_stream_plan, StreamOp, StreamPlan};

static SIXTEEN_KB_DETECTED: AtomicBool = AtomicBool::new(false);

pub fn sixteen_kb_detected() -> bool {
    SIXTEEN_KB_DETECTED.load(Ordering::Relaxed)
}

pub fn mark_sixteen_kb_detected() {
    SIXTEEN_KB_DETECTED.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
pub type RawSocket = std::os::fd::RawFd;
#[cfg(windows)]
pub type RawSocket = std::os::windows::io::RawSocket;
#[cfg(not(any(unix, windows)))]
pub type RawSocket = i32;

pub type ProtectHook = Arc<dyn Fn(RawSocket) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct Socks5Config {
    pub listen: SocketAddr,
    pub engine: Arc<Engine>,
    pub protect: Option<ProtectHook>,
    pub stats: Arc<Stats>,
    pub initial_limit: usize,
    pub connect_timeout: Duration,
    pub forced_strategy: Option<String>,
}

impl Socks5Config {
    pub fn new(listen: SocketAddr, engine: Arc<Engine>) -> Self {
        Self {
            listen,
            engine,
            protect: None,
            stats: Arc::new(Stats::default()),
            initial_limit: 65_535,
            connect_timeout: Duration::from_secs(10),
            forced_strategy: None,
        }
    }
}

pub async fn run_socks5(config: Socks5Config, shutdown: watch::Receiver<bool>) -> io::Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    run_socks5_listener(config, listener, shutdown).await
}

pub async fn run_socks5_listener(
    config: Socks5Config,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                let config = config.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_client(client, peer, config).await {
                        tracing_debug(&error);
                    }
                });
            }
        }
    }
    Ok(())
}

fn tracing_debug(error: &io::Error) {
    let _ = error.kind();
}

async fn handle_client(
    mut client: TcpStream,
    peer: SocketAddr,
    config: Socks5Config,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    negotiate_no_auth(&mut client).await?;
    let target = read_connect_request(&mut client).await?;
    let remote = connect_target(&target, config.protect.clone()).await;
    let mut remote = match remote {
        Ok(stream) => stream,
        Err(_) => {
            let _ = send_reply(&mut client, 0x05, None).await;
            config.stats.errors.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    let _ = remote.set_nodelay(true);
    send_reply(&mut client, 0x00, remote.local_addr().ok()).await?;

    let host_hint = target.domain.clone();
    let port = target.port;
    let limit = config.initial_limit.clamp(1024, 1024 * 1024);
    let initial = read_initial(&mut client, limit).await?;

    let server_ip = remote.peer_addr().ok().map(|addr| addr.ip());
    if !initial.is_empty() {
        let classification = classify_payload(&initial);
        let host = classification.host.clone().or(host_hint.clone());
        let selection = if let Some(id) = &config.forced_strategy {
            config.engine.select_in_strategy_with_payload(
                id,
                host.as_deref(),
                server_ip,
                TransportKind::Tcp,
                port,
                classification.kind,
                RuleMode::Userspace,
                &initial,
            )
        } else {
            config.engine.select_with_payload(
                host.as_deref(),
                server_ip,
                TransportKind::Tcp,
                port,
                classification.kind,
                RuleMode::Userspace,
                &initial,
            )
        };
        match selection {
            Ok(Some(decision)) => {
                config.stats.accepted.fetch_add(1, Ordering::Relaxed);
                let plan = build_stream_plan(
                    &decision.rule.steps,
                    &initial,
                    host.as_deref(),
                    port,
                    config.engine.payloads(),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                send_plan(&mut remote, plan).await?;
            }
            Ok(None) => {
                config.stats.passthrough.fetch_add(1, Ordering::Relaxed);
                remote.write_all(&initial).await?;
                remote.flush().await?;
            }
            Err(error) => {
                config.stats.errors.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::new(io::ErrorKind::Other, error.to_string()));
            }
        }
    }

    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let stats_up = Arc::clone(&config.stats);
    let stats_down = Arc::clone(&config.stats);
    let uplink = async {
        let bytes = tokio::io::copy(&mut client_read, &mut remote_write).await?;
        let _ = remote_write.shutdown().await;
        stats_up.bytes_up.fetch_add(bytes, Ordering::Relaxed);
        Ok::<(), io::Error>(())
    };
    let downlink = async {
        let bytes = relay_downlink(&mut remote_read, &mut client_write).await?;
        let _ = client_write.shutdown().await;
        stats_down.bytes_down.fetch_add(bytes, Ordering::Relaxed);
        Ok::<(), io::Error>(())
    };
    let result = tokio::try_join!(uplink, downlink);
    if result.is_err() {
        config.stats.errors.fetch_add(1, Ordering::Relaxed);
    }
    let _ = peer;
    Ok(())
}

async fn relay_downlink(
    remote_read: &mut tokio::net::tcp::ReadHalf<'_>,
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
) -> io::Result<u64> {
    let mut buffer = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let read = remote_read.read(&mut buffer);
        let n = if total >= 16_384 {
            match tokio::time::timeout(Duration::from_millis(1200), read).await {
                Ok(result) => result?,
                Err(_) => {
                    mark_sixteen_kb_detected();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "16KB shaper stall detected",
                    ));
                }
            }
        } else {
            read.await?
        };
        if n == 0 {
            break;
        }
        client_write.write_all(&buffer[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

async fn negotiate_no_auth(client: &mut TcpStream) -> io::Result<()> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported socks version",
        ));
    }
    let mut methods = vec![0u8; header[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xff]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no-auth not offered",
        ));
    }
    client.write_all(&[0x05, 0x00]).await?;
    Ok(())
}

struct Target {
    address: TargetAddress,
    port: u16,
    domain: Option<String>,
}

enum TargetAddress {
    Ip(IpAddr),
    Domain(String),
}

async fn read_connect_request(client: &mut TcpStream) -> io::Result<Target> {
    let mut head = [0u8; 4];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socks request",
        ));
    }
    if head[1] != 0x01 {
        let _ = send_reply(client, 0x07, None).await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only CONNECT is supported",
        ));
    }
    let (address, domain) = match head[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            (TargetAddress::Ip(IpAddr::V4(Ipv4Addr::from(octets))), None)
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty socks domain",
                ));
            }
            let mut bytes = vec![0u8; len[0] as usize];
            client.read_exact(&mut bytes).await?;
            let value = String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid socks domain"))?
                .trim_end_matches('.')
                .to_ascii_lowercase();
            (TargetAddress::Domain(value.clone()), Some(value))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            client.read_exact(&mut octets).await?;
            (TargetAddress::Ip(IpAddr::V6(Ipv6Addr::from(octets))), None)
        }
        _ => {
            let _ = send_reply(client, 0x08, None).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported address type",
            ));
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    Ok(Target {
        address,
        port,
        domain,
    })
}

async fn send_reply(client: &mut TcpStream, rep: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let mut out = vec![0x05, rep, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&bound.port().to_be_bytes());
    client.write_all(&out).await
}

pub async fn connect_protected(
    addr: SocketAddr,
    protect: Option<ProtectHook>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let hook = protect.clone();
    let join = tokio::task::spawn_blocking(move || connect_blocking(addr, hook));
    match tokio::time::timeout(timeout, join).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout")),
    }
}

async fn connect_target(target: &Target, protect: Option<ProtectHook>) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match &target.address {
        TargetAddress::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        TargetAddress::Domain(domain) => tokio::net::lookup_host((domain.as_str(), target.port))
            .await?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no target addresses",
        ));
    }
    let mut last_error = None;
    for addr in addrs {
        match connect_protected(addr, protect.clone(), Duration::from_secs(8)).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "connect failed")))
}

fn connect_blocking(addr: SocketAddr, protect: Option<ProtectHook>) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if let Some(hook) = protect {
        if !hook(socket_raw(&socket)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protect failed",
            ));
        }
    }
    socket.set_nodelay(true)?;
    socket.connect(&addr.into())?;
    let std_stream: std::net::TcpStream = socket.into();
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream)
}

#[cfg(unix)]
fn socket_raw(socket: &Socket) -> RawSocket {
    use std::os::fd::AsRawFd;
    socket.as_raw_fd()
}

#[cfg(windows)]
fn socket_raw(socket: &Socket) -> RawSocket {
    use std::os::windows::io::AsRawSocket;
    socket.as_raw_socket()
}

async fn read_initial(stream: &mut TcpStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 5];
    let mut filled = 0usize;
    while filled < head.len() {
        let n = stream.read(&mut head[filled..]).await?;
        if n == 0 {
            return Ok(head[..filled].to_vec());
        }
        filled += n;
    }
    if head[0] == 0x16 {
        let record_len = u16::from_be_bytes([head[3], head[4]]) as usize;
        let total = 5usize.saturating_add(record_len);
        if total > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "initial tls record too large",
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&head);
        let mut rest = vec![0u8; record_len];
        stream.read_exact(&mut rest).await?;
        out.extend_from_slice(&rest);
        return Ok(out);
    }
    let mut out = head.to_vec();
    if looks_like_http(&head) {
        while out.len() < limit && find_header_end(&out).is_none() {
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        if out.len() > limit {
            out.truncate(limit);
        }
    }
    Ok(out)
}

fn looks_like_http(head: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| {
        head.starts_with(m) || head[..head.len().min(m.len())] == m[..head.len().min(m.len())]
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return Some(0);
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2)
}

pub async fn send_plan(stream: &mut TcpStream, plan: StreamPlan) -> io::Result<()> {
    for op in plan.ops {
        match op {
            StreamOp::SetTtl(ttl) => {
                let _ = socket2::SockRef::from(&*stream).set_ttl(ttl as u32);
            }
            StreamOp::RestoreTtl(ttl) => {
                let _ = socket2::SockRef::from(&*stream).set_ttl(ttl as u32);
            }
            StreamOp::WindowClamp(clamp) => {
                set_window_clamp(stream, clamp);
            }
            StreamOp::WindowClampAuto(clamp) => {
                if SIXTEEN_KB_DETECTED.load(Ordering::Relaxed) {
                    set_window_clamp(stream, clamp);
                }
            }
            StreamOp::WindowClampAutoRestore(clamp) => {
                if SIXTEEN_KB_DETECTED.load(Ordering::Relaxed) {
                    set_window_clamp(stream, clamp);
                }
            }
            StreamOp::RecvBuffer(size) => {
                let _ = socket2::SockRef::from(&*stream).set_recv_buffer_size(size as usize);
            }
            StreamOp::Mss(bytes) => {
                set_mss(stream, bytes);
            }
            StreamOp::DropSack => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "drop_sack is not supported by this platform",
                ));
            }
            StreamOp::Data { bytes, delay_ms } => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            StreamOp::Oob { byte, delay_ms } => {
                send_oob(stream, byte)?;
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn send_oob(stream: &TcpStream, byte: u8) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let rc = unsafe { libc::send(fd, (&byte as *const u8).cast(), 1, libc::MSG_OOB) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn send_oob(stream: &TcpStream, byte: u8) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const MSG_OOB: i32 = 0x1;
    #[link(name = "ws2_32")]
    extern "system" {
        fn send(s: usize, buf: *const i8, len: i32, flags: i32) -> i32;
    }
    let socket = stream.as_raw_socket() as usize;
    let rc = unsafe { send(socket, (&byte as *const u8).cast(), 1, MSG_OOB) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
fn send_oob(_stream: &TcpStream, _byte: u8) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OOB is unsupported",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_window_clamp(stream: &TcpStream, clamp: u32) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let value = clamp as libc::c_int;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_window_clamp(_stream: &TcpStream, _clamp: u32) {}

#[cfg(unix)]
fn set_mss(stream: &TcpStream, bytes: u16) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let value = bytes as libc::c_int;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(unix))]
fn set_mss(_stream: &TcpStream, _bytes: u16) {}
