use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(not(unix))]
type RawFd = i32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mimify_core::{classify_payload, Engine, Proto, RuleMode, Stats, TransportKind};
use mimify_proto::{IpPacket, TcpPacket, Transport, TransportProto, UdpPacket};
use mimify_userspace::{build_stream_plan, connect_protected, send_plan, ProtectHook};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as SmolTcpSocket, SocketBuffer as SmolSocketBuffer, State as SmolTcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

pub mod dns;

const SMOL_TCP_BUF_BYTES: usize = 131_072;
const FLOW_CHANNEL_DEPTH: usize = 128;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

pub const VIRTUAL_DNS_V4: Ipv4Addr = Ipv4Addr::new(10, 111, 222, 1);
pub const VIRTUAL_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1111, 0, 0, 0, 0, 0, 1);
pub const TUN_CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 111, 222, 2);
pub const TUN_CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x1111, 0, 0, 0, 0, 0, 2);

#[derive(Debug, Error)]
pub enum TunError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid tun fd: {0}")]
    InvalidFd(i32),
    #[error("unsupported on this platform")]
    Unsupported,
}

#[derive(Clone)]
pub struct TunConfig {
    pub engine: Arc<Engine>,
    pub stats: Arc<Stats>,
    pub protect: Option<ProtectHook>,
    pub dns_upstreams: Vec<SocketAddr>,
    pub drop_quic: bool,
    pub mtu: usize,
    pub forced_strategy: Option<String>,
    pub udp_fake: bool,
    pub udp_fake_repeats: u8,
    pub udp_fake_payload: String,
    pub dns_mode: String,
    pub doh_url: String,
    pub dot_server: String,
    pub quic_upgrade: bool,
    pub strategy_slot: Option<Arc<Mutex<Option<String>>>>,
    pub max_tcp_flows: usize,
    pub max_udp_flows: usize,
}

impl TunConfig {
    pub fn new(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            stats: Arc::new(Stats::default()),
            protect: None,
            dns_upstreams: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ],
            drop_quic: true,
            mtu: 1500,
            forced_strategy: None,
            udp_fake: false,
            udp_fake_repeats: 2,
            udp_fake_payload: "stun_binding".to_owned(),
            dns_mode: "udp".to_owned(),
            doh_url: "https://1.1.1.1/dns-query".to_owned(),
            dot_server: "1.1.1.1:853".to_owned(),
            quic_upgrade: false,
            strategy_slot: None,
            max_tcp_flows: 1024,
            max_udp_flows: 128,
        }
    }
}

struct Session {
    runtime: tokio::runtime::Runtime,
    stop: Arc<AtomicBool>,
    task: JoinHandle<()>,
    strategy: Arc<Mutex<Option<String>>>,
}

pub struct TunController {
    session: Mutex<Option<Session>>,
}

impl Default for TunController {
    fn default() -> Self {
        Self::new()
    }
}

impl TunController {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    #[cfg(unix)]
    pub fn start(&self, tun_fd: RawFd, mut config: TunConfig) -> Result<(), TunError> {
        if tun_fd < 0 {
            return Err(TunError::InvalidFd(tun_fd));
        }
        self.stop();
        let dup_fd = unsafe { libc::dup(tun_fd) };
        if dup_fd < 0 {
            return Err(TunError::Io(io::Error::last_os_error()));
        }
        let strategy = Arc::new(Mutex::new(config.forced_strategy.clone()));
        config.strategy_slot = Some(Arc::clone(&strategy));
        let stop = Arc::new(AtomicBool::new(false));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("mimify-tun")
            .enable_all()
            .build()?;
        let stop_clone = Arc::clone(&stop);
        let task = runtime.spawn(run_tun(dup_fd, config, stop_clone));
        *self.session.lock().unwrap() = Some(Session {
            runtime,
            stop,
            task,
            strategy,
        });
        Ok(())
    }

    pub fn update_strategy(&self, strategy: Option<String>) -> bool {
        let guard = self.session.lock().unwrap();
        let Some(session) = guard.as_ref() else {
            return false;
        };
        match session.strategy.lock() {
            Ok(mut slot) => {
                *slot = strategy;
                true
            }
            Err(_) => false,
        }
    }

    #[cfg(not(unix))]
    pub fn start(&self, _tun_fd: RawFd, _config: TunConfig) -> Result<(), TunError> {
        Err(TunError::Unsupported)
    }

    pub fn stop(&self) {
        let session = self.session.lock().unwrap().take();
        if let Some(mut session) = session {
            session.stop.store(true, Ordering::Release);
            session.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(800), &mut session.task).await;
            });
            session.runtime.shutdown_timeout(Duration::from_millis(200));
        }
    }

    pub fn is_running(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }
}

impl Drop for TunController {
    fn drop(&mut self) {
        self.stop();
    }
}

struct QueuePhyDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl QueuePhyDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(1280, 9000),
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for QueuePhyDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx_queue.pop_front()?;
        Some((VecRxToken(packet), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct FlowBridge {
    dst_addr: SocketAddr,
    upstream_spawned: bool,
    up_tx: Option<mpsc::Sender<Vec<u8>>>,
    down_rx: Option<mpsc::Receiver<Vec<u8>>>,
    pending_down: Option<(Vec<u8>, usize)>,
    upstream_eof: bool,
    failed: Arc<AtomicBool>,
}

#[cfg(unix)]
async fn run_tun(raw_fd: RawFd, config: TunConfig, stop: Arc<AtomicBool>) {
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = std::os::fd::AsRawFd::as_raw_fd(&owned);
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let stop_reader = Arc::clone(&stop);
    let reader = thread::spawn(move || {
        let mut buffer = vec![0u8; 65_535];
        while !stop_reader.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
            if rc <= 0 {
                continue;
            }
            if pfd.revents & libc::POLLIN == 0 {
                continue;
            }
            let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if n > 0 && in_tx.send(buffer[..n as usize].to_vec()).is_err() {
                break;
            } else if n == 0 {
                break;
            }
        }
    });
    let stop_writer = Arc::clone(&stop);
    let writer = thread::spawn(move || {
        while !stop_writer.load(Ordering::Relaxed) {
            match out_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(packet) => {
                    let mut offset = 0usize;
                    while offset < packet.len() && !stop_writer.load(Ordering::Relaxed) {
                        let n = unsafe {
                            libc::write(fd, packet[offset..].as_ptr().cast(), packet.len() - offset)
                        };
                        if n > 0 {
                            offset += n as usize;
                        } else {
                            let err = io::Error::last_os_error();
                            if err.kind() != io::ErrorKind::WouldBlock
                                && err.kind() != io::ErrorKind::Interrupted
                            {
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut phy = QueuePhyDevice::new(config.mtu);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x4d49_4d49_4659_0001;
    let boot = std::time::Instant::now();
    let smol_now = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);
    let mut iface = Interface::new(iface_cfg, &mut phy, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smolt_v4(VIRTUAL_DNS_V4)), 32));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(smolt_v6(VIRTUAL_DNS_V6)), 128));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(smolt_v4(VIRTUAL_DNS_V4));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(smolt_v6(VIRTUAL_DNS_V6));
    let mut sockets = SocketSet::new(Vec::with_capacity(128));
    let mut flows: HashMap<SocketHandle, FlowBridge> = HashMap::new();
    let mut udp_nat: HashMap<(IpAddr, u16, IpAddr, u16), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let wakeup = Arc::new(Notify::new());
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let _ = iface.poll(smol_now(), &mut phy, &mut sockets);
        service_flows(&mut sockets, &mut flows, &config, Arc::clone(&wakeup));
        let _ = iface.poll(smol_now(), &mut phy, &mut sockets);
        while let Some(packet) = phy.tx_queue.pop_front() {
            let _ = out_tx.send(packet);
        }
        let poll_delay = iface
            .poll_delay(smol_now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(10))
            .min(Duration::from_millis(20));
        let now = smol_now();
        tokio::select! {
            _ = wakeup.notified() => {}
            maybe = in_rx.recv() => {
                if let Some(packet) = maybe {
                    handle_tun_packet(
                        packet,
                        now,
                        &mut phy,
                        &mut iface,
                        &mut sockets,
                        &mut flows,
                        &config,
                        &raw_tx,
                        &mut udp_nat,
                    ).await;
                } else {
                    break;
                }
            }
            maybe = raw_rx.recv() => {
                if let Some(packet) = maybe {
                    let _ = out_tx.send(packet);
                }
            }
            _ = tokio::time::sleep(poll_delay) => {}
        }
    }
    stop.store(true, Ordering::Release);
    let _ = writer.join();
    let _ = reader.join();
    drop(owned);
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_tun_packet(
    packet: Vec<u8>,
    now: SmolInstant,
    phy: &mut QueuePhyDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, FlowBridge>,
    config: &TunConfig,
    raw_tx: &mpsc::UnboundedSender<Vec<u8>>,
    udp_nat: &mut HashMap<(IpAddr, u16, IpAddr, u16), mpsc::Sender<Vec<u8>>>,
) {
    let Some(parsed) = IpPacket::parse(&packet) else {
        return;
    };
    match parsed.proto() {
        TransportProto::Tcp => {
            if let Some(tcp) = parsed.tcp() {
                let is_syn = tcp.flags & 0x02 != 0 && tcp.flags & 0x10 == 0;
                if is_syn && flows.len() < config.max_tcp_flows {
                    ensure_socket(&parsed, tcp, iface, sockets, flows);
                }
            }
            phy.rx_queue.push_back(packet);
            let _ = iface.poll(now, phy, sockets);
        }
        TransportProto::Udp => {
            let (src_port, dst_port) = parsed.ports();
            let payload = parsed.payload().to_vec();
            if payload.is_empty() {
                return;
            }
            if dst_port == 53 {
                let dns_config = dns::SmartDnsConfig {
                    mode: config.dns_mode.clone(),
                    doh_url: config.doh_url.clone(),
                    dot_server: config.dot_server.clone(),
                    upstreams: config.dns_upstreams.clone(),
                };
                let protect = config.protect.clone();
                let query = payload;
                let raw = raw_tx.clone();
                let client_ip = parsed.src;
                let client_port = src_port;
                let dns_ip = parsed.dst;
                let dns_port = dst_port;
                tokio::spawn(async move {
                    if let Some(response) =
                        dns::resolve(query, dns_config, protect, DNS_TIMEOUT).await
                    {
                        let reply =
                            build_udp_packet(dns_ip, dns_port, client_ip, client_port, response);
                        let _ = raw.send(reply);
                    }
                });
                return;
            }
            if dst_port == 443 && config.drop_quic {
                config.stats.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let key = (parsed.src, src_port, parsed.dst, dst_port);
            let sender = udp_nat.get(&key).filter(|s| !s.is_closed()).cloned();
            if let Some(sender) = sender {
                let _ = sender.try_send(payload);
            } else if udp_nat.len() < config.max_udp_flows {
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
                let raw = raw_tx.clone();
                let protect = config.protect.clone();
                let dst = SocketAddr::new(parsed.dst, dst_port);
                let src_ip = parsed.src;
                let src_p = src_port;
                let dst_ip = parsed.dst;
                let dst_p = dst_port;
                let fake_packets = if config.udp_fake {
                    let vars = mimify_payloads::PayloadVars {
                        host: Some(parsed.dst.to_string()),
                        sni: None,
                        len: None,
                    };
                    let base = config
                        .engine
                        .payloads()
                        .resolve(&config.udp_fake_payload, &vars, &toml::Table::new())
                        .unwrap_or_else(|_| vec![0u8; 32]);
                    let repeats = config.udp_fake_repeats.clamp(1, 16) as usize;
                    let mut list = Vec::with_capacity(repeats);
                    for _ in 0..repeats {
                        list.push(base.clone());
                    }
                    list
                } else {
                    Vec::new()
                };
                let mut fake_packets = fake_packets;
                if dst_port == 443 && config.quic_upgrade && !config.drop_quic {
                    let vars = mimify_payloads::PayloadVars {
                        host: Some(parsed.dst.to_string()),
                        sni: Some(parsed.dst.to_string()),
                        len: None,
                    };
                    if let Ok(upgrade) = config.engine.payloads().resolve(
                        "quic_initial_v2",
                        &vars,
                        &toml::Table::new(),
                    ) {
                        fake_packets.push(upgrade);
                    }
                }
                tokio::spawn(async move {
                    let Ok(socket) = udp_connect_protected(dst, protect).await else {
                        return;
                    };
                    for fake in &fake_packets {
                        let _ = socket.send(fake).await;
                    }
                    if socket.send(&payload).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            maybe = rx.recv() => {
                                match maybe {
                                    Some(data) => {
                                        if socket.send(&data).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => break,
                                }
                            }
                            result = tokio::time::timeout(UDP_IDLE_TIMEOUT, socket.recv(&mut buf)) => {
                                match result {
                                    Ok(Ok(n)) if n > 0 => {
                                        let packet = build_udp_packet(dst_ip, dst_p, src_ip, src_p, buf[..n].to_vec());
                                        if raw.send(packet).is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                });
                let _ = tx.try_send(payload);
                udp_nat.insert(key, tx);
            }
        }
    }
}

#[cfg(unix)]
fn ensure_socket(
    parsed: &IpPacket,
    tcp: &TcpPacket,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, FlowBridge>,
) {
    let smol_dst = to_smol_ip(parsed.dst);
    let smol_src = to_smol_ip(parsed.src);
    let matches_existing = flows.keys().any(|handle| {
        let socket = sockets.get::<SmolTcpSocket>(*handle);
        if socket.state() == SmolTcpState::Listen {
            socket.listen_endpoint().addr == Some(smol_dst)
                && socket.listen_endpoint().port == tcp.dst_port
        } else {
            socket
                .local_endpoint()
                .map(|l| l.addr == smol_dst && l.port == tcp.dst_port)
                .unwrap_or(false)
                && socket
                    .remote_endpoint()
                    .map(|r| r.addr == smol_src && r.port == tcp.src_port)
                    .unwrap_or(false)
        }
    });
    if matches_existing {
        return;
    }
    let rx_buffer = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
    let tx_buffer = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
    let mut socket = SmolTcpSocket::new(rx_buffer, tx_buffer);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_timeout(Some(SmolDuration::from_secs(60)));
    if socket.listen((smol_dst, tcp.dst_port)).is_ok() {
        let handle = sockets.add(socket);
        flows.insert(
            handle,
            FlowBridge {
                dst_addr: SocketAddr::new(parsed.dst, tcp.dst_port),
                upstream_spawned: false,
                up_tx: None,
                down_rx: None,
                pending_down: None,
                upstream_eof: false,
                failed: Arc::new(AtomicBool::new(false)),
            },
        );
        let _ = iface;
    }
}

#[cfg(unix)]
fn ensure_socket(
    parsed: &ProtoIpPacket,
    tcp: &TcpPacket,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, FlowBridge>,
    _now: SmolInstant,
) {
    let smol_dst = to_smol_ip(parsed.dst);
    let smol_src = to_smol_ip(parsed.src);
    let matches_existing = flows.keys().any(|handle| {
        let socket = sockets.get::<SmolTcpSocket>(*handle);
        if socket.state() == SmolTcpState::Listen {
            socket.listen_endpoint().addr == Some(smol_dst)
                && socket.listen_endpoint().port == tcp.dst_port
        } else {
            socket
                .local_endpoint()
                .map(|l| l.addr == smol_dst && l.port == tcp.dst_port)
                .unwrap_or(false)
                && socket
                    .remote_endpoint()
                    .map(|r| r.addr == smol_src && r.port == tcp.src_port)
                    .unwrap_or(false)
        }
    });
    if matches_existing {
        return;
    }
    let rx_buffer = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
    let tx_buffer = SmolSocketBuffer::new(vec![0u8; SMOL_TCP_BUF_BYTES]);
    let mut socket = SmolTcpSocket::new(rx_buffer, tx_buffer);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_timeout(Some(SmolDuration::from_secs(60)));
    if let Ok(()) = socket.listen((smol_dst, tcp.dst_port)) {
        let handle = sockets.add(socket);
        flows.insert(
            handle,
            FlowBridge {
                dst_addr: SocketAddr::new(parsed.dst, tcp.dst_port),
                upstream_spawned: false,
                up_tx: None,
                down_rx: None,
                pending_down: None,
                upstream_eof: false,
                failed: Arc::new(AtomicBool::new(false)),
            },
        );
        let _ = iface;
    }
}

fn service_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, FlowBridge>,
    config: &TunConfig,
    wakeup: Arc<Notify>,
) {
    let mut remove = Vec::new();
    for (handle, flow) in flows.iter_mut() {
        let socket = sockets.get_mut::<SmolTcpSocket>(*handle);
        match socket.state() {
            SmolTcpState::Closed => {
                remove.push(*handle);
                continue;
            }
            SmolTcpState::Listen | SmolTcpState::SynReceived => {}
            _ => {
                if !flow.upstream_spawned {
                    flow.upstream_spawned = true;
                    let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_DEPTH);
                    let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_DEPTH);
                    flow.up_tx = Some(up_tx);
                    flow.down_rx = Some(down_rx);
                    let dst_addr = flow.dst_addr;
                    let failed = Arc::clone(&flow.failed);
                    let engine = Arc::clone(&config.engine);
                    let stats = Arc::clone(&config.stats);
                    let protect = config.protect.clone();
                    let forced_strategy = config.forced_strategy.clone();
                    let strategy_slot = config.strategy_slot.clone();
                    let wake = Arc::clone(&wakeup);
                    tokio::spawn(async move {
                        if let Err(_e) = run_upstream_task(
                            dst_addr,
                            up_rx,
                            down_tx,
                            engine,
                            stats,
                            protect,
                            forced_strategy,
                            strategy_slot,
                        )
                        .await
                        {
                            failed.store(true, Ordering::Release);
                        }
                        wake.notify_one();
                    });
                }
            }
        }
        let socket = sockets.get_mut::<SmolTcpSocket>(*handle);
        if socket.can_recv() {
            if let Some(up_tx) = flow.up_tx.as_ref() {
                while socket.can_recv() && up_tx.capacity() > 0 {
                    let mut chunk = Vec::new();
                    let _ = socket.recv(|slice| {
                        let take = slice.len().min(32 * 1024);
                        chunk.extend_from_slice(&slice[..take]);
                        (take, ())
                    });
                    if chunk.is_empty() {
                        break;
                    }
                    if up_tx.try_send(chunk).is_err() {
                        break;
                    }
                }
            }
        }
        if !socket.may_recv() && flow.up_tx.is_some() {
            flow.up_tx = None;
        }
        if socket.can_send() {
            loop {
                if let Some((chunk, offset)) = flow.pending_down.as_mut() {
                    if *offset < chunk.len() {
                        match socket.send_slice(&chunk[*offset..]) {
                            Ok(written) if written > 0 => *offset += written,
                            _ => break,
                        }
                    }
                    if *offset >= chunk.len() {
                        flow.pending_down = None;
                    } else {
                        break;
                    }
                }
                let next = flow.down_rx.as_mut().map(|rx| rx.try_recv());
                match next {
                    Some(Ok(chunk)) if !chunk.is_empty() => {
                        flow.pending_down = Some((chunk, 0));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(mpsc::error::TryRecvError::Empty)) | None => break,
                    Some(Err(mpsc::error::TryRecvError::Disconnected)) => {
                        flow.upstream_eof = true;
                        flow.down_rx = None;
                        break;
                    }
                }
            }
        }
        if flow.failed.load(Ordering::Acquire) {
            socket.abort();
            continue;
        }
        if flow.upstream_eof && flow.pending_down.is_none() {
            socket.close();
            flow.upstream_eof = false;
        }
    }
    for handle in remove {
        flows.remove(&handle);
        sockets.remove(handle);
    }
}

async fn run_upstream_task(
    dst: SocketAddr,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    engine: Arc<Engine>,
    stats: Arc<Stats>,
    protect: Option<ProtectHook>,
    forced_strategy: Option<String>,
    strategy_slot: Option<Arc<Mutex<Option<String>>>>,
) -> Result<(), io::Error> {
    let Some(first_chunk) = up_rx.recv().await else {
        return Ok(());
    };
    let forced_strategy = match strategy_slot {
        Some(slot) => slot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or(forced_strategy),
        None => forced_strategy,
    };
    let mut initial = first_chunk;
    while !initial_complete(&initial) && initial.len() < 65_535 {
        match tokio::time::timeout(Duration::from_millis(60), up_rx.recv()).await {
            Ok(Some(chunk)) => initial.extend_from_slice(&chunk),
            _ => break,
        }
    }
    let mut stream = connect_protected(dst, protect, CONNECT_TIMEOUT).await?;
    let _ = stream.set_nodelay(true);
    let classification = classify_payload(&initial);
    let host = classification.host.clone();
    let port = dst.port();
    let decision = match forced_strategy.as_deref() {
        Some(strategy_id) => engine.select_in_strategy_with_payload(
            strategy_id,
            host.as_deref(),
            Some(dst.ip()),
            TransportKind::Tcp,
            port,
            classification.kind,
            RuleMode::Userspace,
            &initial,
        ),
        None => engine.select_with_payload(
            host.as_deref(),
            Some(dst.ip()),
            TransportKind::Tcp,
            port,
            classification.kind,
            RuleMode::Userspace,
            &initial,
        ),
    };
    let mut first_forwarded = false;
    match decision {
        Ok(Some(decision)) => {
            stats.accepted.fetch_add(1, Ordering::Relaxed);
            let plan = build_stream_plan(
                &decision.rule.steps,
                &initial,
                host.as_deref(),
                port,
                engine.payloads(),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            send_plan(&mut stream, plan).await?;
            first_forwarded = true;
            stats
                .bytes_up
                .fetch_add(initial.len() as u64, Ordering::Relaxed);
        }
        Ok(None) => {
            stats.passthrough.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            return Err(io::Error::new(io::ErrorKind::Other, error.to_string()));
        }
    }
    if !first_forwarded {
        stream.write_all(&initial).await?;
        stats
            .bytes_up
            .fetch_add(initial.len() as u64, Ordering::Relaxed);
    }
    let (mut reader, mut writer) = stream.into_split();
    let stats_up = Arc::clone(&stats);
    let stats_down = Arc::clone(&stats);
    let uplink = async {
        while let Some(chunk) = up_rx.recv().await {
            writer.write_all(&chunk).await?;
            stats_up
                .bytes_up
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        }
        let _ = writer.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let downlink = async {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            stats_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
            if down_tx.send(buffer[..n].to_vec()).await.is_err() {
                break;
            }
        }
        Ok::<(), io::Error>(())
    };
    let result = tokio::try_join!(uplink, downlink);
    result.map(|_| ())
}

fn initial_complete(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    if buf[0] == 0x16 {
        if buf.len() < 5 {
            return false;
        }
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        return buf.len() >= 5 + len;
    }
    let methods: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if methods.iter().any(|m| buf.starts_with(m)) {
        return buf.windows(4).any(|w| w == b"\r\n\r\n");
    }
    true
}

pub(crate) async fn udp_connect_protected(
    dst: SocketAddr,
    protect: Option<ProtectHook>,
) -> io::Result<tokio::net::UdpSocket> {
    let domain = if dst.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(hook) = protect {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if !hook(socket.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "protect failed",
                ));
            }
        }
    }
    let bind_addr: SocketAddr = if dst.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    socket.bind(&bind_addr.into())?;
    socket.connect(&dst.into())?;
    socket.set_nonblocking(true)?;
    let std_socket: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std_socket)
}

fn build_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: Vec<u8>,
) -> Vec<u8> {
    let packet = IpPacket {
        version: if src_ip.is_ipv4() { 4 } else { 6 },
        src: src_ip,
        dst: dst_ip,
        ttl: 64,
        tos: 0,
        flow_label: 0,
        id: fastrand::u16(..),
        frag_id: 0,
        df: false,
        mf: false,
        frag_offset: 0,
        v4_options: Vec::new(),
        transport: Transport::Udp(UdpPacket {
            src_port,
            dst_port,
            payload,
        }),
    };
    packet.to_bytes()
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(smolt_v4(v4)),
        IpAddr::V6(v6) => IpAddress::Ipv6(smolt_v6(v6)),
    }
}

fn smolt_v4(v4: Ipv4Addr) -> Ipv4Address {
    let o = v4.octets();
    Ipv4Address::new(o[0], o[1], o[2], o[3])
}

fn smolt_v6(v6: Ipv6Addr) -> Ipv6Address {
    let s = v6.segments();
    Ipv6Address::new(s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7])
}

pub fn virtual_dns_v4() -> Ipv4Addr {
    VIRTUAL_DNS_V4
}

pub fn virtual_dns_v6() -> Ipv6Addr {
    VIRTUAL_DNS_V6
}

pub fn tun_client_v4() -> Ipv4Addr {
    TUN_CLIENT_V4
}

pub fn tun_client_v6() -> Ipv6Addr {
    TUN_CLIENT_V6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_builder_roundtrips_ipv4_and_ipv6() {
        let v4 = build_udp_packet(
            IpAddr::V4(VIRTUAL_DNS_V4),
            53,
            IpAddr::V4(TUN_CLIENT_V4),
            40000,
            b"dns-response".to_vec(),
        );
        let parsed = IpPacket::parse(&v4).unwrap();
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.ports(), (53, 40000));
        assert_eq!(parsed.payload(), b"dns-response");

        let v6 = build_udp_packet(
            IpAddr::V6(VIRTUAL_DNS_V6),
            53,
            IpAddr::V6(TUN_CLIENT_V6),
            40001,
            b"v6".to_vec(),
        );
        let parsed = IpPacket::parse(&v6).unwrap();
        assert_eq!(parsed.version, 6);
        assert_eq!(parsed.ports(), (53, 40001));
        assert_eq!(parsed.payload(), b"v6");
    }

    #[test]
    fn tun_config_defaults_include_smart_dns_fields() {
        let engine = std::sync::Arc::new(Engine::load(None, None).unwrap());
        let config = TunConfig::new(engine);
        assert_eq!(config.dns_mode, "udp");
        assert!(config.doh_url.starts_with("https://"));
        assert!(config.dot_server.contains(":853"));
        assert!(!config.quic_upgrade);
    }
}
