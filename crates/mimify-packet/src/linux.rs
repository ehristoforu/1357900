use std::mem;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::backend::{PacketConfig, PacketEngine, PacketError};

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const NETLINK_NETFILTER: i32 = 12;
const IPPROTO_RAW: i32 = 255;
const IP_HDRINCL: i32 = 2;
const IPV6_HDRINCL: i32 = 36;
const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;
const SO_RCVTIMEO: i32 = 20;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLA_F_NESTED: u16 = 0x8000;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 20;
const NFQA_CFG_PARAMS: u16 = 21;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 22;
const NFQA_CFG_FLAGS: u16 = 24;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
const NF_ACCEPT: u32 = 1;
const NF_DROP: u32 = 0;

pub fn run(engine: Arc<PacketEngine>, shutdown: Arc<AtomicBool>) -> Result<(), PacketError> {
    let config = engine.config.clone();
    let _nft = NftGuard::apply(&config)?;
    let raw = RawSender::new(config.mark)?;
    let fd = open_netlink()?;
    configure_queue(fd, config.queue_num, config.defrag_gso)?;
    let mut buffer = vec![0u8; 65_536];
    while !shutdown.load(Ordering::Relaxed) {
        let len = match recv_netlink(fd, &mut buffer) {
            Ok(len) => len,
            Err(error) => {
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut
                    || error.kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                close_fd(fd);
                return Err(PacketError::Io(error));
            }
        };
        if len == 0 {
            continue;
        }
        handle_netlink_messages(&engine, &raw, fd, config.queue_num, &buffer[..len])?;
    }
    close_fd(fd);
    Ok(())
}

fn handle_netlink_messages(
    engine: &PacketEngine,
    raw: &RawSender,
    fd: i32,
    queue_num: u16,
    buffer: &[u8],
) -> Result<(), PacketError> {
    let mut offset = 0usize;
    while offset + 16 <= buffer.len() {
        let msg_len = u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
        if msg_len < 16 || offset + msg_len > buffer.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes(buffer[offset + 4..offset + 6].try_into().unwrap());
        let payload = &buffer[offset + 16..offset + msg_len];
        if msg_type == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) && payload.len() >= 4 {
            let attrs = &payload[4..];
            if let Some((packet_id, packet_data)) = parse_packet_attrs(attrs) {
                let decision = engine.decide(packet_data);
                match decision {
                    Ok(Some(plan)) => {
                        for emitted in &plan.emits {
                            raw.send(emitted)?;
                            if plan.delay_ms > 0 {
                                std::thread::sleep(Duration::from_millis(plan.delay_ms));
                            }
                        }
                        let verdict = if plan.accept_original {
                            if plan.delay_ms > 0 {
                                std::thread::sleep(Duration::from_millis(plan.delay_ms));
                            }
                            NF_ACCEPT
                        } else {
                            NF_DROP
                        };
                        send_verdict(fd, queue_num, packet_id, verdict, None)?;
                    }
                    Ok(None) | Err(_) => {
                        send_verdict(fd, queue_num, packet_id, NF_ACCEPT, None)?;
                    }
                }
            }
        } else if msg_type == NLMSG_ERROR && payload.len() >= 4 {
            let _code = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
        }
        offset += align4(msg_len);
    }
    Ok(())
}

fn parse_packet_attrs(attrs: &[u8]) -> Option<(u32, &[u8])> {
    let mut offset = 0usize;
    let mut packet_id = None;
    let mut payload = None;
    while offset + 4 <= attrs.len() {
        let len = u16::from_ne_bytes(attrs[offset..offset + 2].try_into().ok()?) as usize;
        let attr_type_raw = u16::from_ne_bytes(attrs[offset + 2..offset + 4].try_into().ok()?);
        let attr_type = attr_type_raw & 0x3fff;
        if len < 4 || offset + len > attrs.len() {
            break;
        }
        let data = &attrs[offset + 4..offset + len];
        if attr_type == NFQA_PACKET_HDR && data.len() >= 4 {
            packet_id = Some(u32::from_be_bytes(data[0..4].try_into().ok()?));
        } else if attr_type == NFQA_PAYLOAD {
            payload = Some(data);
        }
        offset += align4(len);
    }
    Some((packet_id?, payload?))
}

fn send_verdict(
    fd: i32,
    queue_num: u16,
    packet_id: u32,
    verdict: u32,
    payload: Option<&[u8]>,
) -> Result<(), PacketError> {
    let mut attrs = Vec::new();
    let mut verdict_hdr = Vec::with_capacity(8);
    verdict_hdr.extend_from_slice(&verdict.to_be_bytes());
    verdict_hdr.extend_from_slice(&packet_id.to_be_bytes());
    push_attr(&mut attrs, NFQA_VERDICT_HDR, &verdict_hdr);
    if let Some(bytes) = payload {
        push_attr(&mut attrs, NFQA_PAYLOAD, bytes);
    }
    let mut body = Vec::new();
    body.push(0);
    body.push(0);
    body.extend_from_slice(&queue_num.to_be_bytes());
    body.extend_from_slice(&attrs);
    let message = build_nlmsg(
        (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
        NLM_F_REQUEST,
        0,
        &body,
    );
    send_netlink(fd, &message)
}

fn build_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = 16 + payload.len();
    let mut out = Vec::with_capacity(align4(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let len = (4 + data.len()) as u16;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&attr_type.to_ne_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn open_netlink() -> Result<i32, PacketError> {
    let fd = unsafe { libc::socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
    if fd < 0 {
        return Err(PacketError::Io(std::io::Error::last_os_error()));
    }
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 400_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            mem::size_of::<libc::timeval>() as u32,
        );
    }
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as u16;
    addr.nl_pid = 0;
    addr.nl_groups = 0;
    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        close_fd(fd);
        return Err(PacketError::Io(err));
    }
    Ok(fd)
}

fn close_fd(fd: i32) {
    unsafe {
        libc::close(fd);
    }
}

fn configure_queue(fd: i32, queue_num: u16, gso: bool) -> Result<(), PacketError> {
    let mut attrs = Vec::new();
    let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, 0];
    push_attr(&mut attrs, NFQA_CFG_CMD, &cmd);
    let mut params = Vec::new();
    params.extend_from_slice(&0xffffu32.to_be_bytes());
    params.push(NFQNL_COPY_PACKET);
    push_attr(&mut attrs, NFQA_CFG_PARAMS, &params);
    push_attr(&mut attrs, NFQA_CFG_QUEUE_MAXLEN, &4096u32.to_be_bytes());
    let flags: u32 = if gso { 1 | 4 } else { 1 };
    push_attr(&mut attrs, NFQA_CFG_FLAGS, &flags.to_be_bytes());
    let mut body = Vec::new();
    body.push(0);
    body.push(0);
    body.extend_from_slice(&queue_num.to_be_bytes());
    body.extend_from_slice(&attrs);
    let message = build_nlmsg(
        (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | 0x04,
        0,
        &body,
    );
    send_netlink(fd, &message)
}

fn send_netlink(fd: i32, message: &[u8]) -> Result<(), PacketError> {
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = AF_NETLINK as u16;
    addr.nl_pid = 0;
    addr.nl_groups = 0;
    let rc = unsafe {
        libc::sendto(
            fd,
            message.as_ptr().cast(),
            message.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if rc < 0 {
        return Err(PacketError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn recv_netlink(fd: i32, buffer: &mut [u8]) -> std::io::Result<usize> {
    let rc = unsafe {
        libc::recvfrom(
            fd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

struct RawSender {
    v4: i32,
    v6: i32,
}

impl RawSender {
    fn new(mark: u32) -> Result<Self, PacketError> {
        let v4 = open_raw(AF_INET, mark)?;
        let v6 = open_raw(AF_INET6, mark).unwrap_or(-1);
        Ok(Self { v4, v6 })
    }

    fn send(&self, packet: &[u8]) -> Result<(), PacketError> {
        if packet.is_empty() {
            return Ok(());
        }
        match packet[0] >> 4 {
            4 => {
                if packet.len() < 20 {
                    return Ok(());
                }
                let mut addr: libc::sockaddr_in = unsafe { mem::zeroed() };
                addr.sin_family = AF_INET as u16;
                addr.sin_port = 0;
                addr.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(packet[16..20].try_into().unwrap()),
                };
                let rc = unsafe {
                    libc::sendto(
                        self.v4,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&addr as *const libc::sockaddr_in).cast(),
                        mem::size_of::<libc::sockaddr_in>() as u32,
                    )
                };
                if rc < 0 {
                    Err(PacketError::Io(std::io::Error::last_os_error()))
                } else {
                    Ok(())
                }
            }
            6 => {
                if packet.len() < 40 {
                    return Ok(());
                }
                let mut addr: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                addr.sin6_family = AF_INET6 as u16;
                addr.sin6_port = 0;
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&packet[24..40]);
                addr.sin6_addr = libc::in6_addr { s6_addr: bytes };
                if self.v6 < 0 {
                    return Ok(());
                }
                let rc = unsafe {
                    libc::sendto(
                        self.v6,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&addr as *const libc::sockaddr_in6).cast(),
                        mem::size_of::<libc::sockaddr_in6>() as u32,
                    )
                };
                if rc < 0 {
                    Err(PacketError::Io(std::io::Error::last_os_error()))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }
}

impl Drop for RawSender {
    fn drop(&mut self) {
        close_fd(self.v4);
        if self.v6 >= 0 {
            close_fd(self.v6);
        }
    }
}

fn open_raw(domain: i32, mark_value: u32) -> Result<i32, PacketError> {
    let fd = unsafe { libc::socket(domain, SOCK_RAW, IPPROTO_RAW) };
    if fd < 0 {
        return Err(PacketError::Io(std::io::Error::last_os_error()));
    }
    let one: i32 = 1;
    unsafe {
        if domain == AF_INET {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_HDRINCL,
                (&one as *const i32).cast(),
                mem::size_of::<i32>() as u32,
            );
        } else {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_HDRINCL,
                (&one as *const i32).cast(),
                mem::size_of::<i32>() as u32,
            );
        }
        if mark_value != 0 {
            libc::setsockopt(
                fd,
                SOL_SOCKET,
                SO_MARK,
                (&mark_value as *const u32).cast(),
                mem::size_of::<u32>() as u32,
            );
        }
    }
    Ok(fd)
}

struct NftGuard;

impl NftGuard {
    fn apply(config: &PacketConfig) -> Result<Self, PacketError> {
        run_nft(&["delete", "table", "inet", "mimify"]).ok();
        run_nft(&["add", "table", "inet", "mimify"])?;
        run_nft(&[
            "add",
            "chain",
            "inet",
            "mimify",
            "post",
            "{ type filter hook postrouting priority mangle; }",
        ])?;
        let v4: Vec<&str> = config
            .exclude_cidrs
            .iter()
            .map(String::as_str)
            .filter(|cidr| !cidr.contains(':') && !cidr.is_empty())
            .collect();
        let v6: Vec<&str> = config
            .exclude_cidrs
            .iter()
            .map(String::as_str)
            .filter(|cidr| cidr.contains(':') && !cidr.is_empty())
            .collect();
        if !v4.is_empty() {
            run_nft(&[
                "add",
                "set",
                "inet",
                "mimify",
                "exclude4",
                "{ type ipv4_addr; flags interval; }",
            ])?;
            let elements = format!("{{ {} }}", v4.join(", "));
            run_nft(&["add", "element", "inet", "mimify", "exclude4", &elements])?;
        }
        if !v6.is_empty() {
            run_nft(&[
                "add",
                "set",
                "inet",
                "mimify",
                "exclude6",
                "{ type ipv6_addr; flags interval; }",
            ])?;
            let elements = format!("{{ {} }}", v6.join(", "));
            run_nft(&["add", "element", "inet", "mimify", "exclude6", &elements])?;
        }
        let iface = config
            .interface
            .as_ref()
            .map(|name| format!("oifname \"{name}\" "))
            .unwrap_or_default();
        let queue = config.queue_num;
        let guards: Vec<String> = if v4.is_empty() && v6.is_empty() {
            vec![iface.clone()]
        } else {
            let guard4 = if v4.is_empty() {
                format!("meta nfproto ipv4 {iface}")
            } else {
                format!("meta nfproto ipv4 ip daddr != @exclude4 {iface}")
            };
            let guard6 = if v6.is_empty() {
                format!("meta nfproto ipv6 {iface}")
            } else {
                format!("meta nfproto ipv6 ip6 daddr != @exclude6 {iface}")
            };
            vec![guard4, guard6]
        };
        let tcp_specs = config.tcp_port_specs();
        if !tcp_specs.is_empty() {
            let ports = format_ports(&tcp_specs);
            for guard in &guards {
                let rule = format!(
                    "meta mark == 0 {guard}tcp dport {{ {ports} }} ct original packets 1-10 queue num {queue} bypass"
                );
                run_nft(&["add", "rule", "inet", "mimify", "post", &rule])?;
            }
        }
        let udp_specs = config.udp_port_specs();
        if !udp_specs.is_empty() {
            let ports = format_ports(&udp_specs);
            for guard in &guards {
                let rule = format!(
                    "meta mark == 0 {guard}udp dport {{ {ports} }} ct original packets 1-6 queue num {queue} bypass"
                );
                run_nft(&["add", "rule", "inet", "mimify", "post", &rule])?;
            }
        }
        Ok(Self)
    }
}

impl Drop for NftGuard {
    fn drop(&mut self) {
        let _ = run_nft(&["delete", "table", "inet", "mimify"]);
    }
}

fn format_ports(ports: &[String]) -> String {
    ports.join(", ")
}

fn run_nft(args: &[&str]) -> Result<(), PacketError> {
    let output = Command::new("nft").args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(PacketError::Invalid(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

pub fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
