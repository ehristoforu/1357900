use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mimify_core::{
    classify_payload, Engine, FlowCache, FlowKey, Proto, RuleMode, Stats, TransportKind,
};
use mimify_proto::{IpPacket, TransportProto};
use thiserror::Error;

use crate::planner::{plan_packet, PacketDecision};

fn packet_hash(raw: &[u8]) -> u64 {
    let mut hash = 1469598103934665603u64;
    for byte in raw {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(1099511628211);
    }
    hash
}

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("invalid packet backend state: {0}")]
    Invalid(String),
    #[error("engine error: {0}")]
    Engine(#[from] mimify_core::MimifyError),
}

#[derive(Clone)]
pub struct PacketConfig {
    pub engine: Arc<Engine>,
    pub stats: Arc<Stats>,
    pub queue_num: u16,
    pub mark: u32,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub tcp_ranges: Vec<(u16, u16)>,
    pub udp_ranges: Vec<(u16, u16)>,
    pub game_filter: bool,
    pub defrag_gso: bool,
    pub exclude_cidrs: Vec<String>,
    pub interface: Option<String>,
    pub forced_strategy: Option<String>,
}

impl PacketConfig {
    pub fn new(engine: Arc<Engine>, stats: Arc<Stats>) -> Self {
        Self {
            engine,
            stats,
            queue_num: 200,
            mark: 0x4000_0000,
            tcp_ports: vec![80, 443, 2053, 2083, 2087, 2096, 8443],
            udp_ports: vec![443, 3478, 5349],
            tcp_ranges: Vec::new(),
            udp_ranges: Vec::new(),
            game_filter: false,
            defrag_gso: false,
            exclude_cidrs: Vec::new(),
            interface: None,
            forced_strategy: None,
        }
    }

    pub fn accepts_port(&self, proto: TransportProto, port: u16) -> bool {
        let (ports, ranges) = match proto {
            TransportProto::Tcp => (&self.tcp_ports, &self.tcp_ranges),
            TransportProto::Udp => (&self.udp_ports, &self.udp_ranges),
        };
        if ports.contains(&port) {
            return true;
        }
        if ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
        {
            return true;
        }
        self.game_filter && is_game_port(proto, port)
    }

    pub fn tcp_port_specs(&self) -> Vec<String> {
        port_specs(
            &self.tcp_ports,
            &self.tcp_ranges,
            self.game_filter,
            TransportProto::Tcp,
        )
    }

    pub fn udp_port_specs(&self) -> Vec<String> {
        port_specs(
            &self.udp_ports,
            &self.udp_ranges,
            self.game_filter,
            TransportProto::Udp,
        )
    }
}

const GAME_TCP_PORTS: &[u16] = &[3074, 3658, 3659, 4379, 27036];
const GAME_TCP_RANGES: &[(u16, u16)] = &[(27014, 27050)];
const GAME_UDP_PORTS: &[u16] = &[3074, 3478, 3479, 3480, 3658, 3659, 4379, 4380, 27036];
const GAME_UDP_RANGES: &[(u16, u16)] = &[(27000, 27031), (27015, 27030)];

fn is_game_port(proto: TransportProto, port: u16) -> bool {
    match proto {
        TransportProto::Tcp => {
            GAME_TCP_PORTS.contains(&port)
                || GAME_TCP_RANGES
                    .iter()
                    .any(|(start, end)| port >= *start && port <= *end)
        }
        TransportProto::Udp => {
            GAME_UDP_PORTS.contains(&port)
                || GAME_UDP_RANGES
                    .iter()
                    .any(|(start, end)| port >= *start && port <= *end)
        }
    }
}

fn port_specs(
    ports: &[u16],
    ranges: &[(u16, u16)],
    game: bool,
    proto: TransportProto,
) -> Vec<String> {
    let mut specs: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
    for (start, end) in ranges {
        specs.push(format!("{start}-{end}"));
    }
    if game {
        let (extra_ports, extra_ranges) = match proto {
            TransportProto::Tcp => (GAME_TCP_PORTS, GAME_TCP_RANGES),
            TransportProto::Udp => (GAME_UDP_PORTS, GAME_UDP_RANGES),
        };
        for port in extra_ports {
            let value = port.to_string();
            if !specs.contains(&value) {
                specs.push(value);
            }
        }
        for (start, end) in extra_ranges {
            let value = format!("{start}-{end}");
            if !specs.contains(&value) {
                specs.push(value);
            }
        }
    }
    specs.sort();
    specs.dedup();
    specs
}

pub struct PacketEngine {
    pub config: PacketConfig,
    flows: Mutex<FlowCache>,
    plan_cache: Mutex<HashMap<u64, (std::time::Instant, PacketDecision)>>,
}

impl PacketEngine {
    pub fn new(config: PacketConfig) -> Self {
        Self {
            config,
            flows: Mutex::new(FlowCache::new(4096)),
            plan_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn decide(&self, raw: &[u8]) -> Result<Option<PacketDecision>, PacketError> {
        let Some(packet) = IpPacket::parse(raw) else {
            return Ok(None);
        };
        let proto = packet.proto();
        let (src_port, dst_port) = packet.ports();
        if !self.config.accepts_port(proto, dst_port) {
            return Ok(None);
        }
        let payload = packet.payload();
        if payload.is_empty() {
            return Ok(None);
        }
        let cache_key = packet_hash(raw);
        if let Ok(mut cache) = self.plan_cache.lock() {
            if let Some((stored, plan)) = cache.get(&cache_key) {
                if stored.elapsed() < Duration::from_secs(60) {
                    return Ok(Some(plan.clone()));
                }
                cache.remove(&cache_key);
            }
        }
        let transport = match proto {
            TransportProto::Tcp => TransportKind::Tcp,
            TransportProto::Udp => TransportKind::Udp,
        };
        let key = FlowKey {
            transport,
            client: SocketAddr::new(packet.src, src_port),
            server: SocketAddr::new(packet.dst, dst_port),
        };
        {
            let mut flows = self
                .flows
                .lock()
                .map_err(|_| PacketError::Invalid("flow lock poisoned".into()))?;
            flows.prune(Duration::from_secs(120));
            if flows.get(&key).is_some() {
                return Ok(None);
            }
        }
        let classification = classify_payload(payload);
        let host = classification.host.as_deref();
        let payload_proto = classification.kind.or(match proto {
            TransportProto::Tcp => Some(Proto::Tcp),
            TransportProto::Udp => Some(Proto::Udp),
        });
        let decision = if let Some(id) = &self.config.forced_strategy {
            self.config.engine.select_in_strategy_with_payload(
                id,
                host,
                Some(packet.dst),
                transport,
                dst_port,
                payload_proto,
                RuleMode::Packet,
                payload,
            )?
        } else {
            self.config.engine.select_with_payload(
                host,
                Some(packet.dst),
                transport,
                dst_port,
                payload_proto,
                RuleMode::Packet,
                payload,
            )?
        };
        let Some(decision) = decision else {
            return Ok(None);
        };
        let plan = plan_packet(&self.config.engine, &decision.rule, host, raw)?;
        if let Some(plan) = plan {
            if !plan.is_noop() {
                let mut flows = self
                    .flows
                    .lock()
                    .map_err(|_| PacketError::Invalid("flow lock poisoned".into()))?;
                flows.insert(key, decision);
                if let Ok(mut cache) = self.plan_cache.lock() {
                    if cache.len() >= 512 {
                        cache.clear();
                    }
                    cache.insert(cache_key, (std::time::Instant::now(), plan.clone()));
                }
            }
            if !plan.emits.is_empty() {
                self.config
                    .stats
                    .fake_packets
                    .fetch_add(plan.emits.len() as u64, Ordering::Relaxed);
            }
            if plan.accept_original {
                self.config.stats.accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                self.config.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(Some(plan));
        }
        Ok(None)
    }
}

pub fn run_packet_engine(
    config: PacketConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), PacketError> {
    let engine = Arc::new(PacketEngine::new(config));
    #[cfg(target_os = "linux")]
    {
        crate::linux::run(engine, shutdown)
    }
    #[cfg(windows)]
    {
        crate::windows::run(engine, shutdown)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (engine, shutdown);
        Err(PacketError::Unsupported(
            "packet mode is supported on Linux (NFQUEUE) and Windows (WinDivert) only".into(),
        ))
    }
}
