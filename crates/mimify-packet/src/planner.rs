use std::net::IpAddr;

use mimify_core::{
    make_payload_vars, CompiledRule, CompiledStep, Engine, FakeParams, Fool, HostFakeSplitParams,
    IpIdMode, MimifyError, PluginActionContext, PluginError, RuleMode, SplitParams,
};
use mimify_proto::http::parse_http_request;
use mimify_proto::{
    build_quic_initial, is_quic_initial, mutate_tls_client_hello, parse_tls_client_hello,
    replace_tls_sni, Dissection, IpPacket, PosSpec, TcpPacket, Transport, TransportProto,
    TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_FLAG_URG,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketDecision {
    pub emits: Vec<Vec<u8>>,
    pub accept_original: bool,
    pub delay_ms: u64,
}

impl PacketDecision {
    pub fn is_noop(&self) -> bool {
        self.emits.is_empty() && self.accept_original
    }
}

pub fn plan_packet(
    engine: &Engine,
    rule: &CompiledRule,
    host: Option<&str>,
    raw: &[u8],
) -> Result<Option<PacketDecision>, MimifyError> {
    let Some(parsed) = IpPacket::parse(raw) else {
        return Ok(None);
    };
    if parsed.version != 4 && parsed.version != 6 {
        return Ok(None);
    }
    let mut state = PlanState::new(parsed);
    for step in &rule.steps {
        apply_step(&mut state, step, host, engine)?;
    }
    Ok(Some(state.finish()))
}

struct PlanState {
    original: IpPacket,
    original_raw: Vec<u8>,
    tail: Option<IpPacket>,
    tail_modified: bool,
    emitted_before: Vec<Vec<u8>>,
    emitted_original: Vec<Vec<u8>>,
    replaced: bool,
    force_drop: bool,
    delay_ms: u64,
}

impl PlanState {
    fn new(original: IpPacket) -> Self {
        Self {
            original_raw: original.to_bytes(),
            original: original.clone(),
            tail: Some(original),
            tail_modified: false,
            emitted_before: Vec::new(),
            emitted_original: Vec::new(),
            replaced: false,
            force_drop: false,
            delay_ms: 0,
        }
    }

    fn finish(mut self) -> PacketDecision {
        let mut emits = std::mem::take(&mut self.emitted_before);
        let mut accept_original = false;
        if let Some(tail) = self.tail.take() {
            if self.tail_modified {
                emits.push(tail.to_bytes());
            } else if !self.force_drop {
                accept_original = true;
            }
        }
        emits.extend(std::mem::take(&mut self.emitted_original));
        if self.force_drop {
            accept_original = false;
        }
        PacketDecision {
            emits,
            accept_original,
            delay_ms: self.delay_ms,
        }
    }
}

fn apply_step(
    state: &mut PlanState,
    step: &CompiledStep,
    host: Option<&str>,
    engine: &Engine,
) -> Result<(), MimifyError> {
    match step {
        CompiledStep::Fake(params) => {
            let template = state.tail.clone().unwrap_or_else(|| state.original.clone());
            for _ in 0..params.repeats {
                let fake = build_fake_packet(&template, params, host, engine)?;
                state.emitted_before.push(fake);
            }
        }
        CompiledStep::MultiSplit(params) => {
            split_tail(state, params, false, host, engine)?;
        }
        CompiledStep::MultiDisorder(params) => {
            split_tail(state, params, true, host, engine)?;
        }
        CompiledStep::HostFakeSplit(params) => {
            host_fake_split(state, params, host, engine)?;
        }
        CompiledStep::SynData {
            payload,
            fake_host,
            fake_sni,
        } => {
            if let Some(tail) = state.tail.as_mut() {
                let is_syn = tail
                    .tcp()
                    .map(|tcp| tcp.flags & TCP_FLAG_SYN != 0)
                    .unwrap_or(false);
                if is_syn {
                    let vars = make_payload_vars(fake_host.as_deref(), fake_sni.as_deref(), None);
                    let bytes = engine
                        .payloads()
                        .resolve(payload, &vars, &toml::Table::new())?;
                    if let Some(tcp) = tail.tcp_mut() {
                        tcp.payload = bytes;
                        tcp.flags |= TCP_FLAG_PSH;
                    }
                    state.tail_modified = true;
                }
            }
        }
        CompiledStep::QuicFake {
            payload,
            repeats,
            ttl,
        } => {
            let template = state.tail.clone().unwrap_or_else(|| state.original.clone());
            let payload_name = payload.as_deref().unwrap_or("stun_binding");
            let vars = make_payload_vars(host, host, None);
            let bytes = engine
                .payloads()
                .resolve(payload_name, &vars, &toml::Table::new())?;
            for _ in 0..*repeats {
                let mut fake = template.clone();
                match &mut fake.transport {
                    Transport::Udp(udp) => udp.payload = bytes.clone(),
                    Transport::Tcp(tcp) => tcp.payload = bytes.clone(),
                }
                if let Some(ttl) = ttl {
                    fake.ttl = *ttl;
                }
                state.emitted_before.push(fake.to_bytes());
            }
        }
        CompiledStep::IpFrag { frag_size } => {
            if let Some(tail) = state.tail.take() {
                let fragments = tail
                    .ip_fragments(*frag_size)
                    .map_err(MimifyError::InvalidStrategy)?;
                state.emitted_original.extend(fragments);
                state.replaced = true;
            }
        }
        CompiledStep::WndSize { size, restore: _ } => {
            if let Some(tcp) = state.tail.as_mut().and_then(|tail| tail.tcp_mut()) {
                tcp.window = *size;
                state.tail_modified = true;
            }
        }
        CompiledStep::PacketOob { pos: _, byte: _ } => {
            if let Some(tcp) = state.tail.as_mut().and_then(|tail| tail.tcp_mut()) {
                tcp.flags |= TCP_FLAG_URG;
                tcp.urgent_ptr = 1;
                state.tail_modified = true;
            }
        }
        CompiledStep::Rst { ttl } => {
            let template = state.tail.take().unwrap_or_else(|| state.original.clone());
            let mut reset = template;
            if let Some(tcp) = reset.tcp_mut() {
                tcp.flags = TCP_FLAG_RST | TCP_FLAG_ACK;
                tcp.payload.clear();
                tcp.options.clear();
            }
            if let Some(ttl) = ttl {
                reset.ttl = *ttl;
            }
            state.emitted_original.push(reset.to_bytes());
            state.force_drop = true;
            state.replaced = true;
        }
        CompiledStep::Drop => {
            state.tail = None;
            state.force_drop = true;
            state.replaced = true;
        }
        CompiledStep::TtlSet { ttl } => {
            if let Some(tail) = state.tail.as_mut() {
                tail.ttl = *ttl;
                state.tail_modified = true;
            }
        }
        CompiledStep::IpId { mode, value } => {
            if let Some(tail) = state.tail.as_mut() {
                let id = match mode {
                    IpIdMode::Zero => 0,
                    IpIdMode::Random => fastrand::u16(..),
                    IpIdMode::Const => value.unwrap_or(0),
                };
                tail.id = id;
                tail.frag_id = id as u32;
                state.tail_modified = true;
            }
        }
        CompiledStep::QuicUpgrade {
            payload,
            repeats,
            ttl,
        } => {
            let template = state.tail.clone().unwrap_or_else(|| state.original.clone());
            let vars = make_payload_vars(host, host, None);
            let bytes = match payload {
                Some(name) => engine
                    .payloads()
                    .resolve(name, &vars, &toml::Table::new())?,
                None => build_quic_initial(0x6b33_43cf, &random_bytes(8), &random_bytes(4)),
            };
            for _ in 0..*repeats {
                let mut fake = template.clone();
                match &mut fake.transport {
                    Transport::Udp(udp) => udp.payload = bytes.clone(),
                    Transport::Tcp(tcp) => tcp.payload = bytes.clone(),
                }
                if let Some(ttl) = ttl {
                    fake.ttl = *ttl;
                }
                state.emitted_before.push(fake.to_bytes());
            }
        }
        CompiledStep::Plugin { name, params } => {
            let plugin = engine
                .payloads()
                .plugin()
                .ok_or_else(|| PluginError::NotFound(name.clone()))?;
            let template = state.tail.clone().unwrap_or_else(|| state.original.clone());
            let raw_packet = if state.tail.is_some() {
                state
                    .tail
                    .as_ref()
                    .map(|tail| tail.to_bytes())
                    .unwrap_or_else(|| state.original_raw.clone())
            } else {
                state.original_raw.clone()
            };
            let classification = mimify_core::classify_payload(template.payload());
            let proto_name = classification
                .kind
                .map(|k| format!("{k:?}").to_ascii_lowercase())
                .unwrap_or_else(|| match template.proto() {
                    TransportProto::Tcp => "tcp".to_owned(),
                    TransportProto::Udp => "udp".to_owned(),
                });
            let ctx = PluginActionContext {
                mode: RuleMode::Packet,
                host: host.map(str::to_owned),
                port: template.ports().1,
                proto: proto_name,
                payload: template.payload().to_vec(),
                raw_packet: Some(raw_packet),
                params: params.clone(),
            };
            let output = plugin.execute_action(name, &ctx)?;
            if output.drop_original {
                state.tail = None;
                state.replaced = true;
                state.force_drop = true;
                state.emitted_original.extend(output.chunks);
            } else if !output.chunks.is_empty() {
                state.emitted_before.extend(output.chunks);
            }
            if output.delay_ms > state.delay_ms {
                state.delay_ms = output.delay_ms;
            }
            let _ = output.low_ttl_first;
        }
        other => {
            return Err(MimifyError::InvalidStrategy(format!(
                "action {} is not available in packet mode",
                other.action_name()
            )));
        }
    }
    Ok(())
}

fn build_fake_packet(
    template: &IpPacket,
    params: &FakeParams,
    host: Option<&str>,
    engine: &Engine,
) -> Result<Vec<u8>, MimifyError> {
    let vars = make_payload_vars(
        params.fake_host.as_deref(),
        params.fake_sni.as_deref(),
        None,
    );
    let mut payload = engine
        .payloads()
        .resolve(&params.payload, &vars, &toml::Table::new())?;
    if !params.tls_mod.is_empty() {
        if let Some(mutated) = mutate_tls_client_hello(&payload, &params.tls_mod) {
            payload = mutated;
        }
    }
    let mut packet = template.clone();
    match &mut packet.transport {
        Transport::Tcp(tcp) => tcp.payload = payload,
        Transport::Udp(udp) => udp.payload = payload,
    }
    if let Some(ttl) = params.ttl {
        packet.ttl = ttl;
    } else if let Some(spec) = &params.autottl {
        packet.ttl = parse_autottl(spec)?;
    }
    let _ = host;
    let badsum = apply_fooling(&mut packet, &params.fooling);
    Ok(packet.to_bytes_with_checksum_fault(badsum))
}

fn apply_fooling(packet: &mut IpPacket, fooling: &[Fool]) -> bool {
    let mut badsum = false;
    for fool in fooling {
        match fool {
            Fool::Badsum => badsum = true,
            Fool::Badseq => {
                if let Some(tcp) = packet.tcp_mut() {
                    tcp.seq = tcp.seq.wrapping_sub(10_000);
                }
            }
            Fool::Badack => {
                if let Some(tcp) = packet.tcp_mut() {
                    tcp.ack = tcp.ack.wrapping_sub(10_000);
                }
            }
            Fool::Md5sig => {
                if let Some(tcp) = packet.tcp_mut() {
                    let mut option = vec![19u8, 18u8];
                    for _ in 0..16 {
                        option.push(fastrand::u8(..));
                    }
                    append_tcp_option(&mut tcp.options, &option);
                }
            }
            Fool::Ts => {
                if let Some(tcp) = packet.tcp_mut() {
                    if !shift_timestamp(&mut tcp.options) {
                        let tsval = 1u32.to_be_bytes();
                        let tsecr = 0u32.to_be_bytes();
                        let mut option = vec![8u8, 10u8];
                        option.extend_from_slice(&tsval);
                        option.extend_from_slice(&tsecr);
                        option.extend_from_slice(&[1, 1]);
                        append_tcp_option(&mut tcp.options, &option);
                    }
                }
            }
            Fool::IpFlags => {
                if matches!(packet.src, IpAddr::V4(_)) {
                    packet.df = true;
                }
            }
            Fool::Datanoack => {
                if let Some(tcp) = packet.tcp_mut() {
                    tcp.flags &= !TCP_FLAG_ACK;
                }
            }
        }
    }
    badsum
}

fn append_tcp_option(options: &mut Vec<u8>, option: &[u8]) {
    if options.len() + option.len() > 40 {
        options.clear();
    }
    options.extend_from_slice(option);
    while options.len() % 4 != 0 {
        options.push(1);
    }
}

fn shift_timestamp(options: &mut [u8]) -> bool {
    let mut i = 0usize;
    while i < options.len() {
        let kind = options[i];
        if kind == 0 {
            return false;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= options.len() {
            return false;
        }
        let len = options[i + 1] as usize;
        if len < 2 || i + len > options.len() {
            return false;
        }
        if kind == 8 && len == 10 && i + 6 <= options.len() {
            let value = u32::from_be_bytes([
                options[i + 2],
                options[i + 3],
                options[i + 4],
                options[i + 5],
            ]);
            let shifted = value.wrapping_sub(600_000);
            options[i + 2..i + 6].copy_from_slice(&shifted.to_be_bytes());
            return true;
        }
        i += len;
    }
    false
}

fn split_tail(
    state: &mut PlanState,
    params: &SplitParams,
    reverse: bool,
    host: Option<&str>,
    engine: &Engine,
) -> Result<(), MimifyError> {
    let Some(tail) = state.tail.take() else {
        return Ok(());
    };
    let Some(tcp) = tail.tcp() else {
        state.tail = Some(tail);
        return Ok(());
    };
    let payload = tcp.payload.clone();
    let cuts = resolve_positions(&params.pos, &payload)?;
    if cuts.is_empty() {
        state.tail = Some(tail);
        return Ok(());
    }
    let tcp_seq = tcp.seq;
    let mut out = Vec::new();
    if let Some(seqovl) = params.seqovl.filter(|v| *v > 0) {
        let seqovl = seqovl as usize;
        let pattern = resolve_pattern(params.seqovl_pattern.as_deref(), engine, host);
        let mut overlap_payload = pattern.unwrap_or_default();
        if overlap_payload.is_empty() {
            overlap_payload = vec![0u8; seqovl];
        }
        while overlap_payload.len() < seqovl {
            let copy = overlap_payload.clone();
            overlap_payload.extend_from_slice(&copy);
        }
        overlap_payload.truncate(seqovl);
        let mut overlap = tail.clone();
        if let Some(otcp) = overlap.tcp_mut() {
            otcp.payload = overlap_payload;
            otcp.seq = tcp_seq.wrapping_sub(seqovl as u32);
            otcp.flags |= TCP_FLAG_PSH;
        }
        out.push(overlap.to_bytes());
    }
    let mut starts = Vec::with_capacity(cuts.len() + 1);
    starts.push(0usize);
    starts.extend_from_slice(&cuts);
    let mut ends = cuts.clone();
    ends.push(payload.len());
    let mut segments = Vec::new();
    for (start, end) in starts.into_iter().zip(ends) {
        let mut segment = tail.clone();
        if let Some(seg_tcp) = segment.tcp_mut() {
            seg_tcp.payload = payload[start..end].to_vec();
            seg_tcp.seq = tcp_seq.wrapping_add(start as u32);
            seg_tcp.flags |= TCP_FLAG_PSH;
        }
        segments.push(segment.to_bytes());
    }
    if reverse {
        segments.reverse();
    }
    out.extend(segments);
    state.emitted_original.extend(out);
    state.replaced = true;
    state.tail_modified = false;
    if params.delay_ms > state.delay_ms {
        state.delay_ms = params.delay_ms;
    }
    Ok(())
}

fn host_fake_split(
    state: &mut PlanState,
    params: &HostFakeSplitParams,
    host: Option<&str>,
    engine: &Engine,
) -> Result<(), MimifyError> {
    let template = state.tail.clone().unwrap_or_else(|| state.original.clone());
    if let Some(fake_payload) = replace_payload_host(template.payload(), &params.fake_host) {
        let fake_params = FakeParams {
            payload: "raw".into(),
            fake_sni: None,
            fake_host: None,
            repeats: params.repeats,
            ttl: params.ttl,
            autottl: params.autottl.clone(),
            fooling: params.fooling.clone(),
            tls_mod: Vec::new(),
        };
        for _ in 0..params.repeats {
            let mut packet = template.clone();
            match &mut packet.transport {
                Transport::Tcp(tcp) => tcp.payload = fake_payload.clone(),
                Transport::Udp(udp) => udp.payload = fake_payload.clone(),
            }
            if let Some(ttl) = fake_params.ttl {
                packet.ttl = ttl;
            } else if let Some(spec) = &fake_params.autottl {
                packet.ttl = parse_autottl(spec)?;
            }
            let badsum = apply_fooling(&mut packet, &fake_params.fooling);
            state
                .emitted_before
                .push(packet.to_bytes_with_checksum_fault(badsum));
        }
    }
    if params.midhost && state.tail.is_some() {
        let split_params = SplitParams {
            pos: params.pos.clone(),
            seqovl: params.seqovl,
            seqovl_pattern: None,
            delay_ms: 0,
        };
        split_tail(state, &split_params, false, host, engine)?;
    }
    Ok(())
}

fn replace_payload_host(payload: &[u8], fake_host: &str) -> Option<Vec<u8>> {
    if parse_tls_client_hello(payload).is_some() {
        return replace_tls_sni(payload, fake_host);
    }
    if let Some(req) = parse_http_request(payload) {
        if let Some(range) = req.host_range {
            let mut out = Vec::with_capacity(payload.len());
            out.extend_from_slice(&payload[..range.start]);
            out.extend_from_slice(fake_host.as_bytes());
            out.extend_from_slice(&payload[range.end..]);
            return Some(out);
        }
    }
    None
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| fastrand::u8(..)).collect()
}

fn resolve_positions(pos: &[PosSpec], payload: &[u8]) -> Result<Vec<usize>, MimifyError> {
    let dissection = Dissection::from_payload(payload);
    let mut offsets = Vec::new();
    for spec in pos {
        let resolved = spec
            .resolve_all(&dissection, payload)
            .map_err(MimifyError::InvalidStrategy)?;
        for offset in resolved {
            if offset > 0 && offset < payload.len() {
                offsets.push(offset);
            }
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    Ok(offsets)
}

fn resolve_pattern(pattern: Option<&str>, engine: &Engine, host: Option<&str>) -> Option<Vec<u8>> {
    let pattern = pattern?;
    if let Some(hex) = pattern.strip_prefix("0x") {
        if hex.len() % 2 == 0 {
            let mut out = Vec::with_capacity(hex.len() / 2);
            let bytes = hex.as_bytes();
            let (pairs, _) = bytes.as_chunks::<2>();
            for pair in pairs {
                let hi = (pair[0] as char).to_digit(16)?;
                let lo = (pair[1] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
            }
            return Some(out);
        }
    }
    let vars = make_payload_vars(host, host, None);
    if let Ok(bytes) = engine
        .payloads()
        .resolve(pattern, &vars, &toml::Table::new())
    {
        return Some(bytes);
    }
    Some(pattern.as_bytes().to_vec())
}

pub fn parse_autottl(spec: &str) -> Result<u8, MimifyError> {
    let mut numbers = Vec::new();
    let mut current = String::new();
    for ch in spec.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            if let Ok(value) = current.parse::<u8>() {
                numbers.push(value);
            }
            current.clear();
        }
    }
    if !current.is_empty() {
        if let Ok(value) = current.parse::<u8>() {
            numbers.push(value);
        }
    }
    if numbers.is_empty() {
        return Err(MimifyError::InvalidStrategy(format!(
            "invalid autottl spec {spec:?}"
        )));
    }
    let value = if numbers.len() >= 2 {
        numbers[1]
    } else {
        numbers[0]
    };
    Ok(value.clamp(1, 64))
}

pub fn quic_initial_like(payload: &[u8]) -> bool {
    is_quic_initial(payload)
}

pub fn raw_ip_parts(raw: &[u8]) -> Option<(IpAddr, IpAddr, TransportProto, u16, u16)> {
    let packet = IpPacket::parse(raw)?;
    let (src_port, dst_port) = packet.ports();
    Some((packet.src, packet.dst, packet.proto(), src_port, dst_port))
}

pub fn template_tcp(seq: u32) -> TcpPacket {
    TcpPacket {
        src_port: 50000,
        dst_port: 443,
        seq,
        ack: 1,
        flags: TCP_FLAG_PSH | TCP_FLAG_ACK,
        window: 502,
        urgent_ptr: 0,
        options: Vec::new(),
        payload: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimify_core::TransportKind;
    use std::net::Ipv4Addr;

    fn sample_tls_packet() -> Vec<u8> {
        let payload = mimify_payloads::generate_builtin(
            "tls_clienthello_chrome",
            &mimify_payloads::PayloadVars {
                sni: Some("lab.example.com".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let packet = IpPacket {
            version: 4,
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(142, 250, 185, 46)),
            ttl: 64,
            tos: 0,
            flow_label: 0,
            id: 1,
            frag_id: 0,
            df: true,
            mf: false,
            frag_offset: 0,
            v4_options: Vec::new(),
            transport: Transport::Tcp(TcpPacket {
                src_port: 50000,
                dst_port: 443,
                seq: 1000,
                ack: 1,
                flags: TCP_FLAG_PSH | TCP_FLAG_ACK,
                window: 502,
                urgent_ptr: 0,
                options: Vec::new(),
                payload,
            }),
        };
        packet.to_bytes()
    }

    #[test]
    fn engine_loads_builtin_strategies() {
        let engine = Engine::load(None, None).unwrap();
        assert!(engine.strategy("packet-decoy-services").is_some());
        assert!(engine.strategy("userspace-balanced").is_some());
    }

    #[test]
    fn decoy_strategy_emits_fakes_and_replaces() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_tls_packet();
        let decision = engine
            .select(
                Some("lab.example.com"),
                None,
                TransportKind::Tcp,
                443,
                Some(mimify_core::Proto::Tls),
                RuleMode::Packet,
            )
            .unwrap()
            .unwrap();
        let plan = plan_packet(&engine, &decision.rule, Some("lab.example.com"), &raw)
            .unwrap()
            .unwrap();
        assert!(!plan.accept_original);
        assert!(plan.emits.len() >= 4);
        for emitted in &plan.emits {
            let parsed = IpPacket::parse(emitted).unwrap();
            assert_eq!(parsed.version, 4);
        }
    }

    #[test]
    fn wnd_size_modifies_original() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_tls_packet();
        let rule = mimify_core::CompiledRule {
            name: None,
            proto: mimify_core::Proto::Tls,
            ports: Some(vec![443]),
            mode: RuleMode::Packet,
            steps: vec![CompiledStep::WndSize {
                size: 32,
                restore: None,
            }],
        };
        let plan = plan_packet(&engine, &rule, None, &raw).unwrap().unwrap();
        assert!(!plan.accept_original);
        assert_eq!(plan.emits.len(), 1);
        let parsed = IpPacket::parse(&plan.emits[0]).unwrap();
        assert_eq!(parsed.tcp().unwrap().window, 32);
    }

    fn sample_ipv6_tls_packet() -> Vec<u8> {
        let mut base = sample_tls_packet();
        let parsed = IpPacket::parse(&base).unwrap();
        let mut packet = parsed.clone();
        packet.version = 6;
        packet.src = IpAddr::V6("2001:db8::2".parse().unwrap());
        packet.dst = IpAddr::V6("2001:db8::3".parse().unwrap());
        packet.ttl = 64;
        packet.id = 7;
        base = packet.to_bytes();
        base
    }

    fn test_rule(steps: Vec<CompiledStep>) -> mimify_core::CompiledRule {
        mimify_core::CompiledRule {
            name: None,
            proto: mimify_core::Proto::Any,
            ports: None,
            mode: RuleMode::Packet,
            steps,
        }
    }

    #[test]
    fn packet_oob_sets_urgent_flag() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_tls_packet();
        let rule = test_rule(vec![CompiledStep::PacketOob {
            pos: PosSpec::parse("sni").unwrap(),
            byte: 0,
        }]);
        let plan = plan_packet(&engine, &rule, None, &raw).unwrap().unwrap();
        assert_eq!(plan.emits.len(), 1);
        let parsed = IpPacket::parse(&plan.emits[0]).unwrap();
        assert_ne!(parsed.tcp().unwrap().flags & TCP_FLAG_URG, 0);
    }

    #[test]
    fn rst_drops_original_and_emits_reset() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_tls_packet();
        let rule = test_rule(vec![CompiledStep::Rst { ttl: Some(3) }]);
        let plan = plan_packet(&engine, &rule, None, &raw).unwrap().unwrap();
        assert!(!plan.accept_original);
        assert_eq!(plan.emits.len(), 1);
        let parsed = IpPacket::parse(&plan.emits[0]).unwrap();
        assert_eq!(parsed.ttl, 3);
        assert_eq!(parsed.tcp().unwrap().flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        assert!(parsed.tcp().unwrap().payload.is_empty());
    }

    #[test]
    fn ip_id_zero_and_ttl_set_apply_to_original() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_tls_packet();
        let rule = test_rule(vec![
            CompiledStep::IpId {
                mode: IpIdMode::Zero,
                value: None,
            },
            CompiledStep::TtlSet { ttl: 11 },
        ]);
        let plan = plan_packet(&engine, &rule, None, &raw).unwrap().unwrap();
        assert!(!plan.accept_original);
        let parsed = IpPacket::parse(&plan.emits[0]).unwrap();
        assert_eq!(parsed.id, 0);
        assert_eq!(parsed.ttl, 11);
    }

    #[test]
    fn quic_upgrade_emits_fake_initial_on_ipv6() {
        let engine = Engine::load(None, None).unwrap();
        let raw = sample_ipv6_tls_packet();
        let rule = test_rule(vec![CompiledStep::QuicUpgrade {
            payload: Some("quic_initial_v1".into()),
            repeats: 2,
            ttl: Some(4),
        }]);
        let plan = plan_packet(&engine, &rule, None, &raw).unwrap().unwrap();
        assert_eq!(plan.emits.len(), 2);
        for emitted in &plan.emits {
            let parsed = IpPacket::parse(emitted).unwrap();
            assert_eq!(parsed.version, 6);
            assert_eq!(parsed.ttl, 4);
            assert!(is_quic_initial(parsed.payload()));
        }
    }

    #[test]
    fn autottl_parses_common_formats() {
        assert_eq!(parse_autottl("1-4-10").unwrap(), 4);
        assert_eq!(parse_autottl("2:3-5").unwrap(), 3);
        assert_eq!(parse_autottl("5").unwrap(), 5);
    }
}
