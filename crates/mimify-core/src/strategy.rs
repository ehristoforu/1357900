use mimify_proto::http::HttpMixFlags;
use mimify_proto::PosSpec;
use serde::{Deserialize, Serialize};
use toml::Value;

use crate::error::MimifyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    Userspace,
    Packet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tls,
    Http,
    Quic,
    Dns,
    Stun,
    Ssh,
    Smtp,
    Tcp,
    Udp,
    Any,
}

impl Proto {
    pub fn matches(self, kind: Proto, transport: TransportKind) -> bool {
        if self == Proto::Any {
            return true;
        }
        if self == kind {
            return true;
        }
        match self {
            Proto::Tcp => transport == TransportKind::Tcp,
            Proto::Udp => transport == TransportKind::Udp,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub mode: RuleMode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchSpec {
    #[serde(default)]
    pub hostlist: Vec<String>,
    #[serde(default)]
    pub exclude_hostlist: Vec<String>,
    #[serde(default)]
    pub iplist: Vec<String>,
    #[serde(default)]
    pub exclude_iplist: Vec<String>,
    #[serde(default)]
    pub matchers: Vec<MatcherRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatcherRef {
    pub name: String,
    #[serde(default)]
    pub params: toml::Table,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum PortSpecRaw {
    Single(u16),
    List(Vec<u16>),
    Text(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum PosRaw {
    Single(String),
    List(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct FakeParams {
    pub payload: String,
    pub fake_sni: Option<String>,
    pub fake_host: Option<String>,
    pub repeats: u8,
    pub ttl: Option<u8>,
    pub autottl: Option<String>,
    pub fooling: Vec<Fool>,
    pub tls_mod: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fool {
    Badsum,
    Badseq,
    Badack,
    Md5sig,
    Ts,
    IpFlags,
    Datanoack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpIdMode {
    Zero,
    Random,
    Const,
}

#[derive(Debug, Clone)]
pub struct SplitParams {
    pub pos: Vec<PosSpec>,
    pub seqovl: Option<u32>,
    pub seqovl_pattern: Option<String>,
    pub delay_ms: u64,
}

#[derive(Debug, Clone)]
pub struct HostFakeSplitParams {
    pub fake_host: String,
    pub midhost: bool,
    pub pos: Vec<PosSpec>,
    pub fooling: Vec<Fool>,
    pub repeats: u8,
    pub ttl: Option<u8>,
    pub autottl: Option<String>,
    pub seqovl: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum CompiledStep {
    Tlsrec {
        split_at: PosSpec,
    },
    Split {
        pos: Vec<PosSpec>,
        delay_ms: u64,
    },
    Oob {
        pos: PosSpec,
        byte: u8,
    },
    HttpMix(HttpMixFlags),
    DisorderLite {
        pos: Vec<PosSpec>,
        ttl: u8,
    },
    Disoob {
        pos: PosSpec,
        ttl: u8,
        byte: u8,
    },
    Wssize {
        clamp: u32,
        restore: Option<u32>,
        auto: bool,
    },
    Rcvbuf {
        init: u32,
        restore: Option<u32>,
    },
    Mss {
        bytes: u16,
    },
    DropSack,
    TlsMod {
        mods: Vec<String>,
    },
    Fake(FakeParams),
    MultiSplit(SplitParams),
    MultiDisorder(SplitParams),
    HostFakeSplit(HostFakeSplitParams),
    SynData {
        payload: String,
        fake_host: Option<String>,
        fake_sni: Option<String>,
    },
    QuicFake {
        payload: Option<String>,
        repeats: u8,
        ttl: Option<u8>,
    },
    IpFrag {
        frag_size: u16,
    },
    WndSize {
        size: u16,
        restore: Option<u16>,
    },
    PacketOob {
        pos: PosSpec,
        byte: u8,
    },
    Rst {
        ttl: Option<u8>,
    },
    Drop,
    TtlSet {
        ttl: u8,
    },
    IpId {
        mode: IpIdMode,
        value: Option<u16>,
    },
    QuicUpgrade {
        payload: Option<String>,
        repeats: u8,
        ttl: Option<u8>,
    },
    Plugin {
        name: String,
        params: toml::Table,
    },
}

impl CompiledStep {
    pub fn action_name(&self) -> &'static str {
        match self {
            Self::Tlsrec { .. } => "tlsrec",
            Self::Split { .. } => "split",
            Self::Oob { .. } => "oob",
            Self::HttpMix(_) => "http_mix",
            Self::DisorderLite { .. } => "disorder_lite",
            Self::Disoob { .. } => "disoob",
            Self::Wssize { .. } => "wssize",
            Self::Rcvbuf { .. } => "rcvbuf",
            Self::Mss { .. } => "mss",
            Self::DropSack => "drop_sack",
            Self::TlsMod { .. } => "tls_mod",
            Self::Fake(_) => "fake",
            Self::MultiSplit(_) => "multisplit",
            Self::MultiDisorder(_) => "multidisorder",
            Self::HostFakeSplit(_) => "hostfakesplit",
            Self::SynData { .. } => "syndata",
            Self::QuicFake { .. } => "quic_fake",
            Self::IpFrag { .. } => "ip_frag",
            Self::WndSize { .. } => "wnd_size",
            Self::PacketOob { .. } => "oob",
            Self::Rst { .. } => "rst",
            Self::Drop => "drop",
            Self::TtlSet { .. } => "ttl_set",
            Self::IpId { .. } => "ip_id",
            Self::QuicUpgrade { .. } => "quic_upgrade",
            Self::Plugin { .. } => "plugin",
        }
    }

    pub fn is_packet_only(&self) -> bool {
        matches!(
            self,
            Self::Fake(_)
                | Self::MultiSplit(_)
                | Self::MultiDisorder(_)
                | Self::HostFakeSplit(_)
                | Self::SynData { .. }
                | Self::QuicFake { .. }
                | Self::IpFrag { .. }
                | Self::WndSize { .. }
                | Self::PacketOob { .. }
                | Self::Rst { .. }
                | Self::Drop
                | Self::TtlSet { .. }
                | Self::IpId { .. }
                | Self::QuicUpgrade { .. }
        )
    }

    pub fn is_userspace_only(&self) -> bool {
        matches!(
            self,
            Self::Tlsrec { .. }
                | Self::Split { .. }
                | Self::Oob { .. }
                | Self::HttpMix(_)
                | Self::DisorderLite { .. }
                | Self::Disoob { .. }
                | Self::Wssize { .. }
                | Self::Rcvbuf { .. }
                | Self::Mss { .. }
                | Self::DropSack
                | Self::TlsMod { .. }
        )
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub name: Option<String>,
    pub proto: Proto,
    pub ports: Option<Vec<u16>>,
    pub mode: RuleMode,
    pub steps: Vec<CompiledStep>,
}

impl CompiledRule {
    pub fn allows_port(&self, port: u16) -> bool {
        self.ports
            .as_ref()
            .map(|ports| ports.contains(&port))
            .unwrap_or(true)
    }
}

#[derive(Debug, Clone)]
pub struct CompiledStrategy {
    pub meta: Meta,
    pub match_spec: MatchSpec,
    pub rules: Vec<CompiledRule>,
    pub chains: Vec<CompiledChain>,
    pub masquerade: Option<CompiledMasquerade>,
}

#[derive(Debug, Clone)]
pub struct CompiledMasquerade {
    pub service: String,
    pub max_len: Option<usize>,
    pub probability: u8,
    pub repeats: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct CompiledChain {
    pub name: Option<String>,
    pub groups: Vec<CompiledChainGroup>,
    pub circular: bool,
    pub host_cache: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledChainGroup {
    pub name: Option<String>,
    pub proto: Proto,
    pub ports: Option<Vec<u16>>,
    pub mode: RuleMode,
    pub steps: Vec<CompiledStep>,
    pub failover: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStrategy {
    meta: Meta,
    #[serde(rename = "match", default)]
    match_spec: MatchSpec,
    #[serde(default)]
    rule: Vec<RawRule>,
    #[serde(default)]
    chain: Vec<RawChain>,
    #[serde(default)]
    masquerade: Option<RawMasquerade>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMasquerade {
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    max_len: Option<usize>,
    #[serde(default)]
    probability: Option<u8>,
    #[serde(default)]
    repeats: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChain {
    #[serde(default)]
    name: Option<String>,
    groups: Vec<RawChainGroup>,
    #[serde(default)]
    circular: bool,
    #[serde(default)]
    host_cache: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChainGroup {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    proto: Option<Proto>,
    #[serde(default)]
    port: Option<PortSpecRaw>,
    #[serde(default)]
    mode: Option<RuleMode>,
    steps: Vec<RawStep>,
    #[serde(default)]
    failover: Vec<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default)]
    name: Option<String>,
    proto: Proto,
    #[serde(default)]
    port: Option<PortSpecRaw>,
    #[serde(default)]
    mode: Option<RuleMode>,
    steps: Vec<RawStep>,
}

#[derive(Debug, Deserialize)]
struct RawStep {
    action: String,
    #[serde(flatten)]
    params: toml::Table,
}

pub fn parse_strategy(text: &str) -> Result<CompiledStrategy, MimifyError> {
    let raw: RawStrategy = toml::from_str(text)?;
    compile_strategy(raw)
}

fn compile_strategy(raw: RawStrategy) -> Result<CompiledStrategy, MimifyError> {
    if raw.meta.id.trim().is_empty() {
        return Err(invalid("meta.id must not be empty"));
    }
    let masquerade = match raw.masquerade {
        Some(raw_masq) => Some(compile_masquerade(raw_masq)?),
        None => None,
    };
    let mut rules = Vec::with_capacity(raw.rule.len());
    for (index, raw_rule) in raw.rule.into_iter().enumerate() {
        let mode = raw_rule.mode.unwrap_or(raw.meta.mode);
        let ports = match raw_rule.port {
            Some(spec) => {
                Some(parse_ports(spec).map_err(|e| invalid(format!("rule {index}: {e}")))?)
            }
            None => None,
        };
        if raw_rule.steps.is_empty() {
            return Err(invalid(format!("rule {index}: steps must not be empty")));
        }
        let mut steps = compile_steps(raw_rule.steps, mode, &format!("rule {index}"))?;
        if let Some(masq) = &masquerade {
            apply_masquerade(&mut steps, raw_rule.proto, masq);
        }
        rules.push(CompiledRule {
            name: raw_rule.name,
            proto: raw_rule.proto,
            ports,
            mode,
            steps,
        });
    }
    let mut chains = Vec::with_capacity(raw.chain.len());
    for (chain_index, raw_chain) in raw.chain.into_iter().enumerate() {
        if raw_chain.groups.is_empty() {
            return Err(invalid(format!(
                "chain {chain_index}: groups must not be empty"
            )));
        }
        let mut groups = Vec::with_capacity(raw_chain.groups.len());
        for (group_index, raw_group) in raw_chain.groups.into_iter().enumerate() {
            let ctx = format!("chain {chain_index}, group {group_index}");
            let mode = raw_group.mode.unwrap_or(raw.meta.mode);
            let ports = match raw_group.port {
                Some(spec) => Some(parse_ports(spec).map_err(|e| invalid(format!("{ctx}: {e}")))?),
                None => None,
            };
            if raw_group.steps.is_empty() {
                return Err(invalid(format!("{ctx}: steps must not be empty")));
            }
            let group_proto = raw_group.proto.unwrap_or(Proto::Any);
            let mut steps = compile_steps(raw_group.steps, mode, &ctx)?;
            if let Some(masq) = &masquerade {
                apply_masquerade(&mut steps, group_proto, masq);
            }
            let failover = raw_group
                .failover
                .into_iter()
                .map(|item| item.trim().to_ascii_lowercase())
                .map(|item| match item.as_str() {
                    "reset" | "timeout" | "tls_alert" | "http_status" | "http_redirect"
                    | "empty" | "connect" | "16kb" | "zero_eof" | "any" => Ok(item),
                    other => Err(invalid(format!(
                        "{ctx}: unknown failover trigger {other:?}"
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()?;
            groups.push(CompiledChainGroup {
                name: raw_group.name,
                proto: group_proto,
                ports,
                mode,
                steps,
                failover,
                timeout_ms: raw_group.timeout_ms,
                max_bytes: raw_group.max_bytes,
            });
        }
        chains.push(CompiledChain {
            name: raw_chain.name,
            groups,
            circular: raw_chain.circular,
            host_cache: raw_chain.host_cache,
        });
    }
    if rules.is_empty() && chains.is_empty() {
        return Err(invalid(
            "strategy must define at least one [[rule]] or [[chain]]",
        ));
    }
    for matcher in &raw.match_spec.matchers {
        if matcher.name.trim().is_empty() {
            return Err(invalid("matcher name must not be empty"));
        }
    }
    if masquerade.is_none()
        && rules
            .iter()
            .any(|rule| steps_have_auto_payload(&rule.steps))
    {
        return Err(invalid(
            "payload = \"auto\" requires a [masquerade] section",
        ));
    }
    if masquerade.is_none()
        && chains
            .iter()
            .flat_map(|chain| chain.groups.iter())
            .any(|group| steps_have_auto_payload(&group.steps))
    {
        return Err(invalid(
            "payload = \"auto\" requires a [masquerade] section",
        ));
    }
    Ok(CompiledStrategy {
        meta: raw.meta,
        match_spec: raw.match_spec,
        rules,
        chains,
        masquerade,
    })
}

fn steps_have_auto_payload(steps: &[CompiledStep]) -> bool {
    steps.iter().any(|step| match step {
        CompiledStep::Fake(params) => params.payload == "auto",
        CompiledStep::QuicFake { payload, .. } => payload.as_deref() == Some("auto"),
        CompiledStep::SynData { payload, .. } => payload == "auto",
        CompiledStep::QuicUpgrade { payload, .. } => payload.as_deref() == Some("auto"),
        _ => false,
    })
}

fn compile_masquerade(raw: RawMasquerade) -> Result<CompiledMasquerade, MimifyError> {
    let service = raw
        .service
        .unwrap_or_else(|| "auto".to_owned())
        .trim()
        .to_ascii_lowercase();
    if service != "auto" && !mimify_payloads::DECOY_CATEGORIES.contains(&service.as_str()) {
        return Err(invalid(format!(
            "masquerade: unknown service {service:?}, expected auto or one of {:?}",
            mimify_payloads::DECOY_CATEGORIES
        )));
    }
    if let Some(max_len) = raw.max_len {
        if max_len < 16 || max_len > 65_535 {
            return Err(invalid("masquerade.max_len must be in 16..=65535"));
        }
    }
    let probability = raw.probability.unwrap_or(100);
    if probability == 0 || probability > 100 {
        return Err(invalid("masquerade.probability must be in 1..=100"));
    }
    if let Some(repeats) = raw.repeats {
        if repeats == 0 || repeats > 64 {
            return Err(invalid("masquerade.repeats must be in 1..=64"));
        }
    }
    Ok(CompiledMasquerade {
        service,
        max_len: raw.max_len,
        probability,
        repeats: raw.repeats,
    })
}

fn decoy_category_for(service: &str, proto: Proto) -> &'static str {
    if service != "auto" {
        return match service {
            "cdn" => "cdn",
            "tls" => "tls",
            "git" => "git",
            "mail" => "mail",
            "db" => "db",
            "telemetry" => "telemetry",
            "dns" => "dns",
            "stun" => "stun",
            _ => "random",
        };
    }
    match proto {
        Proto::Tls => "tls",
        Proto::Http => "cdn",
        Proto::Quic => "random",
        Proto::Dns => "dns",
        Proto::Stun => "stun",
        Proto::Ssh | Proto::Smtp => "mail",
        Proto::Udp => "stun",
        Proto::Tcp | Proto::Any => "cdn",
    }
}

fn apply_masquerade(steps: &mut [CompiledStep], proto: Proto, masq: &CompiledMasquerade) {
    let category = decoy_category_for(&masq.service, proto);
    for step in steps.iter_mut() {
        match step {
            CompiledStep::Fake(params) => {
                if params.payload == "auto" {
                    params.payload = format!("decoy:{category}");
                }
                if let Some(repeats) = masq.repeats {
                    params.repeats = repeats;
                }
            }
            CompiledStep::QuicFake {
                payload, repeats, ..
            } => {
                if payload.as_deref() == Some("auto") {
                    *payload = Some(format!("decoy:{category}"));
                }
                if let Some(value) = masq.repeats {
                    *repeats = value;
                }
            }
            CompiledStep::SynData { payload, .. } => {
                if payload == "auto" {
                    *payload = format!("decoy:{category}");
                }
            }
            CompiledStep::QuicUpgrade {
                payload, repeats, ..
            } => {
                if payload.as_deref() == Some("auto") {
                    *payload = Some(format!("decoy:{category}"));
                }
                if let Some(value) = masq.repeats {
                    *repeats = value;
                }
            }
            _ => {}
        }
    }
}

fn compile_steps(
    raw_steps: Vec<RawStep>,
    mode: RuleMode,
    ctx: &str,
) -> Result<Vec<CompiledStep>, MimifyError> {
    let mut steps = Vec::with_capacity(raw_steps.len());
    for raw_step in raw_steps {
        let action = raw_step.action.trim().to_ascii_lowercase();
        let step = compile_step(&action, raw_step.params, mode)
            .map_err(|e| invalid(format!("{ctx}, action {action}: {e}")))?;
        if mode == RuleMode::Userspace && step.is_packet_only() {
            return Err(invalid(format!(
                "{ctx}: action {action} requires packet mode"
            )));
        }
        if mode == RuleMode::Packet && step.is_userspace_only() {
            return Err(invalid(format!(
                "{ctx}: action {action} requires userspace mode"
            )));
        }
        steps.push(step);
    }
    Ok(steps)
}

fn compile_step(action: &str, params: toml::Table, mode: RuleMode) -> Result<CompiledStep, String> {
    let mut reader = ParamReader::new(params);
    let step = match action {
        "tlsrec" => {
            let split_at = reader.require_pos("split_at")?;
            CompiledStep::Tlsrec { split_at }
        }
        "split" => {
            let pos = reader.require_pos_list("pos")?;
            let delay_ms = reader.take_u64("delay_ms")?.unwrap_or(0);
            CompiledStep::Split { pos, delay_ms }
        }
        "oob" => {
            let pos = reader.require_pos("pos")?;
            let byte = reader.take_u8_or_hex("byte")?.unwrap_or(0);
            if mode == RuleMode::Packet {
                CompiledStep::PacketOob { pos, byte }
            } else {
                CompiledStep::Oob { pos, byte }
            }
        }
        "packet_oob" => {
            let pos = reader.require_pos("pos")?;
            let byte = reader.take_u8_or_hex("byte")?.unwrap_or(0);
            CompiledStep::PacketOob { pos, byte }
        }
        "disoob" => {
            let pos = reader.require_pos("pos")?;
            let ttl = reader.take_ttl()?.unwrap_or(5);
            let byte = reader.take_u8_or_hex("byte")?.unwrap_or(0);
            CompiledStep::Disoob { pos, ttl, byte }
        }
        "wssize" => {
            let auto = reader.take_bool("auto")?.unwrap_or(false);
            let clamp = reader.take_u32("clamp")?.unwrap_or(1024);
            let restore = reader.take_u32("restore")?;
            if clamp == 0 {
                return Err("clamp must be positive".into());
            }
            CompiledStep::Wssize {
                clamp,
                restore,
                auto,
            }
        }
        "rcvbuf" => {
            let init = reader
                .take_u32("init")?
                .ok_or_else(|| "missing required field init".to_owned())?;
            let restore = reader.take_u32("restore")?;
            if init == 0 {
                return Err("init must be positive".into());
            }
            CompiledStep::Rcvbuf { init, restore }
        }
        "mss" => {
            let bytes = reader
                .take_u16("bytes")?
                .ok_or_else(|| "missing required field bytes".to_owned())?;
            if !(64..=1460).contains(&bytes) {
                return Err("mss bytes must be in 64..=1460".into());
            }
            CompiledStep::Mss { bytes }
        }
        "drop_sack" => CompiledStep::DropSack,
        "tls_mod" => {
            let mods = match reader.take_string_list("mods")? {
                Some(mods) => mods,
                None => reader.take_string_list("tls_mod")?.unwrap_or_default(),
            };
            validate_tls_mods(&mods)?;
            if mods.is_empty() {
                return Err("tls_mod requires mods".into());
            }
            CompiledStep::TlsMod { mods }
        }
        "http_mix" => {
            let flags = HttpMixFlags {
                host_case: reader.take_bool("host_case")?.unwrap_or(false),
                space_after_colon: reader.take_bool("space_after_colon")?.unwrap_or(false),
                unix_eol: reader.take_bool("unix_eol")?.unwrap_or(false),
                method_pad: reader.take_bool("method_pad")?.unwrap_or(false),
                prefix_eol: reader.take_bool("prefix_eol")?.unwrap_or(false),
                extra_method_spaces: reader.take_u8("method_spaces")?.unwrap_or(0),
            };
            CompiledStep::HttpMix(flags)
        }
        "disorder_lite" => {
            let pos = reader.require_pos_list("pos")?;
            let ttl = reader.take_u8("ttl")?.unwrap_or(5);
            if ttl == 0 {
                return Err("ttl must be in 1..=255".into());
            }
            CompiledStep::DisorderLite { pos, ttl }
        }
        "fake" => {
            let payload = reader.require_string("payload")?;
            validate_payload_name(&payload)?;
            let fake_sni = reader.take_string("fake_sni")?;
            let fake_host = reader.take_string("fake_host")?;
            let repeats = reader.take_u8("repeats")?.unwrap_or(1);
            if repeats == 0 || repeats > 64 {
                return Err("repeats must be in 1..=64".into());
            }
            let ttl = reader.take_ttl()?;
            let autottl = reader.take_string("autottl")?;
            let fooling = reader.take_fooling()?;
            let tls_mod = reader.take_string_list("tls_mod")?.unwrap_or_default();
            validate_tls_mods(&tls_mod)?;
            CompiledStep::Fake(FakeParams {
                payload,
                fake_sni,
                fake_host,
                repeats,
                ttl,
                autottl,
                fooling,
                tls_mod,
            })
        }
        "multisplit" | "multidisorder" => {
            let pos = reader.require_pos_list("pos")?;
            let seqovl = reader.take_u32("seqovl")?;
            let seqovl_pattern = reader.take_string("seqovl_pattern")?;
            let delay_ms = reader.take_u64("delay_ms")?.unwrap_or(0);
            let split = SplitParams {
                pos,
                seqovl,
                seqovl_pattern,
                delay_ms,
            };
            if action == "multisplit" {
                CompiledStep::MultiSplit(split)
            } else {
                CompiledStep::MultiDisorder(split)
            }
        }
        "hostfakesplit" => {
            let fake_host = reader.require_string("fake_host")?;
            if fake_host.trim().is_empty() {
                return Err("fake_host must not be empty".into());
            }
            let midhost = reader.take_bool("midhost")?.unwrap_or(true);
            let pos = match reader.take_pos_list("pos")? {
                Some(pos) => pos,
                None => vec![PosSpec::parse("midsld")?],
            };
            let fooling = reader.take_fooling()?;
            let repeats = reader.take_u8("repeats")?.unwrap_or(1);
            if repeats == 0 || repeats > 64 {
                return Err("repeats must be in 1..=64".into());
            }
            let ttl = reader.take_ttl()?;
            let autottl = reader.take_string("autottl")?;
            let seqovl = reader.take_u32("seqovl")?;
            CompiledStep::HostFakeSplit(HostFakeSplitParams {
                fake_host,
                midhost,
                pos,
                fooling,
                repeats,
                ttl,
                autottl,
                seqovl,
            })
        }
        "syndata" => {
            let payload = reader.require_string("payload")?;
            validate_payload_name(&payload)?;
            let fake_host = reader.take_string("fake_host")?;
            let fake_sni = reader.take_string("fake_sni")?;
            CompiledStep::SynData {
                payload,
                fake_host,
                fake_sni,
            }
        }
        "quic_fake" => {
            let payload = reader.take_string("payload")?;
            if let Some(name) = &payload {
                validate_payload_name(name)?;
            }
            let repeats = reader.take_u8("repeats")?.unwrap_or(1);
            if repeats == 0 || repeats > 64 {
                return Err("repeats must be in 1..=64".into());
            }
            let ttl = reader.take_ttl()?;
            CompiledStep::QuicFake {
                payload,
                repeats,
                ttl,
            }
        }
        "ip_frag" => {
            let frag_size = reader.require_u16("frag_size")?;
            if frag_size < 8 {
                return Err("frag_size must be at least 8".into());
            }
            CompiledStep::IpFrag { frag_size }
        }
        "wnd_size" => {
            let size = reader.require_u16("size")?;
            if size == 0 {
                return Err("size must be in 1..=65535".into());
            }
            let restore = match reader.take_u16("restore")? {
                Some(0) => return Err("restore must be in 1..=65535".into()),
                other => other,
            };
            CompiledStep::WndSize { size, restore }
        }
        "rst" => {
            let ttl = reader.take_ttl()?;
            CompiledStep::Rst { ttl }
        }
        "drop" => CompiledStep::Drop,
        "ttl_set" => {
            let ttl = reader
                .take_ttl()?
                .ok_or_else(|| "missing required field ttl".to_owned())?;
            CompiledStep::TtlSet { ttl }
        }
        "ip_id" => {
            let mode_text = reader
                .take_string("mode")?
                .unwrap_or_else(|| "random".to_owned())
                .to_ascii_lowercase();
            let value = reader.take_u16("value")?;
            let mode = match mode_text.as_str() {
                "zero" => IpIdMode::Zero,
                "random" => IpIdMode::Random,
                "const" | "fixed" => IpIdMode::Const,
                other => return Err(format!("unknown ip_id mode {other:?}")),
            };
            if mode == IpIdMode::Const && value.is_none() {
                return Err("ip_id mode const requires value".into());
            }
            CompiledStep::IpId { mode, value }
        }
        "quic_upgrade" => {
            let payload = reader.take_string("payload")?;
            if let Some(name) = &payload {
                validate_payload_name(name)?;
            }
            let repeats = reader.take_u8("repeats")?.unwrap_or(1);
            if repeats == 0 || repeats > 64 {
                return Err("repeats must be in 1..=64".into());
            }
            let ttl = reader.take_ttl()?;
            CompiledStep::QuicUpgrade {
                payload,
                repeats,
                ttl,
            }
        }
        "plugin" => {
            let name = reader.require_string("name")?;
            if name.trim().is_empty() {
                return Err("plugin name must not be empty".into());
            }
            let remaining = std::mem::take(&mut reader.map);
            CompiledStep::Plugin {
                name,
                params: remaining,
            }
        }
        other => return Err(format!("unknown action {other:?}")),
    };
    reader.finish()?;
    Ok(step)
}

fn validate_tls_mods(mods: &[String]) -> Result<(), String> {
    for item in mods {
        match item.trim().to_ascii_lowercase().as_str() {
            "orig" | "o" | "random" | "rand" | "r" | "dupsid" | "d" | "grease" | "g"
            | "padencap" | "p" | "rndsni" | "randext" | "msize" => {}
            other => return Err(format!("unknown tls_mod {other:?}")),
        }
    }
    Ok(())
}

fn validate_payload_name(name: &str) -> Result<(), String> {
    if name == "auto" {
        return Ok(());
    }
    if name.is_empty() {
        return Err("payload must not be empty".into());
    }
    if let Some(category) = name.strip_prefix("decoy:") {
        if !mimify_payloads::DECOY_CATEGORIES.contains(&category) {
            return Err(format!("unknown decoy category {category:?}"));
        }
        return Ok(());
    }
    if let Some(rest) = name
        .strip_prefix("file:")
        .or_else(|| name.strip_prefix("plugin:"))
    {
        if rest.trim().is_empty() {
            return Err("payload reference must not be empty".into());
        }
        return Ok(());
    }
    if mimify_payloads::is_builtin(name) {
        Ok(())
    } else {
        Err(format!("unknown payload {name:?}"))
    }
}

fn parse_ports(spec: PortSpecRaw) -> Result<Vec<u16>, String> {
    match spec {
        PortSpecRaw::Single(p) => Ok(vec![p]),
        PortSpecRaw::List(list) => Ok(list),
        PortSpecRaw::Text(text) => {
            let mut out = Vec::new();
            for part in text.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                if let Some((a, b)) = part.split_once('-') {
                    let start: u16 = a
                        .trim()
                        .parse()
                        .map_err(|_| format!("bad port range {part:?}"))?;
                    let end: u16 = b
                        .trim()
                        .parse()
                        .map_err(|_| format!("bad port range {part:?}"))?;
                    if start > end {
                        return Err(format!("bad port range {part:?}"));
                    }
                    for p in start..=end {
                        out.push(p);
                    }
                } else {
                    out.push(part.parse().map_err(|_| format!("bad port {part:?}"))?);
                }
            }
            if out.is_empty() {
                return Err("empty port list".into());
            }
            Ok(out)
        }
    }
}

struct ParamReader {
    map: toml::Table,
}

impl ParamReader {
    fn new(map: toml::Table) -> Self {
        Self { map }
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        self.map.remove(key)
    }

    fn take_string(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(format!("{key} must be a string")),
        }
    }

    fn require_string(&mut self, key: &str) -> Result<String, String> {
        self.take_string(key)?
            .ok_or_else(|| format!("missing required field {key}"))
    }

    fn take_string_list(&mut self, key: &str) -> Result<Option<Vec<String>>, String> {
        let Some(value) = self.take(key) else {
            return Ok(None);
        };
        let items = match value {
            Value::String(s) => vec![Value::String(s)],
            Value::Array(items) => items,
            _ => return Err(format!("{key} must be a string or array of strings")),
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| format!("{key} entries must be strings"))?;
            out.push(s.to_owned());
        }
        Ok(Some(out))
    }

    fn take_bool(&mut self, key: &str) -> Result<Option<bool>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Boolean(b)) => Ok(Some(b)),
            Some(_) => Err(format!("{key} must be a boolean")),
        }
    }

    fn take_u64(&mut self, key: &str) -> Result<Option<u64>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Integer(i)) if i >= 0 => Ok(Some(i as u64)),
            Some(_) => Err(format!("{key} must be a non-negative integer")),
        }
    }

    fn take_u32(&mut self, key: &str) -> Result<Option<u32>, String> {
        match self.take_u64(key)? {
            None => Ok(None),
            Some(v) if v <= u32::MAX as u64 => Ok(Some(v as u32)),
            Some(_) => Err(format!("{key} is too large")),
        }
    }

    fn take_u16(&mut self, key: &str) -> Result<Option<u16>, String> {
        match self.take_u64(key)? {
            None => Ok(None),
            Some(v) if v <= u16::MAX as u64 => Ok(Some(v as u16)),
            Some(_) => Err(format!("{key} is too large")),
        }
    }

    fn require_u16(&mut self, key: &str) -> Result<u16, String> {
        self.take_u16(key)?
            .ok_or_else(|| format!("missing required field {key}"))
    }

    fn take_u8(&mut self, key: &str) -> Result<Option<u8>, String> {
        match self.take_u64(key)? {
            None => Ok(None),
            Some(v) if v <= u8::MAX as u64 => Ok(Some(v as u8)),
            Some(_) => Err(format!("{key} is too large")),
        }
    }

    fn take_u8_or_hex(&mut self, key: &str) -> Result<Option<u8>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Integer(i)) if (0..=255).contains(&i) => Ok(Some(i as u8)),
            Some(Value::String(s)) => parse_byte(&s).map(Some),
            Some(_) => Err(format!("{key} must be a byte or hex string")),
        }
    }

    fn take_ttl(&mut self) -> Result<Option<u8>, String> {
        match self.take_u8("ttl")? {
            None => Ok(None),
            Some(0) => Err("ttl must be in 1..=255".into()),
            Some(v) => Ok(Some(v)),
        }
    }

    fn take_pos_list(&mut self, key: &str) -> Result<Option<Vec<PosSpec>>, String> {
        let value = self.take(key);
        match value {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(vec![PosSpec::parse(&s)?])),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let s = item
                        .as_str()
                        .ok_or_else(|| format!("{key} entries must be strings"))?;
                    out.push(PosSpec::parse(s)?);
                }
                if out.is_empty() {
                    return Err(format!("{key} must not be empty"));
                }
                Ok(Some(out))
            }
            Some(_) => Err(format!("{key} must be a string or array of strings")),
        }
    }

    fn require_pos_list(&mut self, key: &str) -> Result<Vec<PosSpec>, String> {
        self.take_pos_list(key)?
            .ok_or_else(|| format!("missing required field {key}"))
    }

    fn require_pos(&mut self, key: &str) -> Result<PosSpec, String> {
        let s = self.require_string(key)?;
        PosSpec::parse(&s)
    }

    fn take_fooling(&mut self) -> Result<Vec<Fool>, String> {
        let Some(value) = self.take("fooling") else {
            return Ok(Vec::new());
        };
        let items = match value {
            Value::Array(items) => items,
            Value::String(s) => vec![Value::String(s)],
            _ => return Err("fooling must be an array of strings".into()),
        };
        let mut out = Vec::new();
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "fooling entries must be strings".to_owned())?;
            let fool = match s.trim().to_ascii_lowercase().as_str() {
                "badsum" => Fool::Badsum,
                "badseq" => Fool::Badseq,
                "badack" => Fool::Badack,
                "md5sig" => Fool::Md5sig,
                "ts" => Fool::Ts,
                "ip_flags" => Fool::IpFlags,
                "datanoack" => Fool::Datanoack,
                other => return Err(format!("unknown fooling method {other:?}")),
            };
            if out.contains(&fool) {
                return Err(format!("duplicate fooling method {s:?}"));
            }
            out.push(fool);
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), String> {
        if let Some((key, _)) = self.map.into_iter().next() {
            Err(format!("unknown parameter {key:?}"))
        } else {
            Ok(())
        }
    }
}

fn parse_byte(value: &str) -> Result<u8, String> {
    let s = value.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u8::from_str_radix(hex, 16).map_err(|_| format!("invalid byte {value:?}"));
    }
    if s.len() == 1 {
        return Ok(s.as_bytes()[0]);
    }
    s.parse::<u8>()
        .map_err(|_| format!("invalid byte {value:?}"))
}

fn invalid(msg: impl Into<String>) -> MimifyError {
    MimifyError::InvalidStrategy(msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[meta]
id = "packet-multi-decoy"
description = "test"
mode = "packet"

[match]
hostlist = ["lists/list-general.txt"]
exclude_hostlist = ["lists/list-exclude.txt"]

[[rule]]
proto = "tls"
port = 443
mode = "packet"
steps = [
  { action = "fake", payload = "tls_clienthello_cdn_static", fake_sni = "static.example.org", fooling = ["badseq", "md5sig"], repeats = 2 },
  { action = "fake", payload = "git_smart_http", fake_host = "git.example.org", fooling = ["badseq"], ttl = 5, repeats = 1 },
  { action = "multidisorder", pos = ["1", "midsld", "sniext"], seqovl = 1 },
]

[[rule]]
proto = "tls"
port = 443
mode = "userspace"
steps = [
  { action = "tlsrec", split_at = "midsld" },
  { action = "split", pos = ["1", "sniext"], delay_ms = 5 },
  { action = "oob", pos = "2", byte = "0x00" },
]

[[rule]]
proto = "quic"
port = 443
mode = "packet"
steps = [
  { action = "fake", payload = "stun_binding", fooling = ["badsum"], ttl = 4, repeats = 2 },
  { action = "quic_fake", repeats = 3, ttl = 5 },
]

[[rule]]
proto = "http"
port = 80
mode = "userspace"
steps = [
  { action = "http_mix", host_case = true, space_after_colon = true },
  { action = "split", pos = ["host", "midsld"], delay_ms = 3 },
]
"#;

    #[test]
    fn parses_reference_strategy() {
        let s = parse_strategy(SAMPLE).unwrap();
        assert_eq!(s.meta.id, "packet-multi-decoy");
        assert_eq!(s.rules.len(), 4);
        assert_eq!(s.rules[0].steps.len(), 3);
        assert_eq!(s.rules[1].mode, RuleMode::Userspace);
        assert_eq!(s.rules[2].steps[0].action_name(), "fake");
    }

    #[test]
    fn rejects_packet_action_in_userspace_rule() {
        let bad = r#"
[meta]
id = "bad"
mode = "userspace"
[[rule]]
proto = "tls"
steps = [{ action = "fake", payload = "stun_binding" }]
"#;
        assert!(parse_strategy(bad).is_err());
    }

    #[test]
    fn rejects_unknown_parameter() {
        let bad = r#"
[meta]
id = "bad"
mode = "userspace"
[[rule]]
proto = "tls"
steps = [{ action = "split", pos = ["1"], nope = 1 }]
"#;
        assert!(parse_strategy(bad).is_err());
    }

    #[test]
    fn rejects_unknown_payload() {
        let bad = r#"
[meta]
id = "bad"
mode = "packet"
[[rule]]
proto = "tls"
steps = [{ action = "fake", payload = "nope" }]
"#;
        assert!(parse_strategy(bad).is_err());
    }
}
