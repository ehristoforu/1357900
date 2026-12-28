use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mimify_payloads::{PayloadStore, PayloadVars};
use mimify_proto::{parse_http_request, parse_tls_client_hello};

use crate::error::{MimifyError, PluginError};
use crate::resource::ResourceStore;
use crate::strategy::{
    parse_strategy, CompiledChain, CompiledChainGroup, CompiledRule, CompiledStep,
    CompiledStrategy, Proto, RuleMode, TransportKind,
};

#[derive(Debug, Clone)]
pub struct PluginManifest {
    pub name: String,
    pub kind: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct PluginActionContext {
    pub mode: RuleMode,
    pub host: Option<String>,
    pub port: u16,
    pub proto: String,
    pub payload: Vec<u8>,
    pub raw_packet: Option<Vec<u8>>,
    pub params: toml::Table,
}

#[derive(Debug, Clone)]
pub struct PluginActionOutput {
    pub chunks: Vec<Vec<u8>>,
    pub drop_original: bool,
    pub delay_ms: u64,
    pub low_ttl_first: bool,
}

#[derive(Debug, Clone)]
pub struct PluginMatchContext {
    pub host: Option<String>,
    pub port: u16,
    pub proto: String,
    pub payload: Vec<u8>,
}

pub trait PluginRuntime: Send + Sync {
    fn manifests(&self) -> Vec<PluginManifest>;
    fn generate_payload(
        &self,
        name: &str,
        vars: &PayloadVars,
        params: &toml::Table,
    ) -> Result<Vec<u8>, PluginError>;
    fn execute_action(
        &self,
        name: &str,
        ctx: &PluginActionContext,
    ) -> Result<PluginActionOutput, PluginError>;
    fn matches(
        &self,
        name: &str,
        ctx: &PluginMatchContext,
        params: &toml::Table,
    ) -> Result<bool, PluginError>;
}

#[derive(Clone)]
pub struct PayloadService {
    store: PayloadStore,
    plugin: Option<Arc<dyn PluginRuntime>>,
}

impl PayloadService {
    pub fn new(resources: &ResourceStore, plugin: Option<Arc<dyn PluginRuntime>>) -> Self {
        let store = PayloadStore::new(resources.payloads_dir());
        Self { store, plugin }
    }

    pub fn store(&self) -> &PayloadStore {
        &self.store
    }

    pub fn plugin(&self) -> Option<&Arc<dyn PluginRuntime>> {
        self.plugin.as_ref()
    }

    pub fn resolve(
        &self,
        name: &str,
        vars: &PayloadVars,
        params: &toml::Table,
    ) -> Result<Vec<u8>, MimifyError> {
        if name == "auto" {
            let seed = vars
                .host
                .as_deref()
                .or(vars.sni.as_deref())
                .map(|value| {
                    value.bytes().fold(1469598103934665603u64, |acc, b| {
                        (acc ^ b as u64).wrapping_mul(1099511628211)
                    })
                })
                .unwrap_or(vars.len.unwrap_or(0) as u64);
            return Ok(mimify_payloads::resolve_decoy("cdn", vars, seed)?);
        }
        if let Some(plugin_name) = name.strip_prefix("plugin:") {
            let plugin = self
                .plugin
                .as_ref()
                .ok_or_else(|| PluginError::NotFound(plugin_name.to_owned()))?;
            Ok(plugin.generate_payload(plugin_name, vars, params)?)
        } else if let Some(category) = name.strip_prefix("decoy:") {
            let seed = vars
                .host
                .as_deref()
                .or(vars.sni.as_deref())
                .map(|value| {
                    value.bytes().fold(1469598103934665603u64, |acc, b| {
                        (acc ^ b as u64).wrapping_mul(1099511628211)
                    })
                })
                .unwrap_or(vars.len.unwrap_or(0) as u64);
            Ok(mimify_payloads::resolve_decoy(category, vars, seed)?)
        } else {
            Ok(self.store.resolve(name, vars)?)
        }
    }
}

#[derive(Debug, Clone)]
enum DomainPattern {
    Exact(String),
    Subdomains { suffix: String, include_apex: bool },
}

impl DomainPattern {
    fn parse(raw: &str) -> Option<Self> {
        let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if value.is_empty() {
            return None;
        }
        if let Some(exact) = value.strip_prefix('^') {
            let exact = exact.trim().trim_end_matches('.').to_owned();
            if exact.is_empty() {
                return None;
            }
            return Some(Self::Exact(exact));
        }
        if let Some(suffix) = value.strip_prefix("*.") {
            if suffix.is_empty() {
                return None;
            }
            return Some(Self::Subdomains {
                suffix: suffix.to_owned(),
                include_apex: false,
            });
        }
        if let Some(suffix) = value.strip_prefix('.') {
            if suffix.is_empty() {
                return None;
            }
            return Some(Self::Subdomains {
                suffix: suffix.to_owned(),
                include_apex: true,
            });
        }
        Some(Self::Subdomains {
            suffix: value,
            include_apex: true,
        })
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(domain) => host == domain,
            Self::Subdomains {
                suffix,
                include_apex,
            } => {
                if host == suffix {
                    return *include_apex;
                }
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
        }
    }
}

fn compile_patterns(lines: &str) -> Vec<DomainPattern> {
    lines
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let token = line.split_whitespace().next()?;
            DomainPattern::parse(token)
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum IpNetwork {
    V4 { base: u32, mask: u32 },
    V6 { base: u128, mask: u128 },
}

impl IpNetwork {
    fn parse(raw: &str) -> Option<Self> {
        let (addr_part, prefix_part) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw, None),
        };
        let addr: IpAddr = addr_part.parse().ok()?;
        match addr {
            IpAddr::V4(v4) => {
                let prefix = prefix_part
                    .map(|p| p.parse::<u32>().ok())
                    .unwrap_or(Some(32))?;
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    base: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = prefix_part
                    .map(|p| p.parse::<u32>().ok())
                    .unwrap_or(Some(128))?;
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    base: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { base, mask }, IpAddr::V4(v4)) => u32::from(v4) & mask == *base,
            (Self::V6 { base, mask }, IpAddr::V6(v6)) => u128::from(v6) & mask == *base,
            _ => false,
        }
    }
}

fn compile_networks(text: &str, source: &str) -> Result<Vec<IpNetwork>, MimifyError> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or(line);
        let network = IpNetwork::parse(token).ok_or_else(|| {
            MimifyError::InvalidStrategy(format!("invalid ip entry {token:?} in {source}"))
        })?;
        out.push(network);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct StrategyMatcher {
    include: Vec<DomainPattern>,
    exclude: Vec<DomainPattern>,
    include_all: bool,
    ip_include: Vec<IpNetwork>,
    ip_exclude: Vec<IpNetwork>,
    ip_filtered: bool,
}

impl StrategyMatcher {
    fn new(
        resources: &ResourceStore,
        spec: &crate::strategy::MatchSpec,
    ) -> Result<Self, MimifyError> {
        let mut include = Vec::new();
        for path in &spec.hostlist {
            let text = resources.read_list(path).ok_or_else(|| {
                MimifyError::InvalidStrategy(format!("hostlist not found: {path}"))
            })?;
            include.extend(compile_patterns(&text));
        }
        let mut exclude = Vec::new();
        for path in &spec.exclude_hostlist {
            let text = resources.read_list(path).ok_or_else(|| {
                MimifyError::InvalidStrategy(format!("exclude_hostlist not found: {path}"))
            })?;
            exclude.extend(compile_patterns(&text));
        }
        let include_all = spec.hostlist.is_empty();
        let mut ip_include = Vec::new();
        for path in &spec.iplist {
            let text = resources
                .read_list(path)
                .ok_or_else(|| MimifyError::InvalidStrategy(format!("iplist not found: {path}")))?;
            ip_include.extend(compile_networks(&text, path)?);
        }
        let mut ip_exclude = Vec::new();
        for path in &spec.exclude_iplist {
            let text = resources.read_list(path).ok_or_else(|| {
                MimifyError::InvalidStrategy(format!("exclude_iplist not found: {path}"))
            })?;
            ip_exclude.extend(compile_networks(&text, path)?);
        }
        let ip_filtered = !spec.iplist.is_empty() || !spec.exclude_iplist.is_empty();
        Ok(Self {
            include,
            exclude,
            include_all,
            ip_include,
            ip_exclude,
            ip_filtered,
        })
    }

    fn matches_ip(&self, ip: Option<IpAddr>) -> bool {
        if !self.ip_filtered {
            return true;
        }
        let Some(ip) = ip else {
            return false;
        };
        if self.ip_exclude.iter().any(|net| net.matches(ip)) {
            return false;
        }
        if self.ip_include.is_empty() {
            true
        } else {
            self.ip_include.iter().any(|net| net.matches(ip))
        }
    }

    fn matches(&self, host: Option<&str>) -> bool {
        match host {
            Some(host) => {
                let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if self.exclude.iter().any(|p| p.matches(&host)) {
                    return false;
                }
                if self.include_all {
                    true
                } else {
                    self.include.iter().any(|p| p.matches(&host))
                }
            }
            None => self.include_all,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedStrategy {
    pub source: String,
    pub compiled: CompiledStrategy,
    matcher: StrategyMatcher,
}

#[derive(Debug, Clone)]
pub struct FlowDecision {
    pub strategy_id: String,
    pub rule_index: usize,
    pub host: Option<String>,
    pub rule: CompiledRule,
    pub chain: Option<CompiledChain>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadClassification {
    pub kind: Option<Proto>,
    pub host: Option<String>,
}

pub fn classify_payload(payload: &[u8]) -> PayloadClassification {
    if let Some(hello) = parse_tls_client_hello(payload) {
        return PayloadClassification {
            kind: Some(Proto::Tls),
            host: Some(hello.hostname),
        };
    }
    if let Some(req) = parse_http_request(payload) {
        return PayloadClassification {
            kind: Some(Proto::Http),
            host: req.host,
        };
    }
    if mimify_proto::is_quic_initial(payload) {
        return PayloadClassification {
            kind: Some(Proto::Quic),
            host: None,
        };
    }
    if mimify_proto::is_stun_binding(payload) || mimify_proto::stun::is_stun_message(payload) {
        return PayloadClassification {
            kind: Some(Proto::Stun),
            host: None,
        };
    }
    if payload.starts_with(b"SSH-") {
        return PayloadClassification {
            kind: Some(Proto::Ssh),
            host: None,
        };
    }
    if payload.starts_with(b"EHLO ") || payload.starts_with(b"HELO ") {
        return PayloadClassification {
            kind: Some(Proto::Smtp),
            host: None,
        };
    }
    if looks_like_dns(payload) {
        return PayloadClassification {
            kind: Some(Proto::Dns),
            host: None,
        };
    }
    PayloadClassification {
        kind: None,
        host: None,
    }
}

fn looks_like_dns(payload: &[u8]) -> bool {
    if payload.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    qdcount == 1 && flags & 0x8000 == 0
}

pub struct Engine {
    resources: ResourceStore,
    strategies: Vec<LoadedStrategy>,
    payloads: PayloadService,
    chain_cache: Mutex<HashMap<String, String>>,
}

fn strategy_priority(strategy: &LoadedStrategy) -> (u8, usize) {
    if strategy.matcher.include_all {
        (2, 0)
    } else if strategy.source.starts_with("profiles/") {
        (1, strategy.matcher.include.len())
    } else {
        (0, strategy.matcher.include.len())
    }
}

impl Engine {
    pub fn load(
        config_dir: Option<PathBuf>,
        plugin: Option<Arc<dyn PluginRuntime>>,
    ) -> Result<Self, MimifyError> {
        let resources = ResourceStore::new(config_dir);
        let mut strategies = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for (source, text) in resources.strategy_texts() {
            let compiled = parse_strategy(&text)
                .map_err(|e| MimifyError::InvalidStrategy(format!("{source}: {e}")))?;
            if !ids.insert(compiled.meta.id.clone()) {
                return Err(MimifyError::InvalidStrategy(format!(
                    "duplicate strategy id {}",
                    compiled.meta.id
                )));
            }
            let matcher = StrategyMatcher::new(&resources, &compiled.match_spec)?;
            strategies.push(LoadedStrategy {
                source,
                compiled,
                matcher,
            });
        }
        strategies.sort_by(|a, b| {
            strategy_priority(a)
                .cmp(&strategy_priority(b))
                .then_with(|| a.compiled.meta.id.cmp(&b.compiled.meta.id))
        });
        let payloads = PayloadService::new(&resources, plugin);
        validate_masquerade_payloads(&strategies, &payloads)?;
        Ok(Self {
            resources,
            strategies,
            payloads,
            chain_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn resources(&self) -> &ResourceStore {
        &self.resources
    }

    pub fn payloads(&self) -> &PayloadService {
        &self.payloads
    }

    pub fn strategies(&self) -> &[LoadedStrategy] {
        &self.strategies
    }

    pub fn strategy(&self, id: &str) -> Option<&LoadedStrategy> {
        self.strategies
            .iter()
            .find(|s| s.compiled.meta.id == id)
            .or_else(|| self.strategies.iter().find(|s| s.source == id))
    }

    pub fn select(
        &self,
        host: Option<&str>,
        server_ip: Option<IpAddr>,
        transport: TransportKind,
        port: u16,
        payload_proto: Option<Proto>,
        mode: RuleMode,
    ) -> Result<Option<FlowDecision>, MimifyError> {
        self.select_with_payload(host, server_ip, transport, port, payload_proto, mode, &[])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_with_payload(
        &self,
        host: Option<&str>,
        server_ip: Option<IpAddr>,
        transport: TransportKind,
        port: u16,
        payload_proto: Option<Proto>,
        mode: RuleMode,
        payload: &[u8],
    ) -> Result<Option<FlowDecision>, MimifyError> {
        for strategy in &self.strategies {
            if !strategy_rolls(strategy) {
                continue;
            }
            if !strategy.matcher.matches(host) || !strategy.matcher.matches_ip(server_ip) {
                continue;
            }
            if !self.plugin_matchers_match(strategy, host, port, transport, payload)? {
                continue;
            }
            if let Some(decision) =
                strategy_decision(strategy, None, host, transport, port, payload_proto, mode)
            {
                return Ok(Some(self.postprocess_decision(decision)));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_all_with_payload(
        &self,
        host: Option<&str>,
        server_ip: Option<IpAddr>,
        transport: TransportKind,
        port: u16,
        payload_proto: Option<Proto>,
        mode: RuleMode,
        payload: &[u8],
    ) -> Result<Vec<FlowDecision>, MimifyError> {
        let mut decisions = Vec::new();
        for strategy in &self.strategies {
            if !strategy_rolls(strategy) {
                continue;
            }
            if !strategy.matcher.matches(host) || !strategy.matcher.matches_ip(server_ip) {
                continue;
            }
            if !self.plugin_matchers_match(strategy, host, port, transport, payload)? {
                continue;
            }
            if let Some(decision) =
                strategy_decision(strategy, None, host, transport, port, payload_proto, mode)
            {
                decisions.push(self.postprocess_decision(decision));
            }
        }
        Ok(decisions)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_in_strategy(
        &self,
        strategy_id: &str,
        host: Option<&str>,
        server_ip: Option<IpAddr>,
        transport: TransportKind,
        port: u16,
        payload_proto: Option<Proto>,
        mode: RuleMode,
    ) -> Result<Option<FlowDecision>, MimifyError> {
        self.select_in_strategy_with_payload(
            strategy_id,
            host,
            server_ip,
            transport,
            port,
            payload_proto,
            mode,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_in_strategy_with_payload(
        &self,
        strategy_id: &str,
        host: Option<&str>,
        server_ip: Option<IpAddr>,
        transport: TransportKind,
        port: u16,
        payload_proto: Option<Proto>,
        mode: RuleMode,
        payload: &[u8],
    ) -> Result<Option<FlowDecision>, MimifyError> {
        let (base_id, forced_group) = match strategy_id.split_once('#') {
            Some((base, group)) => (base, Some(group)),
            None => (strategy_id, None),
        };
        let strategy = self
            .strategy(base_id)
            .ok_or_else(|| MimifyError::StrategyNotFound(base_id.to_owned()))?;
        if !strategy.matcher.matches_ip(server_ip) {
            return Ok(None);
        }
        if !self.plugin_matchers_match(strategy, host, port, transport, payload)? {
            return Ok(None);
        }
        let Some(mut decision) = strategy_decision(
            strategy,
            Some(base_id),
            host,
            transport,
            port,
            payload_proto,
            mode,
        ) else {
            return Ok(None);
        };
        if let Some(requested) = forced_group {
            let Some(chain) = decision.chain.as_mut() else {
                return Err(MimifyError::InvalidStrategy(format!(
                    "strategy {base_id} has no chain groups"
                )));
            };
            let mut matching: Vec<CompiledChainGroup> = chain
                .groups
                .iter()
                .filter(|group| group.name.as_deref() == Some(requested))
                .cloned()
                .collect();
            if matching.is_empty() {
                return Err(MimifyError::InvalidStrategy(format!(
                    "group {requested} not found in strategy {base_id}"
                )));
            }
            let first = matching[0].clone();
            chain.groups = std::mem::take(&mut matching);
            decision.rule.steps = first.steps.clone();
            decision.rule.name = first.name.clone();
            decision.rule.proto = first.proto;
            decision.rule.ports = first.ports.clone();
            decision.rule.mode = first.mode;
            return Ok(Some(decision));
        }
        Ok(Some(self.postprocess_decision(decision)))
    }

    pub fn note_chain_success(&self, strategy_id: &str, host: Option<&str>, group: Option<&str>) {
        let Some(group) = group else { return };
        let key = format!("{}|{}", strategy_id, host.unwrap_or_default());
        if let Ok(mut cache) = self.chain_cache.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(key, group.to_owned());
        }
    }

    fn postprocess_decision(&self, mut decision: FlowDecision) -> FlowDecision {
        let Some(chain) = decision.chain.clone() else {
            return decision;
        };
        if chain.host_cache {
            let key = format!(
                "{}|{}",
                decision.strategy_id,
                decision.host.as_deref().unwrap_or_default()
            );
            if let Ok(cache) = self.chain_cache.lock() {
                if let Some(group_name) = cache.get(&key) {
                    if let Some(mut current) = decision.chain.take() {
                        if let Some(index) = current
                            .groups
                            .iter()
                            .position(|group| group.name.as_deref() == Some(group_name.as_str()))
                        {
                            let selected = current.groups.remove(index);
                            current.groups.insert(0, selected);
                        }
                        decision.chain = Some(current);
                    }
                }
            }
            if let Some(current) = &decision.chain {
                if let Some(first) = current.groups.first() {
                    decision.rule.steps = first.steps.clone();
                    decision.rule.name = first.name.clone();
                    decision.rule.proto = first.proto;
                    decision.rule.ports = first.ports.clone();
                    decision.rule.mode = first.mode;
                }
            }
        }
        decision
    }

    fn plugin_matchers_match(
        &self,
        strategy: &LoadedStrategy,
        host: Option<&str>,
        port: u16,
        transport: TransportKind,
        payload: &[u8],
    ) -> Result<bool, MimifyError> {
        let matchers = &strategy.compiled.match_spec.matchers;
        if matchers.is_empty() {
            return Ok(true);
        }
        let plugin = self
            .payloads
            .plugin()
            .ok_or_else(|| PluginError::NotFound("matcher plugin runtime not loaded".into()))?;
        for matcher in matchers {
            let ctx = PluginMatchContext {
                host: host.map(str::to_owned),
                port,
                proto: match transport {
                    TransportKind::Tcp => "tcp".into(),
                    TransportKind::Udp => "udp".into(),
                },
                payload: payload.to_vec(),
            };
            if !plugin.matches(&matcher.name, &ctx, &matcher.params)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn strategy_decision(
    strategy: &LoadedStrategy,
    forced_id: Option<&str>,
    host: Option<&str>,
    transport: TransportKind,
    port: u16,
    payload_proto: Option<Proto>,
    mode: RuleMode,
) -> Option<FlowDecision> {
    let strategy_id = strategy.compiled.meta.id.clone();
    for (rule_index, rule) in strategy.compiled.rules.iter().enumerate() {
        if rule.mode != mode
            || !rule.allows_port(port)
            || !proto_matches(rule.proto, payload_proto, transport)
        {
            continue;
        }
        return Some(FlowDecision {
            strategy_id,
            rule_index,
            host: host.map(|h| h.to_ascii_lowercase()),
            rule: rule.clone(),
            chain: None,
        });
    }
    for (chain_index, chain) in strategy.compiled.chains.iter().enumerate() {
        let matching_groups: Vec<CompiledChainGroup> = chain
            .groups
            .iter()
            .filter(|group| {
                group.mode == mode
                    && group
                        .ports
                        .as_ref()
                        .map(|ports| ports.contains(&port))
                        .unwrap_or(true)
                    && proto_matches(group.proto, payload_proto, transport)
            })
            .cloned()
            .collect();
        if matching_groups.is_empty() {
            continue;
        }
        let first = &matching_groups[0];
        let rule = CompiledRule {
            name: first.name.clone(),
            proto: first.proto,
            ports: first.ports.clone(),
            mode: first.mode,
            steps: first.steps.clone(),
        };
        let _ = forced_id;
        return Some(FlowDecision {
            strategy_id,
            rule_index: chain_index,
            host: host.map(|h| h.to_ascii_lowercase()),
            rule,
            chain: Some(CompiledChain {
                name: chain.name.clone(),
                groups: matching_groups,
                circular: chain.circular,
                host_cache: chain.host_cache,
            }),
        });
    }
    None
}

fn proto_matches(rule: Proto, payload: Option<Proto>, transport: TransportKind) -> bool {
    if rule == Proto::Any {
        return true;
    }
    match (rule, payload) {
        (Proto::Tcp, _) => transport == TransportKind::Tcp,
        (Proto::Udp, _) => transport == TransportKind::Udp,
        (r, Some(p)) => r == p,
        (_, None) => false,
    }
}

pub fn make_payload_vars(
    fake_host: Option<&str>,
    fake_sni: Option<&str>,
    len: Option<usize>,
) -> PayloadVars {
    PayloadVars {
        host: fake_host.map(str::to_owned),
        sni: fake_sni.map(str::to_owned),
        len,
    }
}

pub fn step_payload_params(_step: &CompiledStep) -> toml::Table {
    toml::Table::new()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub transport: TransportKind,
    pub client: SocketAddr,
    pub server: SocketAddr,
}

pub struct FlowCache {
    max_entries: usize,
    entries: HashMap<FlowKey, (FlowDecision, Instant)>,
}

impl FlowCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowDecision> {
        self.entries.get(key).map(|(decision, _)| decision)
    }

    pub fn insert(&mut self, key: FlowKey, decision: FlowDecision) {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            if let Some(first) = self.entries.keys().next().cloned() {
                self.entries.remove(&first);
            }
        }
        self.entries.insert(key, (decision, Instant::now()));
    }

    pub fn prune(&mut self, max_age: Duration) {
        self.entries
            .retain(|_, (_, inserted)| inserted.elapsed() < max_age);
    }

    pub fn remove(&mut self, key: &FlowKey) {
        self.entries.remove(key);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Default)]
pub struct Stats {
    pub accepted: AtomicU64,
    pub passthrough: AtomicU64,
    pub errors: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub fake_packets: AtomicU64,
    pub dropped: AtomicU64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            passthrough: self.passthrough.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            fake_packets: self.fake_packets.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub accepted: u64,
    pub passthrough: u64,
    pub errors: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub fake_packets: u64,
    pub dropped: u64,
}

fn strategy_rolls(strategy: &LoadedStrategy) -> bool {
    let Some(masq) = &strategy.compiled.masquerade else {
        return true;
    };
    masq.probability >= 100 || fastrand::u8(1..=100) <= masq.probability
}

fn payload_names_for(steps: &[CompiledStep]) -> Vec<&str> {
    let mut names = Vec::new();
    for step in steps {
        match step {
            CompiledStep::Fake(params) => names.push(params.payload.as_str()),
            CompiledStep::QuicFake { payload, .. } => {
                if let Some(name) = payload.as_deref() {
                    names.push(name);
                }
            }
            CompiledStep::SynData { payload, .. } => names.push(payload.as_str()),
            CompiledStep::QuicUpgrade { payload, .. } => {
                if let Some(name) = payload.as_deref() {
                    names.push(name);
                }
            }
            _ => {}
        }
    }
    names
}

fn validate_masquerade_payloads(
    strategies: &[LoadedStrategy],
    payloads: &PayloadService,
) -> Result<(), MimifyError> {
    let vars = make_payload_vars(None, None, None);
    for loaded in strategies {
        let Some(masq) = &loaded.compiled.masquerade else {
            continue;
        };
        let Some(max_len) = masq.max_len else {
            continue;
        };
        let steps_iter = loaded
            .compiled
            .rules
            .iter()
            .map(|rule| rule.steps.as_slice())
            .chain(
                loaded
                    .compiled
                    .chains
                    .iter()
                    .flat_map(|chain| chain.groups.iter().map(|group| group.steps.as_slice())),
            );
        for steps in steps_iter {
            for name in payload_names_for(steps) {
                let resolved =
                    payloads
                        .resolve(name, &vars, &toml::Table::new())
                        .map_err(|error| {
                            MimifyError::InvalidStrategy(format!(
                                "strategy {} masquerade payload {name}: {error}",
                                loaded.compiled.meta.id
                            ))
                        })?;
                if resolved.len() > max_len {
                    return Err(MimifyError::InvalidStrategy(format!(
                        "strategy {} masquerade payload {name} length {} exceeds max_len {}",
                        loaded.compiled.meta.id,
                        resolved.len(),
                        max_len
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_patterns_match_subdomains_and_exact() {
        let exact = DomainPattern::parse("^example.com").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("www.example.com"));
        let wildcard = DomainPattern::parse("*.example.com").unwrap();
        assert!(!wildcard.matches("example.com"));
        assert!(wildcard.matches("a.example.com"));
        let plain = DomainPattern::parse("example.com").unwrap();
        assert!(plain.matches("example.com"));
        assert!(plain.matches("a.b.example.com"));
    }

    #[test]
    fn classifies_tls_payload() {
        let payload = mimify_payloads::generate_builtin(
            "tls_clienthello_chrome",
            &PayloadVars {
                sni: Some("lab.example.com".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let c = classify_payload(&payload);
        assert_eq!(c.kind, Some(Proto::Tls));
        assert_eq!(c.host.as_deref(), Some("lab.example.com"));
    }
}
