use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mimify_core::{Engine, Proto, RuleMode, TransportKind};
use mimify_userspace::{build_stream_plan, connect_protected, send_plan, ProtectHook};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

mod synth;
mod ttl;
pub use synth::synthesize_strategy_toml;
pub use ttl::estimate_hop_distance;

#[derive(Debug, Error)]
pub enum AutopilotError {
    #[error("engine error: {0}")]
    Engine(#[from] mimify_core::MimifyError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("plan error: {0}")]
    Plan(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct NetworkProfile {
    pub interface: Option<String>,
    pub gateway: Option<String>,
    pub network_profile: Option<String>,
    pub ssid: Option<String>,
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
}

impl NetworkProfile {
    pub fn key(&self) -> String {
        let interface = self.interface.as_deref().unwrap_or("default");
        let gateway = self.gateway.as_deref().unwrap_or("none");
        let network_profile = self.network_profile.as_deref().unwrap_or("unknown");
        let ssid = self.ssid.as_deref().unwrap_or("none");
        let base = format!("{interface}|{gateway}|{network_profile}|{ssid}");
        match self.asn.as_deref() {
            Some(asn) if !asn.is_empty() => format!("{base}|asn:{asn}"),
            _ => base,
        }
    }

    pub fn detect_desktop() -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Some(profile) = detect_linux() {
                return profile;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(profile) = detect_macos() {
                return profile;
            }
        }
        Self::default()
    }
}

#[cfg(target_os = "linux")]
fn detect_linux() -> Option<NetworkProfile> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[1] != "00000000" {
            continue;
        }
        let flags = u16::from_str_radix(fields[3], 16).ok()?;
        if flags & 0x0002 == 0 {
            continue;
        }
        let gateway_hex = u32::from_str_radix(fields[2], 16).ok()?;
        let gateway_ip = Ipv4Addr::from(u32::from_be(gateway_hex.swap_bytes()));
        let gateway = gateway_ip.to_string();
        let octets = gateway_ip.octets();
        let subnet = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
        return Some(NetworkProfile {
            interface: Some(fields[0].to_owned()),
            gateway: Some(gateway),
            network_profile: None,
            ssid: None,
            subnet: Some(subnet),
            asn: None,
        });
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_macos() -> Option<NetworkProfile> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut interface = None;
    let mut gateway = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            interface = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("gateway:") {
            gateway = Some(rest.trim().to_owned());
        }
    }
    if interface.is_none() && gateway.is_none() {
        None
    } else {
        Some(NetworkProfile {
            interface,
            gateway,
            network_profile: None,
            ssid: None,
            subnet: None,
            asn: None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
}

impl ProbeTarget {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

pub fn default_targets(engine: &Engine) -> Vec<ProbeTarget> {
    let mut targets = Vec::new();
    if let Some(text) = engine.resources().read_list("lists/targets.txt") {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let host = line.split_whitespace().next().unwrap_or(line);
            targets.push(ProbeTarget::new(host, 443));
        }
    }
    if targets.is_empty() {
        targets.push(ProbeTarget::new("example.com", 443));
        targets.push(ProbeTarget::new("www.example.org", 443));
        targets.push(ProbeTarget::new("www.iana.org", 443));
    }
    targets
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    None,
    Timeout,
    Connect,
    Reset,
    TlsAlert,
    HttpStatus,
    HttpRedirect,
    Empty,
    ZeroEof,
    SixteenKb,
    SniUnresponsive,
    QuicUnavailable,
    DnsUnavailable,
    Plan,
    NoRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub strategy_id: String,
    pub target: String,
    pub port: u16,
    pub success: bool,
    pub latency_ms: u64,
    pub failure: FailureKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuneEntry {
    pub strategy_id: String,
    pub score: i64,
    pub success_count: usize,
    pub total_count: usize,
    pub avg_latency_ms: u64,
    pub results: Vec<ProbeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuneReport {
    pub profile: NetworkProfile,
    pub entries: Vec<TuneEntry>,
    pub best: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TuneConfig {
    pub profile: NetworkProfile,
    pub targets: Vec<ProbeTarget>,
    pub timeout: Duration,
    pub max_targets: usize,
    pub protect: Option<ProtectHook>,
    pub strategy_filter: Option<Vec<String>>,
}

impl TuneConfig {
    pub fn new(profile: NetworkProfile, targets: Vec<ProbeTarget>) -> Self {
        Self {
            profile,
            targets,
            timeout: Duration::from_secs(3),
            max_targets: 5,
            protect: None,
            strategy_filter: None,
        }
    }
}

pub async fn probe_strategy(
    engine: Arc<Engine>,
    strategy_id: &str,
    target: &ProbeTarget,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> ProbeResult {
    let strategy_id_owned = strategy_id.to_owned();
    let host = target.host.clone();
    let port = target.port;
    let mut result = ProbeResult {
        strategy_id: strategy_id_owned.clone(),
        target: host.clone(),
        port,
        success: false,
        latency_ms: 0,
        failure: FailureKind::Connect,
    };
    let payload_proto = if port == 443 { Proto::Tls } else { Proto::Http };
    let payload = if port == 443 {
        let vars = mimify_payloads::PayloadVars {
            sni: Some(host.clone()),
            ..Default::default()
        };
        match engine
            .payloads()
            .resolve("tls_clienthello_chrome", &vars, &toml::Table::new())
        {
            Ok(bytes) => bytes,
            Err(_) => {
                result.failure = FailureKind::Plan;
                return result;
            }
        }
    } else {
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    };
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => {
            result.failure = FailureKind::Connect;
            return result;
        }
    };
    let Some(addr) = addrs.first().copied() else {
        result.failure = FailureKind::Connect;
        return result;
    };
    let decision = match engine.select_in_strategy_with_payload(
        &strategy_id_owned,
        Some(host.as_str()),
        Some(addr.ip()),
        TransportKind::Tcp,
        port,
        Some(payload_proto),
        RuleMode::Userspace,
        &payload,
    ) {
        Ok(Some(decision)) => decision,
        Ok(None) => {
            result.failure = FailureKind::NoRule;
            return result;
        }
        Err(_) => {
            result.failure = FailureKind::Plan;
            return result;
        }
    };
    let mut candidates: Vec<(Option<String>, Vec<mimify_core::CompiledStep>)> =
        match &decision.chain {
            Some(chain) => {
                let mut groups: Vec<(Option<String>, Vec<mimify_core::CompiledStep>)> = chain
                    .groups
                    .iter()
                    .map(|group| (group.name.clone(), group.steps.clone()))
                    .collect();
                if chain.circular && !groups.is_empty() {
                    let repeat = groups.clone();
                    groups.extend(repeat);
                }
                groups
            }
            None => vec![(None, decision.rule.steps.clone())],
        };
    if candidates.is_empty() {
        candidates.push((None, decision.rule.steps.clone()));
    }
    let mut last_failure = FailureKind::Plan;
    for (group_name, steps) in candidates {
        let plan = match build_stream_plan(
            &steps,
            &payload,
            Some(host.as_str()),
            port,
            engine.payloads(),
        ) {
            Ok(plan) => plan,
            Err(_) => {
                last_failure = FailureKind::Plan;
                continue;
            }
        };
        let started = Instant::now();
        let probe = async {
            let mut stream = connect_protected(addr, protect.clone(), timeout).await?;
            let _ = stream.set_nodelay(true);
            send_plan(&mut stream, plan).await?;
            let mut buffer = vec![0u8; 2048];
            let mut total = 0usize;
            while total < buffer.len() {
                let n = stream.read(&mut buffer[total..]).await?;
                if n == 0 {
                    break;
                }
                total += n;
                if total >= 5 && buffer[0] == 0x16 {
                    break;
                }
                if total >= 12 && buffer.starts_with(b"HTTP/") {
                    break;
                }
            }
            buffer.truncate(total);
            Ok::<Vec<u8>, std::io::Error>(buffer)
        };
        match tokio::time::timeout(timeout, probe).await {
            Ok(Ok(response)) => {
                result.latency_ms = started.elapsed().as_millis() as u64;
                let (success, failure) = classify_response(&response);
                if success {
                    result.success = true;
                    result.failure = FailureKind::None;
                    engine.note_chain_success(
                        &strategy_id_owned,
                        Some(&host),
                        group_name.as_deref(),
                    );
                    return result;
                }
                last_failure = failure;
            }
            Ok(Err(error)) => {
                result.latency_ms = started.elapsed().as_millis() as u64;
                last_failure = match error.kind() {
                    std::io::ErrorKind::TimedOut => FailureKind::Timeout,
                    std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe => FailureKind::Reset,
                    _ => FailureKind::Connect,
                };
            }
            Err(_) => {
                result.latency_ms = timeout.as_millis() as u64;
                last_failure = FailureKind::Timeout;
            }
        }
    }
    result.failure = last_failure;
    result
}

fn classify_response(response: &[u8]) -> (bool, FailureKind) {
    if response.is_empty() {
        return (false, FailureKind::ZeroEof);
    }
    if response.starts_with(b"\x16") {
        return (true, FailureKind::None);
    }
    if response.starts_with(b"\x15") {
        return (false, FailureKind::TlsAlert);
    }
    if response.starts_with(b"HTTP/") {
        let head = String::from_utf8_lossy(response);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        if status == 403 || status == 451 {
            return (false, FailureKind::HttpStatus);
        }
        if (300..400).contains(&status) {
            return (false, FailureKind::HttpRedirect);
        }
        if (200..300).contains(&status) {
            return (true, FailureKind::None);
        }
        return (false, FailureKind::HttpStatus);
    }
    (false, FailureKind::TlsAlert)
}

pub fn strategy_has_userspace_rules(engine: &Engine, strategy_id: &str) -> bool {
    engine
        .strategy(strategy_id)
        .map(|s| {
            s.compiled
                .rules
                .iter()
                .any(|rule| rule.mode == RuleMode::Userspace)
        })
        .unwrap_or(false)
}

pub async fn tune(engine: Arc<Engine>, config: TuneConfig) -> TuneReport {
    let mut targets = config.targets.clone();
    if targets.len() > config.max_targets && config.max_targets > 0 {
        targets.truncate(config.max_targets);
    }
    if targets.is_empty() {
        targets = default_targets(&engine);
    }
    let strategy_ids: Vec<String> = engine
        .strategies()
        .iter()
        .filter(|s| {
            s.compiled
                .rules
                .iter()
                .any(|rule| rule.mode == RuleMode::Userspace)
        })
        .map(|s| s.compiled.meta.id.clone())
        .filter(|id| {
            config
                .strategy_filter
                .as_ref()
                .map(|filter| filter.iter().any(|item| item == id))
                .unwrap_or(true)
        })
        .collect();
    let mut set = JoinSet::new();
    for strategy_id in strategy_ids {
        let engine_clone = Arc::clone(&engine);
        let targets_clone = targets.clone();
        let timeout = config.timeout;
        let protect = config.protect.clone();
        set.spawn(async move {
            let mut results = Vec::with_capacity(targets_clone.len());
            for target in &targets_clone {
                let result = probe_strategy(
                    Arc::clone(&engine_clone),
                    &strategy_id,
                    target,
                    timeout,
                    protect.clone(),
                )
                .await;
                results.push(result);
            }
            let success_count = results.iter().filter(|r| r.success).count();
            let total_count = results.len();
            let avg_latency_ms = if success_count == 0 {
                results.iter().map(|r| r.latency_ms).sum::<u64>() / total_count.max(1) as u64
            } else {
                results
                    .iter()
                    .filter(|r| r.success)
                    .map(|r| r.latency_ms)
                    .sum::<u64>()
                    / success_count as u64
            };
            let mut score = success_count as i64 * 10_000;
            if success_count == total_count && total_count > 0 {
                score += 5_000;
            }
            score -= avg_latency_ms as i64 * 5;
            TuneEntry {
                strategy_id,
                score,
                success_count,
                total_count,
                avg_latency_ms,
                results,
            }
        });
    }
    let mut entries = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(entry) = joined {
            entries.push(entry);
        }
    }
    entries.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.avg_latency_ms.cmp(&b.avg_latency_ms))
            .then_with(|| a.strategy_id.cmp(&b.strategy_id))
    });
    let best = entries
        .iter()
        .find(|entry| entry.success_count > 0)
        .map(|entry| entry.strategy_id.clone());
    TuneReport {
        profile: config.profile,
        entries,
        best,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileChoice {
    pub strategy_id: String,
    pub score: i64,
    pub updated_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AutopilotState {
    pub profiles: HashMap<String, ProfileChoice>,
}

pub struct AutopilotStore {
    path: PathBuf,
    state: AutopilotState,
}

impl AutopilotStore {
    pub fn load(path: PathBuf) -> Self {
        let state = fs::read_to_string(&path)
            .ok()
            .and_then(|text| toml::from_str::<AutopilotState>(&text).ok())
            .unwrap_or_default();
        Self { path, state }
    }

    pub fn choose(&self, profile: &NetworkProfile) -> Option<&ProfileChoice> {
        self.state.profiles.get(&profile.key())
    }

    pub fn choose_for_network(&self, profile: &NetworkProfile) -> Option<&ProfileChoice> {
        if let Some(choice) = self.choose(profile) {
            return Some(choice);
        }
        let interface = profile.interface.as_deref().unwrap_or("default");
        let network_profile = profile.network_profile.as_deref().unwrap_or("unknown");
        if let Some(choice) = self
            .state
            .profiles
            .iter()
            .find(|(key, _)| {
                let parts: Vec<&str> = key.split('|').collect();
                parts.len() >= 3 && parts[0] == interface && parts[2] == network_profile
            })
            .map(|(_, choice)| choice)
        {
            return Some(choice);
        }
        if let Some(subnet) = profile.subnet.as_deref() {
            if let Some(choice) = self
                .state
                .profiles
                .iter()
                .find(|(key, choice)| {
                    let parts: Vec<&str> = key.split('|').collect();
                    if parts.len() < 4 || parts[2] != network_profile {
                        return false;
                    }
                    let candidate = parts[1];
                    candidate == subnet
                        || candidate.starts_with(&format!("{}/", subnet.trim_end_matches("/24")))
                        || Self::same_subnet(candidate, subnet)
                })
                .map(|(_, choice)| choice)
            {
                return Some(choice);
            }
        }
        if let Some(asn) = profile.asn.as_deref() {
            let suffix = format!("|asn:{asn}");
            if let Some(choice) = self
                .state
                .profiles
                .iter()
                .find(|(key, choice)| {
                    key.ends_with(&suffix) && {
                        let parts: Vec<&str> = key.split('|').collect();
                        parts.len() >= 3 && parts[2] == network_profile && choice.score > 0
                    }
                })
                .map(|(_, choice)| choice)
            {
                return Some(choice);
            }
            if let Some(choice) = self
                .state
                .profiles
                .iter()
                .find(|(key, _)| key.ends_with(&suffix))
                .map(|(_, choice)| choice)
            {
                return Some(choice);
            }
        }
        let gateway = profile.gateway.as_deref()?;
        self.state
            .profiles
            .iter()
            .find(|(key, _)| {
                let parts: Vec<&str> = key.split('|').collect();
                parts.len() >= 4 && parts[1] == gateway && parts[2] == network_profile
            })
            .map(|(_, choice)| choice)
    }

    fn same_subnet(candidate: &str, subnet: &str) -> bool {
        let prefix = subnet.trim_end_matches("/24").trim_end_matches(".0");
        candidate.starts_with(prefix)
    }

    pub fn set(&mut self, profile: &NetworkProfile, strategy_id: &str, score: i64) {
        let updated_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.state.profiles.insert(
            profile.key(),
            ProfileChoice {
                strategy_id: strategy_id.to_owned(),
                score,
                updated_unix,
            },
        );
    }

    pub fn record_report(&mut self, report: &TuneReport) {
        if let Some(best) = &report.best {
            let score = report
                .entries
                .iter()
                .find(|entry| &entry.strategy_id == best)
                .map(|entry| entry.score)
                .unwrap_or(0);
            self.set(&report.profile, best, score);
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(&self.state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        fs::write(&self.path, text)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> Vec<(String, ProfileChoice)> {
        let mut list: Vec<(String, ProfileChoice)> = self
            .state
            .profiles
            .iter()
            .map(|(key, choice)| (key.clone(), choice.clone()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkCondition {
    Open,
    Degraded,
    Limited,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryResult {
    pub name: String,
    pub target: String,
    pub port: u16,
    pub reachable: bool,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiagnosis {
    pub condition: NetworkCondition,
    pub detail: String,
    pub primary_reachable: bool,
    pub secondary_reachable: bool,
    pub sixteen_kb_shaper: bool,
    pub dns_ok: bool,
    pub http_unavailable: bool,
    pub quic_unavailable: bool,
    pub sni_unresponsive: bool,
    pub canaries: Vec<CanaryResult>,
}

pub async fn diagnose(
    engine: Arc<Engine>,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> NetworkDiagnosis {
    let primary_target = engine
        .resources()
        .read_list("lists/reference.txt")
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "www.iana.org".to_owned());
    let secondary_target = "example.com".to_owned();
    let dns_ok = tokio::time::timeout(
        timeout,
        tokio::net::lookup_host((secondary_target.as_str(), 443)),
    )
    .await
    .ok()
    .and_then(|result| result.ok())
    .map(|mut iter| iter.next().is_some())
    .unwrap_or(false);
    let primary_started = Instant::now();
    let primary = direct_tls_probe(&primary_target, 443, timeout, protect.clone()).await;
    let primary_latency = primary_started.elapsed().as_millis() as u64;
    let secondary_started = Instant::now();
    let secondary = direct_tls_probe(&secondary_target, 443, timeout, protect.clone()).await;
    let secondary_latency = secondary_started.elapsed().as_millis() as u64;
    let http_started = Instant::now();
    let http_ok = direct_http_probe(&secondary_target, 80, timeout, protect.clone()).await;
    let http_latency = http_started.elapsed().as_millis() as u64;
    let quic_started = Instant::now();
    let quic_ok = direct_quic_probe(&secondary_target, 443, timeout, protect.clone()).await;
    let quic_latency = quic_started.elapsed().as_millis() as u64;
    let sixteen_kb_shaper = if secondary || http_ok {
        detect_16kb_shaper(&secondary_target, 80, timeout, protect).await
    } else {
        false
    };
    let http_unavailable = dns_ok && secondary && !http_ok;
    let quic_unavailable = dns_ok && secondary && !quic_ok;
    let sni_unresponsive = dns_ok && !secondary && primary;
    let canaries = vec![
        CanaryResult {
            name: "reference-tls".to_owned(),
            target: primary_target.clone(),
            port: 443,
            reachable: primary,
            latency_ms: primary_latency,
        },
        CanaryResult {
            name: "secondary-tls".to_owned(),
            target: secondary_target.clone(),
            port: 443,
            reachable: secondary,
            latency_ms: secondary_latency,
        },
        CanaryResult {
            name: "secondary-http".to_owned(),
            target: secondary_target.clone(),
            port: 80,
            reachable: http_ok,
            latency_ms: http_latency,
        },
        CanaryResult {
            name: "secondary-quic".to_owned(),
            target: secondary_target.clone(),
            port: 443,
            reachable: quic_ok,
            latency_ms: quic_latency,
        },
    ];
    let (condition, detail) = match (primary, secondary) {
        (true, true) => (
            NetworkCondition::Open,
            "direct TLS works for reference and secondary hosts".to_owned(),
        ),
        (true, false) => (
            NetworkCondition::Limited,
            "reference host reachable; secondary host does not respond directly".to_owned(),
        ),
        (false, false) => (
            NetworkCondition::Offline,
            "neither reference nor secondary host is reachable directly".to_owned(),
        ),
        (false, true) => (
            NetworkCondition::Degraded,
            "secondary host works while reference host did not respond".to_owned(),
        ),
    };
    let mut notes = Vec::new();
    if sixteen_kb_shaper {
        notes.push("detected 16 KiB shaper");
    }
    if http_unavailable {
        notes.push("HTTP did not respond while TLS works");
    }
    if quic_unavailable {
        notes.push("QUIC/UDP 443 did not respond");
    }
    if sni_unresponsive {
        notes.push("SNI did not respond");
    }
    if !dns_ok {
        notes.push("DNS resolution failed");
    }
    let detail = if notes.is_empty() {
        detail
    } else {
        format!("{detail}; {}", notes.join(", "))
    };
    NetworkDiagnosis {
        condition,
        detail,
        primary_reachable: primary,
        secondary_reachable: secondary,
        sixteen_kb_shaper,
        dns_ok,
        http_unavailable,
        quic_unavailable,
        sni_unresponsive,
        canaries,
    }
}

pub async fn detect_16kb_shaper(
    host: &str,
    port: u16,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> bool {
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => return false,
    };
    let Some(addr) = addrs.first().copied() else {
        return false;
    };
    let mut stream = match connect_protected(addr, protect, timeout).await {
        Ok(stream) => stream,
        Err(_) => return false,
    };
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-65535\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut buffer = vec![0u8; 8192];
    let mut total = 0usize;
    loop {
        match tokio::time::timeout(timeout, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => return false,
            Ok(Ok(n)) => {
                total += n;
                if total >= 32_768 {
                    return false;
                }
            }
            Ok(Err(_)) => return total >= 16_384 && total < 32_768,
            Err(_) => return total >= 16_384 && total < 32_768,
        }
    }
}

async fn direct_tls_probe(
    host: &str,
    port: u16,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> bool {
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => return false,
    };
    let Some(addr) = addrs.first().copied() else {
        return false;
    };
    let probe = async {
        let mut stream = connect_protected(addr, protect, timeout).await?;
        let vars = mimify_payloads::PayloadVars {
            sni: Some(host.to_owned()),
            ..Default::default()
        };
        let hello = mimify_payloads::generate_builtin("tls_clienthello_chrome", &vars)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        stream.write_all(&hello).await?;
        let mut head = [0u8; 5];
        let n = stream.read(&mut head).await?;
        Ok::<bool, std::io::Error>(n >= 5 && head[0] == 0x16)
    };
    matches!(tokio::time::timeout(timeout, probe).await, Ok(Ok(true)))
}

async fn direct_http_probe(
    host: &str,
    port: u16,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> bool {
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => return false,
    };
    let Some(addr) = addrs.first().copied() else {
        return false;
    };
    let probe = async {
        let mut stream = connect_protected(addr, protect, timeout).await?;
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let mut head = [0u8; 12];
        let n = stream.read(&mut head).await?;
        Ok::<bool, std::io::Error>(n >= 12 && head.starts_with(b"HTTP/"))
    };
    matches!(tokio::time::timeout(timeout, probe).await, Ok(Ok(true)))
}

async fn direct_quic_probe(
    host: &str,
    port: u16,
    timeout: Duration,
    protect: Option<ProtectHook>,
) -> bool {
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => return false,
    };
    let Some(addr) = addrs.first().copied() else {
        return false;
    };
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        "[::]:0".parse().unwrap_or(addr)
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else {
        return false;
    };
    if let Some(hook) = &protect {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if !hook(socket.as_raw_fd()) {
                return false;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = hook;
        }
    }
    if socket.connect(addr).await.is_err() {
        return false;
    }
    let vars = mimify_payloads::PayloadVars {
        sni: Some(host.to_owned()),
        ..Default::default()
    };
    let Ok(initial) = mimify_payloads::generate_builtin("quic_initial_v1", &vars) else {
        return false;
    };
    if socket.send(&initial).await.is_err() {
        return false;
    }
    let mut buffer = [0u8; 2048];
    matches!(
        tokio::time::timeout(timeout, socket.recv(&mut buffer)).await,
        Ok(Ok(n)) if n > 0
    )
}
