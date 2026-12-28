use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mimify_core::{classify_payload, Engine, FlowDecision, Proto, RuleMode, Stats, TransportKind};
use mimify_userspace::{build_stream_plan, connect_protected, send_plan, ProtectHook, StreamPlan};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const RESPONSE_TIMEOUT: Duration = Duration::from_millis(3000);
const MAX_ATTEMPTS: usize = 6;
const PREFERRED_STRATEGIES: &[&str] = &[
    "userspace-multirec",
    "userspace-tlsrec",
    "userspace-split-only",
    "userspace-disorder-clean",
    "userspace-balanced",
    "anti16kb",
    "userspace-disorder-lite",
    "userspace-disoob",
    "userspace-oob",
    "experimental-chain",
    "profile-generic",
];

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_upstream_task(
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
        match timeout(Duration::from_millis(60), up_rx.recv()).await {
            Ok(Some(chunk)) => initial.extend_from_slice(&chunk),
            _ => break,
        }
    }
    let classification = classify_payload(&initial);
    let host = classification.host.as_deref();
    let kind = classification.kind;
    let plans = match build_candidates(
        &engine,
        forced_strategy.as_deref(),
        host,
        dst,
        kind,
        &initial,
    ) {
        Ok(plans) => plans,
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    };
    if plans.is_empty() {
        stats.passthrough.fetch_add(1, Ordering::Relaxed);
        let mut stream = connect_protected(dst, protect, CONNECT_TIMEOUT).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&initial).await?;
        stats
            .bytes_up
            .fetch_add(initial.len() as u64, Ordering::Relaxed);
        return forward_rest(stream, up_rx, down_tx, stats).await;
    }
    let expect_response = matches!(kind, Some(Proto::Tls) | Some(Proto::Http));
    let mut attempts = plans;
    attempts.truncate(MAX_ATTEMPTS);
    if expect_response && !attempts.iter().any(StreamPlan::is_empty) {
        attempts.push(StreamPlan::empty());
    }
    let mut last_error: Option<io::Error> = None;
    for plan in attempts {
        let mut stream = match connect_protected(dst, protect.clone(), CONNECT_TIMEOUT).await {
            Ok(stream) => stream,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let sent = if plan.is_empty() {
            stream.write_all(&initial).await
        } else {
            send_plan(&mut stream, plan).await
        };
        if let Err(error) = sent {
            last_error = Some(error);
            continue;
        }
        if !expect_response {
            stats.accepted.fetch_add(1, Ordering::Relaxed);
            stats
                .bytes_up
                .fetch_add(initial.len() as u64, Ordering::Relaxed);
            return forward_rest(stream, up_rx, down_tx, stats).await;
        }
        let mut first_response = vec![0u8; 16 * 1024];
        let response = timeout(RESPONSE_TIMEOUT, stream.read(&mut first_response)).await;
        let read = match response {
            Ok(Ok(n)) if n > 0 => n,
            Ok(Ok(_)) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed before response",
                ));
                continue;
            }
            Ok(Err(error)) => {
                last_error = Some(error);
                continue;
            }
            Err(_) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no server response",
                ));
                continue;
            }
        };
        if kind == Some(Proto::Tls) && first_response[0] != 0x16 {
            last_error = Some(io::Error::new(io::ErrorKind::InvalidData, "tls alert"));
            continue;
        }
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        stats
            .bytes_up
            .fetch_add(initial.len() as u64, Ordering::Relaxed);
        stats.bytes_down.fetch_add(read as u64, Ordering::Relaxed);
        if down_tx.send(first_response[..read].to_vec()).await.is_err() {
            return Ok(());
        }
        return forward_rest(stream, up_rx, down_tx, stats).await;
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("no strategy worked")))
}

fn build_candidates(
    engine: &Engine,
    forced_strategy: Option<&str>,
    host: Option<&str>,
    dst: SocketAddr,
    kind: Option<Proto>,
    initial: &[u8],
) -> Result<Vec<StreamPlan>, String> {
    let mut decisions: Vec<FlowDecision> = Vec::new();
    if let Some(strategy_id) = forced_strategy {
        let decision = engine
            .select_in_strategy_with_payload(
                strategy_id,
                host,
                Some(dst.ip()),
                TransportKind::Tcp,
                dst.port(),
                kind,
                RuleMode::Userspace,
                initial,
            )
            .map_err(|error| error.to_string())?;
        if let Some(decision) = decision {
            decisions.push(decision);
        }
    }
    let mut all = engine
        .select_all_with_payload(
            host,
            Some(dst.ip()),
            TransportKind::Tcp,
            dst.port(),
            kind,
            RuleMode::Userspace,
            initial,
        )
        .map_err(|error| error.to_string())?;
    all.sort_by_key(|decision| rank(&decision.strategy_id));
    for decision in all {
        let duplicate = decisions.iter().any(|existing| {
            existing.strategy_id == decision.strategy_id
                && existing.rule_index == decision.rule_index
        });
        if !duplicate {
            decisions.push(decision);
        }
    }
    let mut plans: Vec<StreamPlan> = Vec::new();
    for decision in &decisions {
        let step_sets: Vec<&[mimify_core::CompiledStep]> = match &decision.chain {
            Some(chain) => chain
                .groups
                .iter()
                .filter(|group| group.mode == RuleMode::Userspace)
                .map(|group| group.steps.as_slice())
                .collect(),
            None => vec![decision.rule.steps.as_slice()],
        };
        for steps in step_sets {
            if let Ok(plan) = build_stream_plan(steps, initial, host, dst.port(), engine.payloads())
            {
                if !plans.contains(&plan) {
                    plans.push(plan);
                }
            }
        }
    }
    Ok(plans)
}

fn rank(strategy_id: &str) -> usize {
    PREFERRED_STRATEGIES
        .iter()
        .position(|id| *id == strategy_id)
        .unwrap_or(PREFERRED_STRATEGIES.len())
}

async fn forward_rest(
    stream: tokio::net::TcpStream,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::Sender<Vec<u8>>,
    stats: Arc<Stats>,
) -> Result<(), io::Error> {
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
