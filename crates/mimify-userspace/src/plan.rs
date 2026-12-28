use std::collections::BTreeMap;

use mimify_core::{make_payload_vars, CompiledStep, PayloadService, PluginActionContext, RuleMode};
use mimify_proto::http::apply_http_mix;
use mimify_proto::{mutate_tls_client_hello, resplit_tls_record, Dissection, PosSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamOp {
    Data { bytes: Vec<u8>, delay_ms: u64 },
    Oob { byte: u8, delay_ms: u64 },
    SetTtl(u8),
    RestoreTtl(u8),
    WindowClamp(u32),
    WindowClampAuto(u32),
    WindowClampAutoRestore(u32),
    RecvBuffer(u32),
    Mss(u16),
    DropSack,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamPlan {
    pub ops: Vec<StreamOp>,
}

impl StreamPlan {
    pub fn empty() -> Self {
        Self { ops: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

struct Flight {
    original: Vec<u8>,
    dissection: Dissection,
    current: Vec<u8>,
    map: Vec<usize>,
    cuts_orig: BTreeMap<usize, u64>,
    oobs_orig: Vec<(usize, u8)>,
    low_ttl: Option<u8>,
    extra_delay: u64,
    wssize: Option<(u32, Option<u32>, bool)>,
    rcvbuf: Option<(u32, Option<u32>)>,
    mss: Option<u16>,
    drop_sack: bool,
}

impl Flight {
    fn new(initial: &[u8]) -> Self {
        Self {
            original: initial.to_vec(),
            dissection: Dissection::from_payload(initial),
            current: initial.to_vec(),
            map: (0..=initial.len()).collect(),
            cuts_orig: BTreeMap::new(),
            oobs_orig: Vec::new(),
            low_ttl: None,
            extra_delay: 0,
            wssize: None,
            rcvbuf: None,
            mss: None,
            drop_sack: false,
        }
    }

    fn apply_tls_mod(&mut self, mods: &[String]) -> Result<(), String> {
        let Some(mutated) = mutate_tls_client_hello(&self.current, mods) else {
            return Ok(());
        };
        if mutated.len() == self.current.len() {
            self.current = mutated;
        }
        Ok(())
    }

    fn resolve(&self, pos: &PosSpec) -> Result<usize, String> {
        pos.resolve(&self.dissection, &self.original)
    }

    fn current_offset(&self, orig: usize) -> usize {
        let idx = orig.min(self.map.len().saturating_sub(1));
        self.map
            .get(idx)
            .copied()
            .unwrap_or(self.current.len())
            .min(self.current.len())
    }

    fn apply_http_mix(&mut self, flags: mimify_proto::HttpMixFlags) -> Result<(), String> {
        let (new_bytes, old_to_new) = apply_http_mix(&self.current, flags)?;
        let mut new_map = Vec::with_capacity(self.map.len());
        for off in &self.map {
            let old_off = (*off).min(old_to_new.len().saturating_sub(1));
            new_map.push(old_to_new[old_off]);
        }
        self.current = new_bytes;
        self.map = new_map;
        Ok(())
    }

    fn apply_tlsrec(&mut self, orig_pos: usize) -> Result<(), String> {
        let current_cut = self.current_offset(orig_pos);
        if self.current.len() < 5 || self.current[0] != 0x16 {
            return Ok(());
        }
        let record_len = u16::from_be_bytes([self.current[3], self.current[4]]) as usize;
        if self.current.len() != record_len + 5 {
            return Ok(());
        }
        if current_cut <= 5 || current_cut >= self.current.len() {
            return Ok(());
        }
        let payload_cut = current_cut - 5;
        let old_current = self.current.clone();
        let Some(chunks) = resplit_tls_record(&old_current, &[payload_cut]) else {
            return Ok(());
        };
        if chunks.len() <= 1 {
            return Ok(());
        }
        let new_len: usize = chunks.iter().map(Vec::len).sum();
        let mut new_current = Vec::with_capacity(new_len);
        for chunk in &chunks {
            new_current.extend_from_slice(chunk);
        }
        let mut old_to_new = vec![0usize; old_current.len() + 1];
        let segment_count = chunks.len();
        let mut seg_index = 0usize;
        for (i, slot) in old_to_new.iter_mut().enumerate().take(old_current.len()) {
            if i < 5 {
                *slot = i;
            } else {
                let payload_off = i - 5;
                if seg_index + 1 < segment_count && payload_off >= payload_cut {
                    seg_index += 1;
                }
                *slot = 5 + 5 * seg_index + payload_off;
            }
        }
        old_to_new[old_current.len()] = new_len;
        let mut new_map = Vec::with_capacity(self.map.len());
        for off in &self.map {
            let old_off = (*off).min(old_current.len());
            new_map.push(old_to_new[old_off]);
        }
        self.current = new_current;
        self.map = new_map;
        Ok(())
    }

    fn plugin_replace(&mut self, chunks: &[Vec<u8>], delay_ms: u64) {
        let new_current: Vec<u8> = chunks.iter().flatten().copied().collect();
        let new_len = new_current.len();
        let old_len = self.current.len().max(1);
        let mut new_map = Vec::with_capacity(self.map.len());
        for off in &self.map {
            let mapped = if new_len == self.current.len() {
                *off
            } else {
                ((*off as u128 * new_len as u128) / old_len as u128) as usize
            };
            new_map.push(mapped.min(new_len));
        }
        self.current = new_current;
        self.map = new_map;
        if delay_ms > 0 {
            self.extra_delay = self.extra_delay.saturating_add(delay_ms);
        }
    }

    fn finish(self) -> StreamPlan {
        let len = self.current.len();
        let mut cuts: BTreeMap<usize, u64> = BTreeMap::new();
        for (orig, delay) in &self.cuts_orig {
            let pos = self.current_offset(*orig);
            if pos > 0 && pos < len {
                cuts.insert(pos, *delay);
            }
        }
        let mut oob_events: Vec<(usize, u8)> = Vec::new();
        for (orig, byte) in &self.oobs_orig {
            let pos = self.current_offset(*orig);
            if pos <= len {
                oob_events.push((pos, *byte));
            }
        }
        let mut boundaries: Vec<usize> = cuts.keys().copied().collect();
        for (pos, _) in &oob_events {
            if *pos > 0 && *pos < len {
                boundaries.push(*pos);
            }
        }
        boundaries.push(0);
        boundaries.push(len);
        boundaries.sort_unstable();
        boundaries.dedup();
        let mut ops = Vec::new();
        if let Some(ttl) = self.low_ttl {
            ops.push(StreamOp::SetTtl(ttl));
        }
        if let Some((clamp, _, auto)) = self.wssize {
            if auto {
                ops.push(StreamOp::WindowClampAuto(clamp));
            } else {
                ops.push(StreamOp::WindowClamp(clamp));
            }
        }
        if let Some((init, _)) = self.rcvbuf {
            ops.push(StreamOp::RecvBuffer(init));
        }
        if let Some(bytes) = self.mss {
            ops.push(StreamOp::Mss(bytes));
        }
        if self.drop_sack {
            ops.push(StreamOp::DropSack);
        }
        let mut sent_first = false;
        let mut pending_delay = self.extra_delay;
        for window in boundaries.windows(2) {
            let start = window[0];
            let end = window[1];
            let oob_at_start: Vec<u8> = oob_events
                .iter()
                .filter(|(pos, _)| *pos == start)
                .map(|(_, byte)| *byte)
                .collect();
            for byte in oob_at_start {
                ops.push(StreamOp::Oob { byte, delay_ms: 0 });
            }
            if end > start {
                let delay_after = cuts.get(&end).copied().unwrap_or(0);
                ops.push(StreamOp::Data {
                    bytes: self.current[start..end].to_vec(),
                    delay_ms: delay_after,
                });
                if !sent_first {
                    if let Some(ttl) = self.low_ttl {
                        let _ = ttl;
                        ops.push(StreamOp::RestoreTtl(64));
                    }
                    if let Some((_, Some(restore), auto)) = self.wssize {
                        if auto {
                            ops.push(StreamOp::WindowClampAutoRestore(restore));
                        } else {
                            ops.push(StreamOp::WindowClamp(restore));
                        }
                    }
                    if let Some((_, Some(restore))) = self.rcvbuf {
                        ops.push(StreamOp::RecvBuffer(restore));
                    }
                    if pending_delay > 0 {
                        if let Some(StreamOp::Data { delay_ms, .. }) = ops
                            .iter_mut()
                            .rev()
                            .find(|op| matches!(op, StreamOp::Data { .. }))
                        {
                            *delay_ms = delay_ms.saturating_add(pending_delay);
                        }
                        pending_delay = 0;
                    }
                    sent_first = true;
                }
            }
        }
        if len > 0 {
            if let Some((pos, byte)) = oob_events.iter().find(|(pos, _)| *pos == len) {
                let _ = pos;
                ops.push(StreamOp::Oob {
                    byte: *byte,
                    delay_ms: 0,
                });
            }
        }
        StreamPlan { ops }
    }
}

pub fn build_stream_plan(
    steps: &[CompiledStep],
    initial: &[u8],
    target_host: Option<&str>,
    port: u16,
    payload_service: &PayloadService,
) -> Result<StreamPlan, String> {
    let mut flight = Flight::new(initial);
    for step in steps {
        match step {
            CompiledStep::Tlsrec { split_at } => {
                let orig = flight.resolve(split_at)?;
                flight.apply_tlsrec(orig)?;
            }
            CompiledStep::Split { pos, delay_ms } => {
                for spec in pos {
                    for orig in spec.resolve_all(&flight.dissection, &flight.original)? {
                        if orig > 0 && orig < flight.original.len() {
                            flight.cuts_orig.insert(orig, *delay_ms);
                        }
                    }
                }
            }
            CompiledStep::Oob { pos, byte } => {
                let orig = flight.resolve(pos)?;
                flight.oobs_orig.push((orig, *byte));
            }
            CompiledStep::HttpMix(flags) => {
                flight.apply_http_mix(*flags)?;
            }
            CompiledStep::Disoob { pos, ttl, byte } => {
                let orig = flight.resolve(pos)?;
                if orig > 0 && orig < flight.original.len() {
                    flight.cuts_orig.entry(orig).or_insert(0);
                }
                flight.oobs_orig.push((orig, *byte));
                if *ttl > 0 {
                    flight.low_ttl = Some(*ttl);
                }
            }
            CompiledStep::TlsMod { mods } => {
                flight.apply_tls_mod(mods)?;
            }
            CompiledStep::Wssize {
                clamp,
                restore,
                auto,
            } => {
                let restore_value = if *auto {
                    Some(restore.unwrap_or(65_535))
                } else {
                    *restore
                };
                flight.wssize = Some((*clamp, restore_value, *auto));
            }
            CompiledStep::Rcvbuf { init, restore } => {
                flight.rcvbuf = Some((*init, *restore));
            }
            CompiledStep::Mss { bytes } => {
                flight.mss = Some(*bytes);
            }
            CompiledStep::DropSack => {
                flight.drop_sack = true;
            }
            CompiledStep::DisorderLite { pos, ttl } => {
                for (index, spec) in pos.iter().enumerate() {
                    let orig = flight.resolve(spec)?;
                    if orig > 0 && orig < flight.original.len() {
                        flight.cuts_orig.entry(orig).or_insert(0);
                    }
                    if index == 0 && *ttl > 0 {
                        flight.low_ttl = Some(*ttl);
                    }
                }
            }
            CompiledStep::Plugin { name, params } => {
                let plugin = payload_service.plugin().ok_or_else(|| {
                    format!("plugin {name} requested but no plugin runtime loaded")
                })?;
                let classification = mimify_core::classify_payload(&flight.current);
                let ctx = PluginActionContext {
                    mode: RuleMode::Userspace,
                    host: target_host.map(str::to_owned),
                    port,
                    proto: format!("{:?}", classification.kind).to_ascii_lowercase(),
                    payload: flight.current.clone(),
                    raw_packet: None,
                    params: params.clone(),
                };
                let output = plugin
                    .execute_action(name, &ctx)
                    .map_err(|e| format!("plugin {name}: {e}"))?;
                if output.drop_original {
                    return Ok(StreamPlan::empty());
                }
                if !output.chunks.is_empty() {
                    flight.plugin_replace(&output.chunks, output.delay_ms);
                }
            }
            other => {
                return Err(format!(
                    "action {} is not available in userspace mode",
                    other.action_name()
                ));
            }
        }
    }
    Ok(flight.finish())
}

pub fn resolve_seqovl_pattern(
    pattern: Option<&str>,
    payload_service: &PayloadService,
    host: Option<&str>,
) -> Option<Vec<u8>> {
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
    if let Ok(bytes) = payload_service.resolve(pattern, &vars, &toml::Table::new()) {
        return Some(bytes);
    }
    Some(pattern.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimify_core::{CompiledStep, ResourceStore};
    use mimify_proto::PosSpec;

    fn payload_service() -> PayloadService {
        let resources = ResourceStore::new(None);
        PayloadService::new(&resources, None)
    }

    fn sample_hello() -> Vec<u8> {
        mimify_payloads::generate_builtin(
            "tls_clienthello_chrome",
            &mimify_payloads::PayloadVars {
                sni: Some("example.com".into()),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn splits_and_oob_positions_resolve() {
        let payload = sample_hello();
        let steps = vec![
            CompiledStep::Split {
                pos: vec![
                    PosSpec::parse("sni").unwrap(),
                    PosSpec::parse("midsld").unwrap(),
                ],
                delay_ms: 5,
            },
            CompiledStep::Oob {
                pos: PosSpec::parse("2").unwrap(),
                byte: 0,
            },
        ];
        let plan = build_stream_plan(
            &steps,
            &payload,
            Some("example.com"),
            443,
            &payload_service(),
        )
        .unwrap();
        assert!(plan
            .ops
            .iter()
            .any(|op| matches!(op, StreamOp::Oob { byte: 0, .. })));
        let data: Vec<u8> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                StreamOp::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(data, payload);
    }

    #[test]
    fn tlsrec_keeps_valid_records_and_order() {
        let payload = sample_hello();
        let steps = vec![CompiledStep::Tlsrec {
            split_at: PosSpec::parse("midsld").unwrap(),
        }];
        let plan = build_stream_plan(
            &steps,
            &payload,
            Some("example.com"),
            443,
            &payload_service(),
        )
        .unwrap();
        let data: Vec<u8> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                StreamOp::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(data.len() > payload.len());
        let mut offset = 0usize;
        let mut records = 0usize;
        let mut recombined = Vec::new();
        while offset < data.len() {
            assert_eq!(data[offset], 0x16);
            let record_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
            let end = offset + 5 + record_len;
            assert!(end <= data.len());
            recombined.extend_from_slice(&data[offset + 5..end]);
            offset = end;
            records += 1;
        }
        assert!(records >= 2);
        assert_eq!(recombined, payload[5..]);
    }

    #[test]
    fn shaping_actions_emit_window_mss_rcvbuf_and_tls_mutation() {
        let payload = sample_hello();
        let steps = vec![
            CompiledStep::TlsMod {
                mods: vec!["rand".into(), "dupsid".into()],
            },
            CompiledStep::Wssize {
                clamp: 1024,
                restore: Some(4096),
                auto: false,
            },
            CompiledStep::Rcvbuf {
                init: 16384,
                restore: None,
            },
            CompiledStep::Mss { bytes: 1200 },
            CompiledStep::Disoob {
                pos: PosSpec::parse("sni").unwrap(),
                ttl: 5,
                byte: 0,
            },
        ];
        let plan = build_stream_plan(
            &steps,
            &payload,
            Some("example.com"),
            443,
            &payload_service(),
        )
        .unwrap();
        assert!(plan
            .ops
            .iter()
            .any(|op| matches!(op, StreamOp::WindowClamp(1024))));
        assert!(plan
            .ops
            .iter()
            .any(|op| matches!(op, StreamOp::WindowClamp(4096))));
        assert!(plan
            .ops
            .iter()
            .any(|op| matches!(op, StreamOp::RecvBuffer(16384))));
        assert!(plan.ops.iter().any(|op| matches!(op, StreamOp::Mss(1200))));
        assert!(plan.ops.iter().any(|op| matches!(op, StreamOp::SetTtl(5))));
        assert!(plan
            .ops
            .iter()
            .any(|op| matches!(op, StreamOp::Oob { byte: 0, .. })));
        let data: Vec<u8> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                StreamOp::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(data.len(), payload.len());
        assert_ne!(data, payload);
    }

    #[test]
    fn http_mix_preserves_stream_with_changes() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        let steps = vec![
            CompiledStep::HttpMix(mimify_proto::HttpMixFlags {
                host_case: true,
                space_after_colon: true,
                unix_eol: false,
                method_pad: false,
                prefix_eol: false,
                extra_method_spaces: 0,
            }),
            CompiledStep::Split {
                pos: vec![PosSpec::parse("host").unwrap()],
                delay_ms: 2,
            },
        ];
        let plan = build_stream_plan(
            &steps,
            &payload,
            Some("example.com"),
            80,
            &payload_service(),
        )
        .unwrap();
        let data: Vec<u8> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                StreamOp::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(String::from_utf8_lossy(&data).contains("Host: eXaMpLe.CoM"));
    }
}
