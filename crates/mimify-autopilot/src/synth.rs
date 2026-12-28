use mimify_core::{CompiledStep, Engine, Fool, IpIdMode, Proto, RuleMode};
use toml::{Table, Value};

use crate::TuneReport;

pub fn synthesize_strategy_toml(
    engine: &Engine,
    report: &TuneReport,
    limit: usize,
) -> Option<String> {
    let mut groups = Vec::new();
    for entry in report
        .entries
        .iter()
        .filter(|entry| entry.success_count > 0)
    {
        if groups.len() >= limit.max(1) {
            break;
        }
        let Some(strategy) = engine.strategy(&entry.strategy_id) else {
            continue;
        };
        let Some(rule) = strategy
            .compiled
            .rules
            .iter()
            .find(|rule| rule.mode == RuleMode::Userspace && !rule.steps.is_empty())
        else {
            continue;
        };
        let mut group = Table::new();
        group.insert("name".into(), Value::String(entry.strategy_id.clone()));
        group.insert("proto".into(), Value::String(proto_name(rule.proto).into()));
        if let Some(ports) = &rule.ports {
            group.insert(
                "port".into(),
                Value::Array(ports.iter().map(|p| Value::Integer(*p as i64)).collect()),
            );
        }
        group.insert("mode".into(), Value::String("userspace".into()));
        group.insert(
            "steps".into(),
            Value::Array(rule.steps.iter().map(step_to_value).collect()),
        );
        group.insert(
            "failover".into(),
            Value::Array(
                [
                    "timeout",
                    "reset",
                    "tls_alert",
                    "http_status",
                    "empty",
                    "connect",
                ]
                .iter()
                .map(|item| Value::String((*item).into()))
                .collect(),
            ),
        );
        group.insert("timeout_ms".into(), Value::Integer(3000));
        groups.push(Value::Table(group));
    }
    if groups.is_empty() {
        return None;
    }
    let mut meta = Table::new();
    meta.insert("id".into(), Value::String("autopilot-synth".into()));
    meta.insert(
        "description".into(),
        Value::String("Synthesized failover chain from autopilot tuning".into()),
    );
    meta.insert("mode".into(), Value::String("userspace".into()));
    let mut chain = Table::new();
    chain.insert("name".into(), Value::String("autopilot".into()));
    chain.insert("groups".into(), Value::Array(groups));
    let mut doc = Table::new();
    doc.insert("meta".into(), Value::Table(meta));
    doc.insert("chain".into(), Value::Array(vec![Value::Table(chain)]));
    toml::to_string_pretty(&Value::Table(doc)).ok()
}

fn proto_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tls => "tls",
        Proto::Http => "http",
        Proto::Quic => "quic",
        Proto::Dns => "dns",
        Proto::Stun => "stun",
        Proto::Ssh => "ssh",
        Proto::Smtp => "smtp",
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
        Proto::Any => "any",
    }
}

fn fool_name(fool: Fool) -> &'static str {
    match fool {
        Fool::Badsum => "badsum",
        Fool::Badseq => "badseq",
        Fool::Badack => "badack",
        Fool::Md5sig => "md5sig",
        Fool::Ts => "ts",
        Fool::IpFlags => "ip_flags",
        Fool::Datanoack => "datanoack",
    }
}

fn pos_array(pos: &[mimify_proto::PosSpec]) -> Value {
    Value::Array(
        pos.iter()
            .map(|item| Value::String(item.raw.clone()))
            .collect(),
    )
}

fn str_array(items: &[String]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|item| Value::String(item.clone()))
            .collect(),
    )
}

fn step_table(action: &str) -> Table {
    let mut table = Table::new();
    table.insert("action".into(), Value::String(action.into()));
    table
}

fn step_to_value(step: &CompiledStep) -> Value {
    let mut table = match step {
        CompiledStep::Tlsrec { split_at } => {
            let mut t = step_table("tlsrec");
            t.insert("split_at".into(), Value::String(split_at.raw.clone()));
            t
        }
        CompiledStep::Split { pos, delay_ms } => {
            let mut t = step_table("split");
            t.insert("pos".into(), pos_array(pos));
            t.insert("delay_ms".into(), Value::Integer(*delay_ms as i64));
            t
        }
        CompiledStep::Oob { pos, byte } => {
            let mut t = step_table("oob");
            t.insert("pos".into(), Value::String(pos.raw.clone()));
            t.insert("byte".into(), Value::Integer(*byte as i64));
            t
        }
        CompiledStep::HttpMix(flags) => {
            let mut t = step_table("http_mix");
            t.insert("host_case".into(), Value::Boolean(flags.host_case));
            t.insert(
                "space_after_colon".into(),
                Value::Boolean(flags.space_after_colon),
            );
            t.insert("unix_eol".into(), Value::Boolean(flags.unix_eol));
            t.insert("method_pad".into(), Value::Boolean(flags.method_pad));
            t.insert("prefix_eol".into(), Value::Boolean(flags.prefix_eol));
            t.insert(
                "method_spaces".into(),
                Value::Integer(flags.extra_method_spaces as i64),
            );
            t
        }
        CompiledStep::DisorderLite { pos, ttl } => {
            let mut t = step_table("disorder_lite");
            t.insert("pos".into(), pos_array(pos));
            t.insert("ttl".into(), Value::Integer(*ttl as i64));
            t
        }
        CompiledStep::Disoob { pos, ttl, byte } => {
            let mut t = step_table("disoob");
            t.insert("pos".into(), Value::String(pos.raw.clone()));
            t.insert("ttl".into(), Value::Integer(*ttl as i64));
            t.insert("byte".into(), Value::Integer(*byte as i64));
            t
        }
        CompiledStep::Wssize {
            clamp,
            restore,
            auto,
        } => {
            let mut t = step_table("wssize");
            t.insert("clamp".into(), Value::Integer(*clamp as i64));
            if let Some(restore) = restore {
                t.insert("restore".into(), Value::Integer(*restore as i64));
            }
            t.insert("auto".into(), Value::Boolean(*auto));
            t
        }
        CompiledStep::Rcvbuf { init, restore } => {
            let mut t = step_table("rcvbuf");
            t.insert("init".into(), Value::Integer(*init as i64));
            if let Some(restore) = restore {
                t.insert("restore".into(), Value::Integer(*restore as i64));
            }
            t
        }
        CompiledStep::Mss { bytes } => {
            let mut t = step_table("mss");
            t.insert("bytes".into(), Value::Integer(*bytes as i64));
            t
        }
        CompiledStep::DropSack => step_table("drop_sack"),
        CompiledStep::TlsMod { mods } => {
            let mut t = step_table("tls_mod");
            t.insert("mods".into(), str_array(mods));
            t
        }
        CompiledStep::Fake(params) => {
            let mut t = step_table("fake");
            t.insert("payload".into(), Value::String(params.payload.clone()));
            if let Some(value) = &params.fake_sni {
                t.insert("fake_sni".into(), Value::String(value.clone()));
            }
            if let Some(value) = &params.fake_host {
                t.insert("fake_host".into(), Value::String(value.clone()));
            }
            t.insert("repeats".into(), Value::Integer(params.repeats as i64));
            if let Some(value) = params.ttl {
                t.insert("ttl".into(), Value::Integer(value as i64));
            }
            if let Some(value) = &params.autottl {
                t.insert("autottl".into(), Value::String(value.clone()));
            }
            if !params.fooling.is_empty() {
                t.insert(
                    "fooling".into(),
                    Value::Array(
                        params
                            .fooling
                            .iter()
                            .map(|item| Value::String(fool_name(*item).into()))
                            .collect(),
                    ),
                );
            }
            if !params.tls_mod.is_empty() {
                t.insert("tls_mod".into(), str_array(&params.tls_mod));
            }
            t
        }
        CompiledStep::MultiSplit(params) => split_step("multisplit", params),
        CompiledStep::MultiDisorder(params) => split_step("multidisorder", params),
        CompiledStep::HostFakeSplit(params) => {
            let mut t = step_table("hostfakesplit");
            t.insert("fake_host".into(), Value::String(params.fake_host.clone()));
            t.insert("midhost".into(), Value::Boolean(params.midhost));
            t.insert("pos".into(), pos_array(&params.pos));
            t.insert("repeats".into(), Value::Integer(params.repeats as i64));
            t
        }
        CompiledStep::SynData {
            payload,
            fake_host,
            fake_sni,
        } => {
            let mut t = step_table("syndata");
            t.insert("payload".into(), Value::String(payload.clone()));
            if let Some(value) = fake_host {
                t.insert("fake_host".into(), Value::String(value.clone()));
            }
            if let Some(value) = fake_sni {
                t.insert("fake_sni".into(), Value::String(value.clone()));
            }
            t
        }
        CompiledStep::QuicFake {
            payload,
            repeats,
            ttl,
        } => {
            let mut t = step_table("quic_fake");
            if let Some(value) = payload {
                t.insert("payload".into(), Value::String(value.clone()));
            }
            t.insert("repeats".into(), Value::Integer(*repeats as i64));
            if let Some(value) = ttl {
                t.insert("ttl".into(), Value::Integer(*value as i64));
            }
            t
        }
        CompiledStep::IpFrag { frag_size } => {
            let mut t = step_table("ip_frag");
            t.insert("frag_size".into(), Value::Integer(*frag_size as i64));
            t
        }
        CompiledStep::WndSize { size, restore } => {
            let mut t = step_table("wnd_size");
            t.insert("size".into(), Value::Integer(*size as i64));
            if let Some(value) = restore {
                t.insert("restore".into(), Value::Integer(*value as i64));
            }
            t
        }
        CompiledStep::PacketOob { pos, byte } => {
            let mut t = step_table("oob");
            t.insert("pos".into(), Value::String(pos.raw.clone()));
            t.insert("byte".into(), Value::Integer(*byte as i64));
            t
        }
        CompiledStep::Rst { ttl } => {
            let mut t = step_table("rst");
            if let Some(value) = ttl {
                t.insert("ttl".into(), Value::Integer(*value as i64));
            }
            t
        }
        CompiledStep::Drop => step_table("drop"),
        CompiledStep::TtlSet { ttl } => {
            let mut t = step_table("ttl_set");
            t.insert("ttl".into(), Value::Integer(*ttl as i64));
            t
        }
        CompiledStep::IpId { mode, value } => {
            let mut t = step_table("ip_id");
            let mode_name = match mode {
                IpIdMode::Zero => "zero",
                IpIdMode::Random => "random",
                IpIdMode::Const => "const",
            };
            t.insert("mode".into(), Value::String(mode_name.into()));
            if let Some(value) = value {
                t.insert("value".into(), Value::Integer(*value as i64));
            }
            t
        }
        CompiledStep::QuicUpgrade {
            payload,
            repeats,
            ttl,
        } => {
            let mut t = step_table("quic_upgrade");
            if let Some(value) = payload {
                t.insert("payload".into(), Value::String(value.clone()));
            }
            t.insert("repeats".into(), Value::Integer(*repeats as i64));
            if let Some(value) = ttl {
                t.insert("ttl".into(), Value::Integer(*value as i64));
            }
            t
        }
        CompiledStep::Plugin { name, params } => {
            let mut t = step_table("plugin");
            t.insert("name".into(), Value::String(name.clone()));
            for (key, value) in params {
                t.insert(key.clone(), value.clone());
            }
            t
        }
    };
    if let Some(action) = table.remove("action") {
        table.insert("action".into(), action);
    }
    Value::Table(table)
}

fn split_step(action: &str, params: &mimify_core::SplitParams) -> Table {
    let mut t = step_table(action);
    t.insert("pos".into(), pos_array(&params.pos));
    if let Some(value) = params.seqovl {
        t.insert("seqovl".into(), Value::Integer(value as i64));
    }
    if let Some(value) = &params.seqovl_pattern {
        t.insert("seqovl_pattern".into(), Value::String(value.clone()));
    }
    if params.delay_ms > 0 {
        t.insert("delay_ms".into(), Value::Integer(params.delay_ms as i64));
    }
    t
}
