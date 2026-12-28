use std::fs;
use std::path::{Path, PathBuf};

use mimify_proto::build_quic_initial;
use mimify_proto::dns::{build_dns_query, DNS_TYPE_A, DNS_TYPE_AAAA};
use mimify_proto::stun::build_stun_binding;
use thiserror::Error;

pub const PAYLOAD_NAMES: &[&str] = &[
    "tls_clienthello_chrome",
    "tls_clienthello_cdn_static",
    "http_get_cdn",
    "http_range_media",
    "git_smart_http",
    "git_pkt_line",
    "git_daemon",
    "ssh_banner",
    "smtp_ehlo",
    "imap_hello",
    "pop3_hello",
    "postgres_startup",
    "mysql_handshake_resp",
    "redis_ping",
    "mongo_hello",
    "dns_query",
    "ntp_v4",
    "stun_binding",
    "snmp_get",
    "syslog_rfc5424",
    "otlp_http",
    "zero",
    "random",
    "tls_clienthello_firefox",
    "tls_clienthello_safari",
    "tls_clienthello_edge",
    "tls_clienthello_compact",
    "tls_clienthello_curl",
    "tls_clienthello_git",
    "tls_clienthello_postgres",
    "tls_clienthello_mysql",
    "tls_clienthello_smtp",
    "tls_clienthello_imap",
    "http_webhook",
    "http_websocket_upgrade",
    "http_api_json",
    "http_metrics",
    "http_upload_chunk",
    "git_upload_pack_v2",
    "git_lfs_batch",
    "git_receive_pack",
    "smtp_starttls",
    "smtp_mail_from",
    "imap_login",
    "pop3_stls",
    "postgres_ssl_request",
    "postgres_query",
    "mysql_query",
    "redis_set",
    "redis_cluster",
    "mongo_ping",
    "mongo_getmore",
    "mqtt_connect",
    "mqtt_publish",
    "stun_turn_allocate",
    "dns_query_aaaa",
    "dns_dot",
    "ntp_v3",
    "syslog_tcp",
    "otlp_grpc_frame",
    "snmp_getnext",
    "quic_initial_v1",
    "quic_initial_v2",
    "ssh_kexinit",
];

#[derive(Debug, Error)]
pub enum PayloadError {
    #[error("unknown payload {0:?}")]
    Unknown(String),
    #[error("payload file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid payload: {0}")]
    Invalid(String),
    #[error("payload path escapes payload directory")]
    PathEscape,
}

#[derive(Debug, Clone, Default)]
pub struct PayloadVars {
    pub host: Option<String>,
    pub sni: Option<String>,
    pub len: Option<usize>,
}

impl PayloadVars {
    pub fn host(&self, default: &str) -> String {
        self.host
            .clone()
            .or_else(|| self.sni.clone())
            .unwrap_or_else(|| default.to_owned())
    }

    pub fn sni(&self, default: &str) -> String {
        self.sni
            .clone()
            .or_else(|| self.host.clone())
            .unwrap_or_else(|| default.to_owned())
    }
}

#[derive(Debug, Clone)]
pub struct PayloadStore {
    dir: Option<PathBuf>,
}

impl PayloadStore {
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    pub fn resolve(&self, name: &str, vars: &PayloadVars) -> Result<Vec<u8>, PayloadError> {
        if let Some(path) = name.strip_prefix("file:") {
            return self.read_file(path);
        }
        generate_builtin(name, vars)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, PayloadError> {
        let dir = self
            .dir
            .as_ref()
            .ok_or_else(|| PayloadError::Invalid("payload directory is not configured".into()))?;
        let relative = Path::new(path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(PayloadError::PathEscape);
        }
        let normalized = path.strip_prefix("payloads/").unwrap_or(path);
        let full = dir.join(normalized);
        if !full.starts_with(dir) {
            return Err(PayloadError::PathEscape);
        }
        Ok(fs::read(full)?)
    }
}

pub const DECOY_CATEGORIES: &[&str] = &[
    "cdn",
    "tls",
    "git",
    "mail",
    "db",
    "telemetry",
    "dns",
    "stun",
    "random",
];

pub fn resolve_decoy(
    category: &str,
    vars: &PayloadVars,
    seed: u64,
) -> Result<Vec<u8>, PayloadError> {
    let names: &[&str] = match category {
        "cdn" => &[
            "http_get_cdn",
            "tls_clienthello_cdn_static",
            "http_range_media",
            "http_metrics",
        ],
        "tls" => &[
            "tls_clienthello_chrome",
            "tls_clienthello_firefox",
            "tls_clienthello_safari",
            "tls_clienthello_edge",
        ],
        "git" => &[
            "git_smart_http",
            "git_pkt_line",
            "git_upload_pack_v2",
            "git_lfs_batch",
            "tls_clienthello_git",
        ],
        "mail" => &[
            "smtp_ehlo",
            "smtp_starttls",
            "imap_hello",
            "imap_login",
            "pop3_hello",
            "tls_clienthello_smtp",
        ],
        "db" => &[
            "postgres_startup",
            "postgres_query",
            "mysql_handshake_resp",
            "mysql_query",
            "redis_ping",
            "redis_set",
            "mongo_hello",
            "mongo_ping",
        ],
        "telemetry" => &[
            "otlp_http",
            "otlp_grpc_frame",
            "syslog_rfc5424",
            "syslog_tcp",
            "snmp_get",
            "snmp_getnext",
        ],
        "dns" => &["dns_query", "dns_query_aaaa", "dns_dot", "ntp_v4", "ntp_v3"],
        "stun" => &["stun_binding", "stun_turn_allocate", "ntp_v4"],
        "random" => &["random", "zero", "tls_clienthello_chrome", "http_get_cdn"],
        other => return Err(PayloadError::Unknown(format!("decoy:{other}"))),
    };
    let index = (seed as usize) % names.len();
    generate_builtin(names[index], vars)
}

pub fn is_builtin(name: &str) -> bool {
    PAYLOAD_NAMES.contains(&name)
}

pub fn generate_builtin(name: &str, vars: &PayloadVars) -> Result<Vec<u8>, PayloadError> {
    let out = match name {
        "tls_clienthello_chrome" => build_tls_client_hello_profile(&vars.sni("www.example.com"), "chrome"),
        "tls_clienthello_cdn_static" => build_tls_client_hello_profile(&vars.sni("static.example.net"), "chrome"),
        "tls_clienthello_firefox" => build_tls_client_hello_profile(&vars.sni("www.example.org"), "firefox"),
        "tls_clienthello_safari" => build_tls_client_hello_profile(&vars.sni("www.example.net"), "safari"),
        "tls_clienthello_edge" => build_tls_client_hello_profile(&vars.sni("www.example.org"), "edge"),
        "tls_clienthello_compact" => build_tls_client_hello_profile(&vars.sni("www.example.ru"), "compact"),
        "tls_clienthello_curl" => build_tls_client_hello_profile(&vars.sni("curl.se"), "curl"),
        "tls_clienthello_git" => build_tls_client_hello_profile(&vars.sni("git.example.org"), "git"),
        "tls_clienthello_postgres" => build_tls_client_hello_profile(&vars.sni("db.example.org"), "postgres"),
        "tls_clienthello_mysql" => build_tls_client_hello_profile(&vars.sni("mysql.example.org"), "mysql"),
        "tls_clienthello_smtp" => build_tls_client_hello_profile(&vars.sni("mail.example.org"), "smtp"),
        "tls_clienthello_imap" => build_tls_client_hello_profile(&vars.sni("imap.example.org"), "imap"),
        "dns_dot" => build_tls_client_hello_profile(&vars.sni("dns.example.org"), "chrome"),
        "http_get_cdn" => build_http_get_cdn(&vars.host("cdn.example.net")),
        "http_range_media" => build_http_range_media(&vars.host("media.example.net")),
        "git_smart_http" => build_git_smart_http(&vars.host("git.example.org")),
        "git_pkt_line" => b"001e# service=git-upload-pack\n0000".to_vec(),
        "git_daemon" => build_git_daemon(&vars.host("git.example.org")),
        "ssh_banner" => b"SSH-2.0-OpenSSH_9.6p1\r\n".to_vec(),
        "smtp_ehlo" => format!("EHLO mail.{}\r\nSTARTTLS\r\n", vars.host("example.org")).into_bytes(),
        "imap_hello" => b"a001 CAPABILITY\r\na002 LOGIN user@example.com pass\r\n".to_vec(),
        "pop3_hello" => b"CAPA\r\nUSER service\r\n".to_vec(),
        "postgres_startup" => build_postgres_startup(),
        "mysql_handshake_resp" => build_mysql_handshake_resp(),
        "redis_ping" => b"*1\r\n$4\r\nPING\r\n".to_vec(),
        "mongo_hello" => build_mongo_hello(),
        "dns_query" => build_dns_query(&vars.host("www.example.com"), DNS_TYPE_A, fastrand::u16(..))
            .map_err(PayloadError::Invalid)?,
        "ntp_v4" => {
            let mut out = vec![0u8; 48];
            out[0] = 0x23;
            out
        }
        "stun_binding" => build_stun_binding(),
        "snmp_get" => build_snmp_get(),
        "syslog_rfc5424" => b"<134>1 2026-01-01T00:00:00Z host app - - - status=ok\n".to_vec(),
        "otlp_http" => build_otlp_http(&vars.host("telemetry.example.org")),
        "http_webhook" => build_http_webhook(&vars.host("hooks.example.org")),
        "http_websocket_upgrade" => build_http_websocket(&vars.host("gw.example.org")),
        "http_api_json" => build_http_api_json(&vars.host("api.example.org")),
        "http_metrics" => b"GET /metrics HTTP/1.1\r\nHost: metrics.internal\r\nUser-Agent: Prometheus/2.50.0\r\nAccept: text/plain\r\nConnection: keep-alive\r\n\r\n".to_vec(),
        "http_upload_chunk" => build_http_upload(&vars.host("storage.example.org")),
        "git_upload_pack_v2" => b"0014command=fetch\n0014agent=git/2.43.0\n0001000dwant-ref refs/heads/main\n0000".to_vec(),
        "git_lfs_batch" => build_git_lfs(&vars.host("git.example.org")),
        "git_receive_pack" => format!("POST /org/repo.git/git-receive-pack HTTP/1.1\r\nHost: {}\r\nUser-Agent: git/2.43.0\r\nContent-Type: application/x-git-receive-pack-request\r\nAccept: application/x-git-receive-pack-result\r\nConnection: keep-alive\r\n\r\n", vars.host("git.example.org")).into_bytes(),
        "smtp_starttls" => format!("EHLO relay.{}\r\nSTARTTLS\r\n", vars.host("example.org")).into_bytes(),
        "smtp_mail_from" => format!("EHLO relay.{}\r\nMAIL FROM:<noreply@{}>\r\nRCPT TO:<user@{}>\r\nDATA\r\n", vars.host("example.org"), vars.host("example.org"), vars.host("example.org")).into_bytes(),
        "imap_login" => format!("a001 CAPABILITY\r\na002 LOGIN app@{} pass\r\na003 SELECT INBOX\r\n", vars.host("example.org")).into_bytes(),
        "pop3_stls" => b"STLS\r\nUSER service\r\n".to_vec(),
        "postgres_ssl_request" => {
            let mut out = 8u32.to_be_bytes().to_vec();
            out.extend_from_slice(&80_877_103u32.to_be_bytes());
            out
        }
        "postgres_query" => b"Q\0SELECT pg_sleep(0)\0".to_vec(),
        "mysql_query" => b"\x12\x00\x00\x00\x03SELECT 1\x00".to_vec(),
        "redis_set" => b"*5\r\n$3\r\nSET\r\n$7\r\nsession\r\n$4\r\n\r\n\r\n$2\r\nPX\r\n$4\r\n3000\r\n".to_vec(),
        "redis_cluster" => b"*2\r\n$7\r\nCLUSTER\r\n$5\r\nSLOTS\r\n".to_vec(),
        "mongo_ping" => build_mongo_hello(),
        "mongo_getmore" => build_mongo_hello(),
        "mqtt_connect" => build_mqtt_connect(&vars.host("broker.example.org")),
        "mqtt_publish" => b"\x30\x12\x00\x05telemetry\x00hello-service".to_vec(),
        "stun_turn_allocate" => build_stun_turn_allocate(),
        "dns_query_aaaa" => build_dns_query(&vars.host("www.example.com"), DNS_TYPE_AAAA, fastrand::u16(..))
            .map_err(PayloadError::Invalid)?,
        "ntp_v3" => {
            let mut out = vec![0u8; 48];
            out[0] = 0x1b;
            out
        }
        "syslog_tcp" => b"72 <134>1 2026-01-01T00:00:00Z cdn-edge app - - - msg=keepalive\n".to_vec(),
        "otlp_grpc_frame" => {
            let mut out = b"POST /opentelemetry.proto.collector.trace.v1.TraceService/Export HTTP/1.1\r\nHost: otel.example.org\r\nContent-Type: application/grpc\r\nTE: trailers\r\n\r\n".to_vec();
            out.extend_from_slice(&[0, 0, 0, 0, 8, 0x0a, 0x06, 0, 0, 0, 0, 0, 0]);
            out
        }
        "snmp_getnext" => build_snmp_getnext(),
        "quic_initial_v1" => build_quic_initial(0x0000_0001, &random_bytes(8), &random_bytes(0)),
        "quic_initial_v2" => build_quic_initial(0x6b33_43cf, &random_bytes(8), &random_bytes(4)),
        "ssh_kexinit" => build_ssh_kexinit(),
        "zero" => vec![0u8; vars.len.unwrap_or(64).min(65535)],
        "random" => {
            let len = vars.len.unwrap_or(64).min(65535);
            let mut out = vec![0u8; len];
            for byte in &mut out {
                *byte = fastrand::u8(..);
            }
            out
        }
        other => return Err(PayloadError::Unknown(other.to_owned())),
    };
    Ok(out)
}

fn build_tls_client_hello_profile(sni: &str, profile: &str) -> Vec<u8> {
    let host_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = 1 + 2 + host_bytes.len();
    sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host_bytes);

    let mut extensions = Vec::new();
    push_ext(&mut extensions, 0x0000, &sni_ext);
    push_ext(&mut extensions, 0x0017, &[]);

    let mut groups = Vec::new();
    groups.extend_from_slice(&6u16.to_be_bytes());
    for group in [0x001du16, 0x0017, 0x0018] {
        groups.extend_from_slice(&group.to_be_bytes());
    }
    push_ext(&mut extensions, 0x000a, &groups);
    push_ext(&mut extensions, 0x000b, &[1, 0]);

    let mut alpn = Vec::new();
    for item in alpn_for(profile) {
        alpn.push(item.len() as u8);
        alpn.extend_from_slice(item.as_bytes());
    }
    let mut alpn_ext = Vec::new();
    alpn_ext.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    alpn_ext.extend_from_slice(&alpn);
    push_ext(&mut extensions, 0x0010, &alpn_ext);

    let mut sig_algs = Vec::new();
    let sigs = [
        0x0403u16, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
    ];
    sig_algs.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for sig in sigs {
        sig_algs.extend_from_slice(&sig.to_be_bytes());
    }
    push_ext(&mut extensions, 0x000d, &sig_algs);
    push_ext(&mut extensions, 0x002b, &[4, 0x03, 0x04, 0x03, 0x03]);
    push_ext(&mut extensions, 0x002d, &[1, 1]);

    let mut key_share = Vec::new();
    key_share.extend_from_slice(&(2u16 + 2 + 32).to_be_bytes());
    key_share.extend_from_slice(&0x001du16.to_be_bytes());
    key_share.extend_from_slice(&32u16.to_be_bytes());
    let mut key = [0u8; 32];
    for byte in &mut key {
        *byte = fastrand::u8(..);
    }
    key_share.extend_from_slice(&key);
    push_ext(&mut extensions, 0x0033, &key_share);
    push_ext(&mut extensions, 0x0005, &[1, 0, 0, 0, 0]);
    push_ext(&mut extensions, 0x0023, &[]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    let mut random = [0u8; 32];
    for byte in &mut random {
        *byte = fastrand::u8(..);
    }
    body.extend_from_slice(&random);
    body.push(32);
    let mut session = [0u8; 32];
    for byte in &mut session {
        *byte = fastrand::u8(..);
    }
    body.extend_from_slice(&session);
    let ciphers = [0x1301u16, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cipher in ciphers {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let len = body.len();
    handshake.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn alpn_for(profile: &str) -> &'static [&'static str] {
    match profile {
        "curl" | "git" => &["http/1.1"],
        "postgres" => &["postgresql"],
        "mysql" => &["mysql"],
        "smtp" => &["smtp"],
        "imap" => &["imap"],
        "firefox" => &["h2", "http/1.1"],
        "safari" => &["h2", "http/1.1"],
        "edge" => &["h2", "http/1.1"],
        "compact" => &["h2", "http/1.1"],
        _ => &["h2", "http/1.1"],
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| fastrand::u8(..)).collect()
}

fn build_http_webhook(host: &str) -> Vec<u8> {
    format!(
        "POST /webhook HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: keep-alive\r\n\r\n{{\"event\":\"build.completed\",\"ok\":true,\"id\":7}}"
    )
    .into_bytes()
}

fn build_http_websocket(host: &str) -> Vec<u8> {
    format!(
        "GET /socket HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes()
}

fn build_http_api_json(host: &str) -> Vec<u8> {
    format!(
        "POST /api/v1/events HTTP/1.1\r\nHost: {host}\r\nUser-Agent: python-requests/2.31.0\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: 25\r\nConnection: keep-alive\r\n\r\n{{\"status\":\"healthy\"}}"
    )
    .into_bytes()
}

fn build_http_upload(host: &str) -> Vec<u8> {
    format!(
        "PUT /upload/part-0001 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: aws-sdk-go/1.50.0\r\nContent-Type: application/octet-stream\r\nContent-Length: 16\r\nConnection: keep-alive\r\n\r\n0123456789abcdef"
    )
    .into_bytes()
}

fn build_git_lfs(host: &str) -> Vec<u8> {
    format!(
        "POST /org/repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: {host}\r\nAccept: application/vnd.git-lfs+json\r\nContent-Type: application/vnd.git-lfs+json\r\nUser-Agent: git-lfs/3.4.0\r\nContent-Length: 61\r\n\r\n{{\"operation\":\"download\",\"transfers\":[\"basic\"],\"objects\":[]}}"
    )
    .into_bytes()
}

fn build_mqtt_connect(host: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x00, 0x04]);
    body.extend_from_slice(b"MQTT");
    body.extend_from_slice(&[0x04, 0x02, 0x00, 0x3c]);
    body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    body.extend_from_slice(host.as_bytes());
    let mut out = vec![0x10];
    let mut remaining = body.len();
    loop {
        let mut byte = (remaining % 128) as u8;
        remaining /= 128;
        if remaining > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if remaining == 0 {
            break;
        }
    }
    out.extend_from_slice(&body);
    out
}

fn build_stun_turn_allocate() -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0] = 0x00;
    out[1] = 0x03;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..8].copy_from_slice(&mimify_proto::stun::MAGIC_COOKIE.to_be_bytes());
    for byte in &mut out[8..20] {
        *byte = fastrand::u8(..);
    }
    out
}

fn build_snmp_getnext() -> Vec<u8> {
    build_snmp_pdu(0xa1)
}

fn build_ssh_kexinit() -> Vec<u8> {
    let mut out = b"SSH-2.0-OpenSSH_9.6p1\r\n".to_vec();
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c, 0x14]);
    out.extend_from_slice(&random_bytes(64));
    out
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_http_get_cdn(host: &str) -> Vec<u8> {
    format!(
        "GET /assets/bundle.js HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36\r\nAccept: */*\r\nAccept-Encoding: gzip, br\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes()
}

fn build_http_range_media(host: &str) -> Vec<u8> {
    format!(
        "GET /video/chunk.m4s HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-65535\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes()
}

fn build_git_smart_http(host: &str) -> Vec<u8> {
    format!(
        "GET /org/repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {host}\r\nUser-Agent: git/2.43.0\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes()
}

fn build_git_daemon(host: &str) -> Vec<u8> {
    let payload = format!("git-upload-pack /repo.git\0host={host}\0");
    let line = format!("{:04x}{payload}", payload.len() + 4);
    let mut out = line.into_bytes();
    out.extend_from_slice(b"0000");
    out
}

fn build_postgres_startup() -> Vec<u8> {
    let params = b"user\0app\0database\0main\0\0";
    let len = (4 + 4 + params.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&0x0003_0000u32.to_be_bytes());
    out.extend_from_slice(params);
    out
}

fn build_mysql_handshake_resp() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0000_8200u32.to_le_bytes());
    body.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    body.push(45);
    body.extend_from_slice(&[0u8; 23]);
    body.extend_from_slice(b"app\0");
    body.push(0);
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(1);
    out.extend_from_slice(&body);
    out
}

fn build_mongo_hello() -> Vec<u8> {
    let mut doc = Vec::new();
    let mut elements = Vec::new();
    elements.push(0x02);
    elements.extend_from_slice(b"hello\0");
    elements.extend_from_slice(&2u32.to_le_bytes());
    elements.extend_from_slice(b"1\0");
    elements.push(0x02);
    elements.extend_from_slice(b"$db\0");
    elements.extend_from_slice(&6u32.to_le_bytes());
    elements.extend_from_slice(b"admin\0");
    elements.push(0);
    doc.extend_from_slice(&((4 + elements.len()) as u32).to_le_bytes());
    doc.extend_from_slice(&elements);

    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(0);
    body.extend_from_slice(&doc);
    let msg_len = 16 + body.len();
    let mut out = Vec::with_capacity(msg_len);
    out.extend_from_slice(&(msg_len as u32).to_le_bytes());
    out.extend_from_slice(&fastrand::u32(..).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(2013u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_snmp_get() -> Vec<u8> {
    build_snmp_pdu(0xa0)
}

fn build_snmp_pdu(pdu_tag: u8) -> Vec<u8> {
    let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let mut varbind = Vec::new();
    varbind.extend_from_slice(&oid);
    varbind.extend_from_slice(&[0x05, 0x00]);
    let varbind = tlv(0x30, &varbind);
    let varbind_list = tlv(0x30, &varbind);
    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&[0x02, 0x01, 0x01]);
    pdu_body.extend_from_slice(&[0x02, 0x01, 0x00]);
    pdu_body.extend_from_slice(&[0x02, 0x01, 0x00]);
    pdu_body.extend_from_slice(&varbind_list);
    let pdu = tlv(pdu_tag, &pdu_body);
    let mut message = Vec::new();
    message.extend_from_slice(&[0x02, 0x01, 0x01]);
    message.extend_from_slice(&tlv(0x04, b"public"));
    message.extend_from_slice(&pdu);
    tlv(0x30, &message)
}

fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = data.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        out.push(0x81);
        out.push(len as u8);
    }
    out.extend_from_slice(data);
    out
}

fn build_otlp_http(host: &str) -> Vec<u8> {
    let body = [0x0a, 0x0e, 0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut out = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_generates() {
        for name in PAYLOAD_NAMES {
            let data = generate_builtin(name, &PayloadVars::default()).unwrap();
            assert!(!data.is_empty(), "payload {name} is empty");
        }
    }

    #[test]
    fn tls_payload_is_parseable_with_sni() {
        let vars = PayloadVars {
            sni: Some("static.example.org".into()),
            ..Default::default()
        };
        let record = generate_builtin("tls_clienthello_cdn_static", &vars).unwrap();
        let hello = mimify_proto::parse_tls_client_hello(&record).unwrap();
        assert_eq!(hello.hostname, "static.example.org");
    }

    #[test]
    fn postgres_startup_length_is_valid() {
        let data = build_postgres_startup();
        let len = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, data.len());
        assert_eq!(
            u32::from_be_bytes(data[4..8].try_into().unwrap()),
            0x0003_0000
        );
    }

    #[test]
    fn file_payload_stays_inside_directory() {
        let store = PayloadStore::new(Some(PathBuf::from("/tmp/mimify-payloads")));
        assert!(matches!(
            store.resolve("file:../secret.bin", &PayloadVars::default()),
            Err(PayloadError::PathEscape)
        ));
    }
}
