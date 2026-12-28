use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const LEVEL_ERROR: u8 = 0;
const LEVEL_WARN: u8 = 1;
const LEVEL_INFO: u8 = 2;
const LEVEL_DEBUG: u8 = 3;
const LEVEL_TRACE: u8 = 4;

struct Logger {
    level: u8,
    json: bool,
    file: Option<PathBuf>,
}

const MAX_LOG_BYTES: u64 = 1_048_576;

static LOGGER: OnceLock<Logger> = OnceLock::new();
static FALLBACK_LEVEL: AtomicU8 = AtomicU8::new(LEVEL_INFO);

pub fn init(level: &str, json: bool, file: Option<PathBuf>) {
    let parsed = match level.trim().to_ascii_lowercase().as_str() {
        "error" => LEVEL_ERROR,
        "warn" | "warning" => LEVEL_WARN,
        "info" => LEVEL_INFO,
        "debug" => LEVEL_DEBUG,
        "trace" => LEVEL_TRACE,
        other => other.parse::<u8>().unwrap_or(LEVEL_INFO).min(LEVEL_TRACE),
    };
    FALLBACK_LEVEL.store(parsed, Ordering::Relaxed);
    if let Some(path) = &file {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
    }
    let _ = LOGGER.set(Logger {
        level: parsed,
        json,
        file,
    });
}

fn emit(level: u8, name: &str, message: &str) {
    let logger = LOGGER.get();
    let threshold = logger
        .map(|l| l.level)
        .unwrap_or_else(|| FALLBACK_LEVEL.load(Ordering::Relaxed));
    if level > threshold {
        return;
    }
    let json = logger.map(|l| l.json).unwrap_or(false);
    let line = if json {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "ts_ms": timestamp,
            "level": name,
            "message": message,
        });
        payload.to_string()
    } else {
        format!("[{name}] {message}")
    };
    eprintln!("{line}");
    if let Some(path) = logger.and_then(|l| l.file.as_ref()) {
        write_rotating(path, &line);
    }
}

fn write_rotating(path: &std::path::Path, line: &str) {
    if let Ok(metadata) = std::fs::metadata(path) {
        if metadata.len() >= MAX_LOG_BYTES {
            let rotated = path.with_extension("log.1");
            let _ = std::fs::rename(path, rotated);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{line}");
    }
}

pub fn error(message: &str) {
    emit(LEVEL_ERROR, "error", message);
}

pub fn warn(message: &str) {
    emit(LEVEL_WARN, "warn", message);
}

pub fn info(message: &str) {
    emit(LEVEL_INFO, "info", message);
}

pub fn debug(message: &str) {
    emit(LEVEL_DEBUG, "debug", message);
}
