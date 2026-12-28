use std::ffi::{c_char, c_void, CString};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use libloading::{Library, Symbol};

use crate::backend::{PacketConfig, PacketEngine, PacketError};

type Handle = *mut c_void;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    raw: [u8; 128],
}

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
const ERROR_NO_MORE_ITEMS: u32 = 259;

struct WinDivertApi {
    _library: Library,
    open: unsafe extern "system" fn(*const c_char, i32, i16, u64) -> Handle,
    recv: unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut WinDivertAddress) -> i32,
    send:
        unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *const WinDivertAddress) -> i32,
    shutdown: unsafe extern "system" fn(Handle, i32) -> i32,
    close: unsafe extern "system" fn(Handle) -> i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

impl WinDivertApi {
    fn load() -> Result<Self, PacketError> {
        let candidates = dll_candidates();
        let mut last_error = None;
        for candidate in candidates {
            match unsafe { Library::new(candidate.as_str()) } {
                Ok(library) => {
                    let api = (move || -> Result<Self, PacketError> {
                        let open = unsafe {
                            let symbol: Symbol<
                                unsafe extern "system" fn(*const c_char, i32, i16, u64) -> Handle,
                            > = library
                                .get(b"WinDivertOpen\0")
                                .map_err(|e| PacketError::Invalid(e.to_string()))?;
                            *symbol
                        };
                        let recv = unsafe {
                            let symbol: Symbol<
                                unsafe extern "system" fn(
                                    Handle,
                                    *mut u8,
                                    u32,
                                    *mut u32,
                                    *mut WinDivertAddress,
                                ) -> i32,
                            > = library
                                .get(b"WinDivertRecv\0")
                                .map_err(|e| PacketError::Invalid(e.to_string()))?;
                            *symbol
                        };
                        let send = unsafe {
                            let symbol: Symbol<
                                unsafe extern "system" fn(
                                    Handle,
                                    *const u8,
                                    u32,
                                    *mut u32,
                                    *const WinDivertAddress,
                                ) -> i32,
                            > = library
                                .get(b"WinDivertSend\0")
                                .map_err(|e| PacketError::Invalid(e.to_string()))?;
                            *symbol
                        };
                        let shutdown = unsafe {
                            let symbol: Symbol<unsafe extern "system" fn(Handle, i32) -> i32> =
                                library
                                    .get(b"WinDivertShutdown\0")
                                    .map_err(|e| PacketError::Invalid(e.to_string()))?;
                            *symbol
                        };
                        let close = unsafe {
                            let symbol: Symbol<unsafe extern "system" fn(Handle) -> i32> = library
                                .get(b"WinDivertClose\0")
                                .map_err(|e| PacketError::Invalid(e.to_string()))?;
                            *symbol
                        };
                        Ok(Self {
                            _library: library,
                            open,
                            recv,
                            send,
                            shutdown,
                            close,
                        })
                    })();
                    match api {
                        Ok(api) => return Ok(api),
                        Err(error) => last_error = Some(error.to_string()),
                    }
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        Err(PacketError::Invalid(format!(
            "WinDivert.dll not found: {}",
            last_error.unwrap_or_default()
        )))
    }
}

fn dll_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("WinDivert.dll").to_string_lossy().to_string());
        }
    }
    out.push("WinDivert.dll".to_owned());
    out
}

struct WinDivertHandle<'a> {
    api: &'a WinDivertApi,
    handle: Handle,
}

impl<'a> WinDivertHandle<'a> {
    fn open(api: &'a WinDivertApi, config: &PacketConfig) -> Result<Self, PacketError> {
        let filter = build_filter(config);
        let filter_c = CString::new(filter)
            .map_err(|_| PacketError::Invalid("invalid filter string".into()))?;
        let handle = unsafe { (api.open)(filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if handle.is_null() {
            let code = last_error();
            return Err(PacketError::Invalid(format!(
                "WinDivertOpen failed with error {code}; run as administrator"
            )));
        }
        Ok(Self { api, handle })
    }
}

impl Drop for WinDivertHandle<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}

fn port_clause(proto: &str, specs: &[String]) -> Option<String> {
    if specs.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for spec in specs {
        if let Some((start, end)) = spec.split_once('-') {
            parts.push(format!(
                "({proto}.DstPort >= {start} and {proto}.DstPort <= {end})"
            ));
        } else {
            parts.push(format!("{proto}.DstPort == {spec}"));
        }
    }
    Some(format!("({})", parts.join(" or ")))
}

fn build_filter(config: &PacketConfig) -> String {
    let mut clauses = Vec::new();
    if let Some(clause) = port_clause("tcp", &config.tcp_port_specs()) {
        clauses.push(clause);
    }
    if let Some(clause) = port_clause("udp", &config.udp_port_specs()) {
        clauses.push(clause);
    }
    let ports = if clauses.is_empty() {
        "tcp.DstPort == 443".to_owned()
    } else {
        clauses.join(" or ")
    };
    format!("outbound and ({ports})")
}

pub fn run(engine: Arc<PacketEngine>, shutdown: Arc<AtomicBool>) -> Result<(), PacketError> {
    let api = WinDivertApi::load()?;
    let current_handle = Arc::new(AtomicUsize::new(0));
    let stop_clone = Arc::clone(&shutdown);
    let handle_slot = Arc::clone(&current_handle);
    let shutdown_fn = api.shutdown;
    let monitor = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(100));
        }
        let addr = handle_slot.load(Ordering::Relaxed);
        if addr != 0 {
            unsafe {
                shutdown_fn(addr as Handle, WINDIVERT_SHUTDOWN_BOTH);
            }
        }
    });
    let mut failures = 0u32;
    let result = loop {
        if shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        let handle = match WinDivertHandle::open(&api, &engine.config) {
            Ok(handle) => handle,
            Err(error) => {
                failures += 1;
                if failures > 30 {
                    break Err(error);
                }
                thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        current_handle.store(handle.handle as usize, Ordering::Relaxed);
        failures = 0;
        let outcome = process_packets(&api, &handle, &engine, &shutdown);
        current_handle.store(0, Ordering::Relaxed);
        drop(handle);
        match outcome {
            Ok(()) => break Ok(()),
            Err(error) => {
                if shutdown.load(Ordering::Relaxed) {
                    break Ok(());
                }
                failures += 1;
                if failures > 30 {
                    break Err(error);
                }
                thread::sleep(Duration::from_millis(500));
            }
        }
    };
    shutdown.store(true, Ordering::Relaxed);
    let _ = monitor.join();
    result
}

fn process_packets(
    api: &WinDivertApi,
    handle: &WinDivertHandle,
    engine: &PacketEngine,
    shutdown: &AtomicBool,
) -> Result<(), PacketError> {
    let mut buffer = vec![0u8; 65_535];
    let mut address = WinDivertAddress { raw: [0u8; 128] };
    let mut consecutive_errors = 0u32;
    while !shutdown.load(Ordering::Relaxed) {
        let mut recv_len = 0u32;
        let ok = unsafe {
            (api.recv)(
                handle.handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut recv_len,
                &mut address,
            )
        };
        if ok == 0 {
            let code = last_error();
            if shutdown.load(Ordering::Relaxed) || code == ERROR_NO_MORE_ITEMS {
                break;
            }
            consecutive_errors += 1;
            if consecutive_errors <= 5 {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
            return Err(PacketError::Invalid(format!(
                "WinDivertRecv failed with error {code}"
            )));
        }
        consecutive_errors = 0;
        let packet = &buffer[..recv_len as usize];
        let decision = match engine.decide(packet) {
            Ok(decision) => decision,
            Err(_) => {
                send_packet(api, handle.handle, packet, &address)?;
                continue;
            }
        };
        match decision {
            Some(plan) => {
                let mut send_address = address;
                prepare_injected_address(&mut send_address, packet);
                for emitted in &plan.emits {
                    send_packet(api, handle.handle, emitted, &send_address)?;
                    if plan.delay_ms > 0 {
                        thread::sleep(Duration::from_millis(plan.delay_ms));
                    }
                }
                if plan.accept_original {
                    if plan.delay_ms > 0 {
                        thread::sleep(Duration::from_millis(plan.delay_ms));
                    }
                    send_packet(api, handle.handle, packet, &address)?;
                }
            }
            None => {
                send_packet(api, handle.handle, packet, &address)?;
            }
        }
    }
    Ok(())
}

fn send_packet(
    api: &WinDivertApi,
    handle: Handle,
    packet: &[u8],
    address: &WinDivertAddress,
) -> Result<(), PacketError> {
    let mut sent = 0u32;
    let ok = unsafe {
        (api.send)(
            handle,
            packet.as_ptr(),
            packet.len() as u32,
            &mut sent,
            address,
        )
    };
    if ok == 0 {
        let code = last_error();
        return Err(PacketError::Invalid(format!(
            "WinDivertSend failed with error {code}"
        )));
    }
    Ok(())
}

fn prepare_injected_address(address: &mut WinDivertAddress, packet: &[u8]) {
    let bits = u32::from_le_bytes(address.raw[8..12].try_into().unwrap());
    let mut bits = bits & !0x00ff_ffff;
    bits |= 1 << 17;
    if packet.first().map(|b| b >> 4) == Some(6) {
        bits |= 1 << 20;
    }
    address.raw[8..12].copy_from_slice(&bits.to_le_bytes());
}
