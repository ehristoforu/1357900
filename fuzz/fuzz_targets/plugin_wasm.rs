#![no_main]
use libfuzzer_sys::fuzz_target;
use mimify_wasm::{WasmLimits, WasmPluginHost};

fuzz_target!(|data: &[u8]| {
    let mut limits = WasmLimits::default();
    limits.fuel = 2_000_000;
    limits.max_memory_bytes = 2 * 1024 * 1024;
    let mut host = WasmPluginHost::new(limits);
    let _ = host.add_plugin(data.to_vec());
});
