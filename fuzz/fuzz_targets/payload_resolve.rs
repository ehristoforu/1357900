#![no_main]
use libfuzzer_sys::fuzz_target;
use mimify_payloads::{resolve_decoy, PayloadStore, PayloadVars};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let vars = PayloadVars {
        host: Some(text.to_owned()),
        sni: Some(text.to_owned()),
        len: Some(data.len()),
    };
    let _ = resolve_decoy(text, &vars, data.len() as u64);
    let store = PayloadStore::new(None);
    let _ = store.resolve(text, &vars);
});
