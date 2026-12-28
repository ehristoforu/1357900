#![no_main]
use libfuzzer_sys::fuzz_target;
use mimify_proto::tls::parse_tls_client_hello;

fuzz_target!(|data: &[u8]| {
    let _ = parse_tls_client_hello(data);
});
