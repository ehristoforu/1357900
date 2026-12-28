#![no_main]
use libfuzzer_sys::fuzz_target;
use mimify_proto::pos::{Dissection, PosSpec};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(spec) = PosSpec::parse(text) {
            let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
            let dissection = Dissection::from_payload(payload);
            let _ = spec.resolve(&dissection, payload);
        }
    }
});
