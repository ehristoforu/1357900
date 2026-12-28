use mimify_proto::pos::{Dissection, PosSpec};
use mimify_proto::{apply_http_mix, parse_http_request, parse_tls_client_hello, HttpMixFlags};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn random_inputs_never_panic_parsers() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..500 {
        let len = (rng.next() % 384) as usize;
        let data = rng.bytes(len);
        let _ = parse_tls_client_hello(&data);
        let _ = parse_http_request(&data);
        let dissection = Dissection::from_payload(&data);
        for anchor in [
            "sni",
            "sniext",
            "host",
            "endhost",
            "method",
            "method_end",
            "+h",
            "+he",
            "midsld",
            "0",
            "-1",
        ] {
            let spec = PosSpec::parse(anchor).unwrap();
            let _ = spec.resolve(&dissection, &data);
            let _ = spec.resolve_all(&dissection, &data);
        }
    }
}

#[test]
fn http_mix_mapping_is_monotonic_and_reparses() {
    let payload = b"GET /path HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: x\r\n\r\n";
    for mask in 0..64u32 {
        let flags = HttpMixFlags {
            host_case: mask & 1 != 0,
            space_after_colon: mask & 2 != 0,
            unix_eol: mask & 4 != 0,
            method_pad: mask & 8 != 0,
            prefix_eol: mask & 16 != 0,
            extra_method_spaces: ((mask >> 5) & 1) as u8,
        };
        let (out, map) = apply_http_mix(payload, flags).unwrap();
        assert_eq!(map.len(), payload.len() + 1);
        for pair in map.windows(2) {
            assert!(pair[0] <= pair[1], "mapping must be monotonic");
        }
        assert_eq!(*map.last().unwrap(), out.len());
        let reparsed = parse_http_request(&out).unwrap();
        assert!(reparsed.host.is_some());
    }
}
