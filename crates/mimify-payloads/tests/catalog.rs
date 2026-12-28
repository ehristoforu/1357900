use mimify_payloads::{
    generate_builtin, resolve_decoy, PayloadVars, DECOY_CATEGORIES, PAYLOAD_NAMES,
};
use mimify_proto::{
    fragment_tls_sni_record, mutate_tls_client_hello, parse_http_request, parse_tls_client_hello,
};

#[test]
fn every_builtin_payload_is_generated_and_protocol_shaped() {
    for name in PAYLOAD_NAMES {
        let vars = PayloadVars {
            host: Some("example.com".into()),
            sni: Some("example.com".into()),
            len: Some(128),
        };
        let bytes = generate_builtin(name, &vars).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(!bytes.is_empty(), "{name} is empty");
        if name.starts_with("tls_clienthello") {
            assert!(
                parse_tls_client_hello(&bytes).is_some(),
                "{name} is not valid ClientHello"
            );
        }
        if name.starts_with("http_") {
            assert!(
                parse_http_request(&bytes).is_some(),
                "{name} is not valid HTTP request"
            );
        }
        if *name == "random" {
            assert_eq!(bytes.len(), 128);
        }
    }
}

#[test]
fn decoy_categories_resolve_and_rotate() {
    for category in DECOY_CATEGORIES {
        let vars = PayloadVars {
            host: Some("example.com".into()),
            sni: Some("example.com".into()),
            len: None,
        };
        let first = resolve_decoy(category, &vars, 1).unwrap();
        let second = resolve_decoy(category, &vars, 2).unwrap();
        assert!(!first.is_empty(), "{category}");
        assert!(!second.is_empty(), "{category}");
    }
}

#[test]
fn tls_mutations_keep_hello_valid() {
    let original = generate_builtin(
        "tls_clienthello_chrome",
        &PayloadVars {
            sni: Some("example.com".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(parse_tls_client_hello(&original).is_some());
    for mods in [
        vec!["rand".to_owned()],
        vec!["dupsid".to_owned()],
        vec!["grease".to_owned()],
        vec!["padencap".to_owned()],
        vec!["rndsni".to_owned()],
        vec!["randext".to_owned()],
    ] {
        let mutated = mutate_tls_client_hello(&original, &mods).unwrap();
        assert_eq!(mutated.len(), original.len());
        assert_eq!(mutated[0], 0x16);
        assert!(parse_tls_client_hello(&mutated).is_some());
    }
    let fragments = fragment_tls_sni_record(&original, 8).unwrap();
    assert!(fragments.len() >= 2);
    for fragment in fragments {
        assert_eq!(fragment[0], 0x16);
    }
}
