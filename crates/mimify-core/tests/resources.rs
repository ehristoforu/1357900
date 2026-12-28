use mimify_core::{parse_strategy, ResourceStore};

#[test]
fn all_builtin_and_local_strategies_parse() {
    let store = ResourceStore::new(None);
    let strategies = store.strategy_texts();
    assert!(!strategies.is_empty());
    for (name, text) in strategies {
        parse_strategy(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

#[test]
fn builtin_lists_are_readable() {
    let store = ResourceStore::new(None);
    let names = store.list_names();
    assert!(names.iter().any(|name| name.contains("list-research")));
    for name in names {
        let text = store.read_list(&name).expect("list readable");
        assert!(!text.trim().is_empty());
    }
}

#[test]
fn autopilot_state_file_is_not_loaded_as_strategy() {
    let dir = std::env::temp_dir().join(format!("mimify-resources-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("autopilot-state.toml"), "[profiles.\"lab\"]\n").unwrap();
    let store = ResourceStore::new(Some(dir.clone()));
    let strategies = store.strategy_texts();
    assert!(strategies
        .iter()
        .all(|(name, _)| name != "autopilot-state.toml"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn selects_multiple_userspace_strategies_for_tls() {
    use mimify_core::{Engine, Proto, RuleMode, TransportKind};
    let hello = mimify_payloads::generate_builtin(
        "tls_clienthello_chrome",
        &mimify_payloads::PayloadVars {
            sni: Some("example.com".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let engine = Engine::load(None, None).unwrap();
    let decisions = engine
        .select_all_with_payload(
            Some("sub.example.com"),
            None,
            TransportKind::Tcp,
            443,
            Some(Proto::Tls),
            RuleMode::Userspace,
            &hello,
        )
        .unwrap();
    assert!(decisions.len() >= 2);
    assert!(decisions
        .iter()
        .any(|d| d.strategy_id == "userspace-multirec"));
}
