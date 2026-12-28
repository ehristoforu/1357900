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
