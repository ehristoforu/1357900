use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, root, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("../..");
    let strategies_dir = root.join("strategies");
    let lists_dir = root.join("lists");
    println!("cargo:rerun-if-changed={}", strategies_dir.display());
    println!("cargo:rerun-if-changed={}", lists_dir.display());
    let mut strategies = Vec::new();
    collect(&strategies_dir, &strategies_dir, &mut strategies);
    strategies.retain(|(rel, _)| rel.ends_with(".toml"));
    strategies.sort_by(|a, b| a.0.cmp(&b.0));
    let mut lists = Vec::new();
    collect(&lists_dir, &lists_dir, &mut lists);
    lists.retain(|(rel, _)| rel.ends_with(".txt"));
    lists.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut code = String::new();
    code.push_str("pub static EMBEDDED_STRATEGIES: &[(&str, &str)] = &[\n");
    for (rel, path) in strategies {
        let rel_clean = rel.strip_prefix("strategies/").unwrap_or(&rel);
        code.push_str(&format!(
            "    ({:?}, include_str!({:?})),\n",
            rel_clean,
            path.to_string_lossy()
        ));
    }
    code.push_str("];\n");
    code.push_str("pub static EMBEDDED_LISTS: &[(&str, &str)] = &[\n");
    for (rel, path) in lists {
        code.push_str(&format!(
            "    ({:?}, include_str!({:?})),\n",
            rel,
            path.to_string_lossy()
        ));
    }
    code.push_str("];\n");
    fs::write(out_dir.join("resources.rs"), code).unwrap();
}
