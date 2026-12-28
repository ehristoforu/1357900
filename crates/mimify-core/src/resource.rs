use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

include!(concat!(env!("OUT_DIR"), "/resources.rs"));

const AUTOPILOT_STATE_FILE: &str = "autopilot-state.toml";

#[derive(Debug, Clone)]
pub struct ResourceStore {
    config_dir: Option<PathBuf>,
}

impl ResourceStore {
    pub fn new(config_dir: Option<PathBuf>) -> Self {
        let dir = config_dir
            .or_else(|| std::env::var_os("MIMIFY_CONFIG_DIR").map(PathBuf::from))
            .or_else(default_config_dir);
        Self { config_dir: dir }
    }

    pub fn config_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref()
    }

    pub fn payloads_dir(&self) -> Option<PathBuf> {
        let dir = self.config_dir.as_ref()?;
        let direct = dir.join("payloads");
        if direct.is_dir() {
            Some(direct)
        } else {
            Some(dir.to_path_buf())
        }
    }

    pub fn plugins_dir(&self) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|d| d.join("plugins"))
    }

    pub fn strategy_texts(&self) -> Vec<(String, String)> {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for (rel, text) in EMBEDDED_STRATEGIES {
            map.insert((*rel).to_owned(), (*text).to_owned());
        }
        if let Some(dir) = &self.config_dir {
            let strategies = dir.join("strategies");
            let mut files = Vec::new();
            collect_files(&strategies, &strategies, &mut files);
            for (rel, path) in files {
                if !rel.ends_with(".toml") {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    map.insert(rel, text);
                }
            }
            let flat = dir.to_path_buf();
            if let Ok(entries) = fs::read_dir(&flat) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("toml") {
                        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                            if name == AUTOPILOT_STATE_FILE {
                                continue;
                            }
                            if let Ok(text) = fs::read_to_string(&path) {
                                map.insert(name.to_owned(), text);
                            }
                        }
                    }
                }
            }
            for (pack, strategies_dir) in pack_dirs(dir, "strategies") {
                let mut files = Vec::new();
                collect_files(&strategies_dir, &strategies_dir, &mut files);
                for (rel, path) in files {
                    if !rel.ends_with(".toml") {
                        continue;
                    }
                    if let Ok(text) = fs::read_to_string(&path) {
                        map.insert(format!("packs/{pack}/strategies/{rel}"), text);
                    }
                }
            }
        }
        map.into_iter().collect()
    }

    pub fn read_text(&self, rel: &str) -> Option<String> {
        if let Some(dir) = &self.config_dir {
            for candidate in [dir.join(rel), dir.join("strategies").join(rel)] {
                if candidate.is_file() {
                    if let Ok(text) = fs::read_to_string(&candidate) {
                        return Some(text);
                    }
                }
            }
        }
        let normalized = rel.replace('\\', "/");
        if let Some(("", text)) = EMBEDDED_STRATEGIES
            .iter()
            .find(|(path, _)| *path == normalized)
        {
            return Some((*text).to_owned());
        }
        None
    }

    pub fn list_names(&self) -> Vec<String> {
        let mut names: std::collections::BTreeSet<String> = EMBEDDED_LISTS
            .iter()
            .map(|(rel, _)| (*rel).to_owned())
            .collect();
        if let Some(dir) = &self.config_dir {
            let lists = dir.join("lists");
            let mut files = Vec::new();
            collect_files(&lists, &lists, &mut files);
            for (rel, _) in files {
                names.insert(rel);
            }
            for (pack, lists_dir) in pack_dirs(dir, "lists") {
                let mut files = Vec::new();
                collect_files(&lists_dir, &lists_dir, &mut files);
                for (rel, _) in files {
                    names.insert(format!("packs/{pack}/lists/{rel}"));
                }
            }
        }
        names.into_iter().collect()
    }

    pub fn read_list(&self, list_path: &str) -> Option<String> {
        let path = list_path.trim();
        if path.is_empty() {
            return None;
        }
        if let Some(dir) = &self.config_dir {
            for candidate in [
                dir.join(path),
                dir.join("lists").join(path),
                dir.join("strategies").join(path),
            ] {
                if candidate.is_file() {
                    if let Ok(text) = fs::read_to_string(&candidate) {
                        return Some(text);
                    }
                }
            }
        }
        let without_prefix = path.strip_prefix("lists/").unwrap_or(path);
        if let Some(dir) = &self.config_dir {
            if let Some(rest) = path.strip_prefix("packs/") {
                let candidate = dir.join("packs").join(rest);
                if candidate.is_file() {
                    if let Ok(text) = fs::read_to_string(&candidate) {
                        return Some(text);
                    }
                }
            }
            if let Ok(entries) = fs::read_dir(dir.join("packs")) {
                for entry in entries.flatten() {
                    if !entry.path().is_dir() {
                        continue;
                    }
                    for candidate in [
                        entry.path().join("lists").join(without_prefix),
                        entry.path().join(without_prefix),
                        entry.path().join(path),
                    ] {
                        if candidate.is_file() {
                            if let Ok(text) = fs::read_to_string(&candidate) {
                                return Some(text);
                            }
                        }
                    }
                }
            }
        }
        if let Some((_, text)) = EMBEDDED_LISTS
            .iter()
            .find(|(rel, _)| *rel == without_prefix || *rel == path)
        {
            return Some((*text).to_owned());
        }
        None
    }
}

fn pack_dirs(dir: &Path, sub: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let packs = dir.join("packs");
    let Ok(entries) = fs::read_dir(&packs) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let target = path.join(sub);
        if target.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                out.push((name.to_owned(), target));
            }
        }
    }
    out
}

fn default_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("mimify"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config").join("mimify"))
}

fn collect_files(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, root, out);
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
