use std::path::{Path, PathBuf};
use std::sync::Arc;

use mimify_core::{Engine, PluginRuntime};
use mimify_wasm::{WasmLimits, WasmPluginHost};

pub fn effective_config_dir(arg: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = arg {
        return Some(dir.to_path_buf());
    }
    if let Some(dir) = std::env::var_os("MIMIFY_CONFIG_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("mimify"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config").join("mimify"))
}

pub fn load_plugin_host(dir: Option<&Path>) -> Result<WasmPluginHost, String> {
    let payloads = dir
        .map(|d| mimify_payloads::PayloadStore::new(Some(d.join("payloads"))))
        .unwrap_or_else(|| mimify_payloads::PayloadStore::new(None));
    let mut host = WasmPluginHost::new(WasmLimits::default()).with_payload_store(payloads);
    if let Some(dir) = dir {
        let plugins = dir.join("plugins");
        if plugins.is_dir() {
            host.load_dir(&plugins).map_err(|e| e.to_string())?;
        }
    }
    Ok(host)
}

pub fn build_engine(
    config_dir: Option<PathBuf>,
    plugin_host: Option<WasmPluginHost>,
) -> Result<Arc<Engine>, String> {
    let effective = effective_config_dir(config_dir.as_deref());
    let host = match plugin_host {
        Some(host) => host,
        None => load_plugin_host(effective.as_deref())?,
    };
    let plugin: Arc<dyn PluginRuntime> = Arc::new(host);
    let engine = Engine::load(config_dir, Some(plugin)).map_err(|e| e.to_string())?;
    Ok(Arc::new(engine))
}

pub fn state_path(config_dir: Option<&Path>) -> PathBuf {
    effective_config_dir(config_dir)
        .map(|dir| dir.join("autopilot-state.toml"))
        .unwrap_or_else(|| PathBuf::from("mimify-state.toml"))
}

pub fn is_admin() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn default_profile(
    network_profile: Option<String>,
    interface: Option<String>,
    ssid: Option<String>,
) -> mimify_autopilot::NetworkProfile {
    let mut profile = mimify_autopilot::NetworkProfile::detect_desktop();
    if network_profile.is_some() {
        profile.network_profile = network_profile;
    }
    if interface.is_some() {
        profile.interface = interface;
    }
    if ssid.is_some() {
        profile.ssid = ssid;
    }
    profile
}
