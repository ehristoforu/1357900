use std::ffi::{c_char, c_int, CStr, CString};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use mimify_autopilot::{
    default_targets, diagnose, tune, AutopilotStore, NetworkProfile, TuneConfig,
};
use mimify_core::{Engine, PayloadService, PluginRuntime};
use mimify_tun::{TunConfig, TunController};
use mimify_userspace::ProtectHook;
use mimify_wasm::{WasmLimits, WasmPluginHost};
use serde_json::{json, Value};

static TUN_CONTROLLER: OnceLock<Mutex<TunController>> = OnceLock::new();
static ENGINE: OnceLock<Mutex<Option<Arc<Engine>>>> = OnceLock::new();

fn tun_controller() -> &'static Mutex<TunController> {
    TUN_CONTROLLER.get_or_init(|| Mutex::new(TunController::new()))
}

fn engine_slot() -> &'static Mutex<Option<Arc<Engine>>> {
    ENGINE.get_or_init(|| Mutex::new(None))
}

fn default_config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("MIMIFY_CONFIG_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("mimify"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config").join("mimify"))
}

fn resolve_config_dir(value: Option<&str>) -> Option<PathBuf> {
    value
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(default_config_dir)
}

fn build_engine(config_dir: Option<&str>) -> Result<Arc<Engine>, String> {
    let dir = resolve_config_dir(config_dir);
    let payloads = dir
        .as_ref()
        .map(|d| mimify_payloads::PayloadStore::new(Some(d.join("payloads"))))
        .unwrap_or_else(|| mimify_payloads::PayloadStore::new(None));
    let mut host = WasmPluginHost::new(WasmLimits::default()).with_payload_store(payloads);
    if let Some(dir) = &dir {
        let plugins = dir.join("plugins");
        if plugins.is_dir() {
            host.load_dir(&plugins).map_err(|e| e.to_string())?;
        }
    }
    let plugin: Arc<dyn PluginRuntime> = Arc::new(host);
    let engine = Engine::load(dir, Some(plugin)).map_err(|e| e.to_string())?;
    let engine = Arc::new(engine);
    *engine_slot().lock().unwrap() = Some(Arc::clone(&engine));
    Ok(engine)
}

fn current_engine(config_dir: Option<&str>) -> Result<Arc<Engine>, String> {
    if let Some(engine) = engine_slot().lock().unwrap().as_ref() {
        return Ok(Arc::clone(engine));
    }
    build_engine(config_dir)
}

fn parse_config(json_text: Option<&str>) -> Result<Value, String> {
    match json_text {
        Some(text) if !text.trim().is_empty() => {
            serde_json::from_str(text).map_err(|e| format!("invalid config json: {e}"))
        }
        _ => Ok(Value::Object(Default::default())),
    }
}

fn config_str<'a>(config: &'a Value, key: &str) -> Option<&'a str> {
    config.get(key).and_then(Value::as_str)
}

fn config_u64(config: &Value, key: &str) -> Option<u64> {
    config.get(key).and_then(Value::as_u64)
}

fn config_bool(config: &Value, key: &str) -> Option<bool> {
    config.get(key).and_then(Value::as_bool)
}

fn parse_profile(value: &Value) -> NetworkProfile {
    if let Ok(profile) = serde_json::from_value::<NetworkProfile>(value.clone()) {
        return profile;
    }
    NetworkProfile {
        interface: config_str(value, "interface").map(str::to_owned),
        gateway: config_str(value, "gateway").map(str::to_owned),
        network_profile: config_str(value, "network_profile").map(str::to_owned),
        ssid: config_str(value, "ssid").map(str::to_owned),
        subnet: config_str(value, "subnet").map(str::to_owned),
        asn: config_str(value, "asn").map(str::to_owned),
    }
}

fn parse_dns_upstreams(config: &Value) -> Option<Vec<std::net::SocketAddr>> {
    let list = config.get("dns_upstreams")?.as_array()?;
    let addrs: Vec<std::net::SocketAddr> = list
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|s| s.parse().ok())
        .collect();
    if addrs.is_empty() {
        None
    } else {
        Some(addrs)
    }
}

fn json_c_string(value: Value) -> *mut c_char {
    let text = serde_json::to_string(&value)
        .unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()}).to_string());
    CString::new(text)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn safe_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

fn start_tun_inner(fd: c_int, config_text: Option<&str>, protect: Option<ProtectHook>) -> Value {
    let config = match parse_config(config_text) {
        Ok(config) => config,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let engine = match build_engine(config_str(&config, "config_dir")) {
        Ok(engine) => engine,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let mut tun_config = TunConfig::new(engine.clone());
    tun_config.protect = protect;
    tun_config.drop_quic = config_bool(&config, "drop_quic").unwrap_or(true);
    tun_config.forced_strategy = config_str(&config, "strategy").map(str::to_owned);
    tun_config.udp_fake = config_bool(&config, "udp_fake").unwrap_or(false);
    if let Some(repeats) = config_u64(&config, "udp_fake_repeats") {
        tun_config.udp_fake_repeats = repeats.clamp(1, 16) as u8;
    }
    if let Some(payload) = config_str(&config, "udp_fake_payload") {
        tun_config.udp_fake_payload = payload.to_owned();
    }
    if let Some(mtu) = config_u64(&config, "mtu") {
        tun_config.mtu = mtu.clamp(1280, 9000) as usize;
    }
    if let Some(upstreams) = parse_dns_upstreams(&config) {
        tun_config.dns_upstreams = upstreams;
    }
    if let Some(mode) = config_str(&config, "dns_mode") {
        tun_config.dns_mode = mode.to_ascii_lowercase();
    }
    if let Some(url) = config_str(&config, "doh_url") {
        tun_config.doh_url = url.to_owned();
    }
    if let Some(server) = config_str(&config, "dot_server") {
        tun_config.dot_server = server.to_owned();
    }
    tun_config.quic_upgrade = config_bool(&config, "quic_upgrade").unwrap_or(false);
    if let Some(limit) = config_u64(&config, "max_tcp_flows") {
        tun_config.max_tcp_flows = limit.clamp(16, 8192) as usize;
    }
    if let Some(limit) = config_u64(&config, "max_udp_flows") {
        tun_config.max_udp_flows = limit.clamp(8, 4096) as usize;
    }
    if let Some(id) = &tun_config.forced_strategy {
        let base = id.split('#').next().unwrap_or(id);
        if engine.strategy(base).is_none() {
            return json!({"ok": false, "error": format!("strategy not found: {base}")});
        }
    }
    match tun_controller().lock().unwrap().start(fd, tun_config) {
        Ok(()) => json!({"ok": true}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn strategy_text_inner(config: &Value) -> Value {
    let engine = match current_engine(config_str(config, "config_dir")) {
        Ok(engine) => engine,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let Some(id) = config_str(config, "id") else {
        return json!({"ok": false, "error": "missing id"});
    };
    let Some(strategy) = engine.strategy(id) else {
        return json!({"ok": false, "error": format!("strategy not found: {id}")});
    };
    let text = engine
        .resources()
        .read_text(&strategy.source)
        .unwrap_or_default();
    json!({
        "ok": true,
        "id": strategy.compiled.meta.id,
        "description": strategy.compiled.meta.description,
        "mode": strategy.compiled.meta.mode,
        "source": strategy.source,
        "text": text,
    })
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn validate_strategy_inner(config: &Value) -> Value {
    let Some(text) = config_str(config, "text") else {
        return json!({"ok": false, "error": "missing text"});
    };
    match mimify_core::parse_strategy(text) {
        Ok(strategy) => json!({
            "ok": true,
            "id": strategy.meta.id,
            "rules": strategy.rules.len(),
            "chains": strategy.chains.len(),
            "mode": strategy.meta.mode,
        }),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn list_profiles_inner(config: &Value) -> Value {
    let state_path = resolve_config_dir(config_str(config, "config_dir"))
        .map(|dir| dir.join("autopilot-state.toml"))
        .unwrap_or_else(|| PathBuf::from("autopilot-state.toml"));
    let store = AutopilotStore::load(state_path);
    let entries: Vec<Value> = store
        .entries()
        .into_iter()
        .map(|(profile, choice)| {
            json!({
                "profile": profile,
                "strategy_id": choice.strategy_id,
                "score": choice.score,
                "updated_unix": choice.updated_unix,
            })
        })
        .collect();
    json!({"ok": true, "profiles": entries})
}

fn update_strategy_inner(config: &Value) -> Value {
    let strategy = config_str(config, "strategy")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if let Some(id) = &strategy {
        let base = id.split('#').next().unwrap_or(id);
        match current_engine(config_str(config, "config_dir")) {
            Ok(engine) => {
                if engine.strategy(base).is_none() {
                    return json!({"ok": false, "error": format!("strategy not found: {base}")});
                }
            }
            Err(error) => return json!({"ok": false, "error": error}),
        }
    }
    let updated = tun_controller()
        .lock()
        .unwrap()
        .update_strategy(strategy.clone());
    json!({"ok": updated, "strategy": strategy})
}

fn stop_tun_inner() -> Value {
    tun_controller().lock().unwrap().stop();
    json!({"ok": true})
}

fn list_strategies_inner(config_dir: Option<&str>) -> Value {
    let engine = match current_engine(config_dir) {
        Ok(engine) => engine,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let list: Vec<Value> = engine
        .strategies()
        .iter()
        .map(|strategy| {
            json!({
                "id": strategy.compiled.meta.id,
                "description": strategy.compiled.meta.description,
                "mode": strategy.compiled.meta.mode,
                "source": strategy.source,
                "rules": strategy.compiled.rules.len(),
            })
        })
        .collect();
    json!({"ok": true, "strategies": list})
}

fn list_payloads_inner() -> Value {
    json!({"ok": true, "payloads": mimify_payloads::PAYLOAD_NAMES})
}

fn tune_inner(profile_value: Value, config: &Value, protect: Option<ProtectHook>) -> Value {
    let engine = match build_engine(config_str(config, "config_dir")) {
        Ok(engine) => engine,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let profile = parse_profile(&profile_value);
    let timeout_ms = config_u64(config, "timeout_ms")
        .unwrap_or(3000)
        .clamp(300, 15_000);
    let max_targets = config_u64(config, "max_targets").unwrap_or(5).clamp(1, 32) as usize;
    let targets = default_targets(&engine);
    let mut tune_config = TuneConfig::new(profile.clone(), targets);
    tune_config.timeout = Duration::from_millis(timeout_ms);
    tune_config.max_targets = max_targets;
    tune_config.protect = protect;
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return json!({"ok": false, "error": error.to_string()}),
    };
    let report = runtime.block_on(tune(Arc::clone(&engine), tune_config));
    if let Some(best) = &report.best {
        let score = report
            .entries
            .iter()
            .find(|entry| &entry.strategy_id == best)
            .map(|entry| entry.score)
            .unwrap_or(0);
        let state_path = config
            .get("state_path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .or_else(|| {
                resolve_config_dir(config_str(config, "config_dir"))
                    .map(|dir| dir.join("autopilot-state.toml"))
            });
        if let Some(path) = state_path {
            let mut store = AutopilotStore::load(path);
            store.set(&profile, best, score);
            let _ = store.save();
        }
    }
    match serde_json::to_value(&report) {
        Ok(value) => json!({"ok": true, "report": value}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    }
}

fn diagnose_inner(config: &Value, protect: Option<ProtectHook>) -> Value {
    let engine = match build_engine(config_str(config, "config_dir")) {
        Ok(engine) => engine,
        Err(error) => return json!({"ok": false, "error": error}),
    };
    let timeout_ms = config_u64(config, "timeout_ms")
        .unwrap_or(3000)
        .clamp(300, 15_000);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return json!({"ok": false, "error": error.to_string()}),
    };
    let diagnosis = runtime.block_on(diagnose(engine, Duration::from_millis(timeout_ms), protect));
    match serde_json::to_value(&diagnosis) {
        Ok(value) => json!({"ok": true, "diagnosis": value}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    }
}

fn payload_service_inner(config_dir: Option<&str>) -> Value {
    match build_engine(config_dir) {
        Ok(engine) => {
            let service: &PayloadService = engine.payloads();
            let plugins: Vec<String> = service
                .plugin()
                .map(|p| p.manifests().into_iter().map(|m| m.name).collect())
                .unwrap_or_default();
            json!({"ok": true, "plugins": plugins})
        }
        Err(error) => json!({"ok": false, "error": error}),
    }
}

#[no_mangle]
pub extern "C" fn mimify_engine_start_tun(fd: c_int, config_json: *const c_char) -> c_int {
    let text = safe_c_str(config_json);
    let result = start_tun_inner(fd, text.as_deref(), None);
    if result.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn mimify_engine_stop_tun() -> c_int {
    let result = stop_tun_inner();
    if result.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn mimify_engine_update_strategy(config_json: *const c_char) -> c_int {
    let config = parse_config(safe_c_str(config_json).as_deref()).unwrap_or(Value::Null);
    let result = update_strategy_inner(&config);
    if result.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn mimify_engine_list_strategies(config_json: *const c_char) -> *mut c_char {
    let config = parse_config(safe_c_str(config_json).as_deref()).unwrap_or(Value::Null);
    let result = list_strategies_inner(config_str(&config, "config_dir"));
    json_c_string(result)
}

#[no_mangle]
pub extern "C" fn mimify_engine_list_payloads() -> *mut c_char {
    json_c_string(list_payloads_inner())
}

#[no_mangle]
pub extern "C" fn mimify_engine_tune(
    profile_json: *const c_char,
    config_json: *const c_char,
) -> *mut c_char {
    let profile_text = safe_c_str(profile_json).unwrap_or_else(|| "{}".to_owned());
    let profile: Value = serde_json::from_str(&profile_text).unwrap_or(Value::Null);
    let config = parse_config(safe_c_str(config_json).as_deref()).unwrap_or(Value::Null);
    let result = tune_inner(profile, &config, None);
    json_c_string(result)
}

#[no_mangle]
pub extern "C" fn mimify_engine_diagnose(config_json: *const c_char) -> *mut c_char {
    let config = parse_config(safe_c_str(config_json).as_deref()).unwrap_or(Value::Null);
    let result = diagnose_inner(&config, None);
    json_c_string(result)
}

#[no_mangle]
pub extern "C" fn mimify_engine_version() -> *mut c_char {
    json_c_string(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}))
}

/// # Safety
///
/// `ptr` must be null or a pointer returned by a `mimify_*` function that has
/// not been freed yet.
#[no_mangle]
pub unsafe extern "C" fn mimify_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn mimify_engine_service_info(config_json: *const c_char) -> *mut c_char {
    let config = parse_config(safe_c_str(config_json).as_deref()).unwrap_or(Value::Null);
    json_c_string(payload_service_inner(config_str(&config, "config_dir")))
}

#[cfg(target_os = "android")]
mod android {
    use super::*;
    use jni::objects::{GlobalRef, JObject, JString, JValue};
    use jni::sys::{jint, jstring};
    use jni::{JNIEnv, JavaVM};

    struct JniState {
        vm: Option<JavaVM>,
        target: Option<GlobalRef>,
    }

    static JNI_STATE: OnceLock<Mutex<JniState>> = OnceLock::new();

    fn jni_state() -> &'static Mutex<JniState> {
        JNI_STATE.get_or_init(|| {
            Mutex::new(JniState {
                vm: None,
                target: None,
            })
        })
    }

    fn jni_protect_hook() -> Option<ProtectHook> {
        let has_target = jni_state()
            .lock()
            .ok()
            .map(|state| state.vm.is_some() && state.target.is_some())
            .unwrap_or(false);
        if !has_target {
            return None;
        }
        Some(Arc::new(|fd| {
            let Ok(state) = jni_state().lock() else {
                return false;
            };
            let (Some(vm), Some(target)) = (state.vm.as_ref(), state.target.as_ref()) else {
                return false;
            };
            let Ok(mut env) = vm.attach_current_thread() else {
                return false;
            };
            let result =
                env.call_method(target.as_obj(), "protectSocket", "(I)Z", &[JValue::Int(fd)]);
            match result {
                Ok(value) => value.z().unwrap_or(false),
                Err(_) => false,
            }
        }))
    }

    fn jstring_to_string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
        let text = env
            .get_string(value)
            .map_err(|e| format!("jni string error: {e}"))?;
        Ok(String::from(text))
    }

    fn to_jstring(env: &mut JNIEnv, value: Value) -> jstring {
        let text = serde_json::to_string(&value)
            .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"serialize error\"}".to_owned());
        env.new_string(text)
            .map(|s| s.into_raw())
            .unwrap_or(ptr::null_mut())
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeSetProtectTarget(
        mut env: JNIEnv,
        _this: JObject,
        service: JObject,
    ) {
        let vm = env.get_java_vm().ok();
        let target = env.new_global_ref(service).ok();
        if let (Some(vm), Some(target)) = (vm, target) {
            let mut state = jni_state().lock().unwrap();
            state.vm = Some(vm);
            state.target = Some(target);
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeClearProtectTarget(
        _env: JNIEnv,
        _this: JObject,
    ) {
        let mut state = jni_state().lock().unwrap();
        state.target = None;
        state.vm = None;
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeStartTun(
        mut env: JNIEnv,
        _this: JObject,
        fd: jint,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let result = start_tun_inner(fd, text.as_deref(), jni_protect_hook());
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeStopTun(
        mut env: JNIEnv,
        _this: JObject,
    ) -> jstring {
        let result = stop_tun_inner();
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeUpdateStrategy(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let parsed = parse_config(text.as_deref()).unwrap_or(Value::Null);
        let result = update_strategy_inner(&parsed);
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeStrategyToml(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let parsed = parse_config(text.as_deref()).unwrap_or(Value::Null);
        to_jstring(&mut env, strategy_text_inner(&parsed))
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeValidateStrategy(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let parsed = parse_config(text.as_deref()).unwrap_or(Value::Null);
        to_jstring(&mut env, validate_strategy_inner(&parsed))
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeListProfiles(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let parsed = parse_config(text.as_deref()).unwrap_or(Value::Null);
        to_jstring(&mut env, list_profiles_inner(&parsed))
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeListStrategies(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let config_value = parse_config(text.as_deref()).unwrap_or(Value::Null);
        let result = list_strategies_inner(config_str(&config_value, "config_dir"));
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeListPayloads(
        mut env: JNIEnv,
        _this: JObject,
    ) -> jstring {
        let result = list_payloads_inner();
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeTune(
        mut env: JNIEnv,
        _this: JObject,
        profile: JString,
        config: JString,
    ) -> jstring {
        let profile_text =
            jstring_to_string(&mut env, &profile).unwrap_or_else(|_| "{}".to_owned());
        let profile_value: Value = serde_json::from_str(&profile_text).unwrap_or(Value::Null);
        let config_text = jstring_to_string(&mut env, &config).ok();
        let config_value = parse_config(config_text.as_deref()).unwrap_or(Value::Null);
        let result = tune_inner(profile_value, &config_value, jni_protect_hook());
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeDiagnose(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let config_value = parse_config(text.as_deref()).unwrap_or(Value::Null);
        let result = diagnose_inner(&config_value, jni_protect_hook());
        to_jstring(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeVersion(
        mut env: JNIEnv,
        _this: JObject,
    ) -> jstring {
        to_jstring(
            &mut env,
            json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
        )
    }

    #[no_mangle]
    pub extern "system" fn Java_org_mimify_client_core_MimifyNative_nativeServiceInfo(
        mut env: JNIEnv,
        _this: JObject,
        config: JString,
    ) -> jstring {
        let text = jstring_to_string(&mut env, &config).ok();
        let config_value = parse_config(text.as_deref()).unwrap_or(Value::Null);
        let result = payload_service_inner(config_str(&config_value, "config_dir"));
        to_jstring(&mut env, result)
    }
}
