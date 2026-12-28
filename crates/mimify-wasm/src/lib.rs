use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use mimify_core::{
    PluginActionContext, PluginActionOutput, PluginError, PluginManifest, PluginMatchContext,
    PluginRuntime,
};
use mimify_payloads::{PayloadStore, PayloadVars};
use serde::Deserialize;
use serde_json::{json, Value};
use wasmi::core::Trap;
use wasmi::{
    Caller, Config, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder,
};

const OP_PAYLOAD: i32 = 1;
const OP_ACTION: i32 = 2;
const OP_MATCHER: i32 = 3;
const ABI_VERSION: i32 = 2;

#[derive(Debug, Clone)]
pub struct WasmLimits {
    pub max_memory_bytes: usize,
    pub fuel: u64,
    pub max_response_bytes: usize,
    pub max_request_bytes: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 8 * 1024 * 1024,
            fuel: 50_000_000,
            max_response_bytes: 1024 * 1024,
            max_request_bytes: 1024 * 1024,
        }
    }
}

struct HostState {
    limits: StoreLimits,
    payloads: PayloadStore,
    logs: Arc<Mutex<Vec<String>>>,
}

struct PluginEntry {
    manifest: PluginManifest,
    bytes: Vec<u8>,
}

pub struct WasmPluginHost {
    engine: Engine,
    plugins: HashMap<String, PluginEntry>,
    limits: WasmLimits,
    payloads: PayloadStore,
    logs: Arc<Mutex<Vec<String>>>,
}

impl WasmPluginHost {
    pub fn new(limits: WasmLimits) -> Self {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        Self {
            engine,
            plugins: HashMap::new(),
            limits,
            payloads: PayloadStore::new(None),
            logs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_payload_store(mut self, payloads: PayloadStore) -> Self {
        self.payloads = payloads;
        self
    }

    pub fn take_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .map(|mut logs| std::mem::take(&mut *logs))
            .unwrap_or_default()
    }

    pub fn load_dir(&mut self, dir: &Path) -> Result<usize, PluginError> {
        if !dir.is_dir() {
            return Ok(0);
        }
        let entries = fs::read_dir(dir).map_err(|e| PluginError::Failed(e.to_string()))?;
        let mut loaded = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("wasm") {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| PluginError::Failed(e.to_string()))?;
            self.add_plugin(bytes)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    pub fn add_plugin(&mut self, bytes: Vec<u8>) -> Result<PluginManifest, PluginError> {
        let manifest = self.read_manifest(&bytes)?;
        if manifest.kind != "payload" && manifest.kind != "action" && manifest.kind != "matcher" {
            return Err(PluginError::Failed(format!(
                "plugin {} has unsupported kind {}",
                manifest.name, manifest.kind
            )));
        }
        if self.plugins.contains_key(&manifest.name) {
            return Err(PluginError::Failed(format!(
                "duplicate plugin name {}",
                manifest.name
            )));
        }
        self.plugins.insert(
            manifest.name.clone(),
            PluginEntry {
                manifest: manifest.clone(),
                bytes,
            },
        );
        Ok(manifest)
    }

    pub fn plugin_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.plugins.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn has_plugin(&self, name: &str) -> bool {
        self.plugins.contains_key(name)
    }

    fn read_manifest(&self, bytes: &[u8]) -> Result<PluginManifest, PluginError> {
        let mut store = self.new_store();
        let caller = self.instantiate(bytes, &mut store)?;
        if let Ok(version) = caller
            .instance
            .get_typed_func::<(), i32>(&store, "mimify_abi_version")
        {
            let abi = version
                .call(&mut store, ())
                .map_err(|e| PluginError::Failed(e.to_string()))?;
            if abi != ABI_VERSION && abi != 1 {
                return Err(PluginError::Failed(format!(
                    "unsupported plugin ABI version {abi}"
                )));
            }
        }
        let manifest_fn = caller
            .instance
            .get_typed_func::<(), i64>(&store, "mimify_manifest")
            .map_err(|e| PluginError::Failed(e.to_string()))?;
        let packed = manifest_fn
            .call(&mut store, ())
            .map_err(|e| PluginError::Failed(e.to_string()))? as u64;
        let ptr = (packed >> 32) as usize;
        let len = (packed & 0xffff_ffff) as usize;
        if len > self.limits.max_request_bytes {
            return Err(PluginError::Failed("manifest too large".into()));
        }
        let memory = caller
            .instance
            .get_memory(&store, "memory")
            .ok_or_else(|| PluginError::Failed("plugin has no memory export".into()))?;
        let data = memory.data(&store);
        let bytes = data
            .get(ptr..ptr.saturating_add(len))
            .ok_or_else(|| PluginError::Failed("manifest pointer out of bounds".into()))?;
        let raw: ManifestJson = serde_json::from_slice(bytes)
            .map_err(|e| PluginError::Failed(format!("invalid manifest json: {e}")))?;
        let name = raw.name.unwrap_or_default();
        if name.trim().is_empty() {
            return Err(PluginError::Failed("manifest name is empty".into()));
        }
        Ok(PluginManifest {
            name,
            kind: raw.kind.unwrap_or_default(),
            description: raw.description.unwrap_or_default(),
        })
    }

    fn new_store(&self) -> Store<HostState> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .build();
        let mut store = Store::new(
            &self.engine,
            HostState {
                limits,
                payloads: self.payloads.clone(),
                logs: Arc::clone(&self.logs),
            },
        );
        store.limiter(|state| &mut state.limits);
        let _ = store.add_fuel(self.limits.fuel);
        store
    }

    fn instantiate(
        &self,
        bytes: &[u8],
        store: &mut Store<HostState>,
    ) -> Result<InstanceHandle, PluginError> {
        let module = Module::new(&self.engine, bytes)
            .map_err(|e| PluginError::Failed(format!("compile wasm: {e}")))?;
        let mut linker = <Linker<HostState>>::new(&self.engine);
        register_host_functions(&mut linker)
            .map_err(|e| PluginError::Failed(format!("register host functions: {e}")))?;
        let pre = linker
            .instantiate(&mut *store, &module)
            .map_err(|e| PluginError::Failed(format!("instantiate wasm: {e}")))?;
        let instance = pre
            .start(&mut *store)
            .map_err(|e| PluginError::Failed(format!("instantiate wasm: {e}")))?;
        Ok(InstanceHandle { instance })
    }

    fn invoke(
        &self,
        plugin_name: &str,
        op: i32,
        meta: Value,
        raw: &[u8],
    ) -> Result<(Value, Vec<u8>), PluginError> {
        let entry = self
            .plugins
            .get(plugin_name)
            .ok_or_else(|| PluginError::NotFound(plugin_name.to_owned()))?;
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| PluginError::Failed(e.to_string()))?;
        let request_len = 4 + meta_bytes.len() + raw.len();
        if request_len > self.limits.max_request_bytes {
            return Err(PluginError::Failed("plugin request too large".into()));
        }
        let mut request = Vec::with_capacity(request_len);
        request.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
        request.extend_from_slice(&meta_bytes);
        request.extend_from_slice(raw);

        let mut store = self.new_store();
        let handle = self.instantiate(&entry.bytes, &mut store)?;
        let instance = handle.instance;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| PluginError::Failed("plugin has no memory export".into()))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "mimify_alloc")
            .map_err(|e| PluginError::Failed(e.to_string()))?;
        let invoke = instance
            .get_typed_func::<(i32, i32, i32), i64>(&store, "mimify_invoke")
            .map_err(|e| PluginError::Failed(e.to_string()))?;
        let ptr = alloc
            .call(&mut store, request.len() as i32)
            .map_err(|e| PluginError::Failed(e.to_string()))?;
        if ptr < 0 {
            return Err(PluginError::Failed("plugin alloc returned negative".into()));
        }
        write_guest(&memory, &mut store, ptr as usize, &request)?;
        let packed = invoke
            .call(&mut store, (op, ptr, request.len() as i32))
            .map_err(|e| PluginError::Failed(e.to_string()))? as u64;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xffff_ffff) as usize;
        if out_len > self.limits.max_response_bytes {
            return Err(PluginError::Failed("plugin response too large".into()));
        }
        let response = read_guest(&memory, &store, out_ptr, out_len)?;
        if response.len() < 4 {
            return Err(PluginError::Failed("plugin response too short".into()));
        }
        let meta_len = u32::from_le_bytes(response[0..4].try_into().unwrap()) as usize;
        if 4 + meta_len > response.len() {
            return Err(PluginError::Failed(
                "plugin response meta out of bounds".into(),
            ));
        }
        let response_meta: Value = serde_json::from_slice(&response[4..4 + meta_len])
            .map_err(|e| PluginError::Failed(format!("plugin response meta: {e}")))?;
        let response_raw = response[4 + meta_len..].to_vec();
        Ok((response_meta, response_raw))
    }

    fn action_plugin(&self, name: &str) -> Result<&PluginEntry, PluginError> {
        let entry = self
            .plugins
            .get(name)
            .ok_or_else(|| PluginError::NotFound(name.to_owned()))?;
        if entry.manifest.kind != "action" {
            return Err(PluginError::Failed(format!(
                "plugin {name} is not an action plugin"
            )));
        }
        Ok(entry)
    }

    fn payload_plugin(&self, name: &str) -> Result<&PluginEntry, PluginError> {
        let entry = self
            .plugins
            .get(name)
            .ok_or_else(|| PluginError::NotFound(name.to_owned()))?;
        if entry.manifest.kind != "payload" {
            return Err(PluginError::Failed(format!(
                "plugin {name} is not a payload plugin"
            )));
        }
        Ok(entry)
    }

    fn matcher_plugin(&self, name: &str) -> Result<&PluginEntry, PluginError> {
        let entry = self
            .plugins
            .get(name)
            .ok_or_else(|| PluginError::NotFound(name.to_owned()))?;
        if entry.manifest.kind != "matcher" {
            return Err(PluginError::Failed(format!(
                "plugin {name} is not a matcher plugin"
            )));
        }
        Ok(entry)
    }
}

struct InstanceHandle {
    instance: Instance,
}

fn register_host_functions(
    linker: &mut Linker<HostState>,
) -> Result<(), wasmi::errors::LinkerError> {
    linker.func_wrap(
        "mimify",
        "mimify_random",
        |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> Result<i32, Trap> {
            host_random(&mut caller, ptr, len)
        },
    )?;
    linker.func_wrap(
        "mimify",
        "mimify_log",
        |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> Result<(), Trap> {
            host_log(&mut caller, ptr, len)
        },
    )?;
    linker.func_wrap(
        "mimify",
        "mimify_payload_resolve",
        |mut caller: Caller<'_, HostState>,
         name_ptr: i32,
         name_len: i32,
         out_ptr: i32,
         out_cap: i32|
         -> Result<i32, Trap> {
            host_payload_resolve(&mut caller, name_ptr, name_len, out_ptr, out_cap)
        },
    )?;
    Ok(())
}

fn guest_memory(caller: &Caller<'_, HostState>) -> Result<Memory, Trap> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Trap::new("plugin has no memory export"))
}

fn host_random(caller: &mut Caller<'_, HostState>, ptr: i32, len: i32) -> Result<i32, Trap> {
    if ptr < 0 || !(0..=1_048_576).contains(&len) {
        return Ok(-1);
    }
    let memory = guest_memory(caller)?;
    let start = ptr as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| Trap::new("random pointer overflow"))?;
    let data = memory.data_mut(&mut *caller);
    let target = data
        .get_mut(start..end)
        .ok_or_else(|| Trap::new("random write out of bounds"))?;
    for byte in target.iter_mut() {
        *byte = fastrand::u8(..);
    }
    Ok(len)
}

fn host_log(caller: &mut Caller<'_, HostState>, ptr: i32, len: i32) -> Result<(), Trap> {
    if ptr < 0 || !(0..=4096).contains(&len) {
        return Ok(());
    }
    let memory = guest_memory(caller)?;
    let start = ptr as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| Trap::new("log pointer overflow"))?;
    let message = {
        let data = memory.data(&*caller);
        let slice = data
            .get(start..end)
            .ok_or_else(|| Trap::new("log read out of bounds"))?;
        String::from_utf8_lossy(slice).into_owned()
    };
    if let Ok(mut logs) = caller.data().logs.lock() {
        if logs.len() < 128 {
            logs.push(message);
        }
    }
    Ok(())
}

fn host_payload_resolve(
    caller: &mut Caller<'_, HostState>,
    name_ptr: i32,
    name_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> Result<i32, Trap> {
    if name_ptr < 0 || !(0..=256).contains(&name_len) || out_ptr < 0 || out_cap < 0 {
        return Ok(-1);
    }
    let memory = guest_memory(caller)?;
    let name_start = name_ptr as usize;
    let name_end = name_start
        .checked_add(name_len as usize)
        .ok_or_else(|| Trap::new("payload name pointer overflow"))?;
    let name = {
        let data = memory.data(&*caller);
        let slice = data
            .get(name_start..name_end)
            .ok_or_else(|| Trap::new("payload name out of bounds"))?;
        String::from_utf8_lossy(slice).into_owned()
    };
    let resolved = {
        let state = caller.data();
        state.payloads.resolve(&name, &PayloadVars::default())
    };
    let bytes = match resolved {
        Ok(bytes) => bytes,
        Err(_) => return Ok(-2),
    };
    let needed = bytes.len();
    if needed > 1_048_576 {
        return Ok(-3);
    }
    if needed > out_cap as usize {
        return Ok(-(needed.min(i32::MAX as usize) as i32));
    }
    let start = out_ptr as usize;
    let end = start
        .checked_add(needed)
        .ok_or_else(|| Trap::new("payload output pointer overflow"))?;
    let data = memory.data_mut(&mut *caller);
    let target = data
        .get_mut(start..end)
        .ok_or_else(|| Trap::new("payload output out of bounds"))?;
    target.copy_from_slice(&bytes);
    Ok(needed as i32)
}

#[derive(Debug, Deserialize)]
struct ManifestJson {
    name: Option<String>,
    kind: Option<String>,
    description: Option<String>,
}

fn write_guest(
    memory: &Memory,
    store: &mut Store<HostState>,
    ptr: usize,
    bytes: &[u8],
) -> Result<(), PluginError> {
    let data = memory.data_mut(store);
    let end = ptr
        .checked_add(bytes.len())
        .ok_or_else(|| PluginError::Failed("guest pointer overflow".into()))?;
    let target = data
        .get_mut(ptr..end)
        .ok_or_else(|| PluginError::Failed("guest write out of bounds".into()))?;
    target.copy_from_slice(bytes);
    Ok(())
}

fn read_guest(
    memory: &Memory,
    store: &Store<HostState>,
    ptr: usize,
    len: usize,
) -> Result<Vec<u8>, PluginError> {
    let data = memory.data(store);
    let end = ptr
        .checked_add(len)
        .ok_or_else(|| PluginError::Failed("guest pointer overflow".into()))?;
    let slice = data
        .get(ptr..end)
        .ok_or_else(|| PluginError::Failed("guest read out of bounds".into()))?;
    Ok(slice.to_vec())
}

fn params_json(params: &toml::Table) -> Value {
    serde_json::to_value(params).unwrap_or(Value::Null)
}

impl PluginRuntime for WasmPluginHost {
    fn manifests(&self) -> Vec<PluginManifest> {
        let mut list: Vec<PluginManifest> = self
            .plugins
            .values()
            .map(|entry| entry.manifest.clone())
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    fn generate_payload(
        &self,
        name: &str,
        vars: &PayloadVars,
        params: &toml::Table,
    ) -> Result<Vec<u8>, PluginError> {
        self.payload_plugin(name)?;
        let meta = json!({
            "kind": "payload",
            "name": name,
            "host": vars.host,
            "sni": vars.sni,
            "len": vars.len,
            "params": params_json(params),
        });
        let (_meta, raw) = self.invoke(name, OP_PAYLOAD, meta, &[])?;
        if raw.len() > self.limits.max_response_bytes {
            return Err(PluginError::Failed("payload too large".into()));
        }
        Ok(raw)
    }

    fn execute_action(
        &self,
        name: &str,
        ctx: &PluginActionContext,
    ) -> Result<PluginActionOutput, PluginError> {
        self.action_plugin(name)?;
        let mode = match ctx.mode {
            mimify_core::RuleMode::Userspace => "userspace",
            mimify_core::RuleMode::Packet => "packet",
        };
        let raw_packet_len = ctx.raw_packet.as_ref().map(Vec::len).unwrap_or(0);
        let meta = json!({
            "kind": "action",
            "name": name,
            "mode": mode,
            "host": ctx.host,
            "port": ctx.port,
            "proto": ctx.proto,
            "params": params_json(&ctx.params),
            "payload_len": ctx.payload.len(),
            "raw_packet_len": raw_packet_len,
        });
        let mut raw = Vec::with_capacity(ctx.payload.len() + raw_packet_len);
        raw.extend_from_slice(&ctx.payload);
        if let Some(packet) = &ctx.raw_packet {
            raw.extend_from_slice(packet);
        }
        let (response_meta, response_raw) = self.invoke(name, OP_ACTION, meta, &raw)?;
        let drop_original = response_meta
            .get("drop_original")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let delay_ms = response_meta
            .get("delay_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(5000);
        let low_ttl_first = response_meta
            .get("low_ttl_first")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut chunks = Vec::new();
        if let Some(lengths) = response_meta.get("chunks").and_then(Value::as_array) {
            let mut offset = 0usize;
            for length in lengths {
                let len = length.as_u64().unwrap_or(0) as usize;
                let end = offset.saturating_add(len);
                if end > response_raw.len() {
                    return Err(PluginError::Failed(
                        "plugin chunk lengths exceed payload".into(),
                    ));
                }
                chunks.push(response_raw[offset..end].to_vec());
                offset = end;
            }
        } else if !response_raw.is_empty() {
            chunks.push(response_raw);
        }
        Ok(PluginActionOutput {
            chunks,
            drop_original,
            delay_ms,
            low_ttl_first,
        })
    }

    fn matches(
        &self,
        name: &str,
        ctx: &PluginMatchContext,
        params: &toml::Table,
    ) -> Result<bool, PluginError> {
        self.matcher_plugin(name)?;
        let meta = json!({
            "kind": "matcher",
            "name": name,
            "host": ctx.host,
            "port": ctx.port,
            "proto": ctx.proto,
            "params": params_json(params),
            "payload_len": ctx.payload.len(),
        });
        let (response_meta, _raw) = self.invoke(name, OP_MATCHER, meta, &ctx.payload)?;
        Ok(response_meta
            .get("matched")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload_plugin_wat() -> Vec<u8> {
        let manifest = r#"{"name":"echo","kind":"payload","description":"test payload"}"#;
        let manifest_ptr = 1024usize;
        let manifest_len = manifest.len();
        let packed_manifest = ((manifest_ptr as u64) << 32) | manifest_len as u64;
        let response = {
            let meta = b"{}";
            let mut out = Vec::new();
            out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
            out.extend_from_slice(meta);
            out.extend_from_slice(b"pong");
            out
        };
        let response_ptr = 2048usize;
        let response_len = response.len();
        let packed_response = ((response_ptr as u64) << 32) | response_len as u64;
        let response_bytes = response
            .iter()
            .map(|b| format!("\\{:02x}", b))
            .collect::<String>();
        let manifest_bytes = manifest
            .as_bytes()
            .iter()
            .map(|b| format!("\\{:02x}", b))
            .collect::<String>();
        let wat = format!(
            r#"(module
              (memory (export "memory") 2)
              (data (i32.const {manifest_ptr}) "{manifest_bytes}")
              (data (i32.const {response_ptr}) "{response_bytes}")
              (func (export "mimify_abi_version") (result i32) (i32.const 1))
              (func (export "mimify_manifest") (result i64) (i64.const {packed_manifest}))
              (func (export "mimify_alloc") (param i32) (result i32) (i32.const 4096))
              (func (export "mimify_invoke") (param i32 i32 i32) (result i64) (i64.const {packed_response}))
            )"#
        );
        wat::parse_str(wat).unwrap()
    }

    #[test]
    fn loads_manifest_and_generates_payload() {
        let mut host = WasmPluginHost::new(WasmLimits::default());
        let manifest = host.add_plugin(payload_plugin_wat()).unwrap();
        assert_eq!(manifest.name, "echo");
        assert_eq!(manifest.kind, "payload");
        let vars = PayloadVars::default();
        let bytes = host
            .generate_payload("echo", &vars, &toml::Table::new())
            .unwrap();
        assert_eq!(bytes, b"pong");
    }

    #[test]
    fn rejects_wrong_kind_for_action() {
        let mut host = WasmPluginHost::new(WasmLimits::default());
        host.add_plugin(payload_plugin_wat()).unwrap();
        let ctx = PluginActionContext {
            mode: mimify_core::RuleMode::Userspace,
            host: None,
            port: 443,
            proto: "tls".into(),
            payload: vec![],
            raw_packet: None,
            params: toml::Table::new(),
        };
        assert!(host.execute_action("echo", &ctx).is_err());
    }
}
