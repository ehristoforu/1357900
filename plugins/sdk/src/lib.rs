#![no_std]

pub const ABI_VERSION: i32 = 2;
pub const OP_PAYLOAD: i32 = 1;
pub const OP_ACTION: i32 = 2;
pub const OP_MATCHER: i32 = 3;

pub fn pack(ptr: *const u8, len: usize) -> i64 {
    (((ptr as usize as u32 as u64) << 32) | (len as u32 as u64)) as i64
}

pub fn write_envelope(buffer: &mut [u8], meta: &[u8], raw: &[u8]) -> Option<usize> {
    let total = 4usize.checked_add(meta.len())?.checked_add(raw.len())?;
    if total > buffer.len() || meta.len() > u32::MAX as usize {
        return None;
    }
    buffer[..4].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    buffer[4..4 + meta.len()].copy_from_slice(meta);
    buffer[4 + meta.len()..total].copy_from_slice(raw);
    Some(total)
}

pub fn request_parts(request: &[u8]) -> Option<(&[u8], &[u8])> {
    if request.len() < 4 {
        return None;
    }
    let meta_len = u32::from_le_bytes([request[0], request[1], request[2], request[3]]) as usize;
    let meta_end = 4usize.checked_add(meta_len)?;
    if meta_end > request.len() {
        return None;
    }
    Some((&request[4..meta_end], &request[meta_end..]))
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "mimify")]
extern "C" {
    fn mimify_random(ptr: *mut u8, len: i32) -> i32;
    fn mimify_log(ptr: *const u8, len: i32);
    fn mimify_payload_resolve(
        name_ptr: *const u8,
        name_len: i32,
        out_ptr: *mut u8,
        out_cap: i32,
    ) -> i32;
}

#[cfg(target_arch = "wasm32")]
pub fn random_bytes(buffer: &mut [u8]) -> bool {
    if buffer.len() > i32::MAX as usize {
        return false;
    }
    let written = unsafe { mimify_random(buffer.as_mut_ptr(), buffer.len() as i32) };
    written == buffer.len() as i32
}

#[cfg(not(target_arch = "wasm32"))]
pub fn random_bytes(buffer: &mut [u8]) -> bool {
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ buffer.len() as u64;
    for slot in buffer.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *slot = state as u8;
    }
    true
}

#[cfg(target_arch = "wasm32")]
pub fn log(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(4096) as i32;
    unsafe { mimify_log(bytes.as_ptr(), len) };
}

#[cfg(not(target_arch = "wasm32"))]
pub fn log(_message: &str) {}

#[cfg(target_arch = "wasm32")]
pub fn payload_resolve(name: &str, out: &mut [u8]) -> Option<usize> {
    let result = unsafe {
        mimify_payload_resolve(
            name.as_ptr(),
            name.len() as i32,
            out.as_mut_ptr(),
            out.len() as i32,
        )
    };
    if result >= 0 {
        Some(result as usize)
    } else {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn payload_resolve(_name: &str, _out: &mut [u8]) -> Option<usize> {
    None
}
