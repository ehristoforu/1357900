#![no_std]

use core::panic::PanicInfo;

const ABI_VERSION: i32 = 1;
const OP_PAYLOAD: i32 = 1;

static MANIFEST: &[u8] =
    br#"{"name":"rust-example","kind":"payload","description":"Rust HTTP CDN decoy"}"#;
static RAW: &[u8] =
    b"GET /health HTTP/1.1\r\nHost: cdn.example.net\r\nUser-Agent: git/2.43.0\r\nConnection: keep-alive\r\n\r\n";
const BUFFER_SIZE: usize = 4096;
static mut REQUEST: [u8; BUFFER_SIZE] = [0; BUFFER_SIZE];
static mut RESPONSE: [u8; BUFFER_SIZE] = [0; BUFFER_SIZE];

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

fn pack(ptr: *const u8, len: usize) -> i64 {
    (((ptr as usize as u32 as u64) << 32) | (len as u32 as u64)) as i64
}

#[no_mangle]
pub extern "C" fn mimify_abi_version() -> i32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn mimify_manifest() -> i64 {
    pack(MANIFEST.as_ptr(), MANIFEST.len())
}

#[no_mangle]
pub extern "C" fn mimify_alloc(len: i32) -> i32 {
    if len <= 0 || len as usize > BUFFER_SIZE {
        return -1;
    }
    core::ptr::addr_of_mut!(REQUEST) as *mut u8 as i32
}

#[no_mangle]
pub extern "C" fn mimify_invoke(op: i32, _ptr: i32, _len: i32) -> i64 {
    let raw: &[u8] = if op == OP_PAYLOAD { RAW } else { &[] };
    let meta: &[u8] = b"{}";
    let total = 4 + meta.len() + raw.len();
    if total > BUFFER_SIZE {
        return 0;
    }
    unsafe {
        let base = core::ptr::addr_of_mut!(RESPONSE) as *mut u8;
        core::ptr::copy_nonoverlapping((meta.len() as u32).to_le_bytes().as_ptr(), base, 4);
        core::ptr::copy_nonoverlapping(meta.as_ptr(), base.add(4), meta.len());
        core::ptr::copy_nonoverlapping(raw.as_ptr(), base.add(4 + meta.len()), raw.len());
        pack(base, total)
    }
}
