
use super::slice;
use crate::routes::{answer, prefix_length, request, Answer, HEADER};
use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};

extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn setsockopt(socket: c_int, level: c_int, name: c_int, value: *const c_void, length: u32) -> c_int;
    fn write(socket: c_int, bytes: *const c_void, count: usize) -> isize;
    fn read(socket: c_int, bytes: *mut c_void, count: usize) -> isize;
    fn close(socket: c_int) -> c_int;
    fn getpid() -> i32;
}

const ROUTE: c_int = 17;
const RAW: c_int = 3;
const SOCKET_LEVEL: c_int = 0xffff;
const RECEIVE_TIMEOUT: c_int = 0x1006;
const MOST_READS: usize = 16;

static SEQUENCE: AtomicI32 = AtomicI32::new(1);

#[repr(C)]
struct Wait {
    seconds: i64,
    microseconds: i32,
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_interface(address: *const u8, length: usize) -> u32 {
    let address = unsafe { slice(address, length) };
    let pid = unsafe { getpid() };
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed).wrapping_add(pid.wrapping_mul(7919)) & i32::MAX;
    let Some(question) = request(address, pid, sequence) else { return 0 };
    let descriptor = unsafe { socket(ROUTE, RAW, 0) };
    if descriptor < 0 {
        return 0;
    }
    let wait = Wait { seconds: 0, microseconds: 200_000 };
    let mut found = 0;
    unsafe { setsockopt(descriptor, SOCKET_LEVEL, RECEIVE_TIMEOUT, std::ptr::from_ref(&wait).cast(), 16) };
    let written = unsafe { write(descriptor, question.as_ptr().cast(), question.len()) };
    if usize::try_from(written).is_ok_and(|written| written == question.len()) {
        let mut reply = vec![0u8; 2048];
        for _ in 0..MOST_READS {
            let count = unsafe { read(descriptor, reply.as_mut_ptr().cast(), reply.len()) };
            let Some(message) = usize::try_from(count).ok().filter(|count| *count >= HEADER).and_then(|count| reply.get(..count)) else { break };
            match answer(message, pid, sequence) {
                Some(Answer::Other) => continue,
                Some(Answer::Route(index)) => found = index.unwrap_or(0),
                None => {}
            }
            break;
        }
    }
    unsafe { close(descriptor) };
    found
}

#[no_mangle]
pub unsafe extern "C" fn engf_netmask_prefix(mask: *const u8, length: usize) -> i32 {
    prefix_length(unsafe { slice(mask, length) }).and_then(|length| i32::try_from(length).ok()).unwrap_or(-1)
}
