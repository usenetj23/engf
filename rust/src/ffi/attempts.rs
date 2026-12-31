
use super::{slice, slice_mut};
use crate::flows::{refused_key, FlowStore};

#[no_mangle]
pub unsafe extern "C" fn engf_flows_record_refused(store: *mut FlowStore, flow: u64, starts: *const i64, count: u32) {
    if let (Some(store), Ok(starts)) = (store.as_mut(), <[i64; 4]>::try_from(slice(starts, 4))) {
        store.record_refused(flow, starts, count);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_expect_refused(store: *mut FlowStore, flows: *const u64, count: usize) {
    if let Some(store) = store.as_mut() {
        store.expect_refused(slice(flows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_all_refused(store: *mut FlowStore, flow: u64) {
    if let Some(store) = store.as_mut() {
        store.all_refused(flow);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_attempts_newest(earlier: *const u64, count: usize, total: u64, within: u64, out: *mut u64, capacity: usize) {
    let found = crate::attempts::newest(slice(earlier, count), total, within);
    if let Some(out) = slice_mut(out, capacity).get_mut(..found.len()) {
        out.copy_from_slice(&found);
    }
}

#[no_mangle]
pub extern "C" fn engf_flow_refused_key(flow: u64) -> u64 {
    refused_key(flow)
}

#[no_mangle]
pub unsafe extern "C" fn engf_attempts_refused(counted: i64, attempts: u64, was_last_refused: bool, has_moved: bool, at_least: *mut bool) -> u64 {
    let found = crate::attempts::refused(u64::try_from(counted).ok(), attempts, was_last_refused, has_moved);
    if let Some(at_least) = at_least.as_mut() {
        *at_least = found.at_least;
    }
    found.count
}
