
use super::{slice, slice_mut};
use crate::flows::{key, Cell, FlowStore, Row};
use crate::stats::{stats, Stats};

#[no_mangle]
pub extern "C" fn engf_flows_new() -> *mut FlowStore {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_free(store: *mut FlowStore) {
    if !store.is_null() {
        drop(Box::from_raw(store));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_key(id: *const u8, length: usize) -> u64 {
    key(slice(id, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_record(store: *mut FlowStore, flow: u64, starts: *const i64, received: u64, sent: u64, opened: u32) {
    if let (Some(store), Ok(starts)) = (store.as_mut(), <[i64; 4]>::try_from(slice(starts, 4))) {
        store.record(flow, starts, Cell { received, sent, opened });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_load(store: *mut FlowStore, rows: *const Row, count: usize) {
    if let Some(store) = store.as_mut() {
        store.load(slice(rows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_mark_dirty(store: *mut FlowStore, rows: *const Row, count: usize) {
    if let Some(store) = store.as_mut() {
        store.mark_dirty(slice(rows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_take_dirty(store: *mut FlowStore, out: *mut Row, capacity: usize) -> usize {
    store.as_mut().map_or(0, |s| s.take_dirty(slice_mut(out, capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_dirty_count(store: *const FlowStore) -> usize {
    store.as_ref().map_or(0, FlowStore::dirty_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_row_count(store: *const FlowStore) -> usize {
    store.as_ref().map_or(0, FlowStore::row_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_prune(store: *mut FlowStore, resolution: u32, before: i64) {
    if let Some(store) = store.as_mut() {
        store.prune(resolution, before);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_remove(store: *mut FlowStore, flows: *const u64, count: usize) {
    if let Some(store) = store.as_mut() {
        store.remove(slice(flows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_clear(store: *mut FlowStore) {
    if let Some(store) = store.as_mut() {
        store.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_sums(
    store: *const FlowStore, resolution: u32, first: i64, end: i64, flows: *const u64, count: usize, received: *mut u64, sent: *mut u64,
    opened: *mut u32,
) {
    let Some(store) = store.as_ref() else { return };
    let sums = store.sums(resolution, first..end, slice(flows, count));
    let bytes = slice_mut(received, count).iter_mut().zip(slice_mut(sent, count));
    for (((received, sent), opened), sum) in bytes.zip(slice_mut(opened, count)).zip(&sums) {
        (*received, *sent, *opened) = (sum.received, sum.sent, sum.opened);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_split(
    store: *const FlowStore, resolution: u32, edges: *const i64, edge_count: usize, flows: *const u64, members: *const u32,
    flow_count: usize, limit: usize, groups: *mut u32, received: *mut u64, sent: *mut u64,
) -> usize {
    let columns = edge_count.saturating_sub(1);
    let Some(room) = limit.checked_add(1).and_then(|rows| rows.checked_mul(columns)) else { return 0 };
    let Some(store) = store.as_ref() else { return 0 };
    let split = store.split(resolution, slice(edges, edge_count), slice(flows, flow_count), slice(members, flow_count), limit);
    for (slot, group) in slice_mut(groups, limit).iter_mut().zip(&split.groups) {
        *slot = *group;
    }
    let cells = || split.cells.iter().flatten();
    for (slot, cell) in slice_mut(received, room).iter_mut().zip(cells()) {
        *slot = cell.received;
    }
    for (slot, cell) in slice_mut(sent, room).iter_mut().zip(cells()) {
        *slot = cell.sent;
    }
    split.groups.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_series_stats(bytes: *const u64, seconds: *const f64, count: usize) -> Stats {
    stats(slice(bytes, count), slice(seconds, count))
}
