
use super::slice_mut;
use crate::flow_table::FlowTable;

fn id(high: u64, low: u64) -> u128 {
    u128::from(high) << 64 | u128::from(low)
}

fn write(ids: &[u128], out: &mut [u64]) -> usize {
    out.as_chunks_mut::<2>().0.iter_mut().zip(ids).map(|([high, low], id)| {
        *high = (id >> 64) as u64;
        *low = *id as u64;
    }).count()
}

#[no_mangle]
pub extern "C" fn engf_flow_table_new(capacity: usize, idle_age: f64) -> *mut FlowTable {
    Box::into_raw(Box::new(FlowTable::new(capacity, idle_age)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_free(table: *mut FlowTable) {
    if !table.is_null() {
        drop(unsafe { Box::from_raw(table) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_count(table: *const FlowTable) -> usize {
    unsafe { table.as_ref() }.map_or(0, FlowTable::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_over_capacity(table: *const FlowTable) -> usize {
    unsafe { table.as_ref() }.map_or(0, FlowTable::over_capacity)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_heard(table: *mut FlowTable, high: u64, low: u64, now: f64) -> usize {
    unsafe { table.as_mut() }.map_or(0, |table| table.heard(id(high, low), now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_take_evicted(table: *mut FlowTable, out: *mut u64, capacity: usize) -> usize {
    let Some(table) = (unsafe { table.as_mut() }) else { return 0 };
    let out = unsafe { slice_mut(out, capacity.saturating_mul(2)) };
    let ids = table.take_evicted(out.len() / 2);
    write(&ids, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_cut(table: *mut FlowTable, high: u64, low: u64) {
    if let Some(table) = unsafe { table.as_mut() } {
        table.cut(id(high, low));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_table_forget(table: *mut FlowTable, high: u64, low: u64) {
    if let Some(table) = unsafe { table.as_mut() } {
        table.forget(id(high, low));
    }
}
