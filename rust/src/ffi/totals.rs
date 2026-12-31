
use super::{give, slice, slice_mut};
use crate::totals::{Flow, Total, Totals};

#[no_mangle]
pub extern "C" fn engf_totals_new() -> *mut Totals {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_free(totals: *mut Totals) {
    if !totals.is_null() {
        drop(Box::from_raw(totals));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_put(totals: *mut Totals, flows: *const Flow, count: usize) {
    if let Some(totals) = totals.as_mut() {
        totals.put(slice(flows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_remove(totals: *mut Totals, keys: *const u64, count: usize) {
    if let Some(totals) = totals.as_mut() {
        totals.remove(slice(keys, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_clear(totals: *mut Totals) {
    if let Some(totals) = totals.as_mut() {
        totals.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_count(totals: *const Totals) -> usize {
    totals.as_ref().map_or(0, Totals::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_app(totals: *const Totals, out: *mut Total, capacity: usize) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_app(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_rule(totals: *const Totals, out: *mut Total, capacity: usize) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_rule(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_host(
    totals: *const Totals, since: f64, wanted: *const bool, wanted_count: usize, out: *mut Total, capacity: usize,
) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_host(since, slice(wanted, wanted_count)), slice_mut(out, capacity))
}
