
use super::{slice, slice_mut};
use crate::rules::RuleList;

pub(super) fn give<T: Copy>(found: &[T], out: &mut [T]) -> usize {
    for (slot, value) in out.iter_mut().zip(found) {
        *slot = *value;
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_new(bytes: *const u8, length: usize) -> *mut RuleList {
    let bytes = unsafe { slice(bytes, length) };
    RuleList::read(bytes).map_or(std::ptr::null_mut(), |list| Box::into_raw(Box::new(list)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_free(list: *mut RuleList) {
    if !list.is_null() {
        drop(unsafe { Box::from_raw(list) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_counts(list: *const RuleList, apps: *const u8, length: usize, out: *mut u32, capacity: usize) -> bool {
    let (list, apps, out) = unsafe { (list.as_ref(), slice(apps, length), slice_mut(out, capacity)) };
    list.and_then(|list| list.counts(apps)).map(|counts| give(&counts, out)).is_some()
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_naming(list: *const RuleList, app: *const u8, length: usize, out: *mut u32, capacity: usize) -> usize {
    let (list, app, out) = unsafe { (list.as_ref(), slice(app, length), slice_mut(out, capacity)) };
    list.and_then(|list| list.naming(app)).map_or(0, |found| give(&found, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_reaching(list: *const RuleList, app: *const u8, length: usize, out: *mut u32, capacity: usize) -> usize {
    let (list, app, out) = unsafe { (list.as_ref(), slice(app, length), slice_mut(out, capacity)) };
    list.and_then(|list| list.reaching(app)).map_or(0, |found| give(&found, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_list_precedence(list: *const RuleList, out: *mut u32, capacity: usize) -> usize {
    let (list, out) = unsafe { (list.as_ref(), slice_mut(out, capacity)) };
    list.map_or(0, |list| {
        let (order, lists) = list.precedence();
        give(&order, out);
        lists
    })
}
