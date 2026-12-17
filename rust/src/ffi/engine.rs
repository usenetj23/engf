
use super::{slice, slice_mut};
use crate::rules::{Applying, Explained, RuleList, Rules};

fn give<T: Copy>(found: &[T], out: &mut [T]) -> usize {
    for (slot, value) in out.iter_mut().zip(found) {
        *slot = *value;
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_applying(rules: *const Rules, app: *const u8, app_length: usize, connection: *const u8, connection_length: usize, out: *mut Applying, capacity: usize, count: *mut usize) -> bool {
    let (rules, app, connection, out, count) =
        unsafe { (rules.as_ref(), slice(app, app_length), slice(connection, connection_length), slice_mut(out, capacity), count.as_mut()) };
    let (Some(found), Some(count)) = (rules.and_then(|r| r.applying(app, connection)), count) else { return false };
    *count = give(&found, out);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_names_server(rules: *const Rules, app: *const u8, app_length: usize, connection: *const u8, connection_length: usize) -> bool {
    let (rules, app, connection) = unsafe { (rules.as_ref(), slice(app, app_length), slice(connection, connection_length)) };
    rules.and_then(|r| r.names_server(app, connection)).unwrap_or(false)
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_needed_expressions(rules: *const Rules, app: *const u8, app_length: usize, connection: *const u8, connection_length: usize, out: *mut u8, capacity: usize) -> bool {
    let (rules, app, connection, out) =
        unsafe { (rules.as_ref(), slice(app, app_length), slice(connection, connection_length), slice_mut(out, capacity)) };
    rules.and_then(|r| r.needed_expressions(app, connection, out)).is_some()
}

#[no_mangle]
pub unsafe extern "C" fn engf_engine_explain(rules: *const Rules, app: *const u8, app_length: usize, connection: *const u8, connection_length: usize, decider: *const u8, out: *mut Explained, capacity: usize, count: *mut usize) -> bool {
    let (rules, app, connection, decider, out, count) = unsafe {
        (rules.as_ref(), slice(app, app_length), slice(connection, connection_length), decider.cast::<[u8; 16]>().as_ref(), slice_mut(out, capacity), count.as_mut())
    };
    let (Some(found), Some(count)) = (rules.and_then(|r| r.explain(app, connection, decider.copied())), count) else { return false };
    *count = give(&found, out);
    true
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
