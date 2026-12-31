
use super::names::unshared;
use crate::list_updates::{differ, is_shrunken, only_in, take, Checked};
use crate::names::Names;

#[no_mangle]
pub extern "C" fn engf_list_is_shrunken(count: i64, previous: i64) -> bool {
    is_shrunken(count, previous)
}

#[no_mangle]
pub extern "C" fn engf_list_take(is_shrunken: bool, differs: bool, is_reviewed: bool, has_entries: bool) -> u8 {
    take(is_shrunken, differs, is_reviewed, has_entries) as u8
}

fn checked(at: f64, interval: f64, has_failed: bool) -> Checked {
    let known = |number: f64| (!number.is_nan()).then_some(number);
    Checked { at: known(at), interval: known(interval), has_failed }
}

#[no_mangle]
pub extern "C" fn engf_list_is_due(checked_at: f64, interval: f64, has_failed: bool, now: f64) -> bool {
    checked(checked_at, interval, has_failed).is_due(now)
}

#[no_mangle]
pub extern "C" fn engf_list_is_stale(checked_at: f64, interval: f64, has_failed: bool, now: f64) -> bool {
    checked(checked_at, interval, has_failed).is_stale(now)
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_differ(new: *const Names, old: *const Names) -> bool {
    let none = Names::default();
    let (new, old) = unsafe { (new.as_ref(), old.as_ref()) };
    differ(new.unwrap_or(&none), old.unwrap_or(&none))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_only_in(from: *const Names, other: *const Names, out: *mut Names) {
    let none = Names::default();
    let (from, other, out) = unsafe { (from.as_ref(), other.as_ref(), unshared(out)) };
    if let Some(out) = out {
        *out = only_in(from.unwrap_or(&none), other.unwrap_or(&none));
    }
}
