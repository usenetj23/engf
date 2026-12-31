
use super::{give, slice, slice_mut};
use crate::blocked::plain_kind;
use crate::names::Names;
use std::mem::ManuallyDrop;
use std::sync::Arc;

#[no_mangle]
pub extern "C" fn engf_names_new() -> *mut Names {
    Arc::into_raw(Arc::<Names>::default()).cast_mut()
}

pub(super) unsafe fn unshared<'a>(names: *mut Names) -> Option<&'a mut Names> {
    if names.is_null() {
        return None;
    }
    let mut held = ManuallyDrop::new(Arc::from_raw(names.cast_const()));
    Arc::get_mut(&mut held).map(|names| &mut *std::ptr::from_mut(names))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_free(names: *mut Names) {
    if !names.is_null() {
        drop(Arc::from_raw(names.cast_const()));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_reserve(names: *mut Names, count: usize, bytes: usize) {
    if let Some(names) = unshared(names) {
        names.reserve(count, bytes);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_shrink(names: *mut Names) {
    if let Some(names) = unshared(names) {
        names.shrink();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_add(names: *mut Names, text: *const u8, length: usize, kind: u8) {
    if let Some(names) = unshared(names) {
        names.add(slice(text, length), kind);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_fill(names: *mut Names, written: *const u8, length: usize) {
    if let Some(names) = unshared(names) {
        names.fill(slice(written, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_count(names: *const Names) -> usize {
    names.as_ref().map_or(0, Names::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_get(names: *const Names, index: usize, kind: *mut u8, out: *mut u8, capacity: usize) -> i64 {
    let Some((text, found)) = names.as_ref().and_then(|n| n.get(index)) else { return -1 };
    if let Some(kind) = kind.as_mut() {
        *kind = found;
    }
    i64::try_from(give(text, slice_mut(out, capacity))).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_select(names: *const Names, needle: *const u8, length: usize, out: *mut u32, capacity: usize) -> usize {
    let Some(names) = names.as_ref() else { return 0 };
    give(&names.select(slice(needle, length)), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_equal(a: *const Names, b: *const Names) -> bool {
    a == b || a.as_ref() == b.as_ref()
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_of_kind(names: *const Names, kind: u8, out: *mut u32, capacity: usize) -> usize {
    let Some(names) = names.as_ref() else { return 0 };
    let out = slice_mut(out, capacity);
    names.of_kind(kind).enumerate().map(|(i, position)| if let Some(slot) = out.get_mut(i) { *slot = position }).count()
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_plain_kind(text: *const u8, length: usize) -> i32 {
    plain_kind(slice(text, length)).map_or(-1, i32::from)
}
