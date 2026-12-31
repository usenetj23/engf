
use super::names::unshared;
use super::{give, slice, slice_mut};
use crate::blocklist::{entry, is_web_page, read, Report};
use crate::names::Names;

#[no_mangle]
pub unsafe extern "C" fn engf_blocklist_read(text: *const u8, length: usize, maximum: usize, column: i64, names: *mut Names) -> Report {
    let (text, names) = unsafe { (slice(text, length), unshared(names)) };
    names.map_or_else(Report::default, |names| read(text, maximum, usize::try_from(column).ok(), names))
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocklist_entry(text: *const u8, length: usize, kind: *mut u8, out: *mut u8, capacity: usize) -> i64 {
    let (text, kind, out) = unsafe { (slice(text, length), kind.as_mut(), slice_mut(out, capacity)) };
    let Some((found, stored)) = std::str::from_utf8(text).ok().and_then(entry) else { return -1 };
    if let Some(kind) = kind {
        *kind = found;
    }
    i64::try_from(give(stored.as_bytes(), out)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_is_web_page(bytes: *const u8, length: usize) -> bool {
    is_web_page(unsafe { slice(bytes, length) })
}
