
use super::guard::give;
use super::{slice, slice_mut};
use crate::hood::wrapped_tool;

#[no_mangle]
pub unsafe extern "C" fn engf_hood_tool(arguments: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (arguments, out) = unsafe { (slice(arguments, length), slice_mut(out, capacity)) };
    let Ok(text) = std::str::from_utf8(arguments) else { return 0 };
    let words: Vec<&str> = text.split('\0').collect();
    wrapped_tool(&words).map_or(0, |name| give(name.as_bytes(), out))
}
