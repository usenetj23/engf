
use super::guard::give;
use super::{slice, slice_mut};
use crate::managed::answer;

#[no_mangle]
pub unsafe extern "C" fn engf_managed_read(json: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (json, out) = unsafe { (slice(json, length), slice_mut(out, capacity)) };
    give(&answer(json), out)
}
