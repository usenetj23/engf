
use super::guard::give;
use super::{slice, slice_mut};
use crate::quarantine::Quarantine;

#[no_mangle]
pub unsafe extern "C" fn engf_quarantine_read(value: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (value, out) = unsafe { (slice(value, length), slice_mut(out, capacity)) };
    Quarantine::read(value).map_or(0, |found| give(&found.write(), out))
}
