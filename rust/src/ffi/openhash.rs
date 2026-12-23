
use super::guard::give;
use super::{slice, slice_mut};
use crate::openhash::Answer;

#[no_mangle]
pub unsafe extern "C" fn engf_openhash_read(json: *const u8, length: usize, sha256: *const u8, sha256_length: usize, out: *mut u8, capacity: usize) -> usize {
    let (json, sha256, out) = unsafe { (slice(json, length), slice(sha256, sha256_length), slice_mut(out, capacity)) };
    Answer::read(json, sha256).map_or(0, |answer| give(&answer.write(), out))
}
