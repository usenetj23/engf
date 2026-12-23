
use super::guard::give;
use super::{slice, slice_mut};
use crate::atomscan::Scan;

#[no_mangle]
pub unsafe extern "C" fn engf_atomscan_read(output: *const u8, length: usize, exit_code: i32, sha256: *const u8, sha256_length: usize, out: *mut u8, capacity: usize) -> usize {
    let (output, sha256, out) = unsafe { (slice(output, length), slice(sha256, sha256_length), slice_mut(out, capacity)) };
    Scan::read(output, exit_code, sha256).map_or(0, |scan| give(&scan.write(), out))
}
