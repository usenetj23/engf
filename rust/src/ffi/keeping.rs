
use super::{slice, slice_mut};
use crate::keeping::{due, expired, is_of_burst, Retention};

#[no_mangle]
pub extern "C" fn engf_version_due(first: f64, last: f64) -> f64 {
    due(first, last)
}

#[no_mangle]
pub extern "C" fn engf_version_is_of_burst(asked: f64, first: f64) -> bool {
    is_of_burst(asked, first)
}

#[no_mangle]
pub unsafe extern "C" fn engf_copies_expired(
    made: *const f64, is_held: *const bool, gone: *mut bool, length: usize, count: usize, longest: f64, minimum: usize, now: f64,
) {
    let (made, is_held, gone) = unsafe { (slice(made, length), slice(is_held, length), slice_mut(gone, length)) };
    let retention = Retention { count, longest: (!longest.is_nan()).then_some(longest), minimum };
    let found = expired(made.iter().copied().zip(is_held.iter().copied()), retention, now);
    gone.iter_mut().zip(found).for_each(|(slot, goes)| *slot = goes);
}
