
use super::guard::give;
use super::{slice, slice_mut};
use crate::rule_names;

#[no_mangle]
pub unsafe extern "C" fn engf_rule_names(rules: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (rules, out) = unsafe { (slice(rules, length), slice_mut(out, capacity)) };
    rule_names::read(rules).map_or(0, |answer| give(&answer, out))
}
