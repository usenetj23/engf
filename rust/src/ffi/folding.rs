
use super::{slice, slice_mut};
use crate::analysis::Analysis;
use crate::folding::{Folding, Taken, NONE};

#[no_mangle]
pub unsafe extern "C" fn engf_folding_new(bytes: *const u8, length: usize) -> *mut Folding {
    let bytes = unsafe { slice(bytes, length) };
    Folding::read(bytes).map_or(std::ptr::null_mut(), |folding| Box::into_raw(Box::new(folding)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_folding_free(folding: *mut Folding) {
    if !folding.is_null() {
        drop(unsafe { Box::from_raw(folding) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_folding_folds(folding: *const Folding, out: *mut Taken, capacity: usize) -> usize {
    let (folding, out) = unsafe { (folding.as_ref(), slice_mut(out, capacity)) };
    let found = folding.map(Folding::folds).unwrap_or_default();
    out.iter_mut().zip(&found).for_each(|(slot, taken)| *slot = *taken);
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_folding_taker(folding: *const Folding, analysis: *const Analysis, is_decided: bool, decider: u32) -> u32 {
    let (folding, analysis) = unsafe { (folding.as_ref(), analysis.as_ref()) };
    let decider = is_decided.then_some((decider != NONE).then_some(decider));
    folding.and_then(|folding| folding.taker(analysis, decider)).unwrap_or(NONE)
}

#[no_mangle]
pub unsafe extern "C" fn engf_folding_obstacle(folding: *const Folding, from: u32, to: u32, ignored: *const u32, ignored_count: usize) -> u32 {
    let (folding, ignored) = unsafe { (folding.as_ref(), slice(ignored, ignored_count)) };
    folding.and_then(|folding| folding.obstacle(from, to, ignored)).unwrap_or(NONE)
}

#[no_mangle]
pub unsafe extern "C" fn engf_folding_hides(folding: *const Folding, analysis: *const Analysis, allow: u32, rule: u32) -> bool {
    let (folding, analysis) = unsafe { (folding.as_ref(), analysis.as_ref()) };
    folding.zip(analysis).is_some_and(|(folding, analysis)| folding.hides(analysis, allow, rule))
}
