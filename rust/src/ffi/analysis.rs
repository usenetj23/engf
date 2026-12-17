
use super::{slice, slice_mut};
use crate::analysis::{Analysis, Finding, Relations};

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_new(bytes: *const u8, length: usize) -> *mut Analysis {
    let bytes = unsafe { slice(bytes, length) };
    Analysis::read(bytes).map_or(std::ptr::null_mut(), |analysis| Box::into_raw(Box::new(analysis)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_free(analysis: *mut Analysis) {
    if !analysis.is_null() {
        drop(unsafe { Box::from_raw(analysis) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_includes(analysis: *const Analysis, broad: u32, narrow: u32) -> bool {
    unsafe { analysis.as_ref() }.is_some_and(|analysis| analysis.includes(broad, narrow))
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_covers(analysis: *const Analysis, broad: u32, narrow: u32) -> bool {
    unsafe { analysis.as_ref() }.is_some_and(|analysis| analysis.covers(broad, narrow))
}

fn give(found: Vec<Finding>, out: &mut [Finding]) -> usize {
    for (slot, finding) in out.iter_mut().zip(&found) {
        *slot = *finding;
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_suggestions(analysis: *const Analysis, out: *mut Finding, capacity: usize) -> usize {
    let (analysis, out) = unsafe { (analysis.as_ref(), slice_mut(out, capacity)) };
    analysis.map_or(0, |analysis| give(analysis.suggestions(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_unreachable(analysis: *const Analysis, out: *mut Finding, capacity: usize) -> usize {
    let (analysis, out) = unsafe { (analysis.as_ref(), slice_mut(out, capacity)) };
    analysis.map_or(0, |analysis| give(analysis.unreachable(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_analysis_explain(analysis: *const Analysis, place: u32, out: *mut Relations) -> bool {
    let (analysis, out) = unsafe { (analysis.as_ref(), out.as_mut()) };
    let place = if place == u32::MAX { None } else { usize::try_from(place).ok() };
    let (Some(relations), Some(out)) = (analysis.and_then(|analysis| analysis.explain(place)), out) else { return false };
    *out = relations;
    true
}
