
use super::{give, guard, slice, slice_mut};
use crate::model_traffic::{servers, totals, Owned, Server, Total};
use crate::models::{answer, Offer, Reach};
use crate::{model_limit, model_links};
use crate::selection::Selection;

#[no_mangle]
pub unsafe extern "C" fn engf_models_find(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    answer(bytes).map_or(0, |found| guard::give(&found, out))
}

unsafe fn found(selection: *const Selection, bytes: *const u8, length: usize) -> Vec<Server> {
    let (selection, bytes) = unsafe { (selection.as_ref(), slice(bytes, length)) };
    match (selection, Owned::list(bytes)) {
        (Some(selection), Some(owned)) => servers(selection, &owned),
        _ => Vec::new(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_models_servers(selection: *const Selection, bytes: *const u8, length: usize, out: *mut Server, capacity: usize) -> usize {
    unsafe { give(&found(selection, bytes, length), slice_mut(out, capacity)) }
}

#[no_mangle]
pub unsafe extern "C" fn engf_models_totals(selection: *const Selection, bytes: *const u8, length: usize, out: *mut Total, capacity: usize) -> usize {
    unsafe { give(&totals(&found(selection, bytes, length)), slice_mut(out, capacity)) }
}

#[no_mangle]
pub unsafe extern "C" fn engf_models_links(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    model_links::answer(bytes).map_or(0, |found| guard::give(&found, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_model_limit(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    model_limit::answer(bytes).map_or(0, |found| guard::give(&found, out))
}

#[no_mangle]
pub extern "C" fn engf_model_naming(offer: u8, is_file: bool, reach: u8) -> u8 {
    let reach = match reach {
        0 => Reach::Started,
        1 => Reach::Unsure,
        _ => Reach::Itself,
    };
    Offer::read(offer).and_then(|offer| model_limit::naming(offer, is_file, reach))
        .map_or(0, |n| 1 | u8::from(n.by_path) << 1 | u8::from(n.for_script) << 2 | u8::from(n.covers_helpers) << 3)
}
