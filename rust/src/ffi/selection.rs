
use super::{give, slice, slice_mut};
use crate::flows::FlowStore;
use crate::selection::{Period, Property, Selection, Sum};
use crate::totals::Totals;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PeriodStart {
    pub start: i64,
    pub end: i64,
    pub reference: f64,
    pub resolution: u32,
    pub counted: bool,
    pub closed: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_selection_new(
    totals: *const Totals, keys: *const u64, count: usize, traffic: *const FlowStore, from: PeriodStart,
) -> *mut Selection {
    let Some(totals) = totals.as_ref() else { return std::ptr::null_mut() };
    let PeriodStart { start, end, reference, resolution, counted, closed } = from;
    let period = traffic.as_ref().map(|flows| Period { flows, resolution, start, end: closed.then_some(end), reference, counted });
    Box::into_raw(Box::new(Selection::new(totals, slice(keys, count), period.as_ref())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_selection_free(selection: *mut Selection) {
    if !selection.is_null() {
        drop(Box::from_raw(selection));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_selection_by(
    selection: *const Selection, by: u32, and: u32, skips_loopback: bool, out: *mut Sum, capacity: usize,
) -> usize {
    let (Some(selection), Some(by), Some(and)) = (selection.as_ref(), Property::new(by), Property::new(and)) else { return 0 };
    give(&selection.by(by, and, skips_loopback), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_selection_refused(selection: *const Selection, out: *mut u64, count: usize) {
    if let Some(selection) = selection.as_ref() {
        let out = slice_mut(out, count);
        out.copy_from_slice(&selection.refused(out.len()));
    }
}
