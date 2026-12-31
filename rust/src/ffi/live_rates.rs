
use super::{give, slice, slice_mut};
use crate::live_rates::{LiveRates, Moved};

#[no_mangle]
pub extern "C" fn engf_live_rates_new() -> *mut LiveRates {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_rates_free(rates: *mut LiveRates) {
    if !rates.is_null() {
        drop(unsafe { Box::from_raw(rates) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_rates_tick(rates: *mut LiveRates, moved: *const Moved, count: usize, seconds: f64, keeps_history: bool) -> bool {
    let (rates, moved) = unsafe { (rates.as_mut(), slice(moved, count)) };
    rates.is_some_and(|rates| rates.tick(moved, seconds, keeps_history))
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_rates_now(rates: *const LiveRates, out: *mut Moved, capacity: usize) -> usize {
    unsafe { rates.as_ref() }.map_or(0, |rates| give(&rates.now(), unsafe { slice_mut(out, capacity) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_rates_history(rates: *const LiveRates, out: *mut Moved, capacity: usize) -> usize {
    let Some(rates) = (unsafe { rates.as_ref() }) else { return 0 };
    if out.is_null() { rates.history_len() } else { give(&rates.history(), unsafe { slice_mut(out, capacity) }) }
}
