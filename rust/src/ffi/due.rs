
use crate::due::{is_ahead, is_due, is_recent, work, UNSEEN};

#[no_mangle]
pub extern "C" fn engf_is_due(last: f64, wait: f64, now: f64) -> bool {
    is_due((!last.is_nan()).then_some(last), wait, now)
}

#[no_mangle]
pub extern "C" fn engf_is_ahead(at: f64, now: f64) -> bool {
    is_ahead(at, now)
}

#[no_mangle]
pub extern "C" fn engf_is_recent(at: f64, span: f64, now: f64) -> bool {
    is_recent(at, span, now)
}

#[no_mangle]
pub extern "C" fn engf_second_work(second: u64, shows_window: bool, item: u64) -> u8 {
    work(second, shows_window, item)
}

#[no_mangle]
pub extern "C" fn engf_unseen_seconds() -> u64 {
    UNSEEN
}
