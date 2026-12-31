
use crate::new_apps::{has_room, is_new, is_reported, stage, Watch};

fn known(time: f64) -> Option<f64> {
    (!time.is_nan()).then_some(time)
}

#[no_mangle]
pub extern "C" fn engf_new_app_is_new(began: f64, installed: f64, now: f64) -> bool {
    is_new(known(began), known(installed), now)
}

#[no_mangle]
pub extern "C" fn engf_new_app_has_room(watched: usize) -> bool {
    has_room(watched)
}

#[no_mangle]
pub extern "C" fn engf_new_app_stage(is_ready: bool, ends: f64, waits_since: f64, has_rule: bool, now: f64) -> u8 {
    stage(Watch { is_ready, ends, waits_since: known(waits_since), has_rule }, now) as u8
}

#[no_mangle]
pub extern "C" fn engf_new_app_is_reported(is_held: bool, is_used: bool, is_here: bool) -> bool {
    is_reported(is_held, is_used, is_here)
}
