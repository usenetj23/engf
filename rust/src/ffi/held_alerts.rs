
use super::slice_mut;
use crate::held_alerts::HeldAlerts;

fn id(high: u64, low: u64) -> u128 {
    u128::from(high) << 64 | u128::from(low)
}

#[no_mangle]
pub extern "C" fn engf_held_alerts_new(capacity: usize) -> *mut HeldAlerts {
    Box::into_raw(Box::new(HeldAlerts::new(capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_free(table: *mut HeldAlerts) {
    if !table.is_null() {
        drop(unsafe { Box::from_raw(table) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_count(table: *const HeldAlerts) -> usize {
    unsafe { table.as_ref() }.map_or(0, HeldAlerts::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_hold(
    table: *mut HeldAlerts, high: u64, low: u64, now: f64, wait: f64, requires_allow: bool, has_suspect: bool,
    suspect_high: u64, suspect_low: u64,
) -> bool {
    let Some(table) = (unsafe { table.as_mut() }) else { return false };
    table.hold(id(high, low), now, wait, requires_allow, has_suspect.then(|| id(suspect_high, suspect_low)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_answer(table: *const HeldAlerts, high: u64, low: u64, allow: bool, origin: u8) -> u8 {
    unsafe { table.as_ref() }.map_or(0, |table| table.answer(id(high, low), allow, origin) as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_suspect(table: *const HeldAlerts, high: u64, low: u64, out: *mut u64) -> bool {
    let Some(suspect) = (unsafe { table.as_ref() }).and_then(|table| table.suspect(id(high, low))) else { return false };
    let out = unsafe { slice_mut(out, 2) };
    let [high, low] = out else { return false };
    *high = (suspect >> 64) as u64;
    *low = suspect as u64;
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_release(table: *mut HeldAlerts, high: u64, low: u64) -> bool {
    unsafe { table.as_mut() }.is_some_and(|table| table.release(id(high, low)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_app(table: *mut HeldAlerts, connected: bool, now: f64) {
    if let Some(table) = unsafe { table.as_mut() } {
        if connected { table.app_returned() } else { table.app_left(now) }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_due(
    table: *mut HeldAlerts, now: f64, allow_unanswered: bool, ids: *mut u64, kinds: *mut u8, capacity: usize,
) -> usize {
    let Some(table) = (unsafe { table.as_mut() }) else { return 0 };
    let ids = unsafe { slice_mut(ids, capacity.saturating_mul(2)) };
    let kinds = unsafe { slice_mut(kinds, capacity) };
    let room = (ids.len() / 2).min(kinds.len());
    table
        .due(now, allow_unanswered, room)
        .iter()
        .zip(ids.as_chunks_mut::<2>().0.iter_mut().zip(kinds.iter_mut()))
        .map(|((id, expiry), ([high, low], kind))| {
            *high = (id >> 64) as u64;
            *low = *id as u64;
            *kind = *expiry as u8;
        })
        .count()
}
