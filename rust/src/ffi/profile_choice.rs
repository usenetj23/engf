
use super::slice;
use crate::profile_choice::answer;
use crate::reaching::{health, is_due, wait, Health, Lookup};

#[no_mangle]
pub unsafe extern "C" fn engf_profile_choice(question: *const u8, length: usize) -> u32 {
    let question = unsafe { slice(question, length) };
    answer(question).and_then(|place| u32::try_from(place).ok()).unwrap_or(u32::MAX)
}

#[no_mangle]
pub extern "C" fn engf_exit_is_due(last: f64, has_failed: bool, is_same_network: bool, now: f64) -> bool {
    is_due((!last.is_nan()).then_some(last), has_failed, is_same_network, now)
}

#[no_mangle]
pub extern "C" fn engf_exit_wait(has_failed: bool) -> f64 {
    wait(has_failed)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_health(lookups: *const u8, count: usize) -> i64 {
    let lookups = unsafe { slice(lookups, count) };
    let found = health(lookups.iter().map(|lookup| match lookup {
        0 => Lookup::Failed,
        1 => Lookup::ByPrimary,
        _ => Lookup::ByBackup,
    }));
    match found {
        Health::Good => -1,
        Health::None => -2,
        Health::Backup(place) => i64::try_from(place).unwrap_or(-1),
    }
}
