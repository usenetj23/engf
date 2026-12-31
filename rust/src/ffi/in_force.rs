
use crate::in_force::{start, InForce, Saved, Source, Start, Way, VPN_DELAY};

#[no_mangle]
pub unsafe extern "C" fn engf_in_force_begin(state: *const InForce, source: u8, has_exit: bool, exit_read_at: f64) -> Way {
    match (unsafe { state.as_ref() }, Source::from_code(source)) {
        (Some(state), Some(source)) => state.begin(source, has_exit.then_some(exit_read_at)),
        _ => Way { is_strict: true, trusts_vpn: false, trusts_exit: false, validates: true, saves: false },
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_in_force_built(state: *mut InForce, source: u8) -> bool {
    unsafe { state.as_mut() }.zip(Source::from_code(source)).is_some_and(|(state, source)| state.built(source))
}

#[no_mangle]
pub unsafe extern "C" fn engf_in_force_refused(state: *const InForce, is_unread: bool) -> u8 {
    let (told, needs_strict) = unsafe { state.as_ref() }.copied().unwrap_or_default().refused(is_unread);
    told as u8 | if needs_strict { 4 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn engf_in_force_note(state: *mut InForce, event: u8, now: f64) -> bool {
    let Some(state) = (unsafe { state.as_mut() }) else { return false };
    match event {
        0 => state.strict(),
        1 => state.network_changed(now),
        2 | 3 => return state.observe_vpn(event == 3, now),
        4 => return state.settle_vpn(now),
        5 => state.count_anew(),
        _ => {}
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn engf_in_force_retry(state: *mut InForce, last: u8) -> u32 {
    unsafe { state.as_mut() }.zip(Start::from_code(last)).and_then(|(state, last)| state.retry(last)).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn engf_saved_start(main: u8, has_copy: bool, copy: u8, was_saved: bool) -> u8 {
    start(Saved::from_code(main), has_copy.then(|| Saved::from_code(copy)), was_saved) as u8
}

#[no_mangle]
pub extern "C" fn engf_in_force_vpn_delay() -> f64 {
    VPN_DELAY
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::{null, null_mut};

    #[test]
    fn what_cannot_be_told_keeps_the_strict_one() {
        let mut state = InForce::default();
        unsafe {
            for way in [engf_in_force_begin(null(), 2, true, 1.0), engf_in_force_begin(&state, 9, true, 1.0)] {
                assert_eq!(way, Way { is_strict: true, trusts_vpn: false, trusts_exit: false, validates: true, saves: false });
            }
            assert!(!engf_in_force_built(null_mut(), 2) && !engf_in_force_built(&mut state, 9) && !engf_in_force_note(null_mut(), 3, 0.0));
            assert_eq!((engf_in_force_refused(null(), true), engf_in_force_retry(null_mut(), 3), engf_in_force_retry(&mut state, 6)), (6, 0, 0));
            assert!(!engf_in_force_note(&mut state, 9, 0.0));
        }
        assert_eq!(state, InForce::default());
    }

    #[test]
    fn every_event_reaches_the_state() {
        let mut state = InForce::default();
        unsafe {
            assert!(!engf_in_force_note(&mut state, 0, 0.0) && state.is_strict);
            assert!(!engf_in_force_note(&mut state, 1, 7.0) && state.has_network_changed && state.network_changed_at == 7.0);
            assert!(!engf_in_force_note(&mut state, 3, 7.0) && engf_in_force_note(&mut state, 4, 12.0) && engf_in_force_note(&mut state, 2, 12.0));
            assert_eq!((engf_in_force_refused(&state, false), engf_in_force_retry(&mut state, 3)), (2, 1));
            assert!(state.key_answers == 1 && !engf_in_force_note(&mut state, 5, 0.0) && state.key_answers == 0);
            assert!(engf_in_force_built(&mut state, 2) && !engf_in_force_begin(&state, 0, true, 8.0).is_strict);
            assert!(engf_in_force_begin(&state, 0, true, 8.0).trusts_exit && !engf_in_force_begin(&state, 0, false, 8.0).trusts_exit);
        }
        assert_eq!(engf_in_force_vpn_delay(), 5.0);
        assert_eq!((engf_saved_start(4, false, 1, true), engf_saved_start(4, true, 1, true)), (6, 2));
    }
}
