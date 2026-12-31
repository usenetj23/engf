
use super::slice;
use crate::pacing::Limiter;
use crate::relay::{Event, Kind, Now, Op, Part, Relay, Setup, Target};
use crate::relay_path::Verdict;
use std::sync::Arc;

#[repr(C)]
pub struct EngfRelaySetup {
    is_tcp: bool,
    falls_back: bool,
    target: u8,
    down: i64,
    up: i64,
    app: *const u8,
    app_length: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfRelayEvent {
    link: u64,
    bytes: i64,
    to: u32,
    kind: u8,
    detail: u8,
    flag: bool,
    other: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_new(setup: *const EngfRelaySetup, limiter: *const Limiter) -> *mut Relay {
    let Some(setup) = (unsafe { setup.as_ref() }) else { return std::ptr::null_mut() };
    let limiter = if limiter.is_null() {
        Arc::default()
    } else {
        unsafe {
            Arc::increment_strong_count(limiter);
            Arc::from_raw(limiter)
        }
    };
    let target = match setup.target {
        0 => Target::Direct,
        1 => Target::Interface,
        2 => Target::Proxy,
        _ => Target::OtherServer,
    };
    let rate = |rate: i64| (rate > 0).then_some(rate);
    let app = unsafe { slice(setup.app, setup.app_length) }.into();
    Box::into_raw(Box::new(Relay::new(Setup { is_tcp: setup.is_tcp, target, falls_back: setup.falls_back, down: rate(setup.down), up: rate(setup.up), app, limiter })))
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_free(relay: *mut Relay) {
    if !relay.is_null() {
        drop(unsafe { Box::from_raw(relay) });
    }
}

fn part(number: u8) -> Option<Part> {
    use Part::{Arrival, Batch, Down, Grace, Held, Ready, Start, Up};
    [Start, Up, Down, Batch, Arrival, Held, Grace, Ready].into_iter().find(|part| *part as u8 == number)
}

fn read(event: EngfRelayEvent) -> Option<Event> {
    let EngfRelayEvent { link, bytes, to, kind, detail, flag, other } = event;
    Some(match kind {
        0 => Event::Turn { part: part(detail)?, link, to },
        1 => Event::Woke { part: part(detail)?, link, to },
        2 => {
            let verdict = [Verdict::Admitted, Verdict::Refused, Verdict::Gone, Verdict::Moved, Verdict::Stale].into_iter().find(|v| *v as u8 == detail);
            Event::Judged(verdict.unwrap_or(Verdict::Refused))
        }
        3 => Event::Looked(flag),
        4 => Event::Fallback(flag),
        5 => Event::Preparing { link, to },
        6 => Event::Waiting { link, to, is_refusal: flag },
        7 => Event::Ready { link, to },
        8 => Event::Failed { link, to },
        9 => Event::PathMoved { link, to },
        10 => Event::Changed { is_kept: flag },
        11 => Event::Opened { is_ok: flag },
        12 => Event::AppRead { bytes },
        13 => Event::Sent { is_ok: flag },
        14 => Event::ServerRead { bytes, is_last: flag, is_failed: other },
        15 => Event::Written { is_ok: flag },
        16 => Event::DatagramSent,
        17 => Event::Arrived { link, to, bytes },
        18 => Event::Delivered { link, to, is_ok: flag },
        19 => Event::HeldDelivered { is_ok: flag },
        _ => return None,
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_tell(relay: *mut Relay, event: EngfRelayEvent, now: Now) {
    if let Some(relay) = unsafe { relay.as_mut() } {
        relay.tell(read(event).unwrap_or(Event::Ended), now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_read_out(relay: *mut Relay, to: *const u32, bytes: *const i64, count: usize, now: Now) {
    let (Some(relay), to, bytes) = (unsafe { relay.as_mut() }, unsafe { slice(to, count) }, unsafe { slice(bytes, count) }) else { return };
    relay.read_out(to.iter().copied().zip(bytes.iter().copied()), now);
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_next(relay: *mut Relay, now: Now) -> Op {
    unsafe { relay.as_mut() }.map_or(Op::new(Kind::Nothing), |relay| relay.next(now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_knows(relay: *const Relay, to: u32) -> bool {
    unsafe { relay.as_ref() }.is_some_and(|relay| relay.knows(to))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_nobody_knows_ends_the_flow_and_a_limiter_outlives_its_handle() {
        let now = Now { time: 0.0, change: 0 };
        let event = |kind, detail| EngfRelayEvent { link: 0, bytes: 0, to: 0, kind, detail, flag: false, other: false };
        let setup = EngfRelaySetup { is_tcp: true, falls_back: false, target: 0, down: 0, up: 1_000, app: b"a".as_ptr(), app_length: 1 };
        for (kind, detail) in [(200, 0), (0, 99), (20, 0)] {
            let limiter = crate::ffi::pacing::engf_limiter_new();
            unsafe {
                let relay = engf_relay_new(&setup, limiter);
                let own = Arc::from_raw(limiter.cast_const());
                assert_eq!(Arc::strong_count(&own), 2, "the relay has a share of its own");
                drop(own);
                assert_eq!(engf_relay_next(relay, now).kind, Kind::TakeTurn);
                engf_relay_tell(relay, event(kind, detail), now);
                assert_eq!(engf_relay_next(relay, now).kind, Kind::Finish);
                engf_relay_free(relay);
            }
        }
        unsafe {
            assert!(engf_relay_new(std::ptr::null(), std::ptr::null()).is_null());
            engf_relay_tell(std::ptr::null_mut(), event(0, 0), now);
            assert_eq!(engf_relay_next(std::ptr::null_mut(), now).kind, Kind::Nothing);
            assert!(!engf_relay_knows(std::ptr::null(), 0));
            engf_relay_free(std::ptr::null_mut());
        }
    }
}
