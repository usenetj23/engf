
use super::guard::give;
use super::{slice, slice_mut};
use crate::control::desk::{Answer, Desk, Now, Obstacle};
use crate::control::lookup::{Queue, Turn, MAXIMUM_STUCK, RUNNING_SECONDS, WAITING_SECONDS};
use crate::control::run;
use crate::wire::Reader;

#[no_mangle]
pub unsafe extern "C" fn engf_control(question: u8, block: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (block, out) = unsafe { (slice(block, length), slice_mut(out, capacity)) };
    run(question, block).map_or(0, |answer| give(&answer, out))
}

fn programs(block: &[u8]) -> Vec<&str> {
    Reader::new(block).list(|r| std::str::from_utf8(r.bytes()?).ok()).unwrap_or_default()
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DeskNow {
    time: f64,
    is_screen_there: bool,
    is_connected: bool,
}

impl From<DeskNow> for Now {
    fn from(now: DeskNow) -> Self {
        Self { time: now.time, is_screen_there: now.is_screen_there, is_connected: now.is_connected }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DeskOpening {
    ticket: u64,
    seconds: u32,
    obstacle: u8,
}

fn hindered(obstacle: Obstacle) -> DeskOpening {
    let (obstacle, seconds) = match obstacle {
        Obstacle::Busy => (7, 0),
        Obstacle::Wait(seconds) => (8, seconds),
        Obstacle::NoScreen => (Answer::ScreenLocked as u8, 0),
    };
    DeskOpening { ticket: 0, seconds, obstacle }
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_new(own: *const u8, length: usize) -> *mut Desk {
    let own = (!own.is_null()).then(|| String::from_utf8_lossy(unsafe { slice(own, length) }).into_owned());
    Box::into_raw(Box::new(Desk::new(own)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_free(desk: *mut Desk) {
    if !desk.is_null() {
        drop(unsafe { Box::from_raw(desk) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_open(desk: *mut Desk, looks_only: bool, now: DeskNow, block: *const u8, length: usize) -> DeskOpening {
    let (Some(desk), block) = (unsafe { (desk.as_mut(), slice(block, length)) }) else { return hindered(Obstacle::Busy) };
    let programs = programs(block);
    if looks_only {
        return desk.obstacle(now.into(), &programs).map_or_else(DeskOpening::default, hindered);
    }
    desk.open(now.into(), &programs).map_or_else(hindered, |ticket| DeskOpening { ticket, ..Default::default() })
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_ending(desk: *const Desk, ticket: u64, now: DeskNow) -> u8 {
    unsafe { desk.as_ref() }.map_or(Answer::Refused as u8, |desk| desk.ending(ticket, now.into()).map_or(0, |answer| answer as u8))
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_answer(desk: *mut Desk, ticket: u64, answer: u8, may_act: bool, now: DeskNow) -> u8 {
    unsafe { desk.as_mut() }.map_or(Answer::Refused, |desk| desk.answer(ticket, Answer::of(answer), may_act, now.into())) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_takes(desk: *mut Desk, ticket: u64, is_same: bool) -> bool {
    unsafe { desk.as_mut() }.is_some_and(|desk| desk.takes(ticket, is_same))
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_close(desk: *mut Desk, ticket: u64) {
    if let Some(desk) = unsafe { desk.as_mut() } {
        desk.close(ticket);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_desk_lookup(desk: *mut Desk, is_stalled: bool, now: f64, block: *const u8, length: usize) -> u32 {
    let (Some(desk), block) = (unsafe { (desk.as_mut(), slice(block, length)) }) else { return 0 };
    let programs = programs(block);
    if is_stalled {
        desk.stalled(now, &programs);
    }
    desk.seconds_to_lookup(now, &programs)
}

#[no_mangle]
pub extern "C" fn engf_lookups_new() -> *mut Queue {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_lookups_free(queue: *mut Queue) {
    if !queue.is_null() {
        drop(unsafe { Box::from_raw(queue) });
    }
}

#[no_mangle]
pub extern "C" fn engf_lookups_seconds(is_waiting: bool) -> f64 {
    if is_waiting { WAITING_SECONDS } else { RUNNING_SECONDS }
}

#[no_mangle]
pub unsafe extern "C" fn engf_lookups_add(queue: *mut Queue) -> u64 {
    unsafe { queue.as_mut() }.and_then(Queue::add).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_lookups_note(queue: *mut Queue, event: u8, lookup: u64) -> bool {
    unsafe { queue.as_mut() }.is_some_and(|queue| match event {
        0 => queue.finished(lookup),
        1 => queue.ran_out(lookup),
        2 => queue.gives_up(lookup),
        _ => false,
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_lookups_turn(queue: *mut Queue, is_refused: *mut bool) -> u64 {
    let (queue, out) = unsafe { (queue.as_mut(), is_refused.as_mut()) };
    let (lookup, refused) = match queue.map_or(Turn::Nothing, Queue::turn) {
        Turn::Nothing => (0, false),
        Turn::Start(lookup) => (lookup, false),
        Turn::Refuse(lookup) => (lookup, true),
    };
    if let Some(out) = out {
        *out = refused;
    }
    lookup
}

#[no_mangle]
pub unsafe extern "C" fn engf_lookups_stuck(queue: *const Queue, is_most: bool) -> usize {
    if is_most {
        return MAXIMUM_STUCK;
    }
    unsafe { queue.as_ref() }.map_or(0, Queue::stuck)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;
    use std::ptr::{null, null_mut};

    const NOW: DeskNow = DeskNow { time: 1.0, is_screen_there: true, is_connected: true };

    fn block(programs: &[&str]) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(programs.len());
        programs.iter().for_each(|program| w.bytes(program.as_bytes()));
        w.bytes
    }

    fn with_question(body: impl FnOnce(*mut Desk, u64)) {
        let programs = block(&["/tmp/rude"]);
        unsafe {
            let desk = engf_desk_new(null(), 0);
            let opening = engf_desk_open(desk, false, NOW, programs.as_ptr(), programs.len());
            assert!(opening.ticket != 0 && opening.obstacle == 0 && opening.seconds == 0);
            body(desk, opening.ticket);
            engf_desk_free(desk);
        }
    }

    fn yes(may_act: bool, now: DeskNow, is_same: bool) -> (u8, bool) {
        let mut result = (0, false);
        with_question(|desk, ticket| unsafe {
            result = (engf_desk_answer(desk, ticket, 1, may_act, now), engf_desk_takes(desk, ticket, is_same));
            assert!(!engf_desk_takes(desk, ticket, true), "once at most");
        });
        result
    }

    #[test]
    fn a_yes_needs_a_hand_a_screen_a_caller_time_and_the_same_setup() {
        assert_eq!(yes(true, NOW, true), (1, true));
        assert_eq!(yes(false, NOW, true), (3, false));
        assert_eq!(yes(true, DeskNow { time: 61.0, ..NOW }, true), (4, false));
        assert_eq!(yes(true, DeskNow { is_screen_there: false, ..NOW }, true), (5, false));
        assert_eq!(yes(true, DeskNow { is_connected: false, ..NOW }, true), (6, false));
        assert_eq!(yes(true, NOW, false), (1, false));
    }

    #[test]
    fn a_question_ends_and_hinders_as_the_desk_says() {
        with_question(|desk, ticket| unsafe {
            let ending = |now| engf_desk_ending(desk, ticket, now);
            assert_eq!((ending(NOW), ending(DeskNow { time: 61.0, ..NOW })), (0, 4));
            assert_eq!((ending(DeskNow { is_screen_there: false, ..NOW }), ending(DeskNow { is_connected: false, ..NOW })), (5, 6));
            let other = block(&["/tmp/other"]);
            let open = |looks_only, now| {
                let opening = engf_desk_open(desk, looks_only, now, other.as_ptr(), other.len());
                (opening.ticket, opening.obstacle, opening.seconds)
            };
            for looks_only in [true, false] {
                assert_eq!(open(looks_only, NOW), (0, 7, 0), "one is open");
            }
            engf_desk_answer(desk, ticket, 2, true, NOW);
            engf_desk_close(desk, ticket);
            for looks_only in [true, false] {
                assert_eq!(open(looks_only, NOW), (0, 8, 60));
                assert_eq!(open(looks_only, DeskNow { time: 500.0, is_screen_there: false, ..NOW }), (0, 5, 0));
            }
            assert_eq!(open(true, DeskNow { time: 500.0, ..NOW }), (0, 0, 0), "a look opens nothing");
            assert!(open(false, DeskNow { time: 500.0, ..NOW }).0 > ticket);
        });
    }

    #[test]
    fn a_stalled_lookup_counts_against_its_programs() {
        let (rude, other) = (block(&["/tmp/rude"]), block(&["/tmp/other"]));
        with_question(|desk, _| unsafe {
            assert_eq!(engf_desk_lookup(desk, false, 1.0, rude.as_ptr(), rude.len()), 0);
            assert_eq!(engf_desk_lookup(desk, true, 1.0, rude.as_ptr(), rude.len()), 60);
            assert_eq!(engf_desk_lookup(desk, false, 1.0, other.as_ptr(), other.len()), 0);
        });
    }

    #[test]
    fn without_a_desk_nothing_is_allowed() {
        unsafe {
            for looks_only in [true, false] {
                let opening = engf_desk_open(null_mut(), looks_only, NOW, null(), 0);
                assert_eq!((opening.ticket, opening.obstacle), (0, 7));
            }
            assert_eq!((engf_desk_ending(null(), 1, NOW), engf_desk_answer(null_mut(), 1, 1, true, NOW)), (2, 2));
            assert!(!engf_desk_takes(null_mut(), 1, true));
            engf_desk_close(null_mut(), 1);
            assert_eq!(engf_desk_lookup(null_mut(), true, 1.0, null(), 0), 0);
            engf_desk_free(null_mut());
        }
    }

    #[test]
    fn lookups_have_their_time() {
        assert_eq!((engf_lookups_seconds(false), engf_lookups_seconds(true)), (10.0, 20.0));
    }
}
