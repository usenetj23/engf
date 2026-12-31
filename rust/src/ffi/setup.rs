
use super::{give, slice, slice_mut};
use crate::filter::contents::uuid;
use crate::json::Value;
use crate::setup::{Kind, Loaded, Setup};

#[derive(Default)]
pub struct Handle {
    setup: Setup,
    answer: String,
}

impl Handle {
    fn keep(&mut self, answer: &Value) -> usize {
        self.answer = answer.write_with_slashes();
        self.answer.len()
    }
}

#[no_mangle]
pub extern "C" fn engf_live_setup_new() -> *mut Handle {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_free(setup: *mut Handle) {
    if !setup.is_null() {
        drop(unsafe { Box::from_raw(setup) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_load(setup: *mut Handle, kind: u8, saved: *const u8, length: usize, now: f64) -> u8 {
    let (handle, saved) = unsafe { (setup.as_mut(), slice(saved, length)) };
    handle.zip(Kind::numbered(kind)).map_or(Loaded::Unreadable, |(handle, kind)| handle.setup.load(kind, saved, now)) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_run(setup: *mut Handle, block: *const u8, length: usize) -> usize {
    let (handle, block) = unsafe { (setup.as_mut(), slice(block, length)) };
    handle.map_or(0, |handle| {
        let answer = handle.setup.run(block);
        handle.keep(&answer)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_state(setup: *mut Handle) -> usize {
    unsafe { setup.as_mut() }.map_or(0, |handle| {
        let state = handle.setup.state();
        handle.keep(&state)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_unwritten(setup: *mut Handle) -> usize {
    unsafe { setup.as_mut() }.map_or(0, |handle| {
        let unwritten = handle.setup.unwritten();
        handle.keep(&unwritten)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_answer(setup: *mut Handle, out: *mut u8, capacity: usize) -> usize {
    let (handle, out) = unsafe { (setup.as_mut(), slice_mut(out, capacity)) };
    handle.map_or(0, |handle| {
        let length = give(handle.answer.as_bytes(), out);
        if length <= capacity {
            handle.answer = String::new();
        }
        length
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_set_built_in(setup: *mut Handle, ids: *const u8, count: usize) {
    let (handle, ids) = unsafe { (setup.as_mut(), slice(ids, count.saturating_mul(16))) };
    if let Some(handle) = handle {
        handle.setup.set_built_in(ids.as_chunks::<16>().0.iter().map(uuid).collect());
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_ended_rules(setup: *mut Handle, block: *const u8, length: usize) -> usize {
    let (handle, block) = unsafe { (setup.as_mut(), slice(block, length)) };
    handle.map_or(0, |handle| {
        let answer = handle.setup.ended_rules(block);
        handle.keep(&answer)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_ordered(setup: *mut Handle, block: *const u8, length: usize) -> usize {
    let (handle, block) = unsafe { (setup.as_mut(), slice(block, length)) };
    handle.map_or(0, |handle| {
        let answer = handle.setup.ordered(block);
        handle.keep(&answer)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_history(setup: *mut Handle, block: *const u8, length: usize) -> usize {
    let (handle, block) = unsafe { (setup.as_mut(), slice(block, length)) };
    handle.map_or(0, |handle| {
        let answer = handle.setup.history(block);
        handle.keep(&answer)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_count_matches(setup: *mut Handle, ids: *const u8, matches: *const i64, at: *const f64, count: usize) {
    let (handle, ids, numbers, at) = unsafe { (setup.as_mut(), slice(ids, count.saturating_mul(16)), slice(matches, count), slice(at, count)) };
    match handle {
        Some(handle) if count == 0 => handle.setup.forget_matches(),
        Some(handle) => handle.setup.count_matches(&crate::setup::matches(ids, numbers, at)),
        None => {}
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_written(setup: *mut Handle, kind: u8, revision: i64) {
    if let (Some(handle), Some(kind)) = (unsafe { setup.as_mut() }, Kind::numbered(kind)) {
        handle.setup.written(kind, revision);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_is_order_shown_as(setup: *mut Handle, mirror: *const u8, length: usize) -> bool {
    let (handle, mirror) = unsafe { (setup.as_ref(), slice(mirror, length)) };
    handle.is_some_and(|handle| handle.setup.is_order_shown_as(mirror))
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_is_shown_as(setup: *const Handle, kind: u8, mirror: *const u8, length: usize) -> bool {
    let (handle, mirror) = unsafe { (setup.as_ref(), slice(mirror, length)) };
    handle.zip(Kind::numbered(kind)).is_some_and(|(handle, kind)| handle.setup.is_shown_as(kind, mirror))
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_revision(setup: *const Handle) -> i64 {
    unsafe { setup.as_ref() }.map_or(0, |handle| handle.setup.revision())
}

#[no_mangle]
pub unsafe extern "C" fn engf_live_setup_count(setup: *const Handle, kind: u8) -> usize {
    unsafe { setup.as_ref() }.zip(Kind::numbered(kind)).map_or(0, |(handle, kind)| handle.setup.count(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_made_once_and_fetched_whole() {
        let block = br#"{"now":0,"do":[{"do":"add","kind":"schedules","rules":0,"profiles":0,"item":{"id":"AAAAAAAA-0000-4000-8000-000000000001","name":"Work","weekdays":[],"windows":[]}}]}"#;
        let setup = engf_live_setup_new();
        unsafe {
            assert_eq!(engf_live_setup_load(setup, 1, b"[]".as_ptr(), 2, 0.0), 0);
            assert_eq!(engf_live_setup_load(setup, 9, b"[]".as_ptr(), 2, 0.0), 1);
            let length = engf_live_setup_run(setup, block.as_ptr(), block.len());
            let mut out = vec![0; length];
            assert_eq!(engf_live_setup_answer(setup, out.as_mut_ptr(), 4), length);
            assert_eq!(engf_live_setup_answer(setup, out.as_mut_ptr(), length), length);
            assert_eq!(Value::read(&out).unwrap().text_at("result"), Some("done"));
            assert_eq!(engf_live_setup_answer(setup, out.as_mut_ptr(), length), 0);
            assert_eq!((engf_live_setup_count(setup, 0), engf_live_setup_revision(setup)), (1, 2));
            assert!(!engf_live_setup_is_shown_as(setup, 0, b"[]".as_ptr(), 2) && engf_live_setup_is_shown_as(setup, 1, b"[]".as_ptr(), 2));
            assert_eq!(engf_live_setup_load(setup, 0, b"[]".as_ptr(), 2, 0.0), 2);
            let waiting = engf_live_setup_unwritten(setup);
            engf_live_setup_written(setup, 9, 2);
            engf_live_setup_written(setup, 1, 2);
            assert_eq!(engf_live_setup_unwritten(setup), waiting);
            engf_live_setup_written(setup, 0, 2);
            assert!(engf_live_setup_unwritten(setup) < waiting && engf_live_setup_state(setup) > 2);
            assert_eq!(engf_live_setup_load(setup, 0, b"[]".as_ptr(), 2, 0.0), 0);
            engf_live_setup_free(setup);
        }
    }

    #[test]
    fn no_handle_is_no_setup() {
        let none = std::ptr::null_mut();
        unsafe {
            engf_live_setup_free(none);
            engf_live_setup_written(none, 0, 0);
            assert!(engf_live_setup_load(none, 0, std::ptr::null(), 0, 0.0) == 1 && !engf_live_setup_is_shown_as(none, 0, std::ptr::null(), 0));
            assert_eq!(engf_live_setup_run(none, std::ptr::null(), 0) + engf_live_setup_state(none) + engf_live_setup_unwritten(none), 0);
            assert_eq!(engf_live_setup_answer(none, std::ptr::null_mut(), 0) + engf_live_setup_count(none, 0), 0);
            assert_eq!(engf_live_setup_revision(none), 0);
        }
    }
}
