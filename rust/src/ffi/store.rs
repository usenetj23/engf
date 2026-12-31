
use super::sqlite::Database;
use super::{give, slice, slice_mut};
use crate::json::Value;
use crate::names::Names;
use crate::saved::one_by_one::Goes;
use crate::store::{Part, Setup};
use crate::wire::Writer;
use std::ffi::c_int;

#[no_mangle]
pub unsafe extern "C" fn engf_setup_read(path: *const u8, length: usize, now: f64, code: *mut c_int) -> *mut Setup {
    let (path, code) = unsafe { (slice(path, length), code.as_mut()) };
    match Database::open(path).and_then(|database| Setup::read(&database, now)) {
        Ok(setup) => Box::into_raw(Box::new(setup)),
        Err(failure) => {
            if let Some(code) = code {
                *code = failure.0;
            }
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_free(setup: *mut Setup) {
    if !setup.is_null() {
        drop(unsafe { Box::from_raw(setup) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_items(setup: *const Setup, part: u8, out: *mut u8, capacity: usize) -> usize {
    let (setup, out) = unsafe { (setup.as_ref(), slice_mut(out, capacity)) };
    let (Some(setup), Some(part)) = (setup, Part::numbered(part)) else { return 0 };
    if part == Part::Settings {
        return give(setup.settings().values.write_with_slashes().as_bytes(), out);
    }
    let items: Vec<String> = setup.items(part).iter().map(Value::write_with_slashes).collect();
    give(format!("[{}]", items.join(",")).as_bytes(), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_refused(setup: *const Setup, part: u8) -> usize {
    let setup = unsafe { setup.as_ref() };
    setup.zip(Part::numbered(part)).map_or(0, |(setup, part)| setup.refused(part))
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_source(setup: *const Setup, part: u8) -> u8 {
    let setup = unsafe { setup.as_ref() };
    setup.zip(Part::numbered(part)).map_or(0, |(setup, part)| setup.source(part) as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_damaged(setup: *const Setup, out: *mut u8, capacity: usize) -> usize {
    let (setup, out) = unsafe { (setup.as_ref(), slice_mut(out, capacity)) };
    setup.map_or(0, |setup| give(setup.settings().damaged.join("\n").as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_feed_keys(setup: *const Setup, out: *mut u8, capacity: usize) -> usize {
    let (setup, out) = unsafe { (setup.as_ref(), slice_mut(out, capacity)) };
    let Some(setup) = setup else { return 0 };
    let mut written = Writer::default();
    written.count(setup.feed_keys.len());
    for (list, key) in &setup.feed_keys {
        written.bytes(list.as_bytes());
        written.bytes(key.as_bytes());
    }
    give(&written.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_holds(setup: *const Setup, endpoint: bool) -> bool {
    unsafe { setup.as_ref() }.is_some_and(|setup| setup.holds(if endpoint { Goes::Endpoint } else { Goes::Filter }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_has_entries(setup: *const Setup, list: usize, entries: *const Names) -> bool {
    let (setup, entries) = unsafe { (setup.as_ref(), entries.as_ref()) };
    let ours = setup.and_then(|setup| setup.entries(list));
    ours.is_some_and(|ours| entries.map_or(ours.is_empty(), |entries| ours == entries))
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_differences(
    setup: *const Setup, part: u8, other: *const u8, length: usize, out: *mut u32, capacity: usize, places: *mut usize,
) -> i64 {
    let (setup, other, out, places) = unsafe { (setup.as_ref(), slice(other, length), slice_mut(out, capacity), places.as_mut()) };
    let found = setup.zip(Part::numbered(part)).zip(Value::read_saved(other)).and_then(|((setup, part), other)| setup.differences(part, &other));
    let Some(found) = found else { return -1 };
    let count = give(&numbers(&found.places), out);
    if let Some(places) = places {
        *places = count.min(capacity);
    }
    i64::try_from(found.count).unwrap_or(i64::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_setup_refused_places(setup: *const Setup, part: u8, out: *mut u32, capacity: usize) -> usize {
    let (setup, out) = unsafe { (setup.as_ref(), slice_mut(out, capacity)) };
    setup.zip(Part::numbered(part)).map_or(0, |(setup, part)| give(&numbers(setup.refused_places(part)), out))
}

fn numbers(places: &[usize]) -> Vec<u32> {
    places.iter().map(|place| u32::try_from(*place).unwrap_or(u32::MAX)).collect()
}
