
use super::{slice, slice_mut};
use crate::access::{applies_in, is_apple_daemon, matches_in, Policy, Process, Verdict};
use crate::autostart;
use crate::encryption;
use crate::telling;
use crate::canaries::Canaries;
use crate::guarded::{self, Change, Place};
use crate::recent::Recent;
use crate::secrets::{self, profile_folders};
use crate::wire::{Reader, Text, Writer};

pub(super) fn give(bytes: &[u8], out: &mut [u8]) -> usize {
    if let Some(room) = out.get_mut(..bytes.len()) {
        room.copy_from_slice(bytes);
    }
    bytes.len()
}

pub(super) fn list<'a>(texts: impl ExactSizeIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut w = Writer::default();
    w.count(texts.len());
    texts.for_each(|text| w.bytes(text));
    w.bytes
}

pub(super) fn handle<T>(value: Option<T>) -> *mut T {
    value.map_or(std::ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_new(bytes: *const u8, length: usize) -> *mut Policy {
    handle(Policy::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_free(policy: *mut Policy) {
    if !policy.is_null() {
        drop(unsafe { Box::from_raw(policy) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_capture(policy: *const Policy, process: *const u8, length: usize, out: *mut Verdict) -> bool {
    let (policy, process, out) = unsafe { (policy.as_ref(), Process::read(slice(process, length)), out.as_mut()) };
    let (Some(policy), Some(process), Some(out)) = (policy, process, out) else { return false };
    *out = policy.capture(&process);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_may_change(policy: *const Policy, is_app: bool, process: *const u8, length: usize) -> bool {
    let (Some(policy), Some(process)) = (unsafe { policy.as_ref() }, Process::read(unsafe { slice(process, length) })) else { return false };
    policy.may_change(if is_app { Place::App } else { Place::Data }, &process)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_may_read(policy: *const Policy, places: *const secrets::Places, store: u32, process: *const u8, length: usize) -> bool {
    let (policy, places, process) = unsafe { (policy.as_ref(), places.as_ref(), Process::read(slice(process, length))) };
    let store = places.zip(usize::try_from(store).ok()).and_then(|(places, store)| places.stores.get(store));
    let (Some(policy), Some(store), Some(process)) = (policy, store, process) else { return false };
    policy.may_read(store, &process)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_is_own(policy: *const Policy, process: *const u8, length: usize) -> bool {
    let (Some(policy), Some(process)) = (unsafe { policy.as_ref() }, Process::read(unsafe { slice(process, length) })) else { return false };
    policy.is_own_program(&process)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_weakens(new: *const Policy, old: *const Policy) -> bool {
    let (Some(new), Some(old)) = (unsafe { new.as_ref() }, unsafe { old.as_ref() }) else { return true };
    new.weakens(old)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_rule_applies(bytes: *const u8, length: usize) -> bool {
    applies_in(unsafe { slice(bytes, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_rule_matches(bytes: *const u8, length: usize) -> bool {
    matches_in(unsafe { slice(bytes, length) })
}

#[no_mangle]
pub extern "C" fn engf_access_name_proof(is_platform: bool, has_team: bool, category: u32) -> u8 {
    crate::access::proof(is_platform, has_team, category) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_is_apple_daemon(path: *const u8, length: usize, is_platform: bool, by_launchd: bool, as_root: bool) -> bool {
    is_apple_daemon(unsafe { slice(path, length) }, is_platform, by_launchd, as_root)
}

#[no_mangle]
pub unsafe extern "C" fn engf_guarded_new(bytes: *const u8, length: usize) -> *mut guarded::Places {
    handle(guarded::Places::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_guarded_free(places: *mut guarded::Places) {
    if !places.is_null() {
        drop(unsafe { Box::from_raw(places) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_guarded_list(places: *const guarded::Places, which: u8, out: *mut u8, capacity: usize) -> usize {
    let (Some(places), out) = (unsafe { places.as_ref() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    let texts: &[Text] = match which {
        0 => &places.data,
        1 => &places.apps,
        _ => &places.parents,
    };
    give(&list(texts.iter().map(|text| &**text)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_guarded_touched(places: *const guarded::Places, change: u8, is_exact: bool, paths: *const u8, length: usize) -> u32 {
    let (Some(places), Some(paths)) = (unsafe { places.as_ref() }, Reader::new(unsafe { slice(paths, length) }).list(Reader::bytes)) else { return 0 };
    let change = match change {
        1 => Change::Move,
        2 => Change::Mount,
        _ => Change::Other,
    };
    match places.first_touched(change, &paths, is_exact) {
        Some((place, index)) => u32::try_from(index).unwrap_or(0) | if place == Place::App { 1 << 31 } else { 0 },
        None => u32::MAX,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_secrets_profile_folders(homes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (homes, out) = unsafe { (slice(homes, length), slice_mut(out, capacity)) };
    let folders = profile_folders(Reader::new(homes).list(Reader::text).unwrap_or_default());
    give(&list(folders.iter().map(|text| &**text)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_secrets_new(bytes: *const u8, length: usize) -> *mut secrets::Places {
    handle(secrets::Places::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_secrets_free(places: *mut secrets::Places) {
    if !places.is_null() {
        drop(unsafe { Box::from_raw(places) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_secrets_list(places: *const secrets::Places, which: u8, out: *mut u8, capacity: usize) -> usize {
    let (Some(places), out) = (unsafe { places.as_ref() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    let texts: Vec<&[u8]> = match which {
        0 => places.stores.iter().map(|store| store.title.as_bytes()).collect(),
        1 => places.stores.iter().flat_map(|store| &store.prefixes).map(|text| &**text).collect(),
        _ => places.folders.iter().map(|text| &**text).collect(),
    };
    give(&list(texts.into_iter()), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_secrets_find(places: *const secrets::Places, path: *const u8, length: usize, takes_folder: bool, is_exact: bool) -> u32 {
    let (places, path) = unsafe { (places.as_ref(), slice(path, length)) };
    places.and_then(|places| places.find(path, takes_folder, is_exact)).and_then(|store| u32::try_from(store).ok()).unwrap_or(u32::MAX)
}

#[no_mangle]
pub extern "C" fn engf_recent_new(interval: f64, capacity: usize) -> *mut Recent {
    handle(Some(Recent::new(interval, capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_recent_free(recent: *mut Recent) {
    if !recent.is_null() {
        drop(unsafe { Box::from_raw(recent) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_recent_is_due(recent: *mut Recent, key: *const u8, length: usize, now: f64) -> bool {
    unsafe { recent.as_mut() }.is_none_or(|recent| recent.is_due(unsafe { slice(key, length) }, now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_canaries_new(bytes: *const u8, length: usize) -> *mut Canaries {
    handle(Canaries::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_canaries_free(canaries: *mut Canaries) {
    if !canaries.is_null() {
        drop(unsafe { Box::from_raw(canaries) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_canaries_list(canaries: *const Canaries, out: *mut u8, capacity: usize) -> usize {
    let (Some(canaries), out) = (unsafe { canaries.as_ref() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    give(&list(canaries.paths.iter().map(|text| &**text)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_canaries_find(canaries: *const Canaries, paths: *const u8, length: usize) -> u32 {
    let (Some(canaries), Some(paths)) = (unsafe { canaries.as_ref() }, Reader::new(unsafe { slice(paths, length) }).list(Reader::bytes)) else {
        return u32::MAX;
    };
    canaries.find(&paths).and_then(|index| u32::try_from(index).ok()).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_autostart_new(homes: *const u8, length: usize) -> *mut autostart::Places {
    handle(autostart::Places::read(unsafe { slice(homes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_autostart_free(places: *mut autostart::Places) {
    if !places.is_null() {
        drop(unsafe { Box::from_raw(places) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_autostart_list(places: *const autostart::Places, which: u8, out: *mut u8, capacity: usize) -> usize {
    let (Some(places), out) = (unsafe { places.as_ref() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    let texts = if which == 0 { &places.files } else { &places.folders };
    give(&list(texts.iter().map(|text| &**text)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_autostart_find(places: *const autostart::Places, paths: *const u8, length: usize) -> u32 {
    let (Some(places), Some(paths)) = (unsafe { places.as_ref() }, Reader::new(unsafe { slice(paths, length) }).list(Reader::bytes)) else {
        return u32::MAX;
    };
    match places.first(&paths) {
        Some((index, place)) => u32::try_from(index).ok().and_then(|index| index.checked_mul(256)).map_or(u32::MAX, |index| index | place as u32),
        None => u32::MAX,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_autostart_weight(process: *const u8, length: usize, place: u8) -> u8 {
    let place = match place {
        0 => autostart::Place::Shell,
        1 => autostart::Place::Cron,
        _ => autostart::Place::Hooks,
    };
    Process::read(unsafe { slice(process, length) }).map_or(autostart::Weight::Warning, |process| autostart::weight(&process, place)) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_telling_find(path: *const u8, length: usize) -> u8 {
    telling::Tool::at(unsafe { slice(path, length) }).map_or(u8::MAX, |tool| tool as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_telling_step(tool: u8, state: u8, argument: *const u8, length: usize) -> u8 {
    let state = telling::State::from_code(state);
    telling::Tool::from_code(tool).map_or(state, |tool| telling::step(tool, state, unsafe { slice(argument, length) })) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_encryption_looks(start: *const u8, length: usize) -> bool {
    encryption::looks_encrypted(unsafe { slice(start, length) })
}

#[no_mangle]
pub extern "C" fn engf_encryption_new() -> *mut encryption::Tracker {
    handle(Some(encryption::Tracker::default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_encryption_free(tracker: *mut encryption::Tracker) {
    if !tracker.is_null() {
        drop(unsafe { Box::from_raw(tracker) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_encryption_note(
    tracker: *mut encryption::Tracker, key: *const u8, length: usize, change: u8, device: u64, number: u64, now: f64,
) -> usize {
    let (Some(tracker), Some(change)) = (unsafe { tracker.as_mut() }, encryption::Change::from_code(change)) else { return 0 };
    tracker.note(unsafe { slice(key, length) }, change, encryption::File { device, number }, now)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_may_encrypt(policy: *const Policy, process: *const u8, length: usize) -> bool {
    let (Some(policy), Some(process)) = (unsafe { policy.as_ref() }, Process::read(unsafe { slice(process, length) })) else { return false };
    policy.may_encrypt(&process)
}

#[cfg(test)]
mod tests {
    #[test]
    fn may_encrypt_fails_closed_on_null_policy_or_invalid_process() {
        assert!(!unsafe { super::engf_access_may_encrypt(std::ptr::null(), std::ptr::null(), 0) });
        assert!(!unsafe { super::engf_access_may_encrypt(std::ptr::null(), b"not a process".as_ptr(), b"not a process".len()) });
    }
}
