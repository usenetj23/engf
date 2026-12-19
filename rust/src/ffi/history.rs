
use super::{slice, slice_mut};
use crate::history::History;
use crate::search::Search;

#[no_mangle]
pub extern "C" fn engf_history_new() -> *mut History {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_free(history: *mut History) {
    if !history.is_null() {
        drop(unsafe { Box::from_raw(history) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_put(history: *mut History, key: u64, stamp: u64, bytes: *const u8, length: usize) -> bool {
    let (history, bytes) = unsafe { (history.as_mut(), slice(bytes, length)) };
    history.is_some_and(|history| history.put(key, stamp, bytes))
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_remove(history: *mut History, keys: *const u64, count: usize) {
    let (history, keys) = unsafe { (history.as_mut(), slice(keys, count)) };
    if let Some(history) = history {
        keys.iter().for_each(|key| history.remove(*key));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_retain(history: *mut History, keys: *const u64, count: usize) {
    let (history, keys) = unsafe { (history.as_mut(), slice(keys, count)) };
    if let Some(history) = history {
        history.retain(keys);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_count(history: *const History) -> usize {
    unsafe { history.as_ref() }.map_or(0, History::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_clear(history: *mut History) {
    if let Some(history) = unsafe { history.as_mut() } {
        history.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_name(history: *mut History, address: *const u8, address_length: usize, host: *const u8,
                                           host_length: usize, word: *const u8, word_length: usize) {
    let (history, address, host, word) =
        unsafe { (history.as_mut(), slice(address, address_length), slice(host, host_length), slice(word, word_length)) };
    if let Some(history) = history {
        history.name(address, host, word);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_history_select(history: *const History, search: *const Search, context: *const u8, context_length: usize,
                                             keys: *const u64, stamps: *const u64, count: usize, answers: *mut u8) -> bool {
    let (history, search, context, keys, stamps, answers) = unsafe {
        (history.as_ref(), search.as_ref(), slice(context, context_length), slice(keys, count), slice(stamps, count), slice_mut(answers, count))
    };
    let (Some(history), Some(search)) = (history, search) else { return false };
    history.select(search, context, keys, stamps, answers).is_some()
}
