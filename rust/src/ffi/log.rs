
use super::{slice, slice_mut, string, Text};
use crate::log::{Criterion, Numbers, Query, Search, TEXTS};
use crate::store::history::SharedLog;

#[repr(C)]
pub struct Wanted {
    column: u32,
    value: Text,
}

#[repr(C)]
pub struct LogQuery {
    since: f64,
    until: f64,
    search: Text,
    wanted: *const Wanted,
    wanted_count: usize,
    reasons: *const Text,
    reason_count: usize,
    sort: u32,
    ascending: bool,
    routed: bool,
}

#[no_mangle]
pub extern "C" fn engf_log_new() -> *mut SharedLog {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_free(log: *mut SharedLog) {
    if !log.is_null() {
        drop(Box::from_raw(log));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_count(log: *const SharedLog) -> usize {
    log.as_ref().map_or(0, |log| log.lock().0.len())
}

#[no_mangle]
pub extern "C" fn engf_log_text_count() -> usize {
    TEXTS
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_select(log: *const SharedLog, query: *const LogQuery, out: *mut i64, capacity: usize) -> usize {
    let (Some(log), Some(query)) = (log.as_ref(), query.as_ref()) else { return 0 };
    let mut criteria: Vec<Criterion> = Vec::new();
    for wanted in slice(query.wanted, query.wanted_count) {
        let (column, value) = (wanted.column as usize, string(wanted.value).into_owned());
        match criteria.iter_mut().find(|c| c.column == column) {
            Some(criterion) => criterion.values.push(value),
            None => criteria.push(Criterion { column, values: vec![value] }),
        }
    }
    let search = if query.search.length == 0 { Some(Search::default()) } else { Search::read(slice(query.search.bytes, query.search.length)) };
    let Some(search) = search else { return 0 };
    let query = Query {
        since: query.since,
        until: query.until,
        search,
        criteria,
        routed: query.routed,
        reasons: slice(query.reasons, query.reason_count).iter().map(|t| string(*t).into_owned()).collect(),
        sort: query.sort as usize,
        ascending: query.ascending,
    };
    let found = log.lock().0.select(&query);
    for (slot, seq) in slice_mut(out, capacity).iter_mut().zip(&found) {
        *slot = *seq;
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_entry(
    log: *const SharedLog, seq: i64, numbers: *mut Numbers, lengths: *mut u32, out: *mut u8, capacity: usize,
) -> i64 {
    let log = log.as_ref().map(SharedLog::lock);
    let Some((own, texts)) = log.as_ref().and_then(|log| log.0.entry(seq)) else { return -1 };
    if let Some(numbers) = numbers.as_mut() {
        *numbers = own;
    }
    let mut room = slice_mut(out, capacity);
    let mut total: i64 = 0;
    for (length, text) in slice_mut(lengths, TEXTS).iter_mut().zip(texts) {
        *length = u32::try_from(text.len()).unwrap_or(u32::MAX);
        total = total.saturating_add(i64::from(*length));
        let count = text.len().min(room.len());
        let (head, rest) = room.split_at_mut(count);
        for (slot, byte) in head.iter_mut().zip(text.as_bytes()) {
            *slot = *byte;
        }
        room = rest;
    }
    total
}
