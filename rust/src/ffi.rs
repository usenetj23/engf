
mod address;
mod datapath;
mod flaws;
mod flow_ledger;
mod flow_table;
mod dns;
mod executables;
mod detect;
mod engine;
pub(crate) mod inspect;
mod pcap;

use crate::blocked::{plain_kind, Found, Index};
use crate::forest::{outliers, Limits, Outlier, Point};
use crate::flows::{key, Cell, FlowStore, Row};
use crate::log::{Criterion, Log, Numbers, Query, Search, TEXTS};
use crate::names::Names;
use crate::order::Order;
use crate::rows;
use crate::rules::{Decision, Rules};
use crate::stats::{stats, Stats};
use crate::totals::{Flow, Total, Totals};
use crate::registered::PublicSuffixes;
use crate::suffixes::{Added, Suffixes};
use crate::words::{Domains, Words};
use std::mem::ManuallyDrop;
use std::sync::Arc;

mod globe;
mod gzip;
mod held_alerts;
mod history;
mod graph;
mod guard;
mod hood;
mod launches;
mod ledger;
mod managed;
mod mmdb;
mod nettop;
mod openhash;
mod atomscan;
mod oui;
mod packages;
mod processes;
mod quarantine;
mod alerts;
mod analysis;
mod sankey;
mod routes;
mod search;
mod seen_names;
mod selection;
mod relay_order;
mod udp_peers;

unsafe fn slice<'a, T>(data: *const T, count: usize) -> &'a [T] {
    if data.is_null() || count == 0 { &[] } else { std::slice::from_raw_parts(data, count) }
}

unsafe fn slice_mut<'a, T>(data: *mut T, count: usize) -> &'a mut [T] {
    if data.is_null() || count == 0 { &mut [] } else { std::slice::from_raw_parts_mut(data, count) }
}

#[no_mangle]
pub extern "C" fn engf_flows_new() -> *mut FlowStore {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_free(store: *mut FlowStore) {
    if !store.is_null() {
        drop(Box::from_raw(store));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_key(id: *const u8, length: usize) -> u64 {
    key(slice(id, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_record(store: *mut FlowStore, flow: u64, starts: *const i64, received: u64, sent: u64, opened: u32) {
    if let (Some(store), Ok(starts)) = (store.as_mut(), <[i64; 4]>::try_from(slice(starts, 4))) {
        store.record(flow, starts, Cell { received, sent, opened });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_load(store: *mut FlowStore, rows: *const Row, count: usize) {
    if let Some(store) = store.as_mut() {
        store.load(slice(rows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_mark_dirty(store: *mut FlowStore, rows: *const Row, count: usize) {
    if let Some(store) = store.as_mut() {
        store.mark_dirty(slice(rows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_take_dirty(store: *mut FlowStore, out: *mut Row, capacity: usize) -> usize {
    store.as_mut().map_or(0, |s| s.take_dirty(slice_mut(out, capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_dirty_count(store: *const FlowStore) -> usize {
    store.as_ref().map_or(0, FlowStore::dirty_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_row_count(store: *const FlowStore) -> usize {
    store.as_ref().map_or(0, FlowStore::row_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_prune(store: *mut FlowStore, resolution: u32, before: i64) {
    if let Some(store) = store.as_mut() {
        store.prune(resolution, before);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_remove(store: *mut FlowStore, flows: *const u64, count: usize) {
    if let Some(store) = store.as_mut() {
        store.remove(slice(flows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_clear(store: *mut FlowStore) {
    if let Some(store) = store.as_mut() {
        store.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_sums(
    store: *const FlowStore, resolution: u32, first: i64, end: i64, flows: *const u64, count: usize, received: *mut u64, sent: *mut u64,
    opened: *mut u32,
) {
    let Some(store) = store.as_ref() else { return };
    let sums = store.sums(resolution, first..end, slice(flows, count));
    let bytes = slice_mut(received, count).iter_mut().zip(slice_mut(sent, count));
    for (((received, sent), opened), sum) in bytes.zip(slice_mut(opened, count)).zip(&sums) {
        (*received, *sent, *opened) = (sum.received, sum.sent, sum.opened);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flows_split(
    store: *const FlowStore, resolution: u32, edges: *const i64, edge_count: usize, flows: *const u64, members: *const u32,
    flow_count: usize, limit: usize, groups: *mut u32, received: *mut u64, sent: *mut u64,
) -> usize {
    let columns = edge_count.saturating_sub(1);
    let Some(room) = limit.checked_add(1).and_then(|rows| rows.checked_mul(columns)) else { return 0 };
    let Some(store) = store.as_ref() else { return 0 };
    let split = store.split(resolution, slice(edges, edge_count), slice(flows, flow_count), slice(members, flow_count), limit);
    for (slot, group) in slice_mut(groups, limit).iter_mut().zip(&split.groups) {
        *slot = *group;
    }
    let cells = || split.cells.iter().flatten();
    for (slot, cell) in slice_mut(received, room).iter_mut().zip(cells()) {
        *slot = cell.received;
    }
    for (slot, cell) in slice_mut(sent, room).iter_mut().zip(cells()) {
        *slot = cell.sent;
    }
    split.groups.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_series_stats(bytes: *const u64, seconds: *const f64, count: usize) -> Stats {
    stats(slice(bytes, count), slice(seconds, count))
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Text {
    bytes: *const u8,
    length: usize,
}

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

unsafe fn string<'a>(text: Text) -> std::borrow::Cow<'a, str> {
    String::from_utf8_lossy(slice(text.bytes, text.length))
}

#[no_mangle]
pub extern "C" fn engf_log_new() -> *mut Log {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_free(log: *mut Log) {
    if !log.is_null() {
        drop(Box::from_raw(log));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_reserve(log: *mut Log, count: usize) {
    if let Some(log) = log.as_mut() {
        log.reserve(count);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_add(log: *mut Log, numbers: Numbers, texts: *const Text) {
    if let Some(log) = log.as_mut() {
        let texts: Vec<_> = slice(texts, TEXTS).iter().map(|t| string(*t)).collect();
        log.add(numbers, texts.iter().map(AsRef::as_ref));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_prune(log: *mut Log, seq: i64) {
    if let Some(log) = log.as_mut() {
        log.prune(seq);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_clear(log: *mut Log) {
    if let Some(log) = log.as_mut() {
        log.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_count(log: *const Log) -> usize {
    log.as_ref().map_or(0, Log::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_first(log: *const Log) -> i64 {
    log.as_ref().map_or(0, Log::first)
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_last_before(log: *const Log, time: f64) -> i64 {
    log.as_ref().map_or(0, |log| log.last_before(time))
}

#[no_mangle]
pub extern "C" fn engf_log_text_count() -> usize {
    TEXTS
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_select(log: *const Log, query: *const LogQuery, out: *mut i64, capacity: usize) -> usize {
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
    let found = log.select(&Query {
        since: query.since,
        until: query.until,
        search,
        criteria,
        routed: query.routed,
        reasons: slice(query.reasons, query.reason_count).iter().map(|t| string(*t).into_owned()).collect(),
        sort: query.sort as usize,
        ascending: query.ascending,
    });
    for (slot, seq) in slice_mut(out, capacity).iter_mut().zip(&found) {
        *slot = *seq;
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_log_entry(
    log: *const Log, seq: i64, numbers: *mut Numbers, lengths: *mut u32, out: *mut u8, capacity: usize,
) -> i64 {
    let Some((own, texts)) = log.as_ref().and_then(|log| log.entry(seq)) else { return -1 };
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

#[no_mangle]
pub extern "C" fn engf_totals_new() -> *mut Totals {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_free(totals: *mut Totals) {
    if !totals.is_null() {
        drop(Box::from_raw(totals));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_put(totals: *mut Totals, flows: *const Flow, count: usize) {
    if let Some(totals) = totals.as_mut() {
        totals.put(slice(flows, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_remove(totals: *mut Totals, keys: *const u64, count: usize) {
    if let Some(totals) = totals.as_mut() {
        totals.remove(slice(keys, count));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_clear(totals: *mut Totals) {
    if let Some(totals) = totals.as_mut() {
        totals.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_count(totals: *const Totals) -> usize {
    totals.as_ref().map_or(0, Totals::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_app(totals: *const Totals, out: *mut Total, capacity: usize) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_app(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_rule(totals: *const Totals, out: *mut Total, capacity: usize) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_rule(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_totals_by_host(
    totals: *const Totals, since: f64, wanted: *const bool, wanted_count: usize, out: *mut Total, capacity: usize,
) -> usize {
    let Some(totals) = totals.as_ref() else { return 0 };
    give(&totals.by_host(since, slice(wanted, wanted_count)), slice_mut(out, capacity))
}

pub(crate) fn give<T: Copy>(found: &[T], out: &mut [T]) -> usize {
    for (slot, value) in out.iter_mut().zip(found) {
        *slot = *value;
    }
    found.len()
}

#[no_mangle]
pub extern "C" fn engf_names_new() -> *mut Names {
    Arc::into_raw(Arc::<Names>::default()).cast_mut()
}

unsafe fn unshared<'a>(names: *mut Names) -> Option<&'a mut Names> {
    if names.is_null() {
        return None;
    }
    let mut held = ManuallyDrop::new(Arc::from_raw(names.cast_const()));
    Arc::get_mut(&mut held).map(|names| &mut *std::ptr::from_mut(names))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_free(names: *mut Names) {
    if !names.is_null() {
        drop(Arc::from_raw(names.cast_const()));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_reserve(names: *mut Names, count: usize, bytes: usize) {
    if let Some(names) = unshared(names) {
        names.reserve(count, bytes);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_shrink(names: *mut Names) {
    if let Some(names) = unshared(names) {
        names.shrink();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_add(names: *mut Names, text: *const u8, length: usize, kind: u8) {
    if let Some(names) = unshared(names) {
        names.add(slice(text, length), kind);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_count(names: *const Names) -> usize {
    names.as_ref().map_or(0, Names::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_get(names: *const Names, index: usize, kind: *mut u8, out: *mut u8, capacity: usize) -> i64 {
    let Some((text, found)) = names.as_ref().and_then(|n| n.get(index)) else { return -1 };
    if let Some(kind) = kind.as_mut() {
        *kind = found;
    }
    i64::try_from(give(text, slice_mut(out, capacity))).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_select(names: *const Names, needle: *const u8, length: usize, out: *mut u32, capacity: usize) -> usize {
    let Some(names) = names.as_ref() else { return 0 };
    give(&names.select(slice(needle, length)), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_equal(a: *const Names, b: *const Names) -> bool {
    a == b || a.as_ref() == b.as_ref()
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_of_kind(names: *const Names, kind: u8, out: *mut u32, capacity: usize) -> usize {
    let Some(names) = names.as_ref() else { return 0 };
    let out = slice_mut(out, capacity);
    names.of_kind(kind).enumerate().map(|(i, position)| if let Some(slot) = out.get_mut(i) { *slot = position }).count()
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_plain_kind(text: *const u8, length: usize) -> i32 {
    plain_kind(slice(text, length)).map_or(-1, i32::from)
}

#[no_mangle]
pub extern "C" fn engf_blocked_new() -> *mut Index {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_free(index: *mut Index) {
    if !index.is_null() {
        drop(Box::from_raw(index));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_list(index: *mut Index, names: *const Names) {
    if let (Some(index), false) = (index.as_mut(), names.is_null()) {
        Arc::increment_strong_count(names);
        index.add_list(Arc::from_raw(names));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_alias(index: *mut Index, list: u32, entry: u32, host: *const u8, length: usize) {
    if let Some(index) = index.as_mut() {
        index.add_alias(list, entry, slice(host, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_address(index: *mut Index, list: u32, entry: u32, address: *const u8, length: usize) {
    if let Some(index) = index.as_mut() {
        index.add_address(list, entry, slice(address, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_finish(index: *mut Index) {
    if let Some(index) = index.as_mut() {
        index.finish();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_is_empty(index: *const Index) -> bool {
    index.as_ref().is_none_or(Index::is_empty)
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_find(index: *const Index, host: *const u8, host_length: usize, address: *const u8, address_length: usize, out: *mut Found, capacity: usize) -> usize {
    let Some(index) = index.as_ref() else { return 0 };
    let out = slice_mut(out, capacity);
    let mut count: usize = 0;
    index.find(slice(host, host_length), slice(address, address_length), &mut |found| {
        if let Some(slot) = out.get_mut(count) {
            *slot = found;
        }
        count = count.saturating_add(1);
    });
    count
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_new(bytes: *const u8, length: usize) -> *mut Rules {
    Rules::read(slice(bytes, length)).map_or(std::ptr::null_mut(), |rules| Box::into_raw(Box::new(rules)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_free(rules: *mut Rules) {
    if !rules.is_null() {
        drop(Box::from_raw(rules));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_decide(rules: *const Rules, app: *const u8, app_length: usize, connection: *const u8, connection_length: usize, out: *mut Decision) -> bool {
    let decision = rules.as_ref().and_then(|r| r.decide(slice(app, app_length), slice(connection, connection_length)));
    let (Some(decision), Some(out)) = (decision, out.as_mut()) else { return false };
    *out = decision;
    true
}

#[no_mangle]
pub extern "C" fn engf_order_new() -> *mut Order {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_free(order: *mut Order) {
    if !order.is_null() {
        drop(Box::from_raw(order));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_find(order: *const Order, id: *const u8, length: usize) -> u32 {
    order.as_ref().and_then(|o| o.find(slice(id, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_put(order: *mut Order, id: *const u8, length: usize, time: f64) -> u32 {
    order.as_mut().and_then(|o| o.put(slice(id, length), time)).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_remove(order: *mut Order, id: *const u8, length: usize) -> u32 {
    order.as_mut().and_then(|o| o.remove(slice(id, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_refresh(order: *mut Order) -> bool {
    order.as_mut().is_some_and(Order::refresh)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_places(order: *const Order, changed: bool, length: *mut usize) -> *const u32 {
    let places = order.as_ref().map_or(&[][..], |o| if changed { o.changed() } else { o.listed() });
    if let Some(length) = length.as_mut() {
        *length = places.len();
    }
    places.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn engf_rows_arrange(
    rows: *const rows::Row, count: usize, order: *mut u32, groups: *mut rows::Group, group_capacity: usize,
) -> usize {
    let (positions, found) = rows::arrange(slice(rows, count), group_capacity);
    give(&positions, slice_mut(order, count));
    give(&found, slice_mut(groups, group_capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_outliers(
    points: *const Point, count: usize, watched: *const bool, limits: *const Limits, out: *mut Outlier, capacity: usize,
) -> usize {
    let Some(limits) = limits.as_ref() else { return 0 };
    give(&outliers(slice(points, count), slice(watched, count), limits), slice_mut(out, capacity))
}

#[no_mangle]
pub extern "C" fn engf_words_new() -> *mut Words {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_free(words: *mut Words) {
    if !words.is_null() {
        drop(Box::from_raw(words));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_add(words: *mut Words, word: *const u8, length: usize) {
    if let Some(words) = words.as_mut() {
        words.add(slice(word, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_in(words: *const Words, text: *const u8, length: usize) -> bool {
    words.as_ref().is_some_and(|words| words.is_in(slice(text, length)))
}

#[no_mangle]
pub extern "C" fn engf_domains_new() -> *mut Domains {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_free(domains: *mut Domains) {
    if !domains.is_null() {
        drop(Box::from_raw(domains));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_add(domains: *mut Domains, domain: *const u8, length: usize, number: u32) {
    if let Some(domains) = domains.as_mut() {
        domains.add(slice(domain, length), number);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_find(domains: *const Domains, host: *const u8, length: usize) -> u32 {
    domains.as_ref().and_then(|domains| domains.find(slice(host, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub extern "C" fn engf_suffixes_new() -> *mut Suffixes {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_suffixes_free(suffixes: *mut Suffixes) {
    if !suffixes.is_null() {
        drop(Box::from_raw(suffixes));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_suffixes_add(suffixes: *mut Suffixes, name: *const u8, length: usize, value: u16) -> i32 {
    match suffixes.as_mut().map(|suffixes| suffixes.add(slice(name, length), value)) {
        Some(Added::New) => 1,
        Some(Added::Known) => 0,
        Some(Added::Refused) | None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_suffixes_shrink(suffixes: *mut Suffixes) {
    if let Some(suffixes) = suffixes.as_mut() {
        suffixes.shrink();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_suffixes_find(suffixes: *const Suffixes, host: *const u8, length: usize, value: *mut u16) -> usize {
    let Some((found, of)) = suffixes.as_ref().and_then(|suffixes| suffixes.find(slice(host, length))) else { return 0 };
    if let Some(value) = value.as_mut() {
        *value = of;
    }
    found
}

#[no_mangle]
pub extern "C" fn engf_public_suffixes_new() -> *mut PublicSuffixes {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_free(list: *mut PublicSuffixes) {
    if !list.is_null() {
        drop(Box::from_raw(list));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_add(list: *mut PublicSuffixes, line: *const u8, length: usize) -> bool {
    list.as_mut().is_none_or(|list| list.add(slice(line, length)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_count(list: *const PublicSuffixes) -> usize {
    list.as_ref().map_or(0, PublicSuffixes::count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_registrable(list: *const PublicSuffixes, host: *const u8, length: usize, by_list_alone: bool) -> usize {
    let host = slice(host, length);
    list.as_ref().map_or(length, |list| if by_list_alone { list.listed(host).len() } else { list.base(host).len() })
}
