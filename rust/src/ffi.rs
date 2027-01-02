
mod due;
mod memory;
mod address;
mod alert_queue;
mod alerts;
mod analysis;
mod answers;
mod archives;
mod atomscan;
mod attempts;
mod blocklist;
mod control;
pub(crate) mod database;
mod detect;
pub(crate) mod digest;
mod dns;
mod dns_policy;
mod engine;
mod env_files;
mod executables;
mod filter;
mod findings;
mod flaws;
mod flows;
mod folding;
mod globe;
mod graph;
mod group_plan;
mod guard;
mod gzip;
mod held_alerts;
mod history;
mod hood;
pub(crate) mod inspect;
mod in_force;
mod inspection;
mod keeping;
mod launches;
mod ledger;
mod list_updates;
mod live_rates;
mod log;
mod managed;
mod masking;
mod mcp;
mod mcp_config;
mod mmdb;
mod models;
mod monitors;
mod names;
mod nettop;
mod new_apps;
mod open_flows;
mod openhash;
mod order;
mod oui;
mod outbox;
mod pacing;
mod packages;
mod pcap;
mod processes;
mod profile_choice;
mod proof_reads;
mod protection;
mod quarantine;
mod questions;
mod quic;
mod relay;
mod relay_order;
mod routes;
pub(crate) mod routing;
mod rule_files;
mod rule_names;
mod rules;
mod sankey;
pub(crate) mod saved;
mod search;
mod seen_names;
mod selection;
mod setup;
pub(crate) mod sqlite;
mod store;
mod stored_text;
mod tightening;
mod tls;
mod tools;
mod totals;
mod words;

unsafe fn slice<'a, T>(data: *const T, count: usize) -> &'a [T] {
    if data.is_null() || count == 0 { &[] } else { std::slice::from_raw_parts(data, count) }
}

unsafe fn slice_mut<'a, T>(data: *mut T, count: usize) -> &'a mut [T] {
    if data.is_null() || count == 0 { &mut [] } else { std::slice::from_raw_parts_mut(data, count) }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Text {
    bytes: *const u8,
    length: usize,
}

unsafe fn string<'a>(text: Text) -> std::borrow::Cow<'a, str> {
    String::from_utf8_lossy(slice(text.bytes, text.length))
}

fn give<T: Copy>(found: &[T], out: &mut [T]) -> usize {
    for (slot, value) in out.iter_mut().zip(found) {
        *slot = *value;
    }
    found.len()
}

#[cfg(test)]
pub(crate) fn processor_time() -> std::time::Duration {
    extern "C" {
        fn clock_gettime_nsec_np(clock: u32) -> u64;
    }
    const THIS_THREAD: u32 = 16;
    std::time::Duration::from_nanos(unsafe { clock_gettime_nsec_np(THIS_THREAD) })
}
