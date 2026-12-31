
use super::{slice, slice_mut};
use crate::detect::{countries, industrial, listeners};
use crate::detect::dna::{self, Drift, Flow, Found, Habits, Profile, Status};
use crate::detect::rates::{Finding, Limits, Policy, Rates};
use crate::detect::report;
use crate::findings::moves;
use crate::pcap::block::Block;
use std::ffi::c_void;

fn put(text: &[u8], out: &mut [u8]) -> usize {
    for (slot, byte) in out.iter_mut().zip(text) {
        *slot = *byte;
    }
    text.len()
}

#[repr(C)]
pub struct RateLimits {
    programs: usize,
    events: usize,
    scan_seconds: f64,
    scan_ports: usize,
    sweep_hosts: usize,
    ftp_data_ports: usize,
    busy_ports: *const u16,
    busy_port_count: usize,
    ftp_control_ports: *const u16,
    ftp_control_port_count: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_new(limits: RateLimits) -> *mut Rates {
    let (busy, ftp) = unsafe { (slice(limits.busy_ports, limits.busy_port_count), slice(limits.ftp_control_ports, limits.ftp_control_port_count)) };
    Box::into_raw(Box::new(Rates::new(Limits {
        programs: limits.programs,
        events: limits.events,
        scan_seconds: limits.scan_seconds,
        scan_ports: limits.scan_ports,
        sweep_hosts: limits.sweep_hosts,
        busy_ports: busy.to_vec(),
        ftp_control_ports: ftp.to_vec(),
        ftp_data_ports: limits.ftp_data_ports,
    })))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_copy(rates: *const Rates) -> *mut Rates {
    unsafe { rates.as_ref() }.map_or(std::ptr::null_mut(), |rates| Box::into_raw(Box::new(rates.clone())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_free(rates: *mut Rates) {
    if !rates.is_null() {
        drop(unsafe { Box::from_raw(rates) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_programs(rates: *const Rates) -> usize {
    unsafe { rates.as_ref() }.map_or(0, Rates::programs)
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_feed(rates: *mut Rates, block: *const u8, length: usize, seconds: f64) -> *mut Block {
    let (rates, block) = unsafe { (rates.as_mut(), slice(block, length)) };
    let (Some(rates), Some((programs, rows))) = (rates, moves::read(block)) else { return std::ptr::null_mut() };
    let mut out = Block::default();
    out.list(&rates.feed(&programs, &rows, seconds), |out, place| out.count(*place));
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_skip(rates: *mut Rates, key: u64, count: i64) {
    if let Some(rates) = unsafe { rates.as_mut() } {
        rates.skip(key, count);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_forget_connections(rates: *mut Rates, keys: *const u64, count: usize) {
    let (rates, some) = unsafe { (rates.as_mut(), slice(keys, count)) };
    if let Some(rates) = rates {
        rates.forget_connections((!keys.is_null()).then_some(some));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_evaluate(rates: *mut Rates, program: *const u8, length: usize, policy: Policy, now: f64) -> usize {
    let (rates, program) = unsafe { (rates.as_mut(), slice(program, length)) };
    rates.map_or(0, |rates| rates.evaluate(program, policy, now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_found(rates: *const Rates, index: usize, finding: *mut Finding, host: *mut u8, capacity: usize) -> usize {
    let (rates, finding, out) = unsafe { (rates.as_ref(), finding.as_mut(), slice_mut(host, capacity)) };
    let Some((found, host)) = rates.and_then(|rates| rates.found(index)) else { return 0 };
    if let Some(finding) = finding {
        *finding = *found;
    }
    put(host, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_forget(rates: *mut Rates, program: *const u8, length: usize) {
    let (rates, program) = unsafe { (rates.as_mut(), slice(program, length)) };
    if let Some(rates) = rates {
        rates.forget(program);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_rates_clear(rates: *mut Rates) {
    if let Some(rates) = unsafe { rates.as_mut() } {
        rates.clear();
    }
}

#[repr(C)]
pub struct Seen {
    flows: i64,
    sent: i64,
    received: i64,
    first: f64,
    last: f64,
    program: u32,
    name: u32,
    id: u32,
    destination: u32,
}

fn flows<'a>(seen: &[Seen], mut texts: &'a [u8]) -> Option<Vec<Flow<'a>>> {
    let mut text = |length: u32| {
        let (text, rest) = texts.split_at_checked(length as usize)?;
        texts = rest;
        Some(text)
    };
    seen.iter()
        .map(|s| {
            Some(Flow {
                program: text(s.program)?,
                name: text(s.name)?,
                id: text(s.id)?,
                destination: text(s.destination)?,
                flows: s.flows,
                sent: s.sent,
                received: s.received,
                first: s.first,
                last: s.last,
            })
        })
        .collect()
}

#[no_mangle]
pub extern "C" fn engf_detect_dna_new(limits: dna::Limits) -> *mut Habits {
    Box::into_raw(Box::new(Habits::new(limits)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_free(habits: *mut Habits) {
    if !habits.is_null() {
        drop(unsafe { Box::from_raw(habits) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_observe(
    habits: *mut Habits, seen: *const Seen, count: usize, texts: *const u8, length: usize, now: f64,
) -> isize {
    let (habits, seen, texts) = unsafe { (habits.as_mut(), slice(seen, count), slice(texts, length)) };
    let Some(flows) = flows(seen, texts) else { return -1 };
    habits.map_or(0, |habits| isize::try_from(habits.observe(&flows, now)).unwrap_or(isize::MAX))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_found(habits: *const Habits, index: usize, found: *mut Found, name: *mut u8, capacity: usize) -> usize {
    let (habits, out, room) = unsafe { (habits.as_ref(), found.as_mut(), slice_mut(name, capacity)) };
    let Some((found, name)) = habits.and_then(|habits| habits.found(index)) else { return 0 };
    if let Some(out) = out {
        *out = *found;
    }
    put(name, room)
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_profile(seen: *const Seen, count: usize, texts: *const u8, length: usize) -> Profile {
    let (seen, texts) = unsafe { (slice(seen, count), slice(texts, length)) };
    flows(seen, texts).map(|flows| dna::profile(&flows)).unwrap_or_default()
}

#[no_mangle]
pub extern "C" fn engf_detect_dna_drift(baseline: Profile, live: Profile, rhythm_floor: f64) -> Drift {
    dna::drift(&baseline, &live, rhythm_floor)
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_cursors(habits: *const Habits) -> usize {
    unsafe { habits.as_ref() }.map_or(0, Habits::cursors)
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_forget_connections(
    habits: *mut Habits, time: f64, count: i64, context: *mut c_void, is_kept: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> bool>,
) {
    if let Some(habits) = unsafe { habits.as_mut() } {
        habits.forget_connections(time, count, |id| is_kept.is_some_and(|ask| unsafe { ask(context, id.as_ptr(), id.len()) }));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_rebaseline(habits: *mut Habits, program: *const u8, length: usize) -> bool {
    let (habits, program) = unsafe { (habits.as_mut(), slice(program, length)) };
    habits.is_some_and(|habits| habits.rebaseline(program))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_dismiss(habits: *mut Habits, program: *const u8, length: usize) {
    let (habits, program) = unsafe { (habits.as_mut(), slice(program, length)) };
    if let Some(habits) = habits {
        habits.dismiss(program);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_is_dismissed(habits: *const Habits, program: *const u8, length: usize) -> bool {
    let (habits, program) = unsafe { (habits.as_ref(), slice(program, length)) };
    habits.is_some_and(|habits| habits.is_dismissed(program))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_reset(habits: *mut Habits, program: *const u8, length: usize) {
    let (habits, program) = unsafe { (habits.as_mut(), slice(program, length)) };
    if let Some(habits) = habits {
        habits.reset(program);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_reset_all(habits: *mut Habits) {
    if let Some(habits) = unsafe { habits.as_mut() } {
        habits.reset_all();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_baseline(habits: *const Habits, program: *const u8, length: usize, profile: *mut Profile) -> bool {
    let (habits, program, out) = unsafe { (habits.as_ref(), slice(program, length), profile.as_mut()) };
    let Some(baseline) = habits.and_then(|habits| habits.baseline(program)) else { return false };
    if let Some(out) = out {
        *out = baseline;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_dna_status(habits: *const Habits) -> Status {
    unsafe { habits.as_ref() }.map(Habits::status).unwrap_or_default()
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_countries(bytes: *const u8, length: usize) -> *mut Block {
    countries::observe(unsafe { slice(bytes, length) }).map_or(std::ptr::null_mut(), |block| Box::into_raw(Box::new(block)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_detect_listeners(question: u8, bytes: *const u8, length: usize) -> *mut Block {
    let bytes = unsafe { slice(bytes, length) };
    let answer = match question {
        0 => listeners::observe(bytes),
        1 => listeners::findings(bytes),
        2 => industrial::uses(bytes),
        3 => industrial::observe(bytes),
        4 => industrial::findings(bytes),
        _ => None,
    };
    answer.map_or(std::ptr::null_mut(), |block| Box::into_raw(Box::new(block)))
}

#[no_mangle]
pub extern "C" fn engf_detect_learning_looks() -> u32 {
    listeners::LEARNING_LOOKS
}

#[no_mangle]
pub extern "C" fn engf_detect_advise(program: u32, server: u32) -> u8 {
    report::advise(program, server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_beyond_the_texts_are_refused_and_change_nothing() {
        let seen = |name: u32| [Seen { flows: 1, sent: 1, received: 1, first: 0.0, last: 0.0, program: 1, name, id: 1, destination: 1 }];
        assert!(flows(&seen(1), b"pnid").is_some());
        assert!(flows(&seen(2), b"pnid").is_none() && flows(&seen(u32::MAX), b"pnid").is_none() && flows(&seen(1), b"").is_none());
        let habits = engf_detect_dna_new(dna::Limits { flows: 1, changes: 1, programs: 9, cooldown: 0.0, rhythm_floor: 0.1 });
        unsafe {
            assert_eq!(engf_detect_dna_observe(habits, seen(2).as_ptr(), 1, b"pnid".as_ptr(), 4, 0.0), -1);
            assert_eq!(engf_detect_dna_cursors(habits), 0);
            engf_detect_dna_free(habits);
        }
    }
}
