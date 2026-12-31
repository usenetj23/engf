
use super::{give, slice, slice_mut};
use crate::inspection::{self, address, Endpoints, Flow, Outcomes, Pattern, Patterns, Settings, Switches};
use crate::protocols::{expected, is_mismatch, Kind};
use crate::signatures::Signatures;
use std::sync::Arc;

#[repr(C)]
pub struct RawEndpoints {
    local: *const u8,
    local_length: usize,
    remote: *const u8,
    remote_length: usize,
    local_port: u16,
    remote_port: u16,
    service_port: u16,
    is_datagram: bool,
    is_incoming: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_new(ends: *const RawEndpoints, outbound_limit: usize, exempts_unrecognised: bool, exempts_prevention: bool) -> *mut Flow {
    let Some(ends) = ends.as_ref() else { return std::ptr::null_mut() };
    let read = |bytes| std::str::from_utf8(bytes).ok().and_then(address);
    let ends = Endpoints {
        local: read(slice(ends.local, ends.local_length)),
        remote: read(slice(ends.remote, ends.remote_length)),
        local_port: ends.local_port,
        remote_port: ends.remote_port,
        service_port: ends.service_port,
        is_datagram: ends.is_datagram,
        is_incoming: ends.is_incoming,
    };
    Box::into_raw(Box::new(Flow::new(ends, outbound_limit, exempts_unrecognised, exempts_prevention)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_copy(flow: *const Flow) -> *mut Flow {
    flow.as_ref().map_or(std::ptr::null_mut(), |flow| Box::into_raw(Box::new(flow.clone())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_free(flow: *mut Flow) {
    if !flow.is_null() {
        drop(Box::from_raw(flow));
    }
}

#[no_mangle]
pub extern "C" fn engf_inspection_patterns_new() -> *mut Patterns {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_patterns_free(patterns: *mut Patterns) {
    if !patterns.is_null() {
        drop(Box::from_raw(patterns));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_patterns_add(
    patterns: *mut Patterns, is_outbound: bool, bytes: *const u8, mask: *const u8, length: usize, first: i64, last: i64,
) {
    if let (Some(patterns), Ok(first), Ok(last)) = (patterns.as_mut().and_then(Arc::get_mut), usize::try_from(first), usize::try_from(last)) {
        patterns.push(Pattern { is_outbound, bytes: slice(bytes, length).to_vec(), mask: slice(mask, length).to_vec(), first, last });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_add_patterns(flow: *mut Flow, patterns: *const Patterns) {
    if let (Some(flow), Some(patterns)) = (flow.as_mut(), patterns.as_ref()) {
        flow.add(Arc::clone(patterns));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_consume(
    flow: *mut Flow, chunk: *const u8, length: usize, at: i64, is_outbound: bool, switches: u8, signatures: *const Signatures, drops: *const i64,
    drop_count: usize, may_drop: bool, out: *mut Outcomes,
) {
    if let (Some(flow), Some(out)) = (flow.as_mut(), out.as_mut()) {
        let settings = Settings { switches: Switches(switches), signatures: signatures.as_ref(), drops: slice(drops, drop_count) };
        *out = flow.consume(slice(chunk, length), at, is_outbound, &settings, may_drop);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspection_evidence(flow: *const Flow, is_outbound: bool, out: *mut u8, room: usize) -> usize {
    flow.as_ref().map_or(0, |flow| give(flow.evidence(is_outbound), slice_mut(out, room)))
}

#[no_mangle]
pub extern "C" fn engf_inspection_in_force(switches: u8, has_drops: bool) -> u8 {
    Switches(switches).in_force(has_drops).0
}

#[no_mangle]
pub extern "C" fn engf_inspection_direction(is_outbound: bool, is_incoming: bool) -> u8 {
    inspection::direction(is_outbound, is_incoming) as u8
}

#[no_mangle]
pub extern "C" fn engf_inspection_state(is_datagram: bool, other_side_seen: bool) -> u8 {
    inspection::state(is_datagram, other_side_seen) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_expected(port: u16, is_datagram: bool, out: *mut Kind, room: usize) -> usize {
    give(expected(port, is_datagram), slice_mut(out, room))
}

#[no_mangle]
pub extern "C" fn engf_inspect_is_mismatch(kind: u8, port: u16, is_datagram: bool) -> bool {
    Kind::ALL.get(usize::from(kind)).is_some_and(|kind| is_mismatch(*kind, port, is_datagram))
}
