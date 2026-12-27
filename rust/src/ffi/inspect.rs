
use super::{slice, slice_mut};
use crate::blocked::Address;
use crate::patterns::occurs;
use crate::protocols::{identify, Found};
use crate::signatures::{parse, Action, Characters, Direction, Packet, Signatures, State, Transport};
use std::ffi::c_void;

extern "C" {
    fn memmem(haystack: *const c_void, length: usize, needle: *const c_void, needle_length: usize) -> *const c_void;
}

pub(crate) fn position_of(needle: &[u8], haystack: &[u8]) -> Option<usize> {
    let found = unsafe { memmem(haystack.as_ptr().cast(), haystack.len(), needle.as_ptr().cast(), needle.len()) };
    (!found.is_null()).then(|| (found as usize).wrapping_sub(haystack.as_ptr() as usize))
}

pub(crate) fn address_bytes(text: &[u8]) -> Option<Vec<u8>> {
    let before_nul = text.split(|byte| *byte == 0).next().unwrap_or(&[]);
    crate::address::Ip::read(std::str::from_utf8(before_nul).ok()?).map(|address| address.bytes().to_vec())
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_identify(bytes: *const u8, length: usize, from_client: bool, is_datagram: bool, limit: usize) -> Found {
    identify(slice(bytes, length), from_client, is_datagram, limit)
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_occurs(pattern: *const u8, mask: *const u8, length: usize, first: i64, last: i64, data: *const u8, data_length: usize) -> bool {
    let (Ok(first), Ok(last)) = (usize::try_from(first), usize::try_from(last)) else { return false };
    occurs(slice(pattern, length), slice(mask, length), first, last, slice(data, data_length))
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Line {
    sid: i64,
    priority: i64,
    first_length: usize,
    second_length: usize,
    problem: u8,
    action: Action,
    transport: Transport,
    direction: Direction,
    ignores_flow: bool,
    state: State,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawPacket {
    source: *const u8,
    source_length: usize,
    destination: *const u8,
    destination_length: usize,
    payload: *const u8,
    payload_length: usize,
    source_port: u16,
    destination_port: u16,
    icmp_type: i16,
    icmp_code: i16,
    transport: u8,
    direction: u8,
    state: u8,
}

unsafe fn packet<'a>(raw: &RawPacket) -> Packet<'a> {
    Packet {
        transport: match raw.transport { 1 => Transport::Tcp, 2 => Transport::Udp, 3 => Transport::Icmp, _ => Transport::Other },
        source: Address::from_bytes(slice(raw.source, raw.source_length)),
        destination: Address::from_bytes(slice(raw.destination, raw.destination_length)),
        source_port: raw.source_port,
        destination_port: raw.destination_port,
        icmp_type: u8::try_from(raw.icmp_type).ok(),
        icmp_code: u8::try_from(raw.icmp_code).ok(),
        direction: match raw.direction { 1 => Direction::ToServer, 2 => Direction::ToClient, _ => Direction::Unknown },
        state: match raw.state { 1 => State::Established, 2 => State::NotEstablished, _ => State::Unknown },
        payload: slice(raw.payload, raw.payload_length),
    }
}

#[no_mangle]
pub extern "C" fn engf_inspect_signatures_new() -> *mut Signatures {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_signatures_free(signatures: *mut Signatures) {
    if !signatures.is_null() {
        drop(Box::from_raw(signatures));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_signatures_add(signatures: *mut Signatures, line: *const u8, starts: *const u8, length: usize, text: *mut u8) -> Line {
    let starts = if starts.is_null() { &[] } else { slice(starts, length) };
    let mut read = Line { sid: 0, priority: 0, first_length: 0, second_length: 0, problem: 0, action: Action::Alert, transport: Transport::Other,
                          direction: Direction::Unknown, ignores_flow: false, state: State::Unknown };
    let (first, second) = match parse(Characters::new(slice(line, length), starts)) {
        Ok((signature, info)) => {
            if let Some(signatures) = signatures.as_mut() {
                signatures.add(signature);
            }
            read = Line { sid: info.sid, priority: info.priority, action: info.action, transport: info.transport, direction: info.direction,
                          ignores_flow: info.ignores_flow, state: info.state, ..read };
            (info.message, info.class)
        }
        Err(refused) => {
            read.problem = refused.problem as u8;
            (refused.what, refused.value)
        }
    };
    let room = slice_mut(text, length);
    for (to, byte) in room.iter_mut().zip(first.iter().chain(&second)) {
        *to = *byte;
    }
    read.first_length = first.len().min(length);
    read.second_length = second.len().min(length.saturating_sub(read.first_length));
    read
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_signatures_match(signatures: *const Signatures, index: usize, raw: *const RawPacket, gathers_pairs: bool) -> bool {
    let (Some(signatures), Some(raw)) = (signatures.as_ref(), raw.as_ref()) else { return false };
    signatures.matches(index, &packet(raw), gathers_pairs)
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_signatures_scan(signatures: *const Signatures, raw: *const RawPacket, is_distinct: bool, out: *mut u32, capacity: usize) -> usize {
    let (Some(signatures), Some(raw)) = (signatures.as_ref(), raw.as_ref()) else { return 0 };
    signatures.scan(&packet(raw), is_distinct, slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_inspect_signatures_inconclusive(signatures: *const Signatures) -> u64 {
    signatures.as_ref().map_or(0, Signatures::inconclusive)
}
