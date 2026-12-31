
use super::{give, slice, slice_mut};
use crate::dns::{self, Address, Entry, Fault, Summary};

#[repr(C)]
pub struct DnsFault {
    kind: u32,
    first: usize,
    second: usize,
}

impl From<Option<Fault>> for DnsFault {
    fn from(fault: Option<Fault>) -> Self {
        let (kind, first, second) = match fault {
            None => (0, 0, 0),
            Some(Fault::TooShort(seen)) => (1, seen, 0),
            Some(Fault::Oversized(seen)) => (2, seen, 0),
            Some(Fault::Truncated { at, needs }) => (3, at, needs),
            Some(Fault::ReservedLabel(byte)) => (4, byte.into(), 0),
            Some(Fault::LabelTooLong(seen)) => (5, seen, 0),
            Some(Fault::PointerLoop { at, target }) => (6, at, target),
            Some(Fault::NameTooLong(seen)) => (7, seen, 0),
            Some(Fault::TooManyLabels(seen)) => (8, seen, 0),
            Some(Fault::EmbeddedDot) => (9, 0, 0),
            Some(Fault::NoQuestion) => (10, 0, 0),
            Some(Fault::EmptyLabel) => (11, 0, 0),
            Some(Fault::TrailingBytes(seen)) => (12, seen, 0),
            Some(Fault::RecordTooLarge(seen)) => (13, seen, 0),
            Some(Fault::TooManyQuestions(seen)) => (14, seen, 0),
        };
        Self { kind, first, second }
    }
}

#[repr(C)]
pub struct DnsMessage {
    id: u16,
    flags: u16,
    questions: usize,
    entries: usize,
    text: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_read(
    bytes: *const u8, length: usize, message: *mut DnsMessage, entries: *mut Entry, entry_room: usize, text: *mut u8, text_room: usize,
) -> DnsFault {
    match dns::read(slice(bytes, length)) {
        Err(fault) => Some(fault).into(),
        Ok(found) => {
            if let Some(message) = message.as_mut() {
                *message = DnsMessage {
                    id: found.id,
                    flags: found.flags,
                    questions: found.questions,
                    entries: give(&found.entries, slice_mut(entries, entry_room)),
                    text: give(&found.text, slice_mut(text, text_room)),
                };
            }
            None.into()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_write(
    id: u16, flags: u16, questions: usize, entries: *const Entry, entry_count: usize, text: *const u8, text_length: usize, out: *mut u8,
    room: usize, written: *mut usize,
) -> DnsFault {
    match dns::write(id, flags, questions, slice(entries, entry_count), slice(text, text_length)) {
        Err(fault) => Some(fault).into(),
        Ok(message) => {
            if let Some(written) = written.as_mut() {
                *written = give(&message, slice_mut(out, room));
            }
            None.into()
        }
    }
}

#[no_mangle]
pub extern "C" fn engf_dns_reply_flags(query: u16, code: u8) -> u16 {
    dns::reply_flags(query, code)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_query(bytes: *const u8, length: usize, id: *mut u16, name: *mut u8, room: usize) -> usize {
    let Some((own, found)) = dns::query(slice(bytes, length)) else { return 0 };
    if let Some(id) = id.as_mut() {
        *id = own;
    }
    give(found.as_bytes(), slice_mut(name, room))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_answers(
    bytes: *const u8, length: usize, id: *mut u16, name: *mut u8, name_room: usize, name_length: *mut usize, addresses: *mut Address, room: usize,
) -> usize {
    let Some(found) = dns::answers(slice(bytes, length)) else { return 0 };
    if let Some(id) = id.as_mut() {
        *id = found.id;
    }
    if let Some(name_length) = name_length.as_mut() {
        *name_length = give(found.name.as_bytes(), slice_mut(name, name_room));
    }
    give(&found.addresses, slice_mut(addresses, room))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_aliases(bytes: *const u8, length: usize, out: *mut u8, room: usize) -> usize {
    give(dns::aliases(slice(bytes, length)).join("\n").as_bytes(), slice_mut(out, room))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_summary(bytes: *const u8, length: usize, summary: *mut Summary, places: *mut usize, room: usize) -> isize {
    let Some((found, ttls)) = dns::summary(slice(bytes, length)) else { return -1 };
    if let Some(summary) = summary.as_mut() {
        *summary = found;
    }
    isize::try_from(give(&ttls, slice_mut(places, room))).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_is_answer(response: *const u8, response_length: usize, query: *const u8, query_length: usize) -> bool {
    dns::is_answer(slice(response, response_length), slice(query, query_length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_age(bytes: *mut u8, length: usize, places: *const usize, count: usize, elapsed: u32, remaining: u32) {
    dns::age(slice_mut(bytes, length), slice(places, count), elapsed, remaining);
}
