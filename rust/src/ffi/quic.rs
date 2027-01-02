
use super::tls::answer;
use super::{slice, slice_mut};
use crate::quic::{self, HelloReader};

#[repr(C)]
pub struct QuicInitial {
    id: usize,
    id_length: usize,
    number: usize,
    end: usize,
    is_v2: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_quic_initial(datagram: *const u8, length: usize, at: usize, out: *mut QuicInitial) -> bool {
    let (Some(packet), Some(out)) = (quic::initial(slice(datagram, length), at), out.as_mut()) else { return false };
    *out = QuicInitial { id: packet.id.start, id_length: packet.id.len(), number: packet.number, end: packet.end, is_v2: packet.is_v2 };
    true
}

#[no_mangle]
pub extern "C" fn engf_quic_hello_new() -> *mut HelloReader {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_quic_hello_copy(reader: *const HelloReader) -> *mut HelloReader {
    Box::into_raw(Box::new(reader.as_ref().cloned().unwrap_or_default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_quic_hello_free(reader: *mut HelloReader) {
    if !reader.is_null() {
        drop(Box::from_raw(reader));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_quic_hello_read(reader: *mut HelloReader, frames: *const u8, length: usize, out: *mut u8, room: usize) -> isize {
    reader.as_mut().map_or(0, |reader| answer(reader.read(slice(frames, length)), slice_mut(out, room)))
}
