
use super::{give, slice, slice_mut};
use crate::pcap::block::Block;
use crate::tls::{self, ClientHello, NameReader, ServerName};

unsafe fn optional<'a>(text: *const u8, length: usize) -> Option<&'a str> {
    if text.is_null() { None } else { std::str::from_utf8(slice(text, length)).ok() }
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_posture(payload: *const u8, length: usize) -> i32 {
    ClientHello::parse(slice(payload, length)).map_or(-1, |hello| hello.posture().into())
}

#[no_mangle]
pub extern "C" fn engf_tls_is_weak_version(version: u16) -> bool {
    tls::is_weak_version(version)
}

#[no_mangle]
pub extern "C" fn engf_tls_weak_suite(suite: u16) -> u8 {
    tls::weak_suite(suite) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_record(payload: *const u8, length: usize) -> u8 {
    match slice(payload, length) {
        payload if tls::is_handshake(payload) => 2,
        payload if tls::is_record(payload) => 1,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_version_tag(version: u16, out: *mut u8, room: usize) -> usize {
    give(tls::version_tag(version).as_bytes(), slice_mut(out, room))
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_alpn_code(protocol: *const u8, length: usize, out: *mut u8, room: usize) -> usize {
    give(tls::alpn_code(optional(protocol, length)).as_bytes(), slice_mut(out, room))
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_names_address(name: *const u8, length: usize) -> bool {
    optional(name, length).is_some_and(tls::names_address)
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_ja4_lite(
    version: u16, ciphers: usize, extensions: usize, name: *const u8, name_length: usize, protocol: *const u8, protocol_length: usize,
) -> *mut Block {
    let mut block = Block::default();
    block.text(tls::ja4_lite(version, ciphers, extensions, optional(name, name_length), optional(protocol, protocol_length)));
    Box::into_raw(Box::new(block))
}

pub(super) fn answer(found: ServerName, out: &mut [u8]) -> isize {
    match found {
        ServerName::Name(name) => isize::try_from(give(name.as_bytes(), out)).unwrap_or(0),
        ServerName::Needs(bytes) => isize::try_from(bytes).map_or(0, isize::wrapping_neg),
        ServerName::None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_server_name(bytes: *const u8, length: usize, out: *mut u8, room: usize) -> isize {
    answer(tls::server_name(slice(bytes, length)), slice_mut(out, room))
}

#[no_mangle]
pub extern "C" fn engf_tls_names_new() -> *mut NameReader {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_names_copy(reader: *const NameReader) -> *mut NameReader {
    Box::into_raw(Box::new(reader.as_ref().cloned().unwrap_or_default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_names_free(reader: *mut NameReader) {
    if !reader.is_null() {
        drop(Box::from_raw(reader));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_names_read(reader: *mut NameReader, chunk: *const u8, length: usize, at: i64, out: *mut u8, room: usize) -> isize {
    reader.as_mut().map_or(0, |reader| answer(reader.read(slice(chunk, length), at), slice_mut(out, room)))
}
