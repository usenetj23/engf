
use super::slice;
use crate::pcap::block::Block;
use crate::pcap::packet::Transport;
use crate::pcap::signals::{self, Judgement};
use crate::pcap::{layers, packets, sessions, summary};
use crate::tls;
use std::ffi::c_void;

fn hand_over(block: Block) -> *mut Block {
    Box::into_raw(Box::new(block))
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_block_free(block: *mut Block) {
    if !block.is_null() {
        drop(unsafe { Box::from_raw(block) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_block_length(block: *const Block) -> usize {
    unsafe { block.as_ref() }.map_or(0, |block| block.bytes().len())
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_block_copy(block: *const Block, out: *mut u8, capacity: usize) {
    if let Some(block) = unsafe { block.as_ref() }.filter(|_| !out.is_null()) {
        let count = block.bytes().len().min(capacity);
        unsafe { std::ptr::copy_nonoverlapping(block.bytes().as_ptr(), out, count) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_packets(bytes: *const u8, length: usize, most: i64) -> *mut Block {
    hand_over(packets(unsafe { slice(bytes, length) }, most))
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_summary(bytes: *const u8, length: usize, most_texts: usize, most_flows: usize) -> *mut Block {
    hand_over(summary::summarize(unsafe { slice(bytes, length) }, most_texts, most_flows))
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_sessions(bytes: *const u8, length: usize, steps: usize) -> *mut Block {
    hand_over(sessions::sessions(unsafe { slice(bytes, length) }, steps))
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_layers(bytes: *const u8, length: usize, link: u32) -> *mut Block {
    hand_over(layers::write(unsafe { slice(bytes, length) }, link))
}

pub type Judge = unsafe extern "C" fn(context: *mut c_void, payload: *const u8, length: usize, out: *mut Judgement) -> bool;

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_scan(bytes: *const u8, length: usize, most: usize, judge: Judge, context: *mut c_void) -> *mut Block {
    let bytes = unsafe { slice(bytes, length) };
    hand_over(signals::scan(bytes, most, |payload| {
        let mut out = Judgement { ja3: [0; 32], profile: u32::MAX };
        unsafe { judge(context, payload.as_ptr(), payload.len(), &mut out) }.then_some(out)
    }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_entropy(bytes: *const u8, length: usize) -> f64 {
    signals::entropy(unsafe { slice(bytes, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_looks_like_dns(bytes: *const u8, length: usize) -> bool {
    signals::looks_like_dns(unsafe { slice(bytes, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_mismatch(transport: u8, port: u16, from: i32, bytes: *const u8, length: usize) -> u8 {
    let transport = match transport {
        0 => Some(Transport::Tcp),
        1 => Some(Transport::Udp),
        _ => None,
    };
    signals::mismatch(transport, port, u16::try_from(from).ok(), unsafe { slice(bytes, length) }).map_or(0, |reason| reason as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_pcap_mining_marker(bytes: *const u8, length: usize) -> i32 {
    signals::mining_marker(unsafe { slice(bytes, length) }).map_or(-1, i32::from)
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_client_hello(payload: *const u8, length: usize) -> *mut Block {
    tls::ClientHello::parse(unsafe { slice(payload, length) }).map_or(std::ptr::null_mut(), |hello| hand_over(hello.write()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_server_hello(payload: *const u8, length: usize) -> i64 {
    tls::server_hello(unsafe { slice(payload, length) }).map_or(-1, |(version, cipher)| i64::from(version) << 16 | i64::from(cipher))
}

#[no_mangle]
pub unsafe extern "C" fn engf_tls_ja3_text(
    version: u16,
    ciphers: *const u16,
    cipher_count: usize,
    extensions: *const u16,
    extension_count: usize,
    curves: *const u16,
    curve_count: usize,
    points: *const u8,
    point_count: usize,
) -> *mut Block {
    let text = unsafe {
        tls::ja3(version, slice(ciphers, cipher_count), slice(extensions, extension_count), slice(curves, curve_count), slice(points, point_count))
    };
    let mut block = Block::default();
    block.text(text);
    hand_over(block)
}

#[no_mangle]
pub extern "C" fn engf_tls_is_grease(value: u16) -> bool {
    tls::is_grease(value)
}
