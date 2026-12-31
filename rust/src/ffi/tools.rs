
use super::guard::give;
use super::{slice, slice_mut};
use crate::dns_cache::{Cache, Limits, Start};
use crate::exports::{stix, Finding};
use crate::latency::{figures, Figures};
use crate::links::{read_probes, Links, Status, Watch};
use crate::tools;
use crate::wire::Reader;

#[no_mangle]
pub unsafe extern "C" fn engf_tool(tool: u8, block: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (block, out) = unsafe { (slice(block, length), slice_mut(out, capacity)) };
    tools::run(tool, block).map_or(0, |answer| give(&answer, out))
}

pub type Hash = unsafe extern "C" fn(bytes: *const u8, length: usize, out: *mut u8);

#[no_mangle]
pub unsafe extern "C" fn engf_stix(
    block: *const u8, length: usize, now: *const u8, now_length: usize, hash: Option<Hash>, out: *mut u8, capacity: usize,
) -> usize {
    let (block, now, out) = unsafe { (slice(block, length), slice(now, now_length), slice_mut(out, capacity)) };
    let (Some(findings), Ok(now), Some(hash)) = (Reader::new(block).list(Finding::read), std::str::from_utf8(now), hash) else { return 0 };
    let digest = move |bytes: &[u8]| {
        let mut digest = [0; 32];
        unsafe { hash(bytes.as_ptr(), bytes.len(), digest.as_mut_ptr()) };
        digest
    };
    give(stix(&findings, now, &digest).as_bytes(), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_latency(samples: *const f64, count: usize, failures: usize) -> Figures {
    figures(unsafe { slice(samples, count) }, failures)
}

#[no_mangle]
pub extern "C" fn engf_links_new() -> *mut Links {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_links_free(links: *mut Links) {
    if !links.is_null() {
        drop(unsafe { Box::from_raw(links) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_links_watch(links: *mut Links, block: *const u8, length: usize) -> bool {
    let (links, block) = unsafe { (links.as_mut(), slice(block, length)) };
    let (Some(links), Some(watches)) = (links, Reader::new(block).list(Watch::read)) else { return false };
    links.watch(watches);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_links_take(links: *mut Links, block: *const u8, length: usize, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (links, block, out) = unsafe { (links.as_mut(), slice(block, length), slice_mut(out, capacity)) };
    let (Some(links), Some(probes)) = (links, read_probes(&mut Reader::new(block))) else { return 0 };
    give(&Status::write_all(&links.take(&probes, now)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_links_statuses(links: *const Links, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (links, out) = unsafe { (links.as_ref(), slice_mut(out, capacity)) };
    links.map_or(0, |links| give(&Status::write_all(&links.statuses(now)), out))
}

#[no_mangle]
pub extern "C" fn engf_dns_cache_new(limits: Limits) -> *mut Cache {
    Box::into_raw(Box::new(Cache::new(limits)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_cache_free(cache: *mut Cache) {
    if !cache.is_null() {
        drop(unsafe { Box::from_raw(cache) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_cache_clear(cache: *mut Cache) {
    if let Some(cache) = unsafe { cache.as_mut() } {
        cache.clear();
    }
}

#[repr(C)]
#[derive(Default)]
pub struct CacheState {
    entries: usize,
    bytes: usize,
    generation: u64,
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_cache_state(cache: *const Cache) -> CacheState {
    let state = |cache: &Cache| CacheState { entries: cache.count(), bytes: cache.byte_count(), generation: cache.generation() };
    unsafe { cache.as_ref() }.map(state).unwrap_or_default()
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_cache_find(
    cache: *mut Cache, key: *const u8, length: usize, id: u16, now: f64, server: *mut u32, out: *mut u8, capacity: usize,
) -> usize {
    let (cache, key, server, out) = unsafe { (cache.as_mut(), slice(key, length), server.as_mut(), slice_mut(out, capacity)) };
    let Some((reply, by)) = cache.and_then(|cache| cache.find(key, id.to_be_bytes(), now)) else { return 0 };
    if let Some(server) = server {
        *server = by;
    }
    give(&reply, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_cache_keep(
    cache: *mut Cache, key: *const u8, length: usize, question: usize, reply: *const u8, reply_length: usize, server: u32, generation: u64, now: f64,
) -> bool {
    let (cache, key, reply) = unsafe { (cache.as_mut(), slice(key, length), slice(reply, reply_length)) };
    let (Some(cache), Some(question)) = (cache, key.get(question..)) else { return false };
    cache.keep(key, question, reply, server, generation, now)
}

#[no_mangle]
pub extern "C" fn engf_dns_start(start: Start, base: f64, now: f64) -> u32 {
    start.server(base, now)
}

#[no_mangle]
pub extern "C" fn engf_dns_answered(mut start: Start, server: u32, tried_first: bool, now: f64) -> Start {
    start.answered(server, tried_first, now);
    start
}
