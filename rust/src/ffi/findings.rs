
use super::slice;
use crate::findings::attack::{Engine, Pass};
use crate::findings::chain::{Correlator, Limits};
use crate::findings::lookups::{Known, Lookup, Lookups};
use crate::findings::notices::Logins;
use crate::findings::spoof::{Neighbour, Spoofing};
use crate::alerts::known::Providers;
use crate::findings::uploads::{Row, Uploads};
use crate::findings::window;
use crate::findings::{advice, answer, moves, Finding};
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::wire::Reader;
use crate::words::Domains;
use std::ptr::null_mut;

fn hand_out(block: Option<Block>) -> *mut Block {
    block.map_or(null_mut(), |block| Box::into_raw(Box::new(block)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_findings_ask(question: u8, block: *const u8, length: usize) -> *mut Block {
    hand_out(answer(question, unsafe { slice(block, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_findings_window(
    block: *const u8, length: usize, providers: *const Providers, suffixes: *const PublicSuffixes, doh: *const Domains,
) -> *mut Block {
    let (block, providers, suffixes, doh) = unsafe { (slice(block, length), providers.as_ref(), suffixes.as_ref(), doh.as_ref()) };
    let (Some(providers), Some(suffixes)) = (providers, suffixes) else { return null_mut() };
    hand_out(window::evaluate(block, &window::Known { providers, suffixes, doh }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_findings_advice(block: *const u8, length: usize, suffixes: *const PublicSuffixes) -> *mut Block {
    let (block, suffixes) = unsafe { (slice(block, length), suffixes.as_ref()) };
    hand_out(suffixes.and_then(|suffixes| advice::advise(&mut Reader::new(block), suffixes)))
}

#[no_mangle]
pub extern "C" fn engf_chain_new(window: f64, families: usize, pause: f64) -> *mut Correlator {
    Box::into_raw(Box::new(Correlator::new(Limits { window, families, pause })))
}

#[no_mangle]
pub unsafe extern "C" fn engf_chain_copy(chain: *const Correlator) -> *mut Correlator {
    unsafe { chain.as_ref() }.map_or(null_mut(), |chain| Box::into_raw(Box::new(chain.clone())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_chain_free(chain: *mut Correlator) {
    if !chain.is_null() {
        drop(unsafe { Box::from_raw(chain) });
    }
}

#[repr(C)]
#[derive(Default)]
pub struct ChainCounts {
    subjects: usize,
    fired: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_chain_counts(chain: *const Correlator) -> ChainCounts {
    unsafe { chain.as_ref() }.map_or_else(ChainCounts::default, |chain| ChainCounts { subjects: chain.subjects(), fired: chain.fired() })
}

#[no_mangle]
pub unsafe extern "C" fn engf_chain_observe(chain: *mut Correlator, block: *const u8, length: usize, now: f64) -> *mut Block {
    let (chain, block) = unsafe { (chain.as_mut(), slice(block, length)) };
    let r = &mut Reader::new(block);
    let (Some(chain), Some(finding), Some(message)) = (chain, Finding::read(r), r.bytes()) else { return null_mut() };
    hand_out(chain.observe(&finding, String::from_utf8_lossy(message).into_owned(), now).map(|found| {
        let mut out = Block::default();
        found.write(&mut out);
        out
    }))
}

#[no_mangle]
pub extern "C" fn engf_attack_new() -> *mut Engine {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_attack_free(engine: *mut Engine) {
    if !engine.is_null() {
        drop(unsafe { Box::from_raw(engine) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_attack_pass(engine: *mut Engine, block: *const u8, length: usize, pass: Pass) -> *mut Block {
    let (engine, block) = unsafe { (engine.as_mut(), slice(block, length)) };
    hand_out(engine.zip(moves::read(block)).map(|(engine, (_, rows))| engine.tell(&rows, pass)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_attack_forget_connections(engine: *mut Engine, keys: *const u64, count: usize) {
    let (engine, some) = unsafe { (engine.as_mut(), slice(keys, count)) };
    match engine {
        Some(engine) if keys.is_null() => engine.forget_all(),
        Some(engine) => engine.forget(some),
        None => {}
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_attack_skip(engine: *mut Engine, key: u64, count: i64) {
    if let Some(engine) = unsafe { engine.as_mut() } {
        engine.skip(key, count);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_attack_connections(engine: *const Engine) -> usize {
    unsafe { engine.as_ref() }.map_or(0, Engine::connections)
}

#[no_mangle]
pub extern "C" fn engf_spoofing_new() -> *mut Spoofing {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_spoofing_free(spoofing: *mut Spoofing) {
    if !spoofing.is_null() {
        drop(unsafe { Box::from_raw(spoofing) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_spoofing_neighbours(spoofing: *mut Spoofing, block: *const u8, length: usize) -> *mut Block {
    let (spoofing, block) = unsafe { (spoofing.as_mut(), slice(block, length)) };
    hand_out(spoofing.zip(Reader::new(block).list(Neighbour::read)).map(|(spoofing, all)| {
        let mut out = Block::default();
        out.list(&spoofing.neighbours(&all), |out, changed| changed.write(out));
        out
    }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_spoofing_wifi(spoofing: *mut Spoofing, block: *const u8, length: usize) -> *mut Block {
    let (spoofing, block) = unsafe { (spoofing.as_mut(), slice(block, length)) };
    let r = &mut Reader::new(block);
    let (Some(spoofing), Some(name), Some(point)) = (spoofing, r.bytes(), r.bytes()) else { return null_mut() };
    hand_out(spoofing.wifi(&String::from_utf8_lossy(name), &String::from_utf8_lossy(point)).map(|twin| {
        let mut out = Block::default();
        for text in [&twin.name, &twin.known, &twin.seen] {
            out.text(text);
        }
        out
    }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_spoofing_forget_addresses(spoofing: *mut Spoofing) {
    if let Some(spoofing) = unsafe { spoofing.as_mut() } {
        spoofing.forget_addresses();
    }
}

#[no_mangle]
pub extern "C" fn engf_uploads_new() -> *mut Uploads {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_uploads_free(uploads: *mut Uploads) {
    if !uploads.is_null() {
        drop(unsafe { Box::from_raw(uploads) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_uploads_begin(uploads: *mut Uploads, block: *const u8, length: usize, now: f64) {
    let (uploads, block) = unsafe { (uploads.as_mut(), slice(block, length)) };
    if let Some((uploads, saved)) = uploads.zip(Reader::new(block).list(Row::read)) {
        uploads.begin(&saved, now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_uploads_observe(uploads: *mut Uploads, block: *const u8, length: usize, now: f64) -> *mut Block {
    let (uploads, block) = unsafe { (uploads.as_mut(), slice(block, length)) };
    hand_out(uploads.zip(Reader::new(block).list(Row::read)).map(|(uploads, rows)| {
        let mut out = Block::default();
        out.list(&uploads.observe(&rows, now), |out, (place, bytes)| {
            out.u32(*place);
            out.u64(*bytes);
        });
        out
    }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_uploads_forget(uploads: *mut Uploads, keys: *const u64, count: usize) {
    let (uploads, some) = unsafe { (uploads.as_mut(), slice(keys, count)) };
    match uploads {
        Some(uploads) if keys.is_null() => uploads.forget_all(),
        Some(uploads) => uploads.forget(some),
        None => {}
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_uploads_count(uploads: *const Uploads) -> usize {
    unsafe { uploads.as_ref() }.map_or(0, Uploads::count)
}

#[no_mangle]
pub extern "C" fn engf_dns_watch_new() -> *mut Lookups {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_watch_free(lookups: *mut Lookups) {
    if !lookups.is_null() {
        drop(unsafe { Box::from_raw(lookups) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_watch_observe(
    lookups: *mut Lookups, block: *const u8, length: usize, now: f64, edges: *const Domains, suffixes: *const PublicSuffixes,
) -> *mut Block {
    let (lookups, block, edges, suffixes) = unsafe { (lookups.as_mut(), slice(block, length), edges.as_ref(), suffixes.as_ref()) };
    let (Some(lookups), Some(edges), Some(suffixes), Some(asked)) = (lookups, edges, suffixes, Reader::new(block).list(Lookup::read)) else { return null_mut() };
    let mut out = Block::default();
    out.list(&lookups.observe(&asked, now, &Known { edges, suffixes }), |out, found| found.write(out));
    hand_out(Some(out))
}

#[no_mangle]
pub extern "C" fn engf_logins_new() -> *mut Logins {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_logins_free(logins: *mut Logins) {
    if !logins.is_null() {
        drop(unsafe { Box::from_raw(logins) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_logins_record(logins: *mut Logins, address: *const u8, length: usize, at: f64, count: i64) -> i64 {
    let (logins, address) = unsafe { (logins.as_mut(), slice(address, length)) };
    logins.map_or(count, |logins| logins.record(&String::from_utf8_lossy(address), at, count))
}
