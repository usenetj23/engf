
use super::{slice, slice_mut};
use crate::alerts::custom::CustomRules;
use crate::alerts::known::{is_shared, Providers};
use crate::alerts::names::{generated, Generated};
use crate::alerts::presence::{Presence, Window};
use crate::alerts::{budget, evaluate, features, Known};
use crate::blocked::Address;
use crate::forest::{Limits, Point};
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::words::Domains;

fn boxed<T>(value: Option<T>) -> *mut T {
    value.map_or(std::ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_providers_new(bytes: *const u8, length: usize) -> *mut Providers {
    boxed(Providers::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_providers_free(providers: *mut Providers) {
    if !providers.is_null() {
        drop(unsafe { Box::from_raw(providers) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_provider(providers: *const Providers, suffixes: *const PublicSuffixes, host: *const u8, length: usize) -> u32 {
    let (providers, suffixes, host) = unsafe { (providers.as_ref(), suffixes.as_ref(), slice(host, length)) };
    providers.zip(suffixes).and_then(|(providers, suffixes)| providers.find(host, suffixes)).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_is_ai_client(providers: *const Providers, program: *const u8, length: usize) -> bool {
    let (providers, program) = unsafe { (providers.as_ref(), slice(program, length)) };
    providers.is_some_and(|providers| providers.is_client(program))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_is_shared_address(address: *const u8, length: usize) -> bool {
    Address::from_bytes(unsafe { slice(address, length) }).is_some_and(is_shared)
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_generated(
    cloud: *const Domains, suffixes: *const PublicSuffixes, name: *const u8, length: usize, out: *mut Generated,
) -> bool {
    let (cloud, suffixes, name, out) = unsafe { (cloud.as_ref(), suffixes.as_ref(), slice(name, length), out.as_mut()) };
    let Some(found) = cloud.zip(suffixes).and_then(|(cloud, suffixes)| generated(name, cloud, suffixes)) else { return false };
    if let Some(out) = out {
        *out = found;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_features(sent: u64, received: u64, count: i64, first: f64, last: f64, port: u16, out: *mut Point) {
    if let Some(out) = unsafe { out.as_mut() } {
        *out = features(sent, received, count, first, last, port);
    }
}

#[no_mangle]
pub extern "C" fn engf_alerts_outlier_budget(count: usize, share: f64, most: u32) -> u32 {
    budget(count, share, most)
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_evaluate(
    bytes: *const u8, length: usize, cloud: *const Domains, providers: *const Providers, suffixes: *const PublicSuffixes, limits: *const Limits, share: f64,
) -> *mut Block {
    let (bytes, cloud, providers, suffixes, limits) = unsafe { (slice(bytes, length), cloud.as_ref(), providers.as_ref(), suffixes.as_ref(), limits.as_ref()) };
    let (Some(cloud), Some(providers), Some(suffixes), Some(limits)) = (cloud, providers, suffixes, limits) else { return std::ptr::null_mut() };
    boxed(evaluate(bytes, &Known { cloud, providers, suffixes, limits: *limits, share }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_rules_new(bytes: *const u8, length: usize) -> *mut CustomRules {
    boxed(CustomRules::read(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_rules_free(rules: *mut CustomRules) {
    if !rules.is_null() {
        drop(unsafe { Box::from_raw(rules) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_rules_first(rules: *const CustomRules, connection: *const u8, length: usize) -> i64 {
    let (rules, connection) = unsafe { (rules.as_ref(), slice(connection, length)) };
    rules.and_then(|rules| rules.first(connection)).flatten().and_then(|place| i64::try_from(place).ok()).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn engf_alerts_presence_new(fewest_bytes: u64, cooldown: f64) -> *mut Presence {
    Box::into_raw(Box::new(Presence::new(fewest_bytes, cooldown)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_free(presence: *mut Presence) {
    if !presence.is_null() {
        drop(unsafe { Box::from_raw(presence) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_record(presence: *mut Presence, window: Window, retention: f64) {
    if let Some(presence) = unsafe { presence.as_mut() } {
        presence.record(window, retention);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_prune(presence: *mut Presence, before: f64) {
    if let Some(presence) = unsafe { presence.as_mut() } {
        presence.prune(before);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_reset(presence: *mut Presence, program: *const u8, length: usize) {
    let (presence, name) = unsafe { (presence.as_mut(), slice(program, length)) };
    if let Some(presence) = presence {
        presence.reset((!program.is_null()).then_some(name));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_windows(presence: *const Presence, out: *mut Window, capacity: usize, reported: *mut usize) -> usize {
    let (presence, out, reported) = unsafe { (presence.as_ref(), slice_mut(out, capacity), reported.as_mut()) };
    let Some(presence) = presence else { return 0 };
    for (slot, window) in out.iter_mut().zip(presence.windows()) {
        *slot = *window;
    }
    if let Some(reported) = reported {
        *reported = presence.reported();
    }
    presence.windows().len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_alerts_presence_uploads(presence: *mut Presence, bytes: *const u8, length: usize, now: f64) -> *mut Block {
    let (presence, bytes) = unsafe { (presence.as_mut(), slice(bytes, length)) };
    boxed(presence.and_then(|presence| presence.uploads(bytes, now)))
}
