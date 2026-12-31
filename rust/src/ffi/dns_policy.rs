
use super::{slice, slice_mut};
use crate::address::Ip;
use crate::dns::Address;
use crate::dns_commands::{self, Judgement};
use crate::dns_policy::{is_answer_to, Decision, Filling, Policy, Refusal};
use crate::dns_servers::{self, Choice, Routes, Transport};
use crate::pcap::block::Block;
use std::ptr::null_mut;

unsafe fn text<'a>(bytes: *const u8, length: usize) -> &'a str {
    std::str::from_utf8(slice(bytes, length)).unwrap_or_default()
}

fn ips(addresses: &[Address]) -> Vec<Ip> {
    addresses.iter().filter_map(|address| Ip::from_bytes(address.bytes.get(..address.length)?)).collect()
}

fn put(from: &[Ip], out: &mut [Address]) -> usize {
    for (to, ip) in out.iter_mut().zip(from) {
        *to = Address { bytes: [0; 16], length: ip.bytes().len() };
        for (place, byte) in to.bytes.iter_mut().zip(ip.bytes()) {
            *place = *byte;
        }
    }
    from.len()
}

fn refusal(action: u8, addresses: &[Address]) -> Refusal {
    match action {
        1 => Refusal::NoData,
        2 => Refusal::with(ips(addresses)),
        _ => Refusal::NoName,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_new(action: u8, addresses: *const Address, count: usize, kinds: *const u16, kind_count: usize) -> *mut Policy {
    Box::into_raw(Box::new(Policy::new(refusal(action, slice(addresses, count)), slice(kinds, kind_count))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_copy(policy: *const Policy) -> *mut Policy {
    policy.as_ref().map_or(null_mut(), |policy| Box::into_raw(Box::new(policy.clone())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_free(policy: *mut Policy) {
    if !policy.is_null() {
        drop(Box::from_raw(policy));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_open(policy: *mut Policy, action: u8, addresses: *const Address, count: usize) -> i32 {
    let Some(policy) = policy.as_mut() else { return -1 };
    let answer = (action != 3).then(|| refusal(action, slice(addresses, count)));
    match policy.open(answer) {
        Some(Filling::Refusing(number)) => number.into(),
        Some(Filling::Reporting(number)) => i32::from(number) | REPORTING,
        Some(Filling::Own) | None => -1,
    }
}

const REPORTING: i32 = 1 << 16;

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_add(policy: *mut Policy, list: i32, name: *const u8, length: usize) -> bool {
    let (Some(policy), Ok(number)) = (policy.as_mut(), u16::try_from(list & !REPORTING)) else { return false };
    let filling = if list & REPORTING != 0 { Filling::Reporting(number) } else if number == 0 { Filling::Own } else { Filling::Refusing(number) };
    policy.add(text(name, length), filling)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_finish(policy: *mut Policy) {
    if let Some(policy) = policy.as_mut() {
        policy.finish();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_add_hosts(policy: *mut Policy, profile: *const u8, profile_length: usize, line: *const u8, length: usize) {
    if let Some(policy) = policy.as_mut() {
        policy.add_hosts(text(profile, profile_length), text(line, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_set(
    policy: *mut Policy, profile: *const u8, profile_length: usize, name: *const u8, length: usize, addresses: *const Address, count: usize, is_bounded: bool,
) -> bool {
    let Some(policy) = policy.as_mut() else { return false };
    policy.set_override(text(profile, profile_length), text(name, length), ips(slice(addresses, count)), is_bounded)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_overrides(policy: *const Policy, profile: *const u8, profile_length: usize) -> *mut Block {
    let own: Vec<_> = policy.as_ref().into_iter().flat_map(|policy| policy.overrides(text(profile, profile_length))).collect();
    let mut block = Block::default();
    block.list(&own, |block, (name, addresses)| {
        block.text(name);
        block.list(addresses, |block, address| block.text(address.bytes()));
    });
    Box::into_raw(Box::new(block))
}

#[repr(C)]
#[derive(Default)]
pub struct PolicyDecision {
    kind: u8,
    action: u8,
    matched: usize,
    addresses: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_decide(
    policy: *const Policy, profile: *const u8, profile_length: usize, name: *const u8, length: usize, record: i32, out: *mut Address, room: usize,
) -> PolicyDecision {
    let Some(policy) = policy.as_ref() else { return PolicyDecision::default() };
    let out = slice_mut(out, room);
    match policy.decide(text(profile, profile_length), text(name, length), u16::try_from(record).ok()) {
        Decision::Forward => PolicyDecision::default(),
        Decision::RefusedName(matched, Refusal::NoName) => PolicyDecision { kind: 1, matched, ..Default::default() },
        Decision::RefusedName(matched, Refusal::NoData) => PolicyDecision { kind: 1, action: 1, matched, ..Default::default() },
        Decision::RefusedName(matched, Refusal::Addresses(own)) => PolicyDecision { kind: 1, action: 2, matched, addresses: put(own, out) },
        Decision::RefusedKind => PolicyDecision { kind: 2, ..Default::default() },
        Decision::Own(own) => PolicyDecision { kind: 3, addresses: put(own, out), ..Default::default() },
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_reported(
    policy: *const Policy, profile: *const u8, profile_length: usize, name: *const u8, length: usize, list: *mut u16,
) -> usize {
    let found = policy.as_ref().and_then(|policy| policy.reported(text(profile, profile_length), text(name, length)));
    let Some((number, matched)) = found else { return 0 };
    if let Some(list) = list.as_mut() {
        *list = number;
    }
    matched
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_policy_fits(record: i32, address: *const u8, length: usize) -> bool {
    Ip::from_bytes(slice(address, length)).is_some_and(|address| is_answer_to(u16::try_from(record).ok(), &address))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_server_read(line: *const u8, length: usize) -> *mut Block {
    let Some(line) = dns_servers::read_line(text(line, length)) else { return null_mut() };
    let mut block = Block::default();
    block.u8(line.transport as u8);
    block.u16(line.port);
    block.text(line.server);
    block.list(&line.addresses, |block, address| block.text(address));
    Box::into_raw(Box::new(block))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_server_is_usable(
    transport: u8, host: *const u8, host_length: usize, port: u16, addresses: *const u8, addresses_length: usize, count: usize,
) -> bool {
    let transport = match transport { 0 => Transport::Plain, 1 => Transport::Tls, 2 => Transport::Https, _ => Transport::Quic };
    let addresses: Vec<&str> = if count == 0 { Vec::new() } else { text(addresses, addresses_length).split('\n').collect() };
    addresses.len() == count && dns_servers::is_usable(transport, text(host, host_length), port, &addresses)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_server_is_url(url: *const u8, length: usize) -> bool {
    dns_servers::is_url(text(url, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_server_choice(line: *const u8, length: usize, is_domain: bool) -> *mut Block {
    let Some((key, servers)) = dns_servers::read_choice(text(line, length), is_domain) else { return null_mut() };
    let mut block = Block::default();
    block.text(key);
    block.text(servers);
    Box::into_raw(Box::new(block))
}

#[no_mangle]
pub extern "C" fn engf_dns_routes_new(has_configured: bool, network_until: f64) -> *mut Routes {
    Box::into_raw(Box::new(Routes::new(has_configured, Some(network_until).filter(|until| !until.is_nan()))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_routes_free(routes: *mut Routes) {
    if !routes.is_null() {
        drop(Box::from_raw(routes));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_routes_add(routes: *mut Routes, kind: u8, key: *const u8, length: usize, place: usize) {
    let (Some(routes), key) = (routes.as_mut(), text(key, length)) else { return };
    match kind {
        0 => routes.add_server_name(key),
        1 => routes.add_domain(key, place),
        _ => routes.add_application(key, place),
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_routes_choose(
    routes: *const Routes, name: *const u8, name_length: usize, application: *const u8, application_length: usize, now: f64, place: *mut usize,
) -> u8 {
    let Some(routes) = routes.as_ref() else { return 0 };
    let name = (!name.is_null()).then(|| text(name, name_length));
    let application = (!application.is_null()).then(|| text(application, application_length));
    let (code, found) = match routes.choose(name, application, now) {
        Choice::Original => (0, 0),
        Choice::Configured => (1, 0),
        Choice::Domain(place) => (2, place),
        Choice::Application(place) => (3, place),
    };
    if let Some(place) = place.as_mut() {
        *place = found;
    }
    code
}

#[no_mangle]
pub extern "C" fn engf_dns_is_lookup(is_udp: bool, port: u16, is_outgoing: bool) -> bool {
    dns_servers::is_lookup(is_udp, port, is_outgoing)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_is_system_resolver(path: *const u8, length: usize, is_apple_system: bool) -> bool {
    dns_servers::is_system_resolver(text(path, length), is_apple_system)
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_is_command(words: *const u8, length: usize) -> bool {
    dns_commands::is_command(text(words, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_texts(answer: *const u8, length: usize) -> *mut Block {
    let Some(texts) = dns_commands::texts(slice(answer, length)) else { return null_mut() };
    let mut block = Block::default();
    block.list(&texts, |block, text| block.text(text));
    Box::into_raw(Box::new(block))
}

#[no_mangle]
pub unsafe extern "C" fn engf_dns_withheld(record: u16, answer: *const u8, length: usize) -> *mut Block {
    let command = match dns_commands::judge(record, slice(answer, length)) {
        Judgement::Fine => return null_mut(),
        Judgement::Unreadable => None,
        Judgement::Command(text) => Some(text),
    };
    let mut block = Block::default();
    block.optional(command, |block, text| block.text(text));
    Box::into_raw(Box::new(block))
}
