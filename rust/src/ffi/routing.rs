
use super::rules::Asked;
use super::slice;
use crate::routing::{allows_datagram, keeps_network, keeps_path, keeps_tunnel, plan, rewrites_datagram, tunnel, Decision, Networks, Path, Plan, Problem, Service, State, Target, Way};
use crate::rules::{Asked as Named, Exit, Judgement, Routed, Rules};
use crate::wire::Reader;
use std::ffi::{c_char, c_int, CString};

const UNREADABLE: u8 = 0;
const NOTHING: u8 = 1;
const FOUND: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AskedRoute {
    named: *const Asked,
    other: *const Asked,
    more: *const u8,
    more_length: usize,
}

unsafe fn ask<T>(rules: *const Rules, asked: *const AskedRoute, body: impl FnOnce(&Rules, &Named) -> Option<T>) -> Option<T> {
    unsafe {
        let (rules, asked) = (rules.as_ref()?, asked.as_ref()?);
        let named = Named { named: asked.named.as_ref()?.question(), other: asked.other.as_ref().map(|other| other.question()), more: slice(asked.more, asked.more_length) };
        body(rules, &named)
    }
}

fn read<T>(bytes: &[u8], body: impl FnOnce(&mut Reader) -> Option<T>) -> Option<T> {
    let mut r = Reader::new(bytes);
    body(&mut r).filter(|_| r.is_empty())
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_set_routes(rules: *mut Rules, bytes: *const u8, length: usize) -> bool {
    unsafe { rules.as_mut() }.is_some_and(|rules| rules.set_routes(unsafe { slice(bytes, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_route(rules: *const Rules, asked: *const AskedRoute, out: *mut Routed) -> u8 {
    let (found, out) = unsafe { (ask(rules, asked, Rules::find_route), out.as_mut()) };
    let (Some((is_other, found)), Some(out)) = (found, out) else { return UNREADABLE };
    out.is_other = is_other;
    give(found, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_judge(rules: *const Rules, asked: *const AskedRoute, out: *mut Judgement) -> bool {
    let (found, out) = unsafe { (ask(rules, asked, Rules::judge), out.as_mut()) };
    let (Some(found), Some(out)) = (found, out) else { return false };
    *out = found;
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_unknown_program_kill_switch(rules: *const Rules, asked: *const AskedRoute, out: *mut u32) -> u8 {
    let (found, out) = unsafe { (ask(rules, asked, Rules::kill_switch_of_unknown_program), out.as_mut()) };
    let (Some(found), Some(out)) = (found, out) else { return UNREADABLE };
    give(found, out)
}

fn give<T>(found: Option<T>, out: &mut T) -> u8 {
    let Some(found) = found else { return NOTHING };
    *out = found;
    FOUND
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_should_end(rules: *const Rules, asked: *const AskedRoute, opened: *const u8, length: usize) -> bool {
    let opened = read(unsafe { slice(opened, length) }, |r| Some((Decision::read(r)?, r.optional(|r| r.list(Reader::text))?)));
    let Some((old, wanted)) = opened else { return true };
    let wanted = wanted.map(|networks| networks.into_iter().collect());
    unsafe { ask(rules, asked, |rules, asked| rules.should_end(asked, &old, wanted.as_ref())) }.unwrap_or(true)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_denies_datagram(rules: *const Rules, asked: *const AskedRoute) -> bool {
    unsafe { ask(rules, asked, Rules::denies_datagram) }.unwrap_or(true)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_admits_rewrite(rules: *const Rules, asked: *const AskedRoute, target: *const u8, length: usize) -> bool {
    let target = read(unsafe { slice(target, length) }, Target::read);
    target.is_some_and(|target| unsafe { ask(rules, asked, |rules, asked| rules.admits_rewrite(asked, &target)) }.unwrap_or(false))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_admitted_exits(rules: *const Rules, asked: *const AskedRoute, exits: *const u8, length: usize, out: *mut bool, count: usize) -> bool {
    let exits = read(unsafe { slice(exits, length) }, |r| r.list(Exit::read)).filter(|exits| exits.len() == count && !out.is_null());
    let Some(found) = exits.and_then(|exits| unsafe { ask(rules, asked, |rules, asked| rules.admitted_exits(asked, &exits)) }) else { return false };
    unsafe { std::slice::from_raw_parts_mut(out, count) }.iter_mut().zip(found).for_each(|(out, is_admitted)| *out = is_admitted);
    true
}


extern "C" {
    fn inet_aton(text: *const c_char, address: *mut u32) -> c_int;
}

pub fn reads_as_number(host: &str) -> bool {
    let text = CString::new(host.split('\0').next().unwrap_or_default()).unwrap_or_default();
    let mut address = 0;
    unsafe { inet_aton(text.as_ptr(), &mut address) != 0 }
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_problem(bytes: *const u8, length: usize) -> u8 {
    read(unsafe { slice(bytes, length) }, Target::read).map_or(Problem::Unknown, |target| target.problem()) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_carries(bytes: *const u8, length: usize, transport: u8) -> bool {
    read(unsafe { slice(bytes, length) }, Target::read).is_some_and(|target| target.carries(transport))
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_plan(bytes: *const u8, length: usize) -> Plan {
    let given = read(unsafe { slice(bytes, length) }, |r| Some((r.optional(Decision::read)?, State::read(r)?)));
    given.map_or(Plan::of(Way::Block), |(decision, state)| plan(decision.as_ref(), &state))
}

const ALLOWS: u8 = 0;
const REWRITES: u8 = 1;
const KEEPS_PATH: u8 = 2;

#[no_mangle]
pub unsafe extern "C" fn engf_route_datagram(question: u8, bytes: *const u8, length: usize) -> bool {
    let given = read(unsafe { slice(bytes, length) }, |r| {
        Some((Path::from_code(r.u8()?)?, r.optional(Decision::read)?, r.optional(Target::read)?, r.optional(Decision::read)?))
    });
    let Some((path, decision, relayed, opened_by)) = given else { return false };
    let (decision, relayed, opened_by) = (decision.as_ref(), relayed.as_ref(), opened_by.as_ref());
    match question {
        ALLOWS => allows_datagram(decision, relayed, opened_by),
        REWRITES => rewrites_datagram(decision, relayed),
        KEEPS_PATH => keeps_path(path, decision, relayed, opened_by),
        _ => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_tunnel(bytes: *const u8, length: usize) -> i64 {
    let given = read(unsafe { slice(bytes, length) }, |r| Some((r.optional(Reader::text)?, r.list(Service::read)?, r.list(Reader::text)?)));
    let found = given.and_then(|(id, services, up)| tunnel(&services, id.as_deref(), |name| up.iter().any(|other| **other == *name)));
    place(found)
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_network(bytes: *const u8, length: usize) -> i64 {
    let given = read(unsafe { slice(bytes, length) }, |r| Some((r.id()?, Networks::read(r)?, r.list(Reader::text)?)));
    place(given.and_then(|(id, networks, up)| networks.interface(&id, |name| up.iter().any(|other| **other == *name))))
}

fn place(found: Option<usize>) -> i64 {
    found.and_then(|place| i64::try_from(place).ok()).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_keeps_tunnel(bytes: *const u8, length: usize) -> bool {
    let given = read(unsafe { slice(bytes, length) }, |r| Some((r.optional(Target::read)?, r.text()?, r.text()?, r.optional(|r| r.list(Service::read))?)));
    given.is_some_and(|(relayed, id, interface, services)| keeps_tunnel(relayed.as_ref(), &id, &interface, services.as_deref()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_route_keeps_network(bytes: *const u8, length: usize) -> bool {
    let given = read(unsafe { slice(bytes, length) }, |r| Some((r.optional(Target::read)?, r.list(Reader::text)?, r.list(|r| Some((r.text()?, r.text()?)))?)));
    given.is_some_and(|(relayed, wanted, current)| keeps_network(relayed.as_ref(), &wanted, &current))
}

#[cfg(test)]
mod tests;
