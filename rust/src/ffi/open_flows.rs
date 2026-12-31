
use super::{slice, slice_mut};
use crate::address::Ip;
use crate::flow_ledger::{Seen, Step};
use crate::flow_readers::Reader;
use crate::open_flows::{Limits, Look, Moment, OpenFlows, Opening, Report};
use crate::udp_peers::Peer;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfFlowId {
    high: u64,
    low: u64,
}

impl EngfFlowId {
    pub(super) fn number(self) -> u128 {
        u128::from(self.high) << 64 | u128::from(self.low)
    }

    pub(super) const fn of(number: u128) -> Self {
        Self { high: (number >> 64) as u64, low: number as u64 }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfGoneFlow {
    id: EngfFlowId,
    tell: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfFlowPeer {
    address: *const u8,
    length: usize,
    pid: i32,
    port: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfFlowData {
    offset: i64,
    count: i64,
    outbound: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfFlowLimits {
    open: usize,
    idle_age: f64,
    closed: usize,
    peers: usize,
    peer_lifetime: f64,
    inspected: usize,
    queries: usize,
    refused: usize,
    held: usize,
    remembered: usize,
}

unsafe fn read(peer: *const EngfFlowPeer) -> Option<Peer> {
    let peer = unsafe { peer.as_ref() }?;
    let address = std::str::from_utf8(unsafe { slice(peer.address, peer.length) }).ok()?;
    Some(Peer { pid: peer.pid, address: Ip::read(address)?, port: peer.port })
}

#[no_mangle]
pub extern "C" fn engf_open_flows_new(limits: EngfFlowLimits) -> *mut OpenFlows {
    let EngfFlowLimits { open, idle_age, closed, peers, peer_lifetime, inspected, queries, refused, held, remembered } = limits;
    Box::into_raw(Box::new(OpenFlows::new(&Limits { open, idle_age, closed, peers, peer_lifetime, inspected, queries, refused, held, remembered })))
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_free(flows: *mut OpenFlows) {
    if !flows.is_null() {
        drop(unsafe { Box::from_raw(flows) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_step(flows: *mut OpenFlows, step: u8, id: EngfFlowId) -> bool {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return false };
    let id = id.number();
    match step {
        0 => flows.rules_changed(),
        1 => flows.judge(id),
        2 => return flows.cut(id),
        3 | 10 => return flows.drop_flow(id, step == 10),
        4 => return flows.is_open(id),
        7 => return flows.is_cut(id),
        8 => return flows.postpone(id),
        5 | 6 => return flows.counts(id, step == 6),
        9 => return flows.may_pass(id),
        11 | 12 => return flows.read(id, Reader::Inspection, step == 12),
        13 => return flows.read(id, Reader::Name, false),
        14 => return flows.read(id, Reader::Lookup, false),
        15 => flows.end_inspection(id),
        16 | 17 => return flows.name_read(id, step == 16),
        18 => {
            flows.set_late(id, false);
        }
        _ => {}
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_open(flows: *mut OpenFlows, id: EngfFlowId, peer: *const EngfFlowPeer, is_held: bool, now: f64, date: f64, clock: f64) -> u8 {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return Opening::Stale as u8 };
    flows.open(id.number(), unsafe { read(peer) }, is_held, Moment { now, date }, clock) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_admission(flows: *mut OpenFlows, step: u8, id: EngfFlowId, clock: f64) -> bool {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return false };
    let id = id.number();
    match step {
        0 => return flows.admit(id, clock),
        1 => return flows.awaits_proxy(id),
        2 => return flows.proxy_takes(id),
        3 => return flows.proxy_declines(id, clock),
        4 => flows.forget_admission(id),
        5 => return flows.has_admissions(),
        _ => {}
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_overdue(flows: *mut OpenFlows, clock: f64, out: *mut EngfFlowId, capacity: usize) -> usize {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return 0 };
    let out = unsafe { slice_mut(out, capacity) };
    let late = flows.overdue(clock, out.len());
    for (slot, id) in out.iter_mut().zip(&late) {
        *slot = EngfFlowId::of(*id);
    }
    late.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_start(flows: *mut OpenFlows, id: EngfFlowId, now: f64, outbound: bool) {
    if let Some(flows) = unsafe { flows.as_mut() } {
        flows.start(id.number(), now, outbound);
    }
}

fn code(step: Step) -> i64 {
    match step {
        Step::Pass(bytes) | Step::Linger(bytes) => i64::try_from(bytes).unwrap_or(i64::MAX),
        Step::LetGo => -1,
        Step::Drop => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_look(flows: *mut OpenFlows, id: EngfFlowId, data: EngfFlowData, now: f64, counts: bool) -> i64 {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return -1 };
    let seen = Seen { offset: data.offset, count: data.count, outbound: data.outbound };
    if counts {
        return code(flows.pass(id.number(), seen, now));
    }
    match flows.look(id.number(), seen, now) {
        Look::Step(step) => code(step),
        Look::Reader(reader) => (-3_i64).saturating_sub(i64::from(reader as u8)),
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_rest(flows: *mut OpenFlows, id: EngfFlowId, relays: bool) -> u8 {
    unsafe { flows.as_mut() }.and_then(|flows| flows.rest(id.number(), relays)).map_or(4, |rest| rest as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_lookup(flows: *mut OpenFlows, id: EngfFlowId, query: u16, name: *const u8, length: usize, answer: bool) -> bool {
    let (Some(flows), Ok(name)) = (unsafe { flows.as_mut() }, std::str::from_utf8(unsafe { slice(name, length) })) else { return false };
    if answer {
        return flows.answers(id.number(), query, name);
    }
    flows.asked(id.number(), query, name);
    false
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_reading(flows: *const OpenFlows, id: EngfFlowId) -> u16 {
    unsafe { flows.as_ref() }.map_or(0, |flows| flows.reading(id.number()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_report(flows: *mut OpenFlows, id: EngfFlowId, total_in: u64, total_out: u64, closing: bool, now: f64, date: f64) -> Report {
    unsafe { flows.as_mut() }.map_or_else(Report::default, |flows| flows.report(id.number(), (total_in, total_out), closing, Moment { now, date }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_is_reply(flows: *const OpenFlows, peer: *const EngfFlowPeer, date: f64) -> bool {
    let (Some(flows), Some(peer)) = (unsafe { flows.as_ref() }, unsafe { read(peer) }) else { return false };
    flows.is_reply(peer.pid, peer.address, peer.port, date)
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_gone(flows: *mut OpenFlows, out: *mut EngfGoneFlow, capacity: usize) -> usize {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return 0 };
    let all = flows.has_gone();
    if all > 0 {
        let out = unsafe { slice_mut(out, capacity) };
        for (slot, gone) in out.iter_mut().zip(flows.take_gone(capacity)) {
            *slot = EngfGoneFlow { id: EngfFlowId::of(gone.id), tell: gone.tell };
        }
    }
    all
}

#[no_mangle]
pub unsafe extern "C" fn engf_open_flows_sizes(flows: *const OpenFlows, out: *mut usize) {
    if let Some(flows) = unsafe { flows.as_ref() } {
        for (slot, size) in unsafe { slice_mut(out, 8) }.iter_mut().zip(flows.sizes()) {
            *slot = size;
        }
    }
}
