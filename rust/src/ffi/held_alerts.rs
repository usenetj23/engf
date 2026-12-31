
use super::open_flows::EngfFlowId;
use super::{slice, slice_mut};
use crate::address::Ip;
use crate::held_alerts::{without_app, Unasked};
use crate::open_flows::{Holding, OpenFlows, Question};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfHeldQuestion {
    alert: EngfFlowId,
    suspect: EngfFlowId,
    wait: f64,
    requires_allow: bool,
    has_suspect: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_hold(flows: *mut OpenFlows, id: EngfFlowId, question: EngfHeldQuestion, now: f64) -> u8 {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return Holding::Stale as u8 };
    let EngfHeldQuestion { alert, suspect, wait, requires_allow, has_suspect } = question;
    let question = Question { alert: alert.number(), wait, requires_allow, suspect: has_suspect.then(|| suspect.number()) };
    flows.hold(id.number(), &question, now) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_answer(flows: *mut OpenFlows, alert: EngfFlowId, allow: bool, origin: u8) -> u8 {
    unsafe { flows.as_mut() }.map_or(0, |flows| flows.held.answer(alert.number(), allow, origin) as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_step(flows: *mut OpenFlows, step: u8, alert: EngfFlowId) -> u8 {
    let Some(held) = (unsafe { flows.as_mut() }).map(|flows| &mut flows.held) else { return 0 };
    let alert = alert.number();
    match step {
        0 => held.is_held(alert).into(),
        1 => held.waits(alert).into(),
        2 => held.returned(alert).into(),
        3 => held.release(alert).into(),
        4 => held.end(alert) as u8,
        5 => held.claim(alert).into(),
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_suspect(flows: *const OpenFlows, alert: EngfFlowId, out: *mut EngfFlowId) -> bool {
    let suspect = unsafe { flows.as_ref() }.and_then(|flows| flows.held.suspect(alert.number()));
    let (Some(suspect), Some(out)) = (suspect, unsafe { out.as_mut() }) else { return false };
    *out = EngfFlowId::of(suspect);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_app(flows: *mut OpenFlows, connected: bool, now: f64) {
    if let Some(held) = unsafe { flows.as_mut() }.map(|flows| &mut flows.held) {
        if connected { held.app_returned() } else { held.app_left(now) }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_due(flows: *mut OpenFlows, now: f64, allow_unanswered: bool, alerts: *mut EngfFlowId, kinds: *mut u8, capacity: usize) -> usize {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return 0 };
    let alerts = unsafe { slice_mut(alerts, capacity) };
    let kinds = unsafe { slice_mut(kinds, capacity) };
    let due = flows.held.due(now, allow_unanswered, alerts.len().min(kinds.len()));
    for ((alert, kind), (id, expiry)) in alerts.iter_mut().zip(kinds.iter_mut()).zip(&due) {
        (*alert, *kind) = (EngfFlowId::of(*id), *expiry as u8);
    }
    due.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_unreturned(flows: *const OpenFlows, now: f64, alerts: *mut EngfFlowId, capacity: usize) -> usize {
    let Some(flows) = (unsafe { flows.as_ref() }) else { return 0 };
    let alerts = unsafe { slice_mut(alerts, capacity) };
    let late = flows.held.unreturned(now, alerts.len());
    for (slot, id) in alerts.iter_mut().zip(&late) {
        *slot = EngfFlowId::of(*id);
    }
    late.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_held_alerts_without_app(
    requires_allow: bool, denies_without_app: bool, address: *const u8, length: usize, is_outgoing: bool, is_resolver: bool, is_own: bool,
) -> u8 {
    let address = std::str::from_utf8(unsafe { slice(address, length) }).ok().and_then(Ip::read);
    let is_loopback = address.is_some_and(|address| address.is_loopback());
    without_app(Unasked { requires_allow, denies_without_app, is_loopback, is_outgoing, is_resolver, is_own }) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_flows::Limits;
    use std::ptr::null_mut;

    const ALERT: EngfFlowId = EngfFlowId::of(7);
    const LIMITS: Limits = Limits { open: 4, idle_age: 600.0, closed: 2, peers: 8, peer_lifetime: 300.0, inspected: 2, queries: 4, refused: 2, held: 2, remembered: 2 };

    fn question(has_suspect: bool) -> EngfHeldQuestion {
        EngfHeldQuestion { alert: ALERT, suspect: EngfFlowId::of(9), wait: 120.0, requires_allow: false, has_suspect }
    }

    fn held(has_suspect: bool) -> OpenFlows {
        let mut flows = OpenFlows::new(&LIMITS);
        flows.judge(1);
        assert_eq!(unsafe { engf_held_alerts_hold(&mut flows, EngfFlowId::of(1), question(has_suspect), 0.0) }, 0);
        flows
    }

    fn step(flows: &mut OpenFlows, step: u8) -> u8 {
        unsafe { engf_held_alerts_step(flows, step, ALERT) }
    }

    #[test]
    fn without_a_state_nothing_is_held() {
        unsafe {
            assert_eq!(engf_held_alerts_hold(null_mut(), EngfFlowId::of(1), question(false), 0.0), Holding::Stale as u8);
            assert_eq!(engf_held_alerts_answer(null_mut(), ALERT, true, 0), 0);
            assert_eq!(engf_held_alerts_step(null_mut(), 4, ALERT), 0);
        }
    }

    #[test]
    fn a_suspect_is_told_only_when_there_is_one() {
        for has_suspect in [false, true] {
            let (flows, mut out) = (held(has_suspect), EngfFlowId::of(0));
            assert_eq!(unsafe { engf_held_alerts_suspect(&flows, ALERT, &mut out) }, has_suspect);
            assert_eq!(out.number(), if has_suspect { 9 } else { 0 });
        }
    }

    #[test]
    fn each_step_is_its_own() {
        let mut flows = held(false);
        assert_eq!([0, 1, 4].map(|n| step(&mut flows, n)), [1, 1, 2]);
        assert_eq!([1, 2, 0, 1, 2, 4, 3, 3, 0].map(|n| step(&mut flows, n)), [0, 1, 1, 0, 0, 1, 1, 0, 0]);
        assert_eq!(step(&mut flows, 9), 0);
    }

    #[test]
    fn an_app_that_is_there_ends_nothing() {
        for connected in [true, false] {
            let (mut flows, mut alert, mut kind) = (held(false), EngfFlowId::of(0), 0);
            let count = unsafe {
                engf_held_alerts_app(&mut flows, connected, 1.0);
                engf_held_alerts_due(&mut flows, 11.0, false, &mut alert, &mut kind, 1)
            };
            assert_eq!((count, alert.number(), kind), if connected { (0, 0, 0) } else { (1, 7, 3) });
        }
    }
}
