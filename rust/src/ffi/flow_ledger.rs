
use super::slice_mut;
use crate::flow_ledger::{FlowLedger, Seen, Step};

fn id(high: u64, low: u64) -> u128 {
    u128::from(high) << 64 | u128::from(low)
}

fn write(ids: &[u128], out: &mut [u64]) -> usize {
    out.as_chunks_mut::<2>().0.iter_mut().zip(ids).map(|([high, low], id)| {
        *high = (id >> 64) as u64;
        *low = *id as u64;
    }).count()
}

#[no_mangle]
pub extern "C" fn engf_flow_ledger_new(closed_limit: usize) -> *mut FlowLedger {
    Box::into_raw(Box::new(FlowLedger::new(closed_limit)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_free(ledger: *mut FlowLedger) {
    if !ledger.is_null() {
        drop(unsafe { Box::from_raw(ledger) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_counted(ledger: *const FlowLedger) -> usize {
    unsafe { ledger.as_ref() }.map_or(0, FlowLedger::counted_len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_start(ledger: *mut FlowLedger, high: u64, low: u64, now: f64, outbound: bool) {
    if let Some(ledger) = unsafe { ledger.as_mut() } {
        ledger.start(id(high, low), now, outbound);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_counts(ledger: *const FlowLedger, high: u64, low: u64, outbound: bool) -> bool {
    unsafe { ledger.as_ref() }.is_some_and(|ledger| ledger.counts(id(high, low), outbound))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_pass(
    ledger: *mut FlowLedger, high: u64, low: u64, offset: i64, count: i64, outbound: bool, now: f64, sniffing: bool,
    inspecting: bool, lingers: *mut bool,
) -> i64 {
    let Some(ledger) = (unsafe { ledger.as_mut() }) else { return -1 };
    let step = ledger.pass(id(high, low), Seen { offset, count, outbound }, now, sniffing, inspecting);
    if let Some(lingers) = unsafe { lingers.as_mut() } {
        *lingers = matches!(step, Step::Linger(_));
    }
    match step {
        Step::Pass(bytes) | Step::Linger(bytes) => i64::try_from(bytes).unwrap_or(i64::MAX),
        Step::LetGo => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_report(
    ledger: *mut FlowLedger, high: u64, low: u64, total_in: u64, total_out: u64, closing: bool, counts: bool, added: *mut u64,
) {
    let Some(ledger) = (unsafe { ledger.as_mut() }) else { return };
    let (received, sent) = ledger.report(id(high, low), total_in, total_out, closing, counts);
    if let [first, second] = unsafe { slice_mut(added, 2) } {
        *first = received;
        *second = sent;
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_close(ledger: *mut FlowLedger, high: u64, low: u64, now: f64) -> usize {
    unsafe { ledger.as_mut() }.map_or(0, |ledger| ledger.close(id(high, low), now).len())
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_closed(ledger: *const FlowLedger) -> usize {
    unsafe { ledger.as_ref() }.map_or(0, FlowLedger::closed_len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_prune(ledger: *mut FlowLedger, now: f64, out: *mut u64, capacity: usize) -> usize {
    let Some(ledger) = (unsafe { ledger.as_mut() }) else { return 0 };
    let old = ledger.prune(now);
    let _ = write(&old, unsafe { slice_mut(out, capacity.saturating_mul(2)) });
    old.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_flow_ledger_forget(ledger: *mut FlowLedger, high: u64, low: u64) {
    if let Some(ledger) = unsafe { ledger.as_mut() } {
        ledger.forget(id(high, low));
    }
}
