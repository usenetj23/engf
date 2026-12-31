
use super::open_flows::EngfFlowId;
use super::{slice, slice_mut};
use crate::alert_queue::{AlertQueue, Taken};

pub struct Handle {
    queue: AlertQueue,
    answered: Vec<u128>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfWaitingAlert {
    id: EngfFlowId,
    attempts: u64,
}

#[no_mangle]
pub extern "C" fn engf_alert_queue_new(capacity: usize) -> *mut Handle {
    Box::into_raw(Box::new(Handle { queue: AlertQueue::new(capacity), answered: Vec::new() }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_free(queue: *mut Handle) {
    if !queue.is_null() {
        drop(unsafe { Box::from_raw(queue) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_add(queue: *mut Handle, id: EngfFlowId, key: *const u8, length: usize, attempts: u64) -> u8 {
    let (queue, key) = unsafe { (queue.as_mut(), slice(key, length)) };
    queue.map_or(Taken::Full, |handle| handle.queue.add(id.number(), key, attempts)) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_resolve(queue: *mut Handle, id: EngfFlowId) -> usize {
    unsafe { queue.as_mut() }.map_or(0, |handle| {
        handle.answered = handle.queue.resolve(id.number());
        handle.answered.len()
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_answered(queue: *const Handle, out: *mut EngfFlowId, capacity: usize) -> usize {
    let (queue, out) = unsafe { (queue.as_ref(), slice_mut(out, capacity)) };
    let answered = queue.map(|handle| handle.answered.as_slice()).unwrap_or_default();
    out.iter_mut().zip(answered).map(|(out, id)| *out = EngfFlowId::of(*id)).count()
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_change(queue: *mut Handle, what: u8, id: EngfFlowId) {
    let Some(handle) = (unsafe { queue.as_mut() }) else { return };
    match what {
        0 => handle.queue.withdraw(id.number()),
        1 => handle.queue.show(id.number()),
        2 => handle.queue.show_next(),
        3 => handle.queue.show_previous(),
        _ => {}
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_alert_queue_waiting(queue: *const Handle, out: *mut EngfWaitingAlert, capacity: usize, current: *mut usize) -> usize {
    let (queue, out, current) = unsafe { (queue.as_ref(), slice_mut(out, capacity), current.as_mut()) };
    let Some(handle) = queue else { return 0 };
    if let Some(current) = current {
        *current = handle.queue.current();
    }
    let waiting = handle.queue.waiting();
    let count = waiting.len();
    for (out, (id, attempts)) in out.iter_mut().zip(waiting) {
        *out = EngfWaitingAlert { id: EngfFlowId::of(id), attempts };
    }
    count
}
