
use crate::relay_order::{Limits, RelayOrder};

#[no_mangle]
pub extern "C" fn engf_relay_order_new(capacity: usize, lease: u64, age: u64, max_queued: usize, uncapped: u8) -> *mut RelayOrder {
    Box::into_raw(Box::new(RelayOrder::new(Limits { capacity, lease, age, max_queued, uncapped })))
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_free(order: *mut RelayOrder) {
    if !order.is_null() {
        drop(unsafe { Box::from_raw(order) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_push(order: *mut RelayOrder, flow: u64, rank: u8, ticket: u64, now: u64) -> bool {
    unsafe { order.as_mut() }.is_some_and(|order| order.push(flow, rank, ticket, now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_next(order: *mut RelayOrder, now: u64, ticket: *mut u64) -> bool {
    let (Some(order), Some(out)) = (unsafe { order.as_mut() }, unsafe { ticket.as_mut() }) else { return false };
    match order.next(now) {
        Some(next) => {
            *out = next;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_done(order: *mut RelayOrder, ticket: u64) {
    if let Some(order) = unsafe { order.as_mut() } {
        order.done(ticket);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_wake_at(order: *const RelayOrder) -> u64 {
    unsafe { order.as_ref() }.and_then(RelayOrder::wake_at).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_relay_order_queued(order: *const RelayOrder) -> usize {
    unsafe { order.as_ref() }.map_or(0, RelayOrder::queued)
}
