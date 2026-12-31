
use super::{slice, slice_mut};
use crate::outbox::{Bytes, Form, Item, Limits, News, Outbox};

pub struct Handle {
    outbox: Outbox,
    taken: Vec<Item>,
    dropped: Vec<u64>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfOutboxItem {
    number: u64,
    sent: u64,
    received: u64,
    at: f64,
    form: u8,
}

#[repr(C)]
pub struct EngfOutboxNews {
    kind: u8,
    key: *const u8,
    key_length: usize,
    description: u64,
    sent: u64,
    received: u64,
    at: f64,
}

#[no_mangle]
pub extern "C" fn engf_outbox_new(waiting: usize, reverts: usize, programs: usize, interval: f64) -> *mut Handle {
    Box::into_raw(Box::new(Handle { outbox: Outbox::new(Limits { waiting, reverts, programs, interval }), taken: Vec::new(), dropped: Vec::new() }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_free(handle: *mut Handle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_add(handle: *mut Handle, news: *const EngfOutboxNews) -> u64 {
    let (Some(Handle { outbox, .. }), Some(news)) = (unsafe { handle.as_mut() }, unsafe { news.as_ref() }) else { return 0 };
    let key = unsafe { slice(news.key, news.key_length) };
    let bytes = Bytes { sent: news.sent, received: news.received, at: news.at };
    outbox.add(match news.kind {
        1 => News::Again,
        2 => News::Closed(key.into()),
        3 => News::Traffic(key.into(), bytes),
        4 => News::Sample(key.into(), news.description, bytes),
        5 => News::Fault(key.into()),
        6 => News::Revert,
        _ => News::Plain,
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_release(handle: *mut Handle, now: f64) {
    if let Some(Handle { outbox, .. }) = unsafe { handle.as_mut() } {
        outbox.release(now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_new_app(handle: *mut Handle) {
    if let Some(Handle { outbox, .. }) = unsafe { handle.as_mut() } {
        outbox.new_app();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_waits(handle: *const Handle) -> bool {
    unsafe { handle.as_ref() }.is_some_and(|handle| handle.outbox.waits())
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_take(handle: *mut Handle, now: f64) -> usize {
    let Some(Handle { outbox, taken, .. }) = (unsafe { handle.as_mut() }) else { return 0 };
    *taken = outbox.take(now);
    taken.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_read(handle: *mut Handle, out: *mut EngfOutboxItem, capacity: usize) {
    let (Some(handle), out) = (unsafe { handle.as_mut() }, unsafe { slice_mut(out, capacity) }) else { return };
    for (place, item) in out.iter_mut().zip(std::mem::take(&mut handle.taken)) {
        let (form, bytes) = match item.form {
            Form::AsItCame => (0, Bytes::default()),
            Form::Bytes(bytes) => (1, bytes),
            Form::ById(bytes) => (2, bytes),
        };
        *place = EngfOutboxItem { number: item.number, sent: bytes.sent, received: bytes.received, at: bytes.at, form };
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_outbox_dropped(handle: *mut Handle, out: *mut u64, capacity: usize) -> usize {
    let (Some(Handle { outbox, dropped, .. }), out) = (unsafe { handle.as_mut() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    dropped.extend(outbox.dropped());
    let count = dropped.len();
    for (place, number) in out.iter_mut().zip(dropped.drain(..count.min(capacity))) {
        *place = number;
    }
    count
}
