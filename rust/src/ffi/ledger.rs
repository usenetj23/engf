
use super::{slice, slice_mut};
use crate::ledger::{Cell, Ledger, Row, UnusualUpload};

fn write<T>(values: impl IntoIterator<Item = T>, out: &mut [T]) -> usize {
    let mut slots = out.iter_mut();
    values.into_iter().fold(0, |count: usize, value| {
        if let Some(slot) = slots.next() {
            *slot = value;
        }
        count.saturating_add(1)
    })
}

#[no_mangle]
pub extern "C" fn engf_ledger_new() -> *mut Ledger {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_copy(ledger: *const Ledger) -> *mut Ledger {
    Box::into_raw(Box::new(unsafe { ledger.as_ref() }.cloned().unwrap_or_default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_free(ledger: *mut Ledger) {
    if !ledger.is_null() {
        drop(unsafe { Box::from_raw(ledger) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_record(ledger: *mut Ledger, app: u32, starts: *const i64, cell: Cell) {
    let (ledger, starts) = unsafe { (ledger.as_mut(), slice(starts, 4)) };
    if let (Some(ledger), Ok(starts)) = (ledger, <[i64; 4]>::try_from(starts)) {
        ledger.record(app, starts, cell);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_add(ledger: *mut Ledger, rows: *const Row, count: usize, changed: bool) {
    let (ledger, rows) = unsafe { (ledger.as_mut(), slice(rows, count)) };
    if let Some(ledger) = ledger {
        ledger.add_rows(rows, changed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_mark_dirty(ledger: *mut Ledger, rows: *const Row, count: usize) {
    let (ledger, rows) = unsafe { (ledger.as_mut(), slice(rows, count)) };
    if let Some(ledger) = ledger {
        ledger.mark_dirty(rows);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_take_dirty(ledger: *mut Ledger, out: *mut Row, capacity: usize) -> usize {
    let (ledger, out) = unsafe { (ledger.as_mut(), slice_mut(out, capacity)) };
    ledger.map_or(0, |l| l.take_dirty(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_dirty_count(ledger: *const Ledger) -> usize {
    unsafe { ledger.as_ref() }.map_or(0, Ledger::dirty_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_row_count(ledger: *const Ledger) -> usize {
    unsafe { ledger.as_ref() }.map_or(0, Ledger::row_count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_rows(ledger: *const Ledger, out: *mut Row, capacity: usize) -> usize {
    let (ledger, out) = unsafe { (ledger.as_ref(), slice_mut(out, capacity)) };
    ledger.map_or(0, |l| write(l.rows(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_prune(ledger: *mut Ledger, resolution: u32, before: i64) {
    if let Some(ledger) = unsafe { ledger.as_mut() } {
        ledger.prune(resolution, before);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_clear(ledger: *mut Ledger) {
    if let Some(ledger) = unsafe { ledger.as_mut() } {
        *ledger = Ledger::default();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_cell(ledger: *const Ledger, resolution: u32, start: i64, app: u32, out: *mut Cell) -> bool {
    let (ledger, out) = unsafe { (ledger.as_ref(), slice_mut(out, 1)) };
    ledger.and_then(|l| l.cell(resolution, start, app)).is_some_and(|cell| write([cell], out) > 0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_cells(ledger: *const Ledger, resolution: u32, starts: *const i64, count: usize, app: u32, out: *mut Cell) {
    let (ledger, starts, out) = unsafe { (ledger.as_ref(), slice(starts, count), slice_mut(out, count)) };
    if let Some(ledger) = ledger {
        write(ledger.cells(resolution, starts, app), out);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_periods(ledger: *const Ledger, resolution: u32, starts: *const i64, count: usize, app: u32, out: *mut Cell) {
    let (ledger, starts, out) = unsafe { (ledger.as_ref(), slice(starts, count), slice_mut(out, count)) };
    if let Some(ledger) = ledger {
        write(ledger.periods(resolution, starts, app), out);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_apps(ledger: *const Ledger, resolution: u32, first: i64, last: i64, out: *mut Row, capacity: usize) -> usize {
    let (ledger, out) = unsafe { (ledger.as_ref(), slice_mut(out, capacity)) };
    ledger.map_or(0, |l| write(l.apps(resolution, first, last), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_buckets(ledger: *const Ledger, resolution: u32, first: i64, out: *mut Row, capacity: usize) -> usize {
    let (ledger, out) = unsafe { (ledger.as_ref(), slice_mut(out, capacity)) };
    ledger.map_or(0, |l| write(l.bucket_sums(resolution, first), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_unusual_uploads(ledger: *const Ledger, edges: *const i64, count: usize, out: *mut UnusualUpload, capacity: usize) -> usize {
    let (ledger, edges, out) = unsafe { (ledger.as_ref(), slice(edges, count), slice_mut(out, capacity)) };
    ledger.map_or(0, |l| write(l.unusual_uploads(edges), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_columns(
    ledger: *const Ledger, resolution: u32, edges: *const i64, edge_count: usize, groups: *const u32, app_count: usize,
    group_count: usize, found: *mut bool, received: *mut u64, sent: *mut u64,
) {
    let count = edge_count.saturating_sub(1);
    let Some(room) = group_count.checked_mul(count).filter(|room| *room > 0) else { return };
    let (Some(ledger), edges, groups) = (unsafe { (ledger.as_ref(), slice(edges, edge_count), slice(groups, app_count)) }) else { return };
    let (found, received, sent) = unsafe { (slice_mut(found, group_count), slice_mut(received, room), slice_mut(sent, room)) };
    let rows = received.chunks_mut(count).zip(sent.chunks_mut(count)).zip(found);
    for (columns, ((received, sent), found)) in ledger.columns(resolution, edges, groups, group_count).into_iter().zip(rows) {
        let Some(columns) = columns else { continue };
        *found = true;
        for (column, (received, sent)) in columns.iter().zip(received.iter_mut().zip(sent)) {
            *received = column.received;
            *sent = column.sent;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_ledger_roll(
    ledger: *mut Ledger, fine: u32, coarse: u32, starts: *const i64, targets: *const i64, count: usize, limit: i64,
) -> usize {
    let (ledger, starts, targets) = unsafe { (ledger.as_mut(), slice(starts, count), slice(targets, count)) };
    ledger.map_or(0, |l| l.roll(fine, coarse, starts, targets, limit))
}
