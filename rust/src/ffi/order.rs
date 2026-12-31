
use super::{give, slice, slice_mut};
use crate::forest::{outliers, Limits, Outlier, Point};
use crate::order::Order;
use crate::rows;

#[no_mangle]
pub extern "C" fn engf_order_new() -> *mut Order {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_free(order: *mut Order) {
    if !order.is_null() {
        drop(Box::from_raw(order));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_find(order: *const Order, id: *const u8, length: usize) -> u32 {
    order.as_ref().and_then(|o| o.find(slice(id, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_put(order: *mut Order, id: *const u8, length: usize, time: f64) -> u32 {
    order.as_mut().and_then(|o| o.put(slice(id, length), time)).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_remove(order: *mut Order, id: *const u8, length: usize) -> u32 {
    order.as_mut().and_then(|o| o.remove(slice(id, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_refresh(order: *mut Order) -> bool {
    order.as_mut().is_some_and(Order::refresh)
}

#[no_mangle]
pub unsafe extern "C" fn engf_order_places(order: *const Order, changed: bool, length: *mut usize) -> *const u32 {
    let places = order.as_ref().map_or(&[][..], |o| if changed { o.changed() } else { o.listed() });
    if let Some(length) = length.as_mut() {
        *length = places.len();
    }
    places.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn engf_rows_arrange(
    rows: *const rows::Row, count: usize, order: *mut u32, groups: *mut rows::Group, group_capacity: usize,
) -> usize {
    let (positions, found) = rows::arrange(slice(rows, count), group_capacity);
    give(&positions, slice_mut(order, count));
    give(&found, slice_mut(groups, group_capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_outliers(
    points: *const Point, count: usize, watched: *const bool, limits: *const Limits, out: *mut Outlier, capacity: usize,
) -> usize {
    let Some(limits) = limits.as_ref() else { return 0 };
    give(&outliers(slice(points, count), slice(watched, count), limits), slice_mut(out, capacity))
}
