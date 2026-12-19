
use super::slice;
use crate::globe::{flat_clamp, flat_fit, flat_scale, markers, FlatView, Mesh, Side, Vertex};

#[no_mangle]
pub unsafe extern "C" fn engf_globe_new(points: *const [f64; 2], count: usize, rings: *const [u32; 2], ring_count: usize) -> *mut Mesh {
    let (points, rings) = unsafe { (slice(points, count), slice(rings, ring_count)) };
    Box::into_raw(Box::new(Mesh::new(points, rings)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_free(mesh: *mut Mesh) {
    if !mesh.is_null() {
        drop(unsafe { Box::from_raw(mesh) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_corners(mesh: *const Mesh, count: *mut usize) -> *const Vertex {
    let (mesh, count) = unsafe { (mesh.as_ref(), count.as_mut()) };
    let (Some(mesh), Some(count)) = (mesh, count) else { return std::ptr::null() };
    *count = mesh.corners.len();
    mesh.corners.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_sides(mesh: *const Mesh, count: *mut usize) -> *const Side {
    let (mesh, count) = unsafe { (mesh.as_ref(), count.as_mut()) };
    let (Some(mesh), Some(count)) = (mesh, count) else { return std::ptr::null() };
    *count = mesh.sides.len();
    mesh.sides.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_country(mesh: *const Mesh, longitude: f64, latitude: f64) -> i64 {
    let mesh = unsafe { mesh.as_ref() };
    mesh.and_then(|m| m.country_at(longitude, latitude)).map_or(-1, i64::from)
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_markers(places: *const [f64; 2], count: usize, reach: f64, is_flat: bool, leaders: *mut u32) {
    if places.is_null() || leaders.is_null() || count == 0 {
        return;
    }
    let (places, leaders) = unsafe { (slice(places, count), std::slice::from_raw_parts_mut(leaders, count)) };
    leaders.copy_from_slice(&markers(places, reach, is_flat));
}

#[no_mangle]
pub extern "C" fn engf_globe_flat_scale(width: f64, height: f64) -> f64 {
    flat_scale(width, height)
}

#[no_mangle]
pub extern "C" fn engf_globe_flat_clamp(view: FlatView, width: f64, height: f64) -> FlatView {
    flat_clamp(view, width, height)
}

#[no_mangle]
pub unsafe extern "C" fn engf_globe_flat_fit(places: *const [f64; 2], count: usize, width: f64, height: f64, closest: f64, view: *mut FlatView) -> bool {
    let (places, view) = unsafe { (slice(places, count), view.as_mut()) };
    let (Some(view), Some(found)) = (view, flat_fit(places, width, height, closest)) else { return false };
    *view = found;
    true
}
