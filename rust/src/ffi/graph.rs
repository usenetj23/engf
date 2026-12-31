
use super::{slice, slice_mut};
use crate::devices::kind;
use crate::graph::{layout, Group, Place, Sector};
use crate::traffic_kind;

#[no_mangle]
pub unsafe extern "C" fn engf_graph_layout(
    groups: *const Group, count: usize, least: f64, stretch: f64, sectors: *mut Sector, places: *mut Place, capacity: usize,
) -> usize {
    let (groups, sectors, places) = unsafe { (slice(groups, count), slice_mut(sectors, count), slice_mut(places, capacity)) };
    let (found_sectors, found_places) = layout(groups, least, stretch);
    sectors.iter_mut().zip(&found_sectors).for_each(|(slot, sector)| *slot = *sector);
    places.iter_mut().zip(&found_places).for_each(|(slot, place)| *slot = *place);
    found_places.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_traffic_kind(host: *const u8, length: usize, port: u16) -> u8 {
    traffic_kind::kind(&String::from_utf8_lossy(unsafe { slice(host, length) }), port) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_device_kind(text: *const u8, length: usize) -> u32 {
    kind(&String::from_utf8_lossy(unsafe { slice(text, length) })) as u32
}
