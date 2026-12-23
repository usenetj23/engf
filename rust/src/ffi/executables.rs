
use super::{slice, slice_mut};
use crate::executables::{running, slices, tile};

#[no_mangle]
pub unsafe extern "C" fn engf_universal_slices(header: *const u8, length: usize, apple_silicon: bool, out: *mut u64, capacity: usize,
                                               running_offset: *mut i64) -> usize {
    let (header, out, running_offset) = unsafe { (slice(header, length), slice_mut(out, capacity), running_offset.as_mut()) };
    let found = slices(header);
    for (place, found) in out.iter_mut().zip(&found) {
        *place = found.offset;
    }
    if let Some(running_offset) = running_offset {
        *running_offset = running(&found, apple_silicon).and_then(|offset| i64::try_from(offset).ok()).unwrap_or(-1);
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_is_general_tool(path: *const u8, length: usize) -> bool {
    crate::access::is_general_tool(unsafe { slice(path, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_tile_color(key: *const u8, length: usize) -> u32 {
    tile(unsafe { slice(key, length) })
}
