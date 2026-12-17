
use super::{slice, slice_mut};
use crate::oui::{built_in_count, Mac, Registry};

#[no_mangle]
pub unsafe extern "C" fn engf_oui_canonical(mac: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (mac, out) = unsafe { (slice(mac, length), slice_mut(out, capacity)) };
    Mac::read(mac).and_then(|mac| mac.write(out)).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_oui_is_local(mac: *const u8, length: usize) -> bool {
    Mac::read(unsafe { slice(mac, length) }).is_some_and(|mac| mac.is_local())
}

#[no_mangle]
pub extern "C" fn engf_oui_built_in_count() -> usize {
    built_in_count()
}

#[no_mangle]
pub unsafe extern "C" fn engf_oui_registry_new(text: *const u8, length: usize) -> *mut Registry {
    let text = unsafe { slice(text, length) };
    Box::into_raw(Box::new(Registry::new(std::str::from_utf8(text).unwrap_or(""))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_oui_registry_free(registry: *mut Registry) {
    if !registry.is_null() {
        drop(unsafe { Box::from_raw(registry) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_oui_maker(registry: *const Registry, mac: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (registry, mac, out) = unsafe { (registry.as_ref(), slice(mac, length), slice_mut(out, capacity)) };
    let Some(mac) = Mac::read(mac) else { return 0 };
    let maker = mac.maker(registry).unwrap_or(&[]);
    for (place, byte) in out.iter_mut().zip(maker) {
        *place = *byte;
    }
    maker.len()
}
