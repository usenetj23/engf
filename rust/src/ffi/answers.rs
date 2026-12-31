
use super::guard::give;
use super::{slice, slice_mut};
use crate::certificate::Certificate;
use crate::{answers, lan};

#[no_mangle]
pub unsafe extern "C" fn engf_answer_read(
    kind: u8, bytes: *const u8, length: usize, about: *const u8, about_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (bytes, about, out) = unsafe { (slice(bytes, length), slice(about, about_length), slice_mut(out, capacity)) };
    std::str::from_utf8(about).ok().and_then(|about| answers::read(kind, bytes, about)).map_or(0, |answer| give(&answer, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_lan_read(
    kind: u8, bytes: *const u8, length: usize, about: *const u8, about_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (bytes, about, out) = unsafe { (slice(bytes, length), slice(about, about_length), slice_mut(out, capacity)) };
    std::str::from_utf8(about).ok().and_then(|about| lan::read(kind, bytes, about)).map_or(0, |answer| give(&answer, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_certificate_read(der: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (der, out) = unsafe { (slice(der, length), slice_mut(out, capacity)) };
    Certificate::read(der).map_or(0, |found| give(&found.write(), out))
}
