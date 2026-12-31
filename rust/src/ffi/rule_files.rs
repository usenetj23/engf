
use super::{give, slice, slice_mut};
use crate::rule_files::{format, hosts, opensnitch, read};

#[no_mangle]
pub unsafe extern "C" fn engf_rule_file_format(bytes: *const u8, length: usize) -> u8 {
    format(unsafe { slice(bytes, length) }).map_or(0, |format| format as u8)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rule_file_read(bytes: *const u8, length: usize, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    read(bytes, now).map_or(0, |found| give(&found, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_opensnitch_read(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    opensnitch::read(bytes).map_or(0, |found| give(&found, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_host_profiles_read(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    hosts::read(bytes).map_or(0, |found| give(&found, out))
}
