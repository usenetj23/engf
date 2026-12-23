
use super::guard::give;
use super::{slice, slice_mut};
use crate::packages::{earlier_versions, Formula, Keg, Receipt};
use crate::wire::Writer;

#[no_mangle]
pub unsafe extern "C" fn engf_homebrew_keg(path: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (path, out) = unsafe { (slice(path, length), slice_mut(out, capacity)) };
    std::str::from_utf8(path).ok().and_then(Keg::of).map_or(0, |keg| give(&keg.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_homebrew_earlier(path: *const u8, length: usize, others: *const u8, others_length: usize, out: *mut u8, capacity: usize) -> usize {
    let (path, others, out) = unsafe { (slice(path, length), slice(others, others_length), slice_mut(out, capacity)) };
    let Some(program) = std::str::from_utf8(path).ok().and_then(Keg::of) else { return 0 };
    let versions = earlier_versions(&program, others.split(|b| *b == 0).filter_map(|other| std::str::from_utf8(other).ok()));
    let mut w = Writer::default();
    w.count(versions.len());
    versions.iter().for_each(|version| w.bytes(version.as_bytes()));
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_homebrew_receipt(json: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (json, out) = unsafe { (slice(json, length), slice_mut(out, capacity)) };
    Receipt::read(json).map_or(0, |receipt| give(&receipt.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_homebrew_formula(ruby: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (ruby, out) = unsafe { (slice(ruby, length), slice_mut(out, capacity)) };
    Formula::read(ruby).map_or(0, |formula| give(&formula.write(), out))
}
