
use super::guard::give;
use super::masking::texts;
use super::{slice, slice_mut};
use crate::mcp_config::{held, older, settings};
use crate::wire::Reader;

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_settings(bytes: *const u8, length: usize, is_toml: bool, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    give(&settings::write(&settings::read(bytes, is_toml)), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_matches_older(lists: *const u8, length: usize) -> bool {
    let mut reader = Reader::new(unsafe { slice(lists, length) });
    let lists = texts(&mut reader).zip(texts(&mut reader)).filter(|_| reader.is_empty());
    lists.is_some_and(|(old, new)| older::matches(&old, &new))
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_held_key(lists: *const u8, length: usize) -> u8 {
    let mut reader = Reader::new(unsafe { slice(lists, length) });
    let (Some(command), Some(address), Some(names)) = (texts(&mut reader), texts(&mut reader), texts(&mut reader)) else { return 0 };
    if reader.is_empty() { held::a_key(&command, address.first().copied().unwrap_or(""), &names) as u8 } else { 0 }
}
