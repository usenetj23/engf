
use super::guard::give;
use super::{slice, slice_mut};
use crate::masking::{self, names};
use crate::wire::{Reader, Writer};

const MAXIMUM_BYTES: usize = 8 << 20;

#[no_mangle]
pub unsafe extern "C" fn engf_masked(list: *const u8, length: usize, form: u8, out: *mut u8, capacity: usize) -> usize {
    let (list, out) = unsafe { (slice(list, length), slice_mut(out, capacity)) };
    let mut reader = Reader::new(list);
    let Some(given) = texts(&mut reader).filter(|_| reader.is_empty() && list.len() <= MAXIMUM_BYTES) else { return 0 };
    let masked: Vec<String> = match form {
        0 => masking::arguments(&given),
        1 => given.iter().map(|text| masking::line(text)).collect(),
        2 => given.iter().map(|text| masking::address(text)).collect(),
        3 => given.iter().map(|text| masking::name(text)).collect(),
        4 => given.iter().map(|text| if names::is_known_key(text) { "***".to_owned() } else { (*text).to_owned() }).collect(),
        _ => return 0,
    };
    let mut w = Writer::default();
    w.count(masked.len());
    masked.iter().for_each(|text| w.bytes(text.as_bytes()));
    give(&w.bytes, out)
}

pub(super) fn texts<'a>(reader: &mut Reader<'a>) -> Option<Vec<&'a str>> {
    reader.list(|reader| std::str::from_utf8(reader.bytes()?).ok())
}
