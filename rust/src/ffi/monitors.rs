
use super::guard::give;
use super::{slice, slice_mut};
use crate::monitors::product_of;
use crate::wire::Reader;

#[no_mangle]
pub unsafe extern "C" fn engf_monitoring_software(signature: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (signature, out) = unsafe { (slice(signature, length), slice_mut(out, capacity)) };
    let mut reader = Reader::new(signature);
    let mut text = |reader: &mut Reader| reader.bytes().map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    let Some((team, identifiers)) = text(&mut reader).zip(reader.list(&mut text)).filter(|_| reader.is_empty()) else { return 0 };
    let identifiers: Vec<&str> = identifiers.iter().map(String::as_str).collect();
    product_of(&team, &identifiers).map_or(0, |product| give(&[&[product.kind as u8], product.name.as_bytes()].concat(), out))
}
