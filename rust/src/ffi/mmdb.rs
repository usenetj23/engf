
use super::slice;
use crate::mmdb::{Fault, Head, Place};

fn code(fault: Fault) -> (u32, i64) {
    match fault {
        Fault::NoMetadata => (1, 0),
        Fault::RecordSize(size) => (2, size),
        Fault::MissingKeys => (3, 0),
        Fault::TreeTooLarge => (4, 0),
        Fault::TooDeep => (5, 0),
        Fault::TooLarge => (6, 0),
        Fault::PastEnd => (7, 0),
        Fault::TextPastEnd => (8, 0),
        Fault::BytesPastEnd => (9, 0),
        Fault::DoubleSize => (10, 0),
        Fault::UnsignedSize => (11, 0),
        Fault::WideSize => (12, 0),
        Fault::SignedSize => (13, 0),
        Fault::FloatSize => (14, 0),
        Fault::KeyNotText => (15, 0),
        Fault::UnknownType(kind) => (16, kind),
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mmdb_open(file: *const u8, length: usize, head: *mut Head, number: *mut i64) -> u32 {
    let (file, head, number) = unsafe { (slice(file, length), head.as_mut(), number.as_mut()) };
    match Head::read(file) {
        Ok(read) => {
            if let Some(head) = head {
                *head = read;
            }
            0
        }
        Err(fault) => {
            let (code, with) = code(fault);
            if let Some(number) = number {
                *number = with;
            }
            code
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mmdb_place(
    head: *const Head, file: *const u8, length: usize, address: *const u8, address_length: usize, out: *mut Place,
) -> bool {
    let (head, file, address, out) = unsafe { (head.as_ref(), slice(file, length), slice(address, address_length), out.as_mut()) };
    match (head.and_then(|head| head.place(file, address)), out) {
        (Some(place), Some(out)) => {
            *out = place;
            true
        }
        _ => false,
    }
}
