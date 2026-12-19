
use super::slice;
use crate::gzip::{header_length, Fault};

#[no_mangle]
pub unsafe extern "C" fn engf_gzip_header_length(start: *const u8, length: usize) -> i64 {
    match header_length(unsafe { slice(start, length) }) {
        Ok(length) => i64::try_from(length).unwrap_or(-2),
        Err(Fault::NotGzip) => -1,
        Err(Fault::Truncated) => -2,
    }
}
