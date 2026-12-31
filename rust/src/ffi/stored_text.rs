
use super::guard::give;
use super::{slice, slice_mut};
use crate::stored_text::StoredTexts;
use crate::wire::{Reader, Writer};

#[no_mangle]
pub unsafe extern "C" fn engf_stored_texts_new(files: *const u8, length: usize) -> *mut StoredTexts {
    let files = Reader::new(unsafe { slice(files, length) }).list(Reader::bytes).unwrap_or_default();
    Box::into_raw(Box::new(StoredTexts::new(&files)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_stored_texts_free(texts: *mut StoredTexts) {
    if !texts.is_null() {
        drop(unsafe { Box::from_raw(texts) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_stored_texts_shown(texts: *const StoredTexts, text: *const u8, length: usize, by_lines: bool,
                                                 out: *mut u8, capacity: usize) -> usize {
    let (texts, text, out) = unsafe { (texts.as_ref(), slice(text, length), slice_mut(out, capacity)) };
    let (Some(texts), Ok(text)) = (texts, std::str::from_utf8(text)) else { return 0 };
    let Some(shown) = texts.shown(text, by_lines) else { return 0 };
    let mut written = Writer::default();
    shown.write(&mut written);
    give(&written.bytes, out)
}
