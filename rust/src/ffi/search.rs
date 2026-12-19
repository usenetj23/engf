
use super::{slice, slice_mut};
use crate::search::{last, parse, Search};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SearchTerm {
    length: u32,
    field: u8,
    is_negated: bool,
    opens: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_search_parse(text: *const u8, length: usize, terms: *mut SearchTerm, capacity: usize, values: *mut u8, room: usize) -> usize {
    let (text, terms, values) = unsafe { (slice(text, length), slice_mut(terms, capacity), slice_mut(values, room)) };
    let found = parse(text);
    let bytes: Vec<u8> = found.iter().flat_map(|term| &term.value).copied().collect();
    let (Some(terms), Some(values)) = (terms.get_mut(..found.len()), values.get_mut(..bytes.len())) else { return usize::MAX };
    values.copy_from_slice(&bytes);
    for (slot, term) in terms.iter_mut().zip(&found) {
        let length = u32::try_from(term.value.len()).unwrap_or(u32::MAX);
        *slot = SearchTerm { length, field: term.field, is_negated: term.is_negated, opens: term.opens };
    }
    found.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_search_last(text: *const u8, length: usize, is_open: *mut bool) -> usize {
    let (text, is_open) = unsafe { (slice(text, length), is_open.as_mut()) };
    let Some((start, open)) = last(text) else { return usize::MAX };
    if let Some(is_open) = is_open {
        *is_open = open;
    }
    start
}

#[no_mangle]
pub unsafe extern "C" fn engf_search_new(bytes: *const u8, length: usize) -> *mut Search {
    let bytes = unsafe { slice(bytes, length) };
    Search::read(bytes).map_or(std::ptr::null_mut(), |search| Box::into_raw(Box::new(search)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_search_free(search: *mut Search) {
    if !search.is_null() {
        drop(unsafe { Box::from_raw(search) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_search_matches(search: *const Search, connection: *const u8, length: usize) -> bool {
    let (search, connection) = unsafe { (search.as_ref(), slice(connection, length)) };
    search.and_then(|search| search.matches(connection)).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &[u8], capacity: usize, room: usize) -> usize {
        let mut terms = vec![SearchTerm { length: 0, field: 0, is_negated: false, opens: false }; capacity];
        let mut values = vec![0_u8; room];
        unsafe { engf_search_parse(text.as_ptr(), text.len(), terms.as_mut_ptr(), capacity, values.as_mut_ptr(), room) }
    }

    #[test]
    fn terms_or_values_that_do_not_fit_are_refused() {
        let text = b"alpha beta";
        assert_eq!(parsed(text, text.len().div_ceil(2), text.len()), 2);
        assert_eq!(parsed(text, 1, text.len()), usize::MAX);
        assert_eq!(parsed(text, 2, 3), usize::MAX);
        assert_eq!(parsed(b"", 0, 0), 0);
    }
}
