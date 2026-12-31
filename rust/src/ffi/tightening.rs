
use super::slice;
use crate::tightening::{holds_more, is_stricter_mode, mode_numbered, Edit};

#[no_mangle]
pub unsafe extern "C" fn engf_holds_more(edit: u8, before: *const u8, before_length: usize, after: *const u8, after_length: usize) -> bool {
    let (before, after) = unsafe { (slice(before, before_length), slice(after, after_length)) };
    Edit::numbered(edit).is_some_and(|edit| holds_more(edit, before, after))
}

#[no_mangle]
pub extern "C" fn engf_mode_is_stricter(new: u8, old: u8) -> bool {
    matches!((mode_numbered(new), mode_numbered(old)), (Some(new), Some(old)) if is_stricter_mode(new, old))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_and_edits_are_known_by_their_numbers() {
        for (new, old, is_stricter) in [(0, 1, true), (2, 0, true), (2, 1, true), (1, 0, false), (0, 2, false), (1, 2, false), (0, 0, false), (1, 1, false), (2, 2, false)] {
            assert_eq!(engf_mode_is_stricter(new, old), is_stricter, "{new} {old}");
        }
        for known in [0, 1, 2] {
            assert!(!engf_mode_is_stricter(3, known) && !engf_mode_is_stricter(known, 3) && !engf_mode_is_stricter(255, known));
        }
        let holds = |edit, before: &[u8], after: &[u8]| unsafe { engf_holds_more(edit, before.as_ptr(), before.len(), after.as_ptr(), after.len()) };
        let (group_off, group_on) = (br#"{"isEnabled":false,"name":"a"}"#, br#"{"isEnabled":true,"name":"b"}"#);
        assert_eq!([0, 1, 2, 3, 4, 5, 6, 255].map(|edit| holds(edit, group_off, group_on)), [true, false, false, true, false, false, false, false]);
        assert!(!holds(3, group_on, group_off), "before comes first");
        let block = br#"{"action":"deny","id":"R"}"#;
        assert_eq!([0, 1, 2, 3, 4, 5, 6].map(|edit| holds(edit, b"", block)), [false, false, true, false, false, false, false]);
        assert!([0, 1, 2, 3, 4, 5].iter().all(|edit| unsafe { !engf_holds_more(*edit, std::ptr::null(), 0, std::ptr::null(), 0) }));
    }
}
