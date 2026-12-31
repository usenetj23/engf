
use crate::due;
use crate::names::Names;
use std::collections::{BTreeSet, HashSet};

const USUAL_WAIT: f64 = 7.0 * 86_400.0;
const RETRY_WAIT: f64 = 3_600.0;
const STALE_MINIMUM: f64 = 14.0 * 86_400.0;
const SHRINK_MINIMUM: i64 = 10;

pub fn is_shrunken(count: i64, previous: i64) -> bool {
    previous >= SHRINK_MINIMUM && count >= 0 && previous.saturating_sub(count) > count
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Taking {
    Same = 0,
    Replace = 1,
    Review = 2,
    Hold = 3,
}

pub fn take(is_shrunken: bool, differs: bool, is_reviewed: bool, has_entries: bool) -> Taking {
    match (is_shrunken, differs) {
        (true, _) => Taking::Hold,
        (_, false) => Taking::Same,
        _ if is_reviewed && has_entries => Taking::Review,
        _ => Taking::Replace,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Checked {
    pub at: Option<f64>,
    pub interval: Option<f64>,
    pub has_failed: bool,
}

impl Checked {
    pub fn is_due(self, now: f64) -> bool {
        let wait = if self.has_failed { RETRY_WAIT } else { self.interval.unwrap_or(USUAL_WAIT) };
        due::is_due(self.at, wait, now)
    }

    pub fn is_stale(self, now: f64) -> bool {
        self.has_failed || self.at.is_some_and(|at| now - at > (2.0 * self.interval.unwrap_or(USUAL_WAIT)).max(STALE_MINIMUM))
    }
}

fn texts(names: &Names) -> impl Iterator<Item = &[u8]> + '_ {
    (0..names.len()).filter_map(|place| names.get(place)).map(|(text, _)| text)
}

pub fn differ(new: &Names, old: &Names) -> bool {
    new.len() != old.len() || texts(new).collect::<HashSet<_>>() != texts(old).collect::<HashSet<_>>()
}

pub fn only_in(from: &Names, other: &Names) -> Names {
    let other: HashSet<&[u8]> = texts(other).collect();
    let mut only = Names::default();
    texts(from).filter(|text| !other.contains(text)).collect::<BTreeSet<_>>().into_iter().for_each(|text| only.add(text, 0));
    only
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(texts: &[&str]) -> Names {
        let mut names = Names::default();
        texts.iter().for_each(|text| names.add(text.as_bytes(), 0));
        names
    }

    #[test]
    fn a_list_shrinks_when_more_than_half_is_gone() {
        assert!(is_shrunken(9, 20) && !is_shrunken(10, 20) && !is_shrunken(1, 9) && is_shrunken(4, 10));
        assert!(!is_shrunken(-1, 20) && is_shrunken(0, i64::MAX) && !is_shrunken(i64::MAX, i64::MIN));
    }

    #[test]
    fn a_shrunken_copy_waits_whatever_is_reviewed() {
        for bits in 0..8_u8 {
            let (differs, is_reviewed, has_entries) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            assert_eq!(take(true, differs, is_reviewed, has_entries), Taking::Hold);
            let expected = match (differs, is_reviewed && has_entries) {
                (false, _) => Taking::Same,
                (true, true) => Taking::Review,
                (true, false) => Taking::Replace,
            };
            assert_eq!(take(false, differs, is_reviewed, has_entries), expected);
        }
    }

    #[test]
    fn a_failed_list_is_asked_for_again_within_the_hour() {
        let list = Checked { at: Some(1_000.0), interval: Some(8_000.0), has_failed: false };
        assert!(!list.is_due(8_999.0) && list.is_due(9_000.0) && list.is_due(999.0));
        let failed = Checked { has_failed: true, ..list };
        assert!(!failed.is_due(4_599.0) && failed.is_due(4_600.0));
        assert!(Checked { at: None, ..list }.is_due(0.0));
        let usual = Checked { interval: None, ..list };
        assert!(!usual.is_due(1_000.0 + USUAL_WAIT - 1.0) && usual.is_due(1_000.0 + USUAL_WAIT));
    }

    #[test]
    fn a_list_is_outdated_after_twice_its_interval_but_not_within_two_weeks() {
        let list = Checked { at: Some(0.0), interval: Some(3_600.0), has_failed: false };
        assert!(!list.is_stale(STALE_MINIMUM) && list.is_stale(STALE_MINIMUM + 1.0));
        let slow = Checked { interval: Some(STALE_MINIMUM), ..list };
        assert!(!slow.is_stale(2.0 * STALE_MINIMUM) && slow.is_stale(2.0 * STALE_MINIMUM + 1.0));
        assert!(!Checked { at: None, ..list }.is_stale(1e12) && Checked { has_failed: true, ..list }.is_stale(0.0));
    }

    #[test]
    fn copies_are_compared_by_their_texts() {
        let (old, new) = (names(&["c", "a", "b"]), names(&["z", "b", "d", "a"]));
        assert!(differ(&new, &old) && !differ(&old, &names(&["a", "b", "c"])) && differ(&old, &names(&["a", "b", "x"])));
        assert!(only_in(&new, &old) == names(&["d", "z"]) && only_in(&old, &new) == names(&["c"]));
        assert!(only_in(&names(&["b", "a", "b"]), &Names::default()) == names(&["a", "b"]) && only_in(&old, &old).is_empty());
    }
}
