
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    pub count: u64,
    pub at_least: bool,
}

pub fn refused(counted: Option<u64>, attempts: u64, was_last_refused: bool, has_moved: bool) -> Refused {
    match counted {
        Some(counted) => Refused { count: counted.min(attempts), at_least: false },
        None if !was_last_refused => Refused::default(),
        None if has_moved && attempts > 1 => Refused { count: 1, at_least: true },
        None => Refused { count: attempts, at_least: false },
    }
}

pub fn refused_within(within: u64, recorded: u64, attempts: u64, refused: u64) -> u64 {
    let let_through = attempts.saturating_sub(refused);
    recorded.max(within.saturating_sub(let_through)).min(within).min(refused)
}

pub fn newest(earlier: &[u64], total: u64, within: u64) -> Vec<u64> {
    let last = earlier.iter().fold(total, |rest, count| rest.saturating_sub(*count));
    let mut left = within.min(total);
    let mut found: Vec<u64> = std::iter::once(last)
        .chain(earlier.iter().rev().copied())
        .map(|count| {
            let part = count.min(left);
            left = left.saturating_sub(part);
            part
        })
        .collect();
    found.reverse();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_counted_stands() {
        assert_eq!(refused(Some(3), 10, false, true), Refused { count: 3, at_least: false });
        assert_eq!(refused(Some(0), 10, true, false), Refused::default());
        assert_eq!(refused(Some(12), 10, true, false).count, 10, "never more than there were");
    }

    #[test]
    fn a_row_from_before_tells_only_of_its_last_attempt() {
        assert_eq!(refused(None, 10, false, true), Refused::default());
        assert_eq!(refused(None, 10, true, false), Refused { count: 10, at_least: false });
        assert_eq!(refused(None, 10, true, true), Refused { count: 1, at_least: true });
        assert_eq!(refused(None, 1, true, true), Refused { count: 1, at_least: false }, "dropped after its first bytes");
    }

    #[test]
    fn the_newest_refusals_belong_to_the_last_who_refused() {
        assert_eq!(newest(&[100], 101, 101), [100, 1]);
        assert_eq!(newest(&[100], 101, 3), [2, 1]);
        assert_eq!(newest(&[4, 2], 10, 5), [0, 1, 4]);
        assert_eq!(newest(&[], 7, 9), [7]);
        assert_eq!(newest(&[9], 5, 3), [3, 0], "attempts were left out since");
        assert_eq!(newest(&[2], 5, 0), [0, 0]);
    }

    #[test]
    fn a_period_has_no_more_refusals_than_were_possible() {
        assert_eq!(refused_within(4, 0, 10, 0), 0);
        assert_eq!(refused_within(4, 0, 10, 10), 4, "all were refused, noted or not");
        assert_eq!(refused_within(4, 3, 10, 5), 3);
        assert_eq!(refused_within(8, 0, 10, 5), 3, "only five got through");
        assert_eq!(refused_within(2, 9, 10, 5), 2);
        assert_eq!(refused_within(1, 0, 10, 9), 0, "it was open then: seen, not opened");
    }
}
