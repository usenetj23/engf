
use crate::wire::Reader;

const DAY: i64 = 1_440;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Clock {
    pub weekday: u8,
    pub minute: u16,
}

pub struct Schedule {
    days: u8,
    windows: Vec<(i64, i64)>,
}

impl Schedule {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { days: r.u8()?, windows: r.list(|r| Some((r.i64()?, r.i64()?)))? })
    }

    pub fn is_open(&self, clock: Clock) -> bool {
        let is_on = |weekday: u8| self.days == 0 || weekday.checked_sub(1).and_then(|day| 1u8.checked_shl(day.into())).is_some_and(|day| self.days & day != 0);
        let (today, yesterday) = (is_on(clock.weekday), is_on(if clock.weekday == 1 { 7 } else { clock.weekday.saturating_sub(1) }));
        let now = i64::from(clock.minute);
        if self.windows.is_empty() {
            return today;
        }
        self.windows.iter().any(|&(start, end)| {
            let is_valid = (0..DAY).contains(&start) && (0..=DAY).contains(&end) && start != end;
            is_valid && if start < end { today && (start..end).contains(&now) } else { (today && now >= start) || (yesterday && now < end) }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_open(days: u8, windows: &[(i64, i64)], weekday: u8, minute: u16) -> bool {
        Schedule { days, windows: windows.to_vec() }.is_open(Clock { weekday, minute })
    }

    #[test]
    fn opens_at_the_start_and_closes_at_the_end() {
        for (minute, expected) in [(479, false), (480, true), (1_199, true), (1_200, false)] {
            assert_eq!(is_open(0, &[(480, 1_200)], 3, minute), expected, "{minute}");
        }
        assert!(is_open(0, &[(0, 60), (1_380, 1_440)], 3, 1_439));
    }

    #[test]
    fn a_window_past_midnight_belongs_to_the_day_it_started_on() {
        let saturday = 1 << 6;
        let night = [(1_320, 360)];
        assert!(is_open(saturday, &night, 7, 1_320) && is_open(saturday, &night, 1, 359));
        assert!(!is_open(saturday, &night, 7, 359) && !is_open(saturday, &night, 1, 1_320) && !is_open(saturday, &night, 1, 360));
    }

    #[test]
    fn days_alone_are_whole_days() {
        assert!(is_open(0, &[], 5, 0) && is_open(1 << 4, &[], 5, 1_439) && !is_open(1 << 4, &[], 6, 0));
        assert!((1..=7).all(|day| !is_open(1 << 7, &[], day, 600)));
    }

    #[test]
    fn windows_that_make_no_sense_are_never_open() {
        for window in [(0, 0), (-1, 600), (1_440, 10), (10, 1_441), (i64::MIN, i64::MAX)] {
            assert!((0..1_440).all(|minute| !is_open(0, &[window], 2, minute)), "{window:?}");
        }
    }
}
