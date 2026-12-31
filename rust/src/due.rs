
pub fn is_due(last: Option<f64>, wait: f64, now: f64) -> bool {
    last.is_none_or(|last| now < last || now - last >= wait)
}

const AHEAD: f64 = 60.0;

pub fn is_ahead(at: f64, now: f64) -> bool {
    at > now + AHEAD
}

pub fn is_recent(at: f64, span: f64, now: f64) -> bool {
    !is_ahead(at, now) && now - at < span
}

pub const UNSEEN: u64 = 10;

pub const SCHEDULES: u8 = 1;
pub const WINDOWS: u8 = 2;
pub const MENU_BAR_ITEM: u8 = 4;
pub const SAVE: u8 = 8;
pub const MINUTE: u8 = 16;

pub fn work(second: u64, shows_window: bool, item: u64) -> u8 {
    let each = |seconds: u64, bit: u8| if second.is_multiple_of(seconds.max(1)) { bit } else { 0 };
    each(20, SCHEDULES) | each(if shows_window { 1 } else { UNSEEN }, WINDOWS) | each(item, MENU_BAR_ITEM) | each(5, SAVE) | each(60, MINUTE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_set_back_does_not_put_it_off() {
        assert!(is_due(None, 60.0, 0.0) && is_due(Some(0.0), 60.0, 60.0) && !is_due(Some(0.0), 60.0, 59.9) && is_due(Some(100.0), 60.0, 99.0));
    }

    #[test]
    fn a_time_from_before_the_clock_was_set_back_does_not_count() {
        assert!(is_recent(100.0, 60.0, 159.9) && !is_recent(100.0, 60.0, 160.0));
        assert!(is_recent(100.0, 60.0, 40.0) && !is_recent(100.0, 60.0, 39.9));
        assert!(!is_ahead(100.0, 40.0) && is_ahead(100.0, 39.9));
    }

    #[test]
    fn a_minute_holds_each_kind_of_work_as_often_as_it_should() {
        let count = |bit, shows, item| (1..=60).filter(|second| work(*second, shows, item) & bit != 0).count();
        assert_eq!([SCHEDULES, WINDOWS, MENU_BAR_ITEM, SAVE, MINUTE].map(|bit| count(bit, false, 3)), [3, 6, 20, 12, 1]);
        assert_eq!((count(WINDOWS, true, 1), count(MENU_BAR_ITEM, true, 0)), (60, 60));
    }
}
