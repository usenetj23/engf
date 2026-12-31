
use crate::wire::Reader;
use std::collections::{HashMap, VecDeque};

pub const WINDOW: f64 = 3_600.0;

pub struct Row {
    pub place: u32,
    pub key: u64,
    pub sent: u64,
    pub first: f64,
    pub last: f64,
}

impl Row {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { place: r.u32()?, key: r.u64()?, sent: r.u64()?, first: r.f64()?, last: r.f64()? })
    }
}

struct Sample {
    key: u64,
    at: f64,
    bytes: u64,
}

#[derive(Default)]
pub struct Uploads {
    samples: VecDeque<Sample>,
    counted: HashMap<u64, u64>,
    looked: Option<f64>,
}

impl Uploads {
    pub fn begin(&mut self, saved: &[Row], now: f64) {
        self.counted.extend(saved.iter().filter(|row| row.first < now - WINDOW || crate::due::is_ahead(row.first, now)).map(|row| (row.key, row.sent)));
    }

    pub fn observe(&mut self, rows: &[Row], now: f64) -> Vec<(u32, u64)> {
        let cutoff = now - WINDOW;
        let known = self.looked.replace(now).filter(|looked| *looked < cutoff).unwrap_or(cutoff);
        self.samples.retain(|sample| !(sample.at < cutoff || sample.at > now));
        for row in rows {
            let before = self.counted.insert(row.key, row.sent).unwrap_or(if row.first >= known { 0 } else { row.sent });
            let bytes = row.sent.checked_sub(before).unwrap_or(row.sent);
            if bytes > 0 {
                self.samples.push_back(Sample { key: row.key, at: row.last.max(cutoff).min(now), bytes });
            }
        }
        let mut sums: HashMap<u64, u64> = HashMap::new();
        for sample in &self.samples {
            let sum = sums.entry(sample.key).or_default();
            *sum = sum.saturating_add(sample.bytes);
        }
        rows.iter().filter_map(|row| Some((row.place, *sums.get(&row.key)?))).collect()
    }

    pub fn forget(&mut self, keys: &[u64]) {
        for key in keys {
            self.counted.remove(key);
        }
    }

    pub fn forget_all(&mut self) {
        self.counted.clear();
    }

    pub fn count(&self) -> usize {
        self.counted.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_000_000.0;

    fn row(key: u64, sent: u64, first: f64, last: f64) -> Row {
        Row { place: u32::try_from(key).unwrap() * 10, key, sent, first: NOW + first, last: NOW + last }
    }

    #[test]
    fn only_what_is_recent_counts() {
        let mut u = Uploads::default();
        assert_eq!(u.observe(&[row(1, 40, -3_600.0, 0.0), row(2, 900, -3_600.1, 0.0)], NOW), [(10, 40)]);
        assert_eq!(u.observe(&[row(1, 40, -3_600.0, 0.0), row(2, 903, -9_000.0, 300.0)], NOW + 300.0), [(10, 40), (20, 3)]);
        assert_eq!(u.observe(&[row(1, 40, 0.0, 0.0), row(2, 905, -9_000.0, 3_600.0)], NOW + 3_600.0), [(10, 40), (20, 5)]);
        assert_eq!(u.observe(&[row(1, 40, 0.0, 0.0), row(2, 905, 0.0, 0.0)], NOW + 3_900.1), [(20, 2)]);
        assert_eq!(u.observe(&[row(2, 905, 0.0, 0.0)], NOW + 7_300.0), []);
    }

    #[test]
    fn a_record_that_returns_counts_what_it_sent_meanwhile() {
        let mut u = Uploads::default();
        u.begin(&[row(1, 100, -90_000.0, 0.0), row(2, 100, -10.0, 0.0)], NOW);
        assert_eq!(u.count(), 1);
        assert_eq!(u.observe(&[], NOW), []);
        assert_eq!(u.observe(&[row(1, 300, -90_000.0, 86_400.0), row(2, 100, -10.0, 0.0)], NOW + 86_400.0), [(10, 200)]);
        assert_eq!(u.observe(&[row(1, 7, 86_000.0, 86_500.0)], NOW + 86_500.0), [(10, 207)]);
        let mut u = Uploads::default();
        u.begin(&[row(1, 100, 90_000.0, 90_000.0)], NOW);
        assert_eq!(u.observe(&[row(1, 103, 90_000.0, 60.0)], NOW + 60.0), [(10, 3)]);
    }

    #[test]
    fn after_a_long_sleep_what_came_since_the_last_look_counts_once() {
        let mut u = Uploads::default();
        u.observe(&[row(1, 10, -90_000.0, 0.0)], NOW);
        let rows = [row(1, 510, -90_000.0, 30.0), row(2, 700, 5.0, 40.0)];
        assert_eq!(u.observe(&rows, NOW + 7_200.0), [(10, 500), (20, 700)]);
        assert_eq!(u.observe(&rows, NOW + 7_260.0), []);
    }

    #[test]
    fn a_time_ahead_of_the_clock_and_a_clock_set_back() {
        let mut u = Uploads::default();
        assert_eq!(u.observe(&[row(1, 10, 0.0, 9_000.0)], NOW), [(10, 10)]);
        assert_eq!(u.observe(&[row(1, 10, 0.0, 9_000.0)], NOW - 1.0), [], "its time has not come");
        u.forget(&[1, 5]);
        assert_eq!(u.observe(&[row(1, 12, 0.0, 1.0)], NOW + 1.0), [(10, 12)]);
        assert_eq!(u.observe(&[row(2, u64::MAX, 0.0, 1.0), row(1, u64::MAX, 0.0, 1.0)], NOW + 1.0), [(20, u64::MAX), (10, u64::MAX)]);
        u.forget_all();
        assert_eq!(u.count(), 0);
    }

    #[test]
    fn times_are_kept_within_the_window() {
        let mut u = Uploads::default();
        let ahead = [row(1, 10, 0.0, 9_000.0)];
        assert_eq!((u.observe(&ahead, NOW), u.observe(&ahead, NOW + 10.0)), (vec![(10, 10)], vec![(10, 10)]));
        let mut u = Uploads::default();
        let long_ago = [row(1, 10, -3_600.0, -9_000.0)];
        u.begin(&long_ago, NOW);
        assert_eq!((u.count(), u.observe(&long_ago, NOW), u.observe(&long_ago, NOW), u.observe(&long_ago, NOW + 0.1)), (0, vec![(10, 10)], vec![(10, 10)], vec![]));
    }
}
