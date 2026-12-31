
use std::collections::{HashMap, VecDeque};

pub const SLOTS: usize = 10;
const SLOT_SECONDS: f64 = 6.0;
const TICKS_KEPT: usize = 3;

const LEAST_ROOM: usize = 256;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Moved {
    pub key: u64,
    pub up: f64,
    pub down: f64,
}

#[derive(Clone, Copy, PartialEq, Debug, Default)]
struct Pair {
    up: f64,
    down: f64,
}

impl Pair {
    fn add(&mut self, up: f64, down: f64) {
        self.up += up;
        self.down += down;
    }
}

#[derive(Default)]
pub struct LiveRates {
    ticks: VecDeque<(Vec<Moved>, f64)>,
    open: HashMap<u64, Pair>,
    open_seconds: f64,
    slots: HashMap<u64, [Pair; SLOTS]>,
}

impl LiveRates {
    pub fn tick(&mut self, moved: &[Moved], seconds: f64, keeps_history: bool) -> bool {
        self.ticks.push_back((moved.to_vec(), seconds));
        while self.ticks.len() > TICKS_KEPT {
            self.ticks.pop_front();
        }
        if !keeps_history {
            let had = !self.slots.is_empty();
            (self.open, self.open_seconds, self.slots) = (HashMap::new(), 0.0, HashMap::new());
            return had;
        }
        for one in moved {
            self.open.entry(one.key).or_default().add(one.up, one.down);
        }
        self.open_seconds += seconds.max(0.0);
        if self.open_seconds < SLOT_SECONDS {
            return false;
        }
        self.close();
        true
    }

    fn close(&mut self) {
        let (open, seconds) = (std::mem::take(&mut self.open), std::mem::take(&mut self.open_seconds));
        for key in open.keys() {
            self.slots.entry(*key).or_default();
        }
        self.slots.retain(|key, rates| {
            let moved = open.get(key).copied().unwrap_or_default();
            rates.rotate_left(1);
            if let Some(last) = rates.last_mut() {
                *last = Pair { up: moved.up / seconds, down: moved.down / seconds };
            }
            rates.iter().any(|rate| rate.up > 0.0 || rate.down > 0.0)
        });
        if self.slots.capacity() / 4 > self.slots.len().max(LEAST_ROOM) {
            self.slots.shrink_to_fit();
        }
    }

    pub fn now(&self) -> Vec<Moved> {
        let window: f64 = self.ticks.iter().map(|(_, seconds)| seconds).sum();
        let mut sums: HashMap<u64, Pair> = HashMap::new();
        for one in self.ticks.iter().flat_map(|(moved, _)| moved) {
            sums.entry(one.key).or_default().add(one.up / window, one.down / window);
        }
        let mut rates: Vec<Moved> = sums.into_iter().map(|(key, sum)| Moved { key, up: sum.up, down: sum.down }).collect();
        rates.sort_unstable_by_key(|rate| rate.key);
        rates
    }

    pub fn history(&self) -> Vec<Moved> {
        let mut keys: Vec<&u64> = self.slots.keys().collect();
        keys.sort_unstable();
        keys.into_iter()
            .filter_map(|key| self.slots.get(key).map(|rates| (*key, rates)))
            .flat_map(|(key, rates)| rates.iter().map(move |rate| Moved { key, up: rate.up, down: rate.down }))
            .collect()
    }

    pub fn history_len(&self) -> usize {
        self.slots.len().saturating_mul(SLOTS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moved(key: u64, up: f64, down: f64) -> Moved {
        Moved { key, up, down }
    }

    #[test]
    fn the_rate_is_that_of_the_last_three_ticks() {
        let mut rates = LiveRates::default();
        rates.tick(&[moved(1, 30.0, 300.0)], 1.0, false);
        assert_eq!(rates.now(), [moved(1, 30.0, 300.0)]);
        rates.tick(&[moved(2, 8.0, 0.0)], 1.0, false);
        assert_eq!(rates.now(), [moved(1, 15.0, 150.0), moved(2, 4.0, 0.0)]);
        rates.tick(&[], 2.0, false);
        assert_eq!(rates.now(), [moved(1, 7.5, 75.0), moved(2, 2.0, 0.0)]);
        rates.tick(&[], 1.0, false);
        assert_eq!(rates.now(), [moved(2, 2.0, 0.0)]);
        rates.tick(&[], 1.0, false);
        assert_eq!(rates.now(), []);
    }

    #[test]
    fn the_same_connection_twice_in_a_tick_is_added_up() {
        let mut rates = LiveRates::default();
        assert!(rates.tick(&[moved(1, 6.0, 0.0), moved(1, 6.0, 12.0)], 6.0, true));
        assert_eq!(rates.now(), [moved(1, 2.0, 2.0)]);
        assert_eq!(rates.history().last(), Some(&moved(1, 2.0, 2.0)));
    }

    #[test]
    fn a_slot_closes_after_six_seconds() {
        let mut rates = LiveRates::default();
        for _ in 0..5 {
            assert!(!rates.tick(&[moved(1, 60.0, 600.0)], 1.0, true));
        }
        assert_eq!((rates.history(), rates.history_len()), (vec![], 0));
        assert!(rates.tick(&[moved(1, 60.0, 600.0)], 1.0, true));
        let history = rates.history();
        assert_eq!((history.len(), rates.history_len()), (SLOTS, SLOTS));
        assert_eq!(history.split_last(), Some((&moved(1, 60.0, 600.0), [moved(1, 0.0, 0.0); 9].as_slice())));
        assert!(!rates.tick(&[], 5.9, true));
        assert!(rates.tick(&[moved(1, 0.0, 61.0)], 0.2, true));
        let last: Vec<f64> = rates.history().iter().rev().take(3).map(|rate| rate.down).collect();
        assert!((last.first().copied().unwrap_or_default() - 10.0).abs() < 1e-9);
        assert_eq!(last.get(1..), Some([600.0, 0.0].as_slice()));
    }

    #[test]
    fn one_quiet_for_a_minute_is_dropped() {
        let mut rates = LiveRates::default();
        rates.tick(&[moved(1, 0.0, 6.0), moved(2, 6.0, 0.0), moved(3, 0.0, 0.0)], 6.0, true);
        assert_eq!(rates.history_len(), 2 * SLOTS);
        for _ in 1..SLOTS {
            rates.tick(&[moved(2, 6.0, 0.0)], 6.0, true);
        }
        assert_eq!(rates.history_len(), 2 * SLOTS);
        rates.tick(&[], 6.0, true);
        assert!(rates.history().iter().all(|rate| rate.key == 2) && rates.history_len() == SLOTS);
    }

    #[test]
    fn the_room_of_a_peak_is_given_back() {
        let mut rates = LiveRates::default();
        let peak: Vec<Moved> = (0..20_000).map(|key| moved(key, 6.0, 0.0)).collect();
        rates.tick(&peak, 6.0, true);
        assert!(rates.slots.capacity() >= 20_000);
        for _ in 0..SLOTS {
            rates.tick(&[moved(1, 6.0, 0.0)], 6.0, true);
        }
        assert_eq!(rates.history_len(), SLOTS);
        assert!(rates.slots.capacity() < 100, "{}", rates.slots.capacity());
        assert!(rates.open.capacity() < 100 && rates.ticks.iter().all(|(moved, _)| moved.capacity() < 100));
    }

    #[test]
    fn a_history_not_kept_is_forgotten_with_its_open_slot() {
        let mut rates = LiveRates::default();
        rates.tick(&[moved(1, 6.0, 6.0)], 6.0, true);
        rates.tick(&[moved(1, 6.0, 6.0)], 5.0, true);
        assert!(rates.tick(&[], 1.0, false));
        assert!(!rates.tick(&[], 1.0, false));
        assert_eq!(rates.history_len(), 0);
        assert!(!rates.tick(&[], 5.0, true));
        assert!(rates.tick(&[moved(2, 6.0, 0.0)], 1.0, true));
        assert_eq!(rates.history().last(), Some(&moved(2, 1.0, 0.0)));
        assert_eq!(rates.history_len(), SLOTS);
    }

    #[test]
    fn odd_numbers_do_no_harm() {
        let mut rates = LiveRates::default();
        for seconds in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::MAX, 6.0] {
            for amount in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::MAX] {
                rates.tick(&[moved(u64::MAX, amount, amount), moved(0, amount, 1.0)], seconds, true);
                assert!(rates.now().len() <= 2 && rates.history().len() == rates.history_len());
            }
        }
    }
}
