
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
struct Entry {
    heard: f64,
    cut: bool,
}

pub struct FlowTable {
    flows: HashMap<u128, Entry>,
    told: HashSet<u128>,
    capacity: usize,
    idle_age: f64,
    evicted: Vec<u128>,
    next_look: f64,
}

const LOOK_AGAIN: f64 = 30.0;

impl FlowTable {
    pub fn new(capacity: usize, idle_age: f64) -> Self {
        Self { flows: HashMap::new(), told: HashSet::new(), capacity: capacity.max(1), idle_age, evicted: Vec::new(), next_look: f64::NEG_INFINITY }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn knows(&self, id: u128) -> bool {
        self.flows.contains_key(&id)
    }

    pub fn eviction_size(&self) -> usize {
        (self.capacity / 8).max(1)
    }

    fn hard_limit(&self) -> usize {
        self.capacity.saturating_mul(2)
    }

    pub fn heard(&mut self, id: u128, now: f64) -> usize {
        if let Some(entry) = self.flows.get_mut(&id) {
            entry.heard = entry.heard.max(now);
            return 0;
        }
        let before = self.evicted.len();
        if self.flows.len() >= self.capacity {
            self.make_room(now);
        }
        self.flows.insert(id, Entry { heard: now, cut: false });
        self.evicted.len().saturating_sub(before)
    }

    fn make_room(&mut self, now: f64) {
        let count = self.eviction_size();
        if self.flows.len() >= self.hard_limit() {
            let mut all: Vec<(f64, u128)> = self.flows.iter().map(|(id, entry)| (entry.heard, *id)).collect();
            self.forget_oldest(&mut all, count);
            return;
        }
        if now < self.next_look {
            return;
        }
        let idle_age = self.idle_age;
        let mut candidates: Vec<(f64, u128)> = self
            .flows
            .iter()
            .filter(|(_, entry)| entry.cut || now - entry.heard >= idle_age)
            .map(|(id, entry)| (if entry.cut { f64::NEG_INFINITY } else { entry.heard }, *id))
            .collect();
        if candidates.is_empty() {
            self.next_look = now + LOOK_AGAIN;
            return;
        }
        self.forget_oldest(&mut candidates, count);
    }

    fn forget_oldest(&mut self, ages: &mut [(f64, u128)], count: usize) {
        let count = count.min(ages.len());
        let by_age = |a: &(f64, u128), b: &(f64, u128)| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1));
        if count < ages.len() {
            ages.select_nth_unstable_by(count, by_age);
        }
        if let Some(chosen) = ages.get_mut(..count) {
            chosen.sort_unstable_by(by_age);
        }
        for (_, id) in ages.iter().take(count) {
            self.flows.remove(id);
            self.evicted.push(*id);
        }
    }

    pub fn take_evicted(&mut self, most: usize) -> Vec<u128> {
        let count = most.min(self.evicted.len());
        self.evicted.drain(..count).collect()
    }

    pub fn cut(&mut self, id: u128) -> bool {
        let Some(entry) = self.flows.get_mut(&id) else { return false };
        entry.cut = true;
        self.told.insert(id)
    }

    pub fn is_told(&self, id: u128) -> bool {
        self.told.contains(&id)
    }

    pub fn forget(&mut self, id: u128) -> bool {
        self.flows.remove(&id);
        !self.told.remove(&id)
    }

    pub fn close(&mut self, id: u128) {
        self.flows.remove(&id);
    }

    pub fn over_capacity(&self) -> usize {
        self.flows.len().saturating_sub(self.capacity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(capacity: usize) -> FlowTable {
        let mut table = FlowTable::new(capacity, 600.0);
        for id in 0..capacity as u128 {
            assert_eq!(table.heard(id, id as f64), 0);
        }
        table
    }

    #[test]
    fn a_known_flow_or_a_table_with_room_forgets_nothing() {
        let mut table = full(16);
        assert_eq!(table.heard(3, 50.0), 0);
        assert!(table.take_evicted(10).is_empty());
    }

    #[test]
    fn room_is_made_from_cut_flows_first_then_quiet_ones() {
        let mut table = full(16);
        table.cut(9);
        table.cut(12);
        assert_eq!(table.heard(100, 610.0), 2);
        let mut first = table.take_evicted(10);
        first.sort_unstable();
        assert_eq!(first, vec![9, 12]);
        assert_eq!(table.heard(101, 611.0), 0);
        assert_eq!(table.heard(102, 612.0), 2);
        let mut quiet = table.take_evicted(10);
        quiet.sort_unstable();
        assert_eq!(quiet, vec![0, 1]);
    }

    #[test]
    fn live_flows_are_kept_up_to_twice_the_capacity() {
        let mut table = full(16);
        for id in 100..116u128 {
            assert_eq!(table.heard(id, 20.0), 0);
        }
        assert_eq!(table.len(), 32);
        assert_eq!(table.over_capacity(), 16);
        assert_eq!(table.heard(200, 21.0), 2);
        let mut oldest = table.take_evicted(1);
        oldest.extend(table.take_evicted(5));
        oldest.sort_unstable();
        assert_eq!(oldest, vec![0, 1]);
        assert_eq!(table.len(), 31);
    }

    #[test]
    fn a_full_table_that_found_nothing_does_not_look_again_at_once() {
        let mut table = full(16);
        assert_eq!(table.heard(100, 20.0), 0);
        table.cut(5);
        assert_eq!(table.heard(101, 21.0), 0);
        assert_eq!(table.heard(102, 20.0 + LOOK_AGAIN), 1);
        assert_eq!(table.take_evicted(10), vec![5]);
    }

    #[test]
    fn the_end_of_a_flow_is_told_once() {
        let mut table = full(16);
        assert!(table.cut(3) && table.is_told(3));
        assert!(!table.cut(3) && !table.forget(3));
        assert!(!table.is_told(3) && !table.cut(3));
        assert!(!table.is_told(4) && table.forget(4));
        assert_eq!(table.heard(100, 15.0), 0);
        assert_eq!(table.heard(101, 15.0), 0);
        assert!(table.cut(5));
        assert_eq!(table.heard(102, 15.0), 1);
        assert_eq!(table.take_evicted(9), vec![5]);
        assert!(table.is_told(5) && !table.forget(5) && !table.is_told(5));
    }

    #[test]
    fn of_equal_flows_the_same_ones_make_room() {
        for _ in 0..8 {
            let mut table = FlowTable::new(64, 600.0);
            for id in (0..100).rev() {
                table.heard(id, 0.0);
                table.cut(id);
            }
            let evicted = table.take_evicted(100);
            let again = {
                let mut table = FlowTable::new(64, 600.0);
                for id in (0..100).rev() {
                    table.heard(id, 0.0);
                    table.cut(id);
                }
                table.take_evicted(100)
            };
            assert!(evicted.len() > 1 && evicted == again);
        }
    }

    #[test]
    fn forgotten_flows_and_odd_times_do_no_harm() {
        let mut table = FlowTable::new(0, 600.0);
        table.forget(7);
        table.cut(8);
        assert_eq!(table.heard(1, f64::NAN), 0);
        assert_eq!(table.heard(2, f64::NAN), 0);
        assert_eq!(table.heard(3, 1.0), 1);
        assert_eq!(table.take_evicted(10).len(), 1);
    }
}
