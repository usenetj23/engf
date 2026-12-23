
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};

pub const RANKS: usize = 8;
const TOP: u8 = 7;

#[derive(Clone, Copy, Debug)]
struct Item {
    ticket: u64,
    seq: u64,
    queued_at: u64,
    rank: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub capacity: usize,
    pub lease: u64,
    pub age: u64,
    pub max_queued: usize,
    pub uncapped: u8,
}

#[derive(Debug)]
pub struct RelayOrder {
    flows: HashMap<u64, VecDeque<Item>>,
    heads: [BinaryHeap<Reverse<(u64, u64)>>; RANKS],
    running: VecDeque<(u64, u64)>,
    queued: usize,
    seq: u64,
    limits: Limits,
}

impl RelayOrder {
    pub fn new(limits: Limits) -> Self {
        let limits = Limits {
            capacity: limits.capacity.max(1),
            age: limits.age.max(1),
            max_queued: limits.max_queued.max(1),
            uncapped: limits.uncapped.min(TOP),
            ..limits
        };
        Self { flows: HashMap::new(), heads: Default::default(), running: VecDeque::new(), queued: 0, seq: 0, limits }
    }

    pub fn queued(&self) -> usize {
        self.queued
    }

    pub fn running(&self) -> usize {
        self.running.len()
    }

    pub fn push(&mut self, flow: u64, rank: u8, ticket: u64, now: u64) -> bool {
        if self.queued >= self.limits.max_queued {
            return false;
        }
        let item = Item { ticket, seq: self.seq, queued_at: now, rank: rank.min(TOP) };
        self.seq = self.seq.wrapping_add(1);
        self.queued = self.queued.saturating_add(1);
        let items = self.flows.entry(flow).or_default();
        items.push_back(item);
        if items.len() == 1 {
            self.add_head(flow, item);
        }
        true
    }

    pub fn next(&mut self, now: u64) -> Option<u64> {
        self.expire(now);
        if let Some(rank) = (self.limits.uncapped..=TOP).rev().find(|rank| self.heap(*rank).is_some_and(|heap| !heap.is_empty())) {
            return self.take(rank);
        }
        if self.running.len() >= self.limits.capacity {
            return None;
        }
        let rank = self.capped_choice(now)?;
        let ticket = self.take(rank)?;
        self.running.push_back((ticket, now));
        Some(ticket)
    }

    pub fn done(&mut self, ticket: u64) {
        if let Some(index) = self.running.iter().position(|(running, _)| *running == ticket) {
            self.running.remove(index);
        }
    }

    pub fn wake_at(&self) -> Option<u64> {
        if self.queued == 0 || self.running.len() < self.limits.capacity {
            return None;
        }
        self.running.front().map(|(_, started)| started.saturating_add(self.limits.lease))
    }

    fn heap(&self, rank: u8) -> Option<&BinaryHeap<Reverse<(u64, u64)>>> {
        self.heads.get(usize::from(rank))
    }

    fn expire(&mut self, now: u64) {
        while self.running.front().is_some_and(|(_, started)| now.saturating_sub(*started) >= self.limits.lease) {
            self.running.pop_front();
        }
    }

    fn add_head(&mut self, flow: u64, item: Item) {
        if let Some(heap) = self.heads.get_mut(usize::from(item.rank)) {
            heap.push(Reverse((item.seq, flow)));
        }
    }

    fn capped_choice(&self, now: u64) -> Option<u8> {
        let ceiling = self.limits.uncapped.saturating_sub(1);
        (0..self.limits.uncapped)
            .filter_map(|rank| {
                let Reverse((seq, flow)) = *self.heap(rank)?.peek()?;
                let item = self.flows.get(&flow)?.front()?;
                let risen = now.saturating_sub(item.queued_at).checked_div(self.limits.age).unwrap_or(0);
                let effective = u64::from(rank).saturating_add(risen).min(u64::from(ceiling));
                Some((effective, Reverse(seq), rank))
            })
            .max()
            .map(|(_, _, rank)| rank)
    }

    fn take(&mut self, rank: u8) -> Option<u64> {
        let Reverse((_, flow)) = self.heads.get_mut(usize::from(rank))?.pop()?;
        let items = self.flows.get_mut(&flow)?;
        let item = items.pop_front()?;
        let next = items.front().copied();
        if items.is_empty() {
            self.flows.remove(&flow);
        }
        if let Some(next) = next {
            self.add_head(flow, next);
        }
        self.queued = self.queued.saturating_sub(1);
        Some(item.ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const VOICE: u8 = 5;
    const RESPONSIVE: u8 = 2;
    const BEST_EFFORT: u8 = 1;
    const BACKGROUND: u8 = 0;

    fn limits(capacity: usize) -> Limits {
        Limits { capacity, lease: 20 * MS, age: 100 * MS, max_queued: 1 << 20, uncapped: 3 }
    }

    fn drain(order: &mut RelayOrder, now: u64) -> Vec<u64> {
        std::iter::from_fn(|| order.next(now)).collect()
    }

    #[test]
    fn higher_rank_goes_first_and_equal_ranks_keep_their_arrival() {
        let mut order = RelayOrder::new(limits(usize::MAX));
        order.push(1, BEST_EFFORT, 10, 0);
        order.push(2, BEST_EFFORT, 20, 0);
        order.push(3, RESPONSIVE, 30, 0);
        order.push(4, BACKGROUND, 40, 0);
        order.push(5, VOICE, 50, 0);
        assert_eq!(drain(&mut order, 0), vec![50, 30, 10, 20, 40]);
    }

    #[test]
    fn a_flow_keeps_its_order_whatever_its_later_ranks() {
        let mut order = RelayOrder::new(limits(usize::MAX));
        order.push(1, BACKGROUND, 1, 0);
        order.push(1, VOICE, 2, 0);
        order.push(2, RESPONSIVE, 3, 0);
        assert_eq!(drain(&mut order, 0), vec![3, 1, 2]);
    }

    #[test]
    fn high_rank_steps_never_wait_under_saturation() {
        let mut order = RelayOrder::new(limits(32));
        let mut ticket = 0u64;
        let mut now = 0u64;
        for step in 0..2_000u64 {
            for flow in 0..400u64 {
                if step == 0 || flow % 7 == step % 7 {
                    order.push(flow, if flow % 2 == 0 { BACKGROUND } else { BEST_EFFORT }, ticket, now);
                    ticket += 1;
                }
            }
            let voice = ticket;
            order.push(10_000 + step % 2, VOICE, voice, now);
            ticket += 1;
            assert_eq!(order.next(now), Some(voice), "voice waited at {} ms", now / MS);
            while order.next(now).is_some() {}
            assert!(order.running() <= 32);
            now += MS;
        }
    }

    #[test]
    fn a_waiting_step_rises_one_rank_per_age() {
        let mut order = RelayOrder::new(limits(1));
        order.push(1, BACKGROUND, 1, 0);
        order.push(2, BEST_EFFORT, 2, 50 * MS);
        assert_eq!(order.next(60 * MS), Some(2));
        order.done(2);
        order.push(3, BEST_EFFORT, 3, 90 * MS);
        assert_eq!(order.next(100 * MS), Some(1));
        order.done(1);
        order.push(4, RESPONSIVE, 4, 100 * MS);
        assert_eq!(order.next(100 * MS), Some(4));
        order.done(4);
        assert_eq!(order.next(100 * MS), Some(3));
    }

    #[test]
    fn background_is_served_within_its_age_while_best_effort_keeps_the_cap_full() {
        let capacity = 4;
        let mut order = RelayOrder::new(limits(capacity));
        let mut ticket = 1u64;
        for _ in 0..capacity * 2 {
            order.push(ticket, BEST_EFFORT, ticket, 0);
            ticket += 1;
        }
        order.push(0, BACKGROUND, 0, 0);
        let mut running: VecDeque<(u64, u64)> = VecDeque::new();
        let mut now = 0;
        let served = loop {
            while running.front().is_some_and(|(_, started)| now - started >= 5 * MS) {
                let (done, _) = running.pop_front().unwrap();
                order.done(done);
            }
            let mut picked = None;
            while let Some(next) = order.next(now) {
                running.push_back((next, now));
                if next == 0 {
                    picked = Some(now);
                }
                order.push(ticket, BEST_EFFORT, ticket, now);
                ticket += 1;
            }
            if let Some(at) = picked {
                break at;
            }
            assert!(now <= 300 * MS, "background starved");
            now += MS;
        };
        assert!((100 * MS..=110 * MS).contains(&served), "served at {} ms", served / MS);
    }

    #[test]
    fn capacity_holds_capped_steps_until_done_or_the_lease_ends() {
        let mut order = RelayOrder::new(Limits { capacity: 2, lease: 100, age: 1_000, max_queued: 100, uncapped: 3 });
        for ticket in 0..4 {
            order.push(ticket, BEST_EFFORT, ticket, 0);
        }
        assert_eq!(order.next(0), Some(0));
        assert_eq!(order.next(10), Some(1));
        assert_eq!(order.next(20), None);
        assert_eq!(order.wake_at(), Some(100));
        order.done(1);
        assert_eq!(order.next(30), Some(2));
        assert_eq!(order.next(99), None);
        assert_eq!(order.next(100), Some(3));
        order.done(0);
        order.done(42);
        assert_eq!(order.running(), 2);
        assert_eq!(order.wake_at(), None);
    }

    #[test]
    fn a_full_queue_refuses_and_ranks_are_clamped() {
        let mut order = RelayOrder::new(Limits { capacity: 1, lease: 1, age: 1, max_queued: 2, uncapped: 3 });
        assert!(order.push(1, 200, 1, 0));
        assert!(order.push(2, BEST_EFFORT, 2, 0));
        assert!(!order.push(3, 0, 3, 0));
        assert_eq!(order.next(0), Some(1));
        assert_eq!(order.running(), 0);
    }

    #[test]
    fn every_flow_keeps_its_order_in_a_random_mix() {
        let mut order = RelayOrder::new(limits(8));
        let mut state = 0x2545_f491_u64;
        let mut flow_of: HashMap<u64, u64> = HashMap::new();
        let mut last_of_flow: HashMap<u64, u64> = HashMap::new();
        let mut now = 0;
        for ticket in 0..20_000u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let flow = state % 23;
            flow_of.insert(ticket, flow);
            assert!(order.push(flow, u8::try_from((state >> 8) % 8).unwrap(), ticket, now));
            now += MS / 4;
            while let Some(picked) = order.next(now) {
                if state.is_multiple_of(3) {
                    order.done(picked);
                }
                if let Some(last) = last_of_flow.insert(flow_of[&picked], picked) {
                    assert!(last < picked, "flow {} out of order", flow_of[&picked]);
                }
            }
        }
    }
}
