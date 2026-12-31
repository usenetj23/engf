
use super::is_before;
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pattern {
    Scan { system_weight: u64 },
    Burst,
    Guessing,
    Upload,
}

#[derive(Clone)]
struct Event {
    time: f64,
    port: u16,
    amount: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Evidence {
    pub first: f64,
    pub last: f64,
    pub total: u64,
    pub events: u64,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub of_address: usize,
    pub in_all: usize,
}

#[derive(Clone)]
pub struct Window {
    pattern: Pattern,
    seconds: f64,
    limits: Limits,
    threshold: u64,
    ports: Vec<u16>,
    addresses: HashMap<Box<[u8]>, VecDeque<Event>>,
    count: usize,
}

impl Window {
    pub fn new(pattern: Pattern, seconds: f64, limits: Limits, threshold: u64, ports: &[u16]) -> Self {
        Self { pattern, seconds, limits, threshold, ports: ports.to_vec(), addresses: HashMap::new(), count: 0 }
    }

    fn sweep(&mut self, address: &[u8], now: f64) {
        let cutoff = now - self.seconds;
        self.addresses.retain(|_, events| {
            events.retain(|e| !is_before(e.time, cutoff));
            !events.is_empty()
        });
        self.count = self.addresses.values().fold(0, |all, events| all.saturating_add(events.len()));
        let last = |events: &VecDeque<Event>| events.iter().fold(f64::NEG_INFINITY, |last, e| last.max(e.time));
        let mut quiet: Vec<(f64, Box<[u8]>)> =
            self.addresses.iter().filter(|(name, _)| ***name != *address).map(|(name, events)| (last(events), name.clone())).collect();
        quiet.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let enough = self.limits.in_all.saturating_sub(self.limits.in_all / 4);
        for (_, name) in quiet {
            if self.count <= enough {
                break;
            }
            self.count = self.count.saturating_sub(self.addresses.remove(&name).map_or(0, |events| events.len()));
        }
    }

    pub fn observe(&mut self, address: &[u8], port: u16, amount: u64, now: f64) -> Option<Evidence> {
        if amount == 0 || (self.pattern == Pattern::Guessing && !self.ports.contains(&port)) {
            return None;
        }
        if self.count >= self.limits.in_all {
            self.sweep(address, now);
        }
        let events = self.addresses.entry(address.into()).or_default();
        let before = events.len();
        events.push_back(Event { time: now, port, amount });
        let cutoff = now - self.seconds;
        events.retain(|e| !is_before(e.time, cutoff));
        while events.len() > self.limits.of_address {
            events.pop_front();
        }
        self.count = self.count.saturating_sub(before).saturating_add(events.len());
        let events = &*events;
        let is_one_port = self.pattern == Pattern::Guessing;
        let mine = || events.iter().filter(|e| e.time <= now && (!is_one_port || e.port == port));
        let (total, score) = match self.pattern {
            Pattern::Scan { system_weight } => {
                let mut ports: Vec<u16> = mine().map(|e| e.port).collect();
                ports.sort_unstable();
                ports.dedup();
                let score = ports.iter().fold(0_u64, |sum, p| sum.saturating_add(if *p < 1_024 { system_weight } else { 1 }));
                (ports.len() as u64, score)
            }
            Pattern::Burst | Pattern::Guessing => {
                let sum = mine().fold(0_u64, |sum, e| sum.saturating_add(e.amount));
                (sum, sum)
            }
            Pattern::Upload => {
                let sum = mine().fold(0_u64, |sum, e| sum.wrapping_add(e.amount));
                (sum, sum)
            }
        };
        if score < self.threshold {
            return None;
        }
        let times = || mine().map(|e| e.time);
        Some(Evidence {
            first: times().reduce(|a, b| if b < a { b } else { a }).unwrap_or(now),
            last: times().reduce(|a, b| if a < b { b } else { a }).unwrap_or(now),
            total,
            events: mine().count() as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEW: Limits = Limits { of_address: 100, in_all: 400 };

    #[test]
    fn others_do_not_hide_what_one_address_does() {
        let mut w = Window::new(Pattern::Burst, 60.0, Limits { of_address: 5, in_all: 40 }, 5, &[]);
        for other in 0..250u8 {
            assert_eq!(w.observe(&[other], 0, 1, 0.0), None);
            assert!(w.count <= 40 && w.count == w.addresses.values().map(VecDeque::len).sum::<usize>());
        }
        let mut w = Window::new(Pattern::Burst, 60.0, Limits { of_address: 5, in_all: 400 }, 5, &[]);
        let found = (0..5u8).map(|second| {
            (0..60u8).for_each(|other| assert_eq!(w.observe(&[second, other], 0, 1, f64::from(second)), None));
            w.observe(b"slow", 0, 1, f64::from(second)).map(|e| e.total)
        });
        assert_eq!(found.collect::<Vec<_>>(), [None, None, None, None, Some(5)]);
    }

    #[test]
    fn the_quiet_go_first_and_old_events_do() {
        let mut w = Window::new(Pattern::Burst, 60.0, Limits { of_address: 5, in_all: 8 }, 99, &[]);
        for n in 0..8u8 {
            w.observe(&[n], 0, 1, f64::from(n));
        }
        let left = |w: &Window| {
            let mut left: Vec<(u8, usize)> = w.addresses.iter().map(|(name, events)| (name[0], events.len())).collect();
            left.sort_unstable();
            left
        };
        assert_eq!(left(&w).len(), 8, "eight are not too many");
        w.observe(&[0], 0, 1, 8.0);
        assert_eq!((left(&w), w.count), (vec![(0, 2), (3, 1), (4, 1), (5, 1), (6, 1), (7, 1)], 7), "down to six, not its own, and the new one");
        w.observe(&[8], 0, 1, 9.0);
        w.observe(&[9], 0, 1, 66.5);
        assert_eq!((left(&w), w.count), (vec![(0, 1), (7, 1), (8, 1), (9, 1)], 4), "of the last minute");
    }

    #[test]
    fn ports_below_1024_weigh_more() {
        let mut w = Window::new(Pattern::Scan { system_weight: 3 }, 60.0, FEW, 7, &[]);
        assert_eq!(w.observe(b"a", 22, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 1.0), None);
        assert_eq!(w.observe(b"a", 80, 1, 2.0), None);
        assert_eq!(w.observe(b"b", 8_080, 1, 2.0), None);
        assert_eq!(w.observe(b"a", 8_080, 1, 3.0), Some(Evidence { first: 0.0, last: 3.0, total: 3, events: 4 }));
    }

    #[test]
    fn old_events_and_those_over_the_cap_go() {
        let mut w = Window::new(Pattern::Burst, 10.0, Limits { of_address: 3, in_all: 8 }, 3, &[]);
        assert_eq!(w.observe(b"a", 0, 2, 0.0), None);
        assert_eq!(w.observe(b"a", 0, 1, 10.0).map(|e| e.total), Some(3));
        assert_eq!(w.observe(b"a", 0, 1, 10.5), None);
        for _ in 0..5 {
            w.observe(b"a", 0, 1, 11.0);
        }
        assert_eq!((w.count, w.addresses.len()), (3, 1));
    }

    #[test]
    fn guessing_counts_one_port_and_uploads_count_bytes() {
        let mut w = Window::new(Pattern::Guessing, 60.0, FEW, 2, &[22, 23]);
        assert_eq!(w.observe(b"a", 80, 9, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 23, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 0.0).map(|e| e.total), Some(2));
        let mut w = Window::new(Pattern::Upload, 60.0, FEW, 10, &[]);
        assert_eq!(w.observe(b"a", 0, 0, 0.0), None);
        assert_eq!(w.observe(b"a", 0, 12, 5.0), Some(Evidence { first: 5.0, last: 5.0, total: 12, events: 1 }));
        assert_eq!(w.observe(b"a", 0, 3, 4.0), None);
    }
}
