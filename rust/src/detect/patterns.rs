
use super::is_before;
use std::collections::VecDeque;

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
    address: Box<[u8]>,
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

#[derive(Clone)]
pub struct Window {
    pattern: Pattern,
    seconds: f64,
    stored: usize,
    threshold: u64,
    ports: Vec<u16>,
    events: VecDeque<Event>,
}

impl Window {
    pub fn new(pattern: Pattern, seconds: f64, stored: usize, threshold: u64, ports: &[u16]) -> Self {
        Self { pattern, seconds, stored, threshold, ports: ports.to_vec(), events: VecDeque::new() }
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    pub fn observe(&mut self, address: &[u8], port: u16, amount: u64, now: f64) -> Option<Evidence> {
        if amount == 0 || (self.pattern == Pattern::Guessing && !self.ports.contains(&port)) {
            return None;
        }
        self.events.push_back(Event { time: now, address: address.into(), port, amount });
        let cutoff = now - self.seconds;
        self.events.retain(|e| !is_before(e.time, cutoff));
        while self.events.len() > self.stored {
            self.events.pop_front();
        }
        let is_one_port = self.pattern == Pattern::Guessing;
        let mine = || self.events.iter().filter(|e| e.time <= now && (!is_one_port || e.port == port) && *e.address == *address);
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

    #[test]
    fn ports_below_1024_weigh_more() {
        let mut w = Window::new(Pattern::Scan { system_weight: 3 }, 60.0, 100, 7, &[]);
        assert_eq!(w.observe(b"a", 22, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 1.0), None);
        assert_eq!(w.observe(b"a", 80, 1, 2.0), None);
        assert_eq!(w.observe(b"b", 8_080, 1, 2.0), None);
        assert_eq!(w.observe(b"a", 8_080, 1, 3.0), Some(Evidence { first: 0.0, last: 3.0, total: 3, events: 4 }));
    }

    #[test]
    fn old_events_and_those_over_the_cap_go() {
        let mut w = Window::new(Pattern::Burst, 10.0, 3, 3, &[]);
        assert_eq!(w.observe(b"a", 0, 2, 0.0), None);
        assert_eq!(w.observe(b"a", 0, 1, 10.0).map(|e| e.total), Some(3));
        assert_eq!(w.observe(b"a", 0, 1, 10.5), None);
        for _ in 0..5 {
            w.observe(b"a", 0, 1, 11.0);
        }
        assert_eq!(w.events.len(), 3);
    }

    #[test]
    fn guessing_counts_one_port_and_uploads_count_bytes() {
        let mut w = Window::new(Pattern::Guessing, 60.0, 100, 2, &[22, 23]);
        assert_eq!(w.observe(b"a", 80, 9, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 23, 1, 0.0), None);
        assert_eq!(w.observe(b"a", 22, 1, 0.0).map(|e| e.total), Some(2));
        let mut w = Window::new(Pattern::Upload, 60.0, 100, 10, &[]);
        assert_eq!(w.observe(b"a", 0, 0, 0.0), None);
        assert_eq!(w.observe(b"a", 0, 12, 5.0), Some(Evidence { first: 5.0, last: 5.0, total: 12, events: 1 }));
        assert_eq!(w.observe(b"a", 0, 3, 4.0), None);
    }
}
