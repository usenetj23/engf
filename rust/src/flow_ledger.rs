
use crate::datapath::{counting, Counting};
use std::collections::HashMap;

pub const SMALLEST_STEP: u64 = 16 << 10;
pub const LARGEST_STEP: u64 = 16 << 20;
pub const HAND_OFF_AGE: f64 = 10.0;
pub const CLOSED_WINDOW: f64 = 5.0;

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Progress {
    pub received: Option<u64>,
    pub sent: Option<u64>,
    pub began: Option<f64>,
}

impl Progress {
    pub fn counts(&self, outbound: bool) -> bool {
        if outbound { self.sent.is_some() } else { self.received.is_some() }
    }

    pub fn begin(&mut self, now: f64) {
        if self.began.is_none() && !now.is_nan() {
            self.began = Some(now);
        }
    }

    pub fn is_due(&self, now: f64) -> bool {
        self.began.is_some_and(|began| now - began >= HAND_OFF_AGE)
    }

    pub fn pass(&mut self, offset: i64, count: i64, outbound: bool, now: Option<f64>) -> Option<u64> {
        let offset = u64::try_from(offset).unwrap_or(0);
        let count = u64::try_from(count).unwrap_or(0);
        let seen = offset.saturating_add(count).min(i64::MAX as u64);
        let side = if outbound { &mut self.sent } else { &mut self.received };
        *side = Some(side.unwrap_or(0).max(seen));
        if let Some(now) = now {
            self.begin(now);
            if self.is_due(now) {
                return None;
            }
        }
        Some(count.max(step_after(offset)))
    }
}

pub fn step_after(offset: u64) -> u64 {
    (offset / 8).clamp(SMALLEST_STEP, LARGEST_STEP)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Pass(u64),
    Linger(u64),
    LetGo,
    Drop,
}

#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub offset: i64,
    pub count: i64,
    pub outbound: bool,
}

#[derive(Clone, Copy, Default)]
struct Counted {
    received: u64,
    sent: u64,
}

pub struct FlowLedger {
    progress: HashMap<u128, Progress>,
    counted: HashMap<u128, Counted>,
    closed: HashMap<u128, f64>,
    closed_limit: usize,
}

impl FlowLedger {
    pub fn new(closed_limit: usize) -> Self {
        Self { progress: HashMap::new(), counted: HashMap::new(), closed: HashMap::new(), closed_limit }
    }

    pub fn counted_len(&self) -> usize {
        self.counted.len()
    }

    pub fn start(&mut self, id: u128, now: f64, outbound: bool) {
        let mut progress = Progress::default();
        let _ = progress.pass(0, 0, false, Some(now));
        if outbound {
            let _ = progress.pass(0, 0, true, Some(now));
        }
        self.progress.insert(id, progress);
    }

    pub fn counts(&self, id: u128, outbound: bool) -> bool {
        self.progress.get(&id).is_some_and(|progress| progress.counts(outbound))
    }

    pub fn pass(&mut self, id: u128, seen: Seen, now: f64, sniffing: bool, inspecting: bool) -> Step {
        let progress = self.progress.entry(id).or_default();
        progress.begin(now);
        let plan = counting(sniffing, inspecting, progress.is_due(now));
        match (progress.pass(seen.offset, seen.count, seen.outbound, (plan == Counting::LetGo).then_some(now)), plan) {
            (None, _) => Step::LetGo,
            (Some(bytes), Counting::KeepAtLargestStep) => Step::Linger(bytes.max(LARGEST_STEP)),
            (Some(bytes), _) => Step::Pass(bytes),
        }
    }

    pub fn report(&mut self, id: u128, total_in: u64, total_out: u64, closing: bool, counts: bool) -> (u64, u64) {
        let seen = if closing { self.progress.remove(&id) } else { self.progress.get(&id).copied() };
        if !counts {
            return (0, 0);
        }
        let total_in = total_in.max(seen.and_then(|progress| progress.received).unwrap_or(0));
        let total_out = total_out.max(seen.and_then(|progress| progress.sent).unwrap_or(0));
        let counted = self.counted.entry(id).or_default();
        let added = (total_in.saturating_sub(counted.received), total_out.saturating_sub(counted.sent));
        counted.received = counted.received.max(total_in);
        counted.sent = counted.sent.max(total_out);
        added
    }

    pub fn close(&mut self, id: u128, now: f64) -> Vec<u128> {
        let mut forgotten = Vec::new();
        if self.closed.len() >= self.closed_limit {
            forgotten = self.closed.drain().map(|(closed, _)| closed).collect();
            for closed in &forgotten {
                self.counted.remove(closed);
            }
        }
        self.closed.insert(id, now);
        forgotten
    }

    pub fn is_closed(&self, id: u128) -> bool {
        self.closed.contains_key(&id)
    }

    pub fn prune(&mut self, now: f64) -> Vec<u128> {
        let old: Vec<u128> = self.closed.iter().filter(|(_, at)| now - **at > CLOSED_WINDOW).map(|(id, _)| *id).collect();
        for id in &old {
            self.closed.remove(id);
            self.counted.remove(id);
        }
        old
    }

    pub fn forget(&mut self, id: u128) {
        self.progress.remove(&id);
        self.counted.remove(&id);
        self.closed.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer(total: u64) -> (u64, usize) {
        let mut progress = Progress::default();
        let (mut offset, mut looks) = (0u64, 0usize);
        while offset < total {
            let step = progress.pass(offset as i64, (total - offset).min(1) as i64, false, Some(0.0)).unwrap_or(0);
            offset = offset.saturating_add(step);
            looks = looks.saturating_add(1);
        }
        (progress.received.unwrap_or(0), looks)
    }

    #[test]
    fn counts_most_of_a_transfer_with_few_looks() {
        for total in [100_000u64, 2_000_000, 50_000_000, 5_000_000_000] {
            let (counted, looks) = transfer(total);
            assert!(counted <= total);
            assert!(counted as f64 >= total as f64 * 0.83, "{total}: {counted}");
            assert!(looks < 500, "{total}: {looks}");
        }
    }

    #[test]
    fn directions_are_apart_and_odd_input_is_harmless() {
        let mut progress = Progress::default();
        assert!(!progress.counts(true) && !progress.counts(false));
        assert_eq!(progress.pass(0, 700, true, None), Some(SMALLEST_STEP));
        assert_eq!((progress.sent, progress.received), (Some(700), None));
        assert_eq!(progress.pass(0, 1 << 20, false, None), Some(1 << 20));
        assert_eq!(progress.pass(-5, -5, false, None), Some(SMALLEST_STEP));
        assert_eq!(progress.pass(i64::MAX, 10, false, None), Some(LARGEST_STEP));
        assert_eq!(progress.received, Some(i64::MAX as u64));
    }

    #[test]
    fn a_flow_that_lasts_is_let_go_with_what_it_carried_counted() {
        let start = 1_000.0;
        let mut progress = Progress::default();
        assert_eq!(progress.pass(0, 0, false, Some(start)), Some(SMALLEST_STEP));
        assert!(progress.pass(4_000, 100, false, Some(start + HAND_OFF_AGE - 0.1)).is_some());
        assert_eq!(progress.pass(90_000, 500, true, Some(start + HAND_OFF_AGE)), None);
        assert_eq!((progress.received, progress.sent), (Some(4_100), Some(90_500)));
        let mut kept = Progress::default();
        kept.begin(start);
        assert!(kept.pass(10, 10, false, None).is_some());
        assert!(kept.pass(20, 10, false, Some(f64::NAN)).is_some());
        assert!(!Progress::default().is_due(start + 3_600.0));
    }

    #[test]
    fn the_ledger_lets_go_lingers_or_keeps_as_the_flow_is_read() {
        let mut ledger = FlowLedger::new(16);
        ledger.start(1, 0.0, true);
        assert!(ledger.counts(1, true) && ledger.counts(1, false));
        assert_eq!(ledger.pass(1, Seen { offset: 0, count: 100, outbound: false }, 1.0, false, false), Step::Pass(SMALLEST_STEP));
        assert_eq!(ledger.pass(1, Seen { offset: 200, count: 100, outbound: false }, HAND_OFF_AGE, true, false), Step::Pass(SMALLEST_STEP));
        assert_eq!(ledger.pass(1, Seen { offset: 300, count: 100, outbound: false }, HAND_OFF_AGE, false, true), Step::Linger(LARGEST_STEP));
        assert_eq!(ledger.pass(1, Seen { offset: 400, count: 100, outbound: false }, HAND_OFF_AGE, false, false), Step::LetGo);
        ledger.start(2, 0.0, false);
        assert!(!ledger.counts(2, true));
    }

    #[test]
    fn reports_add_only_what_goes_beyond_the_highest_totals() {
        let mut ledger = FlowLedger::new(16);
        assert_eq!(ledger.report(1, 8_000, 600, false, true), (8_000, 600));
        assert_eq!(ledger.report(1, 11_000, 650, false, true), (3_000, 50));
        assert_eq!(ledger.report(1, 5_000, 20, false, true), (0, 0));
        ledger.start(2, 0.0, true);
        let _ = ledger.pass(2, Seen { offset: 0, count: 70_000, outbound: false }, 0.5, false, false);
        assert_eq!(ledger.report(2, 1_000, 0, true, true), (70_000, 0));
        assert!(!ledger.counts(2, false));
        assert_eq!(ledger.report(3, 9_000, 9, false, false), (0, 0));
    }

    #[test]
    fn closed_flows_are_kept_for_later_closing_reports_then_forgotten() {
        let mut ledger = FlowLedger::new(2);
        let _ = ledger.report(1, 100, 0, true, true);
        assert!(ledger.close(1, 0.0).is_empty());
        assert_eq!(ledger.report(1, 100, 0, true, true), (0, 0));
        assert_eq!(ledger.prune(CLOSED_WINDOW), Vec::<u128>::new());
        assert_eq!(ledger.prune(f64::NAN), Vec::<u128>::new());
        assert_eq!(ledger.prune(CLOSED_WINDOW + 0.5), vec![1]);
        assert_eq!(ledger.counted_len(), 0);
        let _ = ledger.close(2, 10.0);
        let _ = ledger.close(3, 10.0);
        let mut forgotten = ledger.close(4, 10.0);
        forgotten.sort_unstable();
        assert_eq!(forgotten, vec![2, 3]);
        ledger.forget(4);
        assert!(ledger.prune(100.0).is_empty());
    }
}
