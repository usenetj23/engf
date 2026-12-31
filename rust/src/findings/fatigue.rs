
use super::kinds::Kind;
use crate::pcap::block::Block;
use std::collections::BTreeMap;

const HOUR: f64 = 3600.0;
const MOST_HOURS: f64 = 8784.0;
const MANY: usize = 10;
const SHARE: f64 = 0.4;

#[derive(Debug, Default, PartialEq)]
pub struct Fatigue {
    pub total: usize,
    pub kinds: Vec<(Kind, usize, bool)>,
    pub median: f64,
    pub loud: f64,
}

pub fn analyze(findings: &[(Kind, f64)], now: f64, window: f64) -> Fatigue {
    let start = now - window;
    let recent: Vec<&(Kind, f64)> = findings.iter().filter(|(_, at)| *at >= start && *at <= now).collect();
    if recent.is_empty() {
        return Fatigue::default();
    }
    let hours = ((window / HOUR).round().clamp(1.0, MOST_HOURS) as usize).max(1);
    let mut counts: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut loudness = vec![0usize; hours];
    for (kind, at) in &recent {
        let count = counts.entry(*kind).or_default();
        *count = count.saturating_add(1);
        let hour = (((at - start) / HOUR).floor().max(0.0) as usize).min(hours.saturating_sub(1));
        if let Some(count) = loudness.get_mut(hour) {
            *count = count.saturating_add(1);
        }
    }
    loudness.sort_unstable();
    let rank = |share: f64| {
        let rank = ((share * hours as f64).ceil() as usize).clamp(1, hours);
        loudness.get(rank.saturating_sub(1)).map_or(0.0, |count| *count as f64)
    };
    let total = recent.len();
    let is_tiring = |count: usize| count >= MANY && count as f64 >= SHARE * total as f64;
    let mut kinds: Vec<(Kind, usize, bool)> = counts.into_iter().map(|(kind, count)| (kind, count, is_tiring(count))).collect();
    kinds.sort_by_key(|(_, count, _)| std::cmp::Reverse(*count));
    Fatigue { total, kinds, median: rank(0.5), loud: rank(0.9) }
}

impl Fatigue {
    pub fn write(&self, out: &mut Block) {
        out.count(self.total);
        out.f64(self.median);
        out.f64(self.loud);
        out.list(&self.kinds, |out, (kind, count, is_tiring)| {
            out.u8(*kind as u8);
            out.count(*count);
            out.flag(*is_tiring);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_kinds_and_hours() {
        let now = 1e6;
        let mut list = vec![(Kind::Dga, now), (Kind::Beacon, now - 24.0 * HOUR), (Kind::Beacon, now - 24.0 * HOUR - 0.1), (Kind::Beacon, now + 0.1)];
        list.extend((0..10).map(|n| (Kind::PortScan, now - 0.1 - HOUR * f64::from(n))));
        let found = analyze(&list, now, 24.0 * HOUR);
        assert_eq!(found.kinds, [(Kind::PortScan, 10, true), (Kind::Beacon, 1, false), (Kind::Dga, 1, false)]);
        assert_eq!((found.total, found.median, found.loud), (12, 0.0, 1.0));
        assert_eq!(analyze(&[(Kind::Dga, 0.0)], now, HOUR), Fatigue::default());
    }

    #[test]
    fn a_kind_is_tiring_with_enough_of_them_and_a_share() {
        let tiring = |scans: usize, others: usize| {
            let list: Vec<_> = (0..scans).map(|_| (Kind::PortScan, 0.0)).chain((0..others).map(|n| (Kind::ALL[10 + n % 5], 0.0))).collect();
            analyze(&list, 0.0, HOUR).kinds.iter().find(|(kind, ..)| *kind == Kind::PortScan).unwrap().2
        };
        assert!(tiring(10, 15) && !tiring(10, 16) && !tiring(9, 0));
    }

    #[test]
    fn ranks_are_hours_that_were() {
        let list: Vec<_> = (1..=10).flat_map(|n| std::iter::repeat_n((Kind::Dga, f64::from(n) * HOUR - 1.0), n as usize)).collect();
        let found = analyze(&list, 10.0 * HOUR, 10.0 * HOUR);
        assert_eq!((found.median, found.loud), (5.0, 9.0));
        let found = analyze(&list, 5.0 * HOUR, 5.0 * HOUR);
        assert_eq!((found.median, found.loud), (3.0, 5.0));
        for window in [f64::NAN, f64::INFINITY, -1.0, 0.0, 1e300] {
            analyze(&list, 0.0, window);
        }
    }
}
