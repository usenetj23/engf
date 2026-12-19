
use std::cmp::Ordering;

pub const CONNECTION: u32 = 1;
pub const DENIED: u32 = 2;
pub const WOULD_DENY: u32 = 4;
pub const LIVE: u32 = 8;
pub const UNDECIDED: u32 = 16;
pub const CITY: u32 = 32;
pub const FLAG: u32 = 64;

pub const NONE: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Row {
    pub key: u64,
    pub value: f64,
    pub last: f64,
    pub sent: u64,
    pub received: u64,
    pub up: f64,
    pub down: f64,
    pub group: u32,
    pub country: u32,
    pub place: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Group {
    pub last: f64,
    pub sent: u64,
    pub received: u64,
    pub up: f64,
    pub down: f64,
    pub number: u32,
    pub start: u32,
    pub count: u32,
    pub first: u32,
    pub first_located: u32,
    pub connections: u32,
    pub denied: u32,
    pub undecided: u32,
    pub located: u32,
    pub countries: u32,
    pub places: u32,
    pub cities: u32,
    pub flags: [u32; 3],
    pub would_deny: bool,
    pub live: bool,
}

impl Default for Group {
    fn default() -> Self {
        Group {
            last: f64::NEG_INFINITY, sent: 0, received: 0, up: 0.0, down: 0.0, number: 0, start: 0, count: 0, first: NONE,
            first_located: NONE, connections: 0, denied: 0, undecided: 0, located: 0, countries: 0, places: 0, cities: 0,
            flags: [NONE; 3], would_deny: false, live: false,
        }
    }
}

impl Group {
    fn add(&mut self, index: u32, row: &Row) {
        let has = |flag: u32| row.flags & flag != 0;
        self.count = self.count.saturating_add(1);
        if !has(CONNECTION) {
            if self.first == NONE {
                self.first = index;
            }
            return;
        }
        if self.connections == 0 {
            self.first = index;
        }
        self.connections = self.connections.saturating_add(1);
        self.last = self.last.max(row.last);
        self.sent = self.sent.saturating_add(row.sent);
        self.received = self.received.saturating_add(row.received);
        self.up += row.up;
        self.down += row.down;
        self.denied = self.denied.saturating_add(u32::from(has(DENIED)));
        self.undecided = self.undecided.saturating_add(u32::from(has(UNDECIDED)));
        self.would_deny |= has(WOULD_DENY);
        self.live |= has(LIVE);
        if row.place != NONE {
            self.located = self.located.saturating_add(1);
            if self.first_located == NONE {
                self.first_located = index;
            }
        }
    }

    fn locate<'a>(&mut self, rows: impl Iterator<Item = &'a Row> + Clone, found: &mut Vec<u32>) {
        let located = rows.filter(|row| row.flags & CONNECTION != 0 && row.place != NONE);
        self.places = distinct(located.clone().map(|row| row.place), found);
        self.cities = distinct(located.clone().filter(|row| row.flags & CITY != 0).map(|row| row.place), found);
        self.countries = distinct(located.clone().map(|row| row.country), found);
        found.clear();
        found.extend(located.filter(|row| row.flags & FLAG != 0).map(|row| row.country));
        found.sort_unstable();
        let mut most = [(0, NONE); 3];
        for same in found.chunk_by(|a, b| a == b) {
            let mut next = (same.len(), same.first().copied().unwrap_or(NONE));
            for slot in &mut most {
                if next.0 > slot.0 {
                    std::mem::swap(slot, &mut next);
                }
            }
        }
        self.flags = most.map(|(_, country)| country);
    }
}

fn distinct(values: impl Iterator<Item = u32>, found: &mut Vec<u32>) -> u32 {
    found.clear();
    found.extend(values);
    found.sort_unstable();
    found.dedup();
    u32::try_from(found.len()).unwrap_or(NONE)
}

fn before(a: &Row, b: &Row) -> Ordering {
    (a.value + 0.0).total_cmp(&(b.value + 0.0)).then(a.key.cmp(&b.key))
}

pub fn arrange(rows: &[Row], group_count: usize) -> (Vec<u32>, Vec<Group>) {
    let mut groups = vec![Group::default(); group_count];
    let mut shown: Vec<usize> = Vec::new();
    for (index, row) in (0u32..).zip(rows) {
        let number = row.group as usize;
        if let Some(group) = groups.get_mut(number) {
            if group.count == 0 {
                group.number = row.group;
                shown.push(number);
            }
            group.add(index, row);
        }
    }
    let mut start = 0u32;
    let mut next = vec![0usize; group_count];
    for number in &shown {
        if let (Some(group), Some(next)) = (groups.get_mut(*number), next.get_mut(*number)) {
            group.start = start;
            *next = start as usize;
            start = start.saturating_add(group.count);
        }
    }
    let mut order = vec![0u32; start as usize];
    for (index, row) in (0u32..).zip(rows) {
        let Some(next) = next.get_mut(row.group as usize) else { continue };
        if let Some(slot) = order.get_mut(*next) {
            *slot = index;
        }
        *next = next.saturating_add(1);
    }
    let mut found = Vec::new();
    let groups = shown.iter().filter_map(|number| {
        let mut group = *groups.get(*number)?;
        let start = group.start as usize;
        let own = order.get_mut(start..start.saturating_add(group.count as usize))?;
        own.sort_unstable_by(|a, b| match (rows.get(*a as usize), rows.get(*b as usize)) {
            (Some(a), Some(b)) => before(a, b),
            _ => Ordering::Equal,
        });
        group.locate(own.iter().filter_map(|index| rows.get(*index as usize)), &mut found);
        Some(group)
    });
    let groups = groups.collect();
    (order, groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn row(key: u64, group: u32, value: f64) -> Row {
        Row { key, group, value, place: NONE, country: NONE, flags: CONNECTION, ..Row::default() }
    }

    #[test]
    fn sorts_inside_each_group_and_settles_ties_by_key() {
        let rows = [row(5, 1, 2.0), row(4, 0, 1.0), row(3, 1, 0.0), row(2, 1, -0.0), row(1, 7, 0.0)];
        let (order, groups) = arrange(&rows, 2);
        assert_eq!(order, [3, 2, 0, 1]);
        assert_eq!(groups.iter().map(|g| (g.number, g.start, g.count, g.first)).collect::<Vec<_>>(), [(1, 0, 3, 0), (0, 3, 1, 1)]);
        assert_eq!(arrange(&[], 0), (vec![], vec![]));
    }

    #[test]
    fn a_listening_port_adds_only_itself() {
        let port = Row { flags: 0, last: 9.0, sent: 5, place: 1, country: 1, ..row(1, 0, 0.0) };
        let (_, groups) = arrange(&[port, Row { last: 2.0, ..row(2, 0, 0.0) }], 1);
        let group = groups[0];
        assert_eq!((group.count, group.connections, group.first, group.sent, group.places), (2, 1, 1, 0, 0));
        assert!((group.last - 2.0).abs() < f64::EPSILON);
        assert_eq!(arrange(&[port], 1).1[0].first, 0);
    }

    #[test]
    fn equals_a_plain_calculation() {
        let mut state = 11u64;
        let mut random = |below: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33).checked_rem(below).unwrap_or(0)
        };
        for _ in 0..500 {
            let rows: Vec<Row> = (0..random(80)).map(|key| {
                let place = random(6) as u32;
                let located = random(4) > 0;
                Row {
                    key, value: random(5) as f64, last: random(50) as f64, sent: random(9), received: random(9), up: random(3) as f64, down: 1.0,
                    group: random(5) as u32, country: if located { place / 2 } else { NONE }, place: if located { place } else { NONE },
                    flags: random(32) as u32 | if place.is_multiple_of(2) { CITY } else { 0 } | if place < 4 { FLAG } else { 0 },
                }
            }).collect();
            let (order, groups) = arrange(&rows, 5);
            assert_eq!(order.iter().collect::<BTreeSet<_>>().len(), rows.len());
            assert_eq!(groups.iter().map(|g| g.count as usize).sum::<usize>(), rows.len());
            for group in &groups {
                let mut own: Vec<&Row> = rows.iter().filter(|r| r.group == group.number).collect();
                let connections: Vec<&Row> = own.iter().copied().filter(|r| r.flags & CONNECTION != 0).collect();
                let count = |flag: u32| connections.iter().filter(|r| r.flags & flag != 0).count() as u32;
                assert_eq!((group.connections, group.denied, group.undecided), (connections.len() as u32, count(DENIED), count(UNDECIDED)));
                assert_eq!((group.would_deny, group.live), (count(WOULD_DENY) > 0, count(LIVE) > 0));
                assert_eq!((group.sent, group.received), (connections.iter().map(|r| r.sent).sum(), connections.iter().map(|r| r.received).sum()));
                assert!((group.up - connections.iter().map(|r| r.up).sum::<f64>()).abs() < 1e-9);
                let located: Vec<&Row> = connections.iter().copied().filter(|r| r.place != NONE).collect();
                assert_eq!(group.located as usize, located.len());
                assert_eq!(group.places as usize, located.iter().map(|r| r.place).collect::<BTreeSet<_>>().len());
                assert_eq!(group.countries as usize, located.iter().map(|r| r.country).collect::<BTreeSet<_>>().len());
                assert_eq!(group.cities as usize, located.iter().filter(|r| r.flags & CITY != 0).map(|r| r.place).collect::<BTreeSet<_>>().len());
                let mut counts: BTreeMap<u32, i32> = BTreeMap::new();
                for r in located.iter().filter(|r| r.flags & FLAG != 0) {
                    *counts.entry(r.country).or_default() += 1;
                }
                let mut most: Vec<(i32, u32)> = counts.into_iter().map(|(country, n)| (-n, country)).collect();
                most.sort_unstable();
                let mut flags = [NONE; 3];
                for (slot, (_, country)) in flags.iter_mut().zip(most) {
                    *slot = country;
                }
                assert_eq!(group.flags, flags);
                own.sort_by(|a, b| before(a, b));
                let start = group.start as usize;
                assert_eq!(order[start..start + own.len()].iter().map(|i| rows[*i as usize].key).collect::<Vec<_>>(), own.iter().map(|r| r.key).collect::<Vec<_>>());
            }
        }
    }
}
