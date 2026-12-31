
use crate::attempts::refused_within;
use crate::flows::FlowStore;
use crate::totals::{Flow, Totals};
use std::collections::{HashMap, HashSet};

pub const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Property {
    All,
    App,
    Peer,
    Place,
    Country,
    Port,
    Address,
}

impl Property {
    pub fn new(number: u32) -> Option<Property> {
        use Property::*;
        [All, App, Peer, Place, Country, Port, Address].get(number as usize).copied()
    }

    fn of(self, flow: &Flow) -> u32 {
        match self {
            Property::All => 0,
            Property::App => flow.app,
            Property::Peer => flow.peer,
            Property::Place => flow.place,
            Property::Country => flow.country,
            Property::Port => flow.port,
            Property::Address => flow.address,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sum {
    pub first: f64,
    pub last: f64,
    pub active: f64,
    pub sent: u64,
    pub received: u64,
    pub count: u64,
    pub denied: u64,
    pub flows: u64,
    pub by: u32,
    pub and: u32,
    pub sample: u32,
    pub apps: u32,
    pub local: bool,
}

pub struct Period<'a> {
    pub flows: &'a FlowStore,
    pub resolution: u32,
    pub start: i64,
    pub end: Option<i64>,
    pub reference: f64,
    pub counted: bool,
}

struct Refusals(HashMap<u64, u32>);

impl Refusals {
    fn new<'a>(period: &Period, end: i64, flows: impl Iterator<Item = &'a Flow>) -> Refusals {
        let mixed: Vec<u64> = flows.filter(|f| f.refused > 0 && f.refused < f.count).map(|f| f.stored).collect();
        let noted = if mixed.is_empty() { Vec::new() } else { period.flows.refused(period.resolution, period.start..end, &mixed) };
        Refusals(mixed.into_iter().zip(noted).collect())
    }

    fn within(&self, flow: &Flow, count: u64) -> u64 {
        refused_within(count, u64::from(self.0.get(&flow.stored).copied().unwrap_or_default()), flow.count, flow.refused)
    }
}

pub struct Selection {
    flows: Vec<(u32, Flow)>,
}

impl Selection {
    pub fn new(totals: &Totals, keys: &[u64], period: Option<&Period>) -> Selection {
        let mut flows: Vec<(u32, Flow)> =
            keys.iter().zip(0..).filter_map(|(key, place)| totals.get(*key).map(|flow| (place, *flow))).collect();
        if let Some((period, end)) = period.and_then(|p| p.end.map(|end| (p, end))) {
            return Selection::part(flows, period, end);
        }
        if let Some(period) = period {
            let is_older = |f: &Flow| f.first < period.reference;
            let older: Vec<u64> = flows.iter().filter(|(_, f)| is_older(f)).map(|(_, f)| f.stored).collect();
            let recorded = Refusals::new(period, i64::MAX, flows.iter().map(|(_, f)| f).filter(|f| is_older(f)));
            let moved = period.flows.sums(period.resolution, period.start..i64::MAX, &older);
            for ((_, flow), moved) in flows.iter_mut().filter(|(_, f)| is_older(f)).zip(moved) {
                flow.received = flow.received.min(moved.received);
                flow.sent = flow.sent.min(moved.sent);
                if period.counted {
                    let within = flow.count.min(u64::from(moved.opened.max(1)));
                    flow.refused = recorded.within(flow, within);
                    flow.count = within;
                }
            }
        }
        Selection { flows }
    }

    fn part(flows: Vec<(u32, Flow)>, period: &Period, end: i64) -> Selection {
        let keys: Vec<u64> = flows.iter().map(|(_, f)| f.stored).collect();
        let recorded = Refusals::new(period, end, flows.iter().map(|(_, f)| f));
        let moved = period.flows.sums(period.resolution, period.start..end, &keys);
        let then = flows.into_iter().zip(moved).filter_map(|((place, flow), cell)| {
            let (received, sent) = (cell.received.min(flow.received), cell.sent.min(flow.sent));
            let is_live = received > 0 || sent > 0;
            if !is_live && cell.opened == 0 {
                return None;
            }
            let count = if period.counted { u64::from(cell.opened).min(flow.count).max(1) } else { 1 };
            let refused = recorded.within(&flow, count);
            Some((place, Flow { received, sent, count, refused, live: is_live, ..flow }))
        });
        Selection { flows: then.collect() }
    }

    pub fn flows(&self) -> &[(u32, Flow)] {
        &self.flows
    }

    pub fn refused(&self, count: usize) -> Vec<u64> {
        let mut refused = vec![0; count];
        for (place, flow) in &self.flows {
            if let Some(slot) = refused.get_mut(*place as usize) {
                *slot = flow.refused;
            }
        }
        refused
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn by(&self, by: Property, and: Property, skips_loopback: bool) -> Vec<Sum> {
        let mut places: HashMap<(u32, u32), usize> = HashMap::new();
        let mut sums: Vec<Sum> = Vec::new();
        let mut apps: HashSet<(usize, u32)> = HashSet::new();
        for (place, flow) in &self.flows {
            let pair = (by.of(flow), and.of(flow));
            if pair.0 == NONE || pair.1 == NONE || (skips_loopback && flow.loopback) {
                continue;
            }
            let at = *places.entry(pair).or_insert(sums.len());
            if at == sums.len() {
                sums.push(Sum {
                    first: f64::INFINITY,
                    last: f64::NEG_INFINITY,
                    active: f64::NEG_INFINITY,
                    by: pair.0,
                    and: pair.1,
                    sample: *place,
                    local: true,
                    ..Sum::default()
                });
            }
            let is_new_app = apps.insert((at, flow.app));
            if let Some(sum) = sums.get_mut(at) {
                sum.add(flow, is_new_app);
            }
        }
        sums
    }
}

impl Sum {
    fn add(&mut self, flow: &Flow, is_new_app: bool) {
        self.first = self.first.min(flow.first);
        self.last = self.last.max(flow.last);
        self.sent = self.sent.saturating_add(flow.sent);
        self.received = self.received.saturating_add(flow.received);
        self.count = self.count.saturating_add(flow.count);
        self.flows = self.flows.saturating_add(1);
        self.apps = self.apps.saturating_add(u32::from(is_new_app));
        self.local &= flow.local;
        self.denied = self.denied.saturating_add(flow.refused);
        if flow.live {
            self.active = self.active.max(flow.last);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::Cell;

    fn flow(key: u64, app: u32, peer: u32, last: f64) -> Flow {
        Flow { key: key.wrapping_add(700), stored: key, app, peer, place: NONE, last, first: 100.0, sent: 10, received: 100, count: 5, local: true, ..Flow::default() }
    }

    fn select(flows: &[Flow], period: Option<&Period>) -> Selection {
        let mut totals = Totals::default();
        totals.put(flows);
        let keys: Vec<u64> = flows.iter().map(|f| f.key).collect();
        Selection::new(&totals, &keys, period)
    }

    #[test]
    fn pairs_come_in_the_order_of_the_list() {
        let flows = [
            flow(1, 0, 7, 9.0),
            Flow { denied: true, refused: 4, ..flow(2, 1, 8, 8.0) },
            Flow { live: true, local: false, ..flow(3, 1, 7, 7.0) },
        ];
        let selection = select(&flows, None);
        let peers = selection.by(Property::Peer, Property::All, false);
        assert_eq!(peers.iter().map(|s| (s.by, s.sample, s.apps, s.flows)).collect::<Vec<_>>(), [(7, 0, 2, 2), (8, 1, 1, 1)]);
        assert_eq!((peers[0].sent, peers[0].count, peers[0].denied, peers[0].local, peers[0].active), (20, 10, 0, false, 7.0));
        assert_eq!((peers[1].denied, peers[1].local, peers[1].active), (4, true, f64::NEG_INFINITY));
        assert_eq!(selection.by(Property::Peer, Property::App, false).len(), 3);
        assert!(selection.by(Property::Place, Property::All, false).is_empty(), "None of them has a place");
    }

    #[test]
    fn loopback_can_be_left_out_and_unknown_keys_are() {
        let mut totals = Totals::default();
        totals.put(&[Flow { loopback: true, ..flow(1, 0, 7, 9.0) }]);
        let selection = Selection::new(&totals, &[704, 701], None);
        assert_eq!(selection.len(), 1);
        assert_eq!(selection.by(Property::All, Property::All, false)[0].sample, 1);
        assert!(selection.by(Property::All, Property::All, true).is_empty());
    }

    #[test]
    fn an_older_connection_keeps_what_it_did_in_the_period() {
        let mut store = FlowStore::default();
        store.record(1, [0, 0, 60, 0], Cell { received: 30, sent: 99, opened: 2 });
        let flows = [flow(1, 0, 0, 900.0), Flow { first: 500.0, ..flow(2, 0, 1, 900.0) }, flow(3, 0, 2, 900.0)];
        let period = Period { flows: &store, resolution: 3_600, start: 60, end: None, reference: 400.0, counted: true };
        let sums = select(&flows, Some(&period)).by(Property::Peer, Property::All, false);
        assert_eq!(sums.iter().map(|s| (s.received, s.sent, s.count)).collect::<Vec<_>>(), [(30, 10, 2), (100, 10, 5), (0, 0, 1)]);
        let uncounted = Period { counted: false, ..period };
        assert_eq!(select(&flows, Some(&uncounted)).by(Property::All, Property::All, false)[0].count, 15);
    }

    #[test]
    fn a_part_of_the_past_has_only_what_was_recorded_then() {
        let mut store = FlowStore::default();
        store.record(1, [0, 0, 60, 0], Cell { received: 30, sent: 9, opened: 0 });
        store.record(2, [0, 0, 120, 0], Cell { received: 1, sent: 1, opened: 1 });
        store.record(3, [0, 0, 60, 0], Cell { opened: 4, ..Cell::default() });
        let flows = [flow(1, 0, 0, 900.0), flow(2, 0, 1, 900.0), Flow { refused: 5, live: true, ..flow(3, 0, 2, 900.0) }];
        let period = Period { flows: &store, resolution: 3_600, start: 60, end: Some(120), reference: 0.0, counted: true };
        let sums = select(&flows, Some(&period)).by(Property::Peer, Property::All, false);
        assert_eq!(sums.iter().map(|s| (s.by, s.received, s.count, s.denied)).collect::<Vec<_>>(), [(0, 30, 1, 0), (2, 0, 4, 4)]);
        assert_eq!((sums[0].active, sums[1].active), (900.0, f64::NEG_INFINITY));
    }

    #[test]
    fn a_part_of_the_past_has_no_more_than_the_connection() {
        let mut store = FlowStore::default();
        store.record(1, [0, 0, 60, 0], Cell { received: 900, sent: 90, opened: 50 });
        store.record(2, [0, 0, 60, 0], Cell { received: 900, sent: 0, opened: 0 });
        let flows = [flow(1, 0, 0, 900.0), Flow { received: 0, ..flow(2, 0, 1, 900.0) }];
        let period = Period { flows: &store, resolution: 3_600, start: 60, end: Some(120), reference: 0.0, counted: true };
        let sums = select(&flows, Some(&period)).by(Property::Peer, Property::All, false);
        assert_eq!(sums.iter().map(|s| (s.by, s.received, s.sent, s.count)).collect::<Vec<_>>(), [(0, 100, 10, 5)]);
    }

    #[test]
    fn a_new_rule_changes_no_count_of_the_past() {
        let flows = [Flow { denied: true, live: true, ..flow(1, 0, 0, 9.0) }, Flow { refused: 5, ..flow(2, 0, 1, 9.0) }];
        let sums = select(&flows, None).by(Property::Peer, Property::All, false);
        assert_eq!(sums.iter().map(|s| (s.count, s.denied, s.active)).collect::<Vec<_>>(), [(5, 0, 9.0), (5, 5, f64::NEG_INFINITY)]);
    }

    #[test]
    fn a_period_has_the_refusals_noted_in_it() {
        let mut store = FlowStore::default();
        store.record(1, [0, 0, 60, 0], Cell { opened: 3, ..Cell::default() });
        store.record_refused(1, [0, 0, 60, 0], 2);
        store.record(1, [0, 0, 120, 0], Cell { opened: 2, ..Cell::default() });
        let flows = [Flow { refused: 2, ..flow(1, 0, 0, 900.0) }];
        let then = Period { flows: &store, resolution: 3_600, start: 60, end: Some(120), reference: 0.0, counted: true };
        let count = |period: &Period| select(&flows, Some(period)).by(Property::All, Property::All, false).iter().map(|s| (s.count, s.denied)).collect::<Vec<_>>();
        assert_eq!(count(&then), [(3, 2)]);
        assert_eq!(count(&Period { start: 120, end: Some(180), ..then }), [(2, 0)]);
        let since = Period { flows: &store, resolution: 3_600, start: 120, end: None, reference: 400.0, counted: true };
        assert_eq!(count(&since), [(2, 0)]);
        assert_eq!(count(&Period { start: 60, ..since }), [(5, 2)]);
    }

    #[test]
    fn a_part_of_the_past_has_no_refusals_of_later() {
        let mut store = FlowStore::default();
        for (start, opened, refused) in [(60, 3, 1), (120, 7, 6)] {
            store.record(1, [0, 0, start, 0], Cell { opened, ..Cell::default() });
            store.record_refused(1, [0, 0, start, 0], refused);
        }
        let flows = [Flow { count: 10, refused: 7, ..flow(1, 0, 0, 900.0) }];
        let then = Period { flows: &store, resolution: 3_600, start: 60, end: Some(120), reference: 0.0, counted: true };
        let sum = select(&flows, Some(&then)).by(Property::All, Property::All, false)[0];
        assert_eq!((sum.count, sum.denied), (3, 1));
        assert_eq!(select(&flows, Some(&then)).refused(2), [1, 0]);
    }

    #[test]
    fn properties_are_numbered_as_in_swift() {
        assert_eq!(Property::new(6), Some(Property::Address));
        assert_eq!(Property::new(7), None);
    }
}
