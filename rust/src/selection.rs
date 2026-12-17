
use crate::flows::{Cell, FlowStore};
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
            let older: Vec<u64> = flows.iter().filter(|(_, f)| f.first < period.reference).map(|(_, f)| f.key).collect();
            let moved = period.flows.sums(period.resolution, period.start..i64::MAX, &older);
            for ((_, flow), moved) in flows.iter_mut().filter(|(_, f)| f.first < period.reference).zip(moved) {
                flow.received = flow.received.min(moved.received);
                flow.sent = flow.sent.min(moved.sent);
                if period.counted {
                    flow.count = flow.count.min(u64::from(moved.opened.max(1)));
                }
            }
        }
        Selection { flows }
    }

    fn part(flows: Vec<(u32, Flow)>, period: &Period, end: i64) -> Selection {
        let keys: Vec<u64> = flows.iter().map(|(_, f)| f.key).collect();
        let moved = period.flows.sums(period.resolution, period.start..end, &keys);
        let then = flows.into_iter().zip(moved).filter(|(_, cell)| *cell != Cell::default()).map(|((place, flow), cell)| {
            let count = if period.counted { u64::from(cell.opened.max(1)) } else { 1 };
            (place, Flow { received: cell.received, sent: cell.sent, count, live: cell.total() > 0, ..flow })
        });
        Selection { flows: then.collect() }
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
        if flow.denied {
            self.denied = self.denied.saturating_add(flow.count);
        } else if flow.live {
            self.active = self.active.max(flow.last);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(key: u64, app: u32, peer: u32, last: f64) -> Flow {
        Flow { key, app, peer, place: NONE, last, first: 100.0, sent: 10, received: 100, count: 5, local: true, ..Flow::default() }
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
            Flow { denied: true, ..flow(2, 1, 8, 8.0) },
            Flow { live: true, local: false, ..flow(3, 1, 7, 7.0) },
        ];
        let selection = select(&flows, None);
        let peers = selection.by(Property::Peer, Property::All, false);
        assert_eq!(peers.iter().map(|s| (s.by, s.sample, s.apps, s.flows)).collect::<Vec<_>>(), [(7, 0, 2, 2), (8, 1, 1, 1)]);
        assert_eq!((peers[0].sent, peers[0].count, peers[0].denied, peers[0].local, peers[0].active), (20, 10, 0, false, 7.0));
        assert_eq!((peers[1].denied, peers[1].local, peers[1].active), (5, true, f64::NEG_INFINITY));
        assert_eq!(selection.by(Property::Peer, Property::App, false).len(), 3);
        assert!(selection.by(Property::Place, Property::All, false).is_empty(), "None of them has a place");
    }

    #[test]
    fn loopback_can_be_left_out_and_unknown_keys_are() {
        let mut totals = Totals::default();
        totals.put(&[Flow { loopback: true, ..flow(1, 0, 7, 9.0) }]);
        let selection = Selection::new(&totals, &[4, 1], None);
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
        let flows = [flow(1, 0, 0, 900.0), flow(2, 0, 1, 900.0), Flow { denied: true, live: true, ..flow(3, 0, 2, 900.0) }];
        let period = Period { flows: &store, resolution: 3_600, start: 60, end: Some(120), reference: 0.0, counted: true };
        let sums = select(&flows, Some(&period)).by(Property::Peer, Property::All, false);
        assert_eq!(sums.iter().map(|s| (s.by, s.received, s.count, s.denied)).collect::<Vec<_>>(), [(0, 30, 1, 0), (2, 0, 4, 4)]);
        assert_eq!((sums[0].active, sums[1].active), (900.0, f64::NEG_INFINITY));
    }

    #[test]
    fn properties_are_numbered_as_in_swift() {
        assert_eq!(Property::new(6), Some(Property::Address));
        assert_eq!(Property::new(7), None);
    }
}
