
use std::collections::HashMap;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Flow {
    pub key: u64,
    pub stored: u64,
    pub last: f64,
    pub first: f64,
    pub sent: u64,
    pub received: u64,
    pub count: u64,
    pub refused: u64,
    pub app: u32,
    pub host: u32,
    pub rule: u32,
    pub peer: u32,
    pub place: u32,
    pub country: u32,
    pub port: u32,
    pub address: u32,
    pub denied: bool,
    pub live: bool,
    pub outgoing: bool,
    pub local: bool,
    pub loopback: bool,
    pub at_least: bool,
}

pub const NO_HOST: u32 = u32::MAX;
pub const NO_RULE: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Total {
    pub last: f64,
    pub sent: u64,
    pub received: u64,
    pub count: u64,
    pub denied: u64,
    pub flows: u64,
    pub denied_flows: u64,
    pub app: u32,
    pub host: u32,
    pub live: bool,
}

impl Total {
    fn add(&mut self, flow: &Flow) {
        self.last = if self.flows == 0 { flow.last } else { self.last.max(flow.last) };
        self.sent = self.sent.saturating_add(flow.sent);
        self.received = self.received.saturating_add(flow.received);
        self.count = self.count.saturating_add(flow.count);
        self.flows = self.flows.saturating_add(1);
        self.denied = self.denied.saturating_add(flow.refused);
        self.denied_flows = self.denied_flows.saturating_add(u64::from(flow.denied));
        self.live |= flow.live;
    }
}

#[derive(Default)]
pub struct Totals {
    places: HashMap<u64, usize>,
    flows: Vec<Flow>,
}

impl Totals {
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn get(&self, key: u64) -> Option<&Flow> {
        self.places.get(&key).and_then(|place| self.flows.get(*place))
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn put(&mut self, flows: &[Flow]) {
        for flow in flows {
            let place = *self.places.entry(flow.key).or_insert(self.flows.len());
            match self.flows.get_mut(place) {
                Some(known) => *known = *flow,
                None => self.flows.push(*flow),
            }
        }
    }

    pub fn remove(&mut self, keys: &[u64]) {
        for key in keys {
            let Some(place) = self.places.remove(key) else { continue };
            self.flows.swap_remove(place);
            if let Some(moved) = self.flows.get(place) {
                self.places.insert(moved.key, place);
            }
        }
    }

    pub fn by_app(&self) -> Vec<Total> {
        self.by(|flow| flow.app)
    }

    pub fn by_rule(&self) -> Vec<Total> {
        self.by(|flow| flow.rule)
    }

    fn by(&self, number: impl Fn(&Flow) -> u32) -> Vec<Total> {
        let mut totals: Vec<Total> = Vec::new();
        for flow in &self.flows {
            let number = number(flow);
            if number == NO_RULE {
                continue;
            }
            let place = number as usize;
            if totals.len() <= place {
                totals.resize(place.saturating_add(1), Total::default());
            }
            if let Some(total) = totals.get_mut(place) {
                total.app = number;
                total.host = NO_HOST;
                total.add(flow);
            }
        }
        totals.retain(|t| t.flows > 0);
        totals
    }

    pub fn by_host(&self, since: f64, wanted: &[bool]) -> Vec<Total> {
        let mut totals: HashMap<(u32, u32), Total> = HashMap::new();
        for flow in &self.flows {
            if flow.outgoing && flow.last >= since && wanted.get(flow.host as usize) == Some(&true) {
                let total = totals.entry((flow.app, flow.host)).or_insert(Total { app: flow.app, host: flow.host, ..Total::default() });
                total.add(flow);
            }
        }
        let mut totals: Vec<Total> = totals.into_values().collect();
        totals.sort_unstable_by_key(|t| (t.app, t.host));
        totals
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(key: u64, app: u32, host: u32, count: u64, last: f64) -> Flow {
        Flow { key, app, host, count, last, sent: 10, received: 100, outgoing: true, ..Flow::default() }
    }

    #[test]
    fn adds_up_by_application() {
        let mut totals = Totals::default();
        totals.put(&[flow(1, 0, 0, 2, 5.0), Flow { denied: true, refused: 1, ..flow(2, 0, 1, 3, 9.0) }, Flow { live: true, ..flow(3, 2, NO_HOST, 1, -4.0) }]);
        let found = totals.by_app();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], Total { app: 0, host: NO_HOST, last: 9.0, sent: 20, received: 200, count: 5, denied: 1, flows: 2, denied_flows: 1, live: false });
        assert_eq!((found[1].app, found[1].last, found[1].live), (2, -4.0, true));
    }

    #[test]
    fn what_is_denied_now_is_not_what_was_refused() {
        let mut totals = Totals::default();
        totals.put(&[Flow { denied: true, ..flow(1, 0, 0, 2, 5.0) }, Flow { denied: true, ..flow(2, 0, 0, 2, 5.0) }, Flow { refused: 3, ..flow(3, 0, 0, 4, 5.0) }]);
        let found = totals.by_app();
        assert_eq!((found[0].denied, found[0].denied_flows), (3, 2));
    }

    #[test]
    fn adds_up_by_rule() {
        let mut totals = Totals::default();
        totals.put(&[Flow { rule: 1, ..flow(1, 0, 0, 2, 5.0) }, Flow { rule: NO_RULE, ..flow(2, 0, 1, 3, 9.0) }, Flow { rule: 1, ..flow(3, 2, NO_HOST, 1, 4.0) }]);
        let found = totals.by_rule();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].app, found[0].count, found[0].flows, found[0].last), (1, 3, 2, 5.0));
    }

    #[test]
    fn a_changed_connection_replaces_itself() {
        let mut totals = Totals::default();
        totals.put(&[flow(1, 0, 0, 1, 1.0), flow(2, 0, 0, 1, 1.0)]);
        totals.put(&[flow(1, 1, 0, 7, 2.0)]);
        let found = totals.by_app();
        assert_eq!(totals.len(), 2);
        assert_eq!((found[0].count, found[1].count), (1, 7));
    }

    #[test]
    fn removing_keeps_the_others_reachable() {
        let mut totals = Totals::default();
        totals.put(&[flow(1, 0, 0, 1, 1.0), flow(2, 0, 0, 2, 1.0), flow(3, 0, 0, 4, 1.0)]);
        totals.remove(&[1, 99]);
        totals.put(&[flow(3, 0, 0, 8, 1.0)]);
        assert_eq!(totals.by_app()[0].count, 10);
        totals.remove(&[3, 2]);
        assert!(totals.is_empty() && totals.by_app().is_empty());
    }

    #[test]
    fn hosts_are_those_wanted_outgoing_and_recent() {
        let mut totals = Totals::default();
        totals.put(&[flow(1, 0, 0, 1, 10.0), flow(2, 0, 0, 2, 20.0), flow(3, 0, 1, 4, 20.0), flow(4, 1, 2, 8, 20.0),
                     Flow { outgoing: false, ..flow(5, 1, 2, 16, 20.0) }, flow(6, 1, NO_HOST, 32, 20.0)]);
        let found: Vec<_> = totals.by_host(15.0, &[true, false, true]).iter().map(|t| (t.app, t.host, t.count)).collect();
        assert_eq!(found, [(0, 0, 2), (1, 2, 8)]);
    }
}
