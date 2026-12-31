
use crate::address::Ip;
use crate::models::role;
use crate::selection::Selection;
use crate::totals::Flow;
use crate::wire::Reader;
use std::collections::HashMap;

pub mod scope {
    pub const THIS_MAC: u8 = 0;
    pub const LOCAL_NETWORK: u8 = 1;
    pub const INTERNET: u8 = 2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
    pub model: u32,
    pub role: u8,
    pub scope: u8,
    pub is_refused: bool,
}

impl Owned {
    fn read(r: &mut Reader) -> Option<Self> {
        let (model, role) = (r.u32()?, r.u8()?);
        let address = std::str::from_utf8(r.bytes()?).ok()?;
        Some(Self { model, role, scope: scope_of(address, r.bool()?, r.bool()?), is_refused: r.bool()? })
    }

    pub fn list(bytes: &[u8]) -> Option<Vec<Self>> {
        let mut r = Reader::new(bytes);
        let list = r.list(Self::read)?;
        r.is_empty().then_some(list)
    }
}

pub fn scope_of(address: &str, is_nearby: bool, stays_here: bool) -> u8 {
    let ip = Ip::read(address);
    if stays_here || ip.is_some_and(|ip| ip.is_loopback()) {
        return scope::THIS_MAC;
    }
    let is_local = ip.is_some_and(|ip| ip.bytes().iter().any(|byte| *byte != 0) && (is_nearby || ip.kind() != 0));
    if is_local { scope::LOCAL_NETWORK } else { scope::INTERNET }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Server {
    pub last: f64,
    pub sent: u64,
    pub received: u64,
    pub count: u64,
    pub blocked: u64,
    pub model: u32,
    pub sample: u32,
    pub role: u8,
    pub scope: u8,
    pub outgoing: bool,
    pub is_allowed: bool,
    pub at_least: bool,
    pub is_open: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Total {
    pub last: f64,
    pub sent: u64,
    pub received: u64,
    pub started_sent: u64,
    pub started_received: u64,
    pub local_sent: u64,
    pub local_received: u64,
    pub blocked: u64,
    pub servers: u32,
    pub local_servers: u32,
    pub model: u32,
    pub at_least: bool,
}

impl Server {
    fn add(&mut self, flow: &Flow, is_refused: bool) {
        self.last = self.last.max(flow.last);
        self.sent = self.sent.saturating_add(flow.sent);
        self.received = self.received.saturating_add(flow.received);
        self.count = self.count.saturating_add(flow.count);
        self.blocked = self.blocked.saturating_add(flow.refused);
        self.at_least |= flow.at_least;
        self.is_allowed |= !is_refused;
        self.is_open |= flow.live;
    }
}

pub fn servers(selection: &Selection, owned: &[Owned]) -> Vec<Server> {
    let mut places: HashMap<(u32, u8, u8, bool, u32, u32), usize> = HashMap::new();
    let mut servers: Vec<Server> = Vec::new();
    for (place, flow) in selection.flows() {
        let Some(owner) = owned.get(*place as usize).filter(|o| o.role != role::NONE && o.scope != scope::THIS_MAC) else { continue };
        let at = *places.entry((owner.model, owner.role, owner.scope, flow.outgoing, flow.app, flow.peer)).or_insert(servers.len());
        if at == servers.len() {
            let Owned { model, role, scope, .. } = *owner;
            servers.push(Server { model, role, scope, sample: *place, outgoing: flow.outgoing, last: f64::NEG_INFINITY, ..Server::default() });
        }
        if let Some(server) = servers.get_mut(at) {
            server.add(flow, owner.is_refused);
        }
    }
    servers.sort_by_key(|s| (s.model, std::cmp::Reverse((s.sent.saturating_add(s.received), s.count)), s.sample));
    servers
}

pub fn totals(servers: &[Server]) -> Vec<Total> {
    let mut totals: Vec<Total> = Vec::new();
    for server in servers {
        if totals.last().is_none_or(|t| t.model != server.model) {
            totals.push(Total { model: server.model, last: f64::NEG_INFINITY, ..Total::default() });
        }
        let Some(total) = totals.last_mut() else { continue };
        total.last = total.last.max(server.last);
        total.blocked = total.blocked.saturating_add(server.blocked);
        total.at_least |= server.at_least;
        if server.scope == scope::LOCAL_NETWORK {
            total.local_sent = total.local_sent.saturating_add(server.sent);
            total.local_received = total.local_received.saturating_add(server.received);
            total.local_servers = total.local_servers.saturating_add(1);
            continue;
        }
        total.sent = total.sent.saturating_add(server.sent);
        total.received = total.received.saturating_add(server.received);
        total.servers = total.servers.saturating_add(1);
        if server.role == role::STARTED {
            total.started_sent = total.started_sent.saturating_add(server.sent);
            total.started_received = total.started_received.saturating_add(server.received);
        }
    }
    totals
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totals::Totals;

    #[test]
    fn tells_this_mac_the_local_network_and_the_internet_apart() {
        for (address, expected) in [
            ("127.0.0.1", scope::THIS_MAC), ("127.8.0.1", scope::THIS_MAC), ("::1", scope::THIS_MAC), ("::ffff:127.0.0.1", scope::THIS_MAC),
            ("0.0.0.0", scope::INTERNET), ("::", scope::INTERNET),
            ("192.168.1.9", scope::LOCAL_NETWORK), ("::ffff:10.0.0.4", scope::LOCAL_NETWORK), ("fe80::1%en0", scope::LOCAL_NETWORK),
            ("fd12::7", scope::LOCAL_NETWORK), ("224.0.0.251", scope::LOCAL_NETWORK), ("ff02::fb", scope::LOCAL_NETWORK),
            ("255.255.255.255", scope::LOCAL_NETWORK), ("8.8.8.8", scope::INTERNET), ("::ffff:8.8.8.8", scope::INTERNET),
            ("2606:4700::1111", scope::INTERNET), ("64:ff9b::8.8.8.8", scope::INTERNET), ("", scope::INTERNET), ("huggingface.co", scope::INTERNET),
        ] {
            assert_eq!(scope_of(address, false, false), expected, "{address}");
        }
        assert_eq!(scope_of("2a02:db8::5", true, false), scope::LOCAL_NETWORK, "a public address in this Mac's own subnet");
        assert_eq!(scope_of("::", true, false), scope::INTERNET, "nobody knows the address");
        assert_eq!(scope_of("0.0.0.0", true, false), scope::INTERNET);
        assert_eq!(scope_of("", true, false), scope::INTERNET);
        assert_eq!(scope_of("100.64.0.9", false, false), scope::INTERNET);
        assert_eq!(scope_of("100.64.0.9", true, false), scope::LOCAL_NETWORK);
        assert_eq!(scope_of("192.168.1.16", true, true), scope::THIS_MAC, "this Mac's own address in the network");
    }

    fn flow(key: u64, peer: u32, sent: u64, received: u64) -> Flow {
        Flow { key, peer, sent, received, count: 3, last: key as f64, outgoing: true, ..Flow::default() }
    }

    fn select(flows: &[Flow]) -> Selection {
        let mut totals = Totals::default();
        totals.put(flows);
        Selection::new(&totals, &flows.iter().map(|f| f.key).collect::<Vec<_>>(), None)
    }

    fn owned(model: u32, role: u8, scope: u8) -> Owned {
        Owned { model, role, scope, is_refused: false }
    }

    const REFUSED: Owned = Owned { model: 0, role: role::OWN, scope: scope::INTERNET, is_refused: true };

    #[test]
    fn adds_up_by_model_and_server() {
        let flows = [flow(1, 7, 10, 100), flow(2, 8, 1, 2), flow(3, 7, 5, 5), flow(4, 9, 50, 50), flow(5, 3, 9, 9), flow(6, 4, 1_000, 0), flow(7, 5, 4, 4)];
        let owners = [
            owned(0, role::OWN, scope::INTERNET), owned(0, role::STARTED, scope::INTERNET), owned(0, role::OWN, scope::INTERNET),
            owned(0, role::OWN, scope::LOCAL_NETWORK), owned(1, role::OWN, scope::INTERNET), owned(1, role::OWN, scope::THIS_MAC),
            owned(u32::MAX, role::NONE, scope::INTERNET),
        ];
        let found = servers(&select(&flows), &owners);
        assert_eq!(found.iter().map(|s| (s.model, s.sample, s.sent, s.received, s.count)).collect::<Vec<_>>(),
                   [(0, 0, 15, 105, 6), (0, 3, 50, 50, 3), (0, 1, 1, 2, 3), (1, 4, 9, 9, 3)]);
        let sums = totals(&found);
        assert_eq!(sums.len(), 2);
        assert_eq!((sums[0].sent, sums[0].received, sums[0].started_sent, sums[0].started_received), (16, 107, 1, 2));
        assert_eq!((sums[0].local_sent, sums[0].local_received, sums[0].servers, sums[0].local_servers, sums[0].last), (50, 50, 2, 1, 4.0));
        assert_eq!((sums[1].model, sums[1].sent, sums[1].blocked, sums[1].at_least), (1, 9, 0, false));
    }

    #[test]
    fn counts_only_what_was_surely_refused() {
        let flows = [Flow { refused: 3, ..flow(1, 1, 0, 0) }, Flow { count: 200, refused: 1, at_least: true, ..flow(2, 2, 5, 5) }, Flow { denied: true, ..flow(3, 3, 1, 1) }];
        let found = servers(&select(&flows), &[REFUSED, REFUSED, owned(0, role::OWN, scope::INTERNET)]);
        let state: Vec<_> = found.iter().map(|s| (s.sample, s.blocked, s.at_least, s.is_allowed)).collect();
        assert_eq!(state, [(1, 1, true, false), (2, 0, false, true), (0, 3, false, false)]);
        assert_eq!((totals(&found)[0].blocked, totals(&found)[0].at_least), (4, true));
    }

    #[test]
    fn one_open_connection_that_was_let_through_is_enough() {
        let live = |key, peer| Flow { live: true, denied: true, ..flow(key, peer, 1, 1) };
        let flows = [live(1, 1), flow(2, 1, 1, 1), live(3, 2), flow(4, 3, 1, 1)];
        let own = owned(0, role::OWN, scope::INTERNET);
        let mut found = servers(&select(&flows), &[own, own, REFUSED, own]);
        found.sort_by_key(|s| s.sample);
        assert_eq!(found.iter().map(|s| s.is_open).collect::<Vec<_>>(), [true, true, false]);
    }

    #[test]
    fn two_programs_of_a_model_at_one_server_are_two_rows() {
        let flows = [flow(1, 7, 1, 1), Flow { app: 5, ..flow(2, 7, 1, 1) }];
        assert_eq!(servers(&select(&flows), &[owned(0, role::OWN, scope::INTERNET); 2]).len(), 2);
    }

    #[test]
    fn a_connection_from_outside_is_a_row_of_its_own() {
        let flows = [flow(1, 1, 1, 1), Flow { outgoing: false, ..flow(2, 1, 1, 1) }];
        let found = servers(&select(&flows), &[owned(0, role::OWN, scope::LOCAL_NETWORK); 2]);
        assert_eq!(found.iter().map(|s| s.outgoing).collect::<Vec<_>>(), [true, false]);
        assert!(servers(&select(&flows), &[]).is_empty(), "connections nobody said anything about");
    }

    #[test]
    fn reads_whose_the_connections_are() {
        let bytes = [&[1, 0, 0, 0, 4, 0, 0, 0, 1, 7, 0, 0, 0][..], b"8.8.8.8", &[0, 0, 0]].concat();
        assert_eq!(Owned::list(&bytes), Some(vec![owned(4, role::STARTED, scope::INTERNET)]));
        assert_eq!(Owned::list(bytes.get(..15).unwrap()), None);
        assert_eq!(Owned::list(&[bytes.as_slice(), &[0]].concat()), None, "more than it says");
    }
}
