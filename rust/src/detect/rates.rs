
use super::{is_before, is_since};
use crate::address::Ip;
use crate::findings::moves::{opened, Cursors, Row};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

const BUSY_PORT_FACTOR: usize = 3;
const FIRST_HIGH_PORT: u16 = 1_024;

#[derive(Clone)]
pub struct Limits {
    pub programs: usize,
    pub events: usize,
    pub scan_seconds: f64,
    pub scan_ports: usize,
    pub sweep_hosts: usize,
    pub busy_ports: Vec<u16>,
    pub ftp_control_ports: Vec<u16>,
    pub ftp_data_ports: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Policy {
    pub connections: i64,
    pub seconds: f64,
    pub counts_rate: bool,
    pub detects_scans: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Network {
    pub length: u8,
    pub bytes: [u8; 8],
}

impl Network {
    fn of(ip: &Ip) -> Self {
        let length = if ip.bytes().len() == 4 { 3 } else { 8 };
        let mut bytes = [0; 8];
        bytes.iter_mut().zip(ip.bytes()).take(length).for_each(|(slot, byte)| *slot = *byte);
        Self { length: length as u8, bytes }
    }
}

#[derive(Clone)]
struct Event {
    time: f64,
    host: Box<[u8]>,
    network: Network,
    port: u16,
    count: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[repr(u32)]
pub enum Kind {
    #[default]
    Rate,
    PortScan,
    HostSweep,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Finding {
    pub kind: Kind,
    pub port: u16,
    pub network: Network,
    pub count: u64,
    pub host_count: u64,
}

#[derive(Clone)]
pub struct Rates {
    limits: Limits,
    cursors: Cursors,
    programs: HashMap<Box<[u8]>, VecDeque<Event>>,
    found: Vec<(Finding, Box<[u8]>)>,
}

impl Rates {
    pub fn new(limits: Limits) -> Self {
        Self { limits, cursors: Cursors::default(), programs: HashMap::new(), found: Vec::new() }
    }

    pub fn programs(&self) -> usize {
        self.programs.len()
    }

    pub fn found(&self, index: usize) -> Option<&(Finding, Box<[u8]>)> {
        self.found.get(index)
    }

    pub fn forget(&mut self, program: &[u8]) {
        self.programs.remove(program);
    }

    pub fn clear(&mut self) {
        self.programs.clear();
    }

    pub fn forget_connections(&mut self, keys: Option<&[u64]>) {
        match keys {
            Some(keys) => self.cursors.forget(keys),
            None => self.cursors.clear(),
        }
    }

    pub fn skip(&mut self, key: u64, count: i64) {
        self.cursors.skip(key, count);
    }

    pub fn feed(&mut self, programs: &[&[u8]], rows: &[Row], seconds: f64) -> Vec<usize> {
        let mut touched: Vec<usize> = Vec::new();
        let mut known: HashMap<u32, usize> = HashMap::new();
        for (place, row) in rows.iter().enumerate() {
            let Some(program) = programs.get(row.program as usize) else { continue };
            let Some(new) = opened(row, &mut self.cursors, seconds) else { continue };
            self.observe(program, new.address.as_bytes(), Network::of(&new.ip), new.port, new.count, new.at);
            let number = *known.entry(row.program).or_insert(touched.len());
            match touched.get_mut(number) {
                Some(last) => *last = place,
                None => touched.push(place),
            }
        }
        touched
    }

    fn observe(&mut self, program: &[u8], host: &[u8], network: Network, port: u16, count: u64, time: f64) {
        if count == 0 {
            return;
        }
        if !self.programs.contains_key(program) && self.programs.len() >= self.limits.programs {
            self.drop_quietest();
        }
        let events = self.programs.entry(program.into()).or_default();
        events.push_back(Event { time, host: host.into(), network, port, count });
        while events.len() > self.limits.events {
            events.pop_front();
        }
    }

    fn drop_quietest(&mut self) {
        let last = |events: &VecDeque<Event>| events.back().map_or(f64::NEG_INFINITY, |e| e.time);
        let quietest = self.programs.iter().map(|(name, events)| (last(events), name));
        let quietest = quietest.reduce(|a, b| if b.0 < a.0 || (b.0 == a.0 && b.1 < a.1) { b } else { a });
        if let Some(name) = quietest.map(|(_, name)| name.clone()) {
            self.programs.remove(&name);
        }
    }

    pub fn evaluate(&mut self, program: &[u8], policy: Policy, now: f64) -> usize {
        self.found.clear();
        let Some(events) = self.programs.get_mut(program) else { return 0 };
        let oldest = now - policy.seconds.max(self.limits.scan_seconds);
        events.retain(|e| !is_before(e.time, oldest) && !is_before(now, e.time));
        if policy.counts_rate {
            let cutoff = now - policy.seconds;
            if let Some(found) = rate(events, cutoff, policy.connections) {
                self.found.push(found);
                events.retain(|e| !is_since(e.time, cutoff));
            }
        }
        if policy.detects_scans {
            self.found.extend(scans(events, now - self.limits.scan_seconds, &self.limits));
        }
        if events.is_empty() {
            self.programs.remove(program);
        }
        self.found.len()
    }
}

fn rate(events: &VecDeque<Event>, cutoff: f64, limit: i64) -> Option<(Finding, Box<[u8]>)> {
    let mut hosts: HashMap<&[u8], u64> = HashMap::new();
    let mut total = 0_u64;
    for e in events.iter().filter(|e| is_since(e.time, cutoff)) {
        total = total.saturating_add(e.count);
        let host = hosts.entry(&*e.host).or_default();
        *host = host.saturating_add(e.count);
    }
    if i128::from(total) <= i128::from(limit) {
        return None;
    }
    let (host, host_count) = hosts.into_iter().reduce(|a, b| if b.1 > a.1 || (b.1 == a.1 && b.0 < a.0) { b } else { a }).unwrap_or_default();
    Some((Finding { kind: Kind::Rate, count: total, host_count, ..Finding::default() }, host.into()))
}

fn scans(events: &mut VecDeque<Event>, cutoff: f64, limits: &Limits) -> Vec<(Finding, Box<[u8]>)> {
    let recent = || events.iter().filter(|e| is_since(e.time, cutoff));
    let mut servers: HashMap<&[u8], HashSet<u16>> =
        recent().filter(|e| limits.ftp_control_ports.contains(&e.port)).map(|e| (&*e.host, HashSet::new())).collect();
    for e in recent().filter(|e| e.port >= FIRST_HIGH_PORT) {
        if let Some(ports) = servers.get_mut(&*e.host) {
            ports.insert(e.port);
        }
    }
    servers.retain(|_, ports| ports.len() <= limits.ftp_data_ports);

    let mut ports: BTreeMap<&[u8], HashSet<u16>> = BTreeMap::new();
    let mut hosts: BTreeMap<(Network, u16), HashSet<&[u8]>> = BTreeMap::new();
    for e in recent().filter(|e| e.port < FIRST_HIGH_PORT || !servers.contains_key(&*e.host)) {
        ports.entry(&*e.host).or_default().insert(e.port);
        if e.network.length > 0 {
            hosts.entry((e.network, e.port)).or_default().insert(&*e.host);
        }
    }

    let mut found = Vec::new();
    let mut scanned: HashSet<Box<[u8]>> = HashSet::new();
    let mut swept: HashSet<(Box<[u8]>, u16)> = HashSet::new();
    for (host, ports) in ports.into_iter().filter(|(_, ports)| ports.len() >= limits.scan_ports) {
        found.push((Finding { kind: Kind::PortScan, count: ports.len() as u64, ..Finding::default() }, host.into()));
        scanned.insert(host.into());
    }
    for ((network, port), hosts) in hosts {
        let factor = if limits.busy_ports.contains(&port) { BUSY_PORT_FACTOR } else { 1 };
        if hosts.len() >= limits.sweep_hosts.saturating_mul(factor) {
            found.push((Finding { kind: Kind::HostSweep, port, network, count: hosts.len() as u64, host_count: 0 }, Box::default()));
            swept.extend(hosts.into_iter().map(|host| (host.into(), port)));
        }
    }
    if !found.is_empty() {
        events.retain(|e| !(is_since(e.time, cutoff) && (scanned.contains(&e.host) || swept.contains(&(e.host.clone(), e.port)))));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rates() -> Rates {
        Rates::new(Limits {
            programs: 2, events: 50, scan_seconds: 30.0, scan_ports: 3, sweep_hosts: 2, busy_ports: vec![443], ftp_control_ports: vec![21], ftp_data_ports: 4,
        })
    }

    const NET: Network = Network { length: 3, bytes: [10, 0, 0, 0, 0, 0, 0, 0] };
    const SCANS: Policy = Policy { connections: 0, seconds: 60.0, counts_rate: false, detects_scans: true };
    const RATE: Policy = Policy { connections: 4, seconds: 60.0, counts_rate: true, detects_scans: false };

    #[test]
    fn a_rate_names_its_busiest_host_and_is_found_once() {
        let mut r = rates();
        for (host, count) in [(b"b", 2), (b"a", 2), (b"c", 1)] {
            r.observe(b"p", host, NET, 1, count, 0.0);
        }
        assert_eq!(r.evaluate(b"p", RATE, 1.0), 1);
        assert_eq!(r.found(0), Some(&(Finding { count: 5, host_count: 2, ..Finding::default() }, b"a"[..].into())));
        assert_eq!((r.evaluate(b"p", RATE, 1.0), r.programs()), (0, 0));
    }

    #[test]
    fn a_pass_counts_what_is_new_for_each_program() {
        use crate::findings::moves::tests::row;
        let mut r = rates();
        let from = |program, row: Row<'static>| Row { program, ..row };
        let rows = [
            from(1, row(1, "192.0.2.1", 3, 0, 0.0)),
            from(0, row(2, "192.0.2.1", 1, 0, 0.0)),
            from(1, row(3, "127.0.0.1", 9, 0, 0.0)),
            from(1, row(4, "192.0.2.2", 2, 0, 1.0)),
            from(7, row(5, "192.0.2.2", 2, 0, 1.0)),
        ];
        assert_eq!(r.feed(&[b"a", b"b"], &rows, 60.0), [3, 1]);
        assert_eq!(r.feed(&[b"a", b"b"], &rows, 60.0), []);
        assert_eq!((r.evaluate(b"a", RATE, 1.0), r.evaluate(b"b", RATE, 1.0)), (0, 1));
        assert_eq!(r.found(0).map(|found| (found.0.count, &*found.1)), Some((5, &b"192.0.2.1"[..])));
        r.skip(1, 2);
        assert_eq!(r.feed(&[b"a", b"b"], &[from(1, row(1, "192.0.2.1", 5, 0, 0.0))], 60.0), []);
        r.skip(1, -2);
        r.forget_connections(Some(&[2]));
        assert_eq!(r.feed(&[b"a", b"b"], &rows, 60.0), [1]);
        r.forget_connections(None);
        assert_eq!(r.feed(&[b"a", b"b"], &rows, 60.0), [3, 1]);
    }

    #[test]
    fn the_network_of_a_host() {
        let of = |text| Network::of(&Ip::read(text).unwrap());
        assert_eq!(of("192.168.1.77"), Network { length: 3, bytes: [192, 168, 1, 0, 0, 0, 0, 0] });
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), Network { length: 8, bytes: [0x20, 1, 0xd, 0xb8, 0, 1, 0, 2] });
    }

    #[test]
    fn sweeps_need_more_hosts_on_busy_ports() {
        let mut r = rates();
        for host in [b"a", b"b", b"c"] {
            r.observe(b"p", host, NET, 443, 1, 0.0);
            r.observe(b"p", host, NET, 22, 1, 0.0);
            r.observe(b"p", host, Network::default(), 23, 1, 0.0);
        }
        assert_eq!(r.evaluate(b"p", SCANS, 1.0), 4);
        assert_eq!(r.found(3).map(|f| f.0), Some(Finding { kind: Kind::HostSweep, port: 22, network: NET, count: 3, host_count: 0 }));
    }

    #[test]
    fn the_data_ports_of_an_ftp_server_are_no_scan_until_there_are_too_many() {
        let mut r = rates();
        r.observe(b"p", b"a", NET, 21, 1, 0.0);
        for port in 2_000..2_004 {
            r.observe(b"p", b"a", NET, port, 1, 0.0);
        }
        assert_eq!(r.evaluate(b"p", SCANS, 1.0), 0);
        r.observe(b"p", b"a", NET, 2_004, 1, 0.0);
        assert_eq!(r.evaluate(b"p", SCANS, 1.0), 1);
        assert_eq!(r.found(0).map(|f| f.0.count), Some(6));
    }

    #[test]
    fn the_quietest_program_makes_room() {
        let mut r = rates();
        for (program, time) in [(b"b", 1.0), (b"a", 1.0), (b"c", 2.0)] {
            r.observe(program, b"h", NET, 1, 1, time);
        }
        assert!(r.programs.contains_key(&b"b"[..]) && r.programs.contains_key(&b"c"[..]) && r.programs() == 2);
        for _ in 0..60 {
            r.observe(b"c", b"h", NET, 1, 1, 3.0);
        }
        assert_eq!(r.programs[&b"c"[..]].len(), 50);
    }
}
