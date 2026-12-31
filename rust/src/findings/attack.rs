
use super::moves::{Cursors, Row, DENIED, INCOMING, LOCAL, OWN_SUBNET, TCP, WATCHED};
use super::Severity;
use crate::address::{Ip, LOOPBACK, MULTICAST};
use crate::detect::patterns::{Limits, Pattern, Window};
use crate::dns::is_space;
use crate::pcap::block::Block;
use std::collections::HashSet;

pub const WINDOW: f64 = 60.0;
const EVENTS: Limits = Limits { of_address: 4_096, in_all: 65_536 };
const SCANNED_PORTS: u64 = 12;
const SCANNED_PORTS_HERE: u64 = 10;
const SYSTEM_PORT_WEIGHT: u64 = 3;
const CONNECTIONS: u64 = 100;
const ATTEMPTS: u64 = 20;
const SSH: u16 = 22;
const PASSWORD_PORTS: [u16; 6] = [SSH, 23, 3_389, 5_432, 3_306, 1_433];
const PASSWORD_PORTS_HERE: [u16; 7] = [SSH, 23, 3_389, 5_432, 3_306, 1_433, 5_900];
const UPLOADED_BYTES: u64 = 200 * 1_024 * 1_024;
const FEWEST_EVENTS: u64 = 3;
const FRESH: f64 = 86_400.0;
const MOST_PATTERNS: usize = 4_096;

pub const RESOLVER_PORTS: [u16; 3] = [53, 853, 123];
pub const KNOWN_SERVICES: [&str; 16] = [
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2",
    "216.239.35.0", "216.239.35.4", "216.239.35.8", "216.239.35.12", "129.6.15.28", "129.6.15.29",
];

pub fn is_known_service(address: &str) -> bool {
    match Ip::read(address).and_then(|ip| ip.behind_nat64()) {
        Some(ip) => KNOWN_SERVICES.contains(&ip.write().as_str()),
        None => KNOWN_SERVICES.contains(&address),
    }
}

pub fn is_protected(address: &str) -> bool {
    let address = address.trim_matches(is_space);
    address.is_empty() || is_known_service(address) || Ip::read(address).is_some_and(|ip| ip.is_local_network())
}

fn counts(row: &Row) -> bool {
    if row.is(INCOMING) {
        return row.is(TCP) && Ip::read(row.address).is_some_and(|ip| ip.kind() & (LOOPBACK | MULTICAST) == 0);
    }
    !row.is(LOCAL | OWN_SUBNET | DENIED) && !RESOLVER_PORTS.contains(&row.port) && !is_protected(row.address)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Shape {
    Scan,
    Burst,
    Guessing,
    Upload,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Confirmed {
    number: u64,
    pub shape: Shape,
    pub address: String,
    pub first: f64,
    pub last: f64,
    pub total: u64,
    pub events: u64,
    pub is_inbound: bool,
    pub port: Option<u16>,
}

impl Confirmed {
    fn severity(&self) -> Severity {
        if matches!(self.shape, Shape::Guessing | Shape::Upload) { Severity::Critical } else { Severity::Warning }
    }

    fn has_id_of(&self, other: &Self) -> bool {
        self.shape == other.shape && self.address == other.address
    }

    fn is_same(&self, other: &Self) -> bool {
        self.has_id_of(other) && self.is_inbound == other.is_inbound && self.port == other.port
    }

    fn is_report_only(&self) -> bool {
        self.shape == Shape::Burst || (self.shape == Shape::Guessing && self.port == Some(SSH))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pass {
    pub now: f64,
    pub blocks: bool,
    pub block_seconds: f64,
    pub is_settling: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Answer {
    No,
    Rule,
    Scanner,
}

#[derive(Debug, PartialEq)]
pub struct New {
    pub place: usize,
    pub first: f64,
    pub last: f64,
    pub is_lasting: bool,
}

pub struct Engine {
    cursors: Cursors,
    scans: Window,
    guesses: Window,
    scans_here: Window,
    guesses_here: Window,
    bursts: Window,
    uploads: Window,
    confirmed: Vec<Confirmed>,
    next: u64,
}

impl Default for Engine {
    fn default() -> Self {
        let window = |pattern, threshold, ports: &[u16]| Window::new(pattern, WINDOW, EVENTS, threshold, ports);
        Self {
            cursors: Cursors::default(),
            scans: window(Pattern::Scan { system_weight: 1 }, SCANNED_PORTS, &[]),
            guesses: window(Pattern::Guessing, ATTEMPTS, &PASSWORD_PORTS),
            scans_here: window(Pattern::Scan { system_weight: SYSTEM_PORT_WEIGHT }, SCANNED_PORTS_HERE, &[]),
            guesses_here: window(Pattern::Guessing, ATTEMPTS, &PASSWORD_PORTS_HERE),
            bursts: window(Pattern::Burst, CONNECTIONS, &[]),
            uploads: window(Pattern::Upload, UPLOADED_BYTES, &[]),
            confirmed: Vec::new(),
            next: 0,
        }
    }
}

impl Engine {
    pub fn forget(&mut self, keys: &[u64]) {
        self.cursors.forget(keys);
    }

    pub fn connections(&self) -> usize {
        self.cursors.count()
    }

    pub fn skip(&mut self, key: u64, count: i64) {
        self.cursors.skip(key, count);
    }

    pub fn forget_all(&mut self) {
        self.cursors.clear();
    }

    pub fn pass(&mut self, rows: &[Row], pass: Pass) -> (Vec<New>, usize) {
        self.make_room();
        self.confirmed.retain(|pattern| !crate::due::is_ahead(pattern.last, pass.now));
        let mut new: Vec<Confirmed> = Vec::new();
        for row in rows {
            if self.cursors.is_unmoved(row) || !counts(row) {
                continue;
            }
            if let Some((count, sent)) = self.cursors.gained(row, WINDOW) {
                self.observe(row, count, sent, &mut new);
            }
        }
        let before = self.confirmed.len();
        if pass.is_settling {
            self.confirmed.retain(|pattern| pattern.shape != Shape::Burst);
        }
        let told = new.into_iter().filter_map(|pattern| {
            Some(New {
                place: self.confirmed.iter().position(|kept| kept.number == pattern.number)?,
                first: pattern.first,
                last: pattern.last,
                is_lasting: pattern.severity() == Severity::Critical || rows.iter().any(|row| row.is(WATCHED) && row.address == pattern.address),
            })
        });
        (told.collect(), before.saturating_sub(self.confirmed.len()))
    }

    fn observe(&mut self, row: &Row, count: u64, sent: u64, new: &mut Vec<Confirmed>) {
        let (is_inbound, address, now) = (row.is(INCOMING), row.address.as_bytes(), row.last);
        let (scans, guesses) = if is_inbound { (&mut self.scans_here, &mut self.guesses_here) } else { (&mut self.scans, &mut self.guesses) };
        let scan = scans.observe(address, row.service, count, now);
        let guess = guesses.observe(address, row.service, count, now);
        let is_neighbour = row.is(OWN_SUBNET) || Ip::read(row.address).is_some_and(|ip| ip.is_local_network());
        let burst = if is_neighbour { None } else { self.bursts.observe(address, 0, count, now) };
        let upload = if is_inbound { None } else { self.uploads.observe(address, 0, sent, now) };
        for (shape, found) in [(Shape::Scan, scan), (Shape::Guessing, guess), (Shape::Burst, burst), (Shape::Upload, upload)] {
            let Some(found) = found else { continue };
            if (if shape == Shape::Upload { found.events } else { found.total }) < FEWEST_EVENTS {
                continue;
            }
            self.confirm(
                Confirmed {
                    number: self.next,
                    shape,
                    address: row.address.into(),
                    first: found.first,
                    last: found.last,
                    total: found.total,
                    events: found.events,
                    is_inbound: is_inbound && matches!(shape, Shape::Scan | Shape::Guessing),
                    port: (shape == Shape::Guessing).then_some(row.service),
                },
                new,
            );
        }
    }

    fn confirm(&mut self, pattern: Confirmed, new: &mut Vec<Confirmed>) {
        if let Some(known) = self.confirmed.iter_mut().find(|known| known.is_same(&pattern)) {
            *known = Confirmed { number: known.number, ..pattern };
            return;
        }
        self.next = self.next.wrapping_add(1);
        new.push(pattern.clone());
        self.confirmed.push(pattern);
    }

    fn make_room(&mut self) {
        let Some(surplus) = self.confirmed.len().checked_sub(MOST_PATTERNS).filter(|surplus| *surplus > 0) else { return };
        let mut order: Vec<(bool, f64, u64)> =
            self.confirmed.iter().map(|p| (p.severity() == Severity::Critical && !p.is_inbound, p.last, p.number)).collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)).then(a.2.cmp(&b.2)));
        let gone: HashSet<u64> = order.into_iter().take(surplus).map(|(_, _, number)| number).collect();
        self.confirmed.retain(|pattern| !gone.contains(&pattern.number));
    }

    fn answer(&self, pattern: &Confirmed, pass: Pass) -> Answer {
        let is_fresh = |pattern: &Confirmed| pattern.last >= pass.now - pass.block_seconds;
        if !pass.blocks {
            Answer::No
        } else if pattern.is_inbound {
            if is_fresh(pattern) { Answer::Scanner } else { Answer::No }
        } else {
            let mut alike = self.confirmed.iter().filter(|other| other.has_id_of(pattern));
            let is_listed = alike.clone().any(|other| other.is_inbound);
            let is_nobody = ["::", "0.0.0.0"].contains(&pattern.address.as_str());
            let may = !pattern.is_report_only() && !is_listed && !is_nobody && alike.any(is_fresh) && !is_protected(&pattern.address);
            if may { Answer::Rule } else { Answer::No }
        }
    }

    pub fn tell(&mut self, rows: &[Row], pass: Pass) -> Block {
        let (new, settled) = self.pass(rows, pass);
        let mut out = Block::default();
        out.list(&self.confirmed, |out, pattern| {
            out.u8(pattern.shape as u8);
            out.text(&pattern.address);
            out.f64(pattern.first);
            out.f64(pattern.last);
            out.u64(pattern.total);
            out.u64(pattern.events);
            out.flag(pattern.is_inbound);
            out.optional(pattern.port, Block::u16);
            out.u8(pattern.severity() as u8);
            out.flag(pattern.last >= pass.now - FRESH);
            out.u8(self.answer(pattern, pass) as u8);
        });
        out.list(&new, |out, new| {
            out.count(new.place);
            out.f64(new.first);
            out.f64(new.last);
            out.flag(new.is_lasting);
        });
        out.count(settled);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::moves::tests::row;
    use super::*;

    const PASS: Pass = Pass { now: 100.0, blocks: true, block_seconds: 900.0, is_settling: false };
    const HOST: &str = "198.51.100.7";

    fn ports<'a>(address: &'a str, flags: u8, ports: &[u16]) -> Vec<Row<'a>> {
        (1..).zip(ports).map(|(key, port)| Row { flags, service: *port, port: if flags & INCOMING == 0 { *port } else { 50_000 }, ..row(key, address, 1, 0, key as f64) }).collect()
    }

    fn shapes(rows: &[Row]) -> Vec<Shape> {
        let mut engine = Engine::default();
        engine.pass(rows, PASS);
        engine.confirmed.iter().map(|pattern| pattern.shape).collect()
    }

    fn answers(rows: &[Row], pass: Pass) -> Vec<Answer> {
        let mut engine = Engine::default();
        engine.pass(rows, pass);
        engine.confirmed.iter().map(|pattern| engine.answer(pattern, pass)).collect()
    }

    #[test]
    fn what_makes_each_pattern() {
        let high: Vec<u16> = (2_000..2_012).collect();
        assert_eq!(shapes(&ports(HOST, TCP, &high)), [Shape::Scan]);
        assert_eq!(shapes(&ports(HOST, TCP, high.get(1..).unwrap())), []);
        assert_eq!(shapes(&[row(1, HOST, 100, 0, 0.0)]), [Shape::Burst]);
        assert_eq!(shapes(&[row(1, HOST, 99, 0, 0.0)]), []);
        for port in PASSWORD_PORTS {
            assert_eq!(shapes(&[Row { service: port, port, ..row(1, HOST, 20, 0, 0.0) }]), [Shape::Guessing]);
            assert_eq!(shapes(&[Row { service: port, port, ..row(1, HOST, 19, 0, 0.0) }]), []);
        }
        assert_eq!(shapes(&[Row { service: 5_900, port: 5_900, ..row(1, HOST, 20, 0, 0.0) }]), []);
        let uploads = |sizes: &[u64]| shapes(&(1..).zip(sizes).map(|(key, size)| row(key, HOST, 1, *size, 1.0)).collect::<Vec<_>>());
        assert_eq!(uploads(&[100 << 20, 50 << 20, 50 << 20]), [Shape::Upload]);
        assert_eq!(uploads(&[100 << 20, 50 << 20, (50 << 20) - 1]), []);
        assert_eq!(uploads(&[300 << 20, 300 << 20]), []);
    }

    #[test]
    fn a_window_holds_a_minute_and_all_its_events() {
        let apart = |last| shapes(&(1..=12).map(|n| Row { service: 2_000 + n, ..row(n.into(), HOST, 1, 0, if n == 12 { last } else { 0.0 }) }).collect::<Vec<_>>());
        assert_eq!((apart(59.0), apart(61.0)), (vec![Shape::Scan], vec![]));
        assert_eq!(shapes(&[Row { last: 61.0, ..row(1, HOST, 100, 0, 0.0) }]), []);
        assert_eq!(shapes(&(1..=100).map(|key| row(key, HOST, 1, 0, 0.0)).collect::<Vec<_>>()), [Shape::Burst]);
    }

    #[test]
    fn many_others_hide_nothing() {
        let names: Vec<Vec<String>> = (0..20).map(|part| (0..5_000).map(|n| format!("2001:db8::{part:x}:{n:x}")).collect()).collect();
        let mut rows = Vec::new();
        for (part, names) in (0u32..).zip(&names) {
            let at = f64::from(part) * 2.9;
            rows.push(Row { service: 23, port: 23, ..row(u64::from(part) + 1, HOST, 1, 10 << 20, at) });
            rows.extend((0u64..).zip(names).map(|(n, name)| Row { service: 23, port: 23, ..row(u64::from(part) * 5_000 + n + 1_000, name, 1, 1, at) }));
        }
        assert!(shapes(&rows) == [Shape::Guessing, Shape::Upload]);
    }

    #[test]
    fn a_pattern_each_way_is_two() {
        let guess = |key, flags| Row { flags, service: 23, port: 23, ..row(key, HOST, 20, 0, 0.0) };
        let mut engine = Engine::default();
        assert_eq!(engine.pass(&[guess(1, TCP), guess(2, TCP | INCOMING)], PASS).0.len(), 2);
        let mut engine = Engine::default();
        engine.pass(&[Row { flags: TCP | INCOMING, ..row(1, HOST, 100, 0, 0.0) }], PASS);
        let burst = engine.confirmed.first().unwrap();
        assert!(!burst.is_inbound && engine.answer(burst, PASS) == Answer::No);
    }

    #[test]
    fn what_lasts() {
        let upload = |key| row(key, HOST, 1, 100 << 20, 0.0);
        assert_eq!(Engine::default().pass(&[upload(1), upload(2), upload(3)], PASS).0.iter().map(|new| new.is_lasting).collect::<Vec<_>>(), [true]);
        let elsewhere = Row { flags: WATCHED, ..row(2, "203.0.113.9", 1, 0, 0.0) };
        assert_eq!(Engine::default().pass(&[row(1, HOST, 100, 0, 0.0), elsewhere], PASS).0.iter().map(|new| new.is_lasting).collect::<Vec<_>>(), [false]);
    }

    #[test]
    fn the_local_network_is_not_blocked_whatever_was_counted() {
        let mut engine = Engine::default();
        engine.pass(&[Row { service: 23, port: 23, ..row(1, HOST, 20, 0, 0.0) }], PASS);
        let pattern = engine.confirmed.first().unwrap().clone();
        assert_eq!(engine.answer(&pattern, PASS), Answer::Rule);
        for address in ["10.0.0.5", "8.8.8.8", ""] {
            engine.confirmed = vec![Confirmed { address: address.into(), ..pattern.clone() }];
            assert_eq!(engine.answer(engine.confirmed.first().unwrap(), PASS), Answer::No);
        }
    }

    #[test]
    fn who_connects_to_this_mac_is_counted_apart() {
        let here = TCP | INCOMING;
        assert_eq!(shapes(&ports("192.168.1.50", here, &[22, 445, 548, 5_900])), [Shape::Scan]);
        assert_eq!(shapes(&ports("192.168.1.50", here, &[22, 445, 548])), []);
        assert_eq!(shapes(&[Row { flags: here, service: 5_900, ..row(1, HOST, 20, 0, 0.0) }]), [Shape::Guessing]);
        assert_eq!(shapes(&[Row { flags: here, ..row(1, HOST, 100, 0, 0.0) }]), [Shape::Burst]);
        assert_eq!(shapes(&[Row { flags: here, ..row(1, "10.0.0.5", 100, 0, 0.0) }]), []);
        assert_eq!(shapes(&[Row { flags: here | OWN_SUBNET, ..row(1, HOST, 100, 0, 0.0) }]), []);
        let sent = |key| Row { flags: here, ..row(key, HOST, 1, 300 << 20, 0.0) };
        assert_eq!(shapes(&[sent(1), sent(2), sent(3)]), []);
        let mut both = ports(HOST, TCP, &(2_000..2_011).collect::<Vec<_>>());
        both.push(Row { flags: here, service: 9_000, ..row(99, HOST, 1, 0, 20.0) });
        assert_eq!(shapes(&both), []);
    }

    #[test]
    fn what_never_counts() {
        let burst = |flags, address, port| counts(&Row { flags, port, ..row(1, address, 100, 0, 0.0) });
        assert!(burst(0, HOST, 443) && burst(WATCHED, HOST, 443));
        assert!(!burst(LOCAL, HOST, 443) && !burst(OWN_SUBNET, HOST, 443) && !burst(DENIED, HOST, 443));
        assert!(!burst(0, HOST, 53) && !burst(0, HOST, 853) && !burst(0, HOST, 123));
        for address in ["", " ", "10.0.0.2", "fe80::1", "127.0.0.1", "8.8.8.8", " 1.1.1.1\t", "64:ff9b::808:808", "224.0.0.1", "255.255.255.255"] {
            assert!(!burst(0, address, 443), "{address}");
        }
        assert!(burst(INCOMING | TCP | DENIED | LOCAL, "10.0.0.2", 53) && burst(INCOMING | TCP, "8.8.8.8", 443));
        assert!(!burst(INCOMING, HOST, 443) && !burst(INCOMING | TCP, "127.0.0.1", 1) && !burst(INCOMING | TCP, "224.0.0.1", 1) && !burst(INCOMING | TCP, "x", 1));
        assert!(!is_known_service("64:ff9b::cb00:7118") && !is_known_service(" 1.1.1.1") && KNOWN_SERVICES.iter().all(|ip| is_known_service(ip)));
    }

    #[test]
    fn a_pattern_is_new_once_and_then_refreshed() {
        let mut engine = Engine::default();
        let mut see = |rows: &[Row]| engine.pass(rows, PASS);
        let (new, _) = see(&[row(1, HOST, 100, 0, 10.0), row(2, HOST, 1, 0, 20.0)]);
        assert_eq!(new, [New { place: 0, first: 10.0, last: 10.0, is_lasting: false }]);
        assert_eq!(see(&[row(1, HOST, 100, 0, 10.0), row(2, HOST, 40, 0, 30.0)]).0, []);
        let guess = |key, port| Row { service: port, port, ..row(key, "192.0.2.9", 20, 0, 40.0) };
        assert_eq!(see(&[guess(3, 22), guess(4, 3_389)]).0.iter().map(|new| (new.place, new.is_lasting)).collect::<Vec<_>>(), [(1, true), (2, true)]);
        let burst = engine.confirmed.first().unwrap();
        assert_eq!((burst.first, burst.last, burst.total, burst.events), (10.0, 30.0, 140, 3));
        let watched = Row { flags: WATCHED, ..row(6, "203.0.113.9", 1, 0, 1.0) };
        assert!(engine.pass(&[row(5, "203.0.113.9", 100, 0, 50.0), watched], PASS).0.first().unwrap().is_lasting);
        assert_eq!(engine.connections(), 6);
        engine.forget(&[1]);
        assert_eq!(engine.connections(), 5);
        assert_eq!(engine.pass(&[row(1, HOST, 100, 0, 60.0)], PASS).0, []);
        assert_eq!(engine.confirmed.first().unwrap().total, 240);
        engine.skip(1, 50);
        engine.pass(&[row(1, HOST, 150, 0, 60.0)], PASS);
        assert_eq!(engine.confirmed.first().unwrap().total, 240);
        engine.forget_all();
        engine.pass(&[row(2, HOST, 40, 0, 60.0)], PASS);
        assert_eq!(engine.confirmed.first().unwrap().total, 280);
    }

    #[test]
    fn bursts_are_dropped_while_the_network_settles() {
        let mut engine = Engine::default();
        let rows = [row(1, HOST, 100, 0, 1.0), Row { service: 23, port: 23, ..row(2, "192.0.2.9", 20, 0, 2.0) }];
        let (new, settled) = engine.pass(&rows, Pass { is_settling: true, ..PASS });
        assert_eq!((new.iter().map(|new| new.place).collect::<Vec<_>>(), settled), (vec![0], 1));
        assert_eq!(engine.confirmed.iter().map(|pattern| pattern.shape).collect::<Vec<_>>(), [Shape::Guessing]);
    }

    #[test]
    fn what_is_blocked() {
        let guess = |key, address: &'static str, flags, port, at| Row { flags, service: port, port: if flags & INCOMING == 0 { port } else { 50_000 }, ..row(key, address, 20, 0, at) };
        let there = |port, at| guess(1, HOST, TCP, port, at);
        assert_eq!(answers(&[there(3_389, 0.0)], PASS), [Answer::Rule]);
        assert_eq!(answers(&[there(3_389, 0.0)], Pass { blocks: false, ..PASS }), [Answer::No]);
        assert_eq!(answers(&[there(3_389, 0.0)], Pass { now: 900.0, ..PASS }), [Answer::Rule]);
        assert_eq!(answers(&[there(3_389, 0.0)], Pass { now: 900.1, ..PASS }), [Answer::No]);
        let mut engine = Engine::default();
        engine.pass(&[there(3_389, 0.0)], PASS);
        engine.pass(&[], Pass { now: -61.0, ..PASS });
        assert!(engine.confirmed.is_empty());
        assert_eq!(answers(&[there(22, 0.0)], PASS), [Answer::No]);
        assert_eq!(answers(&[row(1, HOST, 100, 0, 0.0)], PASS), [Answer::No]);
        assert_eq!(answers(&ports(HOST, TCP, &(2_000..2_012).collect::<Vec<_>>()), PASS), [Answer::Rule]);
        assert_eq!(answers(&[guess(1, "0.0.0.0", TCP, 23, 0.0), guess(2, "::", TCP, 23, 0.0)], PASS), [Answer::No, Answer::No]);
        let here = guess(2, HOST, TCP | INCOMING, 22, 0.0);
        assert_eq!(answers(&[here.clone()], PASS), [Answer::Scanner]);
        assert_eq!(answers(&[here.clone()], Pass { now: 900.1, ..PASS }), [Answer::No]);
        assert_eq!(answers(&[there(3_389, 0.0), here], PASS), [Answer::No, Answer::Scanner]);
        let old = guess(3, HOST, TCP, 23, 0.0);
        assert_eq!(answers(&[old, there(22, 500.0)], Pass { now: 1_000.0, ..PASS }), [Answer::Rule, Answer::No]);
    }

    #[test]
    fn many_patterns_do_not_push_out_an_upload() {
        let hosts: Vec<String> = (0..MOST_PATTERNS + 40).map(|n| format!("2001:db8::{n:x}")).collect();
        let mut engine = Engine::default();
        let upload = |key| Row { last: -50.0, first: -50.0, ..row(key, HOST, 1, 100 << 20, 0.0) };
        let mut rows = vec![upload(90_001), upload(90_002), upload(90_003), Row { service: 23, port: 23, flags: TCP | INCOMING, ..row(90_004, HOST, 20, 0, -40.0) }];
        rows.extend((1..).zip(&hosts).map(|(key, host)| row(key, host, 100, 0, key as f64 / 100.0)));
        let (new, _) = engine.pass(&rows, PASS);
        assert_eq!((new.len(), engine.confirmed.len()), (MOST_PATTERNS + 42, MOST_PATTERNS + 42));
        assert!(new.iter().enumerate().all(|(place, new)| new.place == place));
        assert_eq!(engine.pass(&rows, PASS).0, []);
        assert_eq!(engine.confirmed.len(), MOST_PATTERNS);
        assert_eq!(engine.confirmed.iter().take(2).map(|p| (p.shape, p.address.as_str())).collect::<Vec<_>>(), [(Shape::Upload, HOST), (Shape::Burst, hosts.get(41).unwrap())]);
        assert!(!engine.confirmed.iter().any(|p| p.is_inbound));
    }

    #[test]
    fn what_swift_reads() {
        let rows = [Row { service: 23, port: 23, ..row(1, HOST, 20, 0, 5.0) }];
        let told = |now| Engine::default().tell(&rows, Pass { now, ..PASS });
        let mut out = Block::default();
        out.list(&[()], |out, ()| {
            out.u8(2);
            out.text(HOST);
            out.f64(5.0);
            out.f64(5.0);
            out.u64(20);
            out.u64(1);
            out.flag(false);
            out.optional(Some(23), Block::u16);
            out.u8(2);
            out.flag(true);
            out.u8(1);
        });
        out.list(&[()], |out, ()| {
            out.count(0);
            out.f64(5.0);
            out.f64(5.0);
            out.flag(true);
        });
        out.count(0);
        assert_eq!(told(100.0).bytes(), out.bytes());
        let differ = |now| told(now).bytes().iter().zip(out.bytes()).filter(|(a, b)| a != b).count();
        assert_eq!((differ(905.0), differ(86_405.0), differ(86_405.1)), (0, 1, 2));
    }
}
