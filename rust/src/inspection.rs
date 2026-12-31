
use crate::address::Ip;
use crate::blocked::Address;
use crate::patterns::occurs;
use crate::protocols::{identify, is_mismatch, Found, Kind, Outcome, MOST};
use crate::signatures::{Direction, Packet, Signatures, State, Transport};
use crate::tls::{self, server_hello, weak_suite, ClientHello, WeakSuite, HEADER, MOST_IN_RECORD};
use std::sync::Arc;

pub const MOST_HITS: usize = 8;
const MOST_EVIDENCE: usize = 2048;
const HELLO_PEEKS: u8 = 4;
const CRITICAL: i64 = 1;

#[derive(Clone, Copy, Debug)]
pub struct Switches(pub u8);

impl Switches {
    const IDENTIFIES: u8 = 1;
    const DETECTS: u8 = 2;
    const PREVENTS: u8 = 4;
    const BLOCKS_MISMATCH: u8 = 8;
    const KEEPS_EVIDENCE: u8 = 16;
    const READS_POSTURE: u8 = 32;
    const BLOCKS_WEAK_TLS: u8 = 64;

    pub fn in_force(self, has_drops: bool) -> Self {
        if !self.has(Self::IDENTIFIES) {
            return Self(0);
        }
        let mut off = 0;
        if !self.has(Self::DETECTS) {
            off |= Self::PREVENTS | Self::KEEPS_EVIDENCE;
        }
        if !has_drops {
            off |= Self::PREVENTS;
        }
        Self(self.0 & !off)
    }

    fn has(self, switch: u8) -> bool {
        self.0 & switch != 0
    }
}

#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub switches: Switches,
    pub signatures: Option<&'a Signatures>,
    pub drops: &'a [i64],
}

#[derive(Clone, Debug)]
pub struct Endpoints {
    pub local: Option<Address>,
    pub remote: Option<Address>,
    pub local_port: u16,
    pub remote_port: u16,
    pub service_port: u16,
    pub is_datagram: bool,
    pub is_incoming: bool,
}

pub fn address(text: &str) -> Option<Address> {
    Address::from_bytes(Ip::read(text)?.bytes())
}

#[derive(Debug)]
pub struct Pattern {
    pub is_outbound: bool,
    pub bytes: Vec<u8>,
    pub mask: Vec<u8>,
    pub first: usize,
    pub last: usize,
}

pub type Patterns = Arc<Vec<Pattern>>;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Step {
    #[default]
    Pass = 0,
    Peek = 1,
    Drop = 2,
    DropMismatch = 3,
    DropPattern = 4,
    DropWeakTls = 5,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Outcomes {
    pub step: Step,
    pub is_finished: bool,
    pub has_protocol: bool,
    pub has_mismatch: bool,
    pub has_weak_tls: bool,
    pub has_posture: bool,
    pub mismatched: Kind,
    pub posture: u8,
    pub weak_version: u16,
    pub weak_suite: u16,
    pub value: u32,
    pub revision: u32,
    pub hit_count: u32,
    pub hits: [u32; MOST_HITS],
    pub protocol: Found,
}

#[derive(Clone, Default)]
struct Side {
    bytes: Vec<u8>,
    peeks: u8,
    is_done: bool,
    evidence: Vec<u8>,
}

#[derive(Clone)]
pub struct Flow {
    endpoints: Endpoints,
    outbound_limit: usize,
    exempts_unrecognised: bool,
    exempts_prevention: bool,
    patterns: Vec<Patterns>,
    outbound: Side,
    inbound: Side,
    protocol: Option<Kind>,
    has_mismatch: bool,
    has_weak_tls: bool,
    has_posture: bool,
    has_pattern: bool,
    hits: Vec<i64>,
    has_critical: bool,
    revision: u32,
}

pub fn direction(is_outbound: bool, is_incoming: bool) -> Direction {
    if is_outbound == is_incoming { Direction::ToClient } else { Direction::ToServer }
}

pub fn state(is_datagram: bool, other_side_seen: bool) -> State {
    if !is_datagram || other_side_seen { State::Established } else { State::NotEstablished }
}

impl Flow {
    pub fn new(endpoints: Endpoints, outbound_limit: usize, exempts_unrecognised: bool, exempts_prevention: bool) -> Self {
        Self {
            endpoints, exempts_unrecognised, exempts_prevention, patterns: Vec::new(),
            outbound_limit: outbound_limit.clamp(MOST, HEADER.saturating_add(MOST_IN_RECORD)),
            outbound: Side::default(), inbound: Side::default(), protocol: None, has_mismatch: false, has_weak_tls: false, has_posture: false,
            has_pattern: false, hits: Vec::new(), has_critical: false, revision: 0,
        }
    }

    pub fn add(&mut self, patterns: Patterns) {
        self.patterns.push(patterns);
    }

    fn side(&mut self, is_outbound: bool) -> &mut Side {
        if is_outbound { &mut self.outbound } else { &mut self.inbound }
    }

    fn note(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn evidence(&self, is_outbound: bool) -> &[u8] {
        let side = if is_outbound { &self.outbound } else { &self.inbound };
        if self.has_critical { &side.evidence } else { &[] }
    }

    pub fn consume(&mut self, chunk: &[u8], at: i64, is_outbound: bool, settings: &Settings, may_drop: bool) -> Outcomes {
        let mut out = Outcomes {
            step: Step::Pass, is_finished: false, has_protocol: false, has_mismatch: false, has_weak_tls: false, has_posture: false, mismatched: Kind::Unknown,
            posture: 0, weak_version: 0, weak_suite: 0, value: 0, revision: 0, hit_count: 0, hits: [0; MOST_HITS], protocol: Found::unknown(),
        };
        if !self.side(is_outbound).is_done {
            let settings = Settings { switches: settings.switches.in_force(!settings.drops.is_empty()), ..*settings };
            self.read(chunk, at, is_outbound, &settings, may_drop, &mut out);
        }
        out.is_finished = self.outbound.is_done && self.inbound.is_done;
        out.revision = self.revision;
        out
    }

    fn read(&mut self, chunk: &[u8], at: i64, is_outbound: bool, settings: &Settings, may_drop: bool, out: &mut Outcomes) {
        let limit = if is_outbound { self.outbound_limit } else { MOST };
        let (is_datagram, is_incoming) = (self.endpoints.is_datagram, self.endpoints.is_incoming);
        let side = self.side(is_outbound);
        if let Some(at) = usize::try_from(at).ok().filter(|at| *at <= side.bytes.len() && *at < limit) {
            side.bytes.truncate(at);
            side.bytes.extend_from_slice(chunk.get(..limit.saturating_sub(at)).unwrap_or(chunk));
        }
        let mut found = identify(&side.bytes, is_outbound != is_incoming, is_datagram, limit);
        if found.outcome == Outcome::NeedsBytes {
            let most_peeks = if limit > MOST { HELLO_PEEKS } else { 1 };
            if side.peeks < most_peeks && found.length > side.bytes.len() && found.length <= limit {
                side.peeks = side.peeks.saturating_add(1);
                out.step = Step::Peek;
                out.value = u32::try_from(found.length).unwrap_or(u32::MAX);
                return;
            }
            found.outcome = Outcome::Identified;
        }
        side.is_done = true;
        let bytes = std::mem::take(&mut side.bytes);
        if is_outbound && !is_datagram && !self.has_posture && settings.switches.has(Switches::READS_POSTURE) {
            if let Some(hello) = ClientHello::parse(&bytes) {
                (self.has_posture, out.has_posture, out.posture) = (true, true, hello.posture());
                self.note();
            }
        }
        if settings.switches.has(Switches::KEEPS_EVIDENCE) && !bytes.is_empty() {
            self.side(is_outbound).evidence = bytes.get(..MOST_EVIDENCE).unwrap_or(&bytes).to_vec();
            if self.has_critical {
                self.note();
            }
        }
        self.judge(&bytes, found, is_outbound, settings, may_drop, out);
    }

    fn judge(&mut self, bytes: &[u8], found: Found, is_outbound: bool, settings: &Settings, may_drop: bool, out: &mut Outcomes) {
        let kind = match self.protocol {
            Some(known) if known != Kind::Unknown || found.kind == Kind::Unknown => known,
            _ => {
                (self.protocol, out.has_protocol, out.protocol) = (Some(found.kind), true, found);
                self.note();
                found.kind
            }
        };
        let is_judged = !self.has_mismatch && !bytes.is_empty() && (kind != Kind::Unknown || is_outbound);
        if is_judged && is_mismatch(kind, self.endpoints.service_port, self.endpoints.is_datagram) {
            (self.has_mismatch, out.has_mismatch, out.mismatched) = (true, true, kind);
            self.note();
            if may_drop && settings.switches.has(Switches::BLOCKS_MISMATCH) && !(self.exempts_unrecognised && kind == Kind::Unknown) {
                self.note();
                out.step = Step::DropMismatch;
                return;
            }
        }
        if let Some((version, suite)) = self.weak_negotiation(bytes, is_outbound) {
            (self.has_weak_tls, out.has_weak_tls, out.weak_version, out.weak_suite) = (true, true, version, suite);
            self.note();
            if may_drop && settings.switches.has(Switches::BLOCKS_WEAK_TLS) {
                self.note();
                out.step = Step::DropWeakTls;
                return;
            }
        }
        if may_drop && !self.has_pattern && settings.switches.has(Switches::IDENTIFIES) {
            if let Some(object) = self.pattern(bytes, is_outbound) {
                self.has_pattern = true;
                self.note();
                (out.step, out.value) = (Step::DropPattern, object);
                return;
            }
        }
        self.detect(bytes, is_outbound, settings, may_drop, out);
    }

    fn weak_negotiation(&self, bytes: &[u8], is_outbound: bool) -> Option<(u16, u16)> {
        if self.has_weak_tls || is_outbound || self.endpoints.is_incoming || self.endpoints.is_datagram {
            return None;
        }
        server_hello(bytes).filter(|(version, suite)| tls::is_weak_version(*version) || weak_suite(*suite) != WeakSuite::None)
    }

    fn pattern(&self, bytes: &[u8], is_outbound: bool) -> Option<u32> {
        let window = bytes.get(..MOST).unwrap_or(bytes);
        let matches = |pattern: &Pattern| {
            pattern.is_outbound == is_outbound && occurs(&pattern.bytes, &pattern.mask, pattern.first, pattern.last, window)
        };
        self.patterns.iter().position(|object| object.iter().any(matches)).and_then(|object| u32::try_from(object).ok())
    }

    fn detect(&mut self, bytes: &[u8], is_outbound: bool, settings: &Settings, may_drop: bool, out: &mut Outcomes) {
        let Some(signatures) = settings.signatures.filter(|_| settings.switches.has(Switches::DETECTS)) else { return };
        let ends = &self.endpoints;
        let (local, remote) = ((ends.local, ends.local_port), (ends.remote, ends.remote_port));
        let (source, destination) = if is_outbound { (local, remote) } else { (remote, local) };
        let packet = Packet {
            transport: if ends.is_datagram { Transport::Udp } else { Transport::Tcp },
            source: source.0, destination: destination.0, source_port: source.1, destination_port: destination.1,
            icmp_type: None, icmp_code: None,
            direction: direction(is_outbound, ends.is_incoming),
            state: state(ends.is_datagram, if is_outbound { self.inbound.is_done } else { self.outbound.is_done }),
            payload: bytes.get(..MOST).unwrap_or(bytes),
        };
        let mut matches = [0; MOST_HITS];
        let count = signatures.scan(&packet, true, &mut matches);
        let mut dropped = None;
        for (index, (sid, priority)) in matches.iter().take(count).filter_map(|index| Some((*index, signatures.about(*index)?))) {
            if dropped.is_none() && settings.drops.binary_search(&sid).is_ok() {
                dropped = Some(index);
            }
            if self.hits.len() >= MOST_HITS || self.hits.contains(&sid) {
                continue;
            }
            self.hits.push(sid);
            self.has_critical |= priority <= CRITICAL;
            if let Some(place) = out.hits.get_mut(out.hit_count as usize) {
                *place = index;
                out.hit_count = out.hit_count.saturating_add(1);
            }
            self.note();
        }
        if let Some(index) = dropped.filter(|_| may_drop && !self.exempts_prevention && settings.switches.has(Switches::PREVENTS)) {
            self.note();
            (out.step, out.value) = (Step::Drop, index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{parse, Characters};

    fn flow(port: u16, outbound_limit: usize) -> Flow {
        let ends = Endpoints { local: address("192.168.1.20"), remote: address("203.0.113.9"), local_port: 50_000, remote_port: port, service_port: port,
                               is_datagram: false, is_incoming: false };
        Flow::new(ends, outbound_limit, false, false)
    }

    fn signatures(lines: &[&str]) -> Signatures {
        let mut all = Signatures::default();
        for line in lines {
            all.add(parse(Characters::new(line.as_bytes(), &[])).unwrap().0);
        }
        all
    }

    fn only(switches: u8) -> Settings<'static> {
        Settings { switches: Switches(switches), signatures: None, drops: &[] }
    }

    #[test]
    fn every_switch_needs_the_one_before_it() {
        assert_eq!(Switches(0x7e).in_force(true).0, 0);
        assert_eq!(Switches(0x7d).in_force(true).0, 0x7d & !(Switches::PREVENTS | Switches::KEEPS_EVIDENCE));
        assert_eq!(Switches(0x7f).in_force(false).0, 0x7f & !Switches::PREVENTS);
        assert_eq!(Switches(0x7f).in_force(true).0, 0x7f);
    }

    #[test]
    fn a_record_is_asked_for_once_or_until_the_name_is_there() {
        let all = only(1);
        for (limit, peeks) in [(0, 1), (MOST_IN_RECORD, 4)] {
            let mut flow = flow(443, limit);
            for _ in 0..peeks {
                let out = flow.consume(&[0x16, 3], 0, true, &all, true);
                assert_eq!((out.step, out.value, out.revision), (Step::Peek, 5, 0));
            }
            let out = flow.consume(&[0x16, 3], 0, true, &all, true);
            assert_eq!((out.step, out.protocol.kind, out.has_mismatch), (Step::Pass, Kind::Tls, false));
        }
    }

    #[test]
    fn whatever_is_sent_no_more_than_the_limit_is_kept() {
        let mut long = flow(443, usize::MAX);
        let mut chunk = vec![0; 60_000];
        chunk[..5].copy_from_slice(&[0x16, 3, 1, 0x40, 0]);
        for at in [i64::MIN, -1, 1, i64::MAX] {
            assert_eq!(long.clone().consume(&chunk, at, true, &only(1), true).protocol.kind, Kind::Unknown);
        }
        assert_eq!(long.consume(&chunk[..100], 0, true, &only(1), true).value, 16_389);
        assert_eq!(long.outbound.bytes.len(), 100);
        long.consume(&chunk, 100, true, &only(0x7f), true);
        assert!(long.outbound.is_done && long.outbound.bytes.capacity() == 0);
    }

    #[test]
    fn a_drop_names_a_signature_seen_before_and_counts_it_once() {
        let rules = signatures(&["alert tcp any any <> any any (content:\"x\"; sid:7; priority:1;)"]);
        let mut both = flow(9, 0);
        let detects = Settings { switches: Switches(0x17), signatures: Some(&rules), drops: &[] };
        let out = both.consume(b"x1", 0, true, &detects, true);
        assert_eq!((out.step, out.hit_count, both.evidence(true)), (Step::Pass, 1, &b"x1"[..]));
        let out = both.consume(b"2x", 0, false, &Settings { drops: &[7], ..detects }, true);
        assert_eq!((out.step, out.value, out.hit_count, out.is_finished), (Step::Drop, 0, 0, true));
        assert_eq!(both.evidence(false), b"2x");
    }

    #[test]
    fn a_peer_is_judged_as_the_client_and_by_our_port() {
        let ends = Endpoints { local: address("192.168.1.20"), remote: address("203.0.113.9"), local_port: 22, remote_port: 50_000, service_port: 22,
                               is_datagram: false, is_incoming: true };
        let request = b"GET / HTTP/1.1\r\n\r\n";
        for (switches, may_drop, step) in [(9, true, Step::DropMismatch), (9, false, Step::Pass), (1, true, Step::Pass)] {
            let mut flow = Flow::new(ends.clone(), 0, false, false);
            let out = flow.consume(request, 0, false, &only(switches), may_drop);
            assert_eq!((out.step, out.protocol.kind, out.has_mismatch, out.mismatched), (step, Kind::Http, true, Kind::Http));
        }
        let mut flow = Flow::new(ends, 0, false, false);
        let out = flow.consume(b"SSH-2.0-peer\r\n", 0, false, &only(9), true);
        assert_eq!((out.step, out.protocol.kind, out.has_mismatch), (Step::Pass, Kind::Ssh, false));
    }

    #[test]
    fn a_second_direction_that_says_nothing_is_no_news() {
        let mut flow = flow(9, 0);
        assert!(flow.consume(b"?", 0, true, &only(1), true).has_protocol);
        let out = flow.consume(b"?", 0, false, &only(1), true);
        assert_eq!((out.has_protocol, out.revision, out.is_finished), (false, 1, true));
    }

    #[test]
    fn the_first_of_several_signatures_ends_the_flow() {
        let rules = signatures(&["alert tcp any any <> any any (sid:5;)", "alert tcp any any <> any any (sid:7;)", "alert tcp any any <> any any (sid:9;)"]);
        let settings = Settings { switches: Switches(7), signatures: Some(&rules), drops: &[7, 9] };
        let out = flow(9, 0).consume(b"x", 0, true, &settings, true);
        assert_eq!((out.step, out.value, out.hit_count), (Step::Drop, 1, 3));
    }

    #[test]
    fn nothing_ends_while_nothing_may_be_blocked() {
        let rules = signatures(&["alert tcp any any <> any any (sid:7;)"]);
        let settings = Settings { switches: Switches(0x7f), signatures: Some(&rules), drops: &[7] };
        let sent = |byte| Arc::new(vec![Pattern { is_outbound: true, bytes: vec![byte], mask: vec![255], first: 0, last: 9 }]);
        let mut watched = flow(443, 0);
        for patterns in [Patterns::default(), sent(b'Q'), sent(b'S')] {
            watched.add(patterns);
        }
        let mut free = watched.clone();
        let out = watched.consume(b"SSH-2.0-x", 0, true, &settings, false);
        assert_eq!((out.step, out.has_mismatch, out.hit_count), (Step::Pass, true, 1));
        assert_eq!(free.clone().consume(b"SSH-2.0-x", 0, true, &settings, true).step, Step::DropMismatch);
        let out = free.consume(b"SSH-2.0-x", 0, true, &Settings { switches: Switches(7), ..settings }, true);
        assert_eq!((out.step, out.value), (Step::DropPattern, 2));
    }
}
