
mod parse;

pub use parse::{parse, Characters, Info, Problem, Refused};

use crate::blocked::Address;
use crate::ffi::inspect::position_of;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};

const GATHERS_PAIRS_FROM: usize = 16;
const MOST_PAIRS: usize = 16;
const MOST_RETRIES: u32 = 4096;
const MOST_WORK: u64 = 512 * 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Alert = 0,
    Drop = 1,
    Reject = 2,
    Pass = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Other = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    Unknown = 0,
    ToServer = 1,
    ToClient = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Unknown = 0,
    Established = 1,
    NotEstablished = 2,
}

#[derive(Default, Debug)]
struct Addresses {
    included: Vec<(Address, u32)>,
    excluded: Vec<(Address, u32)>,
}

impl Addresses {
    fn contains(&self, address: Option<Address>) -> bool {
        if self.included.is_empty() && self.excluded.is_empty() {
            return true;
        }
        let Some(address) = address else { return false };
        let is_in = |networks: &[(Address, u32)]| networks.iter().any(|(network, prefix)| address.masked(*prefix) == Some(*network));
        !is_in(&self.excluded) && (self.included.is_empty() || is_in(&self.included))
    }
}

#[derive(Default, Debug)]
struct Ports {
    included: Vec<RangeInclusive<u16>>,
    excluded: Vec<RangeInclusive<u16>>,
}

impl Ports {
    fn contains(&self, port: u16) -> bool {
        let is_in = |ranges: &[RangeInclusive<u16>]| ranges.iter().any(|range| range.contains(&port));
        !is_in(&self.excluded) && (self.included.is_empty() || is_in(&self.included))
    }
}

#[derive(Default, Debug)]
struct Content {
    bytes: Vec<u8>,
    is_negated: bool,
    ignores_case: bool,
    offset: Option<i64>,
    depth: Option<i64>,
    distance: Option<i64>,
    within: Option<i64>,
}

impl Content {
    fn range(&self, previous: usize, length: usize) -> (usize, usize) {
        let (start, room) = if self.distance.is_some() || self.within.is_some() {
            (i64::try_from(previous).unwrap_or(i64::MAX).saturating_add(self.distance.unwrap_or(0)), self.within)
        } else {
            (self.offset.unwrap_or(0), self.depth)
        };
        let end = room.map_or(length, |room| usize::try_from(start.saturating_add(room)).unwrap_or(0).min(length));
        (usize::try_from(start).unwrap_or(0), end)
    }

    fn find(&self, payload: &Payload, from: usize, to: usize) -> Option<usize> {
        let data = if self.ignores_case { payload.lowered.as_deref()? } else { payload.bytes };
        position_of(&self.bytes, data.get(from..to)?).map(|at| from.saturating_add(at))
    }
}

#[derive(Debug)]
pub struct Signature {
    action: Action,
    transport: Transport,
    sid: i64,
    priority: i64,
    source: Addresses,
    destination: Addresses,
    source_ports: Ports,
    destination_ports: Ports,
    is_both_ways: bool,
    contents: Vec<Content>,
    size: Option<RangeInclusive<usize>>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    direction: Direction,
    state: State,
    exact_pairs: Vec<u16>,
    caseless_pairs: Vec<u16>,
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub transport: Transport,
    pub source: Option<Address>,
    pub destination: Option<Address>,
    pub source_port: u16,
    pub destination_port: u16,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub direction: Direction,
    pub state: State,
    pub payload: &'a [u8],
}

struct Pairs(Vec<u64>);

impl Pairs {
    fn new(bytes: &[u8]) -> Self {
        let mut words = vec![0; 1024];
        for pair in pairs(bytes) {
            if let Some(word) = words.get_mut(usize::from(pair >> 6)) {
                *word |= 1u64 << (pair & 63);
            }
        }
        Self(words)
    }

    fn has_all(&self, pairs: &[u16]) -> bool {
        pairs.iter().all(|pair| self.0.get(usize::from(pair >> 6)).is_some_and(|word| word >> (pair & 63) & 1 == 1))
    }
}

fn pairs(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes.iter().zip(bytes.iter().skip(1)).map(|(high, low)| u16::from_be_bytes([*high, *low]))
}

struct Payload<'a> {
    bytes: &'a [u8],
    lowered: Option<Vec<u8>>,
    pairs: Option<(Pairs, Option<Pairs>)>,
}

impl<'a> Payload<'a> {
    fn new(bytes: &'a [u8], needs_lowered: bool, gathers_pairs: bool) -> Self {
        let lowered = needs_lowered.then(|| bytes.to_ascii_lowercase());
        let pairs = (gathers_pairs && bytes.len() > 1).then(|| (Pairs::new(bytes), lowered.as_deref().map(Pairs::new)));
        Self { bytes, lowered, pairs }
    }
}

impl Signature {
    fn ignores_case(&self) -> bool {
        self.contents.iter().any(|content| content.ignores_case)
    }

    fn prepare(&mut self) {
        let gather = |ignores_case: bool| {
            let wanted = self.contents.iter().filter(|content| !content.is_negated && content.ignores_case == ignores_case);
            let mut found: Vec<u16> = wanted.flat_map(|content| pairs(&content.bytes)).collect();
            found.sort_unstable();
            found.dedup();
            found.truncate(MOST_PAIRS);
            found.shrink_to_fit();
            found
        };
        (self.exact_pairs, self.caseless_pairs) = (gather(false), gather(true));
    }

    fn matches(&self, packet: &Packet, payload: &Payload) -> (bool, bool) {
        if self.transport != Transport::Other && self.transport != packet.transport {
            return (false, false);
        }
        if self.direction != Direction::Unknown && packet.direction != Direction::Unknown && self.direction != packet.direction {
            return (false, false);
        }
        if self.state != State::Unknown && packet.state != State::Unknown && self.state != packet.state {
            return (false, false);
        }
        let is_between = |from: u16, to: u16, source: Option<Address>, destination: Option<Address>| {
            self.source_ports.contains(from) && self.destination_ports.contains(to) && self.source.contains(source) && self.destination.contains(destination)
        };
        let is_forward = is_between(packet.source_port, packet.destination_port, packet.source, packet.destination);
        if !is_forward && !(self.is_both_ways && is_between(packet.destination_port, packet.source_port, packet.destination, packet.source)) {
            return (false, false);
        }
        if self.size.as_ref().is_some_and(|size| !size.contains(&payload.bytes.len())) {
            return (false, false);
        }
        if self.icmp_type.is_some() && packet.icmp_type != self.icmp_type || self.icmp_code.is_some() && packet.icmp_code != self.icmp_code {
            return (false, false);
        }
        if let Some((exact, caseless)) = &payload.pairs {
            if !exact.has_all(&self.exact_pairs) || caseless.as_ref().is_some_and(|caseless| !caseless.has_all(&self.caseless_pairs)) {
                return (false, false);
            }
        }
        self.has_contents(payload)
    }

    fn has_contents(&self, payload: &Payload) -> (bool, bool) {
        let mut placed: Vec<(usize, usize, usize)> = Vec::new();
        let mut retries = MOST_RETRIES;
        let mut work = 0u64;
        let mut reached = 0usize;
        let (mut index, mut previous) = (0usize, 0usize);
        loop {
            let Some(content) = self.contents.get(index) else { return (true, false) };
            let (from, to) = content.range(previous, payload.bytes.len());
            work = work.saturating_add(to.saturating_sub(from) as u64);
            if work > MOST_WORK {
                return (false, true);
            }
            let mut found = content.find(payload, from, to).map(|at| (index, at, to));
            if content.is_negated {
                if found.is_none() {
                    index = index.saturating_add(1);
                    continue;
                }
                found = None;
            } else if found.is_none() && index >= reached && content.within.is_none() {
                return (false, false);
            }
            reached = reached.max(index.saturating_add(1));
            while found.is_none() {
                let Some((earlier, at, to)) = placed.pop() else { return (false, false) };
                retries = retries.saturating_sub(1);
                if retries == 0 {
                    return (false, true);
                }
                let next = at.saturating_add(1);
                work = work.saturating_add(to.saturating_sub(next) as u64);
                if work > MOST_WORK {
                    return (false, true);
                }
                found = self.contents.get(earlier).and_then(|content| content.find(payload, next, to)).map(|at| (earlier, at, to));
            }
            if let Some((placed_index, at, to)) = found {
                placed.push((placed_index, at, to));
                previous = at.saturating_add(self.contents.get(placed_index).map_or(0, |content| content.bytes.len()));
                index = placed_index.saturating_add(1);
            }
        }
    }
}

#[derive(Default)]
pub struct Signatures {
    all: Vec<Signature>,
    ignores_case: bool,
    inconclusive: AtomicU64,
}

impl Signatures {
    pub fn add(&mut self, signature: Signature) {
        self.ignores_case |= signature.ignores_case();
        self.all.push(signature);
    }

    pub fn about(&self, index: u32) -> Option<(i64, i64)> {
        self.all.get(index as usize).map(|signature| (signature.sid, signature.priority))
    }

    fn note_inconclusive(&self) {
        self.inconclusive.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inconclusive(&self) -> u64 {
        self.inconclusive.load(Ordering::Relaxed)
    }

    pub fn matches(&self, index: usize, packet: &Packet, gathers_pairs: bool) -> bool {
        self.all.get(index).is_some_and(|signature| {
            let (found, inconclusive) = signature.matches(packet, &Payload::new(packet.payload, signature.ignores_case(), gathers_pairs));
            if inconclusive {
                self.note_inconclusive();
            }
            found
        })
    }

    pub fn scan(&self, packet: &Packet, is_distinct: bool, out: &mut [u32]) -> usize {
        if self.all.is_empty() {
            return 0;
        }
        let payload = Payload::new(packet.payload, self.ignores_case, self.all.len() >= GATHERS_PAIRS_FROM);
        let mut inconclusive = false;
        for signature in self.all.iter().filter(|signature| signature.action == Action::Pass) {
            let (found, note) = signature.matches(packet, &payload);
            inconclusive |= note;
            if found {
                if inconclusive {
                    self.note_inconclusive();
                }
                return 0;
            }
        }
        let mut sids: Vec<i64> = Vec::new();
        let mut count: usize = 0;
        for (index, signature) in (0u32..).zip(&self.all).filter(|(_, signature)| signature.action != Action::Pass) {
            let Some(place) = out.get_mut(count) else { break };
            if is_distinct && sids.contains(&signature.sid) {
                continue;
            }
            let (found, note) = signature.matches(packet, &payload);
            inconclusive |= note;
            if !found {
                continue;
            }
            if is_distinct {
                sids.push(signature.sid);
            }
            *place = index;
            count = count.saturating_add(1);
        }
        if inconclusive {
            self.note_inconclusive();
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(lines: &[&str]) -> Signatures {
        let mut signatures = Signatures::default();
        for line in lines {
            signatures.add(parse(Characters::new(line.as_bytes(), &[])).unwrap().0);
        }
        signatures
    }

    fn packet(payload: &[u8]) -> Packet<'_> {
        Packet { transport: Transport::Tcp, source: Address::from_bytes(&[10, 0, 0, 2]), destination: Address::from_bytes(&[203, 0, 113, 9]), source_port: 5000,
                 destination_port: 80, icmp_type: None, icmp_code: None, direction: Direction::Unknown, state: State::Unknown, payload }
    }

    fn matches(options: &str, payload: &[u8]) -> bool {
        let signatures = load(&[&format!("alert tcp any any -> any any ({options})")]);
        let packet = packet(payload);
        let found = signatures.matches(0, &packet, false);
        assert_eq!(found, signatures.matches(0, &packet, true), "{options}");
        found
    }

    #[test]
    fn contents_move_until_the_next_ones_fit() {
        assert!(matches("content:\"A\"; content:\"B\"; distance:0; within:1;", b"A.AB"));
        assert!(!matches("content:\"A\"; content:\"B\"; distance:0; within:1;", b"A.A.B"));
        assert!(matches("content:\"A\"; content:!\"Z\"; distance:0; within:1; content:\"B\"; distance:1;", b"AZAYB"));
        assert!(!matches("content:\"A\"; content:!\"Z\";", b"ZA"));
        assert!(matches("content:\"ab|43|\"; nocase; content:\"Q\"; offset:3; depth:1;", b"aBcQ"));
        assert!(matches("content:\"B\"; content:\"A\"; distance:-2; within:1;", b"AB"));
        assert!(!matches("content:\"A\"; content:\"C\"; distance:65535; within:65535;", b"ABC"));
    }

    #[test]
    fn the_state_flow_asks_for_holds_where_it_is_known() {
        let signatures = load(&["alert tcp any any -> any any (flow:established,to_server; sid:1;)", "alert tcp any any -> any any (flow:not_established; sid:2;)",
                                "alert tcp any any -> any any (flow:stateless; sid:3;)", "alert tcp any any -> any any (sid:4;)"]);
        let mut out = [0; 4];
        let mut scan = |state: State, direction: Direction| {
            let count = signatures.scan(&Packet { state, direction, ..packet(b"x") }, false, &mut out);
            out.get(..count).unwrap_or_default().to_vec()
        };
        assert_eq!(scan(State::Established, Direction::ToServer), [0, 2, 3]);
        assert_eq!(scan(State::Established, Direction::ToClient), [2, 3]);
        assert_eq!(scan(State::NotEstablished, Direction::ToServer), [1, 2, 3]);
        assert_eq!(scan(State::Unknown, Direction::Unknown), [0, 1, 2, 3]);
    }

    #[test]
    fn a_hostile_payload_ends_the_search() {
        let options = "content:\"a\"; content:\"a\"; distance:0; content:\"a\"; distance:0; content:\"a\"; distance:0; content:\"b\"; distance:0;";
        assert!(!matches(options, &[b'a'; 2048]));
        assert!(matches(options, b"aaaab"));
    }

    fn reference_has_contents(signature: &Signature, payload: &Payload) -> bool {
        let mut placed: Vec<(usize, usize, usize)> = Vec::new();
        let mut retries = MOST_RETRIES;
        let (mut index, mut previous) = (0usize, 0usize);
        loop {
            let Some(content) = signature.contents.get(index) else { return true };
            let (from, to) = content.range(previous, payload.bytes.len());
            let mut found = content.find(payload, from, to).map(|at| (index, at, to));
            if content.is_negated {
                if found.is_none() {
                    index += 1;
                    continue;
                }
                found = None;
            }
            while found.is_none() {
                let Some((earlier, at, to)) = placed.pop() else { return false };
                retries = retries.saturating_sub(1);
                if retries == 0 {
                    return false;
                }
                found = signature.contents.get(earlier).and_then(|content| content.find(payload, at + 1, to)).map(|at| (earlier, at, to));
            }
            if let Some((placed_index, at, to)) = found {
                placed.push((placed_index, at, to));
                previous = at + signature.contents.get(placed_index).map_or(0, |content| content.bytes.len());
                index = placed_index + 1;
            }
        }
    }

    #[test]
    fn the_faster_search_agrees_with_the_plain_one() {
        let mut state = 88172645463325252u64;
        let mut random = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 20) % n
        };
        let rounds: u64 = std::env::var("ENGF_QUICK_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(400_000);
        let mut checked = 0u64;
        for _ in 0..rounds {
            let mut line = String::from("alert tcp any any -> any any (msg:\"k\"; ");
            for i in 0..1 + random(5) {
                let bytes: String = (0..1 + random(2)).map(|_| if random(2) == 0 { 'a' } else { 'b' }).collect();
                let bytes = if random(5) == 0 { "c".to_string() } else { bytes };
                line += &format!("content:{}\"{bytes}\"; ", if random(5) == 0 { "!" } else { "" });
                match random(6) {
                    0 if i > 0 => line += &format!("distance:{}; ", random(7) as i64 - 3),
                    1 if i > 0 => line += &format!("within:{}; ", 2 + random(5)),
                    2 if i > 0 => line += &format!("distance:{}; within:{}; ", random(5) as i64 - 2, 2 + random(5)),
                    3 => line += &format!("offset:{}; ", random(5)),
                    4 => line += &format!("depth:{}; ", 2 + random(6)),
                    _ => {}
                }
            }
            line += "sid:1;)";
            let Ok((signature, _)) = parse(Characters::new(line.as_bytes(), &[])) else { continue };
            for _ in 0..4 {
                let bytes: Vec<u8> = (0..random(16)).map(|_| b"aabbc"[random(5) as usize]).collect();
                let payload = Payload::new(&bytes, signature.ignores_case(), false);
                let (fast, inconclusive) = signature.has_contents(&payload);
                assert!(!inconclusive, "short payload hit the budget: {line}");
                assert_eq!(fast, reference_has_contents(&signature, &payload), "{line} payload {:?}", String::from_utf8_lossy(&bytes));
                checked += 1;
            }
        }
        assert!(checked >= rounds.saturating_mul(3), "only {checked} cases");
    }

    #[test]
    fn an_exhausted_scan_is_counted_and_never_a_match() {
        let signatures = load(&["alert tcp any any -> any any (content:\"AA\"; content:\"BB\"; distance:0; within:400; content:\"CC\"; distance:0; within:2; sid:1;)"]);
        let mut payload = b"AA.".repeat(70);
        payload.extend(b"BB.".repeat(70));
        payload.extend(vec![b'.'; 500]);
        payload.extend(b"AABBCC");
        assert!(!signatures.matches(0, &packet(&payload), false));
        assert!(signatures.inconclusive() >= 1);
        let huge = signatures.inconclusive();
        let big = vec![b'A'; 32 * 1024 * 1024];
        assert_eq!(signatures.scan(&packet(&big), false, &mut [0; 8]), 0);
        assert!(signatures.inconclusive() > huge);
    }

    #[test]
    fn passing_comes_first_and_numbers_count_once() {
        let mut lines = vec!["alert tcp any any -> any 80 (content:\"x\"; sid:1;)", "alert ip any any -> any any (sid:1;)", "drop tcp any any -> !10.0.0.0/8 any (sid:2;)",
                             "alert icmp any any -> any any (sid:3;)"];
        let mut out = [0; 8];
        assert_eq!(load(&lines).scan(&packet(b"x"), true, &mut out), 2);
        assert_eq!(out[..2], [0, 2]);
        assert_eq!(load(&lines).scan(&packet(b"x"), false, &mut out), 3);
        assert_eq!(load(&lines).scan(&packet(b"x"), false, &mut out[..1]), 1);
        lines.push("pass tcp any any -> any any (content:\"x\"; sid:9;)");
        assert_eq!(load(&lines).scan(&packet(b"x"), false, &mut out), 0);
        assert_eq!(load(&lines).scan(&packet(b"y"), false, &mut out), 2);
    }
}
