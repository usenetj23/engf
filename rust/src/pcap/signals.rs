
use super::block::Block;
use super::packet::{be16, decode, Address, Packet, Transport};
use super::walk::{walk, Record, EPOCH_1970};
use crate::tls::{is_handshake, is_record};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

const MOST_PACKETS: i64 = 20_000;
const HEAD: usize = 64;
const RANDOM_BITS: f64 = 4.7;
const NOT_FOR_ENTROPY: [u16; 2] = [53, 853];
const COOLDOWN: f64 = 600.0;
const CONTROL_COOLDOWN: f64 = 300.0;
const TUNNEL_BODY: usize = 24;
const TUNNEL_HITS: u32 = 3;
const TUNNEL_WINDOW: f64 = 300.0;
const HTTP_PORTS: [u16; 2] = [80, 8080];
const TLS_PORTS: [u16; 2] = [443, 853];
const COMMAND_PORTS: [u16; 5] = [21, 25, 110, 143, 587];
const METHODS: [&[u8]; 9] = [b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN"];
const STRONG_MARKERS: [&[u8]; 4] = [b"mining.", b"\"blob\"", b"\"job_id\"", b"\"seed_hash\""];
const GENERIC_MARKERS: [&[u8]; 11] = [
    b"\"mining.subscribe\"",
    b"\"mining.authorize\"",
    b"\"mining.notify\"",
    b"\"mining.set_difficulty\"",
    b"\"mining.submit\"",
    b"\"mining.ping\"",
    b"mining.subscribe",
    b"login",
    b"\"blob\"",
    b"\"job\"",
    b"\"target\"",
];

pub fn starts_with_method(payload: &[u8]) -> bool {
    METHODS.iter().any(|method| payload.starts_with(method))
}

pub fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for byte in bytes {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let total = bytes.len() as f64;
    let sum: f64 = counts.iter().filter(|count| **count > 0).map(|count| f64::from(*count) / total).map(|p| p * p.log2()).sum();
    if sum == 0.0 { 0.0 } else { -sum }
}

pub fn looks_like_dns(head: &[u8]) -> bool {
    if head.len() < 14 || !be16(head, 4).is_some_and(|questions| (1..=32).contains(&questions)) {
        return false;
    }
    let mut at = 12usize;
    for _ in 0..64 {
        let Some(length) = head.get(at).copied() else { return false };
        if length == 0 || length & 0xc0 == 0xc0 {
            return true;
        }
        at = at.saturating_add(1).saturating_add(length.into());
        if length > 63 || at > head.len() {
            return false;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mismatch {
    NotHttp = 1,
    NotTls = 2,
    NotDnsOverTls = 3,
    NotSsh = 4,
    NotDnsOverTcp = 5,
    NotCommands = 6,
    NotDnsOverUdp = 7,
    Http = 8,
    Ssh = 9,
    Tls = 10,
    Dns = 11,
}

pub fn mismatch(transport: Option<Transport>, port: u16, from: Option<u16>, head: &[u8]) -> Option<Mismatch> {
    if head.is_empty() || port == 0 {
        return None;
    }
    let text = head.get(..HEAD).unwrap_or(head);
    let is_reply = text.starts_with(b"HTTP/");
    let is_http = is_reply || starts_with_method(text);
    let (is_tls, is_ssh, is_dns) = (is_record(head), text.starts_with(b"SSH-"), looks_like_dns(head));
    let broken = match (transport, port) {
        (Some(Transport::Tcp), 80) if !is_http => Some(Mismatch::NotHttp),
        (Some(Transport::Tcp), 443) if !is_tls => Some(Mismatch::NotTls),
        (Some(Transport::Tcp), 853) if !is_tls => Some(Mismatch::NotDnsOverTls),
        (Some(Transport::Tcp), 22) if !is_ssh => Some(Mismatch::NotSsh),
        (Some(Transport::Tcp), 53) if !is_dns => Some(Mismatch::NotDnsOverTcp),
        (Some(Transport::Tcp), _) if COMMAND_PORTS.contains(&port) => {
            let is_printable = text.iter().all(|byte| (32..127).contains(byte) || [9, 10, 13].contains(byte));
            (!is_printable).then_some(Mismatch::NotCommands)
        }
        (Some(Transport::Udp), 53) if !is_dns => Some(Mismatch::NotDnsOverUdp),
        _ => None,
    };
    if broken.is_some() {
        return broken;
    }
    let is_elsewhere = |ports: &[u16]| !ports.contains(&port) && !from.is_some_and(|from| ports.contains(&from));
    if is_http && !is_reply && is_elsewhere(&HTTP_PORTS) {
        Some(Mismatch::Http)
    } else if is_ssh && is_elsewhere(&[22]) {
        Some(Mismatch::Ssh)
    } else if is_tls && is_elsewhere(&TLS_PORTS) {
        Some(Mismatch::Tls)
    } else if is_dns && head.get(2).is_some_and(|flags| flags & 0x80 == 0) && transport == Some(Transport::Udp) && is_elsewhere(&[53]) {
        Some(Mismatch::Dns)
    } else {
        None
    }
}

pub fn mining_marker(head: &[u8]) -> Option<u8> {
    let has = |marker: &&[u8]| head.windows(marker.len()).any(|window| window == *marker);
    let place = STRONG_MARKERS.iter().position(has).or_else(|| {
        let mut found = GENERIC_MARKERS.iter().enumerate().filter(|(_, marker)| has(marker));
        let first = found.next()?.0;
        found.next().map(|_| first.saturating_add(STRONG_MARKERS.len()))
    })?;
    u8::try_from(place).ok()
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Judgement {
    pub ja3: [u8; 32],
    pub profile: u32,
}

#[derive(Clone, Copy)]
enum Finding {
    Hello,
    Control,
    Entropy(f64),
    Mismatch(Mismatch),
    Tunnel,
    Mining(u8),
}

struct Signal {
    finding: Finding,
    stamp: Option<f64>,
    source: Address,
    target: Address,
    transport: Transport,
    port: u16,
    start: usize,
    payload: Range<usize>,
}

fn allow<K: std::hash::Hash + Eq>(table: &mut HashMap<K, f64>, key: K, cooldown: f64, stamp: Option<f64>) -> bool {
    let Some(now) = stamp else { return table.insert(key, EPOCH_1970).is_none() };
    if table.get(&key).is_some_and(|last| now - last <= cooldown) {
        return false;
    }
    table.insert(key, now);
    true
}

struct Scanner<J> {
    judge: J,
    most: usize,
    signals: Vec<Signal>,
    is_capped: bool,
    entropy_at: HashMap<Address, f64>,
    mismatch_at: HashMap<(Address, u16), f64>,
    control_at: HashMap<(Address, u32), f64>,
    mining_at: HashMap<Address, f64>,
    hellos: HashSet<(Address, [u8; 32])>,
    judged: HashSet<(Transport, Address, u16, Address, u16)>,
    tunnels: HashMap<(Address, Address), (u32, Option<f64>)>,
}

impl<J: FnMut(&[u8]) -> Option<Judgement>> Scanner<J> {
    fn add(&mut self, finding: Finding, record: &Record, packet: &Packet, transport: Transport) {
        if self.signals.len() >= self.most {
            self.is_capped = true;
            return;
        }
        self.signals.push(Signal {
            finding,
            stamp: record.stamp,
            source: packet.source,
            target: packet.target,
            transport,
            port: packet.target_port,
            start: record.start,
            payload: packet.payload.clone(),
        });
    }

    fn consume(&mut self, record: &Record, packet: &Packet, transport: Transport) {
        if self.signals.len() >= self.most {
            self.is_capped = true;
            return;
        }
        let payload = record.body.get(packet.payload.clone()).unwrap_or(&[]);
        if matches!(transport, Transport::Icmp | Transport::Icmpv6) {
            return self.echo(record, packet, transport, payload.len());
        }
        if payload.is_empty() {
            return;
        }
        let flow = (transport, packet.source, packet.source_port, packet.target, packet.target_port);
        let is_first = self.judged.insert(flow);
        let (target, port, stamp) = (packet.target, packet.target_port, record.stamp);
        if is_handshake(payload) {
            let Some(judgement) = (self.judge)(payload) else { return };
            let profile = judgement.profile;
            if profile != u32::MAX && allow(&mut self.control_at, (target, profile), CONTROL_COOLDOWN, stamp) {
                self.add(Finding::Control, record, packet, transport);
            }
            if self.hellos.insert((target, judgement.ja3)) {
                self.add(Finding::Hello, record, packet, transport);
            }
            return;
        }
        if is_record(payload) || !is_first {
            return;
        }
        let head = payload.get(..HEAD).unwrap_or(payload);
        let is_tcp = transport == Transport::Tcp;
        if is_tcp && !NOT_FOR_ENTROPY.contains(&port) && head.len() >= HEAD {
            let bits = entropy(head);
            if bits >= RANDOM_BITS && allow(&mut self.entropy_at, target, COOLDOWN, stamp) {
                self.add(Finding::Entropy(bits), record, packet, transport);
            }
        }
        if let Some(reason) = mismatch(Some(transport), port, Some(packet.source_port), head) {
            if allow(&mut self.mismatch_at, (target, port), COOLDOWN, stamp) {
                self.add(Finding::Mismatch(reason), record, packet, transport);
            }
        }
        if let Some(marker) = mining_marker(head).filter(|_| is_tcp) {
            if allow(&mut self.mining_at, target, COOLDOWN, stamp) {
                self.add(Finding::Mining(marker), record, packet, transport);
            }
        }
    }

    fn echo(&mut self, record: &Record, packet: &Packet, transport: Transport, length: usize) {
        let is_echo = packet.icmp.is_some_and(|(kind, _)| match transport {
            Transport::Icmpv6 => matches!(kind, 128 | 129),
            _ => matches!(kind, 0 | 8 | 13 | 14),
        });
        if !is_echo || length < TUNNEL_BODY {
            return;
        }
        let pair = (packet.source.min(packet.target), packet.source.max(packet.target));
        let (hits, since) = self.tunnels.entry(pair).or_default();
        if since.zip(record.stamp).is_some_and(|(since, now)| now - since > TUNNEL_WINDOW) {
            (*hits, *since) = (0, None);
        }
        *hits = hits.saturating_add(1);
        *since = since.or(record.stamp);
        if *hits == TUNNEL_HITS {
            self.add(Finding::Tunnel, record, packet, transport);
        }
    }
}

pub fn scan(bytes: &[u8], most: usize, judge: impl FnMut(&[u8]) -> Option<Judgement>) -> Block {
    let mut scanner = Scanner {
        judge,
        most,
        signals: Vec::new(),
        is_capped: false,
        entropy_at: HashMap::new(),
        mismatch_at: HashMap::new(),
        control_at: HashMap::new(),
        mining_at: HashMap::new(),
        hellos: HashSet::new(),
        judged: HashSet::new(),
        tunnels: HashMap::new(),
    };
    let walked = walk(bytes, MOST_PACKETS, |record| {
        if let Some(packet) = decode(record.body, record.link) {
            if let Some(transport) = packet.transport {
                scanner.consume(record, &packet, transport);
            }
        }
    });
    let mut out = Block::default();
    out.count(walked.count);
    out.flag(walked.truncated || scanner.is_capped);
    out.list(&scanner.signals, |b, signal| {
        b.optional(signal.stamp, Block::f64);
        b.text(signal.source.text());
        b.text(signal.target.text());
        b.u8(signal.transport as u8);
        b.u16(signal.port);
        b.range(signal.start, &signal.payload);
        match signal.finding {
            Finding::Hello => b.u8(0),
            Finding::Control => b.u8(1),
            Finding::Entropy(bits) => {
                b.u8(2);
                b.f64(bits);
            }
            Finding::Mismatch(reason) => {
                b.u8(3);
                b.u8(reason as u8);
            }
            Finding::Tunnel => b.u8(4),
            Finding::Mining(marker) => {
                b.u8(5);
                b.u8(marker);
            }
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldowns_follow_the_capture() {
        let mut table = HashMap::new();
        assert!(allow(&mut table, 1, 600.0, Some(0.0)));
        assert!(!allow(&mut table, 1, 600.0, Some(600.0)));
        assert!(!allow(&mut table, 1, 600.0, Some(-5.0)));
        assert!(allow(&mut table, 1, 600.0, Some(600.5)));
        assert!(allow(&mut table, 2, 600.0, None));
        assert!(!allow(&mut table, 2, 600.0, None));
    }

    #[test]
    fn entropy_of_the_extremes() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 64]), 0.0);
        assert_eq!(entropy(&(0..=255).collect::<Vec<u8>>()), 8.0);
    }

    #[test]
    fn markers_of_mining() {
        assert_eq!(mining_marker(b"{\"method\":\"mining.x\"}"), Some(0));
        assert_eq!(mining_marker(b"{\"login\":1}"), None);
        assert_eq!(mining_marker(b"{\"login\":1,\"job\":2}"), Some(11));
    }
}
