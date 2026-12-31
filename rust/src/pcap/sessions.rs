
use super::block::Block;
use super::http::Head;
use super::packet::{decode, Address, Packet, Transport};
use super::walk::{walk, Record};
use crate::dns;
use crate::tls::{is_handshake, is_record, version_tag, ClientHello};
use std::collections::hash_map::Entry;
use std::collections::HashMap;

const MOST_PACKETS: i64 = 20_000;
const MOST_SESSIONS: usize = 5_000;
const MOST_LISTED: usize = 2_000;
const MOST_SHOWN: usize = 3;

type Side = (Address, u16);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Dns,
    Tls,
    Http,
    Quic,
    Tcp,
    Udp,
    Icmp,
}

enum Summary {
    Text(String),
    Icmp(u8),
    Query(String),
    NoReply,
    Reset,
    NotFound(String),
    NoAddress(String),
}

struct Listed {
    number: usize,
    stamp: Option<f64>,
    start: usize,
    length: usize,
    link: u32,
    from_client: bool,
}

struct Session {
    transport: Transport,
    client: Side,
    server: Side,
    kind: Kind,
    host: Option<String>,
    summary: Option<Summary>,
    packets: usize,
    sent: u64,
    received: u64,
    span: Option<(f64, f64)>,
    has_syn: bool,
    has_answer: bool,
    has_reset: bool,
    has_failed: bool,
    has_addresses: bool,
    listed: Vec<Listed>,
}

impl Session {
    fn opened_by(packet: &Packet, transport: Transport) -> Self {
        let handshake = packet.flags.map(|flags| flags & 0x12);
        let is_reply = handshake == Some(0x12) || handshake != Some(0x02) && packet.source_port < 1024 && packet.target_port >= 1024;
        let (source, target) = ((packet.source, packet.source_port), (packet.target, packet.target_port));
        let (client, server) = if is_reply { (target, source) } else { (source, target) };
        Self {
            transport,
            client,
            server,
            kind: match transport {
                Transport::Icmp | Transport::Icmpv6 => Kind::Icmp,
                Transport::Udp => Kind::Udp,
                Transport::Tcp => Kind::Tcp,
            },
            host: None,
            summary: packet.icmp.map(|(kind, _)| Summary::Icmp(kind)),
            packets: 0,
            sent: 0,
            received: 0,
            span: None,
            has_syn: false,
            has_answer: false,
            has_reset: false,
            has_failed: false,
            has_addresses: false,
            listed: Vec::new(),
        }
    }

    fn count(&mut self, record: &Record, packet: &Packet, from_client: bool) {
        let length = record.body.len();
        self.packets = self.packets.saturating_add(1);
        let total = if from_client { &mut self.sent } else { &mut self.received };
        *total = total.saturating_add(length as u64);
        self.has_answer |= !from_client;
        if let Some(stamp) = record.stamp {
            self.span = Some(self.span.map_or((stamp, stamp), |(first, last)| (first.min(stamp), last.max(stamp))));
        }
        if self.listed.len() < MOST_LISTED {
            let (number, stamp, start, link) = (record.number, record.stamp, record.start, record.link);
            self.listed.push(Listed { number, stamp, start, length, link, from_client });
        }
        let flags = packet.flags.unwrap_or(0);
        self.has_syn |= flags & 0x12 == 0x02;
        self.has_reset |= flags & 0x04 != 0;
    }

    fn read(&mut self, payload: &[u8], from_client: bool, names: &mut HashMap<String, String>) {
        let Some(first) = payload.first() else { return };
        match self.transport {
            Transport::Icmp | Transport::Icmpv6 => {}
            _ if matches!(self.server.1, 53 | 5353) => self.read_dns(if self.transport == Transport::Tcp { payload.get(2..).unwrap_or(&[]) } else { payload }, names),
            Transport::Udp if self.server.1 == 443 && first & 0x80 != 0 => self.kind = Kind::Quic,
            Transport::Udp => {}
            Transport::Tcp if is_record(payload) => {
                self.kind = Kind::Tls;
                if from_client && is_handshake(payload) {
                    self.read_hello(payload);
                }
            }
            Transport::Tcp => self.read_http(payload, from_client),
        }
    }

    fn read_hello(&mut self, payload: &[u8]) {
        let Some(hello) = ClientHello::parse(payload) else { return };
        if let Some(name) = hello.raw_name() {
            self.host = Some(name.into_owned());
        }
        let protocol = hello.protocol().map(|name| format!(", ALPN {}", String::from_utf8_lossy(name))).unwrap_or_default();
        self.summary = Some(Summary::Text(format!("TLS {}{protocol}", version_tag(hello.version()))));
    }

    fn read_http(&mut self, payload: &[u8], from_client: bool) {
        let Some(head) = Head::read(payload) else { return };
        self.kind = Kind::Http;
        if from_client {
            self.host = head.host().map(str::to_owned).or(self.host.take());
            self.summary = Some(Summary::Text(head.line));
        } else {
            self.summary.get_or_insert(Summary::Text(head.line));
        }
    }

    fn read_dns(&mut self, message: &[u8], names: &mut HashMap<String, String>) {
        self.kind = Kind::Dns;
        if let Some(answer) = dns::answers(message) {
            let addresses: Vec<String> = answer.addresses.iter().map(dns::Address::text).collect();
            let shown = addresses.get(..MOST_SHOWN).unwrap_or(&addresses).join(", ");
            self.summary = Some(Summary::Text(format!("{} → {shown}", answer.name)));
            names.extend(addresses.into_iter().map(|address| (address, answer.name.clone())));
            self.host = Some(answer.name);
            (self.has_addresses, self.has_failed) = (true, false);
        } else if self.has_addresses {
        } else if let Some((name, kind, code)) = dns::reply(message) {
            self.has_failed |= code != 0;
            if code != 0 {
                self.summary = Some(Summary::NotFound(name.clone()));
            } else if matches!(kind, dns::A | dns::AAAA) {
                self.summary = Some(Summary::NoAddress(name.clone()));
            } else {
                self.summary.get_or_insert_with(|| Summary::Query(name.clone()));
            }
            self.host = Some(name);
        } else if let Some((_, name)) = dns::query(message) {
            self.summary.get_or_insert_with(|| Summary::Query(name.clone()));
            self.host = Some(name);
        }
    }

    fn finish(&mut self, names: &HashMap<String, String>) {
        if self.host.is_none() {
            self.host = names.get(&self.server.0.text()).cloned();
        }
        let is_unanswered = self.transport == Transport::Tcp && self.has_syn && !self.has_answer;
        if is_unanswered {
            self.summary = Some(Summary::NoReply);
        } else if self.summary.is_none() && self.has_reset {
            self.summary = Some(Summary::Reset);
        }
        self.has_failed |= self.has_reset || is_unanswered;
    }

    fn write(&self, b: &mut Block) {
        b.u8(self.transport as u8);
        for (address, port) in [self.client, self.server] {
            b.text(address.text());
            b.u16(port);
        }
        b.u8(self.kind as u8);
        b.optional(self.host.as_ref(), |b, host| b.text(host));
        b.flag(self.has_failed);
        match &self.summary {
            Some(Summary::Text(text)) => {
                b.u8(0);
                b.text(text);
            }
            None => {
                b.u8(0);
                b.text(format!("{} → {}", self.client.1, self.server.1));
            }
            Some(Summary::Icmp(kind)) => {
                b.u8(1);
                b.u8(*kind);
            }
            Some(Summary::NoReply) => b.u8(2),
            Some(Summary::Reset) => b.u8(3),
            Some(Summary::Query(name)) => {
                b.u8(4);
                b.text(name);
            }
            Some(Summary::NotFound(name)) => {
                b.u8(5);
                b.text(name);
            }
            Some(Summary::NoAddress(name)) => {
                b.u8(6);
                b.text(name);
            }
        }
        b.count(self.packets);
        b.u64(self.sent);
        b.u64(self.received);
        b.optional(self.span, |b, (first, last)| {
            b.f64(first);
            b.f64(last);
        });
        b.list(&self.listed, |b, packet| {
            b.count(packet.number);
            b.optional(packet.stamp, Block::f64);
            b.range(packet.start, &(0..packet.length));
            b.u32(packet.link);
            b.flag(packet.from_client);
        });
    }
}

fn timeline(samples: &[(f64, u64)], most: usize) -> (f64, f64, Vec<u64>) {
    let start = samples.iter().map(|(stamp, _)| *stamp).fold(f64::INFINITY, f64::min);
    let end = samples.iter().map(|(stamp, _)| *stamp).fold(f64::NEG_INFINITY, f64::max);
    if samples.is_empty() || most == 0 {
        return (0.0, 1.0, Vec::new());
    }
    #[allow(clippy::cast_precision_loss)]
    let width = ((end - start) / most as f64).ceil().max(1.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let place = |stamp: f64| ((stamp - start) / width) as usize;
    let mut totals = vec![0u64; place(end).min(most).saturating_add(1)];
    for (stamp, bytes) in samples {
        if let Some(total) = totals.get_mut(place(*stamp)) {
            *total = total.saturating_add(*bytes);
        }
    }
    (start, width, totals)
}

pub fn sessions(bytes: &[u8], steps: usize) -> Block {
    let mut sessions: Vec<Session> = Vec::new();
    let mut places: HashMap<(Transport, Side, Side), usize> = HashMap::new();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut samples: Vec<(f64, u64)> = Vec::new();
    let mut is_dropped = false;
    let walked = walk(bytes, MOST_PACKETS, |record| {
        let Some(packet) = decode(record.body, record.link) else { return };
        let Some(transport) = packet.transport else { return };
        let (source, target) = ((packet.source, packet.source_port), (packet.target, packet.target_port));
        let place = match places.entry((transport, source.min(target), source.max(target))) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(_) if sessions.len() >= MOST_SESSIONS => {
                is_dropped = true;
                return;
            }
            Entry::Vacant(free) => {
                sessions.push(Session::opened_by(&packet, transport));
                *free.insert(sessions.len().saturating_sub(1))
            }
        };
        let Some(session) = sessions.get_mut(place) else { return };
        let from_client = source == session.client;
        session.count(record, &packet, from_client);
        samples.extend(record.stamp.map(|stamp| (stamp, record.body.len() as u64)));
        session.read(record.body.get(packet.payload).unwrap_or(&[]), from_client, &mut names);
    });

    let mut out = Block::default();
    out.flag(walked.truncated || is_dropped);
    let (start, width, totals) = timeline(&samples, steps);
    out.f64(start);
    out.f64(width);
    out.list(&totals, |b, total| b.u64(*total));
    out.u32(u32::try_from(sessions.len()).unwrap_or(u32::MAX));
    for mut session in sessions {
        session.finish(&names);
        session.write(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u8, code: Option<u8>, has_address: bool) -> Vec<u8> {
        let mut message = vec![0, 1, if code.is_some() { 0x81 } else { 1 }, code.unwrap_or(0), 0, 1, 0, has_address.into(), 0, 0, 0, 0, 1, b'a', 2, b'p', b'l', 0, 0, kind, 0, 1];
        if has_address {
            message.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4]);
        }
        message
    }

    fn lookup(port: u16, messages: &[Vec<u8>]) -> (String, bool) {
        let side = |port: u16| [0, 0].map(|_| port.to_be_bytes()).concat();
        let ports = [40_000_u16.to_be_bytes(), port.to_be_bytes()].concat();
        let ip = [&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2][..], &ports, &side(8)].concat();
        let packet = decode(&ip, 101).unwrap();
        let (mut session, mut names) = (Session::opened_by(&packet, Transport::Udp), HashMap::new());
        messages.iter().for_each(|message| session.read(message, message[2] == 1, &mut names));
        session.finish(&names);
        let said = match session.summary {
            Some(Summary::Text(text)) => text,
            Some(Summary::Query(name)) => format!("? {name}"),
            Some(Summary::NotFound(name)) => format!("not {name}"),
            Some(Summary::NoAddress(name)) => format!("none {name}"),
            _ => String::new(),
        };
        (said, session.has_failed)
    }

    #[test]
    fn a_lookup_that_gave_addresses_stays_one() {
        let (found, empty, missing) = (message(1, Some(0), true), message(28, Some(0), false), message(1, Some(3), false));
        let success = ("a.pl → 1.2.3.4".to_owned(), false);
        for messages in [vec![found.clone(), empty.clone()], vec![empty.clone(), found.clone()], vec![found.clone(), missing.clone()], vec![missing.clone(), found]] {
            assert_eq!(lookup(53, &messages), success);
        }
        assert_eq!(lookup(53, &[message(28, None, false), empty]), ("none a.pl".into(), false));
        assert_eq!(lookup(53, &[missing]), ("not a.pl".into(), true));
        for (port, kind) in [(53, 65), (5353, 12)] {
            assert_eq!(lookup(port, &[message(kind, Some(0), false)]), ("? a.pl".into(), false));
        }
    }

    #[test]
    fn the_timeline_has_room_for_the_last_moment() {
        assert_eq!(timeline(&[], 120).2, []);
        assert_eq!(timeline(&[(5.0, 1), (5.9, 2), (7.0, 4)], 120), (5.0, 1.0, vec![3, 0, 4]));
        assert_eq!(timeline(&[(0.0, 1), (1000.0, 2)], 10), (0.0, 100.0, vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]));
        assert_eq!(timeline(&[(0.0, 1), (1.8e19, 2)], 3).2.len(), 4);
    }
}
