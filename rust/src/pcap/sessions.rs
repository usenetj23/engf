
use super::block::Block;
use super::packet::{decode, Address, Packet, Transport};
use super::signals::starts_with_method;
use super::walk::{walk, Record};
use crate::tls::{is_handshake, is_record};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::ops::Range;

const MOST_PACKETS: i64 = 20_000;
const MOST_SESSIONS: usize = 5_000;
const MOST_LISTED: usize = 2_000;

type Side = (Address, u16);

#[derive(Clone, Copy)]
#[repr(u8)]
enum Topic {
    Dns = 0,
    Tls = 1,
    Hello = 2,
    Http = 3,
}

struct Note {
    session: usize,
    topic: Topic,
    from_client: bool,
    start: usize,
    payload: Range<usize>,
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
    icmp: Option<u8>,
    packets: usize,
    sent: u64,
    received: u64,
    span: Option<(f64, f64)>,
    is_quic: bool,
    is_tls: bool,
    has_syn: bool,
    has_answer: bool,
    has_reset: bool,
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
            icmp: packet.icmp.map(|(kind, _)| kind),
            packets: 0,
            sent: 0,
            received: 0,
            span: None,
            is_quic: false,
            is_tls: false,
            has_syn: false,
            has_answer: false,
            has_reset: false,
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

    fn topic(&mut self, payload: &[u8], from_client: bool) -> Option<Topic> {
        let first = *payload.first()?;
        match self.transport {
            Transport::Icmp | Transport::Icmpv6 => None,
            _ if matches!(self.server.1, 53 | 5353) => Some(Topic::Dns),
            Transport::Udp => {
                self.is_quic |= self.server.1 == 443 && first & 0x80 != 0;
                None
            }
            Transport::Tcp if is_record(payload) => {
                let was_tls = std::mem::replace(&mut self.is_tls, true);
                if from_client && is_handshake(payload) { Some(Topic::Hello) } else { (!was_tls).then_some(Topic::Tls) }
            }
            Transport::Tcp if payload.starts_with(b"HTTP/1") || starts_with_method(payload) => {
                self.is_tls = false;
                Some(Topic::Http)
            }
            Transport::Tcp => None,
        }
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
    let mut notes: Vec<Note> = Vec::new();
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
        if let Some(topic) = session.topic(record.body.get(packet.payload.clone()).unwrap_or(&[]), from_client) {
            notes.push(Note { session: place, topic, from_client, start: record.start, payload: packet.payload });
        }
    });

    let mut out = Block::default();
    out.flag(walked.truncated || is_dropped);
    let (start, width, totals) = timeline(&samples, steps);
    out.f64(start);
    out.f64(width);
    out.list(&totals, |b, total| b.u64(*total));
    out.list(&sessions, |b, session| {
        b.u8(session.transport as u8);
        for (address, port) in [session.client, session.server] {
            b.text(address.text());
            b.u16(port);
        }
        b.optional(session.icmp, Block::u8);
        b.count(session.packets);
        b.u64(session.sent);
        b.u64(session.received);
        b.optional(session.span, |b, (first, last)| {
            b.f64(first);
            b.f64(last);
        });
        for flag in [session.is_quic, session.has_syn, session.has_answer, session.has_reset] {
            b.flag(flag);
        }
        b.list(&session.listed, |b, packet| {
            b.count(packet.number);
            b.optional(packet.stamp, Block::f64);
            b.range(packet.start, &(0..packet.length));
            b.u32(packet.link);
            b.flag(packet.from_client);
        });
    });
    out.list(&notes, |b, note| {
        b.count(note.session);
        b.u8(note.topic as u8);
        b.flag(note.from_client);
        b.range(note.start, &note.payload);
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timeline_has_room_for_the_last_moment() {
        assert_eq!(timeline(&[], 120).2, []);
        assert_eq!(timeline(&[(5.0, 1), (5.9, 2), (7.0, 4)], 120), (5.0, 1.0, vec![3, 0, 4]));
        assert_eq!(timeline(&[(0.0, 1), (1000.0, 2)], 10), (0.0, 100.0, vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]));
        assert_eq!(timeline(&[(0.0, 1), (1.8e19, 2)], 3).2.len(), 4);
    }
}
