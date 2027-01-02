
use crate::address::{is_host_name, Ip};
use crate::blocked::is_name;
use std::net::Ipv6Addr;

const MAX_MESSAGE: usize = 64 * 1024;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const MAX_NAME_TEXT: usize = 253;
const MAX_LABEL: usize = 63;
const MAX_LABELS: usize = 127;
const MAX_JUMPS: usize = 16;
const MAX_QUESTIONS: usize = 64;

const MAX_ALIASES: usize = 8;
const MAX_ALIAS_RECORDS: usize = 32;

const RESPONSE: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const TRUNCATED: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;
const CODE: u16 = 0x000f;

pub const A: u16 = 1;
const CNAME: u16 = 5;
const SOA: u16 = 6;
pub const AAAA: u16 = 28;
const OPT: u16 = 41;
const INTERNET: u16 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    TooShort(usize),
    Oversized(usize),
    Truncated { at: usize, needs: usize },
    ReservedLabel(u8),
    LabelTooLong(usize),
    PointerLoop { at: usize, target: usize },
    NameTooLong(usize),
    TooManyLabels(usize),
    EmbeddedDot,
    NoQuestion,
    TooManyQuestions(usize),
    EmptyLabel,
    TrailingBytes(usize),
    RecordTooLarge(usize),
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Span {
    pub start: usize,
    pub length: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Entry {
    pub name: Span,
    pub wire: Span,
    pub data: Span,
    pub ttl: u32,
    pub kind: u16,
    pub class: u16,
}

#[derive(Default, Debug)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: usize,
    pub entries: Vec<Entry>,
    pub text: Vec<u8>,
}

fn field<const N: usize>(message: &[u8], at: usize) -> Option<[u8; N]> {
    message.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(message: &[u8], at: usize) -> Option<u16> {
    field(message, at).map(u16::from_be_bytes)
}

fn u32_at(message: &[u8], at: usize) -> Option<u32> {
    field(message, at).map(u32::from_be_bytes)
}

fn pointer(first: u8, second: u8) -> usize {
    u16::from_be_bytes([first & 0x3f, second]).into()
}

pub(crate) fn is_space(c: char) -> bool {
    matches!(c, '\t' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

pub(crate) fn lowered(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

pub(crate) fn normalize(name: &str) -> String {
    let mut name = lowered(name.trim_matches(is_space));
    name.truncate(name.trim_end_matches('.').len());
    name
}

pub(crate) fn is_valid_name(name: &str) -> bool {
    is_host_name(normalize(name).as_bytes())
}

fn check(name: &[u8]) -> Result<(), Fault> {
    if name.len() > MAX_NAME_TEXT {
        return Err(Fault::NameTooLong(name.len()));
    }
    if name.is_empty() {
        return Ok(());
    }
    let labels = name.split(|b| *b == b'.');
    let count = labels.clone().count();
    if count > MAX_LABELS {
        return Err(Fault::TooManyLabels(count));
    }
    for label in labels {
        match label.len() {
            0 => return Err(Fault::EmptyLabel),
            1..=MAX_LABEL => {}
            length => return Err(Fault::LabelTooLong(length)),
        }
    }
    Ok(())
}

fn strict_name(message: &[u8], start: usize) -> Result<(String, usize), Fault> {
    let mut raw = Vec::new();
    let (mut at, mut after) = (start, None);
    let (mut size, mut jumps, mut labels) = (0usize, 0usize, 0usize);
    loop {
        let length = *message.get(at).ok_or(Fault::Truncated { at, needs: 1 })?;
        let next = at.saturating_add(1);
        match length & 0xc0 {
            0xc0 => {
                let low = *message.get(next).ok_or(Fault::Truncated { at, needs: 2 })?;
                let target = pointer(length, low);
                jumps = jumps.saturating_add(1);
                if target < HEADER || target >= at || jumps > MAX_JUMPS {
                    return Err(Fault::PointerLoop { at, target });
                }
                after = after.or(Some(next.saturating_add(1)));
                size = size.saturating_add(2);
                at = target;
            }
            0 if length == 0 => return Ok((String::from_utf8_lossy(&raw).into_owned(), after.unwrap_or(next))),
            0 => {
                let taken = usize::from(length).saturating_add(1);
                let end = at.saturating_add(taken);
                let label = message.get(next..end).ok_or(Fault::Truncated { at, needs: taken })?;
                if label.contains(&b'.') {
                    return Err(Fault::EmbeddedDot);
                }
                if labels > 0 {
                    raw.push(b'.');
                }
                raw.extend_from_slice(label);
                labels = labels.saturating_add(1);
                if labels > MAX_LABELS {
                    return Err(Fault::TooManyLabels(labels));
                }
                size = size.saturating_add(taken);
                at = end;
            }
            _ => return Err(Fault::ReservedLabel(length)),
        }
        if size > MAX_NAME {
            return Err(Fault::NameTooLong(size));
        }
    }
}

impl Message {
    fn put(&mut self, name: &str) -> Span {
        let span = Span { start: self.text.len(), length: name.len() };
        self.text.extend_from_slice(name.as_bytes());
        span
    }

    fn name(&mut self, message: &[u8], at: usize, entry: &mut Entry, keeps_case: bool) -> Result<usize, Fault> {
        let (raw, after) = strict_name(message, at)?;
        let name = normalize(&raw);
        check(name.as_bytes())?;
        entry.name = self.put(&name);
        entry.wire = if keeps_case && raw != name && check(raw.as_bytes()).is_ok() { self.put(&raw) } else { entry.name };
        Ok(after)
    }
}

pub fn read(message: &[u8]) -> Result<Message, Fault> {
    let size = message.len();
    if size > MAX_MESSAGE {
        return Err(Fault::Oversized(size));
    }
    let Some([i0, i1, f0, f1, q0, q1, a0, a1, others @ ..]) = field::<HEADER>(message, 0) else { return Err(Fault::TooShort(size)) };
    let mut found = Message { id: u16::from_be_bytes([i0, i1]), flags: u16::from_be_bytes([f0, f1]), ..Message::default() };
    let questions = usize::from(u16::from_be_bytes([q0, q1]));
    if questions == 0 && found.flags & RESPONSE == 0 {
        return Err(Fault::NoQuestion);
    }
    if questions > MAX_QUESTIONS {
        return Err(Fault::TooManyQuestions(questions));
    }
    let mut at = HEADER;
    for _ in 0..questions {
        let mut entry = Entry::default();
        at = found.name(message, at, &mut entry, true)?;
        let [k0, k1, c0, c1] = field(message, at).ok_or(Fault::Truncated { at, needs: 4 })?;
        (entry.kind, entry.class) = (u16::from_be_bytes([k0, k1]), u16::from_be_bytes([c0, c1]));
        found.entries.push(entry);
        at = at.saturating_add(4);
    }
    found.questions = found.entries.len();
    for _ in 0..u16::from_be_bytes([a0, a1]) {
        let mut entry = Entry::default();
        at = found.name(message, at, &mut entry, false)?;
        let record = record(message, at).ok_or(Fault::Truncated { at, needs: 10 })?;
        (entry.kind, entry.class, entry.ttl, entry.data) = (record.kind, record.class, record.ttl, record.data);
        at = record.data.start.saturating_add(record.data.length);
        if at > size {
            return Err(Fault::Truncated { at: record.data.start, needs: record.data.length });
        }
        found.entries.push(entry);
    }
    if others == [0; 4] && at != size {
        return Err(Fault::TrailingBytes(size.saturating_sub(at)));
    }
    Ok(found)
}

struct Record {
    kind: u16,
    class: u16,
    ttl: u32,
    data: Span,
}

fn record(message: &[u8], at: usize) -> Option<Record> {
    let [k0, k1, c0, c1, t0, t1, t2, t3, l0, l1] = field(message, at)?;
    Some(Record {
        kind: u16::from_be_bytes([k0, k1]),
        class: u16::from_be_bytes([c0, c1]),
        ttl: u32::from_be_bytes([t0, t1, t2, t3]),
        data: Span { start: at.checked_add(10)?, length: u16::from_be_bytes([l0, l1]).into() },
    })
}

pub fn write(id: u16, flags: u16, questions: usize, entries: &[Entry], text: &[u8]) -> Result<Vec<u8>, Fault> {
    let part = |span: Span| {
        let end = span.start.checked_add(span.length);
        end.and_then(|end| text.get(span.start..end)).ok_or(Fault::Truncated { at: span.start, needs: span.length })
    };
    let count = |count: usize| u16::try_from(count).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(text.len().saturating_add(HEADER).saturating_add(entries.len().saturating_mul(HEADER)));
    for value in [id, flags, count(questions), count(entries.len().saturating_sub(questions)), 0, 0] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    for (index, entry) in entries.iter().enumerate() {
        let is_question = index < questions;
        let name = part(entry.name)?;
        check(name)?;
        let written = if is_question { part(entry.wire)? } else { name };
        check(written)?;
        for label in written.split(|b| *b == b'.').filter(|label| !label.is_empty()) {
            out.push(u8::try_from(label.len()).map_err(|_| Fault::LabelTooLong(label.len()))?);
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&entry.kind.to_be_bytes());
        out.extend_from_slice(&entry.class.to_be_bytes());
        if !is_question {
            let data = part(entry.data)?;
            let length = u16::try_from(data.len()).map_err(|_| Fault::RecordTooLarge(data.len()))?;
            out.extend_from_slice(&entry.ttl.to_be_bytes());
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

pub fn reply_flags(query: u16, code: u8) -> u16 {
    let recursion = if query & RECURSION_DESIRED == 0 { 0 } else { RECURSION_DESIRED | RECURSION_AVAILABLE };
    query & OPCODE | RESPONSE | recursion | u16::from(code) & CODE
}

fn loose_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut raw = Vec::new();
    let (mut at, mut after) = (start, None);
    let (mut jumps, mut labels) = (0usize, 0usize);
    loop {
        let length = *message.get(at)?;
        let next = at.checked_add(1)?;
        match length & 0xc0 {
            0xc0 => {
                let low = *message.get(next)?;
                if jumps >= MAX_JUMPS {
                    return None;
                }
                jumps = jumps.checked_add(1)?;
                after = after.or(Some(next.checked_add(1)?));
                at = pointer(length, low);
            }
            0 if length == 0 => return Some((String::from_utf8_lossy(&raw).into_owned(), after.unwrap_or(next))),
            0 => {
                let end = next.checked_add(length.into())?;
                if labels > 0 {
                    raw.push(b'.');
                }
                raw.extend_from_slice(message.get(next..end)?);
                labels = labels.checked_add(1)?;
                if labels > MAX_LABELS {
                    return None;
                }
                at = end;
            }
            _ => return None,
        }
    }
}

fn skip_name(message: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    loop {
        let length = *message.get(at)?;
        let next = at.checked_add(1)?;
        match length & 0xc0 {
            0xc0 => return message.get(next).and(next.checked_add(1)),
            0 if length == 0 => return Some(next),
            0 => at = next.checked_add(length.into())?,
            _ => return None,
        }
    }
}

pub fn query(message: &[u8]) -> Option<(u16, String)> {
    let [i0, i1, f0, f1, q0, q1, ..] = field::<HEADER>(message, 0)?;
    if u16::from_be_bytes([f0, f1]) & (RESPONSE | OPCODE) != 0 || [q0, q1] != [0, 1] {
        return None;
    }
    let name = normalize(&loose_name(message, HEADER)?.0);
    is_name(name.as_bytes()).then_some((u16::from_be_bytes([i0, i1]), name))
}

pub fn reply(message: &[u8]) -> Option<(String, u16, u16)> {
    let [_, _, f0, f1, q0, q1, ..] = field::<HEADER>(message, 0)?;
    let flags = u16::from_be_bytes([f0, f1]);
    if flags & (RESPONSE | OPCODE | TRUNCATED) != RESPONSE || [q0, q1] != [0, 1] {
        return None;
    }
    let (raw, after) = loose_name(message, HEADER)?;
    let kind = field(message, after).map_or(0, u16::from_be_bytes);
    let name = normalize(&raw);
    is_name(name.as_bytes()).then_some((name, kind, flags & CODE))
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address {
    pub bytes: [u8; 16],
    pub length: usize,
}

impl Address {
    fn v4([a, b, c, d]: [u8; 4]) -> Self {
        Self { bytes: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], length: 4 }
    }

    fn v6(bytes: [u8; 16]) -> Self {
        Ipv6Addr::from(bytes).to_ipv4_mapped().map_or(Self { bytes, length: 16 }, |v4| Self::v4(v4.octets()))
    }
}

impl Address {
    pub fn text(&self) -> String {
        let bytes = self.bytes.get(..self.length).unwrap_or(&self.bytes);
        Ip::from_bytes(bytes).map_or_else(String::new, |address| address.write())
    }
}

pub struct Answer {
    pub id: u16,
    pub name: String,
    pub addresses: Vec<Address>,
}

pub fn answers(message: &[u8]) -> Option<Answer> {
    let [i0, i1, f0, f1, q0, q1, a0, a1, ..] = field::<HEADER>(message, 0)?;
    if u16::from_be_bytes([f0, f1]) & (RESPONSE | OPCODE | TRUNCATED | CODE) != RESPONSE || [q0, q1] != [0, 1] {
        return None;
    }
    let (raw, after) = loose_name(message, HEADER)?;
    let mut at = after.checked_add(4)?;
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([a0, a1]) {
        let Some(record) = skip_name(message, at).and_then(|at| record(message, at)) else { break };
        at = record.data.start.checked_add(record.data.length)?;
        let Some(data) = message.get(record.data.start..at) else { break };
        if record.class == INTERNET {
            addresses.extend(match record.kind {
                A => data.try_into().ok().map(Address::v4),
                AAAA => data.try_into().ok().map(Address::v6),
                _ => None,
            });
        }
    }
    let name = normalize(&raw);
    (!addresses.is_empty() && is_name(name.as_bytes())).then_some(Answer { id: u16::from_be_bytes([i0, i1]), name, addresses })
}

pub fn aliases(message: &[u8]) -> Vec<String> {
    chain(message).unwrap_or_default()
}

fn chain(message: &[u8]) -> Option<Vec<String>> {
    let [_, _, f0, f1, q0, q1, a0, a1, ..] = field::<HEADER>(message, 0)?;
    if u16::from_be_bytes([f0, f1]) & (RESPONSE | OPCODE | TRUNCATED | CODE) != RESPONSE || [q0, q1] != [0, 1] {
        return None;
    }
    let (asked, after) = loose_name(message, HEADER)?;
    let asked = normalize(&asked);
    let mut at = after.checked_add(4)?;
    let mut steps: Vec<(String, String)> = Vec::new();
    for _ in 0..u16::from_be_bytes([a0, a1]) {
        let Some(record) = skip_name(message, at).and_then(|end| record(message, end)) else { break };
        let owner = at;
        at = record.data.start.checked_add(record.data.length)?;
        if at > message.len() || steps.len() >= MAX_ALIAS_RECORDS {
            break;
        }
        if record.class != INTERNET || record.kind != CNAME {
            continue;
        }
        let (Some((from, _)), Some((to, end))) = (loose_name(message, owner), loose_name(message, record.data.start)) else { break };
        if end != at {
            break;
        }
        steps.push((normalize(&from), normalize(&to)));
    }
    let mut found: Vec<String> = Vec::new();
    while found.len() < MAX_ALIASES {
        let current = found.last().unwrap_or(&asked);
        let Some((_, next)) = steps.iter().find(|(from, _)| from == current) else { break };
        if *next == asked || found.contains(next) || !is_name(next.as_bytes()) {
            break;
        }
        found.push(next.clone());
    }
    Some(found)
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Summary {
    pub code: u32,
    pub answers: u32,
    pub ttl: u32,
    pub negative_ttl: u32,
    pub has_ttl: bool,
    pub has_negative_ttl: bool,
}

pub fn summary(message: &[u8]) -> Option<(Summary, Vec<usize>)> {
    let [_, _, f0, f1, q0, q1, ..] = field::<HEADER>(message, 0)?;
    let flags = u16::from_be_bytes([f0, f1]);
    if flags & (RESPONSE | OPCODE | TRUNCATED) != RESPONSE || [q0, q1] != [0, 1] {
        return None;
    }
    let mut at = skip_name(message, HEADER)?.checked_add(4)?;
    let (mut ttl, mut negative): (Option<u32>, Option<u32>) = (None, None);
    let mut places = Vec::new();
    for section in [6, 8, 10] {
        for _ in 0..u16_at(message, section)? {
            let start = skip_name(message, at)?;
            let record = record(message, start)?;
            at = record.data.start.checked_add(record.data.length)?;
            if at > message.len() {
                return None;
            }
            if record.kind != OPT {
                places.push(start.checked_add(4)?);
                if section == 6 {
                    ttl = Some(ttl.map_or(record.ttl, |least| least.min(record.ttl)));
                }
            }
            if section == 8 && record.kind == SOA && record.data.length >= 4 {
                let own = record.ttl.min(u32_at(message, at.checked_sub(4)?)?);
                negative = Some(negative.map_or(own, |least| least.min(own)));
            }
        }
    }
    let found = Summary {
        code: (flags & CODE).into(),
        answers: u16_at(message, 6)?.into(),
        ttl: ttl.unwrap_or(0),
        negative_ttl: negative.unwrap_or(0),
        has_ttl: ttl.is_some(),
        has_negative_ttl: negative.is_some(),
    };
    (at <= message.len()).then_some((found, places))
}

pub fn is_answer(response: &[u8], query: &[u8]) -> bool {
    let question = |message: &[u8]| -> Option<Vec<u8>> {
        if u16_at(message, 4)? != 1 {
            return None;
        }
        let end = skip_name(message, HEADER)?.checked_add(4)?;
        message.get(HEADER..end).map(<[u8]>::to_ascii_lowercase)
    };
    question(response).is_some_and(|asked| question(query) == Some(asked))
}

pub fn age(message: &mut [u8], places: &[usize], elapsed: u32, remaining: u32) {
    for at in places {
        let Some(ttl) = u32_at(message, *at) else { continue };
        if let Some(field) = message.get_mut(*at..at.saturating_add(4)) {
            field.copy_from_slice(&ttl.saturating_sub(elapsed).min(remaining).to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(flags: u16, counts: [u16; 4], body: &[u8]) -> Vec<u8> {
        let head = [0x1234, flags, counts[0], counts[1], counts[2], counts[3]];
        head.iter().flat_map(|v| v.to_be_bytes()).chain(body.iter().copied()).collect()
    }

    const ASKED: &[u8] = b"\x03WwW\x07example\0\0\x01\0\x01";

    #[test]
    fn a_query_is_read_and_written_back() {
        let bytes = message(0x0100, [1, 0, 0, 0], ASKED);
        let read = read(&bytes).unwrap();
        let text = |span: Span| std::str::from_utf8(&read.text[span.start..span.start + span.length]).unwrap();
        assert_eq!((read.id, read.questions, read.entries.len()), (0x1234, 1, 1));
        assert_eq!((text(read.entries[0].name), text(read.entries[0].wire)), ("www.example", "WwW.example"));
        assert_eq!(write(read.id, read.flags, read.questions, &read.entries, &read.text), Ok(bytes.clone()));
        assert_eq!(query(&bytes), Some((0x1234, "www.example".into())));
        assert_eq!(reply_flags(0x0100, 3), 0x8183);
        assert_eq!(reply_flags(0x7abf, 5), 0xf805);
    }

    #[test]
    fn every_shortened_message_is_refused() {
        let mut body = ASKED.to_vec();
        body.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01");
        let bytes = message(0x8180, [1, 1, 0, 0], &body);
        assert!(read(&bytes).is_ok() && answers(&bytes).is_some() && summary(&bytes).is_some());
        for end in 0..bytes.len() {
            assert!(read(&bytes[..end]).is_err() && answers(&bytes[..end]).is_none() && summary(&bytes[..end]).is_none(), "{end}");
        }
        assert_eq!(read(&[&bytes[..], &[0]].concat()).unwrap_err(), Fault::TrailingBytes(1));
    }

    fn wire(name: &str) -> Vec<u8> {
        let labels = name.split('.').filter(|l| !l.is_empty());
        labels.flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes())).chain([0]).collect()
    }

    fn answer(asked: &str, aliases: &[(&str, &str)]) -> Vec<u8> {
        let mut body = [wire(asked), vec![0, 1, 0, 1]].concat();
        for (from, to) in aliases {
            let to = wire(to);
            body.extend([wire(from), vec![0, 5, 0, 1, 0, 0, 0, 60, 0, to.len() as u8], to].concat());
        }
        body.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01");
        message(0x8180, [1, aliases.len() as u16 + 1, 0, 0], &body)
    }

    #[test]
    fn aliases_follow_only_the_chain_from_the_asked_name() {
        let chain = answer("M.shop.example", &[("b.cdn.example", "Ads.Tracker.example"), ("m.shop.EXAMPLE", "b.cdn.example"),
                                               ("other.example", "bank.example")]);
        assert_eq!(aliases(&chain), ["b.cdn.example", "ads.tracker.example"]);
        assert!(aliases(&answer("m.shop.example", &[("other.example", "bank.example")])).is_empty());
        assert!(aliases(&answer("m.shop.example", &[])).is_empty());
        let mut failed = chain.clone();
        failed[3] = 0x83;
        assert!(aliases(&failed).is_empty());
        failed[2..4].copy_from_slice(&[0x01, 0x00]);
        assert!(aliases(&failed).is_empty());
    }

    #[test]
    fn loops_and_long_chains_of_aliases_end() {
        assert_eq!(aliases(&answer("a.example", &[("a.example", "b.example"), ("b.example", "a.example")])), ["b.example"]);
        assert_eq!(aliases(&answer("a.example", &[("a.example", "b.example"), ("b.example", "c.example"), ("c.example", "b.example")])),
                   ["b.example", "c.example"]);
        assert!(aliases(&answer("a.example", &[("a.example", "a.example")])).is_empty());
        let names: Vec<String> = (0..40).map(|i| format!("n{i}.example")).collect();
        let steps: Vec<(&str, &str)> = names.windows(2).map(|w| (w[0].as_str(), w[1].as_str())).collect();
        assert_eq!(aliases(&answer("n0.example", &steps)), &names[1..=MAX_ALIASES]);
        let mut buried: Vec<(&str, &str)> = vec![("x.example", "y.example"); MAX_ALIAS_RECORDS];
        buried.push(("a.example", "b.example"));
        assert!(aliases(&answer("a.example", &buried)).is_empty());
    }

    #[test]
    fn damaged_aliases_are_not_believed() {
        assert!(aliases(&answer("a.example", &[("a.example", "not a name.example")])).is_empty());
        let whole = answer("a.example", &[("a.example", "b.example")]);
        for end in 0..whole.len() {
            assert!(aliases(&whole[..end]).len() <= 1);
        }
        for data in [&b"\xc0\x27"[..], b"\x01b\0\0"] {
            let mut body = b"\x01a\0\0\x01\0\x01\xc0\x0c\0\x05\0\x01\0\0\0\x3c\0".to_vec();
            body.push(data.len() as u8);
            body.extend(data);
            assert!(aliases(&message(0x8180, [1, 1, 0, 0], &body)).is_empty());
        }
    }

    #[test]
    fn a_flood_of_questions_is_refused() {
        assert_eq!(read(&message(0x0100, [65, 0, 0, 0], ASKED)).unwrap_err(), Fault::TooManyQuestions(65));
        assert_eq!(read(&message(0x8180, [300, 0, 0, 0], ASKED)).unwrap_err(), Fault::TooManyQuestions(300));
        assert!(read(&message(0x0100, [1, 0, 0, 0], ASKED)).is_ok());
    }

    #[test]
    fn pointers_cannot_loop() {
        for (body, target) in [(b"\xc0\x0c\0\x01\0\x01", 12), (b"\xc0\x0e\0\x01\0\x01", 14), (b"\xc0\x00\0\x01\0\x01", 0)] {
            let bytes = message(0x0100, [1, 0, 0, 0], body);
            assert_eq!(read(&bytes).unwrap_err(), Fault::PointerLoop { at: 12, target });
        }
        assert_eq!(query(&message(0x0100, [1, 0, 0, 0], b"\xc0\x0c\0\x01\0\x01")), None);
        let mut body = b"\x01a\0\0\x01\0\x01".to_vec();
        for i in 0..20u8 {
            let target = if i == 0 { 12 } else { 19 + (i - 1) * 6 };
            body.extend([0xc0, target, 0, 1, 0, 1]);
        }
        assert!(read(&message(0x0100, [17, 0, 0, 0], &body[..7 + 16 * 6])).is_ok());
        assert_eq!(read(&message(0x0100, [21, 0, 0, 0], &body)).unwrap_err(), Fault::PointerLoop { at: 19, target: 12 });
    }

    #[test]
    fn names_are_normalized_like_in_swift() {
        for (name, normal) in [("A.B", "a.b"), (" a. ", "a"), ("a..", "a"), ("a.b....", "a.b"), ("...", ""), ("\u{212a}.x", "k.x"), ("\u{200b}ΑΣ", "ας".replace('ς', "σ").as_str()), ("", "")] {
            assert_eq!(normalize(name), normal);
        }
        assert_eq!(check(b"a..b"), Err(Fault::EmptyLabel));
        assert_eq!(check(&[b'a'; 64]), Err(Fault::LabelTooLong(64)));
        assert_eq!(check(&[b'a'; 254]), Err(Fault::NameTooLong(254)));
        assert_eq!(check(b""), Ok(()));
    }

    #[test]
    fn what_cannot_be_written_is_refused() {
        let entry = Entry { data: Span { start: 0, length: 70_000 }, ..Entry::default() };
        assert_eq!(write(1, 0, 0, &[entry], &vec![0; 70_000]), Err(Fault::RecordTooLarge(70_000)));
        assert_eq!(write(1, 0, 0, &[entry], &[]), Err(Fault::Truncated { at: 0, needs: 70_000 }));
        let beyond = Entry { name: Span { start: usize::MAX, length: 2 }, ..Entry::default() };
        assert!(write(1, 0, 1, &[beyond], b"a").is_err());
    }

    #[test]
    fn ages_only_what_is_there() {
        let mut bytes = [0, 0, 1, 0, 9];
        age(&mut bytes, &[0, 2, usize::MAX], 56, 100);
        assert_eq!(bytes, [0, 0, 0, 100, 9]);
    }
}
