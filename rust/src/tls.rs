
use crate::address::Ip;
use crate::dns::{is_space, is_valid_name, lowered, normalize};
use crate::pcap::block::Block;
use std::borrow::Cow;
use std::fmt::{Display, Write};

pub const SSL3: u16 = 0x0300;
pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;

pub const MOST_IN_RECORD: usize = 16_384;
pub const HEADER: usize = 5;
const MESSAGE_HEADER: usize = 4;
const MOST_KEPT: usize = MOST_IN_RECORD * (HEADER + 1);
const MOST_EMPTY_RECORDS: usize = 32;

pub const OFFERS_LEGACY: u8 = 1;
pub const OFFERS_TLS13: u8 = 2;
pub const OFFERS_POST_QUANTUM: u8 = 4;
pub const OFFERS_ECH: u8 = 8;

const POST_QUANTUM: [u16; 12] = [0x0200, 0x0201, 0x0202, 0x11E9, 0x11EA, 0x11EB, 0x11EC, 0x11ED, 0x11EE, 0x11EF, 0x6399, 0x639A];

const EXPORT: [u16; 15] = [0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B];
const NULL: [u16; 23] = [0x0000, 0x0001, 0x0002, 0x002C, 0x002D, 0x002E, 0x003B, 0x00B0, 0x00B1, 0x00B4, 0x00B5, 0x00B8, 0x00B9, 0xC001, 0xC006, 0xC00B, 0xC010,
                         0xC015, 0xC039, 0xC03A, 0xC03B, 0xC0B4, 0xC0B5];
const RC4: [u16; 14] = [0x0004, 0x0005, 0x0018, 0x0020, 0x0024, 0x008A, 0x008E, 0x0092, 0xC002, 0xC007, 0xC00C, 0xC011, 0xC016, 0xC033];

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)?.first_chunk().copied().map(u16::from_be_bytes)
    }

    fn u24(&mut self) -> Option<usize> {
        let &[a, b, c] = self.take(3)?.first_chunk()?;
        Some(u32::from_be_bytes([0, a, b, c]) as usize)
    }

    fn short(&mut self) -> Option<&'a [u8]> {
        let length = self.u8()?;
        self.take(length.into())
    }

    fn long(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.take(length.into())
    }
}

pub fn is_record(payload: &[u8]) -> bool {
    matches!(payload, [0x14..=0x17, 3, ..])
}

pub fn is_handshake(payload: &[u8]) -> bool {
    matches!(payload, [0x16, 3, ..])
}

pub fn is_grease(value: u16) -> bool {
    let [high, low] = value.to_be_bytes();
    high == low && low & 0x0f == 0x0a
}

fn numbers(list: &[u8]) -> Vec<u16> {
    list.as_chunks().0.iter().map(|pair| u16::from_be_bytes(*pair)).filter(|value| !is_grease(*value)).collect()
}

fn long_list(data: &[u8]) -> &[u8] {
    Reader { rest: data }.long().unwrap_or(&[])
}

fn short_list(data: &[u8]) -> &[u8] {
    Reader { rest: data }.short().unwrap_or(&[])
}

#[derive(Default)]
pub struct ClientHello<'a> {
    legacy_version: u16,
    versions: Vec<u16>,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    curves: Vec<u16>,
    point_formats: &'a [u8],
    signatures: Vec<u16>,
    protocols: Vec<&'a [u8]>,
    key_shares: Vec<u16>,
    name: Option<&'a [u8]>,
    offers_ech: bool,
}

impl<'a> ClientHello<'a> {
    pub fn parse(payload: &'a [u8]) -> Option<Self> {
        let mut wire = Reader { rest: payload };
        if !is_handshake(payload) {
            return None;
        }
        wire.take(3)?;
        Self::message(wire.long()?)
    }

    pub(crate) fn message(handshake: &'a [u8]) -> Option<Self> {
        let mut message = Reader { rest: handshake };
        if message.u8()? != 1 {
            return None;
        }
        let length = message.u24()?;
        let mut body = Reader { rest: message.take(length)? };
        let legacy_version = body.u16()?;
        body.take(32)?;
        body.short()?;
        let ciphers = body.long().filter(|list| list.len() % 2 == 0)?;
        body.short()?;
        let mut extensions = Reader { rest: body.long()? };
        let mut hello = Self { legacy_version, ciphers: numbers(ciphers), ..Self::default() };
        while let Some((kind, data)) = extensions.u16().and_then(|kind| Some((kind, extensions.long()?))) {
            hello.read(kind, data);
        }
        Some(hello)
    }

    fn read(&mut self, kind: u16, data: &'a [u8]) {
        if !is_grease(kind) {
            self.extensions.push(kind);
        }
        match kind {
            0 => self.name = self.name.or_else(|| host_name(data)),
            10 => self.curves = numbers(long_list(data)),
            11 => self.point_formats = short_list(data),
            13 => self.signatures = numbers(long_list(data)),
            16 => self.protocols = protocols(data),
            43 => self.versions = numbers(short_list(data)),
            51 => self.key_shares = key_shares(data),
            0xfe0d => self.offers_ech = true,
            _ => {}
        }
    }

    pub fn version(&self) -> u16 {
        self.versions.iter().copied().max().unwrap_or(self.legacy_version)
    }

    pub fn protocol(&self) -> Option<&'a [u8]> {
        self.protocols.first().copied()
    }

    pub fn raw_name(&self) -> Option<Cow<'a, str>> {
        self.name.map(String::from_utf8_lossy)
    }

    pub fn protocols(&self) -> Vec<Cow<'a, str>> {
        self.protocols.iter().map(|name| String::from_utf8_lossy(name)).collect()
    }

    pub fn cipher_count(&self) -> usize {
        self.ciphers.len()
    }

    pub fn ja3(&self) -> String {
        ja3(self.legacy_version, &self.ciphers, &self.extensions, &self.curves, self.point_formats)
    }

    pub fn server_name(&self) -> Option<String> {
        let text = String::from_utf8_lossy(self.name?);
        let name = normalize(text.trim_end_matches('.'));
        (is_valid_name(&name) && Ip::read(&name).is_none()).then_some(name)
    }

    pub fn posture(&self) -> u8 {
        let legacy = [self.legacy_version];
        let offered = if self.versions.is_empty() { &legacy[..] } else { &self.versions };
        let is_quantum = self.curves.iter().chain(&self.key_shares).any(|group| POST_QUANTUM.contains(group));
        [(offered.iter().any(|version| (SSL3..=TLS11).contains(version)), OFFERS_LEGACY), (self.versions.contains(&TLS13), OFFERS_TLS13),
         (is_quantum, OFFERS_POST_QUANTUM), (self.offers_ech, OFFERS_ECH)]
            .iter().filter(|(is_so, _)| *is_so).fold(0, |bits, (_, bit)| bits | bit)
    }

    pub fn write(&self) -> Block {
        let mut out = Block::default();
        out.u16(self.legacy_version);
        for list in [&self.versions, &self.ciphers, &self.extensions, &self.curves, &self.signatures, &self.key_shares] {
            out.list(list, |b, value| b.u16(*value));
        }
        out.text(self.point_formats);
        out.list(&self.protocols, |b, name| b.text(name));
        out.optional(self.name, |b, name| b.text(name));
        out.flag(self.offers_ech);
        out.text(self.ja3());
        out
    }
}

fn host_name(data: &[u8]) -> Option<&[u8]> {
    let mut entries = Reader { rest: long_list(data) };
    loop {
        let (kind, name) = (entries.u8()?, entries.long()?);
        if kind == 0 && !name.is_empty() {
            return Some(name);
        }
    }
}

fn protocols(data: &[u8]) -> Vec<&[u8]> {
    let mut entries = Reader { rest: long_list(data) };
    std::iter::from_fn(|| entries.short().filter(|name| !name.is_empty())).collect()
}

fn key_shares(data: &[u8]) -> Vec<u16> {
    let mut entries = Reader { rest: long_list(data) };
    std::iter::from_fn(|| entries.u16().and_then(|group| entries.long().map(|_| group))).filter(|group| !is_grease(*group)).collect()
}

pub fn ja3(version: u16, ciphers: &[u16], extensions: &[u16], curves: &[u16], point_formats: &[u8]) -> String {
    fn field<T: Display>(text: &mut String, values: &[T]) {
        for (index, value) in values.iter().enumerate() {
            let _ = write!(text, "{}{value}", if index == 0 { "," } else { "-" });
        }
        if values.is_empty() {
            text.push(',');
        }
    }
    let mut text = version.to_string();
    field(&mut text, ciphers);
    field(&mut text, extensions);
    field(&mut text, curves);
    field(&mut text, point_formats);
    text
}

pub fn server_hello(payload: &[u8]) -> Option<(u16, u16)> {
    let mut wire = Reader { rest: payload };
    if !is_handshake(payload) {
        return None;
    }
    wire.take(3)?;
    let length = usize::from(wire.u16()?);
    let mut record = Reader { rest: wire.rest.get(..length).unwrap_or(wire.rest) };
    if record.u8()? != 2 {
        return None;
    }
    let length = record.u24()?;
    let mut body = Reader { rest: record.take(length)? };
    let mut version = body.u16()?;
    body.take(32)?;
    body.short().filter(|session| session.len() <= 32)?;
    let cipher = body.u16()?;
    body.u8()?;
    if body.rest.is_empty() {
        return Some((version, cipher));
    }
    let mut extensions = Reader { rest: body.long()? };
    while let Some((kind, length)) = extensions.u16().and_then(|kind| Some((kind, extensions.u16()?))) {
        let data = extensions.take(length.into())?;
        if kind == 43 {
            version = u16::from_be_bytes(data.try_into().ok()?);
        }
    }
    Some((version, cipher))
}

pub fn is_weak_version(version: u16) -> bool {
    version <= TLS11
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WeakSuite {
    None = 0,
    Export = 1,
    Null = 2,
    Rc4 = 3,
}

pub fn weak_suite(suite: u16) -> WeakSuite {
    match suite {
        _ if EXPORT.contains(&suite) => WeakSuite::Export,
        _ if NULL.contains(&suite) => WeakSuite::Null,
        _ if RC4.contains(&suite) => WeakSuite::Rc4,
        _ => WeakSuite::None,
    }
}

#[derive(PartialEq, Eq, Debug)]
pub enum ServerName {
    Name(String),
    Needs(usize),
    None,
}

pub fn server_name(bytes: &[u8]) -> ServerName {
    let mut message: Vec<u8> = Vec::new();
    let (mut rest, mut read, mut empty) = (bytes, 0_usize, 0_usize);
    if rest.is_empty() {
        return ServerName::None;
    }
    loop {
        if !matches!(rest, [] | [0x16] | [0x16, 3, ..]) {
            return ServerName::None;
        }
        let missing = match message.as_slice() {
            [] => 0,
            [_, a, b, c, ..] => (u32::from_be_bytes([0, *a, *b, *c]) as usize).saturating_add(MESSAGE_HEADER).saturating_sub(message.len()),
            short => MESSAGE_HEADER.saturating_sub(short.len()),
        };
        let Some(&[_, _, _, high, low]) = rest.first_chunk() else {
            return needs(read.saturating_add(HEADER).saturating_add(missing));
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length > MOST_IN_RECORD {
            return ServerName::None;
        }
        let total = length.saturating_add(HEADER);
        let Some((record, next)) = rest.split_at_checked(total) else {
            let later = missing.saturating_sub(length);
            return needs(read.saturating_add(total).saturating_add(if later > 0 { later.saturating_add(HEADER) } else { 0 }));
        };
        message.extend_from_slice(record.get(HEADER..).unwrap_or_default());
        (rest, read) = (next, read.saturating_add(total));
        if length == 0 {
            empty = empty.saturating_add(1);
            if empty > MOST_EMPTY_RECORDS {
                return ServerName::None;
            }
        }
        if message.first().is_some_and(|kind| *kind != 1) {
            return ServerName::None;
        }
        let Some(&[_, a, b, c]) = message.first_chunk() else { continue };
        let whole = (u32::from_be_bytes([0, a, b, c]) as usize).saturating_add(MESSAGE_HEADER);
        if whole > MOST_IN_RECORD {
            return ServerName::None;
        }
        if message.len() >= whole {
            return ClientHello::message(&message).and_then(|hello| hello.server_name()).map_or(ServerName::None, ServerName::Name);
        }
    }
}

fn needs(count: usize) -> ServerName {
    if count > MOST_KEPT { ServerName::None } else { ServerName::Needs(count) }
}

#[derive(Clone, Default)]
pub struct NameReader {
    bytes: Vec<u8>,
}

impl NameReader {
    pub fn read(&mut self, chunk: &[u8], at: i64) -> ServerName {
        let Some(at) = usize::try_from(at).ok().filter(|at| *at <= self.bytes.len()) else { return ServerName::None };
        self.bytes.truncate(at);
        let room = MOST_KEPT.saturating_sub(at);
        self.bytes.extend_from_slice(chunk.get(..room).unwrap_or(chunk));
        server_name(&self.bytes)
    }
}

pub fn version_tag(version: u16) -> &'static str {
    match version {
        TLS13 => "13",
        TLS12 => "12",
        TLS11 => "11",
        TLS10 => "10",
        SSL3 => "s3",
        _ => "00",
    }
}

pub fn alpn_code(protocol: Option<&str>) -> String {
    let mut characters = protocol.unwrap_or_default().chars();
    match (characters.next(), characters.next_back()) {
        (None, _) => "00".into(),
        (Some(only), None) => format!("{only}0"),
        (Some(first), Some(last)) => format!("{first}{last}"),
    }
}

pub fn names_address(name: &str) -> bool {
    Ip::read(name.trim_matches(is_space).trim_matches(['[', ']'])).is_some()
}

pub fn ja4_lite(version: u16, ciphers: usize, extensions: usize, name: Option<&str>, protocol: Option<&str>) -> String {
    let flag = if name.is_some_and(|name| !names_address(name)) { 'd' } else { 'i' };
    let label: String = name.and_then(|name| name.split('.').find(|label| !label.is_empty()))
        .map_or("000000000000".into(), |label| lowered(label).chars().take(12).collect());
    let start: String = protocol.map_or("000000".into(), |protocol| lowered(protocol).replace('.', "-").chars().take(6).collect());
    format!("t{}{flag}{:02}{:02}{}_{label}_{start}", version_tag(version), ciphers.min(99), extensions.min(99), alpn_code(protocol))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0xaa; 32]);
        body.extend([0, 0, 4, 0x0a, 0x0a, 0x13, 0x01, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut record = vec![0x16, 3, 1];
        record.extend((body.len() as u16 + 4).to_be_bytes());
        record.extend([1, 0]);
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    #[test]
    fn a_hello_is_whole_or_nothing() {
        let record = hello(&[0, 0, 0, 6, 0, 4, 0, 0, 1, b'a', 0, 11, 0, 2, 1, 0]);
        let parsed = ClientHello::parse(&record).unwrap();
        assert_eq!((parsed.name, parsed.ciphers.as_slice()), (Some(&b"a"[..]), &[0x1301][..]));
        assert_eq!(ja3(771, &parsed.ciphers, &parsed.extensions, &parsed.curves, parsed.point_formats), "771,4865,0-11,,0");
        for length in 0..record.len() {
            assert!(ClientHello::parse(&record[..length]).is_none());
        }
    }

    #[test]
    fn a_false_length_leaves_a_list_empty() {
        let record = hello(&[0, 10, 0, 4, 0, 200, 0, 29, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
        let parsed = ClientHello::parse(&record).unwrap();
        assert!(parsed.curves.is_empty());
        assert_eq!(parsed.protocols, [&b"h2"[..]]);
        assert_eq!(parsed.extensions, [10, 16]);
    }

    fn named(name: &[u8]) -> Vec<u8> {
        let length = name.len() as u16;
        let mut data = vec![0, 0];
        for value in [length + 5, length + 3] {
            data.extend(value.to_be_bytes());
        }
        data.push(0);
        data.extend(length.to_be_bytes());
        data.extend(name);
        hello(&data)
    }

    #[test]
    fn a_name_is_asked_for_until_the_record_is_whole() {
        let record = named(b"A.Example.");
        assert_eq!(server_name(&[]), ServerName::None);
        for length in 1..record.len() {
            assert_eq!(server_name(&record[..length]), ServerName::Needs(if length < 5 { 5 } else { record.len() }));
        }
        assert_eq!(server_name(&record), ServerName::Name("a.example".into()));
        assert_eq!(server_name(&named(b"a.example..")), ServerName::Name("a.example".into()));
        assert_eq!(server_name(&named(b"a.example....")), ServerName::Name("a.example".into()));
        assert_eq!(server_name(&[0x16, 3, 1, 0x40, 1]), ServerName::None);
        assert_eq!(server_name(&[0x16, 2]), ServerName::None);
        for refused in [&b"192.0.2.1"[..], b"a b.example", b"-a.example", b"a..b", b".", b"\xff.example"] {
            assert_eq!(server_name(&named(refused)), ServerName::None, "{refused:?}");
        }
    }

    #[test]
    fn a_name_is_read_in_the_longest_record_and_the_first_one_counts() {
        assert_eq!(server_name(&[0x16, 3, 1, 0x40, 0]), ServerName::Needs(HEADER + MOST_IN_RECORD));
        let entry = |name: &[u8]| {
            let length = name.len() as u8;
            [&[0, 0, 0, length + 5, 0, length + 3, 0, 0, length], name].concat()
        };
        let both = [entry(b"first.example"), entry(b"second.example")].concat();
        assert_eq!(server_name(&hello(&both)), ServerName::Name("first.example".into()));
        let padded = [&entry(b"a.example")[..], &[0, 21, 0x0b, 0xb8], &[0; 3_000]].concat();
        assert_eq!(server_name(&hello(&padded)), ServerName::Name("a.example".into()));
    }

    #[test]
    fn a_reader_joins_what_it_is_shown_and_gives_up_after_a_gap() {
        let record = named(b"a.example");
        let mut reader = NameReader::default();
        assert_eq!(reader.read(&record[..5], 0), ServerName::Needs(record.len()));
        assert_eq!(reader.read(&record[7..], 7), ServerName::None);
        assert_eq!(reader.read(&record[..5], -1), ServerName::None);
        assert_eq!(reader.read(&record[3..], 3), ServerName::Name("a.example".into()));
        reader.read(&vec![0x16; 200_000], 0);
        assert_eq!(reader.bytes.len(), MOST_KEPT);
    }

    fn cut(record: &[u8], size: usize) -> Vec<u8> {
        record[HEADER..].chunks(size).flat_map(|part| [&[0x16, 3, 3][..], &(part.len() as u16).to_be_bytes(), part].concat()).collect()
    }

    #[test]
    fn a_hello_in_several_records_names_its_server() {
        let record = named(b"blocked.example");
        for size in 1..record.len() {
            let wire = cut(&record, size);
            assert_eq!(server_name(&wire), ServerName::Name("blocked.example".into()), "{size}");
            let (mut reader, mut shown, mut steps) = (NameReader::default(), 1, 0);
            let mut found = reader.read(&wire[..1], 0);
            while let ServerName::Needs(count) = found {
                assert!(count > shown && count <= wire.len(), "{size}: {count} of {}", wire.len());
                found = reader.read(&wire[shown..count], shown as i64);
                (shown, steps) = (count, steps + 1);
            }
            assert_eq!(found, ServerName::Name("blocked.example".into()), "{size}");
            assert!(steps < 60, "{size}: {steps}");
        }
    }

    #[test]
    fn records_that_cannot_be_a_hello_end_the_reading() {
        let record = named(b"a.example");
        let empty = [0x16, 3, 1, 0, 0];
        assert_eq!(server_name(&[&empty[..], &record].concat()), ServerName::Name("a.example".into()));
        assert_eq!(server_name(&empty.repeat(MOST_EMPTY_RECORDS + 1)), ServerName::None);
        let halves = cut(&record, 30);
        assert_eq!(server_name(&[&halves[..35], &[0x17, 3, 3, 0, 1, 0]].concat()), ServerName::None);
        assert_eq!(server_name(&[0x16, 3, 1, 0, 1, 2]), ServerName::None);
        assert_eq!(server_name(&[0x16, 3, 1, 0, 4, 1, 1, 0, 0]), ServerName::None);
    }

    #[test]
    fn posture_reads_the_versions_and_both_places_of_a_group() {
        let posture = |extensions: &[u8]| ClientHello::parse(&hello(extensions)).unwrap().posture();
        assert_eq!(posture(&[]), 0);
        assert_eq!(posture(&[0, 43, 0, 5, 4, 3, 4, 3, 1]), OFFERS_LEGACY | OFFERS_TLS13);
        assert_eq!(posture(&[0, 10, 0, 4, 0, 2, 0x11, 0xec]), OFFERS_POST_QUANTUM);
        assert_eq!(posture(&[0, 51, 0, 6, 0, 4, 0x63, 0x99, 0, 0, 0xfe, 0x0d, 0, 0]), OFFERS_POST_QUANTUM | OFFERS_ECH);
    }

    #[test]
    fn weak_is_old_or_without_real_encryption() {
        assert!(is_weak_version(0x0002) && is_weak_version(TLS11) && !is_weak_version(TLS12) && !is_weak_version(0x0305));
        let count = |kind| (0..=u16::MAX).filter(|suite| weak_suite(*suite) == kind).count();
        assert_eq!((count(WeakSuite::Export), count(WeakSuite::Null), count(WeakSuite::Rc4)), (15, 23, 14));
        assert_eq!(weak_suite(0xC0B5), WeakSuite::Null);
        assert_eq!([0x0003, 0xC0B4, 0x0005, 0x1301].map(weak_suite), [WeakSuite::Export, WeakSuite::Null, WeakSuite::Rc4, WeakSuite::None]);
    }

    #[test]
    fn a_ja4_label_is_readable() {
        assert_eq!(ja4_lite(TLS12, 2, 4, Some("C2.adversary.org"), Some("http/1.1")), "t12d0204h1_c2_http/1");
        assert_eq!(ja4_lite(0x7f1c, 200, 0, Some("[::1]"), Some("q")), "t00i9900q0_[::1]_q");
        assert_eq!(ja4_lite(SSL3, 0, 0, None, None), "ts3i000000_000000000000_000000");
    }

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0xc02f));
    }
}
