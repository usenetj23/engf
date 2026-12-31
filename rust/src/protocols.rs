
use crate::tls::{self, server_hello, ClientHello, MOST_IN_RECORD};

pub const TEXT: usize = 64;
pub const NAME: usize = 254;
pub const MOST: usize = 2048;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Tls = 0,
    Http = 1,
    Http2 = 2,
    Ssh = 3,
    Smtp = 4,
    Imap = 5,
    Pop3 = 6,
    Ftp = 7,
    DnsOverTcp = 8,
    Quic = 9,
    Rdp = 10,
    Smb = 11,
    Mqtt = 12,
    Modbus = 13,
    S7comm = 14,
    OpcUa = 15,
    BitTorrent = 16,
    Unknown = 17,
}

impl Kind {
    pub const ALL: [Self; 18] = [
        Self::Tls, Self::Http, Self::Http2, Self::Ssh, Self::Smtp, Self::Imap, Self::Pop3, Self::Ftp, Self::DnsOverTcp, Self::Quic, Self::Rdp, Self::Smb,
        Self::Mqtt, Self::Modbus, Self::S7comm, Self::OpcUa, Self::BitTorrent, Self::Unknown,
    ];
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Detail {
    None = 0,
    Text = 1,
    Ssl3 = 2,
    Smb1 = 3,
    Smb2 = 4,
    Mqtt31 = 5,
    Mqtt311 = 6,
    Mqtt5 = 7,
    QuicNegotiation = 8,
    QuicV1 = 9,
    QuicV1Initial = 10,
    QuicV2 = 11,
    QuicV2Initial = 12,
    QuicDraft = 13,
    S7commPlus = 14,
    Tls13 = 15,
    Tls12 = 16,
    Tls11 = 17,
    Tls10 = 18,
    TlsUnknown = 19,
}

impl Detail {
    fn of_tls(version: u16) -> Self {
        match version {
            tls::TLS13 => Self::Tls13,
            tls::TLS12 => Self::Tls12,
            tls::TLS11 => Self::Tls11,
            tls::TLS10 => Self::Tls10,
            tls::SSL3 => Self::Ssl3,
            _ => Self::TlsUnknown,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Identified = 0,
    NeedsBytes = 1,
    TlsRecord = 2,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    pub length: usize,
    pub outcome: Outcome,
    pub kind: Kind,
    pub detail: Detail,
    pub text_length: u8,
    pub name_length: u8,
    pub text: [u8; TEXT],
    pub name: [u8; NAME],
}

fn fill(out: &mut [u8], from: impl IntoIterator<Item = u8>) -> u8 {
    let mut length: u8 = 0;
    for (to, byte) in out.iter_mut().zip(from) {
        *to = byte;
        length = length.saturating_add(1);
    }
    length
}

impl Found {
    fn new(kind: Kind, detail: Detail) -> Self {
        Self { length: 0, outcome: Outcome::Identified, kind, detail, text_length: 0, name_length: 0, text: [0; TEXT], name: [0; NAME] }
    }

    pub fn unknown() -> Self {
        Self::new(Kind::Unknown, Detail::None)
    }

    fn needs(length: usize) -> Self {
        Self { length, outcome: Outcome::NeedsBytes, ..Self::new(Kind::Tls, Detail::None) }
    }

    fn line(kind: Kind, bytes: &[u8], most: usize) -> Self {
        let mut found = Self::new(kind, Detail::Text);
        found.take_text(bytes.iter().take_while(|b| !matches!(b, b'\r' | b'\n')).take(most));
        found
    }

    fn take_text<'a>(&mut self, bytes: impl Iterator<Item = &'a u8>) {
        let mut text = [0; TEXT];
        let length = fill(&mut text, bytes.copied().filter(|b| matches!(b, 0x20..=0x7E)));
        let trimmed = text.get(..length.into()).unwrap_or_default().trim_ascii();
        self.text_length = fill(&mut self.text, trimmed.iter().copied());
    }

    fn read_hello(&mut self, record: &[u8], from_client: bool) {
        if !from_client {
            if let Some((version, _)) = server_hello(record) {
                self.detail = Detail::of_tls(version);
            }
            return;
        }
        let Some(hello) = ClientHello::parse(record) else { return };
        self.detail = Detail::of_tls(hello.version());
        self.take_text(hello.protocol().unwrap_or_default().iter());
        if let Some(name) = hello.server_name() {
            self.name_length = fill(&mut self.name, name.bytes());
        }
    }

    pub fn text(&self) -> &[u8] {
        self.text.get(..usize::from(self.text_length)).unwrap_or_default()
    }
}

fn pair(high: u8, low: u8) -> usize {
    usize::from(u16::from_be_bytes([high, low]))
}

pub fn identify(bytes: &[u8], from_client: bool, is_datagram: bool, limit: usize) -> Found {
    let bytes = bytes.get(..limit).unwrap_or(bytes);
    let found = if is_datagram {
        quic(bytes)
    } else if let Some(mut tls) = tls_record(bytes, limit) {
        if tls.outcome == Outcome::TlsRecord {
            tls.read_hello(bytes.get(..tls.length).unwrap_or(bytes), from_client);
        }
        Some(tls)
    } else if from_client {
        client_first(bytes)
    } else {
        server_first(bytes)
    };
    found.unwrap_or_else(Found::unknown)
}

fn tls_record(bytes: &[u8], limit: usize) -> Option<Found> {
    let (minor, high, low) = match bytes {
        [0x16] | [0x16, 0x03] | [0x16, 0x03, 0..=4] | [0x16, 0x03, 0..=4, _] => return Some(Found::needs(5)),
        [0x16, 0x03, minor @ 0..=4, high, low, ..] => (*minor, *high, *low),
        _ => return None,
    };
    let length = pair(high, low);
    if length == 0 || length > MOST_IN_RECORD {
        return None;
    }
    let total = length.saturating_add(5);
    let found = Found::new(Kind::Tls, if minor == 0 { Detail::Ssl3 } else { Detail::None });
    Some(if bytes.len() >= total {
        Found { length: total, outcome: Outcome::TlsRecord, ..found }
    } else if total > limit {
        found
    } else {
        Found::needs(total)
    })
}

const METHODS: [&[u8]; 9] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
const HTTP2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const BIT_TORRENT: &[u8] = b"\x13BitTorrent protocol";

fn starts_caseless(bytes: &[u8], with: &[u8]) -> bool {
    bytes.get(..with.len()).is_some_and(|start| start.eq_ignore_ascii_case(with))
}

fn client_first(bytes: &[u8]) -> Option<Found> {
    if let Some(ssh) = ssh(bytes) {
        return Some(ssh);
    }
    if bytes.starts_with(HTTP2) || (bytes.len() >= 4 && HTTP2.starts_with(bytes)) {
        return Some(Found::new(Kind::Http2, Detail::None));
    }
    if let Some(method) = METHODS.iter().find(|method| bytes.starts_with(method)) {
        return Some(Found::line(Kind::Http, method, TEXT));
    }
    if bytes.starts_with(BIT_TORRENT) {
        return Some(Found::new(Kind::BitTorrent, Detail::None));
    }
    let found = iso_on_tcp(bytes, 0xE0).or_else(|| opc_ua(bytes)).or_else(|| smb(bytes)).or_else(|| mqtt(bytes)).or_else(|| modbus(bytes)).or_else(|| dns(bytes, true));
    if found.is_some() {
        return found;
    }
    if starts_caseless(bytes, b"EHLO ") || starts_caseless(bytes, b"HELO ") {
        return Some(Found::new(Kind::Smtp, Detail::None));
    }
    starts_caseless(bytes, b"USER ").then(|| Found::new(Kind::Ftp, Detail::None))
}

fn server_first(bytes: &[u8]) -> Option<Found> {
    if let Some(ssh) = ssh(bytes) {
        return Some(ssh);
    }
    if bytes.starts_with(b"HTTP/1.") {
        return Some(Found::line(Kind::Http, bytes, 12));
    }
    if bytes.starts_with(BIT_TORRENT) {
        return Some(Found::new(Kind::BitTorrent, Detail::None));
    }
    if bytes.starts_with(b"+OK") {
        return Some(Found::new(Kind::Pop3, Detail::None));
    }
    if bytes.starts_with(b"* OK") || bytes.starts_with(b"* PREAUTH") {
        return Some(Found::new(Kind::Imap, Detail::None));
    }
    if let [b'2', b'2', b'0', b' ' | b'-', ..] = bytes {
        let banner = Found::line(Kind::Unknown, bytes, 512);
        let says = |word: &[u8]| banner.text().windows(word.len()).any(|part| part.eq_ignore_ascii_case(word));
        for (word, kind) in [(&b"SMTP"[..], Kind::Smtp), (b"FTP", Kind::Ftp), (b"MAIL", Kind::Smtp)] {
            if says(word) {
                return Some(Found::new(kind, Detail::None));
            }
        }
    }
    iso_on_tcp(bytes, 0xD0).or_else(|| opc_ua(bytes)).or_else(|| smb(bytes)).or_else(|| dns(bytes, false))
}

fn ssh(bytes: &[u8]) -> Option<Found> {
    (bytes.starts_with(b"SSH-2.0-") || bytes.starts_with(b"SSH-1.99-")).then(|| Found::line(Kind::Ssh, bytes, TEXT))
}

fn called_address(bytes: &[u8]) -> Option<&[u8]> {
    let mut options = bytes.get(11..usize::from(*bytes.get(4)?).saturating_add(5))?;
    while let [code, length, rest @ ..] = options {
        let value = rest.get(..usize::from(*length))?;
        if *code == 0xC2 {
            return Some(value);
        }
        options = rest.get(value.len()..)?;
    }
    None
}

fn iso_on_tcp(bytes: &[u8], code: u8) -> Option<Found> {
    match bytes {
        [0x03, 0x00, _, _, 0x02, 0xF0, _, 0x32, 1..=3 | 7, ..] => return Some(Found::new(Kind::S7comm, Detail::None)),
        [0x03, 0x00, _, _, 0x02, 0xF0, _, 0x72, 1..=3 | 0xFE, ..] => return Some(Found::new(Kind::S7comm, Detail::S7commPlus)),
        _ => {}
    }
    let found = rdp(bytes, code)?;
    Some(match called_address(bytes) {
        None => found,
        Some(address) if address.starts_with(b"SIMATIC-ROOT") => Found::new(Kind::S7comm, Detail::S7commPlus),
        Some([1..=u8::MAX, _]) => Found::new(Kind::S7comm, Detail::None),
        Some(_) => Found::new(Kind::Unknown, Detail::None),
    })
}

fn opc_ua(bytes: &[u8]) -> Option<Found> {
    let [a, b, c, part, l0, l1, l2, l3, ..] = bytes else { return None };
    let is_message = match &[*a, *b, *c] {
        b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" => *part == b'F',
        b"MSG" | b"CLO" => matches!(part, b'F' | b'C' | b'A'),
        _ => false,
    };
    let length = u32::from_le_bytes([*l0, *l1, *l2, *l3]);
    (is_message && (12..=1 << 24).contains(&length)).then(|| Found::new(Kind::OpcUa, Detail::None))
}

fn rdp(bytes: &[u8], code: u8) -> Option<Found> {
    let [0x03, 0x00, high, low, header, found, ..] = bytes else { return None };
    let length = pair(*high, *low);
    (length >= 7 && usize::from(*header).saturating_add(5) <= length && *found == code).then(|| Found::new(Kind::Rdp, Detail::None))
}

fn smb(bytes: &[u8]) -> Option<Found> {
    match bytes {
        [0x00, _, _, _, 0xFF, b'S', b'M', b'B', ..] => Some(Found::new(Kind::Smb, Detail::Smb1)),
        [0x00, _, _, _, 0xFE, b'S', b'M', b'B', ..] => Some(Found::new(Kind::Smb, Detail::Smb2)),
        _ => None,
    }
}

fn mqtt(bytes: &[u8]) -> Option<Found> {
    let (0x10, rest) = bytes.split_first()? else { return None };
    let last = rest.iter().take(4).position(|byte| byte & 0x80 == 0)?;
    let name = rest.get(last.saturating_add(1)..)?;
    if name.starts_with(b"\x00\x04MQTT") {
        return Some(Found::new(Kind::Mqtt, match name.get(6) {
            Some(5) => Detail::Mqtt5,
            Some(4) => Detail::Mqtt311,
            _ => Detail::None,
        }));
    }
    name.starts_with(b"\x00\x06MQIsdp").then(|| Found::new(Kind::Mqtt, Detail::Mqtt31))
}

fn modbus(bytes: &[u8]) -> Option<Found> {
    let [_, _, 0, 0, high, low, _, function, ..] = bytes else { return None };
    let length = pair(*high, *low);
    let is_known = matches!(function, 1..=8 | 11 | 12 | 15..=17 | 20..=24 | 43);
    ((2..=254).contains(&length) && length.saturating_add(6) <= bytes.len() && is_known).then(|| Found::new(Kind::Modbus, Detail::None))
}

fn dns(bytes: &[u8], is_query: bool) -> Option<Found> {
    let [high, low, _, _, flags, _, questions_high, questions_low, counts @ .., ] = bytes.get(..17)? else { return None };
    let [answers_high, answers_low, authority_high, authority_low, _, _, label, ..] = counts else { return None };
    let is_response = flags & 0x80 != 0;
    let is_message = pair(*high, *low) >= 17 && is_response != is_query && flags & 0x78 == 0 && pair(*questions_high, *questions_low) == 1 && *label <= 63;
    let is_bare = [answers_high, answers_low, authority_high, authority_low].iter().all(|byte| **byte == 0);
    (is_message && (is_bare || !is_query)).then(|| Found::new(Kind::DnsOverTcp, Detail::None))
}

fn quic(bytes: &[u8]) -> Option<Found> {
    let [first, a, b, c, d, destination, ..] = bytes else { return None };
    let is_whole = *destination <= 20 && usize::from(*destination).saturating_add(6) < bytes.len();
    if first & 0x80 == 0 || !is_whole {
        return None;
    }
    let (has_fixed_bit, packet) = (first & 0x40 != 0, first >> 4 & 0x03);
    let detail = match u32::from_be_bytes([*a, *b, *c, *d]) {
        0 => return Some(Found::new(Kind::Quic, Detail::QuicNegotiation)),
        1 if packet == 0 => Detail::QuicV1Initial,
        1 => Detail::QuicV1,
        0x6B33_43CF if packet == 1 => Detail::QuicV2Initial,
        0x6B33_43CF => Detail::QuicV2,
        0xFF00_0000..=0xFF00_00FF => Detail::QuicDraft,
        _ => return None,
    };
    has_fixed_bit.then(|| Found::new(Kind::Quic, detail))
}

pub fn expected(port: u16, is_datagram: bool) -> &'static [Kind] {
    if is_datagram {
        return if port == 443 { &[Kind::Quic] } else { &[] };
    }
    match port {
        443 | 465 | 853 | 993 | 995 | 8883 => &[Kind::Tls],
        80 => &[Kind::Http, Kind::Http2],
        22 => &[Kind::Ssh],
        21 => &[Kind::Ftp],
        25 | 587 => &[Kind::Smtp],
        110 => &[Kind::Pop3],
        143 => &[Kind::Imap],
        53 => &[Kind::DnsOverTcp],
        445 => &[Kind::Smb],
        1883 => &[Kind::Mqtt],
        502 => &[Kind::Modbus],
        3389 => &[Kind::Rdp, Kind::Tls],
        _ => &[],
    }
}

pub fn is_mismatch(found: Kind, port: u16, is_datagram: bool) -> bool {
    let expected = expected(port, is_datagram);
    !expected.is_empty() && !expected.contains(&found) && (found != Kind::Unknown || (!is_datagram && port == 443))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_port_of_the_table() {
        for port in [443, 465, 853, 993, 995, 8883] {
            assert_eq!(expected(port, false), [Kind::Tls], "{port}");
        }
        let others: [(u16, &[Kind]); 12] = [
            (80, &[Kind::Http, Kind::Http2]), (22, &[Kind::Ssh]), (21, &[Kind::Ftp]), (25, &[Kind::Smtp]), (587, &[Kind::Smtp]), (110, &[Kind::Pop3]),
            (143, &[Kind::Imap]), (53, &[Kind::DnsOverTcp]), (445, &[Kind::Smb]), (1883, &[Kind::Mqtt]), (502, &[Kind::Modbus]), (3389, &[Kind::Rdp, Kind::Tls]),
        ];
        assert!(others.iter().all(|(port, kinds)| expected(*port, false) == *kinds));
        assert_eq!((0..=u16::MAX).filter(|port| !expected(*port, false).is_empty()).count(), 18);
        assert_eq!((0..=u16::MAX).filter(|port| !expected(*port, true).is_empty()).collect::<Vec<_>>(), [443]);
    }

    #[test]
    fn kinds_are_at_their_numbers() {
        assert!(Kind::ALL.iter().enumerate().all(|(number, kind)| *kind as usize == number));
    }

    #[test]
    fn only_what_is_recognised_can_be_out_of_place_except_on_443() {
        assert!(is_mismatch(Kind::Ssh, 443, false) && is_mismatch(Kind::Unknown, 443, false) && is_mismatch(Kind::Tls, 80, false));
        for (kind, port, is_datagram) in [(Kind::Unknown, 80, false), (Kind::Unknown, 443, true), (Kind::Ssh, 2222, false), (Kind::Tls, 3389, false),
                                          (Kind::Http2, 80, false), (Kind::DnsOverTcp, 53, true)] {
            assert!(!is_mismatch(kind, port, is_datagram), "{kind:?} {port}");
        }
    }

    fn client(bytes: &[u8]) -> (Kind, Detail) {
        let found = identify(bytes, true, false, 2048);
        (found.kind, found.detail)
    }

    #[test]
    fn a_tls_record_is_asked_for_until_it_is_whole() {
        for start in [&[0x16][..], &[0x16, 3], &[0x16, 3, 1], &[0x16, 3, 1, 0]] {
            assert_eq!(identify(start, true, false, 2048), Found::needs(5));
        }
        let mut record = vec![0x16, 3, 0, 0, 3, 1];
        assert_eq!(identify(&record, true, false, 2048), Found::needs(8));
        assert_eq!(identify(&record, true, false, 7).detail, Detail::Ssl3);
        record.extend([2, 3, 4]);
        let found = identify(&record, true, false, 2048);
        assert_eq!((found.outcome, found.length), (Outcome::TlsRecord, 8));
        assert_eq!(client(&[0x16, 3, 1, 0, 0]), (Kind::Unknown, Detail::None));
        assert_eq!(client(&[0x16, 2]), (Kind::Unknown, Detail::None));
    }

    #[test]
    fn texts_are_printable_and_short() {
        let found = identify(b"SSH-2.0-\x1b[31m\xff x  \r\nmore", false, false, 2048);
        assert_eq!((found.kind, found.text()), (Kind::Ssh, &b"SSH-2.0-[31m x"[..]));
        let long = [&b"SSH-2.0-"[..], &[b'a'; 500]].concat();
        assert_eq!(identify(&long, false, false, 2048).text().len(), TEXT);
    }

    const S7_REQUEST: &[u8] = b"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02";
    const S7_PLUS_REQUEST: &[u8] = b"\x03\x00\x00\x24\x1f\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x06\x00\xc2\x10SIMATIC-ROOT-HMI";
    const RDP_REQUEST: &[u8] = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00";
    const RDP_COOKIE: &[u8] = b"\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00Cookie: mstshash=anna\r\n\x01\x00\x08\x00\x03\x00\x00\x00";

    const RECORDED: &[(Kind, bool, &str)] = &[
        (Kind::Modbus, true, "000100000006010300010004"),
        (Kind::OpcUa, true, "48454c463f00000000000000ffffff7fffffff7f00000000000000001f0000006f70632e7463703a2f2f3132372e302e302e313a32353033312f746573742f"),
        (Kind::OpcUa, false, "41434b461c00000000000000ffff0000ffff00000000400641060000"),
        (Kind::S7comm, true, "0300001611e00000000100c1020100c2020101c0010a"),
        (Kind::S7comm, true, "0300001902f08032010000000100080000f0000001000101e0"),
        (Kind::S7comm, true, "0300001f02f080320100000002000e00000401120a10020008000184000000"),
        (Kind::S7comm, false, "0300001611d00001000100c0010ac1020100c2020101"),
        (Kind::S7comm, false, "0300001b02f080320300000001000800000000f0000001000101e0"),
        (Kind::S7comm, false, "0300002102f0803203000000020002000c00000401ff0400400001020304050607"),
    ];

    #[test]
    fn messages_of_real_clients_and_servers_are_recognised() {
        for (kind, is_from_client, hex) in RECORDED {
            let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect();
            assert_eq!(identify(&bytes, *is_from_client, false, 2048).kind, *kind, "from the client: {is_from_client}, {hex}");
            for end in 0..bytes.len() {
                let found = identify(&bytes[..end], *is_from_client, false, 2048).kind;
                assert!(found == *kind || matches!(found, Kind::Unknown | Kind::Rdp), "{end} bytes of {hex}");
            }
        }
    }

    #[test]
    fn s7_is_told_from_remote_desktop_in_the_same_envelope() {
        assert_eq!(client(S7_REQUEST), (Kind::S7comm, Detail::None));
        assert_eq!(client(S7_PLUS_REQUEST), (Kind::S7comm, Detail::S7commPlus));
        assert_eq!((client(RDP_REQUEST).0, client(RDP_COOKIE).0), (Kind::Rdp, Kind::Rdp));
        let mut confirm = S7_REQUEST.to_vec();
        confirm[5] = 0xD0;
        assert_eq!(identify(&confirm, false, false, 2048).kind, Kind::S7comm);
        let mut mms = S7_REQUEST.to_vec();
        mms[20] = 0;
        assert_eq!(client(&mms).0, Kind::Unknown);
        assert_eq!(client(b"\x03\x00\x00\x19\x02\xf0\x80\x32\x01\x00\x00"), (Kind::S7comm, Detail::None));
        assert_eq!(client(b"\x03\x00\x00\x19\x02\xf0\x80\x72\x01\x00\x00"), (Kind::S7comm, Detail::S7commPlus));
        assert_eq!(client(b"\x03\x00\x00\x19\x02\xf0\x80\x33\x01\x00\x00").0, Kind::Unknown);
    }

    #[test]
    fn opc_ua_needs_a_type_and_a_length() {
        let hello = b"HELF\x40\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!((client(hello).0, client(&hello[..7]).0), (Kind::OpcUa, Kind::Unknown));
        assert_eq!(identify(b"ACKF\x1c\x00\x00\x00\x00", false, false, 2048).kind, Kind::OpcUa);
        assert_eq!((client(b"MSGC\x00\x20\x00\x00").0, client(b"HELLO wo").0, client(b"MSGF\x00\x00\x00\x00").0), (Kind::OpcUa, Kind::Unknown, Kind::Unknown));
    }

    #[test]
    fn a_header_cut_anywhere_is_never_read_past() {
        let seeds: [&[u8]; 8] = [b"\x10\x80\x80\x80\x80\x00\x04MQTT\x05", b"\x10\x0c\x00\x04MQTT\x04", b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01",
                                 b"\x00\x20\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www", b"\xc0\x00\x00\x00\x01\x08aaaaaaaab",
                                 S7_REQUEST, S7_PLUS_REQUEST, RDP_COOKIE];
        for seed in seeds {
            for end in 0..=seed.len() {
                for (from_client, is_datagram) in [(true, false), (false, false), (true, true)] {
                    identify(&seed[..end], from_client, is_datagram, 2048);
                }
            }
        }
        assert_eq!(client(seeds[0]).0, Kind::Unknown);
        assert_eq!(client(seeds[1]), (Kind::Mqtt, Detail::Mqtt311));
        assert_eq!(client(seeds[2]).0, Kind::Modbus);
        assert_eq!(client(seeds[3]).0, Kind::DnsOverTcp);
        assert_eq!(identify(seeds[4], true, true, 2048).detail, Detail::QuicV1Initial);
    }
}
