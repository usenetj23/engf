
pub const TEXT: usize = 64;
const MOST_IN_RECORD: usize = 16_384;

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
    BitTorrent = 14,
    Unknown = 15,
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
    pub text: [u8; TEXT],
}

impl Found {
    fn new(kind: Kind, detail: Detail) -> Self {
        Self { length: 0, outcome: Outcome::Identified, kind, detail, text_length: 0, text: [0; TEXT] }
    }

    fn needs(length: usize) -> Self {
        Self { length, outcome: Outcome::NeedsBytes, ..Self::new(Kind::Tls, Detail::None) }
    }

    fn line(kind: Kind, bytes: &[u8], most: usize) -> Self {
        let mut found = Self::new(kind, Detail::Text);
        let printable = bytes.iter().take_while(|b| !matches!(b, b'\r' | b'\n')).take(most).filter(|b| matches!(b, 0x20..=0x7E)).take(TEXT);
        let mut text = [0; TEXT];
        let mut length: usize = 0;
        for (to, byte) in text.iter_mut().zip(printable) {
            *to = *byte;
            length = length.saturating_add(1);
        }
        let trimmed = text.get(..length).unwrap_or_default().trim_ascii();
        for (to, byte) in found.text.iter_mut().zip(trimmed) {
            *to = *byte;
        }
        found.text_length = u8::try_from(trimmed.len()).unwrap_or(0);
        found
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
    } else if let Some(tls) = tls(bytes, limit) {
        Some(tls)
    } else if from_client {
        client_first(bytes)
    } else {
        server_first(bytes)
    };
    found.unwrap_or_else(|| Found::new(Kind::Unknown, Detail::None))
}

fn tls(bytes: &[u8], limit: usize) -> Option<Found> {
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
    let found = rdp(bytes, 0xE0).or_else(|| smb(bytes)).or_else(|| mqtt(bytes)).or_else(|| modbus(bytes)).or_else(|| dns(bytes, true));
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
    rdp(bytes, 0xD0).or_else(|| smb(bytes)).or_else(|| dns(bytes, false))
}

fn ssh(bytes: &[u8]) -> Option<Found> {
    (bytes.starts_with(b"SSH-2.0-") || bytes.starts_with(b"SSH-1.99-")).then(|| Found::line(Kind::Ssh, bytes, TEXT))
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_header_cut_anywhere_is_never_read_past() {
        let seeds: [&[u8]; 5] = [b"\x10\x80\x80\x80\x80\x00\x04MQTT\x05", b"\x10\x0c\x00\x04MQTT\x04", b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01",
                                 b"\x00\x20\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www", b"\xc0\x00\x00\x00\x01\x08aaaaaaaab"];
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
