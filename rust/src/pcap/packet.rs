
use std::fmt::Write;
use std::ops::Range;

pub const ETHERNET: u32 = 1;
const RAW_IP: [u32; 5] = [101, 12, 14, 228, 229];
pub const NULL: [u32; 2] = [0, 108];

pub fn is_interpretable(link: u32) -> bool {
    link == ETHERNET || RAW_IP.contains(&link) || NULL.contains(&link)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Address {
    pub fn text(&self) -> String {
        let bytes = match self {
            Self::V4([a, b, c, d]) => return format!("{a}.{b}.{c}.{d}"),
            Self::V6(bytes) => bytes,
        };
        let groups: Vec<u16> = bytes.as_chunks().0.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
        let (mut best, mut start) = (0..0, None);
        for (index, group) in groups.iter().enumerate() {
            if *group != 0 {
                start = None;
                continue;
            }
            let run = *start.get_or_insert(index)..index.saturating_add(1);
            if run.len() > best.len() {
                best = run;
            }
        }
        let mut text = String::with_capacity(39);
        for (index, group) in groups.iter().enumerate() {
            if best.len() >= 2 && best.contains(&index) {
                if index == best.start {
                    text.push_str("::");
                }
                continue;
            }
            if index > 0 && !text.ends_with(':') {
                text.push(':');
            }
            let _ = write!(text, "{group:x}");
        }
        text
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Transport {
    Tcp = 0,
    Udp = 1,
    Icmp = 2,
    Icmpv6 = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Label {
    Ip,
    Ipv6,
    Number(u8),
}

impl Label {
    fn of(protocol: u8) -> Self {
        Self::Number(if protocol == 58 { 1 } else { protocol })
    }

    pub fn text(self) -> String {
        match self {
            Self::Ip => "IP".into(),
            Self::Ipv6 => "IPv6".into(),
            Self::Number(6) => "TCP".into(),
            Self::Number(17) => "UDP".into(),
            Self::Number(1) => "ICMP".into(),
            Self::Number(2) => "IGMP".into(),
            Self::Number(50) => "ESP".into(),
            Self::Number(other) => format!("proto {other}"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Packet {
    pub source: Address,
    pub target: Address,
    pub label: Label,
    pub transport: Option<Transport>,
    pub source_port: u16,
    pub target_port: u16,
    pub payload: Range<usize>,
    pub icmp: Option<(u8, u8)>,
    pub flags: Option<u8>,
}

impl Packet {
    fn plain(source: Address, target: Address, label: Label) -> Self {
        Self { source, target, label, transport: None, source_port: 0, target_port: 0, payload: 0..0, icmp: None, flags: None }
    }
}

pub fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..)?.first_chunk().copied().map(u16::from_be_bytes)
}

pub fn decode(record: &[u8], link: u32) -> Option<Packet> {
    let at = if link == ETHERNET {
        after_ethernet(record)?
    } else if NULL.contains(&link) {
        4
    } else if RAW_IP.contains(&link) {
        0
    } else {
        return None;
    };
    match record.get(at)? >> 4 {
        4 => ipv4(record, at),
        6 => ipv6(record, at),
        _ => None,
    }
}

fn after_ethernet(record: &[u8]) -> Option<usize> {
    let (mut kind, mut at) = (be16(record, 12)?, 14usize);
    while kind == 0x8100 || kind == 0x88a8 {
        kind = be16(record, at.saturating_add(2))?;
        at = at.saturating_add(4);
    }
    let mut is_last = kind != 0x8847;
    while !is_last {
        let label: &[u8; 4] = record.get(at..)?.first_chunk()?;
        is_last = label[2] & 1 != 0;
        at = at.saturating_add(4);
    }
    Some(at)
}

fn ipv4(record: &[u8], at: usize) -> Option<Packet> {
    let header: &[u8; 20] = record.get(at..)?.first_chunk()?;
    let [first, _, _, _, _, _, _, _, _, protocol, _, _, s0, s1, s2, s3, t0, t1, t2, t3] = *header;
    let length = usize::from(first & 0x0f).saturating_mul(4);
    let start = at.saturating_add(length);
    if length < 20 || start > record.len() {
        return None;
    }
    let (source, target) = (Address::V4([s0, s1, s2, s3]), Address::V4([t0, t1, t2, t3]));
    if be16(header, 6)? & 0x1fff != 0 {
        return Some(Packet::plain(source, target, Label::Ip));
    }
    let total = usize::from(be16(header, 2)?);
    let end = if total >= length { at.saturating_add(total).min(record.len()) } else { record.len() };
    Some(transport(record.get(..end)?, start, protocol, source, target))
}

fn ipv6(record: &[u8], at: usize) -> Option<Packet> {
    let header: &[u8; 40] = record.get(at..)?.first_chunk()?;
    let source = Address::V6(*header.get(8..)?.first_chunk()?);
    let target = Address::V6(*header.get(24..)?.first_chunk()?);
    let mut p = at.saturating_add(40);
    let length = usize::from(be16(header, 4)?);
    let end = if length > 0 { p.saturating_add(length).min(record.len()) } else { record.len() };
    let record = record.get(..end)?;
    let unknown = Packet::plain(source, target, Label::Ipv6);
    let mut next = header[6];
    loop {
        let Some(&[following, size]) = record.get(p..).and_then(|rest| rest.first_chunk()) else {
            return Some(if matches!(next, 0 | 43 | 44 | 51 | 60) { unknown } else { last(record, p, next, unknown) });
        };
        let size = usize::from(size);
        let step = match next {
            0 | 43 | 60 => size.saturating_add(1).saturating_mul(8),
            51 => size.saturating_add(2).saturating_mul(4),
            44 => match record.get(p..).and_then(|rest| rest.first_chunk::<8>()) {
                Some([_, _, high, low, ..]) if u16::from_be_bytes([*high, *low]) & 0xfff8 == 0 => 8,
                _ => return Some(unknown),
            },
            _ => return Some(last(record, p, next, unknown)),
        };
        next = following;
        p = p.saturating_add(step);
        if p > record.len() {
            return Some(unknown);
        }
    }
}

fn last(record: &[u8], at: usize, protocol: u8, plain: Packet) -> Packet {
    if protocol == 50 {
        return Packet { label: Label::of(50), ..plain };
    }
    transport(record, at, protocol, plain.source, plain.target)
}

fn transport(record: &[u8], p: usize, protocol: u8, source: Address, target: Address) -> Packet {
    let end = record.len();
    let plain = Packet::plain(source, target, Label::of(protocol));
    let rest = record.get(p..).unwrap_or(&[]);
    let ports = be16(rest, 0).zip(be16(rest, 2));
    match protocol {
        6 | 17 => {
            let Some((source_port, target_port)) = ports else { return plain };
            let packet = Packet { source_port, target_port, ..plain };
            if protocol == 6 {
                let header = rest.get(12).map_or(20, |byte| usize::from(byte >> 4).saturating_mul(4).max(20));
                let start = p.saturating_add(header).min(end);
                return Packet { transport: Some(Transport::Tcp), payload: start..end, flags: rest.get(13).copied(), ..packet };
            }
            let start = p.saturating_add(8).min(end);
            let declared = be16(rest, 4).map_or(0, usize::from);
            let stop = if declared >= 8 { p.saturating_add(declared).min(end) } else { end };
            Packet { transport: Some(Transport::Udp), payload: start..stop.max(start), ..packet }
        }
        1 | 58 => {
            let icmp = rest.first_chunk().map(|&[kind, code]| (kind, code));
            let transport = icmp.map(|_| if protocol == 58 { Transport::Icmpv6 } else { Transport::Icmp });
            Packet { transport, icmp, payload: p.saturating_add(8).min(end)..end, ..plain }
        }
        _ => Packet { payload: p.min(end)..end, ..plain },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_as_text() {
        let v6 = |groups: [u16; 8]| {
            let mut bytes = [0; 16];
            for (pair, group) in bytes.chunks_mut(2).zip(groups) {
                pair.copy_from_slice(&group.to_be_bytes());
            }
            Address::V6(bytes).text()
        };
        assert_eq!(Address::V4([10, 0, 0, 255]).text(), "10.0.0.255");
        assert_eq!(v6([0; 8]), "::");
        assert_eq!(v6([0, 0, 0, 0, 0, 0, 0, 1]), "::1");
        assert_eq!(v6([0x2001, 0xdb8, 0, 0, 1, 0, 0, 1]), "2001:db8::1:0:0:1");
        assert_eq!(v6([1, 0, 2, 3, 4, 5, 6, 7]), "1:0:2:3:4:5:6:7");
        assert_eq!(v6([0xfe80, 1, 2, 3, 4, 5, 0, 0]), "fe80:1:2:3:4:5::");
    }

    #[test]
    fn a_cut_packet_never_gives_more_than_is_there() {
        let mut whole = vec![0x45, 0, 0, 48, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        whole.extend([0, 80, 1, 187, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x12, 0, 0, 0, 0, 0, 0, b'h', b'i', 1, 2, 3, 4, 5, 6]);
        for length in 0..=whole.len() {
            let packet = decode(&whole[..length], 101);
            assert_eq!(packet.is_some(), length >= 20);
            if let Some(packet) = packet {
                assert!(packet.payload.end <= length && packet.payload.start <= packet.payload.end);
                assert_eq!(packet.transport.is_some(), length >= 24);
                assert_eq!(packet.flags.is_some(), length >= 34);
            }
        }
        assert_eq!(decode(&whole, 101).map(|p| (p.payload, p.target_port)), Some((40..48, 443)));
        assert_eq!(decode(&whole, 113), None);
    }
}
