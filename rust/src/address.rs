
use crate::dns::normalize;
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Ip {
    bytes: [u8; 16],
    wide: bool,
}

pub const PRIVATE: u8 = 1;
pub const LINK_LOCAL: u8 = 2;
pub const LOOPBACK: u8 = 4;
pub const MULTICAST: u8 = 8;
pub const BROADCAST: u8 = 16;
pub const SHAREABLE: u8 = 32;

pub const NAT64: [u8; 12] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

const GLOBAL: (Ip, u8) = (Ip::v6([0x2000, 0, 0, 0]), 3);

const SPECIAL: [(Ip, u8); 12] = [
    (Ip::v4([0, 0, 0, 0]), 8),
    (Ip::v4([100, 64, 0, 0]), 10),
    (Ip::v4([192, 0, 0, 0]), 24),
    (Ip::v4([192, 0, 2, 0]), 24),
    (Ip::v4([192, 88, 99, 0]), 24),
    (Ip::v4([198, 18, 0, 0]), 15),
    (Ip::v4([198, 51, 100, 0]), 24),
    (Ip::v4([203, 0, 113, 0]), 24),
    (Ip::v4([240, 0, 0, 0]), 4),
    (Ip::v6([0x2001, 0, 0, 0]), 23),
    (Ip::v6([0x2001, 0xdb8, 0, 0]), 32),
    (Ip::v6([0x3fff, 0, 0, 0]), 20),
];

const SPECIAL_BUT_GLOBAL: [(Ip, u8); 7] = [
    (Ip::v4([192, 0, 0, 9]), 32),
    (Ip::v4([192, 0, 0, 10]), 32),
    (Ip::v6([0x2001, 1, 0, 0]), 126),
    (Ip::v6([0x2001, 3, 0, 0]), 32),
    (Ip::v6([0x2001, 4, 0x112, 0]), 48),
    (Ip::v6([0x2001, 0x20, 0, 0]), 28),
    (Ip::v6([0x2001, 0x30, 0, 0]), 28),
];

const LOCAL_ENDINGS: [&str; 17] = [
    "local", "lan", "home", "arpa", "internal", "localdomain", "localhost", "corp", "intranet", "private", "test", "example", "invalid", "onion", "alt", "fritz.box", "ts.net",
];
const ADDRESS_ENDINGS: [&str; 3] = ["nip.io", "sslip.io", "xip.io"];

pub const LONGEST_TEXT: usize = 45;

impl Ip {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut all = [0u8; 16];
        let wide = match bytes.len() {
            4 => false,
            16 => true,
            _ => return None,
        };
        all.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self { bytes: all, wide })
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..if self.wide { 16 } else { 4 }).unwrap_or(&[])
    }

    const fn v4([a, b, c, d]: [u8; 4]) -> Self {
        Self { bytes: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], wide: false }
    }

    const fn v6([a, b, c, d]: [u16; 4]) -> Self {
        let ([a, b], [c, d], [e, f], [g, h]) = (a.to_be_bytes(), b.to_be_bytes(), c.to_be_bytes(), d.to_be_bytes());
        Self { bytes: [a, b, c, d, e, f, g, h, 0, 0, 0, 0, 0, 0, 0, 0], wide: true }
    }

    pub fn behind_nat64(&self) -> Option<Self> {
        let four = self.bytes().strip_prefix(&NAT64)?;
        let [b0, b1, ..] = <[u8; 4]>::try_from(four).ok()?;
        let is_special = b0 == 0 || b0 >= 224 || (b0 == 100 && b1 & 0xc0 == 64);
        Self::from_bytes(four).filter(|ip| !is_special && ip.kind() == 0)
    }

    pub fn read(text: &str) -> Option<Self> {
        if text.contains('\0') {
            return None;
        }
        let text = trim_spaces(text).as_bytes();
        if let Some(four) = dotted(text) {
            return Some(Self::v4(four));
        }
        let sixteen = colons(text)?;
        let mapped = sixteen.get(..10).is_some_and(|zeros| zeros.iter().all(|b| *b == 0))
            && sixteen.get(10..12) == Some(&[0xff, 0xff]);
        Some(match sixteen.get(12..).and_then(|tail| <[u8; 4]>::try_from(tail).ok()) {
            Some(four) if mapped => Self::v4(four),
            _ => Self { bytes: sixteen, wide: true },
        })
    }

    pub fn write(&self) -> String {
        let mut text = String::with_capacity(LONGEST_TEXT);
        if !self.wide {
            let [a, b, c, d, ..] = self.bytes;
            let _ = write!(text, "{a}.{b}.{c}.{d}");
            return text;
        }
        let groups: Vec<u16> = self.bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
        let zeros = longest_zeros(&groups);
        let dotted_tail = zeros.start == 0 && (zeros.len() == 6 || (zeros.len() == 5 && groups.get(5) == Some(&0xffff)));
        let mut index = 0;
        while index < groups.len() {
            if zeros.len() >= 2 && index == zeros.start {
                text.push_str("::");
                index = zeros.end;
                continue;
            }
            if index > 0 && !text.ends_with(':') {
                text.push(':');
            }
            if index == 6 && dotted_tail {
                let [.., a, b, c, d] = self.bytes;
                let _ = write!(text, "{a}.{b}.{c}.{d}");
                break;
            }
            let _ = write!(text, "{:x}", groups.get(index).copied().unwrap_or(0));
            index = index.saturating_add(1);
        }
        text
    }

    pub fn is_loopback(&self) -> bool {
        self.kind() & LOOPBACK != 0
    }

    pub fn is_local_network(&self) -> bool {
        self.kind() & (PRIVATE | MULTICAST | BROADCAST) != 0
    }

    pub fn is_shareable(&self) -> bool {
        let is_in = |ranges: &[(Ip, u8)]| ranges.iter().any(|(network, prefix)| Range { network: *network, prefix: *prefix }.contains(self));
        match self.inner() {
            Some(four) => four.is_shareable(),
            None if self.wide => {
                is_in(&[GLOBAL]) && (!is_in(&SPECIAL) || is_in(&SPECIAL_BUT_GLOBAL)) && self.computer().is_none_or(|four| four.is_shareable())
            }
            None => self.kind() == 0 && (!is_in(&SPECIAL) || is_in(&SPECIAL_BUT_GLOBAL)),
        }
    }

    fn computer(&self) -> Option<Self> {
        let end = self.bytes().get(8..)?;
        let four = [[0, 0, 0x5e, 0xfe], [2, 0, 0x5e, 0xfe]].iter().find_map(|mark| end.strip_prefix(mark))?;
        Self::from_bytes(four)
    }

    fn inner(&self) -> Option<Self> {
        let bytes = self.bytes();
        let at_end = |start: &[u8]| bytes.strip_prefix(start);
        let six_to_four = || bytes.strip_prefix(&[0x20, 0x02])?.get(..4);
        let four = [&NAT64[..], &[0; 12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], &[0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]].into_iter().find_map(at_end);
        Self::from_bytes(four.or_else(six_to_four)?)
    }

    pub fn kind(&self) -> u8 {
        let b = self.bytes;
        let [b0, b1, ..] = b;
        let mut kind = 0;
        if self.wide {
            let loopback = b.get(..15).is_some_and(|zeros| zeros.iter().all(|z| *z == 0)) && b.get(15) == Some(&1);
            let link = b0 == 0xfe && b1 & 0xc0 == 0x80;
            if loopback {
                kind |= LOOPBACK | PRIVATE;
            }
            if link {
                kind |= LINK_LOCAL | PRIVATE;
            }
            if b0 & 0xfe == 0xfc {
                kind |= PRIVATE;
            }
            if b0 == 0xff {
                kind |= MULTICAST;
            }
            return kind;
        }
        if b0 == 127 {
            kind |= LOOPBACK | PRIVATE;
        }
        if b0 == 169 && b1 == 254 {
            kind |= LINK_LOCAL | PRIVATE;
        }
        if b0 == 10 || (b0 == 172 && (16..=31).contains(&b1)) || (b0 == 192 && b1 == 168) {
            kind |= PRIVATE;
        }
        if b0 & 0xf0 == 0xe0 {
            kind |= MULTICAST;
        }
        if self.bytes() == [255; 4] {
            kind |= BROADCAST;
        }
        kind
    }
}

pub(crate) fn trim_spaces(text: &str) -> &str {
    let space = |c: char| matches!(c, '\t' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}');
    text.trim_matches(space)
}

fn dotted(text: &[u8]) -> Option<[u8; 4]> {
    let mut four = [0u8; 4];
    let mut parts = text.split(|byte| *byte == b'.');
    for place in &mut four {
        *place = u8::try_from(number(parts.next()?, 10, 255)?).ok()?;
    }
    parts.next().is_none().then_some(four)
}

fn number(digits: &[u8], radix: u32, most: u32) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |value, digit| {
        let next = value.checked_mul(radix)?.checked_add(char::from(*digit).to_digit(radix)?)?;
        (next <= most).then_some(next)
    })
}

fn colons(text: &[u8]) -> Option<[u8; 16]> {
    let mut halves = text.splitn(2, |byte| *byte == b'%');
    let text = halves.next()?;
    if halves.next().is_some_and(|zone| zone.contains(&b'%')) {
        return None;
    }
    let (head, tail) = match position(text, b"::") {
        Some(at) => (text.get(..at)?, Some(text.get(at.checked_add(2)?..)?)),
        None => (text, None),
    };
    let mut front = Vec::with_capacity(16);
    let mut back = Vec::with_capacity(16);
    match tail {
        Some(tail) => {
            groups(head, false, &mut front)?;
            groups(tail, true, &mut back)?;
            if front.len().checked_add(back.len())? > 14 {
                return None;
            }
        }
        None => {
            groups(head, true, &mut front)?;
            if front.len() != 16 {
                return None;
            }
        }
    }
    let mut sixteen = [0u8; 16];
    for (place, byte) in sixteen.iter_mut().zip(&front) {
        *place = *byte;
    }
    for (place, byte) in sixteen.iter_mut().rev().zip(back.iter().rev()) {
        *place = *byte;
    }
    Some(sixteen)
}

fn groups(text: &[u8], may_end_dotted: bool, out: &mut Vec<u8>) -> Option<()> {
    if text.is_empty() {
        return Some(());
    }
    let mut parts = text.split(|byte| *byte == b':').peekable();
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        if last && may_end_dotted && part.contains(&b'.') {
            out.extend(dotted(part)?);
        } else {
            out.extend(u16::try_from(number(part, 16, 0xffff)?).ok()?.to_be_bytes());
        }
        if out.len() > 16 {
            return None;
        }
    }
    Some(())
}

fn position(text: &[u8], needle: &[u8]) -> Option<usize> {
    text.windows(needle.len()).position(|window| window == needle)
}

fn longest_zeros(groups: &[u16]) -> std::ops::Range<usize> {
    let mut best = 0..0;
    let mut start = None;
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
    best
}

const MAPPED_BITS: u32 = 96;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub network: Ip,
    pub prefix: u8,
}

impl Range {
    pub fn read(text: &str) -> Option<Self> {
        let mut parts = text.split('/');
        let written = parts.next()?;
        let address = Ip::read(written)?;
        let width = u32::try_from(address.bytes().len().checked_mul(8)?).ok()?;
        let before = if !address.wide && written.contains(':') { MAPPED_BITS } else { 0 };
        let prefix = match parts.next() {
            Some(length) => match signed_prefix(length.as_bytes(), width.saturating_add(before))? {
                short if short <= width => short,
                long => long.checked_sub(before)?,
            },
            None => width,
        };
        if parts.next().is_some() {
            return None;
        }
        let prefix = u8::try_from(prefix).ok()?;
        Some(Self { network: masked(address, prefix), prefix })
    }

    pub fn served(&self) -> Self {
        let own = NAT64.len().saturating_mul(8);
        let prefix = usize::from(self.prefix);
        let is_inside = self.network.bytes().starts_with(&NAT64);
        let holds = self.network.wide && prefix <= own && Ip::from_bytes(&[NAT64.as_slice(), &[0; 4]].concat()).is_some_and(|all| self.contains(&all));
        if holds {
            return Self { network: Ip::v4([0; 4]), prefix: 0 };
        }
        let four = self.network.bytes().get(NAT64.len()..).and_then(Ip::from_bytes).filter(|_| is_inside && prefix > own);
        let length = u8::try_from(prefix.saturating_sub(own)).unwrap_or(0);
        four.map_or(*self, |network| Self { network, prefix: length })
    }

    pub fn contains(&self, address: &Ip) -> bool {
        address.wide == self.network.wide && masked(*address, self.prefix) == self.network
    }
}

fn signed_prefix(text: &[u8], width: u32) -> Option<u32> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let value = number(digits, 10, width)?;
    (!negative || value == 0).then_some(value)
}

fn masked(address: Ip, prefix: u8) -> Ip {
    let mut bytes = address.bytes;
    for (index, byte) in bytes.iter_mut().enumerate() {
        let kept = usize::from(prefix).saturating_sub(index.saturating_mul(8)).min(8);
        let mask = u8::try_from(0xff00u16 >> kept & 0xff).unwrap_or(0);
        *byte &= mask;
    }
    Ip { bytes, wide: address.wide }
}

pub fn is_blockable(target: &str) -> bool {
    let name = target.trim().to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    Ip::read(target).is_some() || (name.contains('.') && is_host_name(name.as_bytes()))
}

pub fn is_shareable_name(name: &str) -> bool {
    let name = normalize(name);
    let Some((_, ending)) = name.rsplit_once('.') else { return false };
    let is_number = ending.bytes().all(|byte| byte.is_ascii_digit()) || ending.starts_with("0x");
    let is_under = |ending: &str| name.strip_suffix(ending).is_some_and(|rest| rest.ends_with('.'));
    if !is_host_name(name.as_bytes()) || is_number || LOCAL_ENDINGS.iter().any(|ending| name == *ending || is_under(ending)) {
        return false;
    }
    let held = addresses_in(&name);
    held.iter().all(Ip::is_shareable) && (!held.is_empty() || !ADDRESS_ENDINGS.iter().any(|ending| is_under(ending)))
}

fn addresses_in(name: &str) -> Vec<Ip> {
    let numbers: Vec<Option<u8>> = name.split(['.', '-']).map(|part| part.parse().ok().filter(|_| part.bytes().all(|byte| byte.is_ascii_digit()))).collect();
    numbers.windows(4).filter_map(|four| if let [Some(a), Some(b), Some(c), Some(d)] = *four { Some(Ip::v4([a, b, c, d])) } else { None }).collect()
}

pub fn is_host_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split(|byte| *byte == b'.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
                && label.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_to_block_is_an_address_or_a_name_with_a_dot() {
        for target in ["a.example", "A.Example.", "10.0.0.1", "::1", "fe80::1%en0", "x_y.example"] {
            assert!(is_blockable(target), "{target}");
        }
        for target in ["", "localhost", "localhost.", "a..example", "-a.example", "a b.example", "a.example/x", "."] {
            assert!(!is_blockable(target), "{target}");
        }
    }

    fn ip(text: &str) -> Ip {
        Ip::read(text).unwrap()
    }

    #[test]
    fn reads_both_families_and_maps_v4_in_v6() {
        assert_eq!(ip("10.0.0.1").bytes(), [10, 0, 0, 1]);
        assert_eq!(ip(" 001.2.3.4\t").bytes(), [1, 2, 3, 4]);
        assert_eq!(ip("::ffff:1.2.3.4").bytes(), [1, 2, 3, 4]);
        assert_eq!(ip("::1").bytes().len(), 16);
        assert_eq!(ip("fe80::1%en0").write(), "fe80::1");
        for bad in ["", "1.2.3", "256.1.1.1", "1::2::3", "::1%a%b", "%", "1:2:3:4:5:6:7:8:9", "1.2.3.4::", "::12345", "1:2:3:4:5:6:7:1.2.3.4"] {
            assert_eq!(Ip::read(bad), None, "{bad}");
        }
    }

    #[test]
    fn rejects_embedded_nul_bytes() {
        assert_eq!(Ip::read("127.0.0.1\0extra"), None);
        assert_eq!(Ip::read("127.0.0.1\0evil.com"), None);
        assert_eq!(Ip::read("::1\0extra"), None);
    }

    #[test]
    fn writes_as_the_system_does() {
        for (text, written) in [("::1:2", "::0.1.0.2"), ("::2", "::2"), ("0:0:0:0:0:1:0:0", "::1:0:0"), ("1:0:0:1:0:0:0:1", "1:0:0:1::1"), ("64:ff9b::1.2.3.4", "64:ff9b::102:304"), ("::", "::"), ("1::", "1::")] {
            assert_eq!(ip(text).write(), written, "{text}");
        }
    }

    #[test]
    fn kinds() {
        assert_eq!(ip("192.168.1.1").kind(), PRIVATE);
        assert_eq!(ip("172.32.0.1").kind(), 0);
        assert_eq!(ip("127.0.0.1").kind(), PRIVATE | LOOPBACK);
        assert_eq!(ip("169.254.1.1").kind(), PRIVATE | LINK_LOCAL);
        assert_eq!(ip("224.0.0.251").kind(), MULTICAST);
        assert_eq!(ip("255.255.255.255").kind(), BROADCAST);
        assert_eq!(ip("fd00::1").kind(), PRIVATE);
        assert_eq!(ip("fe80::1").kind(), PRIVATE | LINK_LOCAL);
        assert_eq!(ip("ff02::fb").kind(), MULTICAST);
        assert_eq!(ip("::1").kind(), PRIVATE | LOOPBACK);
    }

    #[test]
    fn ranges() {
        let range = Range::read("10.0.0.5/8").unwrap();
        assert_eq!((range.network.write(), range.prefix), ("10.0.0.0".to_string(), 8));
        assert!(range.contains(&ip("10.200.1.1")));
        assert!(!range.contains(&ip("11.0.0.1")));
        assert!(!range.contains(&ip("::a00:1")));
        assert_eq!(Range::read("1.2.3.4").unwrap().prefix, 32);
        assert_eq!(Range::read("2001:db8::1/33").unwrap().network.write(), "2001:db8::");
        assert_eq!(Range::read("1.2.3.4/+8").unwrap().prefix, 8);
        assert_eq!(Range::read("1.2.3.4/-0").unwrap().prefix, 0);
        assert_eq!(Range::read("::ffff:10.0.0.0/104"), Range::read("10.0.0.0/8"));
        assert_eq!(Range::read("::ffff:10.1.2.3/128"), Range::read("10.1.2.3"));
        assert_eq!(Range::read("::ffff:0:0/96"), Range::read("0.0.0.0/0"));
        assert_eq!(Range::read("::ffff:10.0.0.0/8"), Range::read("10.0.0.0/8"));
        for bad in ["::ffff:10.0.0.0/33", "::ffff:10.0.0.0/95", "::ffff:10.0.0.0/129", "10.0.0.0/104"] {
            assert_eq!(Range::read(bad), None, "{bad}");
        }
        for bad in ["1.2.3.4/33", "1.2.3.4/", "1.2.3.4/-1", "1.2.3.4/8/8", "1.2.3.4/ 8", "x/8"] {
            assert_eq!(Range::read(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_names() {
        assert!(is_host_name(b"a-b.example_1.com"));
        assert!(!is_host_name(b"-a.com"));
        assert!(!is_host_name(b"a..com"));
        assert!(!is_host_name(b"A.com"));
        assert!(!is_host_name(&[b'a'; 64]));
    }

    #[test]
    fn only_a_public_address_may_be_named_outside() {
        for (text, may) in [
            ("8.8.8.8", true), ("100.63.0.1", true), ("100.64.0.1", false), ("100.127.9.9", false), ("100.128.0.1", true), ("0.1.2.3", false),
            ("10.0.0.1", false), ("192.168.1.1", false), ("169.254.1.1", false), ("127.0.0.1", false), ("224.0.0.1", false), ("255.255.255.255", false),
            ("100.100.100.100", false), ("100.100.7.7", false), ("172.15.0.1", true), ("172.32.0.1", true), ("2606:4700::1111", true), ("2a00::1", true),
            ("::", false), ("::1", false), ("fe80::1", false), ("fd00::1", false), ("ff02::1", false),
        ] {
            assert_eq!(ip(text).is_shareable(), may, "{text}");
        }
    }

    #[test]
    fn special_addresses_are_not_named_outside() {
        for (text, may) in [
            ("192.0.0.1", false), ("192.0.0.8", false), ("192.0.0.9", true), ("192.0.0.10", true), ("192.0.0.170", false), ("192.0.1.1", true),
            ("192.0.2.1", false), ("192.31.196.1", true), ("192.52.193.1", true), ("192.88.99.1", false), ("192.175.48.1", true),
            ("198.17.255.255", true), ("198.18.0.1", false), ("198.19.255.255", false), ("198.20.0.0", true), ("198.51.100.7", false), ("203.0.113.9", false),
            ("240.0.0.1", false), ("64:ff9b:1::808:808", false), ("100::1", false), ("100:0:0:1::1", false), ("fec0::1", false), ("5f00::1", false),
            ("2001:db8::1", false), ("3fff::1", false), ("3fff:1000::1", true), ("2001::1", false), ("2001:1::1", true), ("2001:1::3", true), ("2001:1::4", false),
            ("2001:2::1", false), ("2001:3::1", true), ("2001:4:112::1", true), ("2001:4:113::1", false), ("2001:10::1", false), ("2001:20::1", true), ("2001:3f::1", true),
            ("2001:40::1", false), ("2001:200::1", true), ("4000::1", false),
        ] {
            assert_eq!(ip(text).is_shareable(), may, "{text}");
        }
    }

    #[test]
    fn an_ipv4_address_inside_another_decides() {
        for (four, may) in [("8.8.8.8", true), ("192.168.1.1", false), ("10.0.0.7", false), ("100.100.1.1", false), ("127.0.0.1", false), ("0.0.0.2", false), ("192.0.2.1", false)] {
            let [a, b, c, d] = <[u8; 4]>::try_from(ip(four).bytes()).unwrap();
            for text in [format!("64:ff9b::{four}"), format!("::{four}"), format!("::ffff:0:{four}"), format!("2002:{a:02x}{b:02x}:{c:02x}{d:02x}::1")] {
                assert_eq!(ip(&text).is_shareable(), may, "{text}");
            }
            let mapped = [&[0; 10][..], &[0xff, 0xff, a, b, c, d]].concat();
            assert_eq!(Ip::from_bytes(&mapped).unwrap().is_shareable(), may, "{four}");
        }
        for middle in ["0:5efe", "200:5efe"] {
            for (text, may) in [("2606:4700:0:1", true), ("fe80::", false), ("2001:db8:0:1", false)] {
                let text = |four: &str| if text.ends_with(':') { format!("{text}{middle}:{four}") } else { format!("{text}:{middle}:{four}") };
                assert!(!ip(&text("10.0.0.7")).is_shareable() && !ip(&text("192.168.1.1")).is_shareable());
                assert_eq!(ip(&text("8.8.8.8")).is_shareable(), may, "{}", text("8.8.8.8"));
            }
        }
        assert!(!ip("64:ff9b::1").is_shareable() && !ip("::2").is_shareable());
    }

    #[test]
    fn only_a_public_name_may_be_named_outside() {
        for name in [
            "example.com", "a.b.example.co.uk", "xn--bcher-kva.com", "lan.example.com", "homelan.com", "Example.COM.", "1.example.com", "notfritz.box", "nuts.net", "nip.io",
            "8.8.8.8.nip.io", "www-8-8-8-8.sslip.io", "8-8-8-8.isp.net", "v10-0-0-1.example.com", "2026-12-29.example.com",
        ] {
            assert!(is_shareable_name(name), "{name}");
        }
        for name in [
            "nas.lan", "NAS.LAN.", "nas", "", "lan", "printer.local", "x.home.arpa", "home.arpa", "1.1.168.192.in-addr.arpa", "db.internal", "a.corp", "a.test", "a.localhost",
            "a.home", "a.intranet", "a.private", "a.onion", "a.alt", "a.invalid", "a.example", "fritz.box", "nas.fritz.box", "mac.tail1234.ts.net", "ts.net",
            "10.0.0.1.nip.io", "app-192-168-1-7.nip.io", "app.10.0.0.1.sslip.io", "100-100-1-2.sslip.io", "1.10.0.0.1.nip.io", "0a000001.nip.io", "fe80--1.sslip.io",
            "192-168-1-7.0123456789abcdef.plex.direct", "localhost.localdomain", "192.168.1.1", "192.168.257", "0x7f.1", "127.0x1", "a..com", "two words.com", "8.8.8.8", "fe80::1",
        ] {
            assert!(!is_shareable_name(name), "{name}");
        }
    }
}
