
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

pub const NAT64: [u8; 12] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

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

    fn v4(four: [u8; 4]) -> Self {
        let mut bytes = [0u8; 16];
        for (place, byte) in bytes.iter_mut().zip(four) {
            *place = byte;
        }
        Self { bytes, wide: false }
    }

    pub fn behind_nat64(&self) -> Option<Self> {
        let four = self.bytes().strip_prefix(&NAT64)?;
        let [b0, b1, ..] = <[u8; 4]>::try_from(four).ok()?;
        let is_special = b0 == 0 || b0 >= 224 || (b0 == 100 && b1 & 0xc0 == 64);
        Self::from_bytes(four).filter(|ip| !is_special && ip.kind() == 0)
    }

    pub fn read(text: &str) -> Option<Self> {
        let text = trim_spaces(text).as_bytes();
        let text = text.split(|byte| *byte == 0).next().unwrap_or(&[]);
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub network: Ip,
    pub prefix: u8,
}

impl Range {
    pub fn read(text: &str) -> Option<Self> {
        let mut parts = text.split('/');
        let address = Ip::read(parts.next()?)?;
        let width = u32::try_from(address.bytes().len().checked_mul(8)?).ok()?;
        let prefix = match parts.next() {
            Some(written) => signed_prefix(written.as_bytes(), width)?,
            None => width,
        };
        if parts.next().is_some() {
            return None;
        }
        let prefix = u8::try_from(prefix).ok()?;
        Some(Self { network: masked(address, prefix), prefix })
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
        assert_eq!(ip("1.2.3.4\0junk").write(), "1.2.3.4");
        for bad in ["", "1.2.3", "256.1.1.1", "1::2::3", "::1%a%b", "%", "1:2:3:4:5:6:7:8:9", "1.2.3.4::", "::12345", "1:2:3:4:5:6:7:1.2.3.4"] {
            assert_eq!(Ip::read(bad), None, "{bad}");
        }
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
}
