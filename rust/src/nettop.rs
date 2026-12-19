
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Part {
    pub start: usize,
    pub length: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Family {
    Tcp4 = 0,
    Tcp6 = 1,
    Udp4 = 2,
    Udp6 = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct End {
    pub address: Option<Part>,
    pub port: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Socket {
    pub family: Family,
    pub local: End,
    pub remote: End,
    pub interface: Part,
    pub state: Part,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Line {
    Header,
    Process { name: Part, pid: i32 },
    Socket(Socket),
}

pub fn swift_integer(text: &[u8], least: i128, most: i128) -> Option<i128> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    for digit in digits {
        let digit = i128::from(char::from(*digit).to_digit(10)?);
        value = if negative { value.checked_mul(10)?.checked_sub(digit)? } else { value.checked_mul(10)?.checked_add(digit)? };
        if value > most || value < least {
            return None;
        }
    }
    Some(value)
}

fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    text.windows(needle.len()).position(|window| window == needle)
}

fn part(offset: usize, length: usize) -> Part {
    Part { start: offset, length }
}

fn end(line: &[u8], start: usize, length: usize, v6: bool) -> End {
    let text = line.get(start..start.saturating_add(length)).unwrap_or(&[]);
    let Some(separator) = text.iter().rposition(|byte| *byte == if v6 { b'.' } else { b':' }) else { return End::default() };
    let address = text.get(..separator).unwrap_or(&[]);
    let address = address.split(|byte| *byte == b'%').next().unwrap_or(&[]);
    let port = text.get(separator.saturating_add(1)..).and_then(|port| swift_integer(port, 0, 65535)).and_then(|port| u16::try_from(port).ok());
    let is_unspecified = address.is_empty() || address == b"*";
    End { address: (!is_unspecified).then(|| part(start, address.len())), port }
}

pub fn parse(line: &[u8]) -> Option<Line> {
    let commas: Vec<usize> = line.iter().enumerate().filter(|(_, byte)| **byte == b',').map(|(at, _)| at).collect();
    let count = commas.len();
    if count < 5 {
        return None;
    }
    let cut = |index: usize| commas.get(index).copied();
    let first_end = cut(count.checked_sub(5)?)?;
    let field = |index: usize| -> Option<Part> {
        let start = cut(index)?.checked_add(1)?;
        let end = cut(index.checked_add(1)?).unwrap_or(line.len());
        Some(part(start, end.checked_sub(start)?))
    };
    let text = |part: Part| line.get(part.start..part.start.saturating_add(part.length)).unwrap_or(&[]);
    let interface = field(count.checked_sub(5)?)?;
    if first_end == 0 {
        return (text(interface) == b"interface").then_some(Line::Header);
    }
    let first = line.get(..first_end)?;
    let state = field(count.checked_sub(4)?)?;
    let bytes = |index: usize| field(index).and_then(|part| swift_integer(text(part), 0, i128::from(u64::MAX))).and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
    let (bytes_in, bytes_out) = (bytes(count.checked_sub(3)?), bytes(count.checked_sub(2)?));

    if let Some(space) = first.iter().position(|byte| *byte == b' ') {
        let family = match first.get(..space)? {
            b"tcp4" => Some(Family::Tcp4),
            b"tcp6" => Some(Family::Tcp6),
            b"udp4" => Some(Family::Udp4),
            b"udp6" => Some(Family::Udp6),
            _ => None,
        };
        if let Some(family) = family {
            let rest = space.checked_add(1)?;
            let arrow = rest.checked_add(find(first.get(rest..)?, b"<->")?)?;
            let v6 = matches!(family, Family::Tcp6 | Family::Udp6);
            let remote = arrow.checked_add(3)?;
            return Some(Line::Socket(Socket {
                family,
                local: end(line, rest, arrow.checked_sub(rest)?, v6),
                remote: end(line, remote, first_end.checked_sub(remote)?, v6),
                interface,
                state,
                bytes_in,
                bytes_out,
            }));
        }
    }
    if find(first, b"<->").is_some() {
        return None;
    }
    let dot = first.iter().rposition(|byte| *byte == b'.')?;
    let pid = i32::try_from(swift_integer(first.get(dot.checked_add(1)?..)?, i128::from(i32::MIN), i128::from(i32::MAX))?).ok()?;
    Some(Line::Process { name: part(0, dot), pid })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(line: &str, part: Option<Part>) -> Option<&str> {
        part.map(|p| &line[p.start..p.start + p.length])
    }

    #[test]
    fn reads_the_kinds_of_line() {
        assert_eq!(parse(b",interface,state,bytes_in,bytes_out,"), Some(Line::Header));
        assert_eq!(parse(b",en0,state,bytes_in,bytes_out,"), None);
        let process = "Google, Chrome H.1234,,,10,20,";
        let Some(Line::Process { name, pid }) = parse(process.as_bytes()) else { unreachable!() };
        assert_eq!((text(process, Some(name)), pid), (Some("Google, Chrome H"), 1234));
        let v4 = "tcp4 192.168.1.221:51294<->17.57.145.140:5223,en0,Established,701563,202272,";
        let Some(Line::Socket(socket)) = parse(v4.as_bytes()) else { unreachable!() };
        assert_eq!((text(v4, socket.remote.address), socket.remote.port, socket.local.port), (Some("17.57.145.140"), Some(5223), Some(51294)));
        assert_eq!((text(v4, Some(socket.interface)), socket.bytes_in, socket.bytes_out), (Some("en0"), 701_563, 202_272));
        let v6 = "udp6 fe80::1%en0.5353<->*.*,en0,,+5,x,";
        let Some(Line::Socket(socket)) = parse(v6.as_bytes()) else { unreachable!() };
        assert_eq!((text(v6, socket.local.address), socket.local.port, socket.remote.address, socket.remote.port), (Some("fe80::1"), Some(5353), None, None));
        assert_eq!((socket.bytes_in, socket.bytes_out), (5, 0));
        assert_eq!(parse(b"quic6 2001:db8::1.60860<->2001:db8::2.443,en0,,1200,800,"), None);
        assert_eq!(parse(b"name.x,,,0,0,"), None);
        assert_eq!(parse(b"a,b,c,d"), None);
    }

    #[test]
    fn integers_as_swift_reads_them() {
        for (text, value) in [("+5", Some(5)), ("-0", Some(0)), ("-5", None), ("05", Some(5)), (" 5", None), ("", None), ("+", None), ("65536", None)] {
            assert_eq!(swift_integer(text.as_bytes(), 0, 65535), value, "{text}");
        }
        assert_eq!(swift_integer(b"-2147483648", i128::from(i32::MIN), i128::from(i32::MAX)), Some(-2_147_483_648));
        assert_eq!(swift_integer(b"18446744073709551616", 0, i128::from(u64::MAX)), None);
    }
}
