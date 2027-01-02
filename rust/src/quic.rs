
use crate::tls::{ClientHello, ServerName, MOST_IN_RECORD};
use std::ops::Range;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const LONGEST_ID: usize = 20;
const SAMPLE: usize = 4 + 16;
const MOST_KEPT: usize = MOST_IN_RECORD + 4;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn number(&mut self) -> Option<usize> {
        let first = self.u8()?;
        let rest = self.take((1_usize << (first >> 6)).saturating_sub(1))?;
        let value = rest.iter().fold(u64::from(first & 0x3f), |value, byte| value << 8 | u64::from(*byte));
        usize::try_from(value).ok()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Initial {
    pub is_v2: bool,
    pub id: Range<usize>,
    pub number: usize,
    pub end: usize,
}

pub fn initial(datagram: &[u8], at: usize) -> Option<Initial> {
    let mut wire = Reader { bytes: datagram, at };
    let first = wire.u8()?;
    let version = u32::from_be_bytes(*wire.take(4)?.first_chunk()?);
    let is_v2 = version == V2;
    if !(version == V1 && first & 0xf0 == 0xc0 || is_v2 && first & 0xf0 == 0xd0) {
        return None;
    }
    let length = usize::from(wire.u8()?);
    let id = wire.at..wire.at.checked_add(length)?;
    wire.take(length)?;
    let source = usize::from(wire.u8()?);
    wire.take(source)?;
    let token = wire.number()?;
    wire.take(token)?;
    let length_left = wire.number()?;
    let number = wire.at;
    wire.take(length_left)?;
    (length <= LONGEST_ID && source <= LONGEST_ID && length_left >= SAMPLE).then_some(Initial { is_v2, id, number, end: wire.at })
}

#[derive(Clone, Default)]
pub struct HelloReader {
    bytes: Vec<u8>,
    seen: Vec<bool>,
}

impl HelloReader {
    pub fn read(&mut self, frames: &[u8]) -> ServerName {
        let mut wire = Reader { bytes: frames, at: 0 };
        while let Some(kind) = wire.u8() {
            let is_read = match kind {
                0 | 1 => Some(()),
                2 | 3 => skip_ack(&mut wire, kind == 3),
                6 => self.keep(&mut wire),
                _ => None,
            };
            if is_read.is_none() {
                return ServerName::None;
            }
        }
        self.found()
    }

    fn keep(&mut self, wire: &mut Reader) -> Option<()> {
        let (at, length) = (wire.number()?, wire.number()?);
        let data = wire.take(length)?;
        let end = at.checked_add(length).filter(|end| *end <= MOST_KEPT)?;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.seen.resize(end, false);
        }
        self.bytes.get_mut(at..end)?.copy_from_slice(data);
        self.seen.get_mut(at..end)?.fill(true);
        Some(())
    }

    fn found(&self) -> ServerName {
        let whole = self.seen.iter().position(|seen| !seen).unwrap_or(self.seen.len());
        let known = self.bytes.get(..whole).unwrap_or_default();
        let &[kind, a, b, c] = known.first_chunk().unwrap_or(&[1, 0xff, 0xff, 0xff]);
        let length = u32::from_be_bytes([0, a, b, c]) as usize;
        if known.len() < 4 {
            return ServerName::Needs(1);
        }
        if kind != 1 || length.saturating_add(4) > MOST_KEPT {
            return ServerName::None;
        }
        if known.len() < length.saturating_add(4) {
            return ServerName::Needs(1);
        }
        ClientHello::message(known).and_then(|hello| hello.server_name()).map_or(ServerName::None, ServerName::Name)
    }
}

fn skip_ack(wire: &mut Reader, counts_marks: bool) -> Option<()> {
    wire.number()?;
    wire.number()?;
    let ranges = wire.number()?;
    wire.number()?;
    for _ in 0..ranges {
        wire.number()?;
        wire.number()?;
    }
    for _ in 0..if counts_marks { 3 } else { 0 } {
        wire.number()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(name: &[u8]) -> Vec<u8> {
        let size = |count: usize| (count as u16).to_be_bytes();
        let entry = [&[0][..], &size(name.len()), name].concat();
        let list = [&size(entry.len())[..], &entry].concat();
        let extensions = [&[0, 0][..], &size(list.len()), &list].concat();
        let body = [&[3, 3][..], &[7; 32], &[0, 0, 2, 0x13, 1, 1, 0], &size(extensions.len()), &extensions].concat();
        [&[1, 0][..], &size(body.len()), &body].concat()
    }

    fn crypto(at: usize, data: &[u8]) -> Vec<u8> {
        [&[6][..], &(at as u16 | 0x4000).to_be_bytes(), &(data.len() as u16 | 0x4000).to_be_bytes(), data].concat()
    }

    #[test]
    fn a_hello_is_read_whatever_the_order_of_its_pieces() {
        let hello = hello(b"blocked.example");
        let whole = [&[0, 1, 2, 5, 0, 0, 0][..], &crypto(0, &hello), &[0; 40]].concat();
        assert_eq!(HelloReader::default().read(&whole), ServerName::Name("blocked.example".into()));
        for cut in 1..hello.len() {
            let mut reader = HelloReader::default();
            assert_eq!(reader.read(&crypto(cut, &hello[cut..])), ServerName::Needs(1), "{cut}");
            assert_eq!(reader.read(&[3, 5, 0, 1, 0, 1, 1, 9, 9, 9]), ServerName::Needs(1));
            assert_eq!(reader.read(&crypto(0, &hello[..cut])), ServerName::Name("blocked.example".into()), "{cut}");
        }
    }

    #[test]
    fn what_is_no_hello_ends_the_reading() {
        for frames in [&[6][..], &[6, 0, 9, 1], &[0x1c, 0], &[2, 0, 0, 0x3f, 0, 1], &[6, 0, 4, 2, 0, 0, 0], &[6, 0, 4, 1, 1, 0, 0],
                       &[6, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 1]] {
            assert_eq!(HelloReader::default().read(frames), ServerName::None, "{frames:?}");
        }
        let mut reader = HelloReader::default();
        assert_eq!(reader.read(&crypto(16_000, &[1; 300])), ServerName::Needs(1));
        assert_eq!(reader.read(&crypto(16_383, &[1; 300])), ServerName::None);
        assert!(reader.bytes.len() <= MOST_KEPT);
    }

    #[test]
    fn only_a_whole_initial_packet_of_a_known_version_is_one() {
        let packet = |first: u8, version: u32| [&[first][..], &version.to_be_bytes(), &[2, 8, 9, 1, 7, 1, 5, 20], &[0xab; 20]].concat();
        let read = Initial { is_v2: false, id: 6..8, number: 13, end: 33 };
        assert_eq!(initial(&packet(0xc3, V1), 0), Some(read));
        assert!(initial(&packet(0xd3, V2), 0).is_some_and(|packet| packet.is_v2));
        assert_eq!(initial(&[vec![0; 5], packet(0xc3, V1)].concat(), 5).map(|packet| packet.end), Some(38));
        for (first, version) in [(0xd3, V1), (0xc3, V2), (0xc3, 0), (0x43, V1), (0xe3, V1), (0xc3, 0xff00_001d)] {
            assert_eq!(initial(&packet(first, version), 0), None);
        }
        let whole = packet(0xc3, V1);
        for length in 0..whole.len() {
            assert_eq!(initial(&whole[..length], 0), None, "{length}");
        }
        assert_eq!(initial(&whole, usize::MAX), None);
    }
}
