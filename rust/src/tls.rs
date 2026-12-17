
use crate::pcap::block::Block;
use std::fmt::{Display, Write};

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
        let mut record = Reader { rest: wire.long()? };
        if record.u8()? != 1 {
            return None;
        }
        let length = record.u24()?;
        let mut body = Reader { rest: record.take(length)? };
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
        out.text(ja3(self.legacy_version, &self.ciphers, &self.extensions, &self.curves, self.point_formats));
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

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0xc02f));
    }
}
