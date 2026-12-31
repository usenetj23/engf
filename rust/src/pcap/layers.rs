
use super::block::Block;
use super::http::Head;
use super::packet::{ETHERNET, NULL};
use crate::dns;
use crate::tls::{is_record, version_tag, ClientHello};
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Name {
    Ethernet,
    V4,
    V6,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Dns,
    Tls,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Label {
    Source,
    Destination,
    Type,
    HeaderLength,
    TotalLength,
    Ttl,
    Protocol,
    PayloadLength,
    HopLimit,
    NextHeader,
    SourcePort,
    DestinationPort,
    Sequence,
    Acknowledgment,
    Flags,
    Window,
    Length,
    IcmpType,
    Code,
    ResponseFor,
    Address,
    Query,
    Message,
    Version,
    ServerName,
    Alpn,
    CipherSuites,
    Ja3,
    Record,
    Line,
    Header,
}

type Field = (Label, String);
type Layer = (Name, Vec<Field>);

const FLAGS: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..)?.first_chunk().copied().map(u16::from_be_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk().copied().map(u32::from_be_bytes)
}

fn joined<T>(parts: &[T], mark: char, write: impl Fn(&mut String, &T)) -> String {
    let mut text = String::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            text.push(mark);
        }
        write(&mut text, part);
    }
    text
}

fn mac(bytes: &[u8]) -> String {
    joined(bytes, ':', |text, byte| _ = write!(text, "{byte:02x}"))
}

fn v4(bytes: &[u8]) -> String {
    joined(bytes, '.', |text, byte| _ = write!(text, "{byte}"))
}

fn v6(bytes: &[u8]) -> String {
    joined(bytes.as_chunks::<2>().0, ':', |text, pair| _ = write!(text, "{:x}", u16::from_be_bytes(*pair)))
}

fn layers(frame: &[u8], link: u32) -> Vec<Layer> {
    let mut out = Vec::new();
    let _ = network(frame, link, &mut out);
    out
}

fn network(frame: &[u8], link: u32, out: &mut Vec<Layer>) -> Option<()> {
    let mut at = 0_usize;
    if link == ETHERNET {
        let (target, source) = frame.get(..12)?.split_at_checked(6)?;
        let mut kind = u16_at(frame, 12)?;
        at = 14;
        while let (0x8100 | 0x88a8, Some(next)) = (kind, u16_at(frame, at.checked_add(2)?)) {
            kind = next;
            at = at.checked_add(4)?;
        }
        out.push((Name::Ethernet, vec![(Label::Source, mac(source)), (Label::Destination, mac(target)), (Label::Type, format!("0x{kind:04x}"))]));
    } else if NULL.contains(&link) {
        at = 4;
    }
    let packet = frame.get(at..)?;
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f).checked_mul(4).filter(|length| *length >= 20)?;
            let rest = packet.get(header..)?;
            let (total, protocol) = (u16_at(packet, 2)?, *packet.get(9)?);
            out.push((Name::V4, vec![
                (Label::Source, v4(packet.get(12..16)?)), (Label::Destination, v4(packet.get(16..20)?)), (Label::HeaderLength, header.to_string()),
                (Label::TotalLength, total.to_string()), (Label::Ttl, packet.get(8)?.to_string()), (Label::Protocol, protocol.to_string()),
            ]));
            let length = usize::from(total).checked_sub(header);
            transport(length.and_then(|length| rest.get(..length)).unwrap_or(rest), protocol, out)
        }
        6 => {
            let (header, rest) = packet.split_at_checked(40)?;
            let next = *header.get(6)?;
            out.push((Name::V6, vec![
                (Label::Source, v6(header.get(8..24)?)), (Label::Destination, v6(header.get(24..)?)), (Label::PayloadLength, u16_at(header, 4)?.to_string()),
                (Label::HopLimit, header.get(7)?.to_string()), (Label::NextHeader, next.to_string()),
            ]));
            transport(rest, next, out)
        }
        _ => None,
    }
}

fn transport(bytes: &[u8], protocol: u8, out: &mut Vec<Layer>) -> Option<()> {
    let ports = || Some([u16_at(bytes, 0)?, u16_at(bytes, 2)?]);
    match protocol {
        6 => {
            bytes.get(..20)?;
            let ([source, target], flags) = (ports()?, *bytes.get(13)?);
            let set: Vec<&str> = (0_u8..).zip(FLAGS).filter(|(bit, _)| flags >> bit & 1 != 0).map(|(_, name)| name).collect();
            out.push((Name::Tcp, vec![
                (Label::SourcePort, source.to_string()), (Label::DestinationPort, target.to_string()), (Label::Sequence, u32_at(bytes, 4)?.to_string()),
                (Label::Acknowledgment, u32_at(bytes, 8)?.to_string()), (Label::Flags, set.join(", ")), (Label::Window, u16_at(bytes, 14)?.to_string()),
            ]));
            let header = usize::from(bytes.get(12)? >> 4).checked_mul(4)?.max(20);
            application(bytes.get(header..)?, &[source, target], false, out)
        }
        17 => {
            let ([source, target], length) = (ports()?, u16_at(bytes, 4)?);
            let payload = bytes.get(8..)?;
            out.push((Name::Udp, vec![(Label::SourcePort, source.to_string()), (Label::DestinationPort, target.to_string()), (Label::Length, length.to_string())]));
            application(payload, &[source, target], true, out)
        }
        1 | 58 => {
            let [kind, code] = bytes.first_chunk()?;
            let name = if protocol == 1 { Name::Icmp } else { Name::Icmpv6 };
            out.push((name, vec![(Label::IcmpType, kind.to_string()), (Label::Code, code.to_string())]));
            Some(())
        }
        _ => None,
    }
}

fn application(payload: &[u8], ports: &[u16], is_udp: bool, out: &mut Vec<Layer>) -> Option<()> {
    payload.first()?;
    if ports.contains(&53) || ports.contains(&5353) {
        let message = if is_udp { payload } else { payload.get(2..)? };
        let fields = if let Some(answer) = dns::answers(message) {
            let addresses = answer.addresses.iter().map(|address| (Label::Address, address.text()));
            std::iter::once((Label::ResponseFor, answer.name)).chain(addresses).collect()
        } else {
            vec![(Label::Query, dns::query(message)?.1)]
        };
        out.push((Name::Dns, fields));
    } else if is_udp {
        return None;
    } else if let Some(hello) = ClientHello::parse(payload) {
        out.push((Name::Tls, hello_fields(&hello)));
    } else if is_record(payload) {
        out.push((Name::Tls, vec![(Label::Record, String::new())]));
    } else {
        let head = Head::read(payload)?;
        let headers = head.headers.into_iter().map(|(name, value)| (Label::Header, format!("{name}\r\n{value}")));
        out.push((Name::Http, std::iter::once((Label::Line, head.line)).chain(headers).collect()));
    }
    Some(())
}

fn hello_fields(hello: &ClientHello) -> Vec<Field> {
    let mut fields = vec![(Label::Message, "Client Hello".into()), (Label::Version, version_tag(hello.version()).into())];
    fields.extend(hello.raw_name().map(|name| (Label::ServerName, name.into_owned())));
    let protocols = hello.protocols().join(", ");
    if hello.protocol().is_some() {
        fields.push((Label::Alpn, protocols));
    }
    fields.extend([(Label::CipherSuites, hello.cipher_count().to_string()), (Label::Ja3, hello.ja3())]);
    fields
}

pub fn write(frame: &[u8], link: u32) -> Block {
    let mut out = Block::default();
    out.list(&layers(frame, link), |b, (name, fields)| {
        b.u8(*name as u8);
        b.list(fields, |b, (label, value)| {
            b.u8(*label as u8);
            b.text(value);
        });
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(protocol: u8, rest: &[u8]) -> Vec<u8> {
        let length = rest.len() as u8 + 20;
        [&[0x45, 0, 0, length, 0, 0, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2], rest].concat()
    }

    fn names(frame: &[u8], link: u32) -> Vec<Name> {
        layers(frame, link).into_iter().map(|layer| layer.0).collect()
    }

    #[test]
    fn a_request_from_the_cable_to_its_headers() {
        let segment = [&[0, 80, 1, 187, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x12, 1, 0, 0, 0, 0, 0][..], b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"].concat();
        let ip = packet(6, &segment);
        let frame = [&[1; 6][..], &[2; 6], &[0x81, 0, 0, 5, 8, 0], &ip].concat();
        let found = layers(&frame, ETHERNET);
        assert_eq!(found[0].1[2], (Label::Type, "0x0800".into()));
        assert_eq!(found[2].1[4], (Label::Flags, "SYN, ACK".into()));
        assert_eq!(found[3], (Name::Http, vec![(Label::Line, "GET / HTTP/1.1".into()), (Label::Header, "Host\r\na".into())]));
        for length in 0..frame.len() {
            assert!(layers(&frame[..length], ETHERNET).len() <= 4);
        }
        assert_eq!(names(&[&[0; 4][..], &ip].concat(), 0), names(&frame, ETHERNET)[1..]);
    }

    #[test]
    fn other_transports() {
        let query = [&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 2, b'p', b'l', 0, 0, 1, 0, 1][..]].concat();
        let datagram = [&[1, 0, 0, 53, 0, 30, 0, 0][..], &query].concat();
        assert_eq!(layers(&packet(17, &datagram), 101)[2], (Name::Dns, vec![(Label::Query, "a.pl".into())]));
        let stream = [&[1, 0, 0, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 22][..], &query].concat();
        assert_eq!(layers(&packet(6, &stream), 101)[2], (Name::Dns, vec![(Label::Query, "a.pl".into())]));
        assert_eq!(layers(&packet(1, &[8, 0]), 101)[1], (Name::Icmp, vec![(Label::IcmpType, "8".into()), (Label::Code, "0".into())]));
        assert_eq!(names(&packet(6, &[&[0; 12][..], &[0x50, 0, 0, 0, 0, 0, 0, 0, 0x17, 3, 3, 0, 1]].concat()), 101), [Name::V4, Name::Tcp, Name::Tls]);
        assert_eq!(v6(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "fe80:0:0:0:0:0:0:1");
    }
}
