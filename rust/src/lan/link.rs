
use super::{mac, number, probes, take, text, Finding, Kind, Source};
use std::collections::HashSet;

const MAXIMUM_FINDINGS: usize = 512;
const MNDP_PORT: usize = 5678;

pub fn finding(frame: &[u8]) -> Option<Finding> {
    let (addresses, rest) = frame.split_at_checked(12).filter(|_| frame.len() >= 18)?;
    let sender = mac(addresses.get(6..)?);
    let (kind, rest) = rest.split_at_checked(2)?;
    match number(kind) {
        0x88cc => Some(lldp(rest, sender)),
        0x8892 => dcp(rest, sender),
        0x0800 => mndp(rest, sender),
        length if length <= 1500 => {
            let body = rest.strip_prefix(&[0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0])?;
            body.get(4..).filter(|body| !body.is_empty()).map(|body| cdp(body, sender))
        }
        _ => None,
    }
}

fn four(bytes: &[u8]) -> Option<String> {
    let [a, b, c, d] = bytes.get(..4)? else { return None };
    Some(format!("{a}.{b}.{c}.{d}"))
}

fn stated(address: Option<String>) -> Option<String> {
    address.filter(|text| text != "0.0.0.0")
}

fn lldp(mut rest: &[u8], sender: String) -> Finding {
    let mut found = Finding { mac: Some(sender), ..Finding::new(Source::Lldp) };
    while let Some(&[head, low]) = take(&mut rest, 2) {
        let kind = head >> 1;
        let Some(value) = take(&mut rest, number(&[head & 1, low])).filter(|_| kind != 0) else { break };
        match (kind, value) {
            (5, _) => found.name = text(value),
            (6, _) => found.os = text(value),
            (7, [_, _, _, enabled, ..]) => {
                found.kind = match enabled {
                    e if e & 0x10 != 0 => Kind::Router,
                    e if e & 0x08 != 0 => Kind::AccessPoint,
                    e if e & 0x04 != 0 => Kind::Switch,
                    e if e & 0x20 != 0 => Kind::Phone,
                    _ => Kind::None,
                }
            }
            (8, [5, 1, address @ ..]) if address.len() >= 4 => found.ip = four(address),
            _ => {}
        }
    }
    found
}

fn cdp(mut rest: &[u8], sender: String) -> Finding {
    let mut found = Finding { mac: Some(sender), ..Finding::new(Source::Cdp) };
    let (mut software, mut platform): (Option<&[u8]>, Option<&[u8]>) = (None, None);
    while let Some(&[high, kind, long, short]) = take(&mut rest, 4) {
        let Some(value) = number(&[long, short]).checked_sub(4).and_then(|length| take(&mut rest, length)) else { break };
        match (number(&[high, kind]), value) {
            (1, _) => found.name = text(value),
            (2, [_, _, _, _, 1, 1, 0xcc, _, 4, address @ ..]) if address.len() >= 4 => found.ip = four(address),
            (5, _) => software = Some(value),
            (6, _) => platform = Some(value),
            _ => {}
        }
    }
    let platform = platform.map(String::from_utf8_lossy);
    if platform.as_deref() == Some("MikroTik") {
        found.vendor = Some("MikroTik".into());
        found.os = software.and_then(|version| super::clean(&format!("RouterOS {}", String::from_utf8_lossy(version))));
    } else {
        found.vendor = platform.as_deref().filter(|name| name.to_ascii_lowercase().contains("cisco")).map(|_| "Cisco".into());
        found.model = platform.as_deref().and_then(super::clean);
        found.os = software.and_then(text);
    }
    found
}

fn dcp(rest: &[u8], sender: String) -> Option<Finding> {
    let (head, body) = rest.split_at_checked(12)?;
    if !head.starts_with(&[0xfe, 0xff, 5, 1]) {
        return None;
    }
    let mut blocks = body.get(..number(head.get(10..)?)).unwrap_or(body);
    let mut found = Finding { mac: Some(sender), kind: Kind::Profinet, ..Finding::new(Source::Dcp) };
    while let Some(&[option, sub, long, short]) = take(&mut blocks, 4) {
        let length = number(&[long, short]);
        let Some(value) = take(&mut blocks, length).and_then(|block| block.get(2..)) else { break };
        match (option, sub) {
            (1, 2) if value.len() >= 4 => found.ip = four(value),
            (2, 1) => found.model = text(value),
            (2, 2) => found.name = text(value),
            (2, 4) => {
                if let Some(role) = value.first() {
                    found.kind = if role & 2 != 0 { Kind::ProfinetController } else { Kind::ProfinetDevice };
                }
            }
            _ => {}
        }
        if length & 1 == 1 && take(&mut blocks, 1).is_none() {
            break;
        }
    }
    found.ip = stated(found.ip);
    Some(found)
}

fn mndp(packet: &[u8], sender: String) -> Option<Finding> {
    let header = usize::from(packet.first()? & 0x0f).checked_mul(4).filter(|length| *length >= 20)?;
    let datagram = packet.get(header..).filter(|_| packet.get(9) == Some(&17))?;
    if number(datagram.get(2..4)?) != MNDP_PORT {
        return None;
    }
    let found = probes::mndp(datagram.get(8..number(datagram.get(4..6)?))?)?;
    Some(Finding { ip: stated(four(packet.get(12..)?)), mac: found.mac.clone().or(Some(sender)), ..found })
}

pub fn captured(buffer: &[u8]) -> Vec<Finding> {
    let mut rest = buffer;
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    while let Some(head) = rest.get(..18) {
        let field = |at: usize| Some(usize::from(*head.get(at)?));
        let (Some(a), Some(b), Some(c), Some(d), Some(low), Some(high)) = (field(8), field(9), field(10), field(11), field(16), field(17)) else { break };
        let (length, header) = (a | b << 8 | c << 16 | d << 24, low | high << 8);
        let end = header.saturating_add(length);
        let Some(frame) = rest.get(header..end).filter(|frame| header >= 18 && !frame.is_empty()) else { break };
        if let Some(one) = finding(frame).filter(|_| found.len() < MAXIMUM_FINDINGS) {
            let mut key = crate::wire::Writer::default();
            one.write(&mut key);
            if seen.insert(key.bytes) {
                found.push(one);
            }
        }
        rest = rest.get(end.next_multiple_of(4)..).unwrap_or(&[]);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: [u8; 12] = [1, 0x80, 0xc2, 0, 0, 0x0e, 0x3c, 0x84, 0x6a, 1, 2, 3];

    fn frame(parts: &[&[u8]]) -> Vec<u8> {
        [&SENDER[..], &parts.concat()].concat()
    }

    fn found(source: Source) -> Finding {
        Finding { mac: Some("3C:84:6A:01:02:03".into()), ..Finding::new(source) }
    }

    fn lldp_frame() -> Vec<u8> {
        frame(&[&[0x88, 0xcc, 10, 3], b"sw1", &[14, 4, 0, 4, 0, 4, 16, 12, 5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 1, 0, 0, 0]])
    }

    #[test]
    fn a_switch_announces_itself() {
        let expected = Finding { ip: Some("10.0.0.2".into()), name: Some("sw1".into()), kind: Kind::Switch, ..found(Source::Lldp) };
        assert_eq!(finding(&lldp_frame()), Some(expected));
        assert_eq!(finding(&frame(&[&[0x88, 0xcc, 10, 200, 1, 1]])), Some(found(Source::Lldp)));
        assert_eq!(finding(&lldp_frame()[..17]), None);
    }

    #[test]
    fn cisco_and_mikrotik_speak_cdp() {
        let read = |platform: &[u8]| {
            let address = [0, 2, 0, 17, 0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 0, 0, 3];
            let platform = [&[0, 6, 0, platform.len() as u8 + 4][..], platform].concat();
            finding(&frame(&[&[0, 60, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 2, 180, 0, 0], &[0, 1, 0, 5, b'n', 0, 5, 0, 5, b'7'], &address, &platform]))
        };
        let expected = Finding { ip: Some("10.0.0.3".into()), name: Some("n".into()), ..found(Source::Cdp) };
        assert_eq!(read(b"cisco C9"), Some(Finding { vendor: Some("Cisco".into()), model: Some("cisco C9".into()), os: Some("7".into()), ..expected.clone() }));
        assert_eq!(read(b"MikroTik"), Some(Finding { vendor: Some("MikroTik".into()), os: Some("RouterOS 7".into()), ..expected }));
    }

    #[test]
    fn a_controller_answers() {
        let blocks = [&[2, 2, 0, 7, 0, 0][..], b"plc-1", &[0, 2, 4, 0, 4, 0, 0, 2, 0, 1, 2, 0, 6, 0, 0, 10, 0, 0, 5]].concat();
        let answer = |length: u8| finding(&frame(&[&[0x88, 0x92, 0xfe, 0xff, 5, 1, 0, 0, 0, 0, 0, 0, 0, length], &blocks]));
        let whole = answer(blocks.len() as u8);
        assert_eq!(whole, Some(Finding { ip: Some("10.0.0.5".into()), name: Some("plc-1".into()), kind: Kind::ProfinetController, ..found(Source::Dcp) }));
        assert_eq!(answer(255), whole, "a length past the end reads what is there");
        assert_eq!(answer(0), Some(Finding { kind: Kind::Profinet, ..found(Source::Dcp) }));
    }

    #[test]
    fn a_router_without_an_address_has_none() {
        let read = |source: [u8; 4], length: u8, port: u8| {
            let ip = [&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0][..], &source, &[255; 4]].concat();
            finding(&frame(&[&[8, 0], &ip, &[0x16, 0x2e, 0x16, port, 0, length, 0, 0], &[0, 0, 0, 0, 0, 5, 0, 4], b"gate"]))
        };
        let expected = Finding { name: Some("gate".into()), kind: Kind::Router, ..found(Source::Mndp) };
        assert_eq!(read([0; 4], 20, 0x2e), Some(expected.clone()));
        assert_eq!(read([10, 0, 0, 1], 20, 0x2e), Some(Finding { ip: Some("10.0.0.1".into()), ..expected }));
        assert_eq!((read([0; 4], 21, 0x2e), read([0; 4], 7, 0x2e), read([0; 4], 20, 0x2f)), (None, None, None));
    }

    #[test]
    fn frames_of_one_read() {
        let packed = |frame: &[u8], length: usize| {
            let mut bytes = [&[0; 8][..], &(length as u32).to_le_bytes(), &[0; 4], &[18, 0], frame].concat();
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes
        };
        let (lldp, other) = (lldp_frame(), frame(&[&[0x88, 0xcc, 10, 1, b'x', 0, 0]]));
        let buffer = [packed(&lldp, lldp.len()), packed(&lldp, lldp.len()), packed(&[0; 30], 30), packed(&other, other.len())].concat();
        assert_eq!(captured(&buffer).len(), 2);
        assert_eq!(captured(&buffer[..60]).len(), 1);
        assert!(captured(&packed(&lldp, 900)).is_empty() && captured(&packed(&lldp, 0)).is_empty() && captured(&[]).is_empty());
    }
}
