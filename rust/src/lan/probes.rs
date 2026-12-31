
use super::{clean, mac, number, take, text, Finding, Kind, Source};

pub fn is_echo_reply(bytes: &[u8]) -> bool {
    let Some(first) = bytes.first() else { return false };
    let start = if first >> 4 == 4 { usize::from(first & 0x0f).saturating_mul(4) } else { 0 };
    bytes.get(start..).is_some_and(|message| message.len() >= 8 && message.first() == Some(&0))
}

pub fn net_bios(bytes: &[u8]) -> Option<Finding> {
    let mut rest = bytes.get(56..).filter(|_| bytes.get(47) == Some(&0x21))?;
    let count = number(take(&mut rest, 1)?);
    let names = take(&mut rest, count.checked_mul(18)?).filter(|_| count > 0)?;
    let address = take(&mut rest, 6)?;
    let own = names.as_chunks::<18>().0.iter().filter(|entry| entry.get(15) == Some(&0) && entry.get(16).is_some_and(|flags| flags & 0x80 == 0));
    Some(Finding {
        name: own.filter_map(|entry| text(entry.get(..15)?)).next(),
        mac: address.iter().any(|b| *b != 0).then(|| mac(address)),
        ..Finding::new(Source::NetBios)
    })
}

const SYSTEM_DESCRIPTION: [u8; 8] = [0x2b, 6, 1, 2, 1, 1, 1, 0];

pub fn snmp(bytes: &[u8]) -> Option<Finding> {
    let found = bytes.windows(SYSTEM_DESCRIPTION.len()).position(|part| part == SYSTEM_DESCRIPTION)?;
    let mut rest = bytes.get(found.checked_add(SYSTEM_DESCRIPTION.len())?..)?;
    let &[0x04, short] = take(&mut rest, 2)? else { return None };
    let length = match short {
        0x81 | 0x82 => number(take(&mut rest, usize::from(short & 0x7f))?),
        0..=0x7f => short.into(),
        _ => return None,
    };
    Some(Finding { os: Some(text(take(&mut rest, length)?)?), ..Finding::new(Source::Snmp) })
}

fn is_newline(letter: char) -> bool {
    matches!(letter, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn server(bytes: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(bytes.get(..2048).unwrap_or(bytes));
    let mut headers = head.split(is_newline).filter_map(|line| line.trim_start_matches(':').split_once(':'));
    clean(headers.find(|(name, value)| name.eq_ignore_ascii_case("server") && !value.is_empty())?.1)
}

pub fn ssdp(bytes: &[u8]) -> Option<Finding> {
    Some(Finding { os: Some(server(bytes)?), ..Finding::new(Source::Ssdp) })
}

pub fn http(bytes: &[u8]) -> Option<Finding> {
    Some(Finding { model: Some(server(bytes)?), ..Finding::new(Source::Service) })
}

pub fn ssh(bytes: &[u8]) -> Option<Finding> {
    let head = String::from_utf8_lossy(bytes.get(..256).unwrap_or(bytes));
    let line = head.split(is_newline).find(|line| !line.is_empty())?;
    let versions = line.strip_prefix("SSH-")?.trim_start_matches('-');
    let software = versions.split_once('-').and_then(|(_, software)| software.split(' ').find(|word| !word.is_empty()));
    let system = ["Ubuntu", "Debian", "Raspbian", "FreeBSD", "Windows"].into_iter().find(|name| line.contains(name));
    let system = if line.contains("ROSSSH") { Some("RouterOS") } else { system };
    Some(Finding { model: software.and_then(clean), os: system.map(str::to_owned), ..Finding::new(Source::Service) })
}

pub fn modbus(bytes: &[u8]) -> Option<Finding> {
    if bytes.get(7..9) != Some(&[0x2b, 0x0e]) {
        return None;
    }
    let (count, mut rest) = (*bytes.get(13)?, bytes.get(14..)?);
    let mut found = Finding { kind: Kind::Modbus, ..Finding::new(Source::Modbus) };
    for _ in 0..count.min(16) {
        let Some(&[object, length]) = take(&mut rest, 2) else { break };
        let Some(value) = take(&mut rest, length.into()) else { break };
        match object {
            0 => found.vendor = text(value),
            1 => found.model = text(value),
            2 => found.os = text(value),
            _ => {}
        }
    }
    Some(found)
}

pub fn ethernet_ip(bytes: &[u8]) -> Option<Finding> {
    if bytes.first() != Some(&0x63) || bytes.get(26) != Some(&0x0c) {
        return None;
    }
    let (major, minor) = (bytes.get(56)?, bytes.get(57)?);
    let mut rest = bytes.get(62..)?;
    let length = number(take(&mut rest, 1)?);
    let name = take(&mut rest, length)?;
    Some(Finding { kind: Kind::EtherNetIp, model: text(name), os: Some(format!("{major}.{minor}")), ..Finding::new(Source::EtherNetIp) })
}

pub fn mndp(bytes: &[u8]) -> Option<Finding> {
    let mut rest = bytes.get(4..)?;
    let mut found = Finding { kind: Kind::Router, ..Finding::new(Source::Mndp) };
    let mut is_named = false;
    while let Some(head) = take(&mut rest, 4) {
        let (kind, length) = head.split_at_checked(2)?;
        let Some(value) = take(&mut rest, number(length)) else { break };
        match number(kind) {
            1 => found.mac = (value.len() == 6).then(|| mac(value)),
            5 => found.name = text(value),
            7 => found.os = clean(&format!("RouterOS {}", String::from_utf8_lossy(value))),
            8 => found.vendor = text(value),
            12 => found.model = text(value),
            _ => {}
        }
        is_named = is_named || matches!(number(kind), 5 | 7);
    }
    is_named.then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_echo_reply_counts() {
        let packet = |message: [u8; 8]| [&[0x45][..], &[0; 19], &message].concat();
        assert!(is_echo_reply(&packet([0; 8])) && is_echo_reply(&[0; 8]));
        assert!(!is_echo_reply(&packet([3, 1, 0, 0, 0, 0, 0, 0])) && !is_echo_reply(&[]) && !is_echo_reply(&[0x4f; 20]));
    }

    #[test]
    fn net_bios_names_the_computer() {
        let entry = |name: &[u8; 15], suffix: u8, flags: u8| [&name[..], &[suffix, flags, 0]].concat();
        let answer = |entries: &[Vec<u8>], address: &[u8]| {
            let mut bytes = vec![0; 56];
            bytes[47] = 0x21;
            bytes.push(entries.len() as u8);
            [bytes, entries.concat(), address.to_vec()].concat()
        };
        let entries = [entry(b"WORKGROUP      ", 0, 0x80), entry(b"SERVER         ", 0x20, 0), entry(b"PC-1           ", 0, 4)];
        let found = net_bios(&answer(&entries, &[0x3c, 1, 2, 3, 4, 5])).unwrap();
        assert_eq!((found.name, found.mac), (Some("PC-1".into()), Some("3C:01:02:03:04:05".into())));
        assert_eq!(net_bios(&answer(&entries, &[0; 6])).unwrap().mac, None);
        assert!(net_bios(&answer(&entries, &[0; 5])).is_none() && net_bios(&answer(&[], &[1; 6])).is_none());
    }

    #[test]
    fn snmp_descriptions_in_both_length_forms() {
        let answer = |length: &[u8], text: &[u8]| snmp(&[&[0x30, 9, 6, 8][..], &SYSTEM_DESCRIPTION, &[4], length, text].concat()).and_then(|found| found.os);
        assert_eq!(answer(&[5], b"Linux"), Some("Linux".into()));
        assert_eq!(answer(&[0x82, 0, 5], b"Linux"), Some("Linux".into()));
        for (length, text) in [(&[5][..], &b"Linu"[..]), (&[0x80], b""), (&[0x83, 0, 0, 1], b"x"), (&[0], b""), (&[], b"")] {
            assert_eq!(answer(length, text), None);
        }
    }

    #[test]
    fn greetings_name_the_software() {
        let read = |line: &str| ssh(line.as_bytes()).map(|found| (found.model, found.os));
        assert_eq!(read("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"), Some((Some("OpenSSH_9.6p1".into()), Some("Ubuntu".into()))));
        assert_eq!(read("\nSSH-2.0-ROSSSH"), Some((Some("ROSSSH".into()), Some("RouterOS".into()))));
        assert_eq!((read("SSH-2.0"), read("220 ftp"), read("")), (Some((None, None)), None, None));
        assert_eq!(server(b"HTTP/1.1 200 OK\r\nDate: a:b\r\nsErver: nginx/1.25\r\n\r\n"), Some("nginx/1.25".into()));
        assert_eq!((server(b"Server:\r\nServer: "), server(b"Server\r\n"), server(b"X-Server: a")), (None, None, None));
    }

    #[test]
    fn industrial_devices_name_themselves() {
        let head = [0, 1, 0, 0, 0, 9, 1, 0x2b, 0x0e, 1, 1, 0, 0];
        let found = modbus(&[&head[..], &[3, 0, 2, b'V', b'x', 2, 1, b'7', 1, 9, b'P']].concat()).unwrap();
        assert_eq!((found.vendor, found.model, found.os), (Some("Vx".into()), None, Some("7".into())));
        assert!(modbus(&head).is_none());
        let mut bytes = vec![0; 62];
        (bytes[0], bytes[26], bytes[56], bytes[57]) = (0x63, 0x0c, 32, 11);
        bytes.extend([4, b'1', b'7', b'5', b'6']);
        let found = ethernet_ip(&bytes).unwrap();
        assert_eq!((found.model, found.os), (Some("1756".into()), Some("32.11".into())));
        assert!(ethernet_ip(&bytes[..66]).is_none());
    }

    #[test]
    fn a_router_announces_itself() {
        let field = |kind: u8, value: &[u8]| [&[0, kind, 0, value.len() as u8][..], value].concat();
        let fields = [field(5, b"gate"), field(7, b"7.16"), field(8, b"MikroTik"), field(12, b"RB5009"), field(1, &[1, 2, 3, 4, 5, 0xab])].concat();
        let found = mndp(&[&[0; 4][..], &fields, &[0, 5, 0, 9]].concat()).unwrap();
        let expected = Finding {
            mac: Some("01:02:03:04:05:AB".into()), name: Some("gate".into()), vendor: Some("MikroTik".into()), kind: Kind::Router, model: Some("RB5009".into()),
            os: Some("RouterOS 7.16".into()), ..Finding::new(Source::Mndp)
        };
        assert_eq!(found, expected);
        assert!(mndp(&[0; 4]).is_none() && mndp(&[&[0; 4][..], &field(8, b"MikroTik")].concat()).is_none());
    }
}
