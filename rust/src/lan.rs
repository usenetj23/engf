
mod bonjour;
mod link;
mod probes;
mod tables;

use crate::dns::is_space;
use crate::plain::is_control;
use crate::wire::Writer;

const MAXIMUM_LETTERS: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    None,
    Router,
    AccessPoint,
    Switch,
    Phone,
    Modbus,
    EtherNetIp,
    Profinet,
    ProfinetController,
    ProfinetDevice,
    Mac,
    AppleTv,
    HomePod,
    IPhone,
    IPad,
    Printer,
    Scanner,
    AirPlay,
    HomeKit,
    Cast,
    Spotify,
    FileShare,
    ScreenSharing,
    Camera,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    NetBios,
    Snmp,
    Ssdp,
    Service,
    Modbus,
    EtherNetIp,
    Mndp,
    Lldp,
    Cdp,
    Dcp,
    Bonjour,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    source: Source,
    ip: Option<String>,
    mac: Option<String>,
    name: Option<String>,
    vendor: Option<String>,
    kind: Kind,
    model: Option<String>,
    os: Option<String>,
}

impl Finding {
    fn new(source: Source) -> Self {
        Self { source, ip: None, mac: None, name: None, vendor: None, kind: Kind::None, model: None, os: None }
    }

    fn write(&self, w: &mut Writer) {
        w.raw(&[self.source as u8, self.kind as u8]);
        [&self.ip, &self.mac, &self.name, &self.vendor, &self.model, &self.os].into_iter().for_each(|text| w.optional_text(text.as_ref()));
    }
}

fn clean(text: &str) -> Option<String> {
    let kept: String = text.chars().filter(|c| !is_control(*c) && !matches!(c, '\u{2028}' | '\u{2029}')).take(MAXIMUM_LETTERS).collect();
    let kept = kept.trim_matches(is_space);
    (!kept.is_empty()).then(|| kept.to_owned())
}

fn text(bytes: &[u8]) -> Option<String> {
    clean(&String::from_utf8_lossy(bytes))
}

fn mac(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn number(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |sum: usize, b| sum << 8 | usize::from(*b))
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, left) = rest.split_at_checked(count)?;
    *rest = left;
    Some(taken)
}

pub fn read(kind: u8, bytes: &[u8], about: &str) -> Option<Vec<u8>> {
    let mut w = Writer::default();
    match kind {
        0 => probes::net_bios(bytes)?.write(&mut w),
        1 => probes::snmp(bytes)?.write(&mut w),
        2 => probes::ssdp(bytes)?.write(&mut w),
        3 => probes::http(bytes)?.write(&mut w),
        4 => probes::ssh(bytes)?.write(&mut w),
        5 => probes::modbus(bytes)?.write(&mut w),
        6 => probes::ethernet_ip(bytes)?.write(&mut w),
        7 => probes::mndp(bytes)?.write(&mut w),
        8 => link::finding(bytes)?.write(&mut w),
        9 => w.list(&link::captured(bytes), |w, found| found.write(w)),
        10 => probes::is_echo_reply(bytes).then(|| w.flag(true))?,
        11 => tables::arp(&String::from_utf8_lossy(bytes)).write(&mut w),
        12 => tables::ndp(&String::from_utf8_lossy(bytes)).write(&mut w),
        13 => bonjour::describe(about, bytes).write(&mut w),
        14 => bonjour::write_service(&String::from_utf8_lossy(bytes), &mut w)?,
        15 => bonjour::write_known(&mut w),
        16 => w.text(&text(bytes)?),
        _ => return None,
    }
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_one_short_printable_line() {
        assert_eq!(clean("a\u{0}b\nc\u{202e}\u{2028}d"), Some("abcd".into()));
        assert_eq!(clean(&"ż".repeat(500)).unwrap().chars().count(), MAXIMUM_LETTERS);
        assert_eq!((clean("  "), clean(""), clean("\u{a0}x\t")), (None, None, Some("x".into())));
    }

    #[test]
    fn random_bytes_never_break_a_reader() {
        let mut state = 7_u64;
        let mut next = move || {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 40) as u8
        };
        for round in 0..20_000 {
            let mut bytes: Vec<u8> = (0..next() / 2).map(|_| if next() < 90 { next() % 8 } else { next() }).collect();
            let heads: [(usize, &[u8]); 6] = [
                (12, &[0x88, 0xcc]), (12, &[0x88, 0x92, 0xfe, 0xff, 5, 1]), (12, &[0, 60, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0]), (12, &[8, 0, 0x45]),
                (0, &[0x63]), (7, &[0x2b, 0x0e]),
            ];
            let (at, head) = heads[round % 6];
            if let Some(room) = bytes.get_mut(at..at + head.len()) {
                room.copy_from_slice(head);
            }
            for kind in 0..17 {
                read(kind, &bytes, "_ipp._tcp");
            }
        }
    }
}
