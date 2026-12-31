
use super::Severity;
use crate::address::Ip;
use crate::dns::{is_space, lowered};
use crate::oui::Mac;
use crate::pcap::block::Block;
use crate::wire::Reader;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MOST_ADDRESSES: usize = 512;
const MOST_NETWORKS: usize = 256;

const GATEWAY: u8 = 1;
const ROUTER: u8 = 2;
const LEARNED: u8 = 4;
const TRUSTED: u8 = 8;

pub struct Neighbour<'a> {
    pub address: &'a str,
    pub mac: Option<&'a str>,
    pub flags: u8,
}

impl<'a> Neighbour<'a> {
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        let text = |r: &mut Reader<'a>| std::str::from_utf8(r.bytes()?).ok();
        Some(Self { address: text(r)?, mac: r.optional(text)?, flags: r.u8()? })
    }
}

#[derive(Debug, PartialEq)]
pub struct Changed<'a> {
    pub address: &'a str,
    pub is_router: bool,
    pub old: String,
    pub new: String,
}

impl Changed<'_> {
    pub fn severity(&self) -> Severity {
        if self.is_router { Severity::Critical } else { Severity::Warning }
    }

    pub fn write(&self, out: &mut Block) {
        out.text(self.address);
        out.flag(self.is_router);
        out.u8(self.severity() as u8);
        out.text(&self.old);
        out.text(&self.new);
    }
}

#[derive(Debug, PartialEq)]
pub struct Twin {
    pub name: String,
    pub known: String,
    pub seen: String,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Other,
    CallsItselfRouter,
    Trusted,
    Gateway,
}

struct Device {
    mac: String,
    seen: u64,
    rank: Rank,
}

struct Network {
    name: String,
    point: String,
    seen: u64,
}

#[derive(Default)]
pub struct Spoofing {
    addresses: HashMap<String, Device>,
    networks: HashMap<String, Network>,
    clock: u64,
}

fn plain(address: &str) -> String {
    let bare = address.split('%').next().unwrap_or_default().trim_matches(is_space);
    Ip::read(bare).map_or_else(|| lowered(bare), |ip| ip.write())
}

fn hardware(text: &str) -> String {
    let mut out = [0; 64];
    let length = Mac::read(text.as_bytes()).and_then(|mac| mac.write(&mut out));
    let written = length.and_then(|length| out.get(..length)).and_then(|bytes| std::str::from_utf8(bytes).ok());
    written.map_or_else(|| lowered(text.trim_matches(is_space)), str::to_owned)
}

fn drop_oldest<T, K: Ord>(map: &mut HashMap<String, T>, most: usize, seen: impl Fn(&T) -> K) {
    if map.len() > most {
        let oldest = map.iter().min_by_key(|(_, value)| seen(value)).map(|(name, _)| name.clone());
        oldest.map(|name| map.remove(&name));
    }
}

impl Spoofing {
    pub fn neighbours<'a>(&mut self, all: &[Neighbour<'a>]) -> Vec<Changed<'a>> {
        let with = |flags: u8| all.iter().filter(move |n| n.flags & flags != 0).map(|n| n.address).collect::<BTreeSet<&str>>();
        let (gateways, routers) = (with(GATEWAY), with(GATEWAY | ROUTER));
        let mut devices: BTreeMap<&str, (BTreeSet<&str>, bool)> = BTreeMap::new();
        for neighbour in all.iter().filter(|n| n.flags & LEARNED != 0) {
            let Some(mac) = neighbour.mac else { continue };
            let (macs, is_trusted) = devices.entry(neighbour.address).or_default();
            macs.insert(mac);
            *is_trusted = neighbour.flags & TRUSTED != 0;
        }
        let mut changed = Vec::new();
        for (address, (macs, is_trusted)) in devices {
            let (Some(mac), 1) = (macs.first(), macs.len()) else { continue };
            let is_router = routers.contains(address);
            let rank = match () {
                () if gateways.contains(address) => Rank::Gateway,
                () if is_trusted => Rank::Trusted,
                () if is_router => Rank::CallsItselfRouter,
                () => Rank::Other,
            };
            let Some((old, new)) = self.observe(address, mac, rank) else { continue };
            if is_router || is_trusted {
                changed.push(Changed { address, is_router, old, new });
            }
        }
        changed
    }

    fn observe(&mut self, address: &str, mac: &str, rank: Rank) -> Option<(String, String)> {
        self.clock = self.clock.wrapping_add(1);
        let new = hardware(mac);
        let before = self.addresses.insert(plain(address), Device { mac: new.clone(), seen: self.clock, rank });
        drop_oldest(&mut self.addresses, MOST_ADDRESSES, |device| (device.rank, device.seen));
        before.map(|device| (device.mac, new)).filter(|(old, new)| old != new)
    }

    pub fn wifi(&mut self, name: &str, point: &str) -> Option<Twin> {
        let (name, point) = (name.trim_matches(is_space), hardware(point));
        self.clock = self.clock.wrapping_add(1);
        if let Some(known) = self.networks.get_mut(&lowered(name)) {
            known.seen = self.clock;
            if known.point != point {
                return Some(Twin { name: known.name.clone(), known: known.point.clone(), seen: point });
            }
            known.name = name.into();
            return None;
        }
        if name.is_empty() || point.is_empty() {
            return None;
        }
        self.networks.insert(lowered(name), Network { name: name.into(), point, seen: self.clock });
        drop_oldest(&mut self.networks, MOST_NETWORKS, |network| network.seen);
        None
    }

    pub fn forget_addresses(&mut self) {
        self.addresses.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "AA:BB:CC:DD:EE:FF";
    const TWO: &str = "11:22:33:44:55:66";

    fn seen<'a>(address: &'a str, mac: &'a str, flags: u8) -> Neighbour<'a> {
        Neighbour { address, mac: Some(mac), flags: LEARNED | flags }
    }

    #[test]
    fn a_changed_router_is_critical_a_trusted_device_a_warning_and_others_are_silent() {
        for (flags, severity) in [(ROUTER, Some(Severity::Critical)), (TRUSTED, Some(Severity::Warning)), (ROUTER | TRUSTED, Some(Severity::Critical)), (0, None)] {
            let mut s = Spoofing::default();
            assert_eq!(s.neighbours(&[seen("192.168.1.1", ONE, flags)]), []);
            assert_eq!(s.neighbours(&[seen("192.168.1.1", "aa-bb-cc-dd-ee-ff", flags)]), []);
            let all = [seen("192.168.1.1", TWO, flags)];
            let found = s.neighbours(&all);
            assert_eq!(found.first().map(Changed::severity), severity);
            assert!(found.iter().all(|c| (c.old.as_str(), c.new.as_str()) == (ONE, TWO)));
            assert_eq!(s.neighbours(&all), [], "told once");
        }
        let mut s = Spoofing::default();
        let gateway = || Neighbour { address: "10.0.0.1", mac: None, flags: GATEWAY };
        assert_eq!(s.neighbours(&[gateway(), seen("10.0.0.1", ONE, 0)]), []);
        assert!(s.neighbours(&[gateway(), seen("10.0.0.1", TWO, 0)]).first().unwrap().is_router);
    }

    #[test]
    fn what_says_nothing_is_not_noted() {
        let mut s = Spoofing::default();
        s.neighbours(&[seen("10.0.0.1", ONE, ROUTER)]);
        assert_eq!(s.neighbours(&[seen("10.0.0.1", TWO, ROUTER), seen("10.0.0.1", ONE, 0)]), []);
        assert_eq!(s.neighbours(&[Neighbour { address: "10.0.0.1", mac: Some(TWO), flags: ROUTER }, Neighbour { address: "10.0.0.1", mac: None, flags: LEARNED }]), []);
        assert_eq!(s.neighbours(&[seen("10.0.0.1", ONE, ROUTER)]), []);
        assert_eq!(s.neighbours(&[seen("10.0.0.1", TWO, ROUTER)]).len(), 1);
        s.forget_addresses();
        assert_eq!(s.neighbours(&[seen("10.0.0.1", ONE, ROUTER)]), []);
    }

    #[test]
    fn addresses_have_one_spelling() {
        assert_eq!((plain("FE80::1%en0"), plain(" 2001:DB8:0::1 "), plain("Name%x")), ("fe80::1".into(), "2001:db8::1".into(), "name".into()));
        assert_eq!((hardware("a:b:c:d:e:f"), hardware(" Odd ")), ("0A:0B:0C:0D:0E:0F".into(), "odd".into()));
    }

    #[test]
    fn the_address_seen_longest_ago_makes_room() {
        let mut s = Spoofing::default();
        let names: Vec<String> = (0..=MOST_ADDRESSES).map(|n| format!("10.1.{}.{}", n / 256, n % 256)).collect();
        let (last, first) = names.split_last().unwrap();
        for name in first {
            s.observe(name, ONE, Rank::Other);
        }
        s.observe(names.first().unwrap(), ONE, Rank::Other);
        s.observe(last, ONE, Rank::Other);
        assert_eq!(s.addresses.len(), 512);
        assert!(s.observe(names.first().unwrap(), TWO, Rank::Other).is_some() && s.observe(names.get(1).unwrap(), TWO, Rank::Other).is_none());
        for number in 0..MOST_NETWORKS {
            s.wifi(&format!("n{number}"), ONE);
        }
        s.wifi("n0", ONE);
        s.wifi("last", ONE);
        assert!(s.networks.len() == 256 && s.wifi("n0", TWO).is_some() && s.wifi("n1", TWO).is_none());
    }

    #[test]
    fn the_router_and_trusted_devices_keep_their_place() {
        let mut s = Spoofing::default();
        s.neighbours(&[seen("10.0.0.1", ONE, ROUTER), seen("10.0.0.2", ONE, TRUSTED)]);
        for n in 0..2_000 {
            s.neighbours(&[seen(&format!("10.1.{}.{}", n / 256, n % 256), ONE, 0)]);
        }
        assert_eq!(s.addresses.len(), 512);
        assert_eq!(s.neighbours(&[seen("10.0.0.1", TWO, ROUTER), seen("10.0.0.2", TWO, TRUSTED)]).len(), 2);
    }

    #[test]
    fn a_made_up_router_takes_the_place_of_no_real_one() {
        let mut s = Spoofing::default();
        let gateway = || Neighbour { address: "10.0.0.1", mac: None, flags: GATEWAY };
        s.neighbours(&[gateway(), seen("10.0.0.1", ONE, 0), seen("10.0.0.2", ONE, TRUSTED)]);
        let names: Vec<String> = (0..600).map(|n| format!("10.1.{}.{}", n / 256, n % 256)).collect();
        for name in &names {
            s.neighbours(&[seen(name, ONE, ROUTER)]);
        }
        let found = s.neighbours(&[gateway(), seen("10.0.0.1", TWO, 0), seen("10.0.0.2", TWO, TRUSTED)]);
        assert_eq!((found.len(), s.addresses.len()), (2, 512));
        s.neighbours(&[seen(names.first().unwrap(), ONE, ROUTER)]);
        (0..600).for_each(|n| s.observe(&format!("10.2.{}.{}", n / 256, n % 256), ONE, Rank::Other).map_or((), |_| panic!("new")));
        assert_eq!(s.neighbours(&[seen(names.first().unwrap(), TWO, ROUTER)]).len(), 1);
        for name in &names {
            s.neighbours(&[seen(name, ONE, TRUSTED)]);
        }
        assert_eq!((s.addresses.len(), s.neighbours(&[gateway(), seen("10.0.0.1", ONE, 0)]).len()), (512, 1), "the gateway goes last");
    }

    #[test]
    fn what_swift_gets() {
        let written = |is_router| {
            let mut out = Block::default();
            Changed { address: "a", is_router, old: "o".into(), new: "n".into() }.write(&mut out);
            out.bytes().to_vec()
        };
        assert_eq!((written(true), written(false)), (b"\x01\0\0\0a\x01\x02\x01\0\0\0o\x01\0\0\0n".to_vec(), b"\x01\0\0\0a\0\x01\x01\0\0\0o\x01\0\0\0n".to_vec()));
    }

    #[test]
    fn another_access_point_for_a_known_name() {
        let mut s = Spoofing::default();
        assert_eq!((s.wifi("Home", ONE), s.wifi(" HOME ", "aa-bb-cc-dd-ee-ff")), (None, None));
        let twin = Some(Twin { name: "HOME".into(), known: ONE.into(), seen: TWO.into() });
        assert_eq!(s.wifi("home", TWO), twin);
        assert_eq!(s.wifi("home", TWO), twin, "the first one stays the known one");
        s.forget_addresses();
        assert_eq!((s.wifi("Home", TWO).is_some(), s.wifi(" ", ONE), s.wifi("Other", " ")), (true, None, None));
        assert_eq!((s.wifi("Other", TWO), s.wifi("", TWO)), (None, None));
    }
}
