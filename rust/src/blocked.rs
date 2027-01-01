
use crate::address::{Ip, NAT64};
use crate::alerts::known::is_shared;
use crate::names::Names;
use std::hash::BuildHasher;
use std::hash::RandomState;
use std::net::IpAddr;
use std::sync::Arc;

pub const HOST: u8 = 0;
pub const DOMAIN: u8 = 1;
pub const IP: u8 = 2;
pub const CIDR: u8 = 3;
const WILDCARD: usize = 2;

const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;

pub fn is_name(text: &[u8]) -> bool {
    let is_allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_';
    text.len() <= LONGEST_NAME
        && text.split(|b| *b == b'.').all(|label| {
            !label.is_empty() && label.len() <= LONGEST_LABEL && !label.starts_with(b"-") && !label.ends_with(b"-") && label.iter().all(is_allowed)
        })
}

pub fn plain_kind(text: &[u8]) -> Option<u8> {
    if let Some(name) = text.strip_prefix(b"*.") {
        return (name.contains(&b'.') && is_name(name)).then_some(DOMAIN);
    }
    if text.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        return std::str::from_utf8(text).ok()?.parse::<std::net::Ipv4Addr>().ok().map(|_| IP);
    }
    is_name(text).then_some(HOST)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Place {
    list: u32,
    entry: u32,
}

const EMPTY: Place = Place { list: u32::MAX, entry: 0 };
const ALIAS: u32 = u32::MAX - 1;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Found {
    pub list: u32,
    pub entry: u32,
    pub kind: u8,
    pub detail: u32,
}

impl Found {
    pub fn rank(&self) -> (u8, u32) {
        (match self.kind { DOMAIN => 3, CIDR => 2, _ => 4 }, self.detail)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Address {
    is_v6: bool,
    bits: u128,
}

fn first_of_each<T: Ord + Copy>(addresses: &mut Vec<(T, Place)>) {
    addresses.sort_unstable();
    addresses.dedup_by_key(|a| a.0);
    addresses.shrink_to_fit();
}

fn place_of<T: Ord + Copy>(addresses: &[(T, Place)], address: T) -> Option<Place> {
    addresses.get(addresses.binary_search_by_key(&address, |a| a.0).ok()?).map(|a| a.1)
}

impl Address {
    pub fn parse(text: &[u8]) -> Option<Self> {
        Some(match std::str::from_utf8(text).ok()?.parse::<IpAddr>().ok()?.to_canonical() {
            IpAddr::V4(v4) => Self { is_v6: false, bits: u128::from(u32::from(v4)) },
            IpAddr::V6(v6) => Self { is_v6: true, bits: u128::from(v6) },
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
            return Some(Self { is_v6: false, bits: u128::from(u32::from_be_bytes(v4)) });
        }
        let v6 = <[u8; 16]>::try_from(bytes).ok()?;
        if v6.get(..12) == Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) {
            if let Some(tail) = v6.get(12..) {
                if let Ok(v4) = <[u8; 4]>::try_from(tail) {
                    return Some(Self { is_v6: false, bits: u128::from(u32::from_be_bytes(v4)) });
                }
            }
        }
        Some(Self { is_v6: true, bits: u128::from_be_bytes(v6) })
    }

    pub fn is_v6(&self) -> bool {
        self.is_v6
    }

    pub fn behind_nat64(self) -> Option<Self> {
        if !self.is_v6 {
            return None;
        }
        Self::from_bytes(Ip::from_bytes(&self.bits.to_be_bytes())?.behind_nat64()?.bytes())
    }

    pub fn and_behind_nat64(self) -> impl Iterator<Item = Self> {
        [Some(self), self.behind_nat64()].into_iter().flatten()
    }

    pub fn as_nat64(self, prefix: u32) -> (Self, u32) {
        if self.is_v6 {
            return (self, prefix);
        }
        let start = NAT64.iter().fold(0, |bits: u128, byte| bits << 8 | u128::from(*byte)) << 32;
        (Self { is_v6: true, bits: start | self.bits }, prefix.saturating_add(96))
    }

    pub fn ranked(self, prefix: u32) -> u32 {
        match prefix.checked_sub(96) {
            Some(short) if self.is_v6 && self.is_within_nat64() => short,
            _ => prefix,
        }
    }

    fn is_within_nat64(self) -> bool {
        self.bits.to_be_bytes().starts_with(&NAT64)
    }

    pub fn covers_nat64(self, prefix: u32, other: Self, longer: u32) -> bool {
        let Some(short) = longer.checked_sub(96).filter(|short| *short >= 16 && prefix <= *short) else { return false };
        !self.is_v6 && self.masked(prefix).is_some() && short <= 32
            && other.behind_nat64().is_some_and(|server| server.masked(prefix) == self.masked(prefix))
    }

    fn network(self, prefix: u32) -> Option<u128> {
        let width: u32 = if self.is_v6 { 128 } else { 32 };
        let host = width.checked_sub(prefix)?;
        Some(self.bits.checked_shr(host).unwrap_or(0))
    }

    pub fn masked(self, prefix: u32) -> Option<Self> {
        self.network(prefix).map(|bits| Self { is_v6: self.is_v6, bits })
    }

    fn is_within(self, network: &[u8], prefix: u32) -> bool {
        Self::from_bytes(network).is_some_and(|n| n.is_v6 == self.is_v6 && n.network(prefix) == self.network(prefix))
    }

    pub fn is_loopback(&self) -> bool {
        if self.is_v6 { self.bits == 1 } else { self.is_within(&[127, 0, 0, 0], 8) }
    }

    pub fn is_link_local(&self) -> bool {
        if self.is_v6 { self.bits >> 118 == 0xfe80 >> 6 } else { self.is_within(&[169, 254, 0, 0], 16) }
    }

    pub fn is_multicast(&self) -> bool {
        if self.is_v6 { self.bits >> 120 == 0xff } else { self.is_within(&[224, 0, 0, 0], 4) }
    }

    pub fn is_broadcast(&self) -> bool {
        self.is_within(&[255; 4], 32)
    }

    pub fn is_bonjour(&self) -> bool {
        const V6: u128 = (0xff02 << 112) | 0xfb;
        if self.is_v6 { self.bits == V6 } else { self.is_within(&[224, 0, 0, 251], 32) }
    }

    pub fn is_local_network(&self) -> bool {
        let is_private = if self.is_v6 {
            self.bits >> 121 == 0xfc >> 1
        } else {
            self.is_within(&[10, 0, 0, 0], 8) || self.is_within(&[172, 16, 0, 0], 12) || self.is_within(&[192, 168, 0, 0], 16)
        };
        is_private || self.is_loopback() || self.is_link_local() || self.is_multicast() || self.is_broadcast()
    }
}

struct Range {
    is_v6: bool,
    network: u128,
    prefix: u32,
    ranked: u32,
    place: Place,
}

#[derive(Default)]
struct Table {
    slots: Vec<Place>,
    count: usize,
}

#[derive(Default)]
pub struct Index {
    lists: Vec<Arc<Names>>,
    aliases: Names,
    alias_places: Vec<Place>,
    hosts: Table,
    domains: Table,
    v4: Vec<(u32, Place)>,
    v6: Vec<(u128, Place)>,
    ranges: Vec<Range>,
    hasher: RandomState,
}

impl Index {
    fn name(&self, place: Place, kind: u8) -> &[u8] {
        if place.list == ALIAS {
            return self.aliases.get(place.entry as usize).map_or(&[], |(text, _)| text);
        }
        let text = self.lists.get(place.list as usize).and_then(|l| l.get(place.entry as usize)).map_or(&[][..], |(text, _)| text);
        if kind == DOMAIN { text.get(WILDCARD..).unwrap_or(&[]) } else { text }
    }

    fn table(&self, kind: u8) -> &Table {
        if kind == DOMAIN { &self.domains } else { &self.hosts }
    }

    fn table_mut(&mut self, kind: u8) -> &mut Table {
        if kind == DOMAIN { &mut self.domains } else { &mut self.hosts }
    }

    fn resolved(&self, place: Place) -> Place {
        if place.list == ALIAS { self.alias_places.get(place.entry as usize).copied().unwrap_or(EMPTY) } else { place }
    }

    fn slot(&self, name: &[u8], kind: u8) -> Option<usize> {
        let slots = &self.table(kind).slots;
        let mask = slots.len().checked_sub(1)?;
        let mut at = self.hasher.hash_one(name) as usize & mask;
        for _ in 0..slots.len() {
            let place = *slots.get(at)?;
            if place == EMPTY || self.name(place, kind) == name {
                return Some(at);
            }
            at = at.wrapping_add(1) & mask;
        }
        None
    }

    fn reserve(&mut self, kind: u8, more: usize) {
        let table = self.table(kind);
        let needed = table.count.saturating_add(more).saturating_mul(4).div_ceil(3).saturating_add(1).next_power_of_two();
        if needed <= table.slots.len() {
            return;
        }
        let former = std::mem::replace(&mut self.table_mut(kind).slots, vec![EMPTY; needed]);
        for place in former.into_iter().filter(|p| *p != EMPTY) {
            if let Some(at) = self.slot(self.name(place, kind), kind) {
                if let Some(slot) = self.table_mut(kind).slots.get_mut(at) {
                    *slot = place;
                }
            }
        }
    }

    fn insert(&mut self, place: Place, kind: u8) {
        let name = self.name(place, kind);
        if name.is_empty() {
            return;
        }
        let Some(at) = self.slot(name, kind) else { return };
        let Some(former) = self.table(kind).slots.get(at).copied() else { return };
        if former != EMPTY && self.resolved(former) <= self.resolved(place) {
            return;
        }
        let table = self.table_mut(kind);
        if let Some(slot) = table.slots.get_mut(at) {
            *slot = place;
        }
        if former == EMPTY {
            table.count = table.count.saturating_add(1);
        }
    }

    pub fn add_list(&mut self, names: Arc<Names>) {
        let Ok(list) = u32::try_from(self.lists.len()) else { return };
        let entries = || (0..names.len()).filter_map(|i| u32::try_from(i).ok()).filter_map(|i| names.get(i as usize).map(|(text, kind)| (i, text, kind)));
        for kind in [HOST, DOMAIN] {
            self.reserve(kind, entries().filter(|e| e.2 == kind).count());
        }
        self.lists.push(Arc::clone(&names));
        for (entry, text, kind) in entries() {
            let place = Place { list, entry };
            match kind {
                HOST | DOMAIN => self.insert(place, kind),
                IP => self.insert_address(Address::parse(text), place),
                CIDR => self.ranges.extend(Self::range(text, place)),
                _ => {}
            }
        }
    }

    fn range(text: &[u8], place: Place) -> Option<Range> {
        let slash = text.iter().position(|b| *b == b'/')?;
        let address = Address::parse(text.get(..slash)?)?;
        let prefix = std::str::from_utf8(text.get(slash.checked_add(1)?..)?).ok()?.parse().ok()?;
        Some(Range { is_v6: address.is_v6, network: address.network(prefix)?, prefix, ranked: address.ranked(prefix), place })
    }

    pub fn add_alias(&mut self, list: u32, entry: u32, host: &[u8]) {
        let Ok(alias) = u32::try_from(self.aliases.len()) else { return };
        self.aliases.add(host, HOST);
        self.alias_places.push(Place { list, entry });
        self.reserve(HOST, 1);
        self.insert(Place { list: ALIAS, entry: alias }, HOST);
    }

    pub fn add_address(&mut self, list: u32, entry: u32, bytes: &[u8]) {
        self.insert_address(Address::from_bytes(bytes), Place { list, entry });
    }

    fn insert_address(&mut self, address: Option<Address>, place: Place) {
        match address {
            Some(Address { is_v6: true, bits }) => self.v6.push((bits, place)),
            Some(Address { is_v6: false, bits }) => self.v4.extend(u32::try_from(bits).ok().map(|bits| (bits, place))),
            None => {}
        }
    }

    pub fn finish(&mut self) {
        first_of_each(&mut self.v4);
        first_of_each(&mut self.v6);
        self.ranges.sort_by_key(|r| r.place);
        self.ranges.shrink_to_fit();
    }

    pub fn holds(&self) -> (bool, bool) {
        (self.hosts.count > 0 || self.domains.count > 0, !self.v4.is_empty() || !self.v6.is_empty() || !self.ranges.is_empty())
    }

    fn named(&self, name: &[u8], kind: u8, detail: u32) -> Option<Found> {
        let place = self.table(kind).slots.get(self.slot(name, kind)?).copied().filter(|p| *p != EMPTY)?;
        let Place { list, entry } = self.resolved(place);
        Some(Found { list, entry, kind, detail })
    }

    pub fn best(&self, host: Option<&[u8]>, address: Option<Address>, is_wanted: impl Fn(u32) -> bool, place: Option<&dyn Fn(u32) -> u32>) -> Option<Found> {
        let mut best: Option<Found> = None;
        self.find(host.unwrap_or(&[]), address.filter(|a| host.is_none() || !is_shared(*a)), &mut |found| {
            let is_better = |best: Found| place.map_or_else(|| found.rank() > best.rank(), |place| place(found.list) < place(best.list));
            if is_wanted(found.list) && best.is_none_or(is_better) {
                best = Some(found);
            }
        });
        best
    }

    pub fn find(&self, host: &[u8], address: Option<Address>, give: &mut impl FnMut(Found)) {
        if !host.is_empty() {
            self.named(host, HOST, 0).into_iter().for_each(&mut *give);
            if self.domains.count > 0 {
                self.find_domains(host, give);
            }
        }
        for address in address.into_iter().flat_map(Address::and_behind_nat64) {
            let place = if address.is_v6 { place_of(&self.v6, address.bits) } else { u32::try_from(address.bits).ok().and_then(|bits| place_of(&self.v4, bits)) };
            place.map(|p| Found { list: p.list, entry: p.entry, kind: IP, detail: 0 }).into_iter().for_each(&mut *give);
            self.ranges.iter().filter(|r| r.is_v6 == address.is_v6 && address.network(r.prefix) == Some(r.network))
                .map(|r| Found { list: r.place.list, entry: r.place.entry, kind: CIDR, detail: r.ranked }).for_each(&mut *give);
        }
    }

    fn find_domains(&self, host: &[u8], give: &mut impl FnMut(Found)) {
        let is_label = |label: &&[u8]| !label.is_empty();
        let count = host.split(|b| *b == b'.').filter(is_label).count();
        let dots = host.iter().filter(|b| **b == b'.').count();
        let joined;
        let mut rest = if dots.saturating_add(1) == count {
            host
        } else {
            joined = host.split(|b| *b == b'.').filter(is_label).collect::<Vec<_>>().join(&b'.');
            &joined
        };
        for labels in (2..=count).rev() {
            self.named(rest, DOMAIN, u32::try_from(labels).unwrap_or(u32::MAX)).into_iter().for_each(&mut *give);
            rest = rest.iter().position(|b| *b == b'.').and_then(|dot| rest.get(dot.checked_add(1)?..)).unwrap_or(&[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[(&str, u8)]) -> Arc<Names> {
        let mut names = Names::default();
        for (text, kind) in entries {
            names.add(text.as_bytes(), *kind);
        }
        Arc::new(names)
    }

    fn index(lists: &[Arc<Names>]) -> Index {
        let mut index = Index::default();
        for list in lists {
            index.add_list(Arc::clone(list));
        }
        index.finish();
        index
    }

    fn find(index: &Index, host: &str, address: &[u8]) -> Vec<(u32, u32, u8, u32)> {
        let mut found = Vec::new();
        index.find(host.as_bytes(), Address::from_bytes(address), &mut |f| found.push((f.list, f.entry, f.kind, f.detail)));
        found
    }

    #[test]
    fn knows_entries_written_as_they_are_stored() {
        let long = "a".repeat(64);
        for (text, kind) in [
            ("ads.example", Some(HOST)), ("localhost", Some(HOST)), ("x_y-1.test", Some(HOST)), ("*.ads.example", Some(DOMAIN)), ("192.0.2.1", Some(IP)),
            ("", None), ("*.com", None), ("*.", None), ("Ads.example", None), ("ads.example.", None), ("a..b", None), ("-a.test", None), ("a-.test", None),
            (" a.test", None), ("1.2.3", None), ("1.2.3.4.5", None), ("192.0.2.0/24", None), ("::1", None), ("http://a.test/", None), ("żółw.test", None), (&long, None),
        ] {
            assert_eq!(plain_kind(text.as_bytes()), kind, "{text}");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_from_bytes_is_canonicalized_to_ipv4() {
        let mapped = |v4: [u8; 4]| {
            let mut bytes = [0u8; 16];
            bytes[10] = 0xff;
            bytes[11] = 0xff;
            bytes[12..].copy_from_slice(&v4);
            bytes
        };
        for v4 in [[127, 0, 0, 1], [192, 0, 2, 1]] {
            assert_eq!(Address::from_bytes(&mapped(v4)), Address::from_bytes(&v4));
            let address = Address::from_bytes(&mapped(v4)).unwrap();
            assert!(!address.is_v6());
        }
        assert!(Address::from_bytes(&mapped([127, 0, 0, 1])).unwrap().is_loopback());
        let i = index(&[list(&[("192.0.2.0/24", CIDR), ("127.0.0.0/8", CIDR)])]);
        assert_eq!(find(&i, "", &mapped([192, 0, 2, 1])), [(0, 0, CIDR, 24)]);
        assert_eq!(find(&i, "", &mapped([127, 0, 0, 1])), [(0, 1, CIDR, 8)]);
        assert_eq!(find(&i, "", &mapped([192, 0, 2, 1])), find(&i, "", &[192, 0, 2, 1]));
    }

    #[test]
    fn finds_the_host_and_every_domain_it_is_in() {
        let i = index(&[list(&[("*.example.com", DOMAIN), ("ads.example.com", HOST)]), list(&[("*.ads.example.com", DOMAIN), ("*.com.pl", DOMAIN)])]);
        assert_eq!(find(&i, "ads.example.com", b""), [(0, 1, HOST, 0), (1, 0, DOMAIN, 3), (0, 0, DOMAIN, 2)]);
        assert_eq!(find(&i, "a.b.example.com", b""), [(0, 0, DOMAIN, 2)]);
        assert_eq!(find(&i, "x..ads.example.com", b""), [(1, 0, DOMAIN, 3), (0, 0, DOMAIN, 2)]);
        for name in ["", ".", "com", "badexample.com", "example.com.evil.test"] {
            assert!(find(&i, name, b"").is_empty(), "{name}");
        }
    }

    #[test]
    fn the_first_entry_with_a_name_wins_also_over_the_host_of_a_url() {
        let mut i = Index::default();
        i.add_list(list(&[("http://a.test/x", 4), ("b.test", HOST)]));
        i.add_list(list(&[("a.test", HOST), ("http://b.test/y", 4)]));
        i.add_alias(0, 0, b"a.test");
        i.add_alias(1, 1, b"b.test");
        i.finish();
        assert_eq!(find(&i, "a.test", b""), [(0, 0, HOST, 0)]);
        assert_eq!(find(&i, "b.test", b""), [(0, 1, HOST, 0)]);
    }

    #[test]
    fn finds_addresses_and_ranges_of_the_same_family() {
        let i = index(&[list(&[("192.0.2.7", IP), ("192.0.2.0/24", CIDR), ("0.0.0.0/0", CIDR), ("2001:db8::/32", CIDR), ("2001:db8::1", IP), ("192.0.2.7", IP)])]);
        assert_eq!(find(&i, "", &[192, 0, 2, 7]), [(0, 0, IP, 0), (0, 1, CIDR, 24), (0, 2, CIDR, 0)]);
        assert_eq!(find(&i, "", &[8, 8, 8, 8]), [(0, 2, CIDR, 0)]);
        let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert_eq!(find(&i, "", &v6), [(0, 4, IP, 0), (0, 3, CIDR, 32)]);
        assert!(find(&i, "", &[1, 2, 3]).is_empty());
    }

    #[test]
    fn finds_the_server_behind_nat64() {
        let i = index(&[list(&[("192.0.2.7", IP), ("192.0.2.0/24", CIDR), ("64:ff9b::/96", CIDR), ("10.0.0.0/8", CIDR)])]);
        let ask = |text: &str| find(&i, "", &text.parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(ask("64:ff9b::192.0.2.7"), [(0, 2, CIDR, 0), (0, 0, IP, 0), (0, 1, CIDR, 24)]);
        assert_eq!(ask("64:ff9b::10.0.0.1"), [(0, 2, CIDR, 0)]);
        assert!(ask("64:ff9b:1::192.0.2.7").is_empty());
    }

    #[test]
    fn an_ipv4_range_covers_the_nat64_addresses_of_its_public_servers() {
        let covers = |range: &str, prefix, other: &str, longer| {
            let [range, other] = [range, other].map(|text| Address::parse(text.as_bytes()).unwrap());
            range.covers_nat64(prefix, other, longer)
        };
        assert!(covers("8.8.8.0", 24, "64:ff9b::8.8.8.8", 128) && covers("8.8.0.0", 16, "64:ff9b::8.8.8.0", 120) && covers("0.0.0.0", 0, "64:ff9b::8.8.0.0", 112));
        for (range, prefix, other, longer) in [
            ("8.8.8.0", 24, "64:ff9b::8.8.9.8", 128), ("8.8.8.0", 24, "64:ff9b::8.8.8.0", 119), ("10.0.0.0", 8, "64:ff9b::10.0.0.1", 128),
            ("0.0.0.0", 0, "64:ff9b::", 96), ("0.0.0.0", 0, "::", 0), ("0.0.0.0", 0, "2001:db8::8.8.8.8", 128), ("64:ff9b::", 96, "64:ff9b::8.8.8.8", 128),
        ] {
            assert!(!covers(range, prefix, other, longer), "{range}/{prefix} {other}/{longer}");
        }
    }

    #[test]
    fn the_narrowest_entry_or_the_first_list_wins() {
        let i = index(&[list(&[("*.example.com", DOMAIN), ("0.0.0.0/0", CIDR)]), list(&[]), list(&[("ads.example.com", HOST), ("185.199.111.153", IP)])]);
        let best = |host: Option<&str>, address: &[u8], wanted: fn(u32) -> bool, places: Option<[u32; 3]>| {
            let place = |list: u32| places.unwrap()[list as usize];
            i.best(host.map(str::as_bytes), Address::from_bytes(address), wanted, places.is_some().then_some(&place as &dyn Fn(u32) -> u32)).map(|f| (f.list, f.kind))
        };
        assert_eq!(best(Some("ads.example.com"), b"", |_| true, None), Some((2, HOST)));
        assert_eq!(best(Some("ads.example.com"), b"", |list| list != 2, None), Some((0, DOMAIN)));
        assert_eq!(best(Some("ads.example.com"), b"", |_| true, Some([0, 1, 2])), Some((0, DOMAIN)));
        assert_eq!(best(Some("ads.example.com"), b"", |_| true, Some([7, 7, 7])), Some((2, HOST)));
        assert_eq!(best(Some("x.test"), &[185, 199, 111, 153], |_| true, None), None);
        assert_eq!(best(None, &[185, 199, 111, 153], |_| true, None), Some((2, IP)));
    }

    #[test]
    fn keeps_every_name_while_it_grows() {
        let names: Vec<String> = (0..20_000).map(|i| format!("h{i}.z{}.test", i % 97)).collect();
        let lists: Vec<_> = names.chunks(3_000).map(|c| list(&c.iter().map(|n| (n.as_str(), HOST)).collect::<Vec<_>>())).collect();
        let i = index(&lists);
        for (n, name) in names.iter().enumerate() {
            assert_eq!(find(&i, name, b""), [((n / 3_000) as u32, (n % 3_000) as u32, HOST, 0)]);
        }
        assert!(find(&i, "h20000.z1.test", b"").is_empty());
        assert_eq!([index(&[list(&[("a.test", HOST)])]).holds(), index(&[list(&[("1.1.1.1", IP)])]).holds()], [(true, false), (false, true)]);
        assert!(index(&[]).holds() == (false, false) && find(&index(&[]), "a.test", &[1, 1, 1, 1]).is_empty());
    }
}
