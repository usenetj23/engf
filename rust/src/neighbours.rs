
use crate::address::{Ip, Range};
use crate::wire::Writer;
use std::collections::HashSet;

const MAXIMUM_ENTRIES: usize = 4096;

const HEADER_BYTES: usize = 92;
const INDEX: usize = 4;
const FLAGS: usize = 8;
const ADDRESSES: usize = 12;
const EXPIRY: usize = 48;
const VERSION: u8 = 5;
const IS_LOCAL: u32 = 0x20_0000;
const DESTINATION: usize = 0;
const GATEWAY: usize = 1;
const MOST_ADDRESSES: usize = 8;

const FAMILY_IPV4: u8 = 2;
const FAMILY_LINK: u8 = 18;
const FAMILY_IPV6: u8 = 30;

#[derive(Debug, PartialEq)]
pub struct Neighbour {
    pub ip: Ip,
    pub mac: Option<[u8; 6]>,
    pub interface: u16,
    pub is_permanent: bool,
}

pub fn read(mut table: &[u8], own: &[Ip]) -> Vec<Neighbour> {
    let mut found = Vec::new();
    while found.len() < MAXIMUM_ENTRIES {
        let Some(length) = table.first_chunk().map(|size| usize::from(u16::from_ne_bytes(*size))) else { break };
        let Some((message, rest)) = table.split_at_checked(length) else { break };
        let Some((header, body)) = message.split_at_checked(HEADER_BYTES) else { break };
        if header.get(2) != Some(&VERSION) {
            break;
        }
        table = rest;
        found.extend(entry(header, body).filter(|entry| !own.contains(&entry.ip)));
    }
    found
}

fn entry(header: &[u8], mut body: &[u8]) -> Option<Neighbour> {
    let word = |at: usize| header.get(at..)?.first_chunk().map(|bytes| u32::from_ne_bytes(*bytes));
    let present = word(ADDRESSES)?;
    let mut addresses: [Option<&[u8]>; 2] = [None; 2];
    for place in (0..MOST_ADDRESSES).filter(|place| present >> place & 1 == 1) {
        let Some(length) = body.first().map(|length| usize::from(*length)) else { break };
        let Some(address) = body.get(..length) else { break };
        if let Some(slot) = addresses.get_mut(place) {
            *slot = Some(address);
        }
        body = body.get(length.max(1).next_multiple_of(4)..).unwrap_or_default();
    }
    let ip = socket_address(addresses.get(DESTINATION).copied().flatten()?)?;
    let is_fixed = ip.bytes().len() == 4 && word(EXPIRY)? == 0;
    Some(Neighbour {
        ip,
        mac: addresses.get(GATEWAY).copied().flatten().and_then(hardware_address),
        interface: header.get(INDEX..)?.first_chunk().map(|bytes| u16::from_ne_bytes(*bytes))?,
        is_permanent: word(FLAGS)? & IS_LOCAL != 0 || is_fixed,
    })
}

pub fn socket_address(bytes: &[u8]) -> Option<Ip> {
    match *bytes.get(1)? {
        FAMILY_IPV4 => Ip::from_bytes(bytes.get(4..8)?),
        FAMILY_IPV6 => {
            let mut address: [u8; 16] = *bytes.get(8..)?.first_chunk()?;
            if let [0xfe, second, a, b, ..] = &mut address {
                if *second & 0xc0 == 0x80 {
                    (*a, *b) = (0, 0);
                }
            }
            Ip::from_bytes(&address)
        }
        _ => None,
    }
}

fn hardware_address(bytes: &[u8]) -> Option<[u8; 6]> {
    let [_, FAMILY_LINK, _, _, _, name, 6, _, data @ ..] = bytes else { return None };
    data.get(usize::from(*name)..)?.first_chunk().copied()
}

pub fn write(found: &[Neighbour]) -> Vec<u8> {
    let mut w = Writer::default();
    w.list(found, |w, entry| {
        w.text(&entry.ip.write());
        w.optional_text(entry.mac.map(|mac| mac.map(|b| format!("{b:02X}")).join(":")));
        w.count(entry.interface.into());
        w.flag(entry.is_permanent);
    });
    w.bytes
}

const LEAST_PREFIX: u8 = 22;
const MOST_HOSTS: usize = 2046;

#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    pub hosts: Vec<String>,
    pub skipped: Vec<String>,
}

fn name(range: &Range) -> String {
    let network = range.network.write();
    if range.prefix == 32 { network } else { format!("{network}/{}", range.prefix) }
}

fn is_private(ip: &Ip) -> bool {
    matches!(ip.bytes(), [10, _, _, _] | [172, 16..=31, _, _] | [192, 168, _, _])
}

pub fn plan(blocks: &[Range], attached: &[Range]) -> Plan {
    let mut subnets: Vec<&Range> = attached.iter().filter(|subnet| is_private(&subnet.network)).collect();
    subnets.sort_by_cached_key(|subnet| name(subnet));
    let holds = |outer: &Range, inner: &Range| outer.prefix <= inner.prefix && outer.contains(&inner.network);
    let inside = blocks.iter().filter(|block| subnets.iter().any(|subnet| holds(subnet, block)));
    let mut plan = Plan::default();
    let mut scanned: Vec<&Range> = Vec::new();
    let mut seen = HashSet::new();
    for block in subnets.iter().copied().chain(inside) {
        if block.prefix < LEAST_PREFIX || scanned.iter().any(|done| holds(done, block)) {
            continue;
        }
        let Some(first) = block.network.bytes().first_chunk().map(|bytes| u32::from_be_bytes(*bytes)) else { continue };
        let size = 1_u32 << 32_u8.saturating_sub(block.prefix);
        let hosts = if size > 2 { 1..size.saturating_sub(1) } else { 0..size };
        if plan.hosts.len().saturating_add(size as usize) > MOST_HOSTS.saturating_add(2) {
            continue;
        }
        scanned.push(block);
        for host in hosts.filter_map(|offset| Ip::from_bytes(&first.checked_add(offset)?.to_be_bytes())) {
            if seen.insert(host.bytes().to_vec()) {
                plan.hosts.push(host.write());
            }
        }
    }
    plan.skipped = subnets.into_iter().filter(|subnet| !scanned.contains(subnet)).map(name).collect();
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(addresses: &[&[u8]], expiry: u32, flags: u32) -> Vec<u8> {
        let mut m = vec![0; HEADER_BYTES];
        m[2] = VERSION;
        m[INDEX..6].copy_from_slice(&4_u16.to_ne_bytes());
        m[FLAGS..12].copy_from_slice(&flags.to_ne_bytes());
        m[ADDRESSES..16].copy_from_slice(&((1_u32 << addresses.len()) - 1).to_ne_bytes());
        m[EXPIRY..52].copy_from_slice(&expiry.to_ne_bytes());
        for address in addresses {
            m.extend_from_slice(address);
            m.resize(m.len().next_multiple_of(4), 0);
        }
        let length = u16::try_from(m.len()).unwrap();
        m[..2].copy_from_slice(&length.to_ne_bytes());
        m
    }

    const V4: [u8; 16] = [16, 2, 0, 0, 192, 168, 1, 7, 0, 0, 0, 0, 0, 0, 0, 0];
    const LINK: [u8; 17] = [17, 18, 4, 0, 6, 3, 6, 0, b'e', b'n', b'0', 0x3c, 0x84, 0x6a, 1, 2, 3];

    fn ip(text: &str) -> Ip {
        Ip::read(text).unwrap()
    }

    #[test]
    fn an_entry_has_an_address_a_mac_and_an_interface() {
        let found = read(&message(&[&V4, &LINK], 9, 0), &[]);
        assert_eq!(found, [Neighbour { ip: ip("192.168.1.7"), mac: Some([0x3c, 0x84, 0x6a, 1, 2, 3]), interface: 4, is_permanent: false }]);
        assert!(read(&message(&[&V4, &LINK], 0, 0), &[])[0].is_permanent);
        assert!(read(&message(&[&V4, &LINK], 9, IS_LOCAL), &[])[0].is_permanent);
        assert!(read(&message(&[&V4, &LINK], 9, 0), &[ip("192.168.1.7")]).is_empty());
        let mut unresolved = LINK;
        unresolved[6] = 0;
        assert_eq!(read(&message(&[&V4, &unresolved], 9, 0), &[])[0].mac, None);
    }

    #[test]
    fn a_link_local_address_loses_the_interface_the_kernel_wrote_in() {
        let mut v6 = [0; 28];
        (v6[0], v6[1], v6[8], v6[9], v6[11], v6[23]) = (28, 30, 0xfe, 0x80, 4, 1);
        let found = read(&message(&[&v6, &LINK], 0, 0), &[]);
        assert_eq!((found[0].ip, found[0].is_permanent), (ip("fe80::1"), false));
        (v6[8], v6[9]) = (0x20, 0x01);
        assert_eq!(read(&message(&[&v6, &LINK], 0, 0), &[])[0].ip, ip("2001:4::1"));
        (v6[8], v6[9]) = (0xfe, 0xc0);
        assert_eq!(read(&message(&[&v6, &LINK], 0, 0), &[])[0].ip, ip("fec0:4::1"));
    }

    #[test]
    fn a_table_that_does_not_fit_ends_there() {
        let whole = message(&[&V4, &LINK], 9, 0);
        let two = [whole.clone(), whole.clone()].concat();
        for end in 0..two.len() {
            assert_eq!(read(&two[..end], &[]).len(), usize::from(end >= whole.len()), "{end}");
        }
        let mut old = two.clone();
        old[2] = 4;
        assert!(read(&old, &[]).is_empty());
        let mut tiny = two;
        tiny[..2].copy_from_slice(&3_u16.to_ne_bytes());
        assert!(read(&tiny, &[]).is_empty());
        let mut long = whole;
        long[HEADER_BYTES] = 200;
        assert!(read(&long, &[]).is_empty());
    }

    fn ranges(texts: &[&str]) -> Vec<Range> {
        texts.iter().map(|text| Range::read(text).unwrap()).collect()
    }

    #[test]
    fn a_scan_stays_on_the_private_subnets_attached() {
        let own = ranges(&["192.168.1.0/24", "203.0.113.0/24", "fd00::/64"]);
        let found = plan(&ranges(&["10.0.0.0/24", "192.168.1.8/29"]), &own);
        assert_eq!((found.hosts.len(), found.hosts[0].as_str(), found.hosts[253].as_str()), (254, "192.168.1.1", "192.168.1.254"));
        assert!(found.skipped.is_empty());
        let around = plan(&ranges(&["10.0.0.0/23"]), &ranges(&["10.0.0.0/24", "172.32.0.0/30"]));
        assert_eq!((around.hosts.len(), around.skipped.len()), (254, 0));
        assert_eq!(plan(&[], &ranges(&["172.31.0.0/30"])).hosts.len(), 2);
    }

    #[test]
    fn a_block_narrows_a_subnet_too_large_to_scan() {
        let found = plan(&ranges(&["172.16.5.0/30", "172.16.5.4/31", "172.16.5.9"]), &ranges(&["172.16.0.0/16"]));
        assert_eq!(found.hosts, ["172.16.5.1", "172.16.5.2", "172.16.5.4", "172.16.5.5", "172.16.5.9"]);
        assert_eq!(found.skipped, ["172.16.0.0/16"]);
        let overlapping = plan(&ranges(&["172.16.5.4/30", "172.16.5.0/29"]), &ranges(&["172.16.0.0/16"]));
        assert_eq!(overlapping.hosts, [5, 6, 1, 2, 3, 4].map(|host| format!("172.16.5.{host}")));
    }

    #[test]
    fn no_more_hosts_than_the_total() {
        let found = plan(&[], &ranges(&["10.0.0.0/22", "10.0.4.0/22", "10.0.8.0/22", "10.1.0.0/21"]));
        assert_eq!((found.hosts.len(), found.skipped), (2044, vec!["10.0.8.0/22".to_owned(), "10.1.0.0/21".to_owned()]));
        assert!(plan(&[], &ranges(&["10.1.0.0/21"])).hosts.is_empty());
    }
}
