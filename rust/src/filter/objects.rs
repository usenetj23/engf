
use crate::address::{Ip, Range};
use crate::dns::{is_space, is_valid_name, lowered, normalize};
use crate::json::Value;
use crate::saved::text::trimmed;

const SERVICES: [(u16, &str); 107] = [
    (7, "echo"), (19, "chargen"), (20, "ftp-data"), (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (37, "time"), (43, "whois"), (53, "dns"),
    (67, "dhcp"), (68, "dhcp"), (69, "tftp"), (79, "finger"), (80, "http"), (88, "kerberos"), (110, "pop3"), (111, "rpcbind"), (113, "ident"),
    (119, "nntp"), (123, "ntp"), (135, "msrpc"), (137, "netbios-ns"), (138, "netbios-dgm"), (139, "netbios-ssn"), (143, "imap"), (161, "snmp"),
    (162, "snmp-trap"), (179, "bgp"), (389, "ldap"), (427, "slp"), (443, "https"), (445, "smb"), (464, "kpasswd"), (465, "smtps"), (500, "isakmp"),
    (514, "syslog"), (515, "lpd"), (520, "rip"), (543, "klogin"), (548, "afp"), (554, "rtsp"), (587, "submission"), (593, "http-rpc"), (631, "ipp"),
    (636, "ldaps"), (646, "ldp"), (853, "dns-over-tls"), (873, "rsync"), (989, "ftps-data"), (990, "ftps"), (993, "imaps"), (995, "pop3s"),
    (1080, "socks"), (1194, "openvpn"), (1433, "mssql"), (1521, "oracle"), (1701, "l2tp"), (1723, "pptp"), (1812, "radius"), (1813, "radius-acct"),
    (1883, "mqtt"), (2049, "nfs"), (2082, "cpanel"), (2181, "zookeeper"), (2375, "docker"), (2376, "docker-tls"), (3000, "dev-server"), (3128, "squid"),
    (3306, "mysql"), (3389, "rdp"), (3478, "stun"), (3689, "daap"), (4500, "ipsec-nat-t"), (4789, "vxlan"), (5004, "rtp"), (5060, "sip"), (5061, "sips"),
    (5222, "xmpp"), (5223, "apns"), (5228, "fcm"), (5353, "mdns"), (5355, "llmnr"), (5432, "postgres"), (5672, "amqp"), (5900, "vnc"),
    (5938, "teamviewer"), (6379, "redis"), (6443, "kubernetes-api"), (6667, "irc"), (6697, "ircs"), (7000, "afs"), (8000, "http-alt"), (8008, "http-alt"),
    (8080, "http-alt"), (8081, "http-alt"), (8443, "https-alt"), (8883, "mqtts"), (9000, "http-alt"), (9090, "prometheus"), (9200, "elasticsearch"),
    (9418, "git"), (11211, "memcached"), (27017, "mongodb"), (33434, "traceroute"), (51820, "wireguard"), (62078, "iphone-sync"),
];

pub enum Server {
    Host(String),
    Domain(String),
    Range(Range),
}

pub fn servers(entry: &str) -> Vec<Server> {
    let text = trimmed(entry).unwrap_or_default();
    if let Some(range) = Range::read(&text) {
        return vec![Server::Range(range)];
    }
    if let Some(ranges) = ranges(&text) {
        return ranges.map(Server::Range).collect();
    }
    let domain = text.strip_prefix("*.");
    let name = normalize(domain.unwrap_or(&text));
    if !is_valid_name(&name) || name.chars().all(|c| c.is_numeric() || matches!(c, '.' | '-')) {
        return Vec::new();
    }
    vec![if domain.is_some() { Server::Domain(name) } else { Server::Host(name) }]
}

pub const MOST_NETWORKS: usize = 16_000_000;

pub fn networks<'a>(entries: impl Iterator<Item = &'a str>) -> usize {
    let ends = entries.filter(|entry| entry.contains('-')).filter_map(|entry| ends(&trimmed(entry).unwrap_or_default()));
    ends.fold(0, |count, (first, last)| count.saturating_add(networks_between(number(&first), number(&last))))
}

fn networks_between(first: u128, last: u128) -> usize {
    let Some(top) = (first ^ last).checked_ilog2() else { return 1 };
    let middle = last.checked_shr(top).and_then(|high| high.checked_shl(top)).unwrap_or(last);
    let (before, after) = (middle.saturating_sub(first), last.saturating_sub(middle).saturating_add(1));
    if before == after && before.is_power_of_two() && before.checked_ilog2() == Some(top) {
        return 1;
    }
    before.count_ones().saturating_add(after.count_ones()) as usize
}

fn ends(text: &str) -> Option<(Ip, Ip)> {
    let mut parts = text.split('-').map(|part| part.trim_matches(is_space));
    let (first, last) = (Ip::read(parts.next()?)?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let alone = || {
        let [a, b, c, _] = first.bytes() else { return None };
        last.parse::<u8>().ok().and_then(|_| Ip::read(&format!("{a}.{b}.{c}.{last}")))
    };
    let last = Ip::read(last).or_else(alone).filter(|last| last.bytes().len() == first.bytes().len())?;
    (number(&first) <= number(&last)).then_some((first, last))
}

fn ranges(text: &str) -> Option<impl Iterator<Item = Range>> {
    let (first, last) = ends(text)?;
    let width = u32::try_from(first.bytes().len()).ok()?.checked_mul(8)?;
    let (first_number, end, length) = (number(&first), number(&last), first.bytes().len());
    let mut following = Some(first_number);
    Some(std::iter::from_fn(move || {
        let next = following.take()?;
        let top = |bits: u32| next | 1u128.checked_shl(bits).map_or(u128::MAX, |one| one.wrapping_sub(1));
        let mut bits = 0u32;
        while bits < width && next.checked_shr(bits).is_none_or(|rest| rest & 1 == 0) && top(bits.saturating_add(1)) <= end {
            bits = bits.saturating_add(1);
        }
        following = top(bits).checked_add(1).filter(|next| *next <= end);
        Some(Range { network: address(next, length)?, prefix: u8::try_from(width.checked_sub(bits)?).ok()? })
    }))
}

fn number(ip: &Ip) -> u128 {
    ip.bytes().iter().fold(0, |number, byte| number << 8 | u128::from(*byte))
}

fn address(number: u128, length: usize) -> Option<Ip> {
    let bytes = number.to_be_bytes();
    Ip::from_bytes(bytes.get(bytes.len().checked_sub(length)?..)?)
}

pub type Ports = (u16, u16, u8);

pub fn ports(entry: &str) -> Vec<Ports> {
    let entry = lowered(entry);
    let (mut transport, mut spec) = (0, None);
    for part in entry.split([':', '/', ' ']).filter(|part| !part.is_empty()) {
        match part {
            "tcp" => transport = 1,
            "udp" => transport = 2,
            _ if spec.is_none() => spec = Some(part),
            _ => return Vec::new(),
        }
    }
    let Some(spec) = spec else { return Vec::new() };
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0);
    if let Some(port) = port(spec) {
        return vec![(port, port, transport)];
    }
    if let Some((low, high)) = spec.split_once('-').and_then(|(low, high)| Some((port(low)?, port(high)?))).filter(|(low, high)| low <= high) {
        return vec![(low, high, transport)];
    }
    SERVICES.iter().filter(|(_, name)| *name == spec).map(|(port, _)| (*port, *port, transport)).collect()
}

const WINDOW: i64 = 2_048;
const LONGEST: usize = 64;
pub const MOST_PATTERNS: usize = 8;

#[derive(Clone, Debug, PartialEq)]
pub enum Fault {
    TooLong,
    Empty,
    Odd,
    NoByte(String),
    OnlyGaps,
    Offset(i64, i64),
    End(i64, i64),
    NotCanonical,
}

pub fn fault(pattern: &Value) -> Option<Fault> {
    let text = pattern.text_at("hex").unwrap_or_default();
    if text.len() > LONGEST.saturating_mul(3) {
        return Some(Fault::TooLong);
    }
    let digits: Vec<char> = text.chars().filter(|c| !is_space(*c)).collect();
    if digits.is_empty() {
        return Some(Fault::Empty);
    }
    let (pairs, []) = digits.as_chunks::<2>() else { return Some(Fault::Odd) };
    if let Some(pair) = pairs.iter().find(|pair| **pair != ['?', '?'] && !pair.iter().all(char::is_ascii_hexdigit)) {
        return Some(Fault::NoByte(pair.iter().collect()));
    }
    if pairs.len() > LONGEST {
        return Some(Fault::TooLong);
    }
    if pairs.iter().all(|pair| *pair == ['?', '?']) {
        return Some(Fault::OnlyGaps);
    }
    let count = i64::try_from(pairs.len()).unwrap_or(WINDOW);
    let last = WINDOW.saturating_sub(count);
    let whole = |name| pattern.get(name).and_then(Value::whole);
    let (offset, end) = (whole("offset").unwrap_or(0), whole("offsetEnd"));
    if !(0..=last).contains(&offset) {
        return Some(Fault::Offset(last, count));
    }
    if end.is_some_and(|end| !(offset..=last).contains(&end)) {
        return Some(Fault::End(offset, last));
    }
    let canonical = pairs.iter().map(|pair| pair.iter().collect::<String>().to_ascii_uppercase()).collect::<Vec<_>>().join(" ");
    (canonical != text || end == Some(offset)).then_some(Fault::NotCanonical)
}

pub fn has_patterns(group: &Value) -> bool {
    let patterns = group.get("patterns").map(Value::list).unwrap_or_default();
    group.text_at("kind") == Some("application") && (1..=MOST_PATTERNS).contains(&patterns.len()) && patterns.iter().all(|pattern| fault(pattern).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(entry: &str) -> Vec<String> {
        let server = |server| match server {
            Server::Host(name) => name,
            Server::Domain(name) => format!("*.{name}"),
            Server::Range(range) => format!("{}/{}", range.network.write(), range.prefix),
        };
        servers(entry).into_iter().map(server).collect()
    }

    #[test]
    fn a_range_is_as_many_networks_as_it_takes() {
        assert_eq!(written("192.0.2.10-20"), ["192.0.2.10/31", "192.0.2.12/30", "192.0.2.16/30", "192.0.2.20/32"]);
        assert_eq!(written("0.0.0.0 - 255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(written("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ["::/0"]);
        assert_eq!(written("::fffe-::1:1"), ["::fffe/127", "::0.1.0.0/127"]);
        for none in ["192.0.2.20-10", "192.0.2.1-::1", "192.0.2.1-256", "192.0.2.1-2-3", "192.0.2.1-", "1.2.3", "", "-"] {
            assert_eq!(written(none), [""; 0], "{none}");
        }
    }

    #[test]
    fn networks_are_counted_as_they_are_made() {
        let count = |text: &str| networks([text].into_iter());
        for first in 0..20 {
            for last in first..20 {
                let text = format!("192.0.2.{first}-{last}");
                assert_eq!(count(&text), written(&text).len(), "{text}");
            }
        }
        for text in ["0.0.0.0-255.255.255.255", "0.0.0.1-255.255.255.254", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "7fff::-8000::", "::-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::5-::5"] {
            assert_eq!(count(text), written(text).len(), "{text}");
        }
        assert_eq!((count("192.0.2.9-1"), count("x-y.example"), count("192.0.2.1")), (0, 0, 0));
    }

    #[test]
    fn names_and_domains() {
        assert_eq!(written(" A.Example. \n"), ["a.example"]);
        assert_eq!(written("*.a.example"), ["*.a.example"]);
        assert_eq!(written("10.0.0.7/8"), ["10.0.0.0/8"]);
        assert!(written("a b").is_empty());
    }

    #[test]
    fn ports_by_number_range_and_name() {
        assert_eq!(ports("443"), [(443, 443, 0)]);
        assert_eq!(ports("TCP:8000-8100"), [(8000, 8100, 1)]);
        assert_eq!(ports("dhcp/udp"), [(67, 67, 2), (68, 68, 2)]);
        for none in ["", "tcp", "0", "65536", "9-8", "1-2-3", "80 443", "nothing"] {
            assert_eq!(ports(none), [], "{none}");
        }
        assert!(SERVICES.is_sorted_by_key(|(port, _)| port));
    }

    #[test]
    fn patterns_are_refused_for_what_is_wrong() {
        let of = |hex: &str, more: &str| fault(&Value::read_saved(format!(r#"{{"hex":"{hex}"{more}}}"#).as_bytes()).unwrap());
        assert_eq!(of("16 ?? 0A", ""), None);
        assert_eq!(of("16 ?? 0A", r#","offset":3,"offsetEnd":2045"#), None);
        assert_eq!(of("16 ?? 0A", r#","offset":3,"offsetEnd":2046"#), Some(Fault::End(3, 2045)));
        assert_eq!(of("16 ?? 0A", r#","offset":2046"#), Some(Fault::Offset(2045, 3)));
        assert_eq!(of("16", r#","offset":3,"offsetEnd":3"#), Some(Fault::NotCanonical));
        assert_eq!(of("16 0a", ""), Some(Fault::NotCanonical));
        assert_eq!(of(" ", ""), Some(Fault::Empty));
        assert_eq!(of("1", ""), Some(Fault::Odd));
        assert_eq!(of("1?", ""), Some(Fault::NoByte("1?".into())));
        assert_eq!(of("????", ""), Some(Fault::OnlyGaps));
        assert_eq!(of(&"AA".repeat(65), ""), Some(Fault::TooLong));
        assert_eq!(of(&"A".repeat(193), ""), Some(Fault::TooLong));
    }
}
