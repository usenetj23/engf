
use crate::address::{Ip, BROADCAST, LINK_LOCAL, LOOPBACK, MULTICAST};
use crate::dns::{is_valid_name, lowered, normalize};
use std::collections::{HashMap, HashSet};

const DNS: u16 = 53;
const DNS_OVER_TLS: u16 = 853;
const MOST_ADDRESSES: usize = 4;
const LONGEST_HOST: usize = 253;
const LONGEST_URL: usize = 2_048;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Plain = 0,
    Tls = 1,
    Https = 2,
    Quic = 3,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Line<'a> {
    pub transport: Transport,
    pub server: &'a str,
    pub port: u16,
    pub addresses: Vec<&'a str>,
}

fn after<'a>(text: &'a str, scheme: &str) -> Option<&'a str> {
    text.get(..scheme.len()).filter(|start| start.eq_ignore_ascii_case(scheme)).and_then(|_| text.get(scheme.len()..))
}

fn host_and_port(text: &str, usual: u16) -> Option<(&str, u16)> {
    let mut parts = text.split(':');
    let host = parts.next().filter(|host| !host.is_empty())?;
    let port = match parts.next() {
        Some(port) => port.parse().ok().filter(|port| *port != 0)?,
        None => usual,
    };
    parts.next().is_none().then_some((host, port))
}

pub fn read_line(text: &str) -> Option<Line<'_>> {
    let mut words = text.split_whitespace();
    let server = words.next()?;
    let addresses: Vec<&str> = words.collect();
    if after(server, "https://").is_some() {
        return Some(Line { transport: Transport::Https, server, port: 0, addresses });
    }
    if after(server, "http://").is_some() {
        return None;
    }
    let (transport, (host, port)) = match after(server, "quic://") {
        Some(rest) => (Transport::Quic, host_and_port(rest, DNS_OVER_TLS)?),
        None => {
            let found = host_and_port(server, DNS)?;
            (if found.1 == DNS_OVER_TLS { Transport::Tls } else { Transport::Plain }, found)
        }
    };
    (transport != Transport::Plain || addresses.is_empty()).then_some(Line { transport, server: host, port, addresses })
}

fn is_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= LONGEST_HOST && !host.contains(char::is_whitespace) && (Ip::read(host).is_some() || is_valid_name(host))
}

fn is_server_address(text: &str) -> bool {
    !text.contains('%') && Ip::read(text).is_some_and(|ip| ip.kind() & (LOOPBACK | LINK_LOCAL | MULTICAST | BROADCAST) == 0 && ip.bytes().iter().any(|b| *b != 0))
}

pub fn is_usable(transport: Transport, host: &str, port: u16, addresses: &[&str]) -> bool {
    let is_twice = |(place, address): (usize, &&str)| addresses.iter().take(place).any(|before| before == address);
    is_host(host) && (port != 0 || transport == Transport::Https) && addresses.len() <= MOST_ADDRESSES
        && addresses.iter().all(|address| is_server_address(address)) && !addresses.iter().enumerate().any(is_twice)
        && (addresses.is_empty() || Ip::read(host).is_none())
}

pub fn is_url(text: &str) -> bool {
    !text.contains(char::is_whitespace) && text.chars().count() <= LONGEST_URL
}

pub fn read_choice(line: &str, is_domain: bool) -> Option<(String, String)> {
    let mut words = line.split_whitespace();
    let key = words.next()?;
    let servers = words.collect::<Vec<_>>().join(" ");
    let key = if is_domain { Some(normalize(key)).filter(|key| is_valid_name(key))? } else { lowered(key) };
    (!servers.is_empty()).then_some((key, servers))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    Domain(usize),
    Application(usize),
    Configured,
    Original,
}

#[derive(Default)]
pub struct Routes {
    has_configured: bool,
    network_until: Option<f64>,
    server_names: HashSet<String>,
    domains: HashMap<String, usize>,
    applications: HashMap<String, usize>,
}

impl Routes {
    pub fn new(has_configured: bool, network_until: Option<f64>) -> Self {
        Self { has_configured, network_until, ..Self::default() }
    }

    pub fn add_server_name(&mut self, host: &str) {
        self.server_names.insert(normalize(host));
    }

    pub fn add_domain(&mut self, domain: &str, place: usize) {
        self.domains.entry(domain.into()).or_insert(place);
    }

    pub fn add_application(&mut self, id: &str, place: usize) {
        self.applications.insert(id.into(), place);
    }

    pub fn choose(&self, name: Option<&str>, application: Option<&str>, now: f64) -> Choice {
        if self.network_until.is_some_and(|until| now < until) || name.is_some_and(|name| self.server_names.contains(name)) {
            return Choice::Original;
        }
        name.and_then(|name| self.domain(&normalize(name))).map(Choice::Domain)
            .or_else(|| self.application(&lowered(application?)).map(Choice::Application))
            .unwrap_or(if self.has_configured { Choice::Configured } else { Choice::Original })
    }

    fn domain(&self, name: &str) -> Option<usize> {
        if self.domains.is_empty() {
            return None;
        }
        let above = name.match_indices('.').filter_map(|(at, _)| name.get(at.saturating_add(1)..));
        std::iter::once(name).chain(above).find_map(|name| self.domains.get(name)).copied()
    }

    fn application(&self, id: &str) -> Option<usize> {
        if self.applications.is_empty() {
            return None;
        }
        let shorter = id.rmatch_indices('.').filter_map(|(at, _)| id.get(..at));
        std::iter::once(id).chain(shorter).find_map(|id| self.applications.get(id)).copied()
    }
}

pub fn is_lookup(is_udp: bool, port: u16, is_outgoing: bool) -> bool {
    is_udp && port == DNS && is_outgoing
}

pub fn is_system_resolver(path: &str, is_apple_system: bool) -> bool {
    is_apple_system && path == "/usr/sbin/mDNSResponder"
}

pub fn ignores_aliases(port: u16, is_outgoing: bool, is_system_resolver: bool) -> bool {
    is_outgoing && (port == DNS || is_system_resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Option<(Transport, &str, u16)> {
        read_line(text).map(|line| (line.transport, line.server, line.port))
    }

    #[test]
    fn a_server_is_read_or_refused_never_guessed() {
        assert_eq!(read(" 1.1.1.1 "), Some((Transport::Plain, "1.1.1.1", 53)));
        assert_eq!(read("dns.example:853 192.0.2.1"), Some((Transport::Tls, "dns.example", 853)));
        assert_eq!(read("QUIC://dns.example"), Some((Transport::Quic, "dns.example", 853)));
        assert_eq!(read("Https://dns.example/q 192.0.2.1"), Some((Transport::Https, "Https://dns.example/q", 0)));
        for refused in ["", " ", "http://dns.example/q", "a:0", "a:70000", "a:", ":53", "::1", "a:1:2", "quic://", "quic://a:x", "1.1.1.1 192.0.2.1"] {
            assert_eq!(read(refused), None, "{refused}");
        }
    }

    #[test]
    fn only_addresses_a_server_can_have_are_usable() {
        let usable = |host: &str, addresses: &[&str]| is_usable(Transport::Tls, host, 853, addresses);
        assert!(usable("dns.example", &[]) && usable("::1", &[]) && usable("dns.example", &["192.0.2.1", "2001:db8::1", "10.0.0.1"]));
        for address in ["0.0.0.0", "::", "127.0.0.1", "169.254.1.1", "fe80::1", "224.0.0.1", "255.255.255.255", "2001:db8::1%en0", "dns.example"] {
            assert!(!usable("dns.example", &[address]), "{address}");
        }
        assert!(!usable("dns.example", &["192.0.2.1", "192.0.2.1"]) && !usable("192.0.2.2", &["192.0.2.1"]));
        assert!(!usable("dns.example", &["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]));
        assert!(!usable("", &[]) && !usable("a b", &[]) && !usable(&"a".repeat(254), &[]) && !is_usable(Transport::Quic, "a", 0, &[]));
    }

    #[test]
    fn the_most_specific_line_decides() {
        let mut routes = Routes::new(true, Some(10.0));
        routes.add_server_name("DNS.corp.example.");
        for (place, domain) in ["corp.example", "lab.corp.example", "corp.example"].iter().enumerate() {
            routes.add_domain(domain, place);
        }
        routes.add_application("org.app", 0);
        routes.add_application("org.app.tool", 1);
        for (name, application, chosen) in [
            (Some("a.lab.corp.example"), Some("org.app"), Choice::Domain(1)), (Some("corp.example"), None, Choice::Domain(0)),
            (Some("notcorp.example"), Some("Org.App.Helper"), Choice::Application(0)), (None, Some("org.app.tool.x"), Choice::Application(1)),
            (Some("x"), Some("org.apps"), Choice::Configured), (Some("dns.corp.example"), Some("org.app"), Choice::Original),
        ] {
            assert_eq!(routes.choose(name, application, 10.0), chosen, "{name:?} {application:?}");
            assert_eq!(routes.choose(name, application, 9.9), Choice::Original);
        }
        routes.has_configured = false;
        assert_eq!(routes.choose(None, None, 10.0), Choice::Original);
    }

    #[test]
    fn a_line_has_a_key_and_servers() {
        assert_eq!(read_choice(" Corp.Example. \t10.0.0.53  x", true), Some(("corp.example".into(), "10.0.0.53 x".into())));
        assert_eq!(read_choice("Org.App 9.9.9.9", false), Some(("org.app".into(), "9.9.9.9".into())));
        assert_eq!((read_choice("a!b 9.9.9.9", true), read_choice("alone", false), read_choice("", false)), (None, None, None));
    }

    #[test]
    fn a_lookup_is_told_by_its_port_and_the_resolver_by_its_signature() {
        assert!(is_lookup(true, 53, true) && !is_lookup(false, 53, true) && !is_lookup(true, 53, false) && !is_lookup(true, 853, true));
        assert!(is_system_resolver("/usr/sbin/mDNSResponder", true) && !is_system_resolver("/usr/sbin/mDNSResponder", false) && !is_system_resolver("/tmp/mDNSResponder", true));
        assert!(ignores_aliases(53, true, false) && ignores_aliases(443, true, true) && !ignores_aliases(443, true, false) && !ignores_aliases(53, false, true));
    }
}
