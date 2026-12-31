
use crate::address::Ip;
use crate::dns::{is_space, lowered};
use crate::oui::{Mac, LONGEST_TEXT};
use crate::wire::Writer;

const FLAGS: [&str; 14] = [
    "permanent", "published", "static", "dynamic", "temp", "reject", "blackhole", "reachable", "stale", "delay", "probe", "cached", "cloned", "ifscope",
];
const MOST_FLAGS: usize = 64;
const SHORTEST_MAC: usize = 11;

#[derive(Debug, Default, PartialEq)]
pub struct Entry {
    ip: String,
    mac: String,
    interface: Option<String>,
    name: Option<String>,
    flags: Vec<String>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Table {
    entries: Vec<Entry>,
    skipped: Vec<String>,
    lines: usize,
    incomplete: usize,
    without_mac: usize,
}

impl Table {
    pub fn write(&self, w: &mut Writer) {
        [self.lines, self.incomplete, self.without_mac].iter().for_each(|count| w.count(*count));
        w.texts(&self.skipped);
        w.list(&self.entries, |w, entry| {
            w.text(&entry.ip);
            w.text(&entry.mac);
            w.optional_text(entry.interface.as_ref());
            w.optional_text(entry.name.as_ref());
            w.texts(&entry.flags);
        });
    }

    fn admit<'a>(&mut self, line: &'a str, counts_now: bool) -> Option<(&'a str, String)> {
        let line = line.trim_matches(is_space);
        if line.is_empty() {
            return None;
        }
        self.lines = self.lines.saturating_add(1);
        let small = lowered(line);
        (!counts_now || !self.is_incomplete(line, &small)).then_some((line, small))
    }

    fn is_incomplete(&mut self, line: &str, small: &str) -> bool {
        let is_incomplete = small.contains("incomplete") || small.contains("no ether");
        if is_incomplete {
            self.incomplete = self.incomplete.saturating_add(1);
            self.skipped.push(line.to_owned());
        }
        is_incomplete
    }

    fn add(&mut self, line: &str, entry: Option<Entry>) {
        match entry {
            Some(entry) => self.entries.push(entry),
            None => {
                self.without_mac = self.without_mac.saturating_add(1);
                self.skipped.push(line.to_owned());
            }
        }
    }
}

pub fn arp(text: &str) -> Table {
    let mut table = Table::default();
    for line in text.split('\n') {
        let Some((line, small)) = table.admit(line, true) else { continue };
        let (mut name, mut address, mut after) = (None, line, line);
        if let (Some((before, _)), Some((open, rest))) = (line.split_once('('), line.split_once(')')) {
            if let Some((_, inside)) = open.split_once('(') {
                name = Some(before.trim_matches(is_space)).filter(|name| !name.is_empty() && *name != "?");
                (address, after) = (inside, rest);
            }
        }
        let Some(ip) = Ip::read(address).or_else(|| line.split([' ', '\t', '(', ')']).find_map(Ip::read)) else { continue };
        let entry = first_mac(after).map(|mac| Entry { ip: ip.write(), mac, interface: interface(line), name: name.map(str::to_owned), flags: flags(&small) });
        table.add(line, entry);
    }
    table
}

pub fn ndp(text: &str) -> Table {
    let mut table = Table::default();
    for line in text.split('\n') {
        let Some((line, small)) = table.admit(line, false) else { continue };
        let mut columns = line.split(' ').filter(|column| !column.is_empty());
        let (Some(neighbour), Some(mac)) = (columns.next(), columns.next()) else { continue };
        let (address, zone) = neighbour.split_once('%').map_or((neighbour, None), |(address, zone)| (address, Some(zone)));
        let Some(ip) = Ip::read(address) else { continue };
        if table.is_incomplete(line, &small) {
            continue;
        }
        let interface = columns.next().or(zone.filter(|zone| !zone.is_empty())).map(str::to_owned);
        table.add(line, canonical(mac).map(|mac| Entry { ip: ip.write(), mac, interface, name: None, flags: flags(&small) }));
    }
    table
}

fn canonical(text: &str) -> Option<String> {
    let mut room = [0; LONGEST_TEXT];
    let length = Mac::read(text.as_bytes())?.write(&mut room)?;
    room.get(..length).map(|mac| String::from_utf8_lossy(mac).into_owned())
}

fn first_mac(line: &str) -> Option<String> {
    line.split([' ', '\t', ',', '(']).find_map(|word| {
        let ends = word.char_indices().map(|(start, letter)| start.saturating_add(letter.len_utf8()));
        let ends: Vec<usize> = ends.take(LONGEST_TEXT).skip(SHORTEST_MAC.saturating_sub(1)).collect();
        ends.into_iter().rev().find_map(|end| canonical(word.get(..end)?))
    })
}

fn interface(line: &str) -> Option<String> {
    let mut words = line.split(' ').filter(|word| !word.is_empty());
    words.find(|word| word.eq_ignore_ascii_case("on"))?;
    words.next().filter(|name| name.chars().all(char::is_alphanumeric)).map(str::to_owned)
}

fn flags(small: &str) -> Vec<String> {
    let words = small.split([' ', '\t', '[', ']']).filter(|word| FLAGS.contains(word));
    let mut found: Vec<String> = words.take(MOST_FLAGS).map(str::to_owned).collect();
    for word in small.split([' ', '\t']) {
        if found.len() >= MOST_FLAGS {
            break;
        }
        let mut letters = word.chars();
        let is_letter = letters.next().is_some_and(char::is_alphabetic) && letters.next().is_none();
        if is_letter && !found.iter().any(|flag| flag == word) {
            found.push(word.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ip: &str, mac: &str, interface: Option<&str>, name: Option<&str>, flags: &[&str]) -> Entry {
        let own = |text: &str| text.to_owned();
        Entry { ip: own(ip), mac: own(mac), interface: interface.map(own), name: name.map(own), flags: flags.iter().map(|flag| own(flag)).collect() }
    }

    #[test]
    fn reads_the_arp_table() {
        let table = arp("? (192.168.1.254) at 0:1c:42:ab:cd:3 on en14 ifscope [ethernet]\n\
            aa-bb-cc-dd-ee-ff.lan (192.168.1.9) at 11:22:33:44:55:66 on en0 permanent [ethernet]\r\n\
            ? (192.168.1.87) at (incomplete) on en0 ifscope [ethernet]\n\n  Internet Address\n\
            192.168.1.5  aa-bb-cc-dd-ee-ff  static\n? (192.168.1.6) at nothing on en0\n");
        let expected = vec![
            entry("192.168.1.254", "00:1C:42:AB:CD:03", Some("en14"), None, &["ifscope"]),
            entry("192.168.1.9", "11:22:33:44:55:66", Some("en0"), Some("aa-bb-cc-dd-ee-ff.lan"), &["permanent"]),
            entry("192.168.1.5", "AA:BB:CC:DD:EE:FF", None, None, &["static"]),
        ];
        assert_eq!(table.entries, expected);
        assert_eq!((table.lines, table.incomplete, table.without_mac, table.skipped.len()), (6, 1, 1, 2));
    }

    #[test]
    fn reads_the_ndp_table() {
        let table = ndp("Neighbor  Linklayer Address  Netif Expire\nfe80::1%lo0  (incomplete)  lo0 permanent R\n\
            fe80::82a%en14  2:0:0:0:0:0  en14 permanent R\nfe80::1%   aa:bb:cc:dd:ee:ff\nfe80::2%en7 aa:bb:cc:dd:ee:ff\nfe80::3 x en0\n");
        let expected = vec![
            entry("fe80::82a", "02:00:00:00:00:00", Some("en14"), None, &["permanent", "r"]),
            entry("fe80::1", "AA:BB:CC:DD:EE:FF", None, None, &[]),
            entry("fe80::2", "AA:BB:CC:DD:EE:FF", Some("en7"), None, &[]),
        ];
        assert_eq!(table.entries, expected);
        assert_eq!((table.lines, table.incomplete, table.without_mac), (6, 1, 1));
    }

    #[test]
    fn a_line_of_single_letters_is_bounded() {
        let line: String = ('\u{4e00}'..'\u{9fff}').flat_map(|letter| [letter, ' ']).collect();
        assert_eq!((flags(&line).len(), flags(&"static ".repeat(500)).len()), (MOST_FLAGS, MOST_FLAGS));
    }

    #[test]
    fn an_address_may_have_something_behind_it() {
        assert_eq!(first_mac("x aa:bb:cc:dd:ee:ff;"), Some("AA:BB:CC:DD:EE:FF".into()));
        assert_eq!(first_mac("aa:bb:cc:dd:ee:ff:01"), Some("AA:BB:CC:DD:EE:FF".into()));
        assert_eq!((first_mac("a:b:c"), first_mac(&"a".repeat(100_000))), (None, Some("AA:AA:AA:AA:AA:AA".into())));
    }
}
