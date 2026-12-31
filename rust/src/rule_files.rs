
use crate::address::{Ip, Range};
use crate::dns::is_space;
use crate::foreign::trimmed;
use crate::json::Value;
use crate::names::Names;
use crate::wire::Writer;
use std::collections::HashSet;

mod flat;
pub mod hosts;
mod lulu;
pub mod opensnitch;

const MAXIMUM_BYTES: usize = 64 << 20;
const MAXIMUM_VALUES: usize = 4_000_000;
const MAXIMUM_RULES: usize = 50_000;
const MAXIMUM_ENTRIES: usize = 1_000_000;
const MAXIMUM_NOTES: usize = 10_000;

const ALLOW: u8 = 0;
const DENY: u8 = 1;
const ACTIONS: [&str; 4] = ["allow", "deny", "ask", "pass"];
const TRANSPORTS: [&str; 4] = ["any", "tcp", "udp", "icmp"];

fn place(names: &[&str], name: &str) -> Option<u8> {
    names.iter().position(|known| *known == name).and_then(|index| u8::try_from(index).ok())
}

#[derive(Debug, Clone, PartialEq, Default)]
struct App {
    name: String,
    bundle: Option<String>,
    team: Option<String>,
    path: Option<String>,
    is_by_path: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Server {
    Any,
    LocalNetwork,
    Host(String),
    Domain(String),
    Range(Range),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Port {
    Any,
    Single(u16),
    Range(u16, u16),
}

struct Many<T> {
    found: Vec<T>,
    count: usize,
}

impl<T> Many<T> {
    fn new() -> Self {
        Self { found: Vec::new(), count: 0 }
    }

    fn one(item: T) -> Self {
        Self { found: vec![item], count: 1 }
    }

    fn push(&mut self, item: T) {
        self.count = self.count.saturating_add(1);
        if self.count <= MAXIMUM_RULES {
            self.found.push(item);
        }
    }
}

#[derive(Debug, PartialEq)]
struct Entry {
    action: u8,
    is_enabled: bool,
    is_priority: bool,
    expires: Option<i64>,
    app: Option<App>,
    started_by: Option<App>,
    servers: Vec<Server>,
    ports: Vec<Port>,
    transport: u8,
    direction: u8,
}

struct List {
    rule: Option<usize>,
    names: Names,
    known: HashSet<String>,
    is_over_limit: bool,
    skipped: usize,
    is_enabled: bool,
    is_whole: bool,
}

impl List {
    fn new(rule: Option<usize>) -> Self {
        Self { rule, names: Names::default(), known: HashSet::new(), is_over_limit: false, skipped: 0, is_enabled: true, is_whole: true }
    }

    fn add(&mut self, (kind, text): (u8, String)) {
        if self.known.contains(&text) {
            return;
        }
        if self.names.len() >= MAXIMUM_ENTRIES {
            self.is_over_limit = true;
            return;
        }
        self.names.add(text.as_bytes(), kind);
        self.known.insert(text);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Why {
    UnknownAction,
    UnreadableField,
    UnknownPriority,
    ListNotDenied,
    TooManyRules,
    UnknownProtocol,
    UnknownDirection,
    TeamOnly,
    InvalidBundle,
    AppGroup,
    UnknownProcess,
    WildcardPath,
    Bpf,
    UnknownRemote,
    InvalidDomain,
    InvalidHost,
    UnsupportedWildcard,
    InvalidWildcard,
    UnsupportedRange,
    InvalidRange,
    InvalidAddress,
    UnreadablePorts,
    InvalidPortRange,
    InvalidPort,
    NoPort,
    TooManyDenied,
    TooManyListed,
    EmptyList,
    MadeByLuLu,
    LuLuAction,
    LuLuDate,
    LuLuExpired,
    LuLuNoPath,
    LuLuFolder,
    LuLuAddress,
    LuLuLimit,
}

#[derive(Debug, Clone, PartialEq)]
enum Subject {
    Rule(usize),
    DeniedAddresses,
    Named(String),
}

#[derive(Debug, PartialEq)]
struct Note {
    subject: Subject,
    why: Why,
    text: String,
    count: usize,
}

#[derive(Default)]
struct Notes(Vec<Note>);

impl Notes {
    fn add(&mut self, subject: &Subject, why: Why, text: &str) {
        if self.0.len() >= MAXIMUM_NOTES {
            return;
        }
        self.0.push(Note { subject: subject.clone(), why, text: text.to_owned(), count: 0 });
    }

    fn count(&mut self, subject: &Subject, why: Why, count: usize) {
        self.0.push(Note { subject: subject.clone(), why, text: String::new(), count });
    }
}

#[derive(Default)]
struct File {
    name: String,
    entries: Vec<Entry>,
    lists: Vec<List>,
    notes: Notes,
    skipped: usize,
    rules: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Format {
    Flat = 1,
    LuLu = 2,
}

fn json(bytes: &[u8]) -> Option<Value> {
    Value::foreign_repeated(MAXIMUM_VALUES, MAXIMUM_BYTES, bytes).filter(Value::is_object)
}

pub fn format(bytes: &[u8]) -> Option<Format> {
    let root = json(bytes)?;
    if lulu::is_export(&root) {
        Some(Format::LuLu)
    } else {
        flat::is_rule_file(&root).then_some(Format::Flat)
    }
}

pub fn read(bytes: &[u8], now: f64) -> Option<Vec<u8>> {
    let root = json(bytes)?;
    let is_lulu = lulu::is_export(&root);
    let file = if is_lulu { lulu::read(&root, now) } else { flat::read(&root)? };
    let mut w = Writer::default();
    w.u8(if is_lulu { Format::LuLu } else { Format::Flat } as u8);
    w.flag(!file.entries.is_empty() || !file.lists.is_empty());
    file.write(&mut w);
    Some(w.bytes)
}

impl File {
    fn takes(&mut self, rules: usize) -> bool {
        let sum = self.rules.saturating_add(rules);
        let fits = sum <= MAXIMUM_RULES;
        if fits {
            self.rules = sum;
        }
        fits
    }

    fn skip(&mut self) {
        self.skipped = self.skipped.saturating_add(1);
    }

    fn write(&self, w: &mut Writer) {
        w.text(&self.name);
        w.count(self.skipped);
        w.list(&self.entries, Entry::write);
        w.list(&self.lists, |w, list| {
            w.optional(list.rule, Writer::count);
            w.count(list.skipped);
            w.flag(list.is_enabled);
            w.flag(list.is_whole);
            w.bytes(&list.names.write());
        });
        w.list(&self.notes.0, |w, note| {
            match &note.subject {
                Subject::Rule(index) => {
                    w.u8(0);
                    w.count(*index);
                }
                Subject::DeniedAddresses => w.u8(1),
                Subject::Named(name) => {
                    w.u8(2);
                    w.text(name);
                }
            }
            w.u8(note.why as u8);
            w.text(&note.text);
            w.count(note.count);
        });
    }
}

impl Entry {
    fn write(w: &mut Writer, entry: &Entry) {
        w.u8(entry.action);
        w.flag(entry.is_enabled);
        w.flag(entry.is_priority);
        w.optional(entry.expires, Writer::whole);
        w.optional(entry.app.as_ref(), App::write);
        w.optional(entry.started_by.as_ref(), App::write);
        w.list(&entry.servers, Server::write);
        w.list(&entry.ports, Port::write);
        w.u8(entry.transport);
        w.u8(entry.direction);
    }
}

impl App {
    fn write(w: &mut Writer, app: &App) {
        w.text(&app.name);
        w.optional_text(app.bundle.as_ref());
        w.optional_text(app.team.as_ref());
        w.optional_text(app.path.as_ref());
        w.flag(app.is_by_path);
    }
}

impl Server {
    fn write(w: &mut Writer, server: &Server) {
        match server {
            Server::Any => w.u8(0),
            Server::LocalNetwork => w.u8(1),
            Server::Host(name) => {
                w.u8(2);
                w.text(name);
            }
            Server::Domain(name) => {
                w.u8(3);
                w.text(name);
            }
            Server::Range(range) => {
                w.u8(4);
                w.bytes(range.network.bytes());
                w.u8(range.prefix);
            }
        }
    }
}

impl Port {
    fn write(w: &mut Writer, port: &Port) {
        let (kind, low, high) = match *port {
            Port::Any => (0, 0, 0),
            Port::Single(port) => (1, port, port),
            Port::Range(low, high) => (2, low, high),
        };
        w.u8(kind);
        w.raw(&low.to_le_bytes());
        w.raw(&high.to_le_bytes());
    }
}

fn ports(text: &str, subject: &Subject, notes: &mut Notes) -> Option<Many<Port>> {
    if trimmed(text).eq_ignore_ascii_case("any") {
        return Some(Many::one(Port::Any));
    }
    let number = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0);
    let mut found = Many::new();
    for token in text.split(',').map(|part| part.trim_matches(is_space)).filter(|token| !token.is_empty()) {
        if let Some((low, high)) = token.split_once('-') {
            match (number(low.trim_matches(is_space)), number(high.trim_matches(is_space))) {
                (Some(low), Some(high)) if low <= high => found.push(Port::Range(low, high)),
                _ => notes.add(subject, Why::InvalidPortRange, token),
            }
        } else if let Some(port) = number(token) {
            found.push(Port::Single(port));
        } else {
            notes.add(subject, Why::InvalidPort, token);
        }
    }
    if found.count == 0 {
        notes.add(subject, Why::NoPort, text);
        return None;
    }
    Some(found)
}

fn ranges(text: &str, subject: &Subject, notes: &mut Notes, mut take: impl FnMut(Range)) {
    let mut known = HashSet::new();
    for token in text.split(',').map(|part| part.trim_matches(is_space)).filter(|token| !token.is_empty() && known.insert(*token)) {
        let read = if token.contains('*') {
            wildcard(token)
        } else if token.contains('-') {
            between(token)
        } else {
            Range::read(token).map(|range| vec![range]).ok_or(Why::InvalidAddress)
        };
        match read {
            Ok(ranges) => ranges.into_iter().for_each(&mut take),
            Err(why) => notes.add(subject, why, token),
        }
    }
}

fn wildcard(token: &str) -> Result<Vec<Range>, Why> {
    let parts: Vec<&str> = token.split('.').collect();
    let star = parts.iter().position(|part| *part == "*").filter(|star| parts.len() == 4 && parts.iter().skip(*star).all(|part| *part == "*")).ok_or(Why::UnsupportedWildcard)?;
    let network: Vec<&str> = parts.iter().enumerate().map(|(index, part)| if index < star { *part } else { "0" }).collect();
    Range::read(&format!("{}/{}", network.join("."), star.saturating_mul(8))).map(|range| vec![range]).ok_or(Why::InvalidWildcard)
}

fn between(token: &str) -> Result<Vec<Range>, Why> {
    let number = |text: &str| Ip::read(text).and_then(|address| <[u8; 4]>::try_from(address.bytes()).ok()).map(|bytes| u64::from(u32::from_be_bytes(bytes)));
    let (low, high) = token.split_once('-').ok_or(Why::UnsupportedRange)?;
    let (Some(mut start), Some(end)) = (number(low), number(high)) else { return Err(Why::UnsupportedRange) };
    let mut found = Vec::new();
    while let Some(left) = end.checked_sub(start) {
        let bits = start.trailing_zeros().min(left.saturating_add(1).ilog2()).min(31);
        let network = u32::try_from(start).ok().and_then(|start| Ip::from_bytes(&start.to_be_bytes())).ok_or(Why::InvalidRange)?;
        let prefix = u8::try_from(32u32.saturating_sub(bits)).map_err(|_| Why::InvalidRange)?;
        found.push(Range { network, prefix });
        start = start.saturating_add(1 << bits);
    }
    if found.is_empty() { Err(Why::InvalidRange) } else { Ok(found) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::{entry, range_entry};

    fn written(text: &str) -> (Vec<String>, Vec<Why>) {
        let mut notes = Notes::default();
        let mut found = Vec::new();
        ranges(text, &Subject::DeniedAddresses, &mut notes, |range| found.push(range));
        (found.iter().map(|range| range_entry(range).1).collect(), notes.0.iter().map(|note| note.why).collect())
    }

    #[test]
    fn addresses_in_every_form() {
        assert_eq!(written("10.0.0.1, 10.1.0.0/16,,192.168.*.*,2001:db8::/32").0, ["10.0.0.1", "10.1.0.0/16", "192.168.0.0/16", "2001:db8::/32"]);
        assert_eq!(written("172.16.0.0-172.31.255.255,1.1.1.1-1.1.1.4").0, ["172.16.0.0/12", "1.1.1.1", "1.1.1.2/31", "1.1.1.4"]);
        assert_eq!(written("0.0.0.0-255.255.255.255").0, ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(written("255.255.255.255-255.255.255.255").0, ["255.255.255.255"]);
        let (found, why) = written("1.*, 10.*.3.4, 300.*.*.*, 1.1.1.2-1.1.1.1, ::1-::2, 1.1.1.1-, x");
        assert!(found.is_empty());
        assert_eq!(why, [Why::UnsupportedWildcard, Why::UnsupportedWildcard, Why::InvalidWildcard, Why::InvalidRange, Why::UnsupportedRange, Why::UnsupportedRange, Why::InvalidAddress]);
    }

    #[test]
    fn a_rule_without_a_usable_port_is_none() {
        let mut notes = Notes::default();
        let mut read = |text: &str| ports(text, &Subject::Rule(0), &mut notes).map(|ports| ports.found);
        assert_eq!(read(" Any "), Some(vec![Port::Any]));
        assert_eq!(read("80, 90 - 95,0"), Some(vec![Port::Single(80), Port::Range(90, 95)]));
        assert_eq!(read("90-80,70000"), None);
        assert_eq!(read(" "), None);
        assert_eq!(notes.0.iter().map(|note| note.why).collect::<Vec<_>>(), [Why::InvalidPort, Why::InvalidPortRange, Why::InvalidPort, Why::NoPort, Why::NoPort]);
    }

    #[test]
    fn what_is_past_a_limit_is_only_counted() {
        let mut notes = Notes::default();
        let many = ports(&"1,".repeat(MAXIMUM_RULES + 7), &Subject::Rule(0), &mut notes).unwrap();
        assert_eq!((many.found.len(), many.count), (MAXIMUM_RULES, MAXIMUM_RULES + 7));
        let wrong: String = (0..MAXIMUM_NOTES + 7).map(|index| format!("x{index},")).collect();
        ranges(&wrong, &Subject::Rule(0), &mut notes, |_| {});
        assert_eq!(notes.0.len(), MAXIMUM_NOTES);
    }

    #[test]
    fn entries_are_read_as_those_of_a_blocklist() {
        let mut list = List::new(None);
        for text in ["A.example", "a.example.", "10.0.0.1/32"] {
            list.add(entry(text).map(|(kind, text)| (kind, text.into_owned())).unwrap());
        }
        assert_eq!((list.names.len(), list.names.get(1).unwrap().0), (2, &b"10.0.0.1"[..]));
    }
}
