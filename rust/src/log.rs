
use crate::blocked::Address;
use crate::search::{self, contains, is_host};
use crate::wire::{Reader, Text};
use std::collections::HashMap;
use std::sync::Arc;

pub const TEXTS: usize = 19;
pub const APP_NAME: usize = 1;
pub const ACTION: usize = 2;
pub const HOST: usize = 3;
pub const ADDRESS: usize = 4;
const TRANSPORT: usize = 5;
const DIRECTION: usize = 6;
const INTERFACE: usize = 7;
const COUNTRY: usize = 8;
pub const REASON: usize = 9;
const BUNDLE: usize = 11;
const PATH: usize = 12;
pub const ROUTE: usize = 15;
pub const CHAIN: usize = 18;
pub const PORT: usize = 19;
pub const LOCAL_PORT: usize = 20;
pub const PID: usize = 21;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Numbers {
    pub seq: i64,
    pub at: f64,
    pub user: i64,
    pub pid: i32,
    pub port: u16,
    pub local_port: u16,
}

#[derive(Clone, Copy)]
struct Entry {
    numbers: Numbers,
    texts: [u32; TEXTS],
}

#[derive(Default)]
struct Texts {
    ids: HashMap<Arc<str>, u32>,
    all: Vec<Arc<str>>,
}

impl Texts {
    fn id(&mut self, text: &str) -> u32 {
        if let Some(id) = self.ids.get(text) {
            return *id;
        }
        let id = u32::try_from(self.all.len()).unwrap_or(u32::MAX);
        let text: Arc<str> = text.into();
        self.all.push(text.clone());
        self.ids.insert(text, id);
        id
    }

    fn get(&self, id: u32) -> &str {
        self.all.get(id as usize).map_or("", |t| t)
    }

    fn map<T>(&self, ask: impl Fn(&str) -> T) -> Vec<T> {
        self.all.iter().map(|t| ask(t)).collect()
    }
}

pub struct Criterion {
    pub column: usize,
    pub values: Vec<String>,
}

const FIRST_PERSON: i64 = 500;

struct Term {
    field: usize,
    is_negated: bool,
    values: Vec<Text>,
    domains: Vec<Text>,
    range: Option<(Address, u32)>,
}

#[derive(Default)]
pub struct Search {
    alternatives: Vec<Vec<Term>>,
    me: i64,
}

impl Search {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let me = r.i64()?;
        let alternatives = r.list(|r| r.list(|r| {
            let (field, is_negated, values, domains) = (usize::from(r.u8()?), r.bool()?, r.list(Reader::text)?, r.list(Reader::text)?);
            let range = r.optional(|r| {
                let (address, prefix) = (Address::from_bytes(r.bytes()?)?, u32::from(r.u8()?));
                Some((address.masked(prefix)?, prefix))
            })?;
            Some(Term { field, is_negated, values, domains, range })
        }))?;
        r.is_empty().then_some(Self { alternatives, me })
    }
}

#[derive(Default)]
struct Answer {
    is_negated: bool,
    columns: &'static [usize],
    texts: Vec<bool>,
    services: Vec<bool>,
    ports: Vec<bool>,
    users: Vec<fn(i64, i64) -> bool>,
}

impl Term {
    fn any(&self, is_match: impl Fn(&[u8]) -> bool) -> bool {
        self.values.iter().any(|value| is_match(value))
    }

    fn is_of_service(&self, host: &[u8]) -> bool {
        let host = host.strip_suffix(b".").unwrap_or(host);
        self.domains.iter().any(|domain| host.strip_suffix(&**domain).is_some_and(|rest| rest.is_empty() || rest.ends_with(b".")))
    }

    fn answer(&self, texts: &Texts) -> Answer {
        let lower = |ask: &dyn Fn(&[u8]) -> bool| texts.map(|text| ask(text.to_lowercase().as_bytes()));
        let holds = || lower(&|text| self.any(|value| contains(text, value)));
        let equals = || lower(&|text| self.any(|value| text == value));
        let ports = |ask: &dyn Fn(&[u8]) -> bool| (0..=u16::MAX).map(|port| ask(port.to_string().as_bytes())).collect();
        let (columns, texts, ports): (&'static [usize], Vec<bool>, Vec<bool>) = match self.field {
            search::APP => (&[APP_NAME, BUNDLE, PATH], holds(), Vec::new()),
            search::HOST => (&[HOST], lower(&|text| self.any(|value| is_host(text.strip_suffix(b".").unwrap_or(text), value))), Vec::new()),
            search::IP => (&[ADDRESS], match self.range {
                Some((network, prefix)) => texts.map(|text| Address::parse(text.as_bytes()).and_then(|a| a.masked(prefix)) == Some(network)),
                None => holds(),
            }, Vec::new()),
            search::PORT => (&[], Vec::new(), ports(&|port| self.any(|value| port == value))),
            search::PROTO => (&[TRANSPORT], equals(), Vec::new()),
            search::COUNTRY => (&[COUNTRY], equals(), Vec::new()),
            search::VERDICT => (&[ACTION], equals(), Vec::new()),
            search::RULE | search::LIST => (&[REASON], holds(), Vec::new()),
            search::DIR => (&[DIRECTION], lower(&|text| !text.is_empty() && self.any(|value| text.starts_with(value))), Vec::new()),
            search::NETWORK => (&[ADDRESS], texts.map(|text| {
                let Some(address) = Address::parse(text.as_bytes()) else { return false };
                let names: &[&[u8]] = match (address.is_loopback(), address.is_local_network()) {
                    (true, _) => &[b"lan", b"local", b"loopback"],
                    (_, true) => &[b"lan", b"local"],
                    _ => &[b"internet", b"wan"],
                };
                names.iter().any(|name| self.any(|value| name.starts_with(value)))
            }), Vec::new()),
            search::INTERFACE => (&[INTERFACE], holds(), Vec::new()),
            search::SERVICE => (&[], Vec::new(), Vec::new()),
            field if field == usize::from(search::WORD) => {
                (&[APP_NAME, HOST, ADDRESS, CHAIN], holds(), ports(&|port| self.any(|value| contains(port, value))))
            }
            _ => (&[], Vec::new(), Vec::new()),
        };
        let mut users: Vec<fn(i64, i64) -> bool> = Vec::new();
        if self.field == search::USER {
            let is = |name: &[u8]| self.any(|value| name.starts_with(value));
            if is(b"me") {
                users.push(|user, me| user == me);
            }
            if is(b"system") {
                users.push(|user, _| (0..FIRST_PERSON).contains(&user));
            }
            if is(b"other") {
                users.push(|user, me| user >= FIRST_PERSON && user != me);
            }
        }
        let services = if self.domains.is_empty() { Vec::new() } else { lower(&|text| self.is_of_service(text)) };
        Answer { is_negated: self.is_negated, columns, texts, services, ports, users }
    }
}

impl Answer {
    fn accepts(&self, entry: &Entry, me: i64) -> bool {
        let is_found = self.columns.iter().any(|column| entry.texts.get(*column).is_some_and(|id| flag(&self.texts, *id)))
            || entry.texts.get(HOST).is_some_and(|id| flag(&self.services, *id))
            || flag(&self.ports, u32::from(entry.numbers.port))
            || self.users.iter().any(|is| is(entry.numbers.user, me));
        is_found != self.is_negated
    }
}

#[derive(Default)]
pub struct Query {
    pub since: f64,
    pub until: f64,
    pub search: Search,
    pub criteria: Vec<Criterion>,
    pub routed: bool,
    pub reasons: Vec<String>,
    pub sort: usize,
    pub ascending: bool,
}

#[derive(Default)]
pub struct Log {
    texts: Texts,
    entries: Vec<Entry>,
    stale: usize,
}

fn flag(flags: &[bool], id: u32) -> bool {
    flags.get(id as usize).copied().unwrap_or(false)
}

impl Log {
    pub fn reserve(&mut self, count: usize) {
        self.entries.reserve_exact(count.saturating_sub(self.entries.len()));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn first(&self) -> i64 {
        self.entries.first().map_or(0, |e| e.numbers.seq)
    }

    pub fn last_before(&self, time: f64) -> i64 {
        self.entries.iter().rev().find(|e| e.numbers.at < time).map_or(0, |e| e.numbers.seq)
    }

    pub fn add<'a>(&mut self, numbers: Numbers, texts: impl Iterator<Item = &'a str>) {
        let last = self.entries.last().copied();
        let mut ids = [0; TEXTS];
        for (column, (slot, text)) in ids.iter_mut().zip(texts).enumerate() {
            let before = last.and_then(|e| e.texts.get(column).copied());
            *slot = match before {
                Some(id) if self.texts.get(id) == text => id,
                _ => self.texts.id(text),
            };
        }
        let entry = Entry { numbers, texts: ids };
        if last.is_none_or(|e| e.numbers.seq < numbers.seq) {
            self.entries.push(entry);
            return;
        }
        match self.entries.binary_search_by_key(&numbers.seq, |e| e.numbers.seq) {
            Ok(index) => {
                if let Some(slot) = self.entries.get_mut(index) {
                    *slot = entry;
                }
                self.stale = self.stale.saturating_add(1);
            }
            Err(index) => self.entries.insert(index, entry),
        }
    }

    pub fn prune(&mut self, seq: i64) {
        let gone = self.entries.partition_point(|e| e.numbers.seq < seq);
        self.entries.drain(..gone);
        self.stale = self.stale.saturating_add(gone);
        if self.stale > self.entries.len() {
            self.gather();
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    fn gather(&mut self) {
        let mut kept = Texts::default();
        for id in self.entries.iter_mut().flat_map(|e| e.texts.iter_mut()) {
            *id = kept.id(self.texts.get(*id));
        }
        self.texts = kept;
        self.stale = 0;
    }

    pub fn entry(&self, seq: i64) -> Option<(Numbers, impl Iterator<Item = &str>)> {
        let index = self.entries.binary_search_by_key(&seq, |e| e.numbers.seq).ok()?;
        let entry = self.entries.get(index)?;
        Some((entry.numbers, entry.texts.iter().map(|id| self.texts.get(*id))))
    }

    pub fn select(&self, query: &Query) -> Vec<i64> {
        let mut found: Vec<&Entry> = self.matching(query);
        found.reverse();
        found.sort_by(|a, b| b.numbers.at.total_cmp(&a.numbers.at).then(b.numbers.seq.cmp(&a.numbers.seq)));
        match query.sort {
            PORT => order(&mut found, query.ascending, |e| i64::from(e.numbers.port)),
            LOCAL_PORT => order(&mut found, query.ascending, |e| i64::from(e.numbers.local_port)),
            PID => order(&mut found, query.ascending, |e| i64::from(e.numbers.pid)),
            column if column < TEXTS => {
                let ranks = self.ranks();
                order(&mut found, query.ascending, |e| {
                    e.texts.get(column).and_then(|id| ranks.get(*id as usize)).copied().unwrap_or(0)
                });
            }
            _ => {
                if query.ascending {
                    found.reverse();
                }
            }
        }
        found.iter().map(|e| e.numbers.seq).collect()
    }

    fn matching(&self, query: &Query) -> Vec<&Entry> {
        let asked: Vec<Vec<Answer>> =
            query.search.alternatives.iter().map(|terms| terms.iter().map(|term| term.answer(&self.texts)).collect()).collect();
        let reasons = if query.reasons.is_empty() {
            Vec::new()
        } else {
            self.texts.map(|text| query.reasons.iter().any(|start| text.starts_with(start.as_str())))
        };
        let wanted: Vec<(usize, Vec<u32>)> = query
            .criteria
            .iter()
            .map(|c| {
                let number = |v: &String| v.parse::<u16>().ok().map(u32::from);
                let text = |v: &String| self.texts.ids.get(v.as_str()).copied();
                (c.column, c.values.iter().filter_map(|v| if c.column == PORT { number(v) } else { text(v) }).collect())
            })
            .collect();
        let empty = self.texts.ids.get("").copied();
        let text = |e: &Entry, column: usize| e.texts.get(column).copied().unwrap_or(u32::MAX);
        self.entries
            .iter()
            .filter(|e| {
                e.numbers.at >= query.since
                    && e.numbers.at <= query.until
                    && (!query.routed || Some(text(e, ROUTE)) != empty)
                    && wanted.iter().all(|(column, ids)| {
                        ids.contains(&if *column == PORT { u32::from(e.numbers.port) } else { text(e, *column) })
                    })
                    && (query.reasons.is_empty() || flag(&reasons, text(e, REASON)))
                    && (asked.is_empty() || asked.iter().any(|terms| terms.iter().all(|term| term.accepts(e, query.search.me))))
            })
            .collect()
    }

    fn ranks(&self) -> Vec<i64> {
        let mut sorted: Vec<(String, usize)> = self.texts.all.iter().enumerate().map(|(id, t)| (t.to_lowercase(), id)).collect();
        sorted.sort_unstable();
        let mut ranks = vec![0; sorted.len()];
        let mut rank: i64 = 0;
        let mut before: Option<&str> = None;
        for (text, id) in &sorted {
            if before != Some(text) {
                rank = rank.saturating_add(1);
            }
            before = Some(text);
            if let Some(slot) = ranks.get_mut(*id) {
                *slot = rank;
            }
        }
        ranks
    }
}

fn order(entries: &mut [&Entry], ascending: bool, key: impl Fn(&Entry) -> i64) {
    if ascending {
        entries.sort_by_key(|e| key(e));
    } else {
        entries.sort_by_key(|e| std::cmp::Reverse(key(e)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANY: usize = usize::MAX;

    fn add(log: &mut Log, seq: i64, at: f64, app: &str, host: &str, port: u16, action: &str) {
        let mut texts = [""; TEXTS];
        texts[APP_NAME] = app;
        texts[HOST] = host;
        texts[ACTION] = action;
        log.add(Numbers { seq, at, user: -1, pid: 0, port, local_port: 0 }, texts.into_iter());
    }

    fn sample() -> Log {
        let mut log = Log::default();
        add(&mut log, 1, 10.0, "Safari", "apple.com", 443, "allow");
        add(&mut log, 2, 20.0, "mail", "example.org", 993, "allow");
        add(&mut log, 3, 30.0, "Safari", "tracker.example", 80, "deny");
        log
    }

    fn query() -> Query {
        Query { until: f64::MAX, sort: ANY, ..Query::default() }
    }

    #[test]
    fn newest_first_within_the_period() {
        let log = sample();
        assert_eq!(log.select(&query()), [3, 2, 1]);
        assert_eq!(log.select(&Query { since: 20.0, until: 20.0, ..query() }), [2]);
        assert_eq!(log.select(&Query { ascending: true, ..query() }), [1, 2, 3]);
    }

    fn term(field: usize, is_negated: bool, values: &[&str]) -> Term {
        Term { field, is_negated, values: values.iter().map(|v| v.as_bytes().into()).collect(), domains: Vec::new(), range: None }
    }

    fn find(log: &Log, alternatives: Vec<Vec<Term>>) -> Vec<i64> {
        log.select(&Query { search: Search { alternatives, me: 501 }, ..query() })
    }

    #[test]
    fn a_service_is_found_by_its_domains() {
        let log = sample();
        let named = |field: usize, is_negated: bool, value: &str| {
            find(&log, vec![vec![Term { domains: vec![b"example.org".as_slice().into()], ..term(field, is_negated, &[value]) }]])
        };
        assert_eq!(named(search::SERVICE, false, "shop"), [2]);
        assert_eq!(named(search::SERVICE, true, "shop"), [3, 1]);
        assert_eq!(named(usize::from(search::WORD), false, "shop"), [2]);
        assert_eq!(named(usize::from(search::WORD), false, "safari"), [3, 2, 1]);
        assert_eq!(find(&log, vec![vec![term(search::SERVICE, false, &["example"])]]), [0i64; 0]);
    }

    #[test]
    fn a_service_needs_its_whole_domain_and_only_in_the_host() {
        let mut log = Log::default();
        add(&mut log, 1, 10.0, "Music", "i.scdn.co", 443, "allow");
        add(&mut log, 2, 20.0, "Music", "i.scdn.com", 443, "allow");
        add(&mut log, 3, 30.0, "Music", "notscdn.co", 443, "allow");
        add(&mut log, 4, 40.0, "scdn.co", "example.org", 443, "allow");
        add(&mut log, 5, 50.0, "Music", "SCDN.co.", 443, "allow");
        let named = |field: usize, is_negated: bool| {
            find(&log, vec![vec![Term { domains: vec![b"scdn.co".as_slice().into()], ..term(field, is_negated, &["spotify"]) }]])
        };
        for field in [search::SERVICE, usize::from(search::WORD)] {
            assert_eq!(named(field, false), [5, 1]);
            assert_eq!(named(field, true), [4, 3, 2]);
        }
    }

    #[test]
    fn words_are_found_in_names_hosts_and_ports() {
        let log = sample();
        let word = |value: &str| find(&log, vec![vec![term(usize::from(search::WORD), false, &[value])]]);
        assert_eq!(word("safari"), [3, 1]);
        assert_eq!(word("example"), [3, 2]);
        assert_eq!(word("99"), [2]);
        assert_eq!(word("nothing"), [0i64; 0]);
    }

    #[test]
    fn fields_negation_and_alternatives() {
        let mut log = sample();
        let mut texts = [""; TEXTS];
        texts[APP_NAME] = "printer";
        texts[ADDRESS] = "192.168.1.9";
        texts[INTERFACE] = "en0";
        texts[COUNTRY] = "LAN";
        log.add(Numbers { seq: 4, at: 40.0, user: 501, port: 631, ..Numbers::default() }, texts.into_iter());
        texts[ADDRESS] = "9.9.9.9";
        log.add(Numbers { seq: 5, at: 50.0, user: 0, port: 53, ..Numbers::default() }, texts.into_iter());
        let one = |field, is_negated, values: &[&str]| find(&log, vec![vec![term(field, is_negated, values)]]);
        assert_eq!(one(search::NETWORK, false, &["lan"]), [4]);
        assert_eq!(one(search::NETWORK, true, &["lan"]), [5, 3, 2, 1]);
        assert_eq!(one(search::NETWORK, false, &["wan"]), [5]);
        assert_eq!(one(search::HOST, false, &["example"]), [3]);
        assert_eq!(one(search::PORT, false, &["80", "631"]), [4, 3]);
        assert_eq!(one(search::VERDICT, false, &["deny"]), [3]);
        assert_eq!(one(search::INTERFACE, false, &["en0"]), [5, 4]);
        assert_eq!(one(search::USER, false, &["me"]), [4]);
        assert_eq!(one(search::USER, false, &["system"]), [5]);
        assert_eq!(find(&log, vec![vec![term(search::APP, false, &["safari"]), term(search::PORT, false, &["443"])], vec![term(search::APP, false, &["mail"])]]), [2, 1]);
    }

    #[test]
    fn words_are_found_in_the_paths_of_the_chain() {
        let mut log = sample();
        let mut texts = [""; TEXTS];
        texts[APP_NAME] = "node";
        texts[CHAIN] = "/bin/zsh\n/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";
        log.add(Numbers { seq: 4, at: 40.0, ..Numbers::default() }, texts.into_iter());
        let word = |value: &str| find(&log, vec![vec![term(usize::from(search::WORD), false, &[value])]]);
        assert_eq!(word("zsh"), [4]);
        assert_eq!(word("terminal"), [4]);
        assert_eq!(word("utilities/terminal"), [4]);
        assert_eq!(word("fish"), [0i64; 0]);
        assert_eq!(find(&log, vec![vec![term(usize::from(search::WORD), true, &["zsh"])]]), [3, 2, 1]);
        assert_eq!(find(&log, vec![vec![term(search::APP, false, &["zsh"])]]), [0i64; 0]);
    }

    #[test]
    fn values_of_a_column_are_alternatives_and_columns_all_apply() {
        let log = sample();
        let app = || Criterion { column: APP_NAME, values: vec!["Safari".into(), "mail".into()] };
        assert_eq!(log.select(&Query { criteria: vec![app()], ..query() }), [3, 2, 1]);
        let port = Criterion { column: PORT, values: vec!["443".into()] };
        assert_eq!(log.select(&Query { criteria: vec![app(), port], ..query() }), [1]);
        let unknown = Criterion { column: HOST, values: vec!["elsewhere".into()] };
        assert_eq!(log.select(&Query { criteria: vec![unknown], ..query() }), [0i64; 0]);
    }

    #[test]
    fn sorts_by_a_column_with_the_newest_first_among_equals() {
        let log = sample();
        assert_eq!(log.select(&Query { sort: APP_NAME, ascending: true, ..query() }), [2, 3, 1]);
        assert_eq!(log.select(&Query { sort: APP_NAME, ..query() }), [3, 1, 2]);
        assert_eq!(log.select(&Query { sort: PORT, ascending: true, ..query() }), [3, 1, 2]);
    }

    #[test]
    fn routed_and_dropped_entries() {
        let mut log = sample();
        let mut texts = [""; TEXTS];
        texts[REASON] = "Inspection: odd";
        texts[ROUTE] = "interface";
        log.add(Numbers { seq: 4, at: 40.0, ..Numbers::default() }, texts.into_iter());
        assert_eq!(log.select(&Query { routed: true, ..query() }), [4]);
        assert_eq!(log.select(&Query { reasons: vec!["Inspection".into()], ..query() }), [4]);
    }

    #[test]
    fn an_entry_read_again_replaces_the_old_one() {
        let mut log = sample();
        add(&mut log, 2, 20.0, "mail", "example.org", 993, "deny");
        assert_eq!(log.len(), 3);
        let (numbers, texts) = log.entry(2).unwrap();
        assert_eq!(numbers.port, 993);
        assert_eq!(texts.collect::<Vec<_>>()[ACTION], "deny");
        assert!(log.entry(9).is_none());
    }

    #[test]
    fn pruning_lets_go_of_unused_texts() {
        let mut log = sample();
        log.prune(3);
        assert_eq!((log.len(), log.first()), (1, 3));
        assert!(!log.texts.ids.contains_key("mail"));
        assert_eq!(log.entry(3).unwrap().1.collect::<Vec<_>>()[HOST], "tracker.example");
        assert_eq!(log.select(&query()), [3]);
    }

    #[test]
    fn where_reading_goes_on() {
        let log = sample();
        assert_eq!(log.last_before(25.0), 2);
        assert_eq!(log.last_before(5.0), 0);
    }
}
