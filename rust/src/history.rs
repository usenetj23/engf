
use crate::blocked::Address;
use crate::search::{Facts, Search, COUNTRY, FACTS, HOST, LIST, RULE, WORD};
use crate::wire::Reader;
use std::collections::HashMap;
use std::sync::Arc;

const IP: usize = 2;
const CITY: usize = 6;
const WORDS: usize = 16;
const PLACE_WORDS: usize = 17;
const INTERFACE_WORDS: usize = 18;
pub const PARTS: usize = 19;

pub const NO: u8 = 0;
pub const YES: u8 = 1;
pub const UNKNOWN: u8 = 2;

pub const SHOWS_LOCATIONS: u8 = 1;
pub const SEARCHES_INTERFACE: u8 = 2;

struct Kept<T: ?Sized + Eq + std::hash::Hash> {
    ids: HashMap<Arc<T>, u32>,
    all: Vec<Arc<T>>,
}

impl<T: ?Sized + Eq + std::hash::Hash> Default for Kept<T> {
    fn default() -> Self {
        Self { ids: HashMap::new(), all: Vec::new() }
    }
}

impl<T: ?Sized + Eq + std::hash::Hash> Kept<T> {
    fn id(&mut self, value: &T) -> Option<u32>
    where
        Arc<T>: for<'a> From<&'a T>,
    {
        if let Some(id) = self.ids.get(value) {
            return Some(*id);
        }
        let id = u32::try_from(self.all.len()).ok().filter(|id| *id < u32::MAX)?;
        let value: Arc<T> = value.into();
        self.all.push(value.clone());
        self.ids.insert(value, id);
        Some(id)
    }

    fn get(&self, id: u32) -> Option<&T> {
        self.all.get(id as usize).map(|v| &**v)
    }

    fn len(&self) -> usize {
        self.all.len()
    }
}

fn pair<'a>(r: &mut Reader<'a>) -> Option<(&'a [u8], &'a [u8])> {
    Some((r.bytes()?, r.bytes()?))
}

#[derive(Clone, Copy)]
struct Entry {
    stamp: u64,
    ip: u32,
    shape: u32,
}

#[derive(Default)]
pub struct History {
    texts: Kept<[u8]>,
    lists: Kept<[u32]>,
    shapes: Kept<[u32]>,
    entries: HashMap<u64, Entry>,
    addresses: HashMap<u32, Address>,
    named: HashMap<u32, (u32, u32)>,
    stale: usize,
    gathered: usize,
}

impl History {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn put(&mut self, key: u64, stamp: u64, bytes: &[u8]) -> bool {
        let mut r = Reader::new(bytes);
        let Some(address) = r.bytes() else { return false };
        let address = Address::from_bytes(address);
        let mut parts: [Vec<&[u8]>; PARTS] = Default::default();
        for part in &mut parts {
            let Some(texts) = r.list(Reader::bytes) else { return false };
            *part = texts;
        }
        if !r.is_empty() {
            return false;
        }
        self.keep(key, stamp, address, &parts).is_some()
    }

    fn keep(&mut self, key: u64, stamp: u64, address: Option<Address>, parts: &[Vec<&[u8]>; PARTS]) -> Option<()> {
        let [ip] = parts.get(IP)?.as_slice() else { return None };
        let ip = self.texts.id(ip)?;
        let mut shape = Vec::with_capacity(PARTS);
        for (part, texts) in parts.iter().enumerate() {
            if part == IP {
                continue;
            }
            let ids = texts.iter().map(|text| self.texts.id(text)).collect::<Option<Vec<u32>>>()?;
            shape.push(self.lists.id(ids.as_slice())?);
        }
        let shape = self.shapes.id(shape.as_slice())?;
        if let Some(address) = address {
            self.addresses.insert(ip, address);
        }
        if self.entries.insert(key, Entry { stamp, ip, shape }).is_some() {
            self.note_stale(1);
        }
        Some(())
    }

    pub fn remove(&mut self, key: u64) {
        if self.entries.remove(&key).is_some() {
            self.note_stale(1);
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn retain(&mut self, keys: &[u64]) {
        let kept: std::collections::HashSet<u64> = keys.iter().copied().collect();
        let before = self.entries.len();
        self.entries.retain(|key, _| kept.contains(key));
        self.note_stale(before.saturating_sub(self.entries.len()));
    }

    pub fn name(&mut self, address: &[u8], host: &[u8], word: &[u8]) {
        let (Some(address), Some(host), Some(word)) = (self.texts.id(address), self.texts.id(host), self.texts.id(word)) else { return };
        self.named.insert(address, (host, word));
    }

    fn kept(&self) -> usize {
        self.texts.len().saturating_add(self.lists.len()).saturating_add(self.shapes.len())
    }

    fn note_stale(&mut self, count: usize) {
        self.stale = self.stale.saturating_add(count);
        if self.stale > self.entries.len().max(1_024) && self.kept() > self.gathered.saturating_mul(2).saturating_add(4_096) {
            self.gather();
        }
    }

    fn gather(&mut self) {
        let mut fresh = Self::default();
        for (key, entry) in &self.entries {
            let Some(parts) = self.parts(entry) else { continue };
            let address = self.addresses.get(&entry.ip).copied();
            let _ = fresh.keep(*key, entry.stamp, address, &parts);
        }
        for (address, (host, word)) in &self.named {
            if let (Some(a), Some(h), Some(w)) = (self.texts.get(*address), self.texts.get(*host), self.texts.get(*word)) {
                fresh.name(a, h, w);
            }
        }
        fresh.gathered = fresh.kept();
        *self = fresh;
    }

    fn parts(&self, entry: &Entry) -> Option<[Vec<&[u8]>; PARTS]> {
        let mut parts: [Vec<&[u8]>; PARTS] = Default::default();
        let mut lists = self.shapes.get(entry.shape)?.iter();
        for (part, texts) in parts.iter_mut().enumerate() {
            if part == IP {
                texts.push(self.texts.get(entry.ip)?);
            } else {
                texts.extend(self.texts_of(*lists.next()?));
            }
        }
        Some(parts)
    }

    fn texts_of(&self, list: u32) -> impl Iterator<Item = &[u8]> {
        self.lists.get(list).unwrap_or(&[]).iter().filter_map(|id| self.texts.get(*id))
    }

    fn list(&self, entry: &Entry, part: usize) -> u32 {
        let index = if part > IP { part.saturating_sub(1) } else { part };
        self.shapes.get(entry.shape).and_then(|lists| lists.get(index)).copied().unwrap_or(u32::MAX)
    }

    pub fn select(&self, search: &Search, context: &[u8], keys: &[u64], stamps: &[u64], answers: &mut [u8]) -> Option<()> {
        if keys.len() != answers.len() || stamps.len() != answers.len() {
            return None;
        }
        let mut r = Reader::new(context);
        let flags = r.u8()?;
        let rule_names: HashMap<&[u8], &[u8]> = r.list(pair)?.into_iter().collect();
        let list_names: HashMap<&[u8], &[u8]> = r.list(pair)?.into_iter().collect();
        if !r.is_empty() {
            return None;
        }
        let ask = Ask { search, shows_locations: flags & SHOWS_LOCATIONS != 0, searches_interface: flags & SEARCHES_INTERFACE != 0,
                        rule_names: &rule_names, list_names: &list_names };
        let mut facts = Facts::default();
        for ((key, stamp), answer) in keys.iter().zip(stamps).zip(answers.iter_mut()) {
            let Some(entry) = self.entries.get(key).filter(|e| e.stamp == *stamp) else {
                *answer = UNKNOWN;
                continue;
            };
            for texts in &mut facts.texts {
                texts.clear();
            }
            facts.address = self.addresses.get(&entry.ip).copied();
            self.gather_facts(&ask, entry, &mut facts);
            *answer = if search.matches_facts(&facts) { YES } else { NO };
        }
        Some(())
    }

    fn gather_facts<'a>(&'a self, ask: &Ask<'_, 'a>, entry: &Entry, facts: &mut Facts<'a>) {
        let ip = self.texts.get(entry.ip);
        let named = self.named.get(&entry.ip);
        for fact in 0..FACTS {
            if !ask.search.needs(fact) {
                continue;
            }
            let Some(texts) = facts.texts.get_mut(fact) else { continue };
            match fact {
                COUNTRY | CITY if !ask.shows_locations => {}
                IP => texts.extend(ip),
                HOST => {
                    texts.extend(self.texts_of(self.list(entry, HOST)));
                    if texts.is_empty() {
                        texts.extend(named.and_then(|(host, _)| self.texts.get(*host)));
                    }
                }
                RULE | LIST => {
                    let names = if fact == RULE { ask.rule_names } else { ask.list_names };
                    texts.extend(self.texts_of(self.list(entry, fact)).filter_map(|id| names.get(id).copied()));
                }
                f if f == usize::from(WORD) => {
                    texts.extend(self.texts_of(self.list(entry, WORDS)));
                    texts.extend(ip);
                    texts.extend(named.and_then(|(_, word)| self.texts.get(*word)));
                    if ask.shows_locations {
                        texts.extend(self.texts_of(self.list(entry, PLACE_WORDS)));
                    }
                    if ask.searches_interface {
                        texts.extend(self.texts_of(self.list(entry, INTERFACE_WORDS)));
                    }
                }
                _ => texts.extend(self.texts_of(self.list(entry, fact))),
            }
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (self.texts.len(), self.lists.len(), self.shapes.len())
    }
}

struct Ask<'s, 'c> {
    search: &'s Search,
    shows_locations: bool,
    searches_interface: bool,
    rule_names: &'s HashMap<&'c [u8], &'c [u8]>,
    list_names: &'s HashMap<&'c [u8], &'c [u8]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Writer(Vec<u8>);

    impl Writer {
        fn u8(&mut self, v: u8) {
            self.0.push(v);
        }
        fn bool(&mut self, v: bool) {
            self.0.push(u8::from(v));
        }
        fn bytes(&mut self, v: &[u8]) {
            self.0.extend((v.len() as u32).to_le_bytes());
            self.0.extend(v);
        }
        fn list<T>(&mut self, items: &[T], mut write: impl FnMut(&mut Self, &T)) {
            self.0.extend((items.len() as u32).to_le_bytes());
            for item in items {
                write(self, item);
            }
        }
        fn optional<T>(&mut self, v: Option<T>, write: impl FnOnce(&mut Self, T)) {
            self.bool(v.is_some());
            if let Some(v) = v {
                write(self, v);
            }
        }
        fn into_bytes(self) -> Vec<u8> {
            self.0
        }
    }

    fn connection(ip: &str, host: Option<&str>, app: &str, rule: Option<&str>, country: &str) -> Vec<u8> {
        let mut w = Writer::default();
        let address: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
        w.bytes(&address);
        let mut parts: Vec<Vec<&str>> = vec![Vec::new(); PARTS];
        parts[0] = vec![app];
        if let Some(host) = host {
            parts[HOST] = vec![host];
        }
        parts[IP] = vec![ip];
        parts[COUNTRY] = vec![country, "land", "kraj"];
        parts[RULE] = rule.into_iter().collect();
        parts[WORDS] = vec![app];
        parts[PLACE_WORDS] = vec!["land"];
        for part in &parts {
            w.list(part, |w, t| w.bytes(t.as_bytes()));
        }
        w.into_bytes()
    }

    fn search(field: u8, value: &str) -> Search {
        let mut w = Writer::default();
        w.list(&[0], |w, _| {
            w.list(&[0], |w, _| {
                w.u8(field);
                w.bool(false);
                w.bytes(value.as_bytes());
                w.optional::<u8>(None, |_, _| {});
            });
        });
        Search::read(&w.into_bytes()).unwrap()
    }

    fn context(flags: u8, rules: &[(&str, &str)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(flags);
        w.list(rules, |w, (id, name)| {
            w.bytes(id.as_bytes());
            w.bytes(name.as_bytes());
        });
        w.list(&[] as &[u8], |_, _| {});
        w.into_bytes()
    }

    fn answers(history: &History, search: &Search, context: &[u8], keys: &[u64]) -> Vec<u8> {
        let mut out = vec![9; keys.len()];
        assert!(history.select(search, context, keys, keys, &mut out).is_some());
        out
    }

    #[test]
    fn finds_by_field_and_says_what_it_does_not_know() {
        let mut h = History::default();
        assert!(h.put(1, 1, &connection("10.0.0.1", Some("a.example"), "slack", None, "de")));
        assert!(h.put(2, 2, &connection("10.0.0.2", None, "safari", None, "us")));
        let app = search(0, "sla");
        assert_eq!(answers(&h, &app, &context(0, &[]), &[1, 2, 3]), vec![YES, NO, UNKNOWN]);
        assert!(!h.put(4, 4, b"\x01"));
        let mut no_address = connection("10.0.0.3", None, "x", None, "de");
        let one = [1_u8, 0, 0, 0, 8, 0, 0, 0];
        let at = no_address.windows(one.len()).position(|w| w == one).unwrap();
        no_address.splice(at..at + one.len() + 8, [0_u8, 0, 0, 0]);
        assert!(!h.put(5, 5, &no_address));
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn a_found_name_stands_in_for_a_missing_host_and_locations_follow_the_flag() {
        let mut h = History::default();
        assert!(h.put(1, 1, &connection("10.0.0.1", None, "slack", None, "de")));
        let host = search(HOST as u8, "found.example");
        let ctx = context(0, &[]);
        assert_eq!(answers(&h, &host, &ctx, &[1]), vec![NO]);
        h.name(b"10.0.0.1", b"found.example", b"found.example");
        assert_eq!(answers(&h, &host, &ctx, &[1]), vec![YES]);
        let country = search(COUNTRY as u8, "de");
        assert_eq!(answers(&h, &country, &ctx, &[1]), vec![NO]);
        assert_eq!(answers(&h, &country, &context(SHOWS_LOCATIONS, &[]), &[1]), vec![YES]);
        for (name, answer) in [("land", YES), ("kraj", YES), ("raj", NO)] {
            assert_eq!(answers(&h, &search(COUNTRY as u8, name), &context(SHOWS_LOCATIONS, &[]), &[1]), vec![answer], "{name}");
        }
        assert_eq!(answers(&h, &search(WORD, "10.0.0"), &ctx, &[1]), vec![YES]);
        let word = search(WORD, "lan");
        assert_eq!(answers(&h, &word, &ctx, &[1]), vec![NO]);
        assert_eq!(answers(&h, &word, &context(SHOWS_LOCATIONS, &[]), &[1]), vec![YES]);
    }

    #[test]
    fn rules_are_found_by_their_names_of_now() {
        let mut h = History::default();
        assert!(h.put(1, 1, &connection("10.0.0.1", None, "slack", Some("id-1"), "de")));
        let rule = search(RULE as u8, "work");
        assert_eq!(answers(&h, &rule, &context(0, &[]), &[1]), vec![NO]);
        assert_eq!(answers(&h, &rule, &context(0, &[("id-1", "work chat")]), &[1]), vec![YES]);
    }

    #[test]
    fn replaced_and_removed_entries_do_not_keep_their_texts_for_good() {
        let mut h = History::default();
        for round in 0..5_u64 {
            for i in 0..2_000_u64 {
                let ip = format!("10.{round}.{}.{}", i / 250, i % 250);
                assert!(h.put(i, round, &connection(&ip, Some(&format!("h{round}-{i}.example")), "app", None, "de")));
            }
        }
        h.remove(0);
        assert_eq!(h.len(), 1_999);
        let (texts, lists, shapes) = h.counts();
        assert!(texts + lists + shapes < 3 * 6 * 2_000, "{texts} {lists} {shapes}");
        let app = search(0, "app");
        let mut out = vec![9; 3];
        assert!(h.select(&app, &context(0, &[]), &[0, 1, 1_999], &[4, 4, 3], &mut out).is_some());
        assert_eq!(out, vec![UNKNOWN, YES, UNKNOWN]);
        h.retain(&[1]);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn a_connection_put_again_with_the_same_texts_leaves_nothing_to_gather() {
        let mut h = History::default();
        for stamp in 0..50_u64 {
            for i in 0..2_000_u64 {
                assert!(h.put(i, stamp, &connection(&format!("10.0.{}.{}", i / 250, i % 250), None, "app", None, "de")));
            }
        }
        assert!(h.stale > 45 * 2_000, "{}", h.stale);
    }

    #[test]
    fn a_context_that_is_not_whole_or_lengths_that_differ_are_refused() {
        let h = History::default();
        let app = search(0, "a");
        let mut out = [0_u8; 2];
        assert!(h.select(&app, &[], &[1, 2], &[1, 2], &mut out).is_none());
        assert!(h.select(&app, &context(0, &[]), &[1], &[1], &mut out).is_none());
        assert!(h.select(&app, &context(0, &[]), &[1, 2], &[1], &mut out).is_none());
    }
}
