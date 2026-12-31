
use crate::address::Ip;
use std::collections::HashMap;
use std::hash::Hash;

type Text = Vec<u8>;

const UNCHECKED_ADDRESSES: usize = 64;

const PROGRAM_SHARE: usize = 4;

#[derive(Clone, Default)]
pub struct SeenNames {
    by_address: HashMap<(Text, Option<Text>), (Text, f64)>,
    by_name: HashMap<(Text, Option<Text>), HashMap<Text, f64>>,
    system_aliases: HashMap<Text, (Vec<Text>, f64)>,
    program_aliases: HashMap<(Text, Text), (Vec<Text>, f64)>,
    capacity: usize,
    lifetime: f64,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Attribution {
    pub primary: Option<Text>,
    pub alternative: Option<Option<Text>>,
}

impl SeenNames {
    pub fn new(capacity: usize, lifetime: f64) -> Self {
        Self { capacity: capacity.max(16), lifetime, ..Self::default() }
    }

    pub fn len(&self) -> usize {
        self.by_address.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_address.is_empty()
    }

    fn is_fresh(&self, at: f64, now: f64) -> bool {
        now - at < self.lifetime
    }

    pub fn record(&mut self, name: &[u8], addresses: &[&[u8]], scope: Option<&[u8]>, now: f64) {
        let scope = scope.map(<[u8]>::to_vec);
        for address in addresses {
            self.by_address.insert((address.to_vec(), scope.clone()), (name.to_vec(), now));
        }
        let lifetime = self.lifetime;
        let known = self.by_name.entry((name.to_vec(), scope)).or_default();
        for address in addresses {
            known.insert(address.to_vec(), now);
        }
        if known.len() > UNCHECKED_ADDRESSES {
            known.retain(|_, at| now - *at < lifetime);
        }
        self.trim(now);
    }

    pub fn record_aliases(&mut self, name: &[u8], aliases: Vec<Text>, scope: Option<&[u8]>, now: f64) {
        let (capacity, lifetime) = (self.capacity, self.lifetime);
        match scope {
            None => keep_aliases(&mut self.system_aliases, name.to_vec(), aliases, now, capacity, lifetime),
            Some(scope) => {
                let key = (scope.to_vec(), name.to_vec());
                keep_aliases(&mut self.program_aliases, key, aliases, now, capacity / PROGRAM_SHARE, lifetime);
            }
        }
    }

    pub fn forget_aliases(&mut self) {
        self.system_aliases = HashMap::new();
        self.program_aliases = HashMap::new();
    }

    pub fn aliases(&self, name: &[u8], scope: Option<&[u8]>, now: f64) -> Vec<&[u8]> {
        let own = scope.filter(|_| !self.program_aliases.is_empty()).and_then(|scope| self.program_aliases.get(&(scope.to_vec(), name.to_vec())));
        let system = self.system_aliases.get(name);
        let mut found: Vec<&[u8]> = Vec::new();
        for alias in own.into_iter().chain(system).filter(|(_, at)| self.is_fresh(*at, now)).flat_map(|(names, _)| names) {
            if !found.contains(&alias.as_slice()) {
                found.push(alias);
            }
        }
        found
    }

    fn trim(&mut self, now: f64) {
        let (capacity, lifetime) = (self.capacity, self.lifetime);
        if self.by_address.len() > capacity {
            self.by_address.retain(|_, (_, at)| now - *at < lifetime);
            if self.by_address.len() > capacity {
                let cutoff = median(self.by_address.values().map(|(_, at)| *at).collect());
                self.by_address.retain(|_, (_, at)| *at > cutoff);
            }
        }
        if self.by_name.len() > capacity {
            self.by_name.retain(|_, known| {
                known.retain(|_, at| now - *at < lifetime);
                !known.is_empty()
            });
            if self.by_name.len() > capacity {
                let latest = |known: &HashMap<Text, f64>| known.values().copied().fold(f64::NEG_INFINITY, f64::max);
                let cutoff = median(self.by_name.values().map(latest).collect());
                self.by_name.retain(|_, known| latest(known) > cutoff);
            }
        }
    }

    pub fn name(&self, address: &[u8], scope: Option<&[u8]>, now: f64) -> Option<&[u8]> {
        let own = scope.and_then(|scope| self.by_address.get(&(address.to_vec(), Some(scope.to_vec()))));
        let system = self.by_address.get(&(address.to_vec(), None));
        let own = own.filter(|(_, at)| self.is_fresh(*at, now));
        let system = system.filter(|(_, at)| self.is_fresh(*at, now));
        match (own, system) {
            (Some(own), Some(system)) => Some(if system.1 > own.1 { &system.0 } else { &own.0 }),
            (one, other) => one.or(other).map(|(name, _)| name.as_slice()),
        }
    }

    pub fn addresses(&self, name: &[u8], scope: Option<&[u8]>, now: f64) -> Vec<&[u8]> {
        self.by_name
            .get(&(name.to_vec(), scope.map(<[u8]>::to_vec)))
            .map(|known| known.iter().filter(|(_, at)| self.is_fresh(**at, now)).map(|(address, _)| address.as_slice()).collect())
            .unwrap_or_default()
    }

    pub fn attribute(&self, claim: Option<&[u8]>, address: &[u8], scope: Option<&[u8]>, now: f64) -> Attribution {
        let system = self.name(address, None, now);
        let Some(candidate) = claim.or_else(|| self.name(address, scope, now)) else {
            return Attribution { primary: None, alternative: None };
        };
        let backing = self.addresses(&normalized(candidate), None, now);
        let alone = Attribution { primary: Some(candidate.to_vec()), alternative: None };
        if backing.contains(&address) || system == Some(candidate) {
            return alone;
        }
        let contradicted = claim.is_some() && !backing.is_empty();
        if !contradicted && system.is_none() {
            return alone;
        }
        Attribution { primary: Some(candidate.to_vec()), alternative: Some(system.map(<[u8]>::to_vec)) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Shared,
    Program,
    Original,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    NotAsked,
    Unknown,
    SystemResolver,
    Program,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasScope {
    Nobody,
    Everyone,
    Asker,
    AskWho,
}

pub fn alias_scope<'a>(source: Source, server: &str, port: u16, mut system: impl Iterator<Item = &'a str>, asker: Asker) -> AliasScope {
    if source == Source::Shared || (source == Source::Original && port == 53 && system.any(|known| is_same_server(server, known))) {
        return AliasScope::Everyone;
    }
    match asker {
        Asker::NotAsked => AliasScope::AskWho,
        Asker::Unknown => AliasScope::Nobody,
        Asker::Program => AliasScope::Asker,
        Asker::SystemResolver if source == Source::Original => AliasScope::Everyone,
        Asker::SystemResolver => AliasScope::Nobody,
    }
}

fn is_same_server(server: &str, system: &str) -> bool {
    let (address, zone) = zoned(server);
    let (known, known_zone) = zoned(system);
    address.is_some() && address == known && (zone.is_empty() || if known_zone.is_empty() { zone != "lo0" } else { zone == known_zone })
}

fn zoned(server: &str) -> (Option<Ip>, &str) {
    let (address, zone) = server.split_once('%').unwrap_or((server, ""));
    (Ip::read(address), zone)
}

fn keep_aliases<Key: Eq + Hash>(known: &mut HashMap<Key, (Vec<Text>, f64)>, key: Key, aliases: Vec<Text>, now: f64, capacity: usize,
                                lifetime: f64) {
    if aliases.is_empty() {
        known.remove(&key);
        return;
    }
    known.insert(key, (aliases, now));
    if known.len() > capacity {
        known.retain(|_, (_, at)| now - *at < lifetime);
        if known.len() > capacity {
            let cutoff = median(known.values().map(|(_, at)| *at).collect());
            known.retain(|_, (_, at)| *at > cutoff);
        }
    }
}

fn normalized(name: &[u8]) -> Vec<u8> {
    let is_plain = name.last() != Some(&b'.') && name.iter().all(|c| (0x21..=0x7e).contains(c) && !c.is_ascii_uppercase());
    if is_plain {
        return name.to_vec();
    }
    let text = String::from_utf8_lossy(name);
    let lowered = crate::address::trim_spaces(&text).to_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).as_bytes().to_vec()
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values.get(values.len() / 2).copied().unwrap_or(f64::NEG_INFINITY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_sees_its_own_answers_and_the_systems() {
        let mut names = SeenNames::new(16, 100.0);
        names.record(b"system.example", &[b"1.1.1.1"], None, 0.0);
        names.record(b"own.example", &[b"2.2.2.2"], Some(b"app"), 0.0);
        assert_eq!(names.name(b"2.2.2.2", Some(b"app"), 1.0), Some(&b"own.example"[..]));
        assert_eq!(names.name(b"2.2.2.2", Some(b"other"), 1.0), None);
        assert_eq!(names.name(b"1.1.1.1", Some(b"app"), 1.0), Some(&b"system.example"[..]));
        assert_eq!(names.name(b"1.1.1.1", None, 100.0), None);
    }

    #[test]
    fn a_claim_the_system_contradicts_has_an_alternative() {
        let mut names = SeenNames::new(16, 100.0);
        names.record(b"bank.example", &[b"1.1.1.1"], None, 0.0);
        let found = names.attribute(Some(b"bank.example"), b"6.6.6.6", Some(b"app"), 1.0);
        assert_eq!(found, Attribution { primary: Some(b"bank.example".to_vec()), alternative: Some(None) });
        let backed = names.attribute(Some(b"bank.example"), b"1.1.1.1", Some(b"app"), 1.0);
        assert_eq!(backed.alternative, None);
    }

    #[test]
    fn the_server_that_answered_says_whom_its_aliases_count_for() {
        let scope = |source, server, port, asker| alias_scope(source, server, port, ["10.0.0.1", "fe80::1%en0", "fe80::2"].into_iter(), asker);
        assert_eq!(scope(Source::Shared, "", 0, Asker::NotAsked), AliasScope::Everyone);
        for server in ["10.0.0.1", "fe80::1", "fe80::1%en0", "fe80::1%", "FE80:0::1%en0", "fe80::2%en7"] {
            assert_eq!(scope(Source::Original, server, 53, Asker::NotAsked), AliasScope::Everyone, "{server}");
        }
        for server in ["10.0.0.2", "fe80::1%en1", "fe80::2%lo0", "", "%en0", "name"] {
            assert_eq!(scope(Source::Original, server, 53, Asker::NotAsked), AliasScope::AskWho, "{server}");
        }
        assert_eq!(scope(Source::Original, "10.0.0.1", 5_353, Asker::Program), AliasScope::Asker);
        assert_eq!(scope(Source::Program, "10.0.0.1", 53, Asker::SystemResolver), AliasScope::Nobody);
        assert_eq!(scope(Source::Original, "10.0.0.2", 53, Asker::SystemResolver), AliasScope::Everyone);
        assert_eq!(scope(Source::Original, "10.0.0.2", 53, Asker::Unknown), AliasScope::Nobody);
    }

    #[test]
    fn aliases_have_a_scope_a_lifetime_and_a_limit() {
        let mut names = SeenNames::new(16, 100.0);
        let text = |name: &str| name.as_bytes().to_vec();
        names.record_aliases(b"m.shop.example", vec![text("tracker.example")], None, 0.0);
        names.record_aliases(b"m.shop.example", vec![text("own.example"), text("tracker.example")], Some(b"app"), 0.0);
        assert_eq!(names.aliases(b"m.shop.example", Some(b"app"), 1.0), [&b"own.example"[..], b"tracker.example"]);
        assert_eq!(names.aliases(b"m.shop.example", Some(b"other"), 1.0), [b"tracker.example"]);
        assert!(names.aliases(b"tracker.example", None, 1.0).is_empty());
        assert!(names.aliases(b"m.shop.example", None, 100.0).is_empty());
        let mut other = names.clone();
        other.forget_aliases();
        assert!(other.aliases(b"m.shop.example", Some(b"app"), 1.0).is_empty());
        names.record_aliases(b"m.shop.example", Vec::new(), None, 2.0);
        assert!(names.aliases(b"m.shop.example", Some(b"other"), 3.0).is_empty());
        for index in 0..400u16 {
            names.record_aliases(format!("n{index}").as_bytes(), vec![text("a.example")], None, 10.0 + f64::from(index) / 100.0);
            assert!(names.system_aliases.len() <= 16);
        }
        assert_eq!(names.aliases(b"n399", None, 14.0).len(), 1);
    }

    #[test]
    fn programs_cannot_push_out_the_systems_aliases() {
        let mut names = SeenNames::new(64, 1000.0);
        let alias = || vec![b"tracker.example".to_vec()];
        names.record_aliases(b"m.shop.example", alias(), None, 0.0);
        for index in 0..500u16 {
            names.record_aliases(format!("n{index}").as_bytes(), alias(), Some(format!("app{}", index % 3).as_bytes()), 1.0 + f64::from(index));
        }
        assert_eq!(names.aliases(b"m.shop.example", Some(b"other"), 501.0), [b"tracker.example"]);
        assert_eq!(names.aliases(b"n499", Some(b"app1"), 501.0), [b"tracker.example"]);
        let kept = (0..500u16).filter(|i| !names.aliases(format!("n{i}").as_bytes(), Some(format!("app{}", i % 3).as_bytes()), 501.0).is_empty());
        assert!(kept.count() <= 16);
    }

    #[test]
    fn past_the_capacity_the_older_half_goes() {
        let mut names = SeenNames::new(16, 1000.0);
        for index in 0..40u8 {
            names.record(format!("n{index}").as_bytes(), &[&[index]], None, f64::from(index));
        }
        assert!(names.len() <= 16);
        assert!(names.name(&[39], None, 40.0).is_some());
        assert!(names.name(&[0], None, 40.0).is_none());
    }
}
