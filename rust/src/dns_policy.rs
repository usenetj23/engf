
use crate::address::Ip;
use crate::dns::{is_valid_name, normalize};
use crate::suffixes::{Added, Suffixes};
use std::collections::HashMap;
use std::sync::Arc;

pub const MOST_NAMES: usize = 200_000;
pub const MOST_OVERRIDES: usize = 4_096;
pub const MOST_LISTS: usize = 512;

const A: u16 = 1;
const AAAA: u16 = 28;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    NoName,
    NoData,
    Addresses(Vec<Ip>),
}

impl Refusal {
    pub fn with(addresses: Vec<Ip>) -> Self {
        if addresses.is_empty() { Self::NoName } else { Self::Addresses(addresses) }
    }
}

#[derive(PartialEq, Eq, Debug)]
pub enum Decision<'a> {
    Forward,
    RefusedName(usize, &'a Refusal),
    RefusedKind,
    Own(&'a [Ip]),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Filling {
    Own,
    Refusing(u16),
    Reporting(u16),
}

type Overrides = HashMap<String, Vec<Ip>>;

#[derive(Clone)]
pub struct Policy {
    refused: Arc<Suffixes>,
    reported: Arc<Suffixes>,
    refusal: Refusal,
    refusals: Vec<Refusal>,
    reporting: u16,
    kinds: Vec<u16>,
    overrides: HashMap<String, Overrides>,
}

impl Policy {
    pub fn new(refusal: Refusal, kinds: &[u16]) -> Self {
        Self {
            refused: Arc::default(), reported: Arc::default(), refusal, refusals: Vec::new(), reporting: 0, kinds: kinds.to_vec(), overrides: HashMap::new(),
        }
    }

    pub fn open(&mut self, refusal: Option<Refusal>) -> Option<Filling> {
        if self.refusals.len().saturating_add(self.reporting.into()) >= MOST_LISTS {
            return None;
        }
        let Some(refusal) = refusal else {
            let number = self.reporting;
            self.reporting = number.saturating_add(1);
            return Some(Filling::Reporting(number));
        };
        if self.reporting > 0 {
            return None;
        }
        self.refusals.push(refusal);
        u16::try_from(self.refusals.len()).ok().map(Filling::Refusing)
    }

    pub fn add(&mut self, name: &str, filling: Filling) -> bool {
        if filling != Filling::Own && self.refused.len().saturating_add(self.reported.len()) >= MOST_NAMES {
            return false;
        }
        let (names, number) = match filling {
            Filling::Own => (&mut self.refused, 0),
            Filling::Refusing(number) => (&mut self.refused, number),
            Filling::Reporting(number) => (&mut self.reported, number),
        };
        if let Some(names) = Arc::get_mut(names) {
            if names.add(name.as_bytes(), number) == Added::Refused {
                names.add(normalize(name).as_bytes(), number);
            }
        }
        true
    }

    pub fn finish(&mut self) {
        for names in [&mut self.refused, &mut self.reported] {
            if let Some(names) = Arc::get_mut(names) {
                names.shrink();
            }
        }
    }

    pub fn add_hosts(&mut self, profile: &str, line: &str) {
        let mut words = line.split_whitespace();
        let Some(address) = words.next().and_then(Ip::read) else { return };
        for name in words.map(normalize).filter(|name| is_valid_name(name)).map(|name| normalize(&name)) {
            self.overrides.entry(profile.into()).or_default().entry(name).or_default().push(address);
        }
    }

    pub fn set_override(&mut self, profile: &str, name: &str, addresses: Vec<Ip>, is_bounded: bool) -> bool {
        let name = normalize(name);
        if !is_valid_name(&name) {
            return false;
        }
        if addresses.is_empty() {
            if let Some(names) = self.overrides.get_mut(profile) {
                names.remove(&name);
            }
            return true;
        }
        let names = self.overrides.entry(profile.into()).or_default();
        if is_bounded && names.len() >= MOST_OVERRIDES && !names.contains_key(&name) {
            return false;
        }
        names.insert(name, addresses);
        true
    }

    pub fn overrides(&self, profile: &str) -> impl Iterator<Item = (&str, &[Ip])> {
        self.overrides.get(profile).into_iter().flatten().map(|(name, addresses)| (name.as_str(), addresses.as_slice()))
    }

    pub fn decide(&self, profile: &str, name: &str, kind: Option<u16>) -> Decision<'_> {
        let name = normalize(name);
        if let Some(own) = self.overrides.get(profile).and_then(|names| names.get(name.as_str())) {
            return Decision::Own(own);
        }
        if kind.is_some_and(|kind| self.kinds.contains(&kind)) {
            return Decision::RefusedKind;
        }
        let Some((length, number)) = self.refused.find(name.as_bytes()) else { return Decision::Forward };
        let refusal = usize::from(number).checked_sub(1).and_then(|place| self.refusals.get(place)).unwrap_or(&self.refusal);
        Decision::RefusedName(length, refusal)
    }

    pub fn reported(&self, profile: &str, name: &str) -> Option<(u16, usize)> {
        let name = normalize(name);
        if self.reported.is_empty() || self.decide(profile, &name, None) != Decision::Forward {
            return None;
        }
        self.reported.find(name.as_bytes()).map(|(length, number)| (number, length))
    }
}

pub fn is_answer_to(kind: Option<u16>, address: &Ip) -> bool {
    match kind {
        Some(A) => address.bytes().len() == 4,
        Some(AAAA) => address.bytes().len() == 16,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ip {
        Ip::read(text).unwrap()
    }

    #[test]
    fn own_addresses_come_first_then_kinds_then_names() {
        let mut policy = Policy::new(Refusal::NoName, &[16]);
        policy.add("ADS.Example.", Filling::Own);
        policy.add_hosts("default", "10.0.0.5  Nas.Example x.ads.example bad!name nas.example");
        policy.add_hosts("default", "::1\tnas.example");
        policy.add_hosts("default", "nonsense nas.example");
        policy.add_hosts("dots", "::1 a.example..");
        assert_eq!(policy.decide("dots", "a.example", None), Decision::Own(&[ip("::1")]));
        let own = [ip("10.0.0.5"), ip("10.0.0.5"), ip("::1")];
        assert_eq!(policy.decide("default", "nas.example", Some(16)), Decision::Own(&own));
        assert_eq!(policy.decide("default", "x.ads.example", None), Decision::Own(&own[..1]));
        for written in ["x.ads.example.", "x.ads.example "] {
            assert_eq!(policy.decide("default", written, None), Decision::Own(&own[..1]));
        }
        assert_eq!(policy.decide("default", "y.x.ads.example", None), Decision::RefusedName(11, &Refusal::NoName));
        assert_eq!(policy.decide("other", "nas.example", None), Decision::Forward);
        assert_eq!(policy.decide("default", "ads.example", Some(16)), Decision::RefusedKind);
        assert_eq!(policy.decide("default", "ads.example", None), Decision::RefusedName(11, &Refusal::NoName));
        assert_eq!(policy.decide("default", "bads.example", Some(1)), Decision::Forward);
        assert_eq!(policy.overrides("default").count(), 2);
    }

    #[test]
    fn decide_and_reported_normalize_uppercase_and_trailing_dot_names() {
        let mut policy = Policy::new(Refusal::NoName, &[]);
        assert!(policy.set_override("default", "ads.example", vec![ip("10.0.0.9")], true));
        assert_eq!(policy.decide("default", "ADS.Example.", None), Decision::Own(&[ip("10.0.0.9")]));
        policy.add("blocked.example", Filling::Own);
        assert_eq!(policy.decide("default", "ADS.Example.", None), Decision::Own(&[ip("10.0.0.9")]));
        assert_eq!(policy.decide("", "BLOCKED.Example.", None), Decision::RefusedName(15, &Refusal::NoName));
        let trial = policy.open(None).unwrap();
        policy.add("tracked.example", trial);
        assert_eq!(policy.reported("", "TRACKED.Example."), Some((0, 15)));
        assert_eq!(policy.reported("", "x.TRACKED.Example."), Some((0, 15)));
    }

    #[test]
    fn a_name_keeps_its_first_answer_and_a_report_never_weakens_one() {
        let mut policy = Policy::new(Refusal::with(vec![ip("192.0.2.1")]), &[]);
        policy.add("own.example", Filling::Own);
        let quiet = policy.open(Some(Refusal::NoData)).unwrap();
        let gone = policy.open(Some(Refusal::with(Vec::new()))).unwrap();
        let trial = policy.open(None).unwrap();
        assert_eq!(policy.open(Some(Refusal::NoData)), None);
        for name in ["own.example", "a.example"] {
            assert!(policy.add(name, quiet) && policy.add(name, gone) && policy.add(name, trial));
        }
        policy.add("b.a.example", trial);
        policy.add("c.example", gone);
        policy.add("d.example", trial);
        assert_eq!(policy.decide("", "own.example", None), Decision::RefusedName(11, &Refusal::Addresses(vec![ip("192.0.2.1")])));
        assert_eq!(policy.decide("", "a.example", None), Decision::RefusedName(9, &Refusal::NoData));
        assert_eq!(policy.decide("", "c.example", None), Decision::RefusedName(9, &Refusal::NoName));
        assert_eq!((policy.reported("", "b.a.example"), policy.reported("", "x.d.example")), (None, Some((0, 9))));
    }

    #[test]
    fn names_and_lists_past_the_most_are_left_out() {
        let mut policy = Policy::new(Refusal::NoName, &[]);
        for number in 0..MOST_NAMES {
            policy.add(&format!("n{number}.example"), Filling::Own);
        }
        let list = policy.open(Some(Refusal::NoData)).unwrap();
        assert!(!policy.add("late.example", list) && policy.add("mine.example", Filling::Own));
        assert_eq!((1..=MOST_LISTS).filter(|_| policy.open(None).is_some()).count(), MOST_LISTS - 1);
    }

    #[test]
    fn a_copy_has_its_own_addresses() {
        let mut policy = Policy::new(Refusal::NoName, &[]);
        assert!(policy.set_override("Home", "A.Example.", vec![ip("10.0.0.1")], true));
        let mut copy = policy.clone();
        assert!(copy.set_override("Home", "a.example", Vec::new(), true) && !copy.set_override("Home", "a b", Vec::new(), true));
        assert_eq!((policy.overrides("Home").count(), copy.overrides("Home").count()), (1, 0));
        for number in 0..=MOST_OVERRIDES {
            assert_eq!(copy.set_override("Home", &format!("h{number}"), vec![ip("::1")], true), number < MOST_OVERRIDES);
        }
        assert!(copy.set_override("Home", "h0", vec![ip("::2")], true) && copy.set_override("Home", "more", vec![ip("::2")], false));
    }

    #[test]
    fn an_answer_has_the_shape_that_was_asked_for() {
        let (four, six) = (ip("192.0.2.1"), ip("2001:db8::1"));
        assert!(is_answer_to(Some(1), &four) && !is_answer_to(Some(1), &six) && is_answer_to(Some(28), &six));
        assert!(!is_answer_to(Some(65), &four) && !is_answer_to(None, &four));
    }
}
