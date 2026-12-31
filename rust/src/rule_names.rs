
use crate::wire::{Reader, Text, Writer};
use std::collections::BTreeSet;

struct Rule {
    name: Text,
    allows: bool,
    allows_at_times: bool,
    denies: bool,
    is_blanket: bool,
    has_schedule: bool,
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { name: r.text()?, allows: r.bool()?, allows_at_times: r.bool()?, denies: r.bool()?, is_blanket: r.bool()?, has_schedule: r.bool()? })
    }
}

fn with_those_above(name: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let labels: Vec<&[u8]> = name.split(|byte| *byte == b'.').filter(|label| !label.is_empty()).collect();
    (0..labels.len()).map(move |from| labels.get(from..).unwrap_or_default().join(&b'.'))
}

pub fn read(bytes: &[u8]) -> Option<Vec<u8>> {
    let rules = Reader::new(bytes).list(Rule::read)?;
    let spared: BTreeSet<Vec<u8>> = rules.iter().filter(|rule| rule.allows || rule.allows_at_times).flat_map(|rule| with_those_above(&rule.name)).collect();
    let is_denied = |rule: &&Rule| rule.denies && rule.is_blanket && !rule.has_schedule && !rule.allows_at_times;
    let denied: BTreeSet<&[u8]> = rules.iter().filter(is_denied).map(|rule| &*rule.name).filter(|name| !spared.contains(*name)).collect();
    let mut w = Writer::default();
    w.count(denied.len());
    denied.iter().for_each(|name| w.bytes(name));
    w.count(spared.len());
    spared.iter().for_each(|name| w.bytes(name));
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(rules: &[(&str, [bool; 5])]) -> Vec<u8> {
        let mut w = Writer::default();
        w.list(rules, |w, (name, flags)| {
            w.text(name);
            flags.iter().for_each(|flag| w.flag(*flag));
        });
        w.bytes
    }

    fn names(rules: &[(&str, [bool; 5])]) -> (Vec<String>, Vec<String>) {
        let answer = read(&block(rules)).unwrap();
        let mut r = Reader::new(&answer);
        let mut list = || r.list(Reader::text).unwrap().iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
        (list(), list())
    }

    const ALLOW: [bool; 5] = [true, false, false, false, false];
    const DENY: [bool; 5] = [false, false, true, true, false];

    #[test]
    fn an_allowed_name_and_all_above_it_are_spared() {
        let (denied, spared) = names(&[("a.b.example", ALLOW), ("b.example", DENY), ("c.b.example", DENY), ("..", ALLOW)]);
        assert_eq!((denied, spared), (vec!["c.b.example".into()], vec!["a.b.example".into(), "b.example".into(), "example".into()]));
    }

    #[test]
    fn only_a_deny_for_all_and_always_goes_to_dns() {
        let (denied, spared) = names(&[
            ("a.example", DENY),
            ("b.example", [false, false, true, false, false]),
            ("c.example", [false, false, true, true, true]),
            ("d.example", [false, true, true, true, true]),
            ("e.example", [false, false, false, true, false]),
        ]);
        assert_eq!((denied, spared), (vec!["a.example".into()], vec!["d.example".into(), "example".into()]));
        assert_eq!(read(&[1]), None);
    }
}
