
use crate::dns::{lowered, normalize};
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::wire::Reader;
use crate::words::Domains;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

const WINDOW: f64 = 600.0;
const LEARNING: f64 = 2.0 * WINDOW;
const FEWEST_TXT: usize = 40;
const FEWEST_NAMES: usize = 25;
const FACTOR: f64 = 4.0;
const SMOOTHING: f64 = 0.2;
const DATA_TYPES: [&str; 2] = ["TXT", "NULL"];
const MANY_PROGRAMS: usize = 256;

pub struct Lookup<'a> {
    program: &'a str,
    name: &'a str,
    kind: &'a str,
    at: f64,
}

impl<'a> Lookup<'a> {
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        let text = |r: &mut Reader<'a>| std::str::from_utf8(r.bytes()?).ok();
        Some(Self { program: text(r)?, name: text(r)?, kind: text(r)?, at: r.f64()? })
    }
}

#[derive(Debug, PartialEq)]
pub struct Unusual {
    pub program: String,
    pub texts: usize,
    pub usual_texts: f64,
    pub has_many_texts: bool,
    pub domain: Option<String>,
    pub names: usize,
    pub at: f64,
}

impl Unusual {
    pub fn write(&self, out: &mut Block) {
        out.text(&self.program);
        out.count(self.texts);
        out.f64(self.usual_texts);
        out.flag(self.has_many_texts);
        out.optional(self.domain.as_deref(), Block::text);
        out.count(self.names);
        out.f64(self.at);
    }
}

pub struct Known<'a> {
    pub edges: &'a Domains,
    pub suffixes: &'a PublicSuffixes,
}

struct Average {
    texts: f64,
    names: f64,
    since: f64,
}

#[derive(Default)]
pub struct Lookups(HashMap<String, Average>);

#[derive(Default)]
struct Asked {
    texts: usize,
    names: BTreeMap<String, HashSet<String>>,
    last: Option<f64>,
}

#[allow(clippy::cast_precision_loss)]
fn is_unusual(count: usize, fewest: usize, usual: f64) -> bool {
    count >= fewest && count as f64 >= FACTOR * usual
}

impl Lookups {
    #[allow(clippy::cast_precision_loss)]
    pub fn observe(&mut self, lookups: &[Lookup], now: f64, known: &Known) -> Vec<Unusual> {
        let mut asked: BTreeMap<&str, Asked> = BTreeMap::new();
        for lookup in lookups.iter().filter(|l| l.at >= now - WINDOW && !crate::due::is_ahead(l.at, now) && !l.program.is_empty() && !l.name.is_empty()) {
            let asked = asked.entry(lookup.program).or_default();
            asked.texts = asked.texts.saturating_add(usize::from(DATA_TYPES.contains(&lookup.kind)));
            if known.edges.find(lookup.name.as_bytes()).is_none() {
                let name = normalize(lookup.name);
                let domain = String::from_utf8_lossy(known.suffixes.base(name.as_bytes())).into_owned();
                asked.names.entry(domain).or_default().insert(lowered(lookup.name));
            }
            asked.last = asked.last.map_or(Some(lookup.at), |last| Some(last.max(lookup.at)));
        }
        let mut found = Vec::new();
        for (program, asked) in &asked {
            let most = asked.names.iter().map(|(domain, names)| (names.len(), Reverse(domain))).max();
            let (names, domain) = most.map_or((0, None), |(count, Reverse(domain))| (count, Some(domain)));
            let average = self.0.get_mut(*program);
            let (usual_texts, usual_names) = average.as_ref().map_or((0.0, 0.0), |average| (average.texts, average.names));
            let (has_many_texts, has_many_names) = (is_unusual(asked.texts, FEWEST_TXT, usual_texts), is_unusual(names, FEWEST_NAMES, usual_names));
            match average {
                None => {
                    self.0.insert((*program).into(), Average { texts: asked.texts as f64, names: names as f64, since: now });
                }
                Some(average) if crate::due::is_ahead(average.since, now) => {
                    average.since = now;
                    average.learn(asked.texts as f64, names as f64);
                }
                Some(average) if (has_many_texts || has_many_names) && now - average.since >= LEARNING => found.push(Unusual {
                    program: (*program).into(), texts: asked.texts, usual_texts, has_many_texts,
                    domain: domain.filter(|_| has_many_names).cloned(), names, at: asked.last.unwrap_or(now),
                }),
                Some(average) => average.learn(asked.texts as f64, names as f64),
            }
        }
        for (_, average) in self.0.iter_mut().filter(|(program, _)| !asked.contains_key(program.as_str())) {
            average.learn(0.0, 0.0);
        }
        if self.0.len() > MANY_PROGRAMS {
            self.0.retain(|_, average| average.texts >= 0.5);
        }
        found
    }
}

impl Average {
    fn learn(&mut self, texts: f64, names: f64) {
        self.texts += SMOOTHING * (texts - self.texts);
        self.names += SMOOTHING * (names - self.names);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_000_000.0;

    struct Watch(Lookups, Domains);

    impl Watch {
        fn learned(program: &str) -> Self {
            let mut edges = Domains::default();
            edges.add(b"edge.example", 0);
            let mut watch = Self(Lookups::default(), edges);
            assert_eq!(watch.see(program, &["a.b"], "TXT", NOW - LEARNING), []);
            assert_eq!(watch.see(program, &["a.b"], "TXT", NOW - WINDOW), []);
            watch
        }

        fn see(&mut self, program: &str, names: &[&str], kind: &str, now: f64) -> Vec<Unusual> {
            let lookups: Vec<Lookup> = names.iter().map(|name| Lookup { program, name, kind, at: now - 30.0 }).collect();
            self.0.observe(&lookups, now, &Known { edges: &self.1, suffixes: &PublicSuffixes::default() })
        }

        fn texts(&mut self, count: usize, now: f64) -> usize {
            self.see("p", &vec!["a.b"; count], "TXT", now).len()
        }
    }

    fn numbered(count: usize, domain: &str) -> Vec<String> {
        (0..count).map(|n| format!("C{n}.{domain}")).collect()
    }

    #[test]
    fn many_texts() {
        let mut w = Watch::learned("p");
        assert_eq!(w.texts(39, NOW), 0);
        let mut w = Watch::learned("p");
        assert_eq!(w.see("p", &["a.b"; 40], "NULL", NOW), [Unusual {
            program: "p".into(), texts: 40, usual_texts: 1.0, has_many_texts: true, domain: None, names: 1, at: NOW - 30.0,
        }]);
        assert_eq!(w.texts(40, NOW), 1, "an unusual window does not become usual");
        assert_eq!(w.see("p", &["a.b"; 90], "A", NOW), []);
    }

    #[test]
    fn many_names_under_one_domain() {
        let see = |names: &[String]| {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            Watch::learned("p").see("p", &names, "A", NOW).pop().map(|found| (found.domain, found.names, found.has_many_texts))
        };
        assert_eq!(see(&numbered(25, "tunnel.example")), Some((Some("tunnel.example".into()), 25, false)));
        assert_eq!(see(&numbered(24, "tunnel.example")), None);
        assert_eq!(see(&numbered(90, "edge.example")), None);
        assert_eq!(see(&[numbered(24, "a.example"), numbered(24, "A.EXAMPLE")].concat()), None);
        assert_eq!(see(&[numbered(30, "z.example"), numbered(30, "b.example"), numbered(29, "a.example")].concat()).unwrap().0.as_deref(), Some("b.example"));
    }

    #[test]
    fn a_program_is_learned_first_and_judged_by_its_own_average() {
        let mut w = Watch(Lookups::default(), Domains::default());
        for minute in 0..20 {
            assert_eq!(w.texts(60, NOW + f64::from(minute) * 60.0), 0);
        }
        assert_eq!((w.texts(239, NOW + LEARNING), w.texts(400, NOW + LEARNING)), (0, 1));
        let mut w = Watch(Lookups::default(), Domains::default());
        assert_eq!((w.texts(0, NOW), w.texts(1, NOW), w.texts(400, NOW + 1_199.9)), (0, 0, 0));
        let mut w = Watch::learned("p");
        let see = |w: &mut Watch, count| w.see("p", &numbered(count, "a.example").iter().map(String::as_str).collect::<Vec<_>>(), "A", NOW).len();
        assert_eq!((see(&mut w, 24), see(&mut w, 24), see(&mut w, 38), see(&mut w, 37)), (0, 0, 1, 0));
        let mut w = Watch::learned("p");
        w.texts(39, NOW);
        let average = |w: &Watch| w.0 .0.get("p").unwrap().texts;
        assert!((average(&w) - 8.6).abs() < 1e-9);
        w.see("other", &["a.b"], "A", NOW);
        assert!((average(&w) - 6.88).abs() < 1e-9);
    }

    #[test]
    fn old_lookups_and_those_of_nobody_do_not_count() {
        let mut w = Watch::learned("p");
        let see = |w: &mut Watch, program, name, at| {
            let lookups: Vec<Lookup> = (0..50).map(|_| Lookup { program, name, kind: "TXT", at }).collect();
            w.0.observe(&lookups, NOW, &Known { edges: &w.1, suffixes: &PublicSuffixes::default() }).len()
        };
        assert_eq!((see(&mut w, "p", "a.b", NOW - 600.1), see(&mut w, "p", "", NOW), see(&mut w, "", "a.b", NOW), see(&mut w, "p", "a.b", NOW - 600.0)), (0, 0, 0, 1));
        assert!(!w.0 .0.contains_key(""));
    }

    #[test]
    fn programs_that_hardly_ask_make_room() {
        let mut w = Watch(Lookups::default(), Domains::default());
        w.texts(9, NOW);
        for number in 0..MANY_PROGRAMS {
            assert_eq!(w.0 .0.len(), number + 1);
            w.see(&format!("q{number}"), &["a.b"], "A", NOW);
            w.texts(9, NOW);
        }
        assert_eq!(w.0 .0.len(), 1);
        let mut w = Watch(Lookups::default(), Domains::default());
        for number in 0..=MANY_PROGRAMS {
            w.see(&format!("q{number}"), &["a.b"], "TXT", NOW);
        }
        assert_eq!(w.0 .0.len(), 4);
    }

    #[test]
    fn the_time_is_the_one_of_the_last_lookup_and_swift_gets_it_all() {
        let mut w = Watch::learned("p");
        let lookups: Vec<Lookup> = (0..60).map(|n| Lookup { program: "p", name: "a.b", kind: "TXT", at: NOW - f64::from((n * 7) % 60) }).collect();
        let found = w.0.observe(&lookups, NOW, &Known { edges: &w.1, suffixes: &PublicSuffixes::default() }).pop().unwrap();
        assert!((found.at - NOW).abs() < 1e-9);
        let mut out = Block::default();
        Unusual { has_many_texts: false, domain: Some("d".into()), at: 0.0, usual_texts: 0.0, texts: 2, names: 3, ..found }.write(&mut out);
        assert_eq!(out.bytes(), b"\x01\0\0\0p\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x01\0\0\0d\x03\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    }
}
