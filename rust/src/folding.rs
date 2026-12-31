
use crate::analysis::{is_in, is_range_in, may_share_addresses, Analysis};
use crate::archives::check::MOST_ENTRIES;
use crate::blocked::Address;
use crate::filter::objects::{self, servers};
use crate::programs::Action;
use crate::wire::{Reader, Text};
use std::collections::HashMap;

pub const NONE: u32 = u32::MAX;
const BOTH: u8 = 2;

#[derive(PartialEq)]
enum Server {
    Host(Text),
    Domain(Text),
    Range(Address, u32),
}

enum Servers {
    Any,
    Other(u32),
    One(Server),
    Listed(u32),
    Missing,
}

#[derive(Clone, Copy)]
enum Who {
    Other,
    Signed(u32),
    At(Option<u32>),
}

struct Rule {
    place: Option<u32>,
    kind: Option<u32>,
    count: usize,
    action: Action,
    is_plain: bool,
    is_enabled: bool,
    covers_helpers: bool,
    is_conditional: bool,
    has_own_list: bool,
    direction: u8,
    transport: u8,
    port: Option<u16>,
    who: Who,
    servers: Servers,
}

pub struct Folding {
    is_ordered: bool,
    blocklists: Vec<u32>,
    lists: Vec<Vec<Server>>,
    rules: Vec<Rule>,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Taken {
    pub keeper: u32,
    pub other: u32,
}

struct Fold<'a> {
    keeper: (u32, &'a Rule),
    position: usize,
    others: Vec<u32>,
    count: usize,
}

fn known(number: u32) -> Option<u32> {
    (number != NONE).then_some(number)
}

impl Server {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Host(r.text()?),
            1 => Self::Domain(r.text()?),
            2 => Self::Range(Address::from_bytes(r.bytes()?)?, r.u8()?.into()),
            _ => return None,
        })
    }

    fn named(server: objects::Server) -> Option<Self> {
        Some(match server {
            objects::Server::Host(name) => Self::Host(name.into_bytes().into()),
            objects::Server::Domain(name) => Self::Domain(name.into_bytes().into()),
            objects::Server::Range(range) => Self::Range(Address::from_bytes(range.network.bytes())?, range.prefix.into()),
        })
    }

    fn is_apart(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Range(a, long), Self::Range(b, short)) => !may_share_addresses((*a, *long), (*b, *short)),
            (Self::Host(a), Self::Host(b)) => a != b,
            (Self::Host(name), Self::Domain(domain)) | (Self::Domain(domain), Self::Host(name)) => !is_in(name, domain),
            (Self::Domain(a), Self::Domain(b)) => !is_in(a, b) && !is_in(b, a),
            _ => false,
        }
    }

    fn covers(&self, narrow: &Self) -> bool {
        match (self, narrow) {
            (Self::Domain(domain), Self::Host(name) | Self::Domain(name)) => is_in(name, domain),
            (Self::Host(a), Self::Host(b)) => a == b,
            (Self::Range(a, length), Self::Range(b, longer)) => is_range_in((*b, *longer), (*a, *length)),
            _ => false,
        }
    }
}

impl Who {
    fn is_apart(self, other: Self, both_allow: bool) -> bool {
        match (self, other) {
            (Self::Signed(a), Self::Signed(b)) => both_allow && a != b,
            (Self::At(Some(a)), Self::At(Some(b))) => a != b,
            _ => false,
        }
    }
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            place: known(r.u32()?),
            kind: known(r.u32()?),
            count: r.u32()? as usize,
            action: Action::read(r)?,
            is_plain: r.bool()?,
            is_enabled: r.bool()?,
            covers_helpers: r.bool()?,
            is_conditional: r.bool()?,
            has_own_list: r.bool()?,
            direction: r.u8()?,
            transport: r.u8()?,
            port: r.optional(Reader::u16)?,
            who: match r.u8()? {
                0 => Who::Other,
                1 => Who::Signed(r.u32()?),
                2 => Who::At(r.optional(Reader::u32)?),
                _ => return None,
            },
            servers: match r.u8()? {
                0 => Servers::Any,
                1 => Servers::Other(r.u32()?),
                2 => Servers::One(Server::read(r)?),
                3 => Servers::Listed(r.u32()?),
                4 => Servers::Missing,
                _ => return None,
            },
        })
    }

    fn decides_otherwise(&self, rule: &Self) -> bool {
        self.action != rule.action || !self.is_plain
    }
}

impl Folding {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let (is_ordered, blocklists) = (r.bool()?, r.list(Reader::u32)?);
        let lists = r.list(|r| {
            let entries = r.list(Reader::text)?;
            Some(entries.iter().filter_map(|entry| std::str::from_utf8(entry).ok()).flat_map(servers).filter_map(Server::named).collect())
        })?;
        let rules = r.list(Rule::read)?;
        r.is_empty().then_some(Self { is_ordered, blocklists, lists, rules })
    }

    fn numbered(&self) -> impl Iterator<Item = (u32, &Rule)> {
        (0..).zip(&self.rules)
    }

    fn servers<'a>(&'a self, rule: &'a Rule) -> Option<&'a [Server]> {
        match &rule.servers {
            Servers::One(server) => Some(std::slice::from_ref(server)),
            Servers::Listed(list) => self.lists.get(*list as usize).map(Vec::as_slice),
            Servers::Any | Servers::Other(_) | Servers::Missing => None,
        }
    }

    fn may_meet(&self, a: &Rule, b: &Rule) -> bool {
        let differ = |a: u8, b: u8, any: u8| a != any && b != any && a != b;
        if differ(a.direction, b.direction, BOTH) || differ(a.transport, b.transport, 0) || a.port.zip(b.port).is_some_and(|(a, b)| a != b) {
            return false;
        }
        let both_allow = a.action == Action::Allow && b.action == Action::Allow;
        if !a.covers_helpers && !b.covers_helpers && a.who.is_apart(b.who, both_allow) {
            return false;
        }
        let Some((mine, theirs)) = self.servers(a).zip(self.servers(b)) else { return true };
        mine.iter().any(|one| theirs.iter().any(|other| !one.is_apart(other)))
    }

    fn has_blocklist(&self, above: u32, below: u32) -> bool {
        self.blocklists.iter().any(|place| above < *place && *place < below)
    }

    pub fn folds(&self) -> Vec<Taken> {
        let mut listed: Vec<(u32, u32, &Rule)> = self.numbered().filter_map(|(number, rule)| Some((rule.place?, number, rule))).collect();
        listed.sort_by_key(|(place, ..)| *place);
        let can_move = |from: usize, to: usize| {
            let Some((first, between, last)) = listed.get(from..=to).and_then(|part| {
                let (first, rest) = part.split_first()?;
                let (last, between) = rest.split_last()?;
                Some((first, between, last))
            }) else {
                return false;
            };
            !self.is_ordered
                || !self.has_blocklist(first.0, last.0) && !between.iter().any(|(_, _, other)| other.decides_otherwise(last.2) && self.may_meet(other, last.2))
        };
        let mut found: Vec<Fold> = Vec::new();
        let mut by_kind: HashMap<u32, Vec<usize>> = HashMap::new();
        for (position, (_, number, rule)) in listed.iter().enumerate() {
            let Some(kind) = rule.kind else { continue };
            let same = by_kind.entry(kind).or_default();
            let taker = same.iter().copied().find(|fold| {
                found.get(*fold).is_some_and(|fold| fold.count.saturating_add(rule.count) <= MOST_ENTRIES && can_move(fold.position, position))
            });
            if let Some(fold) = taker.and_then(|taker| found.get_mut(taker)) {
                fold.others.push(*number);
                fold.count = fold.count.saturating_add(rule.count);
            } else {
                same.push(found.len());
                found.push(Fold { keeper: (*number, rule), position, others: Vec::new(), count: rule.count });
            }
        }
        found.iter().flat_map(|fold| fold.others.iter().map(|other| Taken { keeper: fold.keeper.0, other: *other })).collect()
    }

    pub fn taker(&self, analysis: Option<&Analysis>, decider: Option<Option<u32>>) -> Option<u32> {
        let (rule, others) = self.rules.split_last()?;
        let asked = u32::try_from(others.len()).ok()?;
        rule.kind?;
        let decides_at = |keeper: &Rule| {
            if !self.is_ordered {
                return true;
            }
            let Some(place) = keeper.place else { return false };
            decider.is_none_or(|decider| decider.is_some_and(|decider| place < decider))
                && !self.blocklists.iter().any(|list| place < *list)
                && !(0..).zip(others).any(|(number, other)| {
                    other.place.is_some_and(|below| place < below) && other.decides_otherwise(rule) && self.may_meet(other, rule)
                        && !analysis.is_some_and(|analysis| analysis.includes(number, asked))
                })
        };
        (0..).zip(others).find(|(_, keeper)| keeper.kind == rule.kind && keeper.count.saturating_add(rule.count) <= MOST_ENTRIES && decides_at(keeper)).map(|(number, _)| number)
    }

    pub fn obstacle(&self, from: u32, to: u32, ignored: &[u32]) -> Option<u32> {
        let (rule, others) = self.rules.split_last()?;
        let may_stop = |other: &Rule| other.action != Action::Pass && (other.action != Action::Allow || other.is_conditional) && self.may_meet(other, rule);
        (0..)
            .zip(others)
            .filter_map(|(number, other)| Some((other.place?, number, other)))
            .filter(|(place, number, other)| from < *place && *place < to && !ignored.contains(number) && may_stop(other))
            .min_by_key(|(place, ..)| *place)
            .map(|(_, number, _)| number)
    }

    pub fn hides(&self, analysis: &Analysis, allow: u32, rule: u32) -> bool {
        let Some((broad, narrow)) = self.rules.get(allow as usize).zip(self.rules.get(rule as usize)) else { return false };
        broad.is_enabled
            && broad.action == Action::Allow
            && matches!(narrow.action, Action::Deny | Action::Ask)
            && (broad.has_own_list || narrow.has_own_list)
            && analysis.includes_wherever_it_goes(allow, rule)
            && self.covers_a_server(broad, narrow)
    }

    fn covers_a_server(&self, broad: &Rule, narrow: &Rule) -> bool {
        match (&broad.servers, &narrow.servers) {
            (Servers::Missing, _) | (_, Servers::Missing) => false,
            (Servers::Any, _) => self.servers(narrow).is_none_or(|narrow| !narrow.is_empty()),
            (Servers::Other(a), Servers::Other(b)) => a == b,
            _ => self.servers(broad).zip(self.servers(narrow)).is_some_and(|(broad, narrow)| broad.iter().any(|one| narrow.iter().any(|other| one.covers(other)))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn folding(is_ordered: bool, blocklists: &[u32], rules: &[(&str, u8)]) -> Folding {
        let mut w = Writer::default();
        let number = |w: &mut Writer, value: u32| w.count(value as usize);
        w.flag(is_ordered);
        w.list(blocklists, |w, place| number(w, *place));
        w.count(0);
        w.count(rules.len());
        for (place, (domain, action)) in (0..).zip(rules) {
            number(&mut w, place * 2);
            number(&mut w, (*action).into());
            w.count(1);
            w.u8(*action);
            for flag in [true, true, false, false, false] {
                w.flag(flag);
            }
            w.raw(&[0, 0, 0, 0, 2, 1]);
            w.text(domain);
        }
        Folding::read(&w.bytes).expect("a whole block")
    }

    #[test]
    fn only_what_is_about_the_same_servers_keeps_rules_apart() {
        let rules = [("a.com", 0), ("x.b.com", 1), ("b.com", 0), ("c.com", 0)];
        assert_eq!(folding(true, &[], &rules).folds(), [Taken { keeper: 0, other: 3 }]);
        assert_eq!(folding(false, &[], &rules).folds().len(), 2);
        assert_eq!(folding(true, &[1], &rules).folds(), [Taken { keeper: 2, other: 3 }]);
    }

    #[test]
    fn an_answer_goes_only_where_it_decides() {
        let rules = [("a.com", 0), ("x.b.com", 1), ("c.com", 0)];
        assert_eq!(folding(true, &[], &rules).taker(None, Some(Some(3))), Some(0));
        assert_eq!(folding(true, &[], &rules).taker(None, Some(Some(0))), None);
        assert_eq!(folding(true, &[], &rules).taker(None, Some(None)), None);
        assert_eq!(folding(true, &[], &[("a.com", 0), ("x.b.com", 1), ("b.com", 0)]).taker(None, None), None);
        assert_eq!(folding(true, &[], &[("a.com", 0), ("x.b.com", 1), ("b.com", 0)]).obstacle(0, 4, &[]), Some(1));
    }

    #[test]
    fn a_block_that_is_cut_short_folds_nothing() {
        assert!(Folding::read(&[]).is_none() && Folding::read(&[1, 0, 0]).is_none());
    }
}
