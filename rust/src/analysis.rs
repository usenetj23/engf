
use crate::blocked::Address;
use crate::programs::{Action, Named};
use crate::wire::{Reader, Text};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

pub const NONE: u32 = u32::MAX;
const PROTECTED: [&[u8]; 6] = [b"/System/", b"/usr/bin/", b"/usr/sbin/", b"/usr/libexec/", b"/bin/", b"/sbin/"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Redundant = 0,
    Unreachable = 1,
    AppMissing = 2,
    Unused = 3,
    ProgramChanged = 4,
    NoIdentityCheck = 5,
    IdlePriority = 6,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Finding {
    pub rule: u32,
    pub cover: u32,
    pub kind: u8,
    pub by_list: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Relations {
    pub overridden: u32,
    pub priority: u32,
    pub broader: u32,
    pub cover: u32,
    pub conflict: u32,
}

#[derive(Clone, Copy)]
enum Lifetime {
    Forever,
    UntilQuit,
    UntilRestart,
    UntilLogout,
    Until(f64),
}

enum Who {
    Any,
    Program(Named),
    AppleServices,
    Developer(Text),
    Other,
}

enum Server {
    Any,
    Host(Text, u32, bool),
    Domain(Text),
    Range(Address, u32),
    Several,
    Unknown,
}

#[derive(Clone, Copy)]
enum Ports {
    Any,
    Single(u16),
    Range(u16, u16),
    Group,
}

type Rank = (u8, u32, u8, u8, u8);

struct Rule {
    id: [u8; 16],
    key: u32,
    action: Action,
    scheduled: Option<Action>,
    is_enabled: bool,
    group: u32,
    lifetime: Lifetime,
    created: f64,
    last_matched: Option<f64>,
    is_missing: bool,
    is_changed: bool,
    is_priority: bool,
    covers_helpers: bool,
    is_exception: bool,
    has_schedule: bool,
    is_limited: bool,
    extras_number: u32,
    is_routed: bool,
    stands_apart: bool,
    position: u32,
    rank: Rank,
    condition_number: u32,
    who_number: u32,
    who: Who,
    server_number: u32,
    server: Server,
    ports: Ports,
    transport: u8,
    direction: u8,
    interface_number: u32,
    geo_number: u32,
    other_numbers: [u32; 4],
    verified_only: bool,
    blocked: Option<Rank>,
    is_below_list: bool,
}

pub struct Analysis {
    now: f64,
    unused_after: f64,
    is_ordered: bool,
    has_blocklists: bool,
    enabled_groups: HashSet<u32>,
    profiles: Vec<HashSet<u32>>,
    rules: Vec<Rule>,
    count: usize,
}

fn read_rank(r: &mut Reader) -> Option<Rank> {
    Some((r.u8()?, r.u32()?, r.u8()?, r.u8()?, r.u8()?))
}

fn by_time(a: f64, b: f64) -> Ordering {
    (a + 0.0).total_cmp(&(b + 0.0))
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            id: r.id()?,
            key: NONE,
            action: Action::read(r)?,
            scheduled: r.optional(Action::read)?,
            is_enabled: r.bool()?,
            group: r.u32()?,
            lifetime: match r.u8()? {
                0 => Lifetime::Forever,
                1 => Lifetime::UntilQuit,
                2 => Lifetime::UntilRestart,
                3 => Lifetime::UntilLogout,
                4 => Lifetime::Until(r.f64()?),
                _ => return None,
            },
            created: r.f64()?,
            last_matched: r.optional(Reader::f64)?,
            is_missing: r.bool()?,
            is_changed: r.bool()?,
            is_priority: r.bool()?,
            covers_helpers: r.bool()?,
            is_exception: r.bool()?,
            has_schedule: r.bool()?,
            is_limited: r.bool()?,
            extras_number: r.u32()?,
            is_routed: r.bool()?,
            stands_apart: r.bool()?,
            position: r.u32()?,
            rank: read_rank(r)?,
            condition_number: r.u32()?,
            who_number: r.u32()?,
            who: match r.u8()? {
                0 => Who::Any,
                1 => Who::Program(Named::read(r)?),
                2 => Who::AppleServices,
                3 => Who::Developer(r.text()?),
                4 => Who::Other,
                _ => return None,
            },
            server_number: r.u32()?,
            server: match r.u8()? {
                0 => Server::Any,
                1 => Server::Host(r.text()?, r.u32()?, r.bool()?),
                2 => Server::Domain(r.text()?),
                3 => Server::Range(Address::from_bytes(r.bytes()?)?, r.u8()?.into()),
                4 => Server::Several,
                5 => Server::Unknown,
                _ => return None,
            },
            ports: match r.u8()? {
                0 => Ports::Any,
                1 => Ports::Single(r.u16()?),
                2 => Ports::Range(r.u16()?, r.u16()?),
                3 => Ports::Group,
                _ => return None,
            },
            transport: r.u8()?,
            direction: r.u8()?,
            interface_number: r.u32()?,
            geo_number: r.u32()?,
            other_numbers: [r.u32()?, r.u32()?, r.u32()?, r.u32()?],
            verified_only: r.bool()?,
            blocked: r.optional(read_rank)?,
            is_below_list: r.bool()?,
        })
    }

    fn includes(&self, narrow: &Self) -> bool {
        if self.action == Action::Pass {
            return false;
        }
        let allows = self.action == Action::Allow;
        if allows && narrow.action != Action::Allow && !matches!(self.who, Who::Any | Who::AppleServices) {
            return false;
        }
        if narrow.stands_apart || (narrow.covers_helpers && !self.covers_helpers) {
            return false;
        }
        if let (true, Who::Program(x), Who::Program(y)) = (allows, &self.who, &narrow.who) {
            if x.covers_version(y) && !x.has_same_developer(y) {
                return false;
            }
        }
        let is_any_or = |ours: u32, theirs: u32| ours == 0 || ours == theirs;
        self.includes_who(narrow)
            && self.includes_server(narrow)
            && self.ports.cover(narrow.ports)
            && (self.transport == 0 || self.transport == narrow.transport)
            && (self.direction == BOTH || self.direction == narrow.direction)
            && is_any_or(self.interface_number, narrow.interface_number)
            && is_any_or(self.geo_number, narrow.geo_number)
            && self.other_numbers.iter().zip(narrow.other_numbers).all(|(ours, theirs)| is_any_or(*ours, theirs))
            && (!self.verified_only || narrow.verified_only)
    }

    fn includes_who(&self, narrow: &Self) -> bool {
        match (&self.who, &narrow.who) {
            (Who::Any, _) | (Who::AppleServices, Who::AppleServices) => true,
            (Who::Program(x), Who::Program(y)) => (x.is_same(y) || x.covers_version(y)) && x.holds_on_as(y),
            (Who::Developer(x), Who::Developer(y)) => x == y,
            (Who::Developer(x), Who::Program(y)) => y.is_signed_by(x),
            (Who::Other, Who::Other) => self.who_number == narrow.who_number,
            _ => false,
        }
    }

    fn includes_server(&self, narrow: &Self) -> bool {
        self.server_number == narrow.server_number
            || match (&self.server, &narrow.server) {
                (Server::Any, _) => true,
                (Server::Domain(domain), Server::Domain(name) | Server::Host(name, ..)) => is_in(name, domain),
                (Server::Range(x, length), Server::Range(y, narrower)) => covers(*x, *length, *y, *narrower) || x.covers_nat64(*length, *y, *narrower),
                _ => false,
            }
    }

    fn decides_alike(&self, narrow: &Self) -> bool {
        self.action == narrow.action && !self.is_exception && (self.is_priority || !narrow.is_priority) && self.includes(narrow)
    }

    fn covers(&self, narrow: &Self) -> bool {
        self.condition_number != narrow.condition_number && self.decides_alike(narrow)
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.covers(other) || other.covers(self) || self.condition_number == other.condition_number
            || (self.who_number == other.who_number && self.server_number == other.server_number)
    }

    fn is_expired(&self, now: f64) -> bool {
        matches!(self.lifetime, Lifetime::Until(end) if end <= now)
    }

    fn outlasts(&self, other: &Self) -> bool {
        match (self.lifetime, other.lifetime) {
            (Lifetime::Forever, _) | (Lifetime::UntilRestart, Lifetime::UntilRestart | Lifetime::UntilLogout) | (Lifetime::UntilLogout, Lifetime::UntilLogout) => true,
            (Lifetime::Until(end), Lifetime::Until(other)) => end >= other,
            _ => false,
        }
    }

    fn allows_any_program_at_its_path(&self) -> bool {
        let allows = self.action == Action::Allow || (self.has_schedule && self.scheduled == Some(Action::Allow));
        let Who::Program(program) = &self.who else { return false };
        allows && program.unpinned_path().is_some_and(|path| !PROTECTED.iter().any(|folder| path.starts_with(folder)))
    }

    fn shares_outcome(&self, other: &Self) -> bool {
        self.is_routed || other.is_routed || self.extras_number != other.extras_number
    }

    fn is_disjoint(&self, other: &Self) -> bool {
        let differ = |a: u8, b: u8, any: u8| a != any && b != any && a != b;
        differ(self.transport, other.transport, 0)
            || differ(self.direction, other.direction, BOTH)
            || self.ports.are_two_ports(other.ports)
            || matches!((&self.server, &other.server), (Server::Host(_, a, false), Server::Host(_, b, false)) if a != b)
            || matches!((&self.who, &other.who), (Who::Program(a), Who::Program(b)) if !self.covers_helpers && !other.covers_helpers && a.has_other_bundle(b))
    }

    fn may_overlap(&self, other: &Self) -> bool {
        if let (false, false, Who::Program(a), Who::Program(b)) = (self.covers_helpers, other.covers_helpers, &self.who, &other.who) {
            if !a.is_same(b) && !a.covers_version(b) && !b.covers_version(a) {
                return false;
            }
        }
        let may_meet = match (&self.server, &other.server) {
            (Server::Host(..), Server::Host(..)) => self.server_number == other.server_number,
            (Server::Host(name, ..), Server::Domain(domain)) | (Server::Domain(domain), Server::Host(name, ..)) => is_in(name, domain),
            (Server::Domain(a), Server::Domain(b)) => is_in(a, b) || is_in(b, a),
            (Server::Range(a, long), Server::Range(b, short)) => {
                let ((a, long), (b, short)) = if a.is_v6() == b.is_v6() { ((*a, *long), (*b, *short)) } else { (a.as_nat64(*long), b.as_nat64(*short)) };
                covers(a, long, b, short) || covers(b, short, a, long)
            }
            _ => true,
        };
        may_meet && !self.ports.are_two_ports(other.ports) && (self.direction == BOTH || other.direction == BOTH || self.direction == other.direction)
    }

    fn ranks_above(&self, other: &Self) -> bool {
        let strictness = |action| match action {
            Action::Deny => 2,
            Action::Ask => 1,
            Action::Allow | Action::Pass => 0,
        };
        self.is_priority.cmp(&other.is_priority)
            .then_with(|| self.rank.cmp(&other.rank))
            .then_with(|| strictness(self.action).cmp(&strictness(other.action)))
            .then_with(|| by_time(self.created, other.created))
            .then_with(|| self.id.cmp(&other.id)) == Ordering::Greater
    }

    fn loses_to_list_without(&self, cover: &Self) -> bool {
        if self.action != Action::Allow || cover.is_priority || self.direction == INCOMING {
            return false;
        }
        match self.server {
            Server::Any | Server::Unknown => false,
            Server::Several => true,
            _ => self.blocked.is_some_and(|entry| entry <= self.rank && entry > cover.rank),
        }
    }
}

const INCOMING: u8 = 1;
const BOTH: u8 = 2;

impl Ports {
    fn cover(self, other: Self) -> bool {
        match (self, other) {
            (Self::Any, _) => true,
            (Self::Single(a), Self::Single(b)) => a == b,
            (Self::Range(low, high), Self::Single(port)) => low <= port && port <= high,
            (Self::Range(low, high), Self::Range(a, b)) => low <= a && b <= high,
            _ => false,
        }
    }

    fn are_two_ports(self, other: Self) -> bool {
        matches!((self, other), (Self::Single(a), Self::Single(b)) if a != b)
    }
}

fn is_in(name: &[u8], domain: &[u8]) -> bool {
    !domain.is_empty() && name.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with(b"."))
}

fn covers(network: Address, prefix: u32, other: Address, longer: u32) -> bool {
    prefix <= longer && network.masked(prefix).is_some_and(|network| other.masked(prefix) == Some(network))
}


impl Analysis {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let (now, unused_after, is_ordered, has_blocklists) = (r.f64()?, r.f64()?, r.bool()?, r.bool()?);
        let enabled_groups = r.list(Reader::u32)?.into_iter().collect();
        let profiles = r.list(|r| Some(r.list(Reader::u32)?.into_iter().collect()))?;
        let mut rules = r.list(Rule::read)?;
        let count = rules.len();
        rules.extend(r.optional(Rule::read)?);
        let mut keys = HashMap::with_capacity(rules.len());
        for (index, rule) in (0..).zip(&mut rules) {
            rule.key = *keys.entry(rule.id).or_insert(index);
        }
        r.is_empty().then_some(Self { now, unused_after, is_ordered, has_blocklists, enabled_groups, profiles, rules, count })
    }

    fn listed(&self) -> &[Rule] {
        self.rules.get(..self.count).unwrap_or_default()
    }

    fn rule(&self, index: u32) -> Option<&Rule> {
        self.rules.get(index as usize)
    }

    pub fn includes(&self, broad: u32, narrow: u32) -> bool {
        self.rule(broad).zip(self.rule(narrow)).is_some_and(|(broad, narrow)| broad.includes(narrow))
    }

    pub fn covers(&self, broad: u32, narrow: u32) -> bool {
        self.rule(broad).zip(self.rule(narrow)).is_some_and(|(broad, narrow)| broad.covers(narrow))
    }

    fn applies_wherever(&self, cover: &Rule, rule: &Rule) -> bool {
        self.profiles.iter().all(|groups| !groups.contains(&rule.group) || groups.contains(&cover.group))
    }

    fn live(&self) -> impl Iterator<Item = &Rule> {
        self.listed().iter().filter(|r| r.is_enabled && self.enabled_groups.contains(&r.group) && !r.is_expired(self.now) && !r.is_limited)
    }

    pub fn suggestions(&self) -> Vec<Finding> {
        let rules = self.listed();
        let mut found: Vec<Option<Finding>> = vec![None; rules.len()];
        let of = |rule: &Rule, kind: Kind| Finding { rule: rule.key, cover: NONE, kind: kind as u8, by_list: false };
        let put = |found: &mut [Option<Finding>], finding: Finding| {
            if let Some(slot) = found.get_mut(finding.rule as usize) {
                *slot = Some(finding);
            }
        };
        for rule in rules {
            if rule.is_missing {
                put(&mut found, of(rule, Kind::AppMissing));
            } else if rule.is_changed {
                put(&mut found, of(rule, Kind::ProgramChanged));
            } else if rule.last_matched.is_some_and(|last| self.now - last > self.unused_after) {
                put(&mut found, of(rule, Kind::Unused));
            }
        }
        let is_free = |found: &[Option<Finding>], key: u32| found.get(key as usize).is_some_and(Option::is_none);
        let instead: Vec<Finding> = if self.is_ordered {
            self.unreachable().into_iter().filter(|f| is_free(&found, f.rule)).collect()
        } else {
            Redundancy::new(self, found.iter().map(Option::is_some).collect()).find_all()
        };
        instead.into_iter().for_each(|finding| put(&mut found, finding));
        for rule in rules {
            if !is_free(&found, rule.key) {
                continue;
            }
            let kind = if rule.allows_any_program_at_its_path() {
                Kind::NoIdentityCheck
            } else if !self.is_ordered && rule.is_priority && rule.is_enabled && !self.priority_matters(rule) {
                Kind::IdlePriority
            } else {
                continue;
            };
            put(&mut found, of(rule, kind));
        }
        rules.iter().filter_map(|rule| found.get(rule.key as usize).copied().flatten()).collect()
    }

    fn priority_matters(&self, rule: &Rule) -> bool {
        if rule.action != Action::Deny && self.has_blocklists && !matches!(rule.server, Server::Host(..)) {
            return true;
        }
        self.listed().iter().any(|other| {
            other.key != rule.key && other.is_enabled && !other.is_expired(self.now)
                && (other.action != rule.action || other.has_schedule || rule.has_schedule || other.shares_outcome(rule))
                && !other.is_disjoint(rule)
                && (other.is_priority || other.rank >= rule.rank)
        })
    }

    pub fn unreachable(&self) -> Vec<Finding> {
        let mut live: Vec<&Rule> = self.live().collect();
        live.sort_by_key(|rule| rule.position);
        live.iter().enumerate().filter_map(|(place, rule)| {
            let above = live.iter().take(place).find(|other| {
                !other.is_exception && other.includes(rule) && other.outlasts(rule) && self.applies_wherever(other, rule)
            });
            let by_list = above.is_none() && rule.is_below_list;
            let cover = above.map(|above| above.key).or(by_list.then_some(rule.key))?;
            Some(Finding { rule: rule.key, cover, kind: Kind::Unreachable as u8, by_list })
        }).collect()
    }

    pub fn explain(&self, place: Option<usize>) -> Option<Relations> {
        let rule = self.rules.get(place.unwrap_or(self.count))?;
        let others = || self.listed().iter().filter(|o| o.key != rule.key && o.is_enabled && !o.is_expired(self.now));
        let first = |test: &dyn Fn(&Rule) -> bool| others().find(|other| test(other)).map_or(NONE, |other| other.key);
        let opposes = |other: &Rule| other.action != rule.action && other.overlaps(rule);
        Some(Relations {
            overridden: u32::try_from(others().filter(|o| !o.is_priority && opposes(o)).count()).unwrap_or(u32::MAX),
            priority: first(&|o| o.is_priority && opposes(o)),
            broader: first(&|o| o.covers(rule) && o.rank < rule.rank),
            cover: Redundancy::new(self, vec![false; self.count]).cover(rule).unwrap_or(NONE),
            conflict: first(&|o| o.is_priority == rule.is_priority && o.rank == rule.rank && opposes(o)),
        })
    }
}

struct Redundancy<'a> {
    analysis: &'a Analysis,
    live: Vec<&'a Rule>,
    is_unavailable: Vec<bool>,
}

impl<'a> Redundancy<'a> {
    fn new(analysis: &'a Analysis, is_unavailable: Vec<bool>) -> Self {
        Self { analysis, live: analysis.live().filter(|r| r.action != Action::Pass && r.extras_number == 0).collect(), is_unavailable }
    }

    fn is_unavailable(&self, rule: &Rule) -> bool {
        self.is_unavailable.get(rule.key as usize).copied().unwrap_or(false)
    }

    fn mark(&mut self, rule: &Rule, is_unavailable: bool) {
        if let Some(slot) = self.is_unavailable.get_mut(rule.key as usize) {
            *slot = is_unavailable;
        }
    }

    fn find_all(mut self) -> Vec<Finding> {
        let mut order = self.live.clone();
        order.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| by_time(a.created, b.created)));
        let mut redundant = Vec::new();
        for rule in order {
            if !self.is_unavailable(rule) && self.cover(rule).is_some() {
                redundant.push(rule);
                self.mark(rule, true);
            }
        }
        while let Some(place) = redundant.iter().position(|rule| self.cover(rule).is_none()) {
            let orphan = redundant.remove(place);
            self.mark(orphan, false);
        }
        redundant.iter().filter_map(|rule| {
            Some(Finding { rule: rule.key, cover: self.cover(rule)?, kind: Kind::Redundant as u8, by_list: false })
        }).collect()
    }

    fn cover(&self, rule: &Rule) -> Option<u32> {
        if rule.is_exception || !self.live.iter().any(|live| live.key == rule.key) {
            return None;
        }
        self.live.iter().find(|other| {
            other.key != rule.key && !self.is_unavailable(other) && other.decides_alike(rule) && other.outlasts(rule)
                && self.analysis.applies_wherever(other, rule) && !self.interferes(rule, other) && !rule.loses_to_list_without(other)
        }).map(|cover| cover.key)
    }

    fn interferes(&self, rule: &Rule, cover: &Rule) -> bool {
        self.live.iter().any(|other| {
            other.key != rule.key && other.action != rule.action && other.may_overlap(rule) && rule.ranks_above(other) && other.ranks_above(cover)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: u8, host: Option<&str>) -> Vec<u8> {
        let mut b = vec![id; 16];
        b.extend([0, 0, 1, 0, 0, 0, 0, 0]);
        b.extend(f64::from(id).to_le_bytes());
        b.extend([0; 8]);
        b.extend([0, 0, 0, 0, 0, 0]);
        b.extend(u32::from(id).to_le_bytes());
        b.extend([if host.is_some() { 4 } else { 0 }, 0, 0, 0, 0, 0, 0, 0]);
        b.extend(u32::from(id).to_le_bytes());
        b.extend([0, 0, 0, 0, 0]);
        b.extend(u32::from(id).to_le_bytes());
        match host {
            Some(host) => {
                b.push(1);
                b.extend(u32::try_from(host.len()).unwrap().to_le_bytes());
                b.extend(host.bytes());
                b.extend(u32::from(id).to_le_bytes());
                b.push(0);
            }
            None => b.push(0),
        }
        b.extend([0, 0, 0]);
        b.extend([0; 24]);
        b.extend([0, 0, 0]);
        b
    }

    fn block(is_ordered: bool, rules: &[Vec<u8>]) -> Vec<u8> {
        let mut b = [100f64.to_le_bytes(), 50f64.to_le_bytes()].concat();
        b.extend([u8::from(is_ordered), 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b.extend(u32::try_from(rules.len()).unwrap().to_le_bytes());
        b.extend(rules.concat());
        b.push(0);
        b
    }

    #[test]
    fn finds_the_rule_that_decides_instead() {
        let rules = [rule(1, None), rule(2, Some("a.example"))];
        let found = |is_ordered, rules: &[Vec<u8>]| Analysis::read(&block(is_ordered, rules)).unwrap().suggestions();
        assert_eq!(found(false, &rules), [Finding { rule: 1, cover: 0, kind: Kind::Redundant as u8, by_list: false }]);
        assert_eq!(found(true, &rules), [Finding { rule: 1, cover: 0, kind: Kind::Unreachable as u8, by_list: false }]);
        assert_eq!(found(true, &[rule(2, None), rule(1, Some("a.example"))]), []);
    }

    #[test]
    fn survives_cut_and_changed_blocks() {
        let whole = block(false, &[rule(1, None), rule(2, Some("a.example"))]);
        assert!((0..whole.len()).all(|end| Analysis::read(&whole[..end]).is_none()));
        assert!(Analysis::read(&[whole.as_slice(), &[0]].concat()).is_none());
        for at in 0..whole.len() {
            for value in [0, 1, 2, 3, 4, 127, 255] {
                let mut changed = whole.clone();
                changed[at] = value;
                if let Some(analysis) = Analysis::read(&changed) {
                    let _ = (analysis.suggestions(), analysis.unreachable(), analysis.explain(None), analysis.includes(0, 9));
                }
            }
        }
    }
}
