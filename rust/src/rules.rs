
use crate::blocked::Address;
use crate::programs::{Action, App, Helpers, Reference};
use crate::schedule::Schedule;
use crate::wire::Reader;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

mod condition;
mod connection;
mod cuts;
mod explain;
mod list;
mod lists;
mod lookup;
mod matching;
mod queries;
mod routing;
#[cfg(test)]
pub(crate) mod samples;
mod strict;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_conditions;
#[cfg(test)]
pub(crate) mod tests_late;

pub use condition::{Condition, Specificity};
pub use connection::{Ask, Nobody, NO_EXPRESSION};
pub use explain::Explained;
pub use list::RuleList;
pub use lists::{Slot, View};
pub use queries::{Found, Question};
pub use routing::{Admission, Asked, Exit, Judgement, Routed};
pub use strict::{strict, Switches};

use condition::{read_range, Id, Matcher, Ports, Rule, Server, Standing, VpnPolicy};
use connection::Connection;
use lists::{Hit, List, Lists};
use lookup::Lookup;

const ALWAYS: u32 = u32::MAX;
const DHCP_CLIENT: &[u8] = b"/usr/libexec/configd";
const DHCP_PORTS: [u16; 2] = [67, 547];
const LONGEST_DATA_LIMIT: f64 = 2.0 * 86_400.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Cause {
    FilterOff = 0,
    SystemEssential = 1,
    Paused = 2,
    CallMode = 3,
    DataLimit = 4,
    OutsideVpn = 5,
    ExitCountry = 6,
    KillSwitch = 7,
    Rule = 8,
    LockdownRule = 9,
    Blocklist = 10,
    LocalIncoming = 11,
    LockdownIncoming = 12,
    IncomingDefault = 13,
    LockdownLocal = 14,
    Lockdown = 15,
    ModeDefault = 16,
    NoRules = 17,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Outcome {
    AsDecided = 0,
    Monitored = 1,
    ReportOnly = 2,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Decision {
    pub cause: u8,
    pub action: u8,
    pub rule_action: u8,
    pub outcome: u8,
    pub is_changed: bool,
    pub place: u32,
    pub index: u32,
    pub list: u32,
    pub entry: u32,
    pub alias: u32,
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Decided {
    cause: Cause,
    action: Action,
    rule_action: Action,
    is_changed: bool,
    place: u32,
    hit: Option<Hit>,
}

struct HostGroup {
    entries: Vec<Matcher>,
    ports: Option<Vec<(u16, u16, u8)>>,
    has_patterns: bool,
}

struct AppGroup {
    schedule: u32,
    members: Vec<Reference>,
}

struct SpeedLimit {
    app: Reference,
    is_active: bool,
    includes_other_udp: bool,
}

struct Profile {
    incoming: Action,
    trusts_local: Option<bool>,
    groups: HashSet<Id>,
    lists: HashSet<Id>,
}

struct Settings {
    switches: Switches,
    is_strict: bool,
    call_mode: bool,
    call_apps: Vec<Reference>,
    limited: Vec<Reference>,
    limited_until: Option<f64>,
    kill_switch: bool,
    helpers: Helpers,
    trusts_local: bool,
    incoming: Action,
    outgoing: Action,
    follows_aliases: bool,
    counts_unknown_countries: bool,
    routes_through_vpn: bool,
    is_ordered: bool,
    active_interfaces: Option<u8>,
    local_ranges: Vec<(Address, u32)>,
}

#[derive(Clone, Copy)]
struct PortItem {
    low: u16,
    high: u16,
    transport: u8,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Copied {
    pub source: u32,
    pub low: u16,
    pub high: u16,
    pub transport: u8,
    pub is_from_group: bool,
}

pub struct Rules {
    settings: Settings,
    schedules: Vec<Schedule>,
    host_groups: Vec<HostGroup>,
    app_groups: Vec<AppGroup>,
    speed_limits: Vec<SpeedLimit>,
    lists: Lists,
    rules: Vec<Rule>,
    copies: Vec<Copied>,
    expressions: usize,
    lookup: Lookup,
    routes: Option<routing::Routes>,
}

#[derive(Clone, Copy)]
struct Applicable<'r> {
    index: u32,
    rule: &'r Rule,
    action: Action,
    only_binds: bool,
    is_late: bool,
    is_own: bool,
}

struct Candidate<'r> {
    rule: Option<Applicable<'r>>,
    server: Server,
    is_inherited: bool,
    position: u32,
}

impl Cause {
    fn names_rule(self) -> bool {
        matches!(self, Self::Rule | Self::OutsideVpn | Self::ExitCountry)
    }
}

impl Decided {
    fn new(cause: Cause, action: Action) -> Self {
        Self { cause, action, rule_action: action, is_changed: false, place: 0, hit: None }
    }

    fn of_rule(cause: Cause, action: Action, a: Applicable) -> Self {
        Self { rule_action: a.action, place: a.index, ..Self::new(cause, action) }
    }

    fn with(self, outcome: Outcome) -> Decision {
        let hit = |part: fn(&Hit) -> u32| self.hit.as_ref().map_or(0, part);
        Decision {
            cause: self.cause as u8,
            action: self.action as u8,
            rule_action: self.rule_action as u8,
            outcome: outcome as u8,
            is_changed: self.is_changed,
            place: self.place,
            index: hit(|h| h.index),
            list: hit(|h| h.list),
            entry: hit(|h| h.entry),
            alias: hit(|h| h.alias),
        }
    }
}

impl Candidate<'_> {
    fn standing(&self) -> Standing {
        self.rule.map_or(Standing::Ordinary, |r| r.rule.standing)
    }

    fn action_rank(&self) -> u8 {
        match self.rule.map(|r| (r.action, r.rule.needs_allow)) {
            None | Some((Action::Deny, _)) => 3,
            Some((Action::Ask, true)) => 2,
            Some((Action::Ask, false)) => 1,
            Some((Action::Allow | Action::Pass, _)) => 0,
        }
    }

    fn strength(&self, other: &Self) -> Ordering {
        let rank = |c: &Self| c.rule.map_or((0, 0, 0), |r| (r.rule.narrow.port, r.rule.narrow.app, r.rule.narrow.extras));
        self.standing().cmp(&other.standing())
            .then_with(|| self.server.cmp(&other.server))
            .then_with(|| rank(self).cmp(&rank(other)))
            .then_with(|| self.rule.is_some().cmp(&other.rule.is_some()))
            .then_with(|| other.is_inherited.cmp(&self.is_inherited))
            .then_with(|| self.action_rank().cmp(&other.action_rank()))
            .then_with(|| match (self.rule, other.rule) {
                (Some(a), Some(b)) => a.rule.created.total_cmp(&b.rule.created).then_with(|| a.rule.id.cmp(&b.rule.id)),
                _ => Ordering::Equal,
            })
    }
}

impl AppGroup {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { schedule: r.u32()?, members: r.list(Reference::read)? })
    }
}

impl Profile {
    fn read(r: &mut Reader) -> Option<Self> {
        let ids = |r: &mut Reader| Some(r.list(Reader::id)?.into_iter().collect());
        Some(Self { incoming: Action::read(r)?, trusts_local: r.optional(Reader::bool)?, groups: ids(r)?, lists: ids(r)? })
    }
}

fn read_settings(r: &mut Reader) -> Option<(Settings, Option<Profile>, Option<Vec<Id>>)> {
    let mut settings = Settings {
        switches: Switches { filters: r.bool()?, pause: r.optional(|r| r.optional(Reader::f64))?, lockdown: r.bool()?, only_monitors: r.bool()? },
        is_strict: r.bool()?,
        call_mode: r.bool()?,
        call_apps: r.list(Reference::read)?,
        limited: r.list(Reference::read)?,
        limited_until: r.optional(Reader::f64)?,
        kill_switch: r.bool()?,
        helpers: if r.bool()? { Helpers::AnyProgram } else { Helpers::SameDeveloper },
        trusts_local: r.bool()?,
        incoming: Action::Allow,
        outgoing: Action::read(r)?,
        follows_aliases: r.bool()?,
        counts_unknown_countries: r.bool()?,
        routes_through_vpn: r.bool()?,
        is_ordered: false,
        active_interfaces: r.optional(Reader::u8)?,
        local_ranges: r.list(read_range)?,
    };
    let order = r.optional(|r| r.list(Reader::id))?;
    let profile = r.optional(Profile::read)?;
    settings.is_ordered = order.is_some();
    if let Some(profile) = &profile {
        settings.incoming = profile.incoming;
        settings.trusts_local = profile.trusts_local.unwrap_or(settings.trusts_local);
    }
    Some((settings, profile, order))
}

struct Groups {
    is_on: HashMap<Id, bool>,
    active: HashSet<Id>,
}

impl Groups {
    fn read(r: &mut Reader, profile: Option<&Profile>) -> Option<Self> {
        let mut found = Self { is_on: HashMap::new(), active: HashSet::new() };
        for (id, is_on, is_managed) in r.list(|r| Some((r.id()?, r.bool()?, r.bool()?)))? {
            found.is_on.entry(id).or_insert(is_on);
            if is_on && (is_managed || profile.is_none_or(|profile| profile.groups.contains(&id))) {
                found.active.insert(id);
            }
        }
        Some(found)
    }

    fn held_off(&self, rule: &Rule) -> u8 {
        let by_group = if self.is_on.get(&rule.group) != Some(&true) { 2 } else if self.active.contains(&rule.group) { 0 } else { 4 };
        by_group | u8::from(!rule.is_enabled)
    }
}

fn copies(rule: Rule, source: u32, groups: &[Vec<PortItem>]) -> Vec<(Rule, Copied)> {
    let as_written = Copied { source, low: 0, high: 0, transport: rule.condition.transport, is_from_group: false };
    let Ports::Group(group) = rule.condition.ports else { return vec![(rule, as_written)] };
    let own = rule.condition.transport;
    let fitting = groups.get(group as usize).into_iter().flatten().filter(|item| own == 0 || item.transport == 0 || item.transport == own);
    fitting.map(|&PortItem { low, high, transport }| {
        let mut copy = rule.clone();
        copy.condition.transport = if own == 0 { transport } else { own };
        copy.condition.ports = if low == high { Ports::Single(low) } else { Ports::Range(low, high) };
        copy.narrow = copy.condition.specificity();
        let copied = Copied { source, low, high, transport: copy.condition.transport, is_from_group: true };
        (copy, copied)
    }).collect()
}

impl Rules {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let r = &mut r;
        let (settings, profile, order) = read_settings(r)?;
        let groups = Groups::read(r, profile.as_ref())?;
        let schedules = r.list(Schedule::read)?;
        let port_groups = r.list(|r| r.list(|r| Some(PortItem { low: r.u16()?, high: r.u16()?, transport: r.u8()? })))?;
        let host_groups = r.list(|r| Some(HostGroup {
            entries: r.list(Matcher::read)?,
            ports: r.optional(|r| r.list(|r| Some((r.u16()?, r.u16()?, r.u8()?))))?,
            has_patterns: r.bool()?,
        }))?;
        let app_groups = r.list(AppGroup::read)?;
        let all_lists = r.list(List::read)?;
        let speed_limits = r.list(|r| Some(SpeedLimit { app: Reference::read(r)?, is_active: r.bool()?, includes_other_udp: r.bool()? }))?;
        let expressions = r.u32()? as usize;
        let written = Some(r.list(Rule::read)?).filter(|rules| expressions <= rules.len())?;
        if !r.is_empty() {
            return None;
        }
        let mut positions = HashMap::new();
        for (place, id) in (0u32..).zip(order.iter().flatten()) {
            positions.entry(*id).or_insert(place);
        }
        let position = |id: &Id| positions.get(id).copied().unwrap_or(u32::MAX);
        let list_positions = settings.is_ordered.then(|| all_lists.iter().map(|list| position(&list.id)).collect());
        let lists = Lists::new(all_lists, |id| profile.as_ref().is_none_or(|profile| profile.lists.contains(id)), list_positions);
        let (rules, copies): (Vec<Rule>, Vec<Copied>) = (0..).zip(written).flat_map(|(source, mut rule)| {
            rule.position = position(&rule.id);
            rule.held_off = groups.held_off(&rule);
            copies(rule, source, &port_groups)
        }).unzip();
        let lookup = Lookup::new(&rules);
        Some(Self { settings, schedules, host_groups, app_groups, speed_limits, lists, rules, copies, expressions, lookup, routes: None })
    }

    pub fn copies(&self) -> &[Copied] {
        &self.copies
    }

    pub fn lists(&self) -> &Lists {
        &self.lists
    }

    pub fn lists_mut(&mut self) -> &mut Lists {
        &mut self.lists
    }

    pub fn decide(&self, question: &Question) -> Option<Decision> {
        let (app, c) = question.read(self)?;
        Some(self.decide_about(&app, &c))
    }

    fn decide_about(&self, app: &App, c: &Connection) -> Decision {
        let (decided, outcome) = self.concluded(app, c);
        decided.with(outcome)
    }

    fn concluded(&self, app: &App, c: &Connection) -> (Decided, Outcome) {
        let decided = self.decision(View::InForce, c, app);
        if decided.action == Action::Allow && self.lists.reports() {
            let reported = self.decision(View::Reported, c, app);
            if reported.hit.is_some_and(|hit| hit.reports_only) {
                return (reported, Outcome::ReportOnly);
            }
        }
        (decided, self.settings.switches.outcome(decided.action))
    }

    fn decision(&self, view: View, c: &Connection, app: &App) -> Decided {
        let by = |app: &App| self.before_rules(c, app).unwrap_or_else(|| self.by_rules(view, c, app));
        let decided = by(app);
        if decided.action == Action::Deny || !app.has_claims() {
            return decided;
        }
        let plain = by(&app.without_claims());
        if self.severity(&plain) > self.severity(&decided) { plain } else { decided }
    }

    fn severity(&self, decided: &Decided) -> u8 {
        self.holding(decided.action, decided.cause.names_rule(), decided.place)
    }

    fn holding(&self, action: Action, is_by_rule: bool, place: u32) -> u8 {
        match action {
            Action::Deny => 3,
            Action::Ask if is_by_rule && self.rules.get(place as usize).is_some_and(|rule| rule.needs_allow) => 2,
            Action::Ask => 1,
            Action::Allow | Action::Pass => 0,
        }
    }

    fn all_applicable<'r>(&'r self, c: &'r Connection, app: &'r App) -> impl Iterator<Item = Applicable<'r>> {
        let believed = app.has_claims().then(|| app.believing_claims());
        self.lookup.candidates(c, app).into_iter().filter_map(move |index| {
            self.applicable(index, c, app).or_else(|| self.demanding(index, c, believed.as_ref()?))
        })
    }

    fn before_rules(&self, c: &Connection, app: &App) -> Option<Decided> {
        let s = &self.settings;
        if let Some(decided) = s.switches.let_through(c, app) {
            return Some(decided);
        }
        if !c.is_new_and_leaves() {
            return None;
        }
        let first = |apps: &[Reference]| (0..).zip(apps).find(|(_, app_ref)| app_ref.covers(app, Action::Deny, None)).map(|(place, _)| place);
        if s.call_mode {
            if let Some(place) = first(&s.call_apps) {
                return Some(Decided { place, ..Decided::new(Cause::CallMode, Action::Deny) });
            }
        }
        if s.limited_until.is_some_and(|until| until > c.now && until - c.now <= LONGEST_DATA_LIMIT) {
            if let Some(place) = first(&s.limited) {
                return Some(Decided { place, ..Decided::new(Cause::DataLimit, Action::Deny) });
            }
        }
        None
    }

    fn by_rules(&self, view: View, c: &Connection, app: &App) -> Decided {
        let mut applicable: Vec<Applicable> = self.all_applicable(c, app).collect();
        let failed: Vec<(Id, Decided)> = self.failed(&applicable, c);
        applicable.retain(|a| !a.only_binds && !failed.iter().any(|(id, _)| *id == a.rule.id));
        let decided = self.strictest(&applicable, view, c, app);
        match failed.first() {
            Some((_, first)) if decided.action != Action::Deny => *first,
            _ => decided,
        }
    }

    fn failed(&self, applicable: &[Applicable], c: &Connection) -> Vec<(Id, Decided)> {
        let outside = c.leaves_outside_vpn();
        let asks_exit = c.asks_exit_country();
        let by = |cause, a: &Applicable| (a.rule.id, Decided::of_rule(cause, Action::Deny, *a));
        let vpn = applicable.iter().filter(|a| outside && a.rule.vpn == VpnPolicy::Required).map(|a| by(Cause::OutsideVpn, a));
        let exit = applicable.iter().filter(|a| asks_exit && a.rule.exit.as_ref().is_some_and(|e| !e.permits(c.exit))).map(|a| by(Cause::ExitCountry, a));
        vpn.chain(exit).collect()
    }

    fn strictest(&self, applicable: &[Applicable], view: View, c: &Connection, app: &App) -> Decided {
        let is_open = |a: &Applicable| a.is_late && a.action == Action::Ask;
        if !applicable.iter().any(is_open) {
            return self.among(applicable, view, c, app);
        }
        let with = |test: &dyn Fn(&Applicable) -> bool| {
            let some: Vec<Applicable> = applicable.iter().filter(|a| !is_open(a) || test(a)).copied().collect();
            self.among(&some, view, c, app)
        };
        [with(&|a| a.rule.needs_allow), with(&|_| true)].into_iter()
            .fold(with(&|_| false), |best, next| if self.severity(&next) >= self.severity(&best) { next } else { best })
    }

    fn among(&self, applicable: &[Applicable], view: View, c: &Connection, app: &App) -> Decided {
        let s = &self.settings;
        if s.kill_switch && c.leaves_outside_vpn() && !c.is_relayed && !applicable.iter().any(|a| a.rule.vpn == VpnPolicy::Exempt && a.action == Action::Allow) {
            return Decided::new(Cause::KillSwitch, Action::Deny);
        }
        let hit = self.blocked(view, c, app);
        if let Some(best) = self.best(applicable, hit, c, app) {
            return match best.rule {
                None => Decided { hit, ..Decided::new(Cause::Blocklist, Action::Deny) },
                Some(a) if s.switches.lockdown && a.action != Action::Allow => Decided::of_rule(Cause::LockdownRule, Action::Deny, a),
                Some(a) => Decided::of_rule(Cause::Rule, a.action, a),
            };
        }
        let (cause, action) = self.by_default(c, app);
        Decided { is_changed: self.has_changed_program(c, app), ..Decided::new(cause, action) }
    }

    fn by_default(&self, c: &Connection, app: &App) -> (Cause, Action) {
        let s = &self.settings;
        if s.is_strict {
            return (Cause::NoRules, strict::by_need(c, app));
        }
        let is_local = || c.on_local_subnet || c.has_address(|a| a.is_local_network() || self.is_in_local_range(a));
        match (c.is_incoming, s.switches.lockdown) {
            (true, _) if s.trusts_local && is_local() => (Cause::LocalIncoming, Action::Allow),
            (true, true) => (Cause::LockdownIncoming, Action::Deny),
            (true, false) => (Cause::IncomingDefault, s.incoming),
            (false, true) if is_local() => (Cause::LockdownLocal, Action::Allow),
            (false, true) => (Cause::Lockdown, Action::Deny),
            (false, false) => (Cause::ModeDefault, s.outgoing),
        }
    }

    fn best<'r>(&self, applicable: &[Applicable<'r>], hit: Option<Hit>, c: &Connection, app: &App) -> Option<Candidate<'r>> {
        let rules = applicable.iter().filter(|a| a.action != Action::Pass).map(|a| Candidate {
            rule: Some(*a),
            server: self.server(a.rule, c),
            is_inherited: self.is_inherited(a, app),
            position: a.rule.position,
        });
        let blocked = hit.map(|hit| Candidate { rule: None, server: hit.server, is_inherited: false, position: hit.position });
        rules.chain(blocked).reduce(|best, next| {
            let managed = (next.standing() == Standing::Managed).cmp(&(best.standing() == Standing::Managed));
            let order = if self.settings.is_ordered { best.position.cmp(&next.position) } else { Ordering::Equal };
            if managed.then(order).then_with(|| next.strength(&best)) == Ordering::Greater { next } else { best }
        })
    }
}

fn is_system_dhcp(c: &Connection, app: &App) -> bool {
    app.program.path() == DHCP_CLIENT && app.program.is_apple() && c.is_udp && DHCP_PORTS.contains(&c.port)
}
