
use crate::blocked::Address;
use crate::programs::{Action, App, Helpers, Reference, Script};
use crate::wire::{Reader, Text};
use std::cmp::Ordering;
use std::collections::HashMap;

mod explain;
mod list;

pub use explain::Explained;
pub use list::RuleList;

const ALWAYS: u32 = u32::MAX;
const DHCP_CLIENT: &[u8] = b"/usr/libexec/configd";
const DHCP_PORTS: [u16; 2] = [67, 547];
const LONGEST_DATA_LIMIT: f64 = 2.0 * 86_400.0;
const FIRST_PERSON: u32 = 500;

const WIFI: u8 = 0;
const ETHERNET: u8 = 1;
const VPN: u8 = 2;
const LOOPBACK: u8 = 3;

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
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Decision {
    pub cause: u8,
    pub action: u8,
    pub rule_action: u8,
    pub is_changed: bool,
    pub index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Applying {
    pub index: u32,
    pub action: u8,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Check {
    NotExpired = 3,
    Schedule,
    SectionSchedule,
    AppGroupSchedule,
    Application,
    VerifiedDeveloper,
    Owner,
    Script,
    StartedBy,
    WhileInterface,
    Server,
    Country,
    Port,
    Transport,
    Direction,
    Interface,
    Vpn,
    ExitCountry,
}

const CONDITIONS: [Check; 11] = [
    Check::Port, Check::Transport, Check::Direction, Check::Interface, Check::VerifiedDeveloper, Check::Owner,
    Check::WhileInterface, Check::Script, Check::StartedBy, Check::Server, Check::Country,
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Server {
    rank: u8,
    detail: u32,
}

enum Matcher {
    Any,
    Host(Text),
    Domain(Text),
    Range { network: Address, prefix: u32 },
    LocalNetwork,
    Multicast,
    Broadcast,
    Bonjour,
    OnLink,
    Regex(u32),
    Group(u32),
}

struct HostGroup {
    entries: Vec<(Server, Matcher)>,
    ports: Option<Vec<(u16, u16, u8)>>,
}

struct AppGroup {
    schedule: u32,
    members: Vec<Reference>,
}

enum Who {
    Any,
    Program(Reference),
    Group(u32),
    Tagged(Vec<u32>),
    AppleServices,
    Developer(Text),
}

enum Interface {
    Any,
    Kind(u8),
    Named(Text),
}

struct Geo {
    is_exclusion: bool,
    codes: Vec<Text>,
}

struct Exit {
    countries: Vec<Text>,
    allows_unknown: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    Ordinary,
    Priority,
    Managed,
}

impl Standing {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Ordinary,
            1 => Self::Priority,
            2 => Self::Managed,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VpnPolicy {
    None,
    Required,
    Exempt,
}

struct Rule {
    id: [u8; 16],
    action: Action,
    scheduled: Option<Action>,
    schedule: u32,
    section_schedule: u32,
    expires: Option<f64>,
    created: f64,
    standing: Standing,
    covers_helpers: bool,
    vpn: VpnPolicy,
    exit: Option<Exit>,
    position: u32,
    who: Who,
    server: Server,
    matcher: Matcher,
    ports: Option<(u16, u16)>,
    port_rank: u8,
    app_rank: u8,
    extras: u8,
    transport: u8,
    direction: u8,
    interface: Interface,
    geo: Option<Geo>,
    via: Option<Reference>,
    via_any_depth: bool,
    script: Option<Script<Text>>,
    owner: Option<Option<u32>>,
    while_interface: Option<(bool, u8)>,
    verified_only: bool,
}

struct Settings {
    filters: bool,
    pause: Option<Option<f64>>,
    lockdown: bool,
    call_mode: bool,
    call_apps: Vec<Reference>,
    limited: Vec<Reference>,
    limited_until: Option<f64>,
    kill_switch: bool,
    helpers: Helpers,
    trusts_local: bool,
    incoming: Action,
    outgoing: Action,
    is_ordered: bool,
    active_interfaces: Option<u8>,
    local_ranges: Vec<(Address, u32)>,
}

#[derive(Default)]
struct Lookup {
    hosts: HashMap<Text, Vec<u32>>,
    domains: HashMap<Text, Vec<u32>>,
    ranges: HashMap<(Address, u32), Vec<u32>>,
    prefixes: Vec<u32>,
    bundles: HashMap<Text, Vec<u32>>,
    paths: HashMap<Text, Vec<u32>>,
    teams: HashMap<Text, Vec<u32>>,
    apple_services: Vec<u32>,
    rest: Vec<u32>,
    pinned: HashMap<Text, Vec<u32>>,
}

pub struct Rules {
    settings: Settings,
    host_groups: Vec<HostGroup>,
    app_groups: Vec<AppGroup>,
    rules: Vec<Rule>,
    active: usize,
    held_off: Text,
    lookup: Lookup,
}

struct Connection<'a> {
    host: Option<&'a [u8]>,
    name: &'a [u8],
    address: Option<Address>,
    service_port: u16,
    port: u16,
    transport: u8,
    is_udp: bool,
    is_incoming: bool,
    interface_kind: u8,
    interface: &'a [u8],
    on_local_subnet: bool,
    on_link_subnet: bool,
    on_subnet_broadcast: bool,
    country: Option<&'a [u8]>,
    exit: Option<&'a [u8]>,
    now: f64,
    is_open: bool,
    schedules: &'a [u8],
    expressions: &'a [u8],
    blocked: Option<(Server, u32)>,
}

#[derive(Clone, Copy)]
struct Applicable<'r> {
    index: u32,
    rule: &'r Rule,
    action: Action,
    only_binds: bool,
}

struct Candidate<'r> {
    rule: Option<Applicable<'r>>,
    server: Server,
    is_inherited: bool,
    position: u32,
}

impl Matcher {
    fn read(r: &mut Reader) -> Option<(Server, Self)> {
        let server = Server { rank: r.u8()?, detail: r.u32()? };
        Some((server, match r.u8()? {
            0 => Self::Any,
            1 => Self::Host(r.text()?),
            2 => Self::Domain(r.text()?),
            3 => {
                let (network, prefix) = read_range(r)?;
                Self::Range { network, prefix }
            }
            4 => Self::LocalNetwork,
            5 => Self::Multicast,
            6 => Self::Broadcast,
            7 => Self::Bonjour,
            8 => Self::OnLink,
            9 => Self::Regex(r.u32()?),
            10 => Self::Group(r.u32()?),
            _ => return None,
        }))
    }
}

fn read_range(r: &mut Reader) -> Option<(Address, u32)> {
    let address = Address::from_bytes(r.bytes()?)?;
    let prefix = u32::from(r.u8()?);
    Some((address.masked(prefix)?, prefix))
}

impl AppGroup {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { schedule: r.u32()?, members: r.list(Reference::read)? })
    }
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Self> {
        let who = |r: &mut Reader| {
            Some(match r.u8()? {
                0 => Who::Any,
                1 => Who::Program(Reference::read(r)?),
                2 => Who::Group(r.u32()?),
                3 => Who::Tagged(r.list(Reader::u32)?),
                4 => Who::AppleServices,
                5 => Who::Developer(r.text()?),
                _ => return None,
            })
        };
        let (id, action, scheduled) = (r.id()?, Action::read(r)?, r.optional(Action::read)?);
        let (schedule, section_schedule) = (r.u32()?, r.u32()?);
        let (expires, created) = (r.optional(Reader::f64)?, r.f64()?);
        let (standing, covers_helpers) = (Standing::read(r)?, r.bool()?);
        let vpn = match r.u8()? {
            0 => VpnPolicy::None,
            1 => VpnPolicy::Required,
            2 => VpnPolicy::Exempt,
            _ => return None,
        };
        let exit = r.optional(|r| Some(Exit { countries: r.list(Reader::text)?, allows_unknown: r.bool()? }))?;
        let position = r.u32()?;
        let who = who(r)?;
        let (server, matcher) = Matcher::read(r)?;
        Some(Self {
            id, action, scheduled, schedule, section_schedule, expires, created, standing, covers_helpers, vpn, exit, position, who, server, matcher,
            ports: r.optional(|r| Some((r.u16()?, r.u16()?)))?,
            port_rank: r.u8()?,
            app_rank: r.u8()?,
            extras: r.u8()?,
            transport: r.u8()?,
            direction: r.u8()?,
            interface: match r.u8()? {
                0 => Interface::Any,
                1 => Interface::Kind(r.u8()?),
                2 => Interface::Named(r.text()?),
                _ => return None,
            },
            geo: r.optional(|r| Some(Geo { is_exclusion: r.bool()?, codes: r.list(Reader::text)? }))?,
            via: r.optional(Reference::read)?,
            via_any_depth: r.bool()?,
            script: r.optional(Script::<Text>::read)?,
            owner: r.optional(|r| r.optional(Reader::u32))?,
            while_interface: r.optional(|r| Some((r.bool()?, r.u8()?)))?,
            verified_only: r.bool()?,
        })
    }
}

impl Rule {
    fn action_now(&self, c: &Connection) -> Action {
        self.scheduled.filter(|_| self.schedule != ALWAYS && c.is_open(self.schedule)).unwrap_or(self.action)
    }
}

impl Settings {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            filters: r.bool()?,
            pause: r.optional(|r| r.optional(Reader::f64))?,
            lockdown: r.bool()?,
            call_mode: r.bool()?,
            call_apps: r.list(Reference::read)?,
            limited: r.list(Reference::read)?,
            limited_until: r.optional(Reader::f64)?,
            kill_switch: r.bool()?,
            helpers: if r.bool()? { Helpers::AnyProgram } else { Helpers::SameDeveloper },
            trusts_local: r.bool()?,
            incoming: Action::read(r)?,
            outgoing: Action::read(r)?,
            is_ordered: r.bool()?,
            active_interfaces: r.optional(Reader::u8)?,
            local_ranges: r.list(read_range)?,
        })
    }
}

impl<'a> Connection<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let r = &mut r;
        let found = Self {
            host: r.optional(Reader::bytes)?,
            name: r.bytes()?,
            address: Address::from_bytes(r.bytes()?),
            service_port: r.u16()?,
            port: r.u16()?,
            transport: r.u8()?,
            is_udp: r.bool()?,
            is_incoming: r.bool()?,
            interface_kind: r.u8()?,
            interface: r.bytes()?,
            on_local_subnet: r.bool()?,
            on_link_subnet: r.bool()?,
            on_subnet_broadcast: r.bool()?,
            country: r.optional(Reader::bytes)?,
            exit: r.optional(Reader::bytes)?,
            now: r.f64()?,
            is_open: r.bool()?,
            schedules: r.bytes()?,
            expressions: r.bytes()?,
            blocked: r.optional(|r| Some((Server { rank: r.u8()?, detail: r.u32()? }, r.u32()?)))?,
        };
        r.is_empty().then_some(found)
    }

    fn is_open(&self, schedule: u32) -> bool {
        schedule == ALWAYS || self.schedules.get(schedule as usize) == Some(&1)
    }

    fn has_address(&self, test: impl Fn(&Address) -> bool) -> bool {
        self.address.as_ref().is_some_and(test)
    }

    fn stays_nearby(&self) -> bool {
        self.on_local_subnet || self.has_address(|a| a.is_loopback() || a.is_multicast() || a.is_broadcast() || a.is_link_local())
    }

    fn leaves_outside_vpn(&self) -> bool {
        self.interface_kind != VPN && self.interface_kind != LOOPBACK && !self.stays_nearby()
    }

    fn asks_exit_country(&self) -> bool {
        !self.is_incoming && self.interface_kind != LOOPBACK && !self.stays_nearby()
    }

    fn is_on_link(&self) -> bool {
        self.has_address(|a| {
            !a.is_multicast() && !a.is_broadcast() && !a.is_loopback() && !self.on_subnet_broadcast
                && (self.on_link_subnet
                    || (a.is_link_local() && self.interface.starts_with(b"en") && (self.interface_kind == WIFI || self.interface_kind == ETHERNET)))
        })
    }

    fn is_new_and_leaves(&self) -> bool {
        !self.is_open && !self.is_incoming && self.interface_kind != LOOPBACK && !self.has_address(Address::is_loopback)
    }
}

impl Candidate<'_> {
    fn standing(&self) -> Standing {
        self.rule.map_or(Standing::Ordinary, |r| r.rule.standing)
    }

    fn action_rank(&self) -> u8 {
        match self.rule.map(|r| r.action) {
            None | Some(Action::Deny) => 2,
            Some(Action::Ask) => 1,
            Some(Action::Allow | Action::Pass) => 0,
        }
    }

    fn strength(&self, other: &Self) -> Ordering {
        let rank = |c: &Self| c.rule.map_or((0, 0, 0), |r| (r.rule.port_rank, r.rule.app_rank, r.rule.extras));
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

impl Lookup {
    fn new(rules: &[Rule]) -> Self {
        let mut found = Self::default();
        for (index, rule) in (0..).zip(rules) {
            if let Who::Program(reference) = &rule.who {
                if let Some(path) = reference.pinned_path().filter(|_| rule.action != Action::Pass) {
                    found.pinned.entry(path.into()).or_default().push(index);
                }
            }
            let place = match &rule.matcher {
                Matcher::Host(host) => found.hosts.entry(host.clone()).or_default(),
                Matcher::Domain(domain) => found.domains.entry(domain.clone()).or_default(),
                Matcher::Range { network, prefix } => {
                    if !found.prefixes.contains(prefix) {
                        found.prefixes.push(*prefix);
                    }
                    found.ranges.entry((*network, *prefix)).or_default()
                }
                _ => match &rule.who {
                    Who::Program(reference) => match reference.key() {
                        Some((true, path)) => found.paths.entry(path.into()).or_default(),
                        Some((false, bundle)) => found.bundles.entry(bundle.into()).or_default(),
                        None => continue,
                    },
                    Who::Developer(team) => found.teams.entry(team.clone()).or_default(),
                    Who::AppleServices => &mut found.apple_services,
                    Who::Any | Who::Group(_) | Who::Tagged(_) => &mut found.rest,
                },
            };
            place.push(index);
        }
        found
    }

    fn candidates(&self, c: &Connection, app: &App) -> Vec<u32> {
        let mut found = self.rest.clone();
        let mut add = |place: Option<&Vec<u32>>| found.extend(place.into_iter().flatten());
        if c.host.is_some() {
            add(self.hosts.get(c.name));
            let mut rest = c.name;
            loop {
                add(self.domains.get(rest));
                let Some(next) = rest.iter().position(|b| *b == b'.').and_then(|dot| rest.get(dot.checked_add(1)?..)) else { break };
                rest = next;
            }
        }
        for address in c.address.into_iter().flat_map(Address::and_behind_nat64) {
            for prefix in &self.prefixes {
                add(address.masked(*prefix).and_then(|network| self.ranges.get(&(network, *prefix))));
            }
        }
        for program in [Some(&app.program), app.starter.as_ref()].into_iter().flatten() {
            program.bundles().for_each(|bundle| add(self.bundles.get(bundle)));
            program.paths().for_each(|path| add(self.paths.get(path)));
        }
        add(app.program.team().and_then(|team| self.teams.get(team)));
        if app.is_apple_service {
            add(Some(&self.apple_services));
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

impl Rules {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let settings = Settings::read(&mut r)?;
        let host_groups = r.list(|r| Some(HostGroup { entries: r.list(Matcher::read)?, ports: r.optional(|r| r.list(|r| Some((r.u16()?, r.u16()?, r.u8()?))))? }))?;
        let app_groups = r.list(AppGroup::read)?;
        let rules = r.list(Rule::read)?;
        let (active, held_off) = (r.u32()? as usize, r.text()?);
        let lookup = Lookup::new(rules.get(..active)?);
        (r.is_empty() && held_off.len() == rules.len()).then_some(Self { settings, host_groups, app_groups, rules, active, held_off, lookup })
    }

    pub fn decide(&self, app: &[u8], connection: &[u8]) -> Option<Decision> {
        let (app, c) = (App::read(app)?, Connection::read(connection)?);
        Some(self.before_rules(&c, &app).unwrap_or_else(|| self.by_rules(&c, &app)))
    }

    pub fn applying(&self, app: &[u8], connection: &[u8]) -> Option<Vec<Applying>> {
        let (app, c) = (App::read(app)?, Connection::read(connection)?);
        Some(self.all_applicable(&c, &app).filter(|a| !a.only_binds).map(|a| Applying { index: a.index, action: a.action as u8 }).collect())
    }

    pub fn names_server(&self, app: &[u8], connection: &[u8]) -> Option<bool> {
        let (app, c) = (App::read(app)?, Connection::read(connection)?);
        let is_named = |matcher: &Matcher| match matcher {
            Matcher::Host(_) | Matcher::Domain(_) | Matcher::Regex(_) => true,
            Matcher::Group(group) => self.host_groups.get(*group as usize).is_some_and(|g| g.entries.iter().any(|(_, entry)| !matches!(entry, Matcher::Range { .. }))),
            _ => false,
        };
        Some(self.rules.iter().take(self.active).any(|rule| {
            is_named(&rule.matcher) && !matches!(rule.who, Who::Any) && self.in_force(rule, &c).is_some()
                && self.is_about(&rule.who, &app, Action::Allow, None, None)
        }))
    }

    fn all_applicable<'r>(&'r self, c: &'r Connection, app: &'r App) -> impl Iterator<Item = Applicable<'r>> {
        self.lookup.candidates(c, app).into_iter().filter_map(|index| self.applicable(index, c, app))
    }

    fn before_rules(&self, c: &Connection, app: &App) -> Option<Decision> {
        let s = &self.settings;
        if !s.filters {
            return Some(Decision::new(Cause::FilterOff, Action::Allow));
        }
        if app.program.path() == DHCP_CLIENT && app.program.is_apple() && c.is_udp && DHCP_PORTS.contains(&c.port) {
            return Some(Decision::new(Cause::SystemEssential, Action::Allow));
        }
        if !s.lockdown && s.pause.is_some_and(|until| until.is_none_or(|until| c.now < until)) {
            return Some(Decision::new(Cause::Paused, Action::Allow));
        }
        if !c.is_new_and_leaves() {
            return None;
        }
        let first = |apps: &[Reference]| (0..).zip(apps).find(|(_, app_ref)| app_ref.covers(app, Action::Deny, None)).map(|(index, _)| index);
        if s.call_mode {
            if let Some(index) = first(&s.call_apps) {
                return Some(Decision { index, ..Decision::new(Cause::CallMode, Action::Deny) });
            }
        }
        if s.limited_until.is_some_and(|until| until > c.now && until - c.now <= LONGEST_DATA_LIMIT) {
            if let Some(index) = first(&s.limited) {
                return Some(Decision { index, ..Decision::new(Cause::DataLimit, Action::Deny) });
            }
        }
        None
    }

    fn by_rules(&self, c: &Connection, app: &App) -> Decision {
        let mut applicable: Vec<Applicable> = self.all_applicable(c, app).collect();
        let failed: Vec<([u8; 16], Decision)> = self.failed(&applicable, c);
        applicable.retain(|a| !a.only_binds && !failed.iter().any(|(id, _)| *id == a.rule.id));
        let decision = self.among(&applicable, c, app);
        match failed.first() {
            Some((_, first)) if decision.action != Action::Deny as u8 => *first,
            _ => decision,
        }
    }

    fn failed(&self, applicable: &[Applicable], c: &Connection) -> Vec<([u8; 16], Decision)> {
        let outside = c.leaves_outside_vpn();
        let asks_exit = c.asks_exit_country();
        let by = |cause, a: &Applicable| (a.rule.id, Decision::of_rule(cause, Action::Deny, *a));
        let vpn = applicable.iter().filter(|a| outside && a.rule.vpn == VpnPolicy::Required).map(|a| by(Cause::OutsideVpn, a));
        let exit = applicable.iter().filter(|a| asks_exit && a.rule.exit.as_ref().is_some_and(|e| !e.permits(c.exit))).map(|a| by(Cause::ExitCountry, a));
        vpn.chain(exit).collect()
    }

    fn among(&self, applicable: &[Applicable], c: &Connection, app: &App) -> Decision {
        let s = &self.settings;
        if s.kill_switch && c.leaves_outside_vpn() && !applicable.iter().any(|a| a.rule.vpn == VpnPolicy::Exempt && a.action == Action::Allow) {
            return Decision::new(Cause::KillSwitch, Action::Deny);
        }
        if let Some(best) = self.best(applicable, c, app) {
            return match best.rule {
                None => Decision::new(Cause::Blocklist, Action::Deny),
                Some(a) if s.lockdown && a.action != Action::Allow => Decision::of_rule(Cause::LockdownRule, Action::Deny, a),
                Some(a) => Decision::of_rule(Cause::Rule, a.action, a),
            };
        }
        let (cause, action) = self.by_default(c);
        Decision { is_changed: self.has_changed_program(c, app), ..Decision::new(cause, action) }
    }

    fn by_default(&self, c: &Connection) -> (Cause, Action) {
        let s = &self.settings;
        let is_local = || c.on_local_subnet || c.has_address(|a| a.is_local_network() || self.is_in_local_range(a));
        match (c.is_incoming, s.lockdown) {
            (true, _) if s.trusts_local && is_local() => (Cause::LocalIncoming, Action::Allow),
            (true, true) => (Cause::LockdownIncoming, Action::Deny),
            (true, false) => (Cause::IncomingDefault, s.incoming),
            (false, true) if is_local() => (Cause::LockdownLocal, Action::Allow),
            (false, true) => (Cause::Lockdown, Action::Deny),
            (false, false) => (Cause::ModeDefault, s.outgoing),
        }
    }

    fn best<'r>(&self, applicable: &[Applicable<'r>], c: &Connection, app: &App) -> Option<Candidate<'r>> {
        let rules = applicable.iter().filter(|a| a.action != Action::Pass).map(|a| Candidate {
            rule: Some(*a),
            server: self.server(a.rule, c),
            is_inherited: self.is_inherited(a, app),
            position: a.rule.position,
        });
        let blocked = c.blocked.map(|(server, position)| Candidate { rule: None, server, is_inherited: false, position });
        rules.chain(blocked).reduce(|best, next| {
            let managed = (next.standing() == Standing::Managed).cmp(&(best.standing() == Standing::Managed));
            let order = if self.settings.is_ordered { best.position.cmp(&next.position) } else { Ordering::Equal };
            if managed.then(order).then_with(|| next.strength(&best)) == Ordering::Greater { next } else { best }
        })
    }

    fn server(&self, rule: &Rule, c: &Connection) -> Server {
        let Matcher::Group(group) = rule.matcher else { return rule.server };
        self.host_groups.get(group as usize)
            .and_then(|g| g.entries.iter().filter(|(_, entry)| self.reaches(entry, c, false)).map(|(server, _)| *server).max())
            .unwrap_or(rule.server)
    }

    fn is_inherited(&self, a: &Applicable, app: &App) -> bool {
        a.rule.covers_helpers && !self.is_about(&a.rule.who, app, a.action, None, None) && (a.action == Action::Allow || !app.is_shared_helper)
    }

    fn applicable(&self, index: u32, c: &Connection, app: &App) -> Option<Applicable<'_>> {
        let rule = self.rules.get(index as usize)?;
        let action = self.in_force(rule, c)?;
        let helpers = rule.covers_helpers.then_some(self.settings.helpers);
        if !self.matches(rule, c, app, action) {
            return None;
        }
        let is_about = self.is_about(&rule.who, app, action, helpers, Some(c));
        let only_binds = !is_about && action == Action::Allow && self.names_container(&rule.who, app, c);
        (is_about || only_binds).then_some(Applicable { index, rule, action, only_binds })
    }

    fn in_force(&self, rule: &Rule, c: &Connection) -> Option<Action> {
        let is_open = c.is_open(rule.schedule);
        let group = if let Who::Group(group) = rule.who { self.app_groups.get(group as usize).map_or(ALWAYS, |g| g.schedule) } else { ALWAYS };
        if rule.expires.is_some_and(|end| end <= c.now) || (rule.scheduled.is_none() && !is_open) || !c.is_open(rule.section_schedule) || !c.is_open(group) {
            return None;
        }
        Some(rule.action_now(c))
    }

    fn names_container(&self, who: &Who, app: &App, c: &Connection) -> bool {
        let named = |group: u32| self.app_groups.get(group as usize).filter(|g| g.members.iter().any(|member| member.contains(&app.program)));
        match who {
            Who::Program(reference) => reference.contains(&app.program),
            Who::Group(group) => named(*group).is_some(),
            Who::Tagged(groups) => groups.iter().any(|group| named(*group).is_some_and(|g| c.is_open(g.schedule))),
            Who::Any | Who::AppleServices | Who::Developer(_) => false,
        }
    }

    fn is_about(&self, who: &Who, app: &App, action: Action, helpers: Option<Helpers>, at: Option<&Connection>) -> bool {
        let covers = |group: u32, at: Option<&Connection>| {
            self.app_groups.get(group as usize)
                .is_some_and(|g| at.is_none_or(|c| c.is_open(g.schedule)) && g.members.iter().any(|member| member.covers(app, action, helpers)))
        };
        match who {
            Who::Any => true,
            Who::Program(reference) => reference.covers(app, action, helpers),
            Who::Group(group) => covers(*group, None),
            Who::Tagged(groups) => groups.iter().any(|group| covers(*group, at)),
            Who::AppleServices => app.is_apple_service,
            Who::Developer(team) => app.program.is_by(team),
        }
    }

    fn matches(&self, rule: &Rule, c: &Connection, app: &App, action: Action) -> bool {
        CONDITIONS.iter().all(|check| self.meets(*check, rule, c, app, action) != Some(false))
    }

    fn meets(&self, check: Check, rule: &Rule, c: &Connection, app: &App, action: Action) -> Option<bool> {
        match check {
            Check::NotExpired => rule.expires.filter(|end| *end <= c.now).map(|_| false),
            Check::Schedule => (rule.schedule != ALWAYS && rule.scheduled.is_none()).then(|| c.is_open(rule.schedule)),
            Check::SectionSchedule => (rule.section_schedule != ALWAYS).then(|| c.is_open(rule.section_schedule)),
            Check::AppGroupSchedule => {
                let Who::Group(group) = rule.who else { return None };
                self.app_groups.get(group as usize).filter(|g| g.schedule != ALWAYS).map(|g| c.is_open(g.schedule))
            }
            Check::Application => {
                let helpers = rule.covers_helpers.then_some(self.settings.helpers);
                (!matches!(rule.who, Who::Any)).then(|| self.is_about(&rule.who, app, action, helpers, Some(c)))
            }
            Check::VerifiedDeveloper => rule.verified_only.then(|| app.program.has_verified_developer()),
            Check::Owner => rule.owner.map(|owner| app.user.is_some_and(|user| owner.map_or(user < FIRST_PERSON, |id| id == user))),
            Check::Script => rule.script.as_ref().map(|script| script.matches(app.script.as_ref(), action)),
            Check::StartedBy => rule.via.as_ref().map(|via| {
                let is_starter = |program| via.matches(program) || (action != Action::Allow && via.contains(program));
                app.starter.as_ref().is_some_and(is_starter) || (rule.via_any_depth && app.ancestors.iter().any(is_starter))
            }),
            Check::WhileInterface => rule.while_interface.map(|(wanted, kind)| {
                self.settings.active_interfaces.is_some_and(|active| (active & bit(kind) != 0) == wanted)
            }),
            Check::Server => (!matches!(rule.matcher, Matcher::Any)).then(|| self.reaches(&rule.matcher, c, action != Action::Allow)),
            Check::Country => rule.geo.as_ref().map(|geo| geo.matches(c.country)),
            Check::Port => rule.ports.map(|(low, high)| low <= c.service_port && c.service_port <= high),
            Check::Transport => (rule.transport != 0).then_some(rule.transport == c.transport),
            Check::Direction => Some(rule.direction == 2 || (rule.direction == 1) == c.is_incoming),
            Check::Interface => match &rule.interface {
                Interface::Any => None,
                Interface::Kind(kind) => Some(*kind == c.interface_kind),
                Interface::Named(name) => Some(**name == *c.interface),
            },
            Check::Vpn => (rule.vpn == VpnPolicy::Required).then(|| !c.leaves_outside_vpn()),
            Check::ExitCountry => rule.exit.as_ref().map(|exit| !c.asks_exit_country() || exit.permits(c.exit)),
        }
    }

    fn reaches(&self, matcher: &Matcher, c: &Connection, when_late: bool) -> bool {
        match matcher {
            Matcher::Any => true,
            Matcher::Host(host) => c.host == Some(host),
            Matcher::Domain(domain) => c.host.is_some() && is_in(c.name, domain),
            Matcher::Range { network, prefix } => c.has_address(|a| a.and_behind_nat64().any(|a| a.masked(*prefix) == Some(*network))),
            Matcher::LocalNetwork => c.has_address(|a| a.is_local_network() || self.is_in_local_range(a)),
            Matcher::Multicast => c.has_address(Address::is_multicast),
            Matcher::Broadcast => c.on_subnet_broadcast || c.has_address(Address::is_broadcast),
            Matcher::Bonjour => c.has_address(Address::is_bonjour),
            Matcher::OnLink => c.is_on_link(),
            Matcher::Regex(expression) => match c.expressions.get(*expression as usize) {
                Some(1) => true,
                Some(2) => when_late,
                _ => false,
            },
            Matcher::Group(group) => self.host_groups.get(*group as usize).is_some_and(|g| g.matches(self, c)),
        }
    }

    fn is_in_local_range(&self, address: &Address) -> bool {
        self.settings.local_ranges.iter().any(|(network, prefix)| address.masked(*prefix) == Some(*network))
    }

    fn has_changed_program(&self, c: &Connection, app: &App) -> bool {
        let rules = self.lookup.pinned.get(app.program.path()).into_iter().flatten().filter_map(|index| self.rules.get(*index as usize));
        rules.into_iter().any(|rule| {
            let Who::Program(reference) = &rule.who else { return false };
            reference.is_changed(&app.program)
                && self.in_force(rule, c).is_some_and(|action| self.matches(rule, c, app, action) && reference.unpinned().covers(app, action, None))
        })
    }
}

impl HostGroup {
    fn matches(&self, rules: &Rules, c: &Connection) -> bool {
        let fits = |(low, high, transport): &(u16, u16, u8)| *low <= c.service_port && c.service_port <= *high && (*transport == 0 || *transport == c.transport);
        self.ports.as_ref().is_none_or(|ports| ports.iter().any(fits))
            && self.entries.iter().any(|(_, entry)| !matches!(entry, Matcher::Group(_)) && rules.reaches(entry, c, false))
    }
}

impl Geo {
    fn matches(&self, country: Option<&[u8]>) -> bool {
        !self.codes.is_empty() && country.is_some_and(|country| self.codes.iter().any(|code| **code == *country) != self.is_exclusion)
    }
}

impl Exit {
    fn permits(&self, exit: Option<&[u8]>) -> bool {
        exit.map_or(self.allows_unknown, |exit| self.countries.iter().any(|country| **country == *exit))
    }
}

impl Decision {
    fn new(cause: Cause, action: Action) -> Self {
        Self { cause: cause as u8, action: action as u8, rule_action: action as u8, is_changed: false, index: 0 }
    }

    fn of_rule(cause: Cause, action: Action, a: Applicable) -> Self {
        Self { rule_action: a.action as u8, index: a.index, ..Self::new(cause, action) }
    }
}

fn bit(kind: u8) -> u8 {
    1u8.checked_shl(u32::from(kind)).unwrap_or(0)
}

fn is_in(name: &[u8], domain: &[u8]) -> bool {
    !domain.is_empty() && name.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with(b"."))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFF: [u8; 1] = [0];

    fn block() -> Vec<u8> {
        let none = [0u8; 4];
        let mut b = vec![1, 0, 0, 0];
        b.extend([none, none].concat());
        b.extend([0, 0, 0, 0, 0, 0, 0, 0]);
        b.extend([none, none, none].concat());
        b.extend(1u32.to_le_bytes());
        b.extend([7; 16]);
        b.extend([1, 0]);
        b.extend([ALWAYS.to_le_bytes(), ALWAYS.to_le_bytes()].concat());
        b.extend(OFF);
        b.extend(0f64.to_le_bytes());
        b.extend([0, 0, 0, 0]);
        b.extend(u32::MAX.to_le_bytes());
        b.extend([0, 0, 0, 0, 0, 0, 0]);
        b.extend([0, 0, 0, 0, 0, 2, 0]);
        b.extend([0, 0, 0, 0, 0, 0, 0]);
        b.extend([1, 0, 0, 0, 1, 0, 0, 0, 0]);
        b
    }

    fn app() -> Vec<u8> {
        let mut b = vec![0];
        b.extend([2, 0, 0, 0, b'/', b'a']);
        b.extend([0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b.extend([0; 4]);
        b
    }

    fn connection() -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4];
        b.extend([187, 1, 187, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b.extend(0f64.to_le_bytes());
        b.extend([0; 10]);
        b
    }

    #[test]
    fn decides_by_the_rule() {
        let rules = Rules::read(&block());
        let decision = rules.and_then(|r| r.decide(&app(), &connection()));
        assert_eq!(decision, Some(Decision { cause: Cause::Rule as u8, action: 1, rule_action: 1, is_changed: false, index: 0 }));
    }

    #[test]
    fn explains_a_rule_that_is_switched_off() {
        let mut block = block();
        block.splice(block.len() - 9.., [0, 0, 0, 0, 1, 0, 0, 0, 1]);
        let rules = Rules::read(&block).unwrap();
        assert_eq!(rules.decide(&app(), &connection()).map(|d| d.cause), Some(Cause::ModeDefault as u8));
        assert_eq!(rules.explain(&app(), &connection(), None), Some(vec![]));
        let (off, direction) = (1, 1 << Check::Direction as u8);
        assert_eq!(rules.explain(&app(), &connection(), Some([7; 16])),
                   Some(vec![Explained { index: 0, asked: off | direction, met: direction, action: 1, is_decider: true }]));
    }

    #[test]
    fn asks_expressions_only_for_rules_about_the_connection() {
        let needed = |change: fn(&mut Rule)| {
            let mut rules = Rules::read(&block()).unwrap();
            rules.rules[0].matcher = Matcher::Regex(1);
            change(&mut rules.rules[0]);
            let mut out = [0; 2];
            rules.needed_expressions(&app(), &connection(), &mut out).map(|()| out)
        };
        assert_eq!(needed(|_| {}), Some([0, 1]));
        assert_eq!(needed(|rule| rule.who = Who::AppleServices), Some([0, 0]));
        assert_eq!(needed(|rule| (rule.ports, rule.transport) = (Some((1, 1)), 3)), Some([0, 1]));
        assert_eq!(needed(|rule| (rule.ports, rule.transport, rule.direction) = (Some((1, 1)), 3, 1)), Some([0, 0]));
        assert_eq!(needed(|rule| rule.action = Action::Pass), Some([0, 0]));
        assert_eq!(needed(|rule| rule.matcher = Matcher::Regex(7)), Some([0, 0]));
    }

    #[test]
    fn a_managed_rule_beats_priority_rules_and_the_order() {
        let rule = |standing, position, action| {
            let mut rule = Rules::read(&block()).unwrap().rules.remove(0);
            (rule.standing, rule.position, rule.action) = (standing, position, action);
            rule
        };
        let managed = rule(Standing::Managed, u32::MAX, Action::Allow);
        let priority = rule(Standing::Priority, 0, Action::Deny);
        let ordinary = rule(Standing::Ordinary, 1, Action::Deny);
        let mut rules = Rules::read(&block()).unwrap();
        let (app_bytes, connection_bytes) = (app(), connection());
        let (app, connection) = (App::read(&app_bytes).unwrap(), Connection::read(&connection_bytes).unwrap());
        fn applicable(r: &Rule) -> Applicable<'_> {
            Applicable { index: 0, rule: r, action: r.action, only_binds: false }
        }
        let all = [applicable(&ordinary), applicable(&priority), applicable(&managed)];
        for is_ordered in [false, true] {
            rules.settings.is_ordered = is_ordered;
            let best = rules.best(&all, &connection, &app).and_then(|c| c.rule).map(|a| a.rule.standing);
            assert!(best == Some(Standing::Managed));
        }
        let without = [applicable(&ordinary), applicable(&priority)];
        rules.settings.is_ordered = false;
        assert!(rules.best(&without, &connection, &app).and_then(|c| c.rule).map(|a| a.rule.standing) == Some(Standing::Priority));
    }

    #[test]
    fn refuses_blocks_that_are_cut_or_too_long() {
        for (whole, read) in [
            (block(), (|b| Rules::read(b).is_some()) as fn(&[u8]) -> bool),
            (app(), |b| App::read(b).is_some()),
            (connection(), |b| Connection::read(b).is_some()),
        ] {
            assert!(read(&whole));
            assert!((0..whole.len()).all(|end| whole.get(..end).is_some_and(|cut| !read(cut))));
            assert!(!read(&[whole, vec![0]].concat()));
        }
    }

    #[test]
    fn survives_any_changed_byte() {
        let (app, connection) = (app(), connection());
        for at in 0..block().len() {
            for value in [0, 1, 2, 9, 127, 255] {
                let mut changed = block();
                if let Some(byte) = changed.get_mut(at) {
                    *byte = value;
                }
                let Some(rules) = Rules::read(&changed) else { continue };
                assert!(rules.decide(&app, &connection).is_some());
                assert!(rules.explain(&app, &connection, None).is_some() && rules.applying(&app, &connection).is_some());
            }
        }
    }
}
