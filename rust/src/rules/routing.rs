
use super::condition::{read_range, VpnPolicy, Who};
use super::connection::{Connection, VPN};
use super::{Applicable, Cause, Outcome, Question, Rule, Rules};
use crate::blocked::Address;
use crate::programs::{Action, App};
use crate::routing::{allows_datagram, read_rates, tunnel, Decision, Id, Problem, Rates, Service, Target, TCP, UDP};
use crate::wire::{Reader, Text};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

const DNS_PORT: u16 = 53;
const SOCKET_TCP: u32 = 6;
const SOCKET_UDP: u32 = 17;
const SYSTEM_EXTENSION: &[u8] = b".systemextension/";

struct Asks {
    route: Option<Target>,
    blocks: bool,
    class: u8,
    fallback: Option<Text>,
    is_priority: bool,
}

pub struct Routes {
    is_on: bool,
    asks: Vec<Option<Asks>>,
    rates: Vec<Rates>,
    networks: HashMap<Id, HashSet<Text>>,
    has_vpn_routes: bool,
}

struct Vpn {
    services: Vec<Service>,
    clients: Vec<Client>,
    providers: Vec<Text>,
}

struct Client {
    server: Server,
    ports: Vec<u16>,
}

enum Server {
    Range(Address, u32),
    Name(Text),
}

struct More {
    identifiers: Vec<Text>,
    socket: Option<u32>,
    is_proxy_active: bool,
    vpn: Option<Vpn>,
}

pub struct Asked<'a> {
    pub named: Question<'a>,
    pub other: Option<Question<'a>>,
    pub more: &'a [u8],
}

struct Seen<'a> {
    app: App<'a>,
    named: Connection<'a>,
    other: Option<Connection<'a>>,
    more: More,
}

impl<'a> Seen<'a> {
    fn names(&self) -> impl Iterator<Item = &Connection<'a>> {
        std::iter::once(&self.named).chain(&self.other)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Named {
    Nothing = 0,
    Route = 1,
    Fallback = 2,
    Unusable = 3,
}

pub const NONE: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Routed {
    pub route: u32,
    pub class: u32,
    pub limit: u32,
    pub target: u8,
    pub is_other: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Admission {
    pub rule: u32,
    pub service: u32,
}

impl Asks {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { route: r.optional(Target::read)?, blocks: r.bool()?, class: r.u8()?, fallback: r.optional(Reader::text)?, is_priority: r.bool()? })
    }
}

impl Vpn {
    fn read(r: &mut Reader) -> Option<Self> {
        let server = |r: &mut Reader| {
            if !r.bool()? {
                return r.text().map(Server::Name);
            }
            read_range(r).map(|(network, prefix)| Server::Range(network, prefix))
        };
        Some(Self {
            services: r.list(Service::read)?,
            clients: r.list(|r| Some(Client { server: server(r)?, ports: r.list(Reader::u16)? }))?,
            providers: r.list(Reader::text)?,
        })
    }
}

impl More {
    fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let found = Self {
            identifiers: r.list(Reader::text)?,
            socket: r.optional(Reader::u32)?,
            is_proxy_active: r.bool()?,
            vpn: r.optional(Vpn::read)?,
        };
        r.is_empty().then_some(found)
    }

    fn is_vpn_program(&self, app: &App) -> bool {
        let is_of = |id: &Text, provider: &Text| id.strip_prefix(&**provider).is_some_and(|rest| rest.is_empty() || rest.starts_with(b"."));
        app.program.path().windows(SYSTEM_EXTENSION.len()).any(|part| part == SYSTEM_EXTENSION)
            || self.vpn.iter().flat_map(|vpn| &vpn.providers).any(|provider| self.identifiers.iter().any(|id| is_of(id, provider)))
    }

    fn is_vpn_client(&self, c: &Connection) -> bool {
        self.vpn.iter().flat_map(|vpn| &vpn.clients).any(|client| {
            client.ports.contains(&c.port)
                && match &client.server {
                    Server::Range(network, prefix) => c.has_address(|a| a.and_behind_nat64().any(|a| a.masked(*prefix) == Some(*network))),
                    Server::Name(name) => c.host == Some(&**name),
                }
        })
    }

    fn reaches_proxy(&self, c: &Connection) -> bool {
        let own = match c.transport {
            TCP => SOCKET_TCP,
            UDP => SOCKET_UDP,
            _ => return false,
        };
        self.socket.is_none_or(|socket| socket == own) && c.port != DNS_PORT
    }
}

struct Found<'r> {
    routed: Routed,
    asks: Option<(&'r Rule, &'r Asks)>,
    class: u8,
    rates: Option<Rates>,
}

impl Found<'_> {
    fn is_kill_switch(&self) -> bool {
        self.asks.is_some_and(|(_, asks)| asks.blocks)
    }

    fn decision(&self) -> Decision {
        let named = |target| self.asks.and_then(|(_, asks)| match target {
            Named::Nothing => None,
            Named::Route => asks.route.clone(),
            Named::Fallback => asks.fallback.clone().map(Target::Interface),
            Named::Unusable => Some(Target::Unknown(b"vpn"[..].into())),
        });
        let is = |target: Named| self.routed.target == target as u8;
        let primary = named(if is(Named::Unusable) { Named::Unusable } else { Named::Route });
        Decision {
            target: if is(Named::Fallback) { named(Named::Fallback) } else { primary.clone() },
            primary,
            blocks: self.is_kill_switch(),
            class: self.class,
            rates: self.rates,
            rule: self.asks.map(|(rule, _)| rule.id),
        }
    }
}

type Routing<'r> = (Applicable<'r>, &'r Asks);

impl Rules {
    pub fn set_routes(&mut self, bytes: &[u8]) -> bool {
        let mut r = Reader::new(bytes);
        let r = &mut r;
        let read = |r: &mut Reader| {
            Some(Routes {
                is_on: r.bool()?,
                has_vpn_routes: r.bool()?,
                networks: r.list(|r| Some((r.id()?, r.list(Reader::text)?.into_iter().collect())))?.into_iter().collect(),
                rates: r.list(read_rates)?,
                asks: r.list(|r| r.optional(Asks::read))?,
            })
        };
        let Some(routes) = read(r).filter(|_| r.is_empty()) else { return false };
        let agrees = |(rule, copy): (&Rule, &super::Copied)| {
            let Some(asks) = routes.asks.get(copy.source as usize) else { return false };
            let route = asks.as_ref().and_then(|asks| Some((asks.route.as_ref()?, asks.blocks)));
            rule.relay.is_kill_switch() == route.is_some_and(|(_, blocks)| blocks)
                && rule.relay.is_through_vpn() == matches!(route, Some((Target::Vpn(_), _)))
        };
        if routes.rates.len() != self.speed_limits.len() || !self.rules.iter().zip(&self.copies).all(agrees) {
            return false;
        }
        self.routes = Some(routes);
        true
    }

    fn see<'a>(&self, asked: &Asked<'a>) -> Option<Seen<'a>> {
        let (app, named) = asked.named.read(self)?;
        let other = match &asked.other {
            Some(question) => Some(question.read(self)?.1),
            None => None,
        };
        Some(Seen { app, named, other, more: More::read(asked.more)? })
    }

    fn asks_at<'r>(&'r self, routes: &'r Routes, place: u32) -> Option<&'r Asks> {
        routes.asks.get(self.copies.get(place as usize)?.source as usize)?.as_ref()
    }

    fn asks<'r>(&'r self, routes: &'r Routes, a: &Applicable) -> Option<&'r Asks> {
        self.asks_at(routes, a.index)
    }

    fn strongest<'r>(&'r self, routes: &'r Routes, rules: impl Iterator<Item = Applicable<'r>>, c: &Connection) -> Option<Applicable<'r>> {
        let rank = |a: &Applicable| {
            let (server, narrow) = (self.server(a.rule, c), a.rule.narrow);
            (self.asks(routes, a).is_some_and(|asks| asks.is_priority), server, narrow.port, narrow.app, narrow.extras)
        };
        rules.reduce(|best, next| {
            let order = if self.settings.is_ordered { best.rule.position.cmp(&next.rule.position) } else { rank(&next).cmp(&rank(&best)) };
            if order == Ordering::Greater { next } else { best }
        })
    }

    fn routing_rules<'r>(&'r self, routes: &'r Routes, allowing: &[Applicable<'r>], app: &App, c: &Connection, more: &More) -> Vec<Routing<'r>> {
        let has_route = |a: &Applicable| self.asks(routes, a).is_some_and(|asks| asks.route.is_some());
        let is_exempt = allowing.iter().any(|a| !a.only_binds && a.rule.vpn == VpnPolicy::Exempt);
        let route = |late: Option<u32>, only_own: bool| {
            let counts = |a: &Applicable| has_route(a) && (!a.is_late || Some(a.index) == late) && (!only_own || a.is_own);
            let rule = self.strongest(routes, allowing.iter().copied().filter(counts), c)?;
            let asks = self.asks(routes, &rule)?;
            let stays_out = matches!(asks.route, Some(Target::Vpn(_))) && (is_exempt || more.is_vpn_program(app) || more.is_vpn_client(c));
            (!stays_out).then_some((rule, asks))
        };
        let gives_own = |a: &Applicable| has_route(a) && a.is_own && !matches!(a.rule.condition.who, Who::Any);
        let is_named = allowing.iter().any(|a| !a.is_late && gives_own(a));
        let certain = route(None, is_named);
        let late: Vec<u32> = allowing.iter().filter(|a| a.is_late && has_route(a)).map(|a| a.index).collect();
        if late.is_empty() {
            return certain.into_iter().collect();
        }
        let could_be_named = allowing.iter().any(gives_own);
        let ways = [Some(is_named), (could_be_named != is_named).then_some(could_be_named)];
        let held: Vec<Routing> = ways.into_iter().flatten()
            .flat_map(|only_own| std::iter::once(None).chain(late.iter().copied().map(Some)).map(move |late| (late, only_own)))
            .filter_map(|(late, only_own)| route(late, only_own))
            .filter(|(_, asks)| asks.blocks)
            .collect();
        if held.is_empty() { certain.into_iter().collect() } else { held }
    }

    fn allowing<'r>(&'r self, app: &'r App, c: &'r Connection) -> Vec<Applicable<'r>> {
        self.all_applicable(c, app).filter(|a| a.action == Action::Allow).collect()
    }

    fn admission(&self, routes: &Routes, app: &App, c: &Connection, more: &More, is_proxy_active: bool) -> Option<Admission> {
        if !self.can_be_admitted(routes, c, more, is_proxy_active) {
            return None;
        }
        let allowing = self.allowing(app, c);
        if allowing.iter().any(|a| a.is_late && (a.rule.vpn == VpnPolicy::Exempt || self.asks(routes, a).is_some_and(|asks| asks.route.is_some()))) {
            return None;
        }
        Self::admission_by(self.routing_rules(routes, &allowing, app, c, more).first()?, more)
    }

    fn can_be_admitted(&self, routes: &Routes, c: &Connection, more: &More, is_proxy_active: bool) -> bool {
        is_proxy_active && routes.is_on && routes.has_vpn_routes && self.settings.routes_through_vpn && self.settings.switches.filters
            && !c.is_incoming && c.interface_kind != VPN && !c.is_loopback() && more.reaches_proxy(c) && !self.settings.switches.is_paused(c.now)
    }

    fn admission_by((rule, asks): &Routing, more: &More) -> Option<Admission> {
        let Some(Target::Vpn(id)) = asks.route.as_ref().filter(|_| asks.blocks) else { return None };
        let service = tunnel(&more.vpn.as_ref()?.services, id.as_deref(), |_| true)?;
        Some(Admission { rule: rule.index, service: u32::try_from(service).ok()? })
    }

    fn through<'a>(&self, routes: &Routes, app: &App, c: &'a Connection, more: &'a More) -> Option<(Admission, Connection<'a>)> {
        let admission = self.admission(routes, app, c, more, true)?;
        Some((admission, Self::by_tunnel(&admission, c, more)?))
    }

    fn by_tunnel<'a>(admission: &Admission, c: &'a Connection, more: &'a More) -> Option<Connection<'a>> {
        let service = more.vpn.as_ref()?.services.get(admission.service as usize)?;
        Some(c.leaving(service.interface.as_deref()?, VPN, service.exit.as_deref()))
    }

    fn judged(&self, app: &App, c: &Connection) -> (Action, u8) {
        let decision = self.decide_about(app, c);
        let action = Action::from_code(decision.action).filter(|_| decision.outcome == Outcome::AsDecided as u8);
        (action.unwrap_or(Action::Allow), decision.cause)
    }

    fn strictness(&self, decision: &crate::rules::Decision) -> u8 {
        let is_enforced = decision.outcome == Outcome::AsDecided as u8;
        let action = Action::from_code(decision.action).filter(|_| is_enforced).unwrap_or(Action::Allow);
        self.holding(action, decision.cause == Cause::Rule as u8, decision.place)
    }

    fn is_left_to_the_mode(&self, cause: u8, app: &App, c: &Connection) -> bool {
        cause == Cause::ModeDefault as u8 && self.failed(&self.all_applicable(c, app).collect::<Vec<_>>(), c).is_empty()
    }

    fn route<'r>(&'r self, routes: &'r Routes, app: &App, c: &Connection, more: &More) -> Option<Found<'r>> {
        if !routes.is_on || !self.settings.switches.filters || c.is_incoming || c.is_loopback() {
            return None;
        }
        let through = self.through(routes, app, c, more);
        let (admission, c) = through.as_ref().map_or((None, c), |(admission, through)| (Some(admission), through));
        let (action, cause) = self.judged(app, c);
        if !matches!(action, Action::Allow | Action::Ask) || [Cause::Paused, Cause::FilterOff, Cause::SystemEssential].iter().any(|one| *one as u8 == cause) {
            return None;
        }
        let allowing = self.allowing(app, c);
        let ways = if admission.is_none() { self.routing_rules(routes, &allowing, app, c, more) } else { Vec::new() };
        let place = admission.map(|admission| admission.rule).or(ways.first().map(|(rule, _)| rule.index));
        let is_refused = allowing.iter().any(|a| a.is_late) && self.can_be_admitted(routes, c, more, true)
            && ways.iter().filter_map(|way| Self::by_tunnel(&Self::admission_by(way, more)?, c, more)).any(|c| self.judged(app, &c).0 == Action::Deny);
        let route = place.and_then(|place| Some((place, self.rules.get(place as usize)?, self.asks_at(routes, place)?)));
        let class_of = |a: &Applicable| self.asks(routes, a).map_or(0, |asks| asks.class);
        let class = self.strongest(routes, allowing.iter().copied().filter(|a| !a.only_binds && class_of(a) != 0), c);
        let limit = self.limit_for(app, c);
        if route.is_none() && class.is_none() && limit.is_none() {
            return None;
        }
        let target = match route {
            None => Named::Nothing,
            Some(_) if is_refused => Named::Unusable,
            Some((_, _, Asks { route: Some(Target::Vpn(_)), .. })) if !self.settings.routes_through_vpn => Named::Unusable,
            Some((_, _, Asks { fallback: Some(_), .. })) => Named::Fallback,
            Some(_) => Named::Route,
        };
        Some(Found {
            routed: Routed {
                route: route.map_or(NONE, |(place, ..)| place), class: class.as_ref().map_or(NONE, |a| a.index), limit: limit.unwrap_or(NONE),
                target: target as u8, is_other: false,
            },
            asks: route.map(|(_, rule, asks)| (rule, asks)),
            class: class.as_ref().map_or(0, class_of),
            rates: limit.and_then(|place| routes.rates.get(place as usize)).copied(),
        })
    }

    fn route_by_name<'r>(&'r self, routes: &'r Routes, seen: &Seen) -> (bool, Option<Found<'r>>) {
        let route = |c| self.route(routes, &seen.app, c, &seen.more);
        let Some(other) = &seen.other else { return (false, route(&seen.named)) };
        let held = |c| self.strictness(&self.decide_about(&seen.app, c));
        let is_other = held(other) > held(&seen.named);
        let (chosen, rest) = if is_other { (other, &seen.named) } else { (&seen.named, other) };
        let found = route(chosen);
        if !found.as_ref().is_some_and(Found::is_kill_switch) {
            if let Some(guarded) = route(rest).filter(Found::is_kill_switch) {
                return (!is_other, Some(guarded));
            }
        }
        (is_other, found)
    }

    pub fn find_route(&self, asked: &Asked) -> Option<(bool, Option<Routed>)> {
        let seen = self.see(asked)?;
        let (is_other, found) = self.route_by_name(self.routes.as_ref()?, &seen);
        Some((is_other, found.map(|found| Routed { is_other, ..found.routed })))
    }

    #[cfg(test)]
    fn unguarded_kill_switch(&self, asked: &Asked) -> Option<Option<Routed>> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        if !seen.more.reaches_proxy(&seen.named) {
            return Some(None);
        }
        Some(self.route(routes, &seen.app, &seen.named, &seen.more).filter(Found::is_kill_switch).map(|found| found.routed))
    }

    #[cfg(test)]
    fn through_vpn(&self, asked: &Asked) -> Option<Admission> {
        let seen = self.see(asked)?;
        self.admission(self.routes.as_ref()?, &seen.app, &seen.named, &seen.more, seen.more.is_proxy_active)
    }

    pub fn should_end(&self, asked: &Asked, old: &Decision, wanted: Option<&HashSet<Text>>) -> Option<bool> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        let Some(now) = self.route(routes, &seen.app, &seen.named, &seen.more) else { return Some(true) };
        let has_other_networks = match (&old.primary, wanted) {
            (Some(Target::KnownNetwork(id)), Some(wanted)) => routes.networks.get(id) != Some(wanted),
            _ => false,
        };
        Some(has_other_networks || !old.stays_with(&now.decision()))
    }

    pub fn denies_datagram(&self, asked: &Asked) -> Option<bool> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        let is_denied = seen.names().any(|c| {
            let through = self.through(routes, &seen.app, c, &seen.more);
            self.judged(&seen.app, through.as_ref().map_or(c, |(_, through)| through)).0 == Action::Deny
        });
        Some(is_denied)
    }

    pub fn admits_rewrite(&self, asked: &Asked, target: &Target) -> Option<bool> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        if !matches!(target, Target::Server { .. }) || target.problem() != Problem::None || seen.named.port == DNS_PORT {
            return Some(false);
        }
        let is_admitted = seen.names().all(|c| {
            let (action, cause) = self.judged(&seen.app, c);
            let is_open = action == Action::Allow || self.is_left_to_the_mode(cause, &seen.app, c);
            let decision = || self.route(routes, &seen.app, c, &seen.more).map(|found| found.decision());
            is_open && allows_datagram(decision().as_ref(), Some(target), None)
        });
        Some(is_admitted)
    }

    pub fn kill_switch_of_unknown_program(&self, asked: &Asked) -> Option<Option<u32>> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        if !routes.is_on || !self.settings.switches.filters || seen.named.is_incoming || seen.named.is_loopback() {
            return Some(None);
        }
        let mut first = None;
        for question in [Some(&asked.named), asked.other.as_ref()].into_iter().flatten() {
            first = first.into_iter().chain(self.kill_switch_of_any_program(question)?.iter().map(|found| found.place)).min();
        }
        Some(first)
    }

    pub(super) fn routes_anything(&self) -> bool {
        self.routes.as_ref().is_some_and(|routes| routes.is_on) && self.asks_for_relays()
    }
}

mod exits;
mod judgement;
pub use exits::Exit;
pub use judgement::Judgement;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_judgement;
#[cfg(test)]
mod tests_late;
