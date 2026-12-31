
use super::condition::{Condition, Id, Matcher, Rule, Standing, VpnPolicy, Who};
use super::connection::{Ask, Connection};
use super::matching::{Check, Reach, CONDITIONS};
use super::{Applicable, Cause, Rules, View};
use crate::programs::{Action, App};
use crate::wire::Reader;
use std::cmp::Ordering;

pub struct Question<'a> {
    pub app: &'a [u8],
    pub connection: &'a [u8],
    pub ask: &'a dyn Ask,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Found {
    pub place: u32,
    pub position: u32,
    pub server_detail: u32,
    pub server_rank: u8,
    pub port_rank: u8,
    pub app_rank: u8,
    pub extras: u8,
    pub action: u8,
    pub only_binds: bool,
    pub is_late: bool,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Trait {
    Relays,
    KillSwitchRoutes,
    VpnRoutes,
    AsksStarter,
    AsksAncestors,
}

impl<'a> Question<'a> {
    pub(super) fn read(&self, rules: &Rules) -> Option<(App<'a>, Connection<'a>)> {
        Some((App::read(self.app)?, Connection::read(self.connection, &rules.schedules, rules.expressions, self.ask)?))
    }
}

impl Found {
    fn at(place: u32) -> Self {
        Self { place, ..Self::default() }
    }
}

impl Rules {
    fn found(&self, a: &Applicable, c: &Connection) -> Found {
        let (server, narrow) = (self.server(a.rule, c), a.rule.narrow);
        Found {
            place: a.index,
            position: a.rule.position,
            server_detail: server.detail,
            server_rank: server.rank,
            port_rank: narrow.port,
            app_rank: narrow.app,
            extras: narrow.extras,
            action: a.action as u8,
            only_binds: a.only_binds,
            is_late: a.is_late,
        }
    }

    pub fn applying(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        Some(self.all_applicable(&c, &app).map(|a| self.found(&a, &c)).collect())
    }

    pub fn with_extras(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        let decided = self.decision(View::InForce, &c, &app);
        if matches!(decided.cause, Cause::FilterOff | Cause::Paused | Cause::SystemEssential) {
            return Some(Vec::new());
        }
        let decider = self.rules.get(decided.place as usize).filter(|_| decided.cause.names_rule());
        let limit = decider.map(|rule| rule.position).or(decided.hit.map(|hit| hit.position)).unwrap_or(u32::MAX);
        let is_set_off = |a: &Applicable| {
            a.rule.has_extras && !a.only_binds
                && (decider.is_some_and(|rule| rule.id == a.rule.id) || (a.action == Action::Pass && (!self.settings.is_ordered || a.rule.position < limit)))
        };
        Some(self.all_applicable(&c, &app).filter(is_set_off).map(|a| self.found(&a, &c)).collect())
    }

    pub fn patterns(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        let mut found: Vec<Found> = Vec::new();
        for rule in self.rules.iter().filter(|rule| rule.takes_part()) {
            let Matcher::Group(group) = rule.condition.matcher else { continue };
            let is_new = self.host_groups.get(group as usize).is_some_and(|g| g.has_patterns) && !found.contains(&Found::at(group));
            if is_new && self.in_force(rule, &c) == Some(Action::Deny) && self.applies_but_for(&[Check::Server], rule, &c, &app, Action::Deny) {
                found.push(Found::at(group));
            }
        }
        Some(found)
    }

    fn applies_but_for(&self, left_out: &[Check], rule: &Rule, c: &Connection, app: &App, action: Action) -> bool {
        self.is_about(&rule.condition.who, app, action, self.helpers(rule), Some(c)) && self.meets_but_for(left_out, rule, c, app, action)
    }

    fn meets_but_for(&self, left_out: &[Check], rule: &Rule, c: &Connection, app: &App, action: Action) -> bool {
        CONDITIONS.iter().filter(|check| !left_out.contains(check)).all(|check| self.meets(*check, rule, c, app, action) != Some(false))
    }

    pub fn speed_limit(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        Some(self.limit_for(&app, &c).map(Found::at).into_iter().collect())
    }

    pub(super) fn limit_for(&self, app: &App, c: &Connection) -> Option<u32> {
        let holds = |limit: &super::SpeedLimit| {
            limit.is_active && !c.is_incoming && c.can_be_paced(limit.includes_other_udp) && limit.app.covers(app, Action::Deny, None)
        };
        (0..).zip(&self.speed_limits).find(|(_, limit)| holds(limit)).map(|(place, _)| place)
    }

    pub fn kill_switch_of_any_program(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        let could_match = |rule: &Rule| {
            let mut left_out = vec![Check::VerifiedDeveloper, Check::Owner, Check::Script, Check::StartedBy];
            if c.host.is_none() && self.could_be_a_name(&rule.condition.matcher) {
                left_out.push(Check::Server);
            }
            if c.has_unknown_interface() {
                left_out.push(Check::Interface);
            }
            if rule.condition.geo.is_some() && c.country().is_none() {
                left_out.push(Check::Country);
            }
            if self.reach(&rule.condition.matcher, &c) == Reach::Late {
                left_out.push(Check::Server);
            }
            self.meets_but_for(&left_out, rule, &c, &app, Action::Allow)
        };
        let is_kill_switch = |rule: &Rule| rule.takes_part() && rule.relay.asks() && rule.relay.is_kill_switch();
        let first = (0..).zip(&self.rules).find(|(_, rule)| is_kill_switch(rule) && could_match(rule));
        Some(first.map(|(place, _)| Found::at(place)).into_iter().collect())
    }

    fn could_be_a_name(&self, matcher: &Matcher) -> bool {
        match matcher {
            Matcher::Group(group) => self.host_groups.get(*group as usize).is_some_and(|g| g.entries.iter().any(Matcher::is_name)),
            matcher => matcher.is_name(),
        }
    }

    pub fn naming_a_server(&self, question: &Question) -> Option<Vec<Found>> {
        let (app, c) = question.read(self)?;
        let is_named = |matcher: &Matcher| match matcher {
            Matcher::Group(group) => self.host_groups.get(*group as usize).is_some_and(super::HostGroup::has_names),
            matcher => matcher.is_name(),
        };
        let first = (0..).zip(&self.rules).find(|(_, rule)| {
            let who = &rule.condition.who;
            rule.takes_part() && is_named(&rule.condition.matcher) && !matches!(who, Who::Any) && self.in_force(rule, &c).is_some()
                && self.is_about(who, &app, Action::Allow, None, None)
        });
        Some(first.map(|(place, _)| Found::at(place)).into_iter().collect())
    }

    pub fn denying_all(&self, question: &Question) -> Option<Vec<Found>> {
        let (_, c) = question.read(self)?;
        let covers_all = |(place, rule): (u32, &Rule)| {
            let action = self.in_force(rule, &c).filter(|action| matches!(action, Action::Deny | Action::Ask))?;
            let is_plain = rule.takes_part() && rule.vpn == VpnPolicy::None && rule.exit.is_none() && !rule.is_exception;
            (is_plain && rule.condition.covers_all_outgoing()).then_some(Found { action: action as u8, position: rule.position, extras: rule.narrow.extras, ..Found::at(place) })
        };
        let standing = |found: &Found| self.rules.get(found.place as usize).map_or(Standing::Ordinary, |rule| rule.standing);
        let is_managed = |found: &Found| standing(found) == Standing::Managed;
        let first = (0..).zip(&self.rules).filter_map(covers_all).reduce(|best, next| {
            let order = if self.settings.is_ordered { best.position.cmp(&next.position) } else { Ordering::Equal };
            let is_deny = |found: &Found| found.action == Action::Deny as u8;
            let wins = is_managed(&next).cmp(&is_managed(&best)).then(order).then(standing(&next).cmp(&standing(&best))).then(next.extras.cmp(&best.extras)).then(is_deny(&next).cmp(&is_deny(&best)));
            if wins == Ordering::Greater { next } else { best }
        });
        Some(first.filter(|found| found.action == Action::Deny as u8).into_iter().collect())
    }

    pub fn needs_allow(&self, id: &Id) -> bool {
        self.rules.iter().any(|rule| rule.id == *id && rule.needs_allow)
    }

    pub fn names_program(&self, condition: &[u8], action: u8, app: &[u8]) -> Option<bool> {
        let mut r = Reader::new(condition);
        let condition = Condition::read(&mut r).filter(|_| r.is_empty())?;
        Some(self.is_about(&condition.who, &App::read(app)?, Action::from_code(action)?, None, None))
    }

    pub(super) fn asks_for_relays(&self) -> bool {
        self.rules.iter().any(|rule| rule.takes_part() && rule.relay.asks()) || self.speed_limits.iter().any(|limit| limit.is_active)
    }

    pub fn traits(&self) -> u32 {
        let any = |test: &dyn Fn(&Rule) -> bool| self.rules.iter().any(test);
        let found = [
            (Trait::Relays, self.asks_for_relays()),
            (Trait::KillSwitchRoutes, any(&|rule| rule.takes_part() && rule.relay.asks() && rule.relay.is_kill_switch())),
            (Trait::VpnRoutes, self.settings.routes_through_vpn && any(&|rule| rule.takes_part() && rule.relay.is_through_vpn() && [Some(rule.action), rule.scheduled].contains(&Some(Action::Allow)))),
            (Trait::AsksStarter, any(&|rule| rule.is_enabled && (rule.condition.via.is_some() || rule.covers_helpers))),
            (Trait::AsksAncestors, any(&|rule| rule.is_enabled && rule.condition.via.is_some() && rule.condition.via_any_depth)),
        ];
        found.iter().filter(|(_, is_set)| *is_set).fold(0, |bits, (one, _)| bits | 1u32.checked_shl(*one as u32).unwrap_or(0))
    }
}
