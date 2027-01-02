
use super::condition::{Interface, Matcher, Rule, Server, VpnPolicy, Who};
use super::connection::Connection;
use super::{Applicable, HostGroup, Rules, ALWAYS};
use crate::blocked::Address;
use crate::programs::{Action, App, Helpers};

const FIRST_PERSON: u32 = 500;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Check {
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

pub const CONDITIONS: [Check; 11] = [
    Check::Port, Check::Transport, Check::Direction, Check::Interface, Check::VerifiedDeveloper, Check::Owner,
    Check::WhileInterface, Check::Script, Check::StartedBy, Check::Server, Check::Country,
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    No,
    Late,
    Yes,
}

impl From<bool> for Reach {
    fn from(is_met: bool) -> Self {
        if is_met { Self::Yes } else { Self::No }
    }
}

fn bit(kind: u8) -> u8 {
    1u8.checked_shl(u32::from(kind)).unwrap_or(0)
}

fn is_in(name: &[u8], domain: &[u8]) -> bool {
    !domain.is_empty() && name.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with(b"."))
}

impl Rules {
    pub(super) fn applicable(&self, index: u32, c: &Connection, app: &App) -> Option<Applicable<'_>> {
        let rule = self.rules.get(index as usize)?;
        let action = self.in_force(rule, c)?;
        if !self.matches(rule, c, app, action) {
            return None;
        }
        let who = &rule.condition.who;
        let is_about = self.is_about(who, app, action, self.helpers(rule), Some(c));
        let is_of_container = !is_about && action == Action::Allow && self.names_container(who, app, c);
        let is_late = self.reach(&rule.condition.matcher, c) == Reach::Late;
        let only_binds = is_of_container || (is_late && action == Action::Allow);
        (is_about || is_of_container).then_some(Applicable { index, rule, action, only_binds, is_late, is_own: is_about })
    }

    pub(super) fn demanding(&self, index: u32, c: &Connection, believed: &App) -> Option<Applicable<'_>> {
        let found = self.applicable(index, c, believed).filter(|a| !a.action.holds_back())?;
        Some(Applicable { only_binds: true, is_late: true, ..found })
    }

    pub(super) fn helpers(&self, rule: &Rule) -> Option<Helpers> {
        rule.covers_helpers.then_some(self.settings.helpers)
    }

    pub(super) fn in_force(&self, rule: &Rule, c: &Connection) -> Option<Action> {
        let group = if let Who::Group(group) = rule.condition.who { self.app_groups.get(group as usize).map_or(ALWAYS, |g| g.schedule) } else { ALWAYS };
        let action = rule.action_now(c);
        let is_open = |schedule| c.is_in_schedule(schedule, action);
        if rule.expires.is_some_and(|end| end <= c.now) || (rule.scheduled.is_none() && !is_open(rule.schedule)) || !is_open(rule.section_schedule) || !is_open(group) {
            return None;
        }
        Some(action)
    }

    fn names_container(&self, who: &Who, app: &App, c: &Connection) -> bool {
        let named = |group: u32| self.app_groups.get(group as usize).filter(|g| g.members.iter().any(|member| member.contains(&app.program)));
        match who {
            Who::Program(reference) => reference.contains(&app.program),
            Who::Group(group) => named(*group).is_some(),
            Who::Tagged(groups) => groups.iter().any(|group| named(*group).is_some_and(|g| c.is_schedule_open(g.schedule))),
            Who::Any | Who::AppleServices | Who::Developer(_) => false,
        }
    }

    pub(super) fn is_about(&self, who: &Who, app: &App, action: Action, helpers: Option<Helpers>, at: Option<&Connection>) -> bool {
        let covers = |group: u32, at: Option<&Connection>| {
            self.app_groups.get(group as usize)
                .is_some_and(|g| at.is_none_or(|c| c.is_in_schedule(g.schedule, action)) && g.members.iter().any(|member| member.covers(app, action, helpers)))
        };
        match who {
            Who::Any => true,
            Who::Program(reference) => reference.covers(app, action, helpers),
            Who::Group(group) => covers(*group, None),
            Who::Tagged(groups) => groups.iter().any(|group| covers(*group, at)),
            Who::AppleServices => app.is_apple_service,
            Who::Developer(team) => app.program.is_held_by(team, action),
        }
    }

    pub(super) fn is_inherited(&self, a: &Applicable, app: &App) -> bool {
        a.rule.covers_helpers && !self.is_about(&a.rule.condition.who, app, a.action, None, None) && (a.action == Action::Allow || !app.is_shared_helper)
    }

    pub(super) fn matches(&self, rule: &Rule, c: &Connection, app: &App, action: Action) -> bool {
        CONDITIONS.iter().all(|check| match check {
            Check::Server => self.reach(&rule.condition.matcher, c) != Reach::No,
            check => self.meets(*check, rule, c, app, action) != Some(false),
        })
    }

    pub(super) fn meets(&self, check: Check, rule: &Rule, c: &Connection, app: &App, action: Action) -> Option<bool> {
        let asked = &rule.condition;
        match check {
            Check::NotExpired => rule.expires.filter(|end| *end <= c.now).map(|_| false),
            Check::Schedule => (rule.schedule != ALWAYS && rule.scheduled.is_none()).then(|| c.is_in_schedule(rule.schedule, action)),
            Check::SectionSchedule => (rule.section_schedule != ALWAYS).then(|| c.is_in_schedule(rule.section_schedule, action)),
            Check::AppGroupSchedule => {
                let Who::Group(group) = asked.who else { return None };
                self.app_groups.get(group as usize).filter(|g| g.schedule != ALWAYS).map(|g| c.is_in_schedule(g.schedule, action))
            }
            Check::Application => (!matches!(asked.who, Who::Any)).then(|| self.is_about(&asked.who, app, action, self.helpers(rule), Some(c))),
            Check::VerifiedDeveloper => asked.verified_only.then(|| app.program.has_verified_developer()),
            Check::Owner => asked.owner.map(|owner| app.user.is_some_and(|user| owner.map_or(user < FIRST_PERSON, |id| id == user))),
            Check::Script => asked.script.as_ref().map(|script| script.matches(app.script.as_ref(), action)),
            Check::StartedBy => asked.via.as_ref().map(|via| {
                let is_starter = |program| via.reaches(program, action);
                app.starter.as_ref().is_some_and(is_starter) || (asked.via_any_depth && app.ancestors.iter().any(is_starter))
            }),
            Check::WhileInterface => asked.while_interface.map(|(wanted, kind)| {
                self.settings.active_interfaces.is_some_and(|active| (active & bit(kind) != 0) == wanted)
            }),
            Check::Server => (!matches!(asked.matcher, Matcher::Any)).then(|| match self.reach(&asked.matcher, c) {
                Reach::Yes => true,
                Reach::Late => action != Action::Allow,
                Reach::No => false,
            }),
            Check::Country => asked.geo.as_ref().map(|geo| match c.country() {
                None => geo.names_exceptions() && action != Action::Allow && self.is_abroad_unless_known(c),
                country => geo.matches(country),
            }),
            Check::Port => asked.ports.include(c.service_port),
            Check::Transport => (asked.transport != 0).then_some(asked.transport == c.transport),
            Check::Direction => Some(asked.direction == 2 || (asked.direction == 1) == c.is_incoming),
            Check::Interface => match &asked.interface {
                Interface::Any => None,
                Interface::Kind(kind) => Some(*kind == c.interface_kind),
                Interface::Named(name) => Some(**name == *c.interface),
            },
            Check::Vpn => (rule.vpn == VpnPolicy::Required).then(|| !c.leaves_outside_vpn()),
            Check::ExitCountry => rule.exit.as_ref().map(|exit| !c.asks_exit_country() || exit.permits(c.exit)),
        }
    }

    pub(super) fn reach(&self, matcher: &Matcher, c: &Connection) -> Reach {
        let is_met = match matcher {
            Matcher::Any => true,
            Matcher::Host(host) => c.host.is_some() && *c.name == **host,
            Matcher::Domain(domain) => c.host.is_some() && is_in(c.name, domain),
            Matcher::Range { network, prefix, .. } => c.has_address(|a| a.and_behind_nat64().any(|a| a.masked(*prefix) == Some(*network))),
            Matcher::LocalNetwork => c.has_address(|a| a.is_local_network() || self.is_in_local_range(a)),
            Matcher::Multicast => c.has_address(Address::is_multicast),
            Matcher::Broadcast => c.on_subnet_broadcast || c.has_address(Address::is_broadcast),
            Matcher::Bonjour => c.has_address(Address::is_bonjour),
            Matcher::OnLink => c.is_on_link(),
            Matcher::Regex(expression) => match c.answer(*expression) {
                2 => return Reach::Late,
                answer => answer == 1,
            },
            Matcher::Group(group) => return self.host_groups.get(*group as usize).map_or(Reach::No, |g| g.reach(self, c)),
            Matcher::Unsupported => false,
        };
        is_met.into()
    }

    fn is_abroad_unless_known(&self, c: &Connection) -> bool {
        self.settings.counts_unknown_countries && c.has_address(|a| a.is_public() && !self.is_in_local_range(a)) && !c.is_on_link()
    }

    pub(super) fn is_in_local_range(&self, address: &Address) -> bool {
        self.settings.local_ranges.iter().any(|(network, prefix)| address.masked(*prefix) == Some(*network))
    }

    pub(super) fn server(&self, rule: &Rule, c: &Connection) -> Server {
        let own = Server { rank: rule.narrow.server, detail: rule.narrow.detail };
        let Matcher::Group(group) = rule.condition.matcher else { return own };
        self.host_groups.get(group as usize)
            .and_then(|g| g.entries.iter().filter(|entry| self.reach(entry, c) != Reach::No).map(Matcher::server).max())
            .unwrap_or(own)
    }

    pub(super) fn has_changed_program(&self, c: &Connection, app: &App) -> bool {
        self.lookup.pinned(app.program.path()).iter().filter_map(|index| self.rules.get(*index as usize)).any(|rule| {
            let Who::Program(reference) = &rule.condition.who else { return false };
            reference.is_changed(&app.program)
                && self.in_force(rule, c).is_some_and(|action| self.matches(rule, c, app, action) && reference.unpinned().covers(app, action, None))
        })
    }
}

impl HostGroup {
    fn reach(&self, rules: &Rules, c: &Connection) -> Reach {
        let fits = |(low, high, transport): &(u16, u16, u8)| *low <= c.service_port && c.service_port <= *high && (*transport == 0 || *transport == c.transport);
        if !self.ports.as_ref().is_none_or(|ports| ports.iter().any(fits)) {
            return Reach::No;
        }
        let mut found = Reach::No;
        for entry in self.entries.iter().filter(|entry| !matches!(entry, Matcher::Group(_))) {
            match rules.reach(entry, c) {
                Reach::Yes => return Reach::Yes,
                Reach::Late => found = Reach::Late,
                Reach::No => {}
            }
        }
        found
    }

    pub(super) fn has_names(&self) -> bool {
        self.entries.iter().any(|entry| !matches!(entry, Matcher::Range { .. }))
    }
}
