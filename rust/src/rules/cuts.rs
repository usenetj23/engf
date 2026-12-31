
use super::condition::{Rule, Who};
use super::connection::Connection;
use super::{Cause, Decided, Outcome, Question, Rules, ALWAYS};
use crate::programs::{Action, App, Reference};
use crate::schedule::Clock;

#[derive(Clone, Copy)]
#[repr(u8)]
enum Moved {
    Schedules,
    TimedRule,
    Pause,
    Route,
}

impl Rules {
    pub fn moved(&self, since: (f64, Option<Clock>), now: (f64, Option<Clock>)) -> u32 {
        let is_open = |clock: Option<Clock>| self.schedules.iter().map(move |schedule| clock.is_some_and(|clock| schedule.is_open(clock)));
        let has_ended = self.rules.iter().any(|rule| rule.is_enabled && rule.expires.is_some_and(|end| end > since.0 && end <= now.0));
        let found = [
            (Moved::Schedules, !is_open(since.1).eq(is_open(now.1))),
            (Moved::TimedRule, has_ended),
            (Moved::Pause, self.settings.switches.pause_ended(since.0, now.0)),
            (Moved::Route, has_ended && self.routes_anything()),
        ];
        found.iter().filter(|(_, is_set)| *is_set).fold(0, |bits, (one, _)| bits | 1u32.checked_shl(*one as u32).unwrap_or(0))
    }

    pub fn last_moment(&self, now: f64) -> f64 {
        let end = self.settings.switches.pause.flatten().unwrap_or(now);
        if end > now { now } else { end - 1.0 }
    }

    pub fn cuts(&self, now: &Question, old: &Self, before: &Question) -> Option<bool> {
        let (app, c) = now.read(self)?;
        let (decided, outcome) = self.concluded(&app, &c);
        if !is_denied(&decided, outcome) {
            return Some(false);
        }
        if self.settings.is_strict {
            return Some(true);
        }
        let (app, c) = before.read(old)?;
        let (was, outcome) = old.concluded(&app, &c);
        if was.cause == Cause::Paused && self.is_timed(&decided, &app, &c) {
            return Some(true);
        }
        let Some(rule) = self.rules.get(decided.place as usize).filter(|_| decided.cause.names_rule()) else { return Some(false) };
        if rule.limits_model {
            return Some(!is_denied(&was, outcome) || !old.all_applicable(&c, &app).any(|a| !a.only_binds && a.rule.id == rule.id));
        }
        let was_there = || old.rules.iter().any(|old| old.id == rule.id && old.is_enabled && old.action == Action::Deny);
        Some((rule.is_temporary || rule.schedule != ALWAYS) && !was_there())
    }

    pub fn schedule_cuts(&self, now: &Question, since: &Question) -> Option<bool> {
        let decide = |question: &Question| question.read(self).map(|(app, c)| self.concluded(&app, &c));
        let ((after, outcome), (before, earlier)) = (decide(now)?, decide(since)?);
        Some(is_denied(&after, outcome) && (before.action == Action::Allow || earlier != Outcome::AsDecided))
    }

    fn is_timed(&self, decided: &Decided, app: &App, c: &Connection) -> bool {
        if let Some(hit) = &decided.hit {
            return self.lists.is_scheduled(hit);
        }
        self.rules.get(decided.place as usize).filter(|_| decided.cause.names_rule())
            .is_some_and(|rule| rule.is_temporary || rule.schedule != ALWAYS || rule.section_schedule != ALWAYS || self.is_scheduled_by_group(rule, app, c))
    }

    fn is_scheduled_by_group(&self, rule: &Rule, app: &App, c: &Connection) -> bool {
        let group = |place: &u32| self.app_groups.get(*place as usize);
        match &rule.condition.who {
            Who::Group(place) => group(place).is_some_and(|group| group.schedule != ALWAYS),
            Who::Tagged(places) => {
                let only_scheduled = |is_covered: &dyn Fn(&Reference) -> bool| {
                    let mut with_app = places.iter().filter_map(group).filter(|group| group.members.iter().any(is_covered)).peekable();
                    with_app.peek().is_some() && with_app.all(|group| group.schedule != ALWAYS)
                };
                let Some(action) = self.in_force(rule, c) else { return false };
                let (claimed, helpers) = (app.believing_claims(), self.helpers(rule));
                only_scheduled(&|member| member.matches(&app.program)) || only_scheduled(&|member| member.covers(&claimed, action, helpers))
            }
            _ => false,
        }
    }
}

fn is_denied(decided: &Decided, outcome: Outcome) -> bool {
    outcome == Outcome::AsDecided && decided.action == Action::Deny
}

#[cfg(test)]
mod tests;
