
use super::condition::{Matcher, Rule};
use super::connection::Connection;
use super::matching::Check;
use super::{Question, Rules};
use crate::programs::{Action, App};
use std::cmp::Reverse;
use std::collections::hash_map::{Entry, HashMap};

const MOST_MISSES: u32 = 2;

const CHECKS: [Check; 18] = [
    Check::NotExpired, Check::Schedule, Check::SectionSchedule, Check::AppGroupSchedule, Check::Application,
    Check::VerifiedDeveloper, Check::Owner, Check::Script, Check::StartedBy, Check::WhileInterface, Check::Server,
    Check::Country, Check::Port, Check::Transport, Check::Direction, Check::Interface, Check::Vpn, Check::ExitCountry,
];

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Explained {
    pub index: u32,
    pub asked: u32,
    pub met: u32,
    pub action: u8,
    pub is_decider: bool,
    pub gives_way: bool,
}

impl Explained {
    fn misses(&self) -> u32 {
        (self.asked & !self.met).count_ones()
    }

    fn names_program(&self) -> bool {
        self.asked & bit(Check::Application) != 0
    }

    fn is_about_program(&self) -> bool {
        !self.names_program() || self.met & bit(Check::Application) != 0
    }

    fn is_relevant(&self) -> bool {
        self.is_decider || self.gives_way
            || (self.is_about_program() && self.misses() <= MOST_MISSES && (self.names_program() || self.met & bit(Check::Server) != 0))
    }
}

fn bit(check: Check) -> u32 {
    1u32.checked_shl(check as u32).unwrap_or(0)
}

impl Rules {
    pub fn explain(&self, question: &Question, decider: Option<[u8; 16]>) -> Option<Vec<Explained>> {
        let (app, c) = question.read(self)?;
        let (plain, believed) = (app.without_claims(), app.believing_claims());
        let mut closest: HashMap<[u8; 16], (Explained, &Rule)> = HashMap::new();
        for (index, rule) in (0..).zip(&self.rules) {
            let is_decider = decider == Some(rule.id);
            let Some(found) = self.checked(index, rule, is_decider, &c, &app) else { continue };
            let demands = |found: &Explained| found.asked & !found.met & (bit(Check::Vpn) | bit(Check::ExitCountry)) != 0;
            let demanded = || self.checked(index, rule, true, &c, &believed).filter(demands);
            let found = if is_decider && found.action != Action::Deny as u8 && found.action != Action::Ask as u8 { demanded().unwrap_or(found) } else { found };
            let is_by_claim = || self.checked(index, rule, is_decider, &c, &plain).is_some_and(|plain| plain.misses() > 0);
            let gives_way = !is_decider && found.action == Action::Ask as u8 && found.misses() == 0 && is_by_claim();
            let found = Explained { gives_way, ..found };
            match closest.entry(rule.id) {
                Entry::Vacant(place) => {
                    place.insert((found, rule));
                }
                Entry::Occupied(mut place) if found.misses() < place.get().0.misses() => {
                    place.insert((found, rule));
                }
                Entry::Occupied(_) => {}
            }
        }
        let mut relevant: Vec<_> = closest.into_values().filter(|(found, _)| found.is_relevant()).collect();
        relevant.sort_unstable_by(|(a, ours), (b, theirs)| {
            let key = |found: &Explained| (Reverse(found.is_decider), found.misses());
            key(a).cmp(&key(b)).then_with(|| theirs.created.total_cmp(&ours.created)).then_with(|| theirs.id.cmp(&ours.id))
        });
        Some(relevant.into_iter().map(|(found, _)| found).collect())
    }

    fn checked(&self, index: u32, rule: &Rule, is_decider: bool, c: &Connection, app: &App) -> Option<Explained> {
        let action = rule.action_now(c);
        if action == Action::Pass && !is_decider {
            return None;
        }
        let start = Explained { index, asked: u32::from(rule.held_off), met: 0, action: action as u8, is_decider, gives_way: false };
        let with = |found: Explained, check: Check, is_met: Option<bool>| match is_met {
            None => found,
            Some(is_met) => Explained {
                asked: found.asked | bit(check),
                met: if is_met { found.met | bit(check) } else { found.met },
                ..found
            },
        };
        let is_late = matches!(rule.condition.matcher, Matcher::Regex(_));
        let found = CHECKS.iter().filter(|check| !(is_late && **check == Check::Server))
            .fold(start, |found, check| with(found, *check, self.meets(*check, rule, c, app, action)));
        if !is_late {
            return Some(found);
        }
        let matters = found.is_about_program() && found.misses() <= MOST_MISSES;
        Some(with(found, Check::Server, Some(matters && self.meets(Check::Server, rule, c, app, action) == Some(true))))
    }
}
