
use super::{Action, App, Check, Connection, Matcher, Rule, Rules};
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
}

impl Explained {
    fn misses(&self, left_out: u32) -> u32 {
        (self.asked & !self.met & !left_out).count_ones()
    }

    fn names_program(&self) -> bool {
        self.asked & bit(Check::Application) != 0
    }

    fn is_about_program(&self) -> bool {
        !self.names_program() || self.met & bit(Check::Application) != 0
    }

    fn is_relevant(&self) -> bool {
        self.is_decider
            || (self.is_about_program() && self.misses(0) <= MOST_MISSES && (self.names_program() || self.met & bit(Check::Server) != 0))
    }
}

fn bit(check: Check) -> u32 {
    1u32.checked_shl(check as u32).unwrap_or(0)
}

impl Rules {
    pub fn explain(&self, app: &[u8], connection: &[u8], decider: Option<[u8; 16]>) -> Option<Vec<Explained>> {
        let (app, c) = (App::read(app)?, Connection::read(connection)?);
        let mut closest: HashMap<[u8; 16], (Explained, &Rule)> = HashMap::new();
        for (index, rule) in (0..).zip(&self.rules) {
            let Some(found) = self.checked(index, rule, &c, &app) else { continue };
            let found = Explained { is_decider: decider == Some(rule.id), ..found };
            match closest.entry(rule.id) {
                Entry::Vacant(place) => {
                    place.insert((found, rule));
                }
                Entry::Occupied(mut place) if found.misses(0) < place.get().0.misses(0) => {
                    place.insert((found, rule));
                }
                Entry::Occupied(_) => {}
            }
        }
        let mut relevant: Vec<_> = closest.into_values().filter(|(found, _)| found.is_relevant()).collect();
        relevant.sort_unstable_by(|(a, ours), (b, theirs)| {
            let key = |found: &Explained| (Reverse(found.is_decider), found.misses(0));
            key(a).cmp(&key(b)).then_with(|| theirs.created.total_cmp(&ours.created)).then_with(|| theirs.id.cmp(&ours.id))
        });
        Some(relevant.into_iter().map(|(found, _)| found).collect())
    }

    pub fn needed_expressions(&self, app: &[u8], connection: &[u8], out: &mut [u8]) -> Option<()> {
        let (app, c) = (App::read(app)?, Connection::read(connection)?);
        for (index, rule) in (0..).zip(&self.rules) {
            let Matcher::Regex(expression) = rule.matcher else { continue };
            let Some(place) = out.get_mut(expression as usize).filter(|place| **place == 0) else { continue };
            let is_needed = self.checked(index, rule, &c, &app)
                .is_some_and(|found| found.is_about_program() && found.misses(bit(Check::Server)) <= MOST_MISSES);
            *place = u8::from(is_needed);
        }
        Some(())
    }

    fn checked(&self, index: u32, rule: &Rule, c: &Connection, app: &App) -> Option<Explained> {
        let action = rule.action_now(c);
        if action == Action::Pass {
            return None;
        }
        let held_off = u32::from(self.held_off.get(index as usize).copied().unwrap_or(0));
        let start = Explained { index, asked: held_off, met: 0, action: action as u8, is_decider: false };
        Some(CHECKS.iter().fold(start, |found, check| match self.meets(*check, rule, c, app, action) {
            None => found,
            Some(is_met) => Explained {
                asked: found.asked | bit(*check),
                met: if is_met { found.met | bit(*check) } else { found.met },
                ..found
            },
        }))
    }
}
