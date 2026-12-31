
use super::{Admission, Asked, Found, Routed, Rules, NONE};
use crate::programs::Action;
use crate::rules::{Decision, Outcome};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Judgement {
    pub decision: Decision,
    pub admission: Admission,
    pub guard: Routed,
    pub is_guarded: bool,
    pub is_other: bool,
}

fn action(decision: &Decision) -> Action {
    Action::from_code(decision.action).filter(|_| decision.outcome == Outcome::AsDecided as u8).unwrap_or(Action::Allow)
}

impl Rules {
    pub fn judge(&self, asked: &Asked) -> Option<Judgement> {
        let (seen, routes) = (self.see(asked)?, self.routes.as_ref()?);
        let is_proxy_active = seen.more.is_proxy_active;
        let by_name = |c| {
            let through = if is_proxy_active { self.through(routes, &seen.app, c, &seen.more) } else { None };
            let (admission, c) = through.as_ref().map_or((None, c), |(admission, through)| (Some(*admission), through));
            (self.decide_about(&seen.app, c), admission)
        };
        let (named, other) = (by_name(&seen.named), seen.other.as_ref().map(by_name));
        let is_other = other.as_ref().is_some_and(|(other, _)| self.strictness(other) > self.strictness(&named.0));
        let (decision, admission) = other.filter(|_| is_other).unwrap_or(named);
        let is_let_through = matches!(action(&decision), Action::Allow | Action::Ask);
        let guard = if is_let_through && !is_proxy_active {
            seen.names().filter(|c| seen.more.reaches_proxy(c)).find_map(|c| self.route(routes, &seen.app, c, &seen.more).filter(Found::is_kill_switch))
        } else {
            None
        };
        Some(Judgement {
            decision,
            admission: admission.unwrap_or(Admission { rule: NONE, service: NONE }),
            is_guarded: guard.is_some(),
            guard: guard.map_or(Routed { route: NONE, class: NONE, limit: NONE, target: 0, is_other: false }, |found| found.routed),
            is_other,
        })
    }
}
