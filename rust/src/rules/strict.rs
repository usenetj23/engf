
use super::connection::Connection;
use super::{is_system_dhcp, Cause, Decided, Decision, Outcome, Question};
use crate::programs::{Action, App};

const MANAGEMENT: [&[u8]; 2] = [b"/usr/libexec/mdmclient", b"/System/Library/PrivateFrameworks/ApplePushService.framework/apsd"];

#[derive(Clone, Copy)]
pub struct Switches {
    pub filters: bool,
    pub pause: Option<Option<f64>>,
    pub lockdown: bool,
    pub only_monitors: bool,
}

impl Switches {
    pub(super) fn is_paused(&self, now: f64) -> bool {
        !self.lockdown && self.pause.is_some_and(|until| until.is_none_or(|until| now < until))
    }

    pub(super) fn pause_ended(&self, since: f64, now: f64) -> bool {
        self.is_paused(since) && !self.is_paused(now)
    }

    pub(super) fn outcome(&self, action: Action) -> Outcome {
        if self.only_monitors && !self.lockdown && action != Action::Allow { Outcome::Monitored } else { Outcome::AsDecided }
    }

    pub(super) fn let_through(&self, c: &Connection, app: &App) -> Option<Decided> {
        let allow = |cause| Some(Decided::new(cause, Action::Allow));
        match () {
            () if !self.filters => allow(Cause::FilterOff),
            () if is_system_dhcp(c, app) => allow(Cause::SystemEssential),
            () if !c.is_past_pause && self.is_paused(c.now) => allow(Cause::Paused),
            () => None,
        }
    }
}

pub(super) fn by_need(c: &Connection, app: &App) -> Action {
    let program = &app.program;
    let is_management = || program.is_apple() && MANAGEMENT.contains(&program.path());
    let is_needed = c.is_loopback() || (!c.is_incoming && (app.is_own || program.is_system_resolver() || is_management()));
    if is_needed { Action::Allow } else { Action::Deny }
}

pub fn strict(switches: &Switches, question: &Question) -> Decision {
    let read = App::read(question.app).zip(Connection::read(question.connection, &[], 0, question.ask));
    let decided = match &read {
        Some((app, c)) => switches.let_through(c, app).unwrap_or_else(|| Decided::new(Cause::NoRules, by_need(c, app))),
        None if !switches.filters => Decided::new(Cause::FilterOff, Action::Allow),
        None => Decided::new(Cause::NoRules, Action::Deny),
    };
    decided.with(switches.outcome(decided.action))
}
