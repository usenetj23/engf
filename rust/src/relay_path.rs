
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Verdict {
    Admitted = 0,
    Refused = 1,
    Gone = 2,
    Moved = 3,
    Stale = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Wanted { is_own: bool, is_routed: bool, is_rewritten: bool },
    Judged { verdict: Verdict, at: u64 },
    Ready,
    Lost,
    Send { now: u64 },
    Forgotten,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Action {
    Nothing = 0,
    Judge = 1,
    Connect = 2,
    Go = 3,
    Wait = 4,
    GoDirect = 5,
    Refuse = 6,
    End = 7,
    Forget = 8,
    Drop = 9,
    ServerFailed = 10,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Step {
    pub action: u8,
    pub is_refused: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    New,
    Connecting,
    Connected,
    Active(u64),
}

#[derive(Clone, Copy, Debug)]
struct Link {
    is_own: bool,
    is_routed: bool,
    is_rewritten: bool,
    stage: Stage,
}

#[derive(Debug)]
pub struct RelayPath {
    is_tcp: bool,
    is_routed: bool,
    falls_back: bool,
    is_done: bool,
    links: HashMap<u64, Link>,
}

impl Step {
    pub fn what(self) -> Action {
        use Action::{Connect, Drop, End, Forget, Go, GoDirect, Judge, Nothing, Refuse, ServerFailed, Wait};
        [Go, Judge, Wait, Nothing, Connect, GoDirect, Refuse, End, Forget, Drop, ServerFailed].into_iter().find(|action| *action as u8 == self.action).unwrap_or(Refuse)
    }
}

impl RelayPath {
    pub fn new(is_tcp: bool, is_routed: bool, falls_back: bool) -> Self {
        Self { is_tcp, is_routed, falls_back, is_done: false, links: HashMap::new() }
    }

    pub fn step(&mut self, link: u64, event: Event) -> Step {
        let step = |action| Step { action: action as u8, is_refused: false };
        if self.is_done {
            return step(Action::Nothing);
        }
        if let Event::Wanted { is_own, is_routed, is_rewritten } = event {
            if self.links.contains_key(&link) || (is_routed && !self.is_routed) {
                return self.close(Action::Refuse, false);
            }
            self.links.insert(link, Link { is_own, is_routed, is_rewritten, stage: Stage::New });
            return step(Action::Judge);
        }
        let Some(found) = self.links.get_mut(&link) else { return step(Action::Nothing) };
        match (event, found.stage) {
            (Event::Judged { verdict: Verdict::Admitted, at }, stage) => step(match stage {
                Stage::New => {
                    found.stage = Stage::Connecting;
                    Action::Connect
                }
                Stage::Connecting => Action::Nothing,
                Stage::Connected | Stage::Active(_) => {
                    found.stage = Stage::Active(at);
                    Action::Go
                }
            }),
            (Event::Judged { verdict, .. }, stage) => self.fail(link, verdict, matches!(stage, Stage::Active(_))),
            (Event::Ready, Stage::Connecting) => {
                found.stage = Stage::Connected;
                step(Action::Judge)
            }
            (Event::Ready, _) => step(Action::Nothing),
            (Event::Lost, Stage::Active(_)) if self.is_tcp => self.close(Action::End, false),
            (Event::Lost, _) => self.fail(link, Verdict::Gone, false),
            (Event::Send { now }, Stage::Active(judged)) => step(if judged == now { Action::Go } else { Action::Judge }),
            (Event::Send { .. }, _) => step(Action::Wait),
            (Event::Forgotten, _) => {
                self.links.remove(&link);
                step(Action::Nothing)
            }
            (Event::Wanted { .. }, _) => step(Action::Nothing),
        }
    }

    fn close(&mut self, action: Action, is_refused: bool) -> Step {
        self.is_done = true;
        self.links.clear();
        Step { action: action as u8, is_refused }
    }

    fn fail(&mut self, link: u64, verdict: Verdict, was_active: bool) -> Step {
        let is_refused = verdict == Verdict::Refused;
        let Some(found) = self.links.remove(&link) else { return Step { action: Action::Nothing as u8, is_refused } };
        let step = |action| Step { action: action as u8, is_refused };
        if verdict == Verdict::Stale {
            return self.close(Action::End, false);
        }
        if verdict == Verdict::Moved {
            return step(Action::Forget);
        }
        if !found.is_own && (is_refused || found.is_rewritten) {
            return step(if found.is_rewritten { Action::ServerFailed } else { Action::Drop });
        }
        if found.is_routed {
            if was_active {
                return self.close(Action::End, is_refused);
            }
            if !self.falls_back {
                return self.close(Action::Refuse, is_refused);
            }
            self.is_routed = false;
            self.links.clear();
            return step(Action::GoDirect);
        }
        if is_refused {
            return self.close(Action::Refuse, true);
        }
        if self.is_tcp { self.close(Action::End, false) } else { step(Action::Forget) }
    }
}

#[cfg(test)]
mod tests;
