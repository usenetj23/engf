
use super::{Asked, Rules, Seen};
use crate::programs::Action;
use crate::rules::connection::{Connection, LOOPBACK, OTHER};
use crate::rules::Outcome;
use crate::wire::{Reader, Text};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum By {
    Route,
    Proxy,
    System,
}

pub struct Exit {
    interface: Text,
    kind: u8,
    country: Option<Text>,
    by: By,
}

impl Exit {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { interface: r.text()?, kind: r.u8()?, country: r.optional(Reader::text)?, by: *[By::Route, By::Proxy, By::System].get(usize::from(r.u8()?))? })
    }

    fn taken_by<'b>(&'b self, c: &'b Connection) -> Connection<'b> {
        let kind = if self.by == By::Proxy && self.kind == LOOPBACK { OTHER } else { self.kind };
        c.leaving(&self.interface, kind, self.country.as_deref().filter(|_| self.by != By::Proxy))
    }
}

impl Rules {
    pub fn admitted_exits(&self, asked: &Asked, exits: &[Exit]) -> Option<Vec<bool>> {
        let seen = self.see(asked)?;
        for c in seen.names() {
            self.decide_about(&seen.app, c);
        }
        exits.iter().map(|exit| seen.names().map(|c| self.admits_exit(&seen, c, exit)).try_fold(true, |all, one| Some(all && one?))).collect()
    }

    fn admits_exit(&self, seen: &Seen, c: &Connection, exit: &Exit) -> Option<bool> {
        let leaving = exit.taken_by(c);
        let there = self.decide_about(&seen.app, &leaving);
        if there.outcome != Outcome::AsDecided as u8 || there.action == Action::Allow as u8
            || (exit.by != By::System && self.is_left_to_the_mode(there.cause, &seen.app, &leaving)) {
            return Some(true);
        }
        if there.action != Action::Ask as u8 {
            return Some(false);
        }
        let through = self.through(self.routes.as_ref()?, &seen.app, c, &seen.more);
        let here = self.decide_about(&seen.app, through.as_ref().map_or(c, |(_, through)| through));
        Some((here.action, here.cause, here.place) == (there.action, there.cause, there.place))
    }
}

#[cfg(test)]
pub(super) mod tests;
