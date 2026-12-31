
use super::{At, End, Kind, Leads, Link, Now, Op, Part, Question, Relay, Target, Task};
use crate::pacing::Allowance;
use crate::relay_path::{Action, Event as Way};
use std::collections::HashMap;

pub const MOST_DESTINATIONS: usize = 256;
const IDLE: f64 = 60.0;
const UNREACHABLE: f64 = 30.0;
const DROPPED_READ_PAUSE: f64 = 0.05;

#[derive(Clone, Copy, Debug)]
pub(super) struct Datagram {
    pub to: u32,
    pub index: i64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Held {
    pub to: u32,
    pub bytes: i64,
    pub due: f64,
}

#[derive(Default, Debug)]
pub(super) struct Memory {
    entries: HashMap<u32, (bool, f64, f64)>,
}

impl Memory {
    fn is_current(since: f64, lasts: f64, now: f64) -> bool {
        (0.0..lasts).contains(&(now - since))
    }

    pub fn is_refused(&self, to: u32, now: f64) -> Option<bool> {
        self.entries.get(&to).filter(|(_, since, lasts)| Self::is_current(*since, *lasts, now)).map(|(is_refused, ..)| *is_refused)
    }

    pub fn note(&mut self, is_refused: bool, to: u32, now: f64) -> bool {
        self.keep(to, (is_refused, now, IDLE))
    }

    pub fn note_unreachable(&mut self, to: u32, now: f64) {
        self.keep(to, (true, now, UNREACHABLE));
    }

    fn keep(&mut self, to: u32, entry: (bool, f64, f64)) -> bool {
        if !self.entries.contains_key(&to) && self.entries.len() >= MOST_DESTINATIONS {
            self.entries.retain(|_, (_, since, lasts)| Self::is_current(*since, *lasts, entry.1));
            if self.entries.len() >= MOST_DESTINATIONS {
                return false;
            }
        }
        self.entries.insert(to, entry);
        true
    }

    pub fn knows(&self, to: u32) -> bool {
        self.entries.contains_key(&to)
    }

    pub fn forget_all(&mut self) {
        self.entries.clear();
    }
}

impl Relay {

    pub(super) fn read_datagrams(&mut self) {
        if self.is_open && !self.is_reading {
            self.is_reading = true;
            self.ops.push_back(Op::new(Kind::ReadDatagrams));
        }
    }

    pub fn read_out(&mut self, datagrams: impl ExactSizeIterator<Item = (u32, i64)>, now: Now) {
        if self.is_done {
            return;
        }
        if datagrams.len() == 0 {
            self.is_reading = false;
            return self.finish(End::Quiet, false);
        }
        let mut allowance = self.up.map(Allowance::new);
        let mut wait = 0.0_f64;
        self.read = Vec::with_capacity(datagrams.len());
        for (index, (to, bytes)) in (0_i64..).zip(datagrams) {
            if let Some(allowance) = &mut allowance {
                if !allowance.admit(bytes) {
                    continue;
                }
                let Some(delay) = self.limiter.datagram_delay(&self.app, true, bytes, self.up, now.time) else {
                    allowance.release(bytes);
                    continue;
                };
                wait = wait.max(delay);
            }
            self.read.push(Datagram { to, index });
        }
        self.take_turn_after(if self.read.is_empty() { DROPPED_READ_PAUSE } else { wait }, Part::Batch);
    }

    pub(super) fn start_drain(&mut self) {
        if !self.is_tcp && self.is_open && !self.is_done {
            self.drain = Some(0);
        }
    }

    pub(super) fn drain_one(&mut self, place: usize, change: u64, now: Now) {
        let Some(datagram) = self.pending.get(place).copied() else {
            self.drain = None;
            return self.read_when_idle();
        };
        if let Some(link) = self.links.get_mut(&datagram.to) {
            link.last_used = now.time;
            let link = *link;
            return match self.try_way(&link, change) {
                Action::Go => {
                    self.pending.remove(place);
                    self.in_flight = self.in_flight.saturating_add(1);
                    self.ops.push_back(Op { count: datagram.index, ..Op::about(Kind::SendDatagram, &link) });
                }
                Action::Wait => self.drain = Some(place.saturating_add(1)),
                Action::Judge => self.judge(link, Task::Datagram),
                _ => self.drop_datagram(),
            };
        }
        match self.remembered.is_refused(datagram.to, now.time) {
            Some(true) => self.drop_datagram(),
            Some(false) => self.admit(datagram.to, Leads::Fallback, now),
            None if self.target == Target::OtherServer => self.ask(Kind::Look, Question::Look(datagram.to), Task::Datagram),
            None => self.admit(datagram.to, Leads::Itself, now),
        }
    }

    pub(super) fn looked(&mut self, is_other: bool, now: Now) {
        let Some((Question::Look(to), task)) = self.asked.take() else { return self.finish(End::Refused, false) };
        let leads = if is_other { Leads::OtherServer } else { Leads::Itself };
        if task == Task::Datagram { self.admit(to, leads, now) } else { self.want(to, leads, task, now) }
    }

    fn admit(&mut self, to: u32, leads: Leads, now: Now) {
        if leads != Leads::OtherServer && !self.has_port && self.shares_port() {
            self.drain = self.drain.map(|place| place.saturating_add(1));
            return;
        }
        let mut idle: Vec<Link> = self.links.values().filter(|link| now.time - link.last_used > IDLE).copied().collect();
        idle.sort_unstable_by_key(|link| link.number);
        for link in idle {
            self.forget(&link, false);
        }
        if self.links.len() >= MOST_DESTINATIONS {
            self.ops.push_back(Op { to, ..Op::new(Kind::TooMany) });
            return self.drop_datagram();
        }
        self.want(to, leads, Task::Datagram, now);
    }

    pub(super) fn fallback(&mut self, is_direct: bool, now: Now) {
        let Some((Question::Fallback(to), _)) = self.asked.take() else { return self.finish(End::Refused, false) };
        if !self.remembered.note(!is_direct, to, now.time) {
            self.drop_pending(to);
        }
        self.start_drain();
    }

    pub(super) fn drop_datagram(&mut self) {
        if let Some(place) = self.drain {
            self.pending.remove(place);
        }
    }

    pub(super) fn drop_pending(&mut self, to: u32) {
        self.pending.retain(|one| one.to != to);
    }

    pub(super) fn read_when_idle(&mut self) {
        if self.pending.is_empty() && self.in_flight == 0 {
            self.read_datagrams();
        }
    }

    fn shares_port(&self) -> bool {
        self.links.values().any(|link| link.leads != Leads::OtherServer)
    }

    pub(super) fn forget(&mut self, link: &Link, is_refused: bool) {
        self.path.step(link.number, Way::Forgotten);
        let is_known = self.links.get(&link.to).is_some_and(|known| known.number == link.number);
        self.ops.push_back(Op { flag: is_refused, count: i64::from(is_known), ..Op::about(Kind::Close, link) });
        if !is_known {
            return;
        }
        self.links.remove(&link.to);
        let mut bytes = 0_i64;
        self.held.retain(|one| {
            let stays = one.to != link.to;
            bytes = bytes.saturating_add(if stays { 0 } else { one.bytes });
            stays
        });
        self.release(bytes);
        self.has_port = self.has_port && self.shares_port();
    }


    pub(super) fn arrived(&mut self, at: At, bytes: i64, now: Now) {
        let Some(link) = self.link(at).filter(|_| bytes >= 0) else { return };
        if let Some(link) = self.links.get_mut(&at.1) {
            link.last_used = now.time;
        }
        if bytes > 0 {
            let Some(allowance) = &mut self.allowance else {
                return self.ops.push_back(Op { part: Part::Arrival as u8, ..Op::about(Kind::TakeTurn, &link) });
            };
            if allowance.admit(bytes) {
                match self.limiter.datagram_delay(&self.app, false, bytes, self.down, now.time) {
                    Some(wait) => {
                        self.held.push_back(Held { to: link.to, bytes, due: now.time + wait });
                        self.ops.push_back(Op::about(Kind::Hold, &link));
                        self.deliver_due(now);
                    }
                    None => allowance.release(bytes),
                }
            }
        }
        self.ops.push_back(Op::about(Kind::Receive, &link));
    }

    pub(super) fn deliver_due(&mut self, now: Now) {
        let Some(first) = self.held.front().filter(|_| !self.is_delivering) else { return };
        let wait = first.due - now.time;
        (self.is_delivering, self.due_by) = (true, now.time);
        self.take_turn_after(wait, Part::Held);
    }

    pub(super) fn deliver_held(&mut self, now: Now) {
        let due_by = self.due_by;
        let count = self.held.iter().take_while(|one| one.due <= due_by).count();
        if count == 0 {
            self.is_delivering = false;
            return self.deliver_due(now);
        }
        self.delivering = self.held.drain(..count).fold(0, |sum: i64, one| sum.saturating_add(one.bytes));
        self.ops.push_back(Op { count: i64::try_from(count).unwrap_or(0), ..Op::new(Kind::DeliverHeld) });
    }

    pub(super) fn held_delivered(&mut self, is_ok: bool, now: Now) {
        let bytes = std::mem::take(&mut self.delivering);
        self.release(bytes);
        self.is_delivering = false;
        if is_ok { self.deliver_due(now) } else { self.finish(End::Quiet, false) }
    }

    fn release(&mut self, bytes: i64) {
        if let Some(allowance) = &mut self.allowance {
            allowance.release(bytes);
        }
    }
}
