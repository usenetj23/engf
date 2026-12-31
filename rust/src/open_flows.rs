
use crate::address::Ip;
use crate::datapath::Rest;
use crate::flow_ledger::{FlowLedger, Seen, Step};
use crate::flow_readers::{state, Reader, Readers};
use crate::flow_table::FlowTable;
use crate::held_alerts::HeldAlerts;
use crate::questions::Questions;
use crate::udp_peers::{Peer, UdpPeers};
use crate::vpn_admissions::Admissions;
use std::collections::HashMap;

const PRUNE_INTERVAL: f64 = 1.0;

#[derive(Clone, Copy)]
struct Judged {
    generation: u64,
    closed: bool,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opening {
    Open = 0,
    Closed = 1,
    Stale = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holding {
    Held = 0,
    Full = 1,
    Stale = 2,
}

#[derive(Clone, Copy)]
pub struct Question {
    pub alert: u128,
    pub wait: f64,
    pub requires_allow: bool,
    pub suspect: Option<u128>,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Report {
    pub known: bool,
    pub traffic: bool,
    pub closed: bool,
    pub received: u64,
    pub sent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Step(Step),
    Reader(Reader),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone {
    pub id: u128,
    pub tell: bool,
}

#[derive(Clone, Copy)]
pub struct Moment {
    pub now: f64,
    pub date: f64,
}

pub struct Limits {
    pub open: usize,
    pub idle_age: f64,
    pub closed: usize,
    pub peers: usize,
    pub peer_lifetime: f64,
    pub inspected: usize,
    pub queries: usize,
    pub refused: usize,
    pub held: usize,
    pub remembered: usize,
}

pub struct OpenFlows {
    generation: u64,
    judged: HashMap<u128, Judged>,
    most_judged: usize,
    table: FlowTable,
    ledger: FlowLedger,
    peers: UdpPeers,
    talks: HashMap<u128, Peer>,
    readers: Readers,
    admissions: Admissions,
    pub held: HeldAlerts,
    pub questions: Questions,
    pruned: f64,
    gone: Vec<Gone>,
}

impl OpenFlows {
    pub fn new(limits: &Limits) -> Self {
        Self {
            generation: 0,
            judged: HashMap::new(),
            most_judged: limits.open.max(1),
            table: FlowTable::new(limits.open, limits.idle_age),
            ledger: FlowLedger::new(limits.closed.max(1)),
            peers: UdpPeers::new(limits.peer_lifetime, limits.peers),
            talks: HashMap::new(),
            readers: Readers::new(limits.inspected, limits.queries, limits.refused),
            admissions: Admissions::default(),
            held: HeldAlerts::new(limits.held),
            questions: Questions::new(limits.remembered),
            pruned: f64::NEG_INFINITY,
            gone: Vec::new(),
        }
    }

    pub fn rules_changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn judge(&mut self, id: u128) {
        if !self.judged.contains_key(&id) && !self.readers.is_undecided(id) {
            self.admissions.take(id);
        }
        if self.judged.len() >= self.most_judged && !self.judged.contains_key(&id) {
            self.judged.clear();
        }
        let generation = self.generation;
        self.judged.entry(id).or_insert(Judged { generation, closed: false }).generation = generation;
    }

    pub fn open(&mut self, id: u128, peer: Option<Peer>, is_held: bool, at: Moment, clock: f64) -> Opening {
        let Some(judged) = self.current(id) else {
            if !is_held {
                self.admissions.take(id);
            }
            return Opening::Stale;
        };
        self.judged.remove(&id);
        self.readers.renew(id);
        if judged.closed {
            self.admissions.forget(id);
            return Opening::Closed;
        }
        self.forget(id);
        let evicted = self.table.heard(id, at.now);
        for old in self.table.take_evicted(evicted) {
            let was_cut = self.is_cut(old);
            let tell = self.forget(old);
            self.admissions.forget(old);
            if was_cut {
                self.readers.refuse(old);
            }
            self.gone.push(Gone { id: old, tell });
        }
        if let Some(peer) = peer {
            self.talks.insert(id, peer);
            self.peers.note(peer, at.date);
        }
        self.admissions.let_through(id, clock);
        Opening::Open
    }

    fn current(&self, id: u128) -> Option<Judged> {
        self.judged.get(&id).copied().filter(|judged| judged.generation == self.generation)
    }

    pub fn hold(&mut self, id: u128, question: &Question, now: f64) -> Holding {
        if self.current(id).is_none() {
            self.admissions.take(id);
            Holding::Stale
        } else if self.held.hold(question.alert, now, question.wait, question.requires_allow, question.suspect) {
            Holding::Held
        } else {
            Holding::Full
        }
    }

    pub fn is_open(&self, id: u128) -> bool {
        self.table.knows(id)
    }

    pub fn start(&mut self, id: u128, now: f64, outbound: bool) {
        if self.is_open(id) {
            self.ledger.start(id, now, outbound);
        }
    }

    pub fn counts(&self, id: u128, outbound: bool) -> bool {
        self.ledger.counts(id, outbound)
    }

    pub fn look(&mut self, id: u128, seen: Seen, now: f64) -> Look {
        if self.is_refused(id) {
            self.let_go(id);
            Look::Step(Step::Drop)
        } else if self.counts(id, seen.outbound) {
            Look::Step(self.pass(id, seen, now))
        } else {
            match self.readers.next(id, seen.outbound) {
                Reader::Undecided => Look::Step(Step::Pass(u64::try_from(seen.count).unwrap_or(0))),
                reader => Look::Reader(reader),
            }
        }
    }

    pub fn pass(&mut self, id: u128, seen: Seen, now: f64) -> Step {
        if !self.may_pass(id) {
            return Step::Drop;
        }
        let state = self.readers.state(id);
        let step = self.ledger.pass(id, seen, now, state & state::NAMED != 0, state & state::INSPECTED != 0);
        if matches!(step, Step::Linger(_)) {
            self.readers.linger(id);
        }
        step
    }

    pub fn may_pass(&mut self, id: u128) -> bool {
        let may = self.is_open(id) && !self.is_cut(id);
        if !may {
            self.let_go(id);
        }
        may
    }

    pub fn read(&mut self, id: u128, with: Reader, reads_name: bool) -> bool {
        if !self.may_pass(id) {
            return false;
        }
        match with {
            Reader::Inspection => return self.readers.inspect(id, reads_name),
            Reader::Name => self.readers.read_name(id),
            Reader::Lookup => self.readers.look_up(id),
            Reader::Judgement | Reader::Rest | Reader::Undecided => return false,
        }
        true
    }

    pub fn name_read(&mut self, id: u128, needs_more: bool) -> bool {
        self.readers.name_read(id, needs_more)
    }

    pub fn end_inspection(&mut self, id: u128) {
        self.readers.end_inspection(id);
    }

    pub fn asked(&mut self, id: u128, query: u16, name: &str) {
        self.readers.asked(id, query, name);
    }

    pub fn answers(&mut self, id: u128, query: u16, name: &str) -> bool {
        self.readers.answers(id, query, name)
    }

    pub fn set_late(&mut self, id: u128, late: bool) -> bool {
        let is_open = self.is_open(id);
        if is_open && !self.is_cut(id) || !late {
            self.readers.set_late(id, late);
        }
        is_open
    }

    pub fn rest(&mut self, id: u128, relays: bool) -> Option<Rest> {
        if self.is_refused(id) {
            self.let_go(id);
            return None;
        }
        Some(self.readers.rest(id, self.admissions.is_admitted(id), relays))
    }

    fn let_go(&mut self, id: u128) {
        self.readers.forget(id);
        self.admissions.forget(id);
    }

    pub fn admit(&mut self, id: u128, clock: f64) -> bool {
        !self.admissions.take_decline(id) && self.admissions.admit(id, clock)
    }

    pub fn awaits_proxy(&self, id: u128) -> bool {
        self.admissions.is_admitted(id)
    }

    pub fn proxy_takes(&mut self, id: u128) -> bool {
        self.admissions.take(id)
    }

    pub fn proxy_declines(&mut self, id: u128, clock: f64) -> bool {
        let must_close = self.admissions.take(id);
        if !must_close {
            self.admissions.note_declined(id, clock);
        }
        must_close
    }

    pub fn forget_admission(&mut self, id: u128) {
        self.admissions.forget(id);
    }

    pub fn has_admissions(&self) -> bool {
        !self.admissions.is_empty()
    }

    pub fn overdue(&mut self, clock: f64, most: usize) -> Vec<u128> {
        let mut late = self.admissions.overdue(clock, most);
        late.retain(|id| self.set_late(*id, true));
        late
    }

    pub fn reading(&self, id: u128) -> u16 {
        self.readers.state(id)
    }

    fn is_refused(&self, id: u128) -> bool {
        self.is_cut(id) || self.readers.is_refused(id)
    }

    pub fn report(&mut self, id: u128, totals: (u64, u64), closing: bool, at: Moment) -> Report {
        self.prune(at.now);
        let is_open = self.is_open(id);
        if closing {
            self.let_go(id);
        }
        if closing && !is_open {
            if let Some(judged) = self.judged.get_mut(&id) {
                judged.closed = true;
            }
        }
        let known = is_open || closing && self.ledger.is_closed(id) && !self.is_cut(id);
        let (received, sent) = self.ledger.report(id, totals.0, totals.1, closing, known);
        if !known {
            return Report::default();
        }
        let is_told = self.is_cut(id);
        let tells = is_open && !is_told;
        if is_open {
            if let Some(peer) = self.talks.get(&id) {
                self.peers.note(*peer, at.date);
            }
            if closing { self.close(id, at.now) } else { let _ = self.table.heard(id, at.now); }
        }
        Report { known, traffic: tells && (received > 0 || sent > 0), closed: tells && closing, received, sent }
    }

    fn close(&mut self, id: u128, now: f64) {
        self.table.close(id);
        self.talks.remove(&id);
        let old = self.ledger.close(id, now);
        self.closed_are_gone(old);
    }

    fn closed_are_gone(&mut self, old: Vec<u128>) {
        for id in old {
            self.table.forget(id);
            self.gone.push(Gone { id, tell: false });
        }
    }

    fn prune(&mut self, now: f64) {
        if now - self.pruned >= PRUNE_INTERVAL {
            self.pruned = now;
            let old = self.ledger.prune(now);
            self.closed_are_gone(old);
        }
    }

    pub fn cut(&mut self, id: u128) -> bool {
        let tell = self.table.cut(id);
        if self.is_cut(id) {
            self.readers.forget(id);
        }
        tell
    }

    pub fn is_cut(&self, id: u128) -> bool {
        self.table.is_told(id)
    }

    pub fn postpone(&mut self, id: u128) -> bool {
        let judged = self.judged.remove(&id);
        if judged.is_none() {
            self.admissions.take(id);
        }
        let is_closed = judged.is_some_and(|judged| judged.closed);
        self.forget(id);
        self.readers.renew(id);
        if is_closed {
            self.admissions.forget(id);
        } else {
            self.readers.wait(id);
        }
        is_closed
    }

    pub fn drop_flow(&mut self, id: u128, had_data: bool) -> bool {
        self.judged.remove(&id);
        let was_open = self.is_open(id);
        let tell = self.forget(id) && was_open;
        self.admissions.forget(id);
        if had_data {
            self.readers.refuse(id);
        }
        tell
    }

    fn forget(&mut self, id: u128) -> bool {
        self.ledger.forget(id);
        self.talks.remove(&id);
        self.readers.forget(id);
        self.table.forget(id)
    }

    pub fn is_reply(&self, pid: i32, address: Ip, port: u16, date: f64) -> bool {
        self.peers.is_reply(Peer { pid, address, port }, date)
    }

    pub fn has_gone(&self) -> usize {
        self.gone.len()
    }

    pub fn take_gone(&mut self, most: usize) -> Vec<Gone> {
        self.gone.drain(..most.min(self.gone.len())).collect()
    }

    pub fn sizes(&self) -> [usize; 8] {
        [self.table.len(), self.ledger.counted_len(), self.table.over_capacity(), self.judged.len(), self.talks.len(), self.readers.len(), self.admissions.pending(), self.held.len()]
    }
}

#[cfg(test)]
mod tests;
