
mod datagrams;
mod stream;

use crate::pacing::{Allowance, Limiter};
use crate::relay_path::{Action, Event as Way, RelayPath, Step, Verdict};
use datagrams::{Datagram, Held, Memory};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

const GRACE: f64 = 5.0;
const DATAGRAM_START: f64 = 5.0;
const SERVER_START: f64 = 30.0;
const PROXY_START: f64 = 120.0;

pub const OWN: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub time: f64,
    pub change: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Direct,
    Interface,
    Proxy,
    OtherServer,
}

pub struct Setup {
    pub is_tcp: bool,
    pub target: Target,
    pub falls_back: bool,
    pub down: Option<i64>,
    pub up: Option<i64>,
    pub app: Box<[u8]>,
    pub limiter: Arc<Limiter>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Leads {
    OtherServer = 0,
    Itself = 1,
    Fallback = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Part {
    Start = 0,
    Up = 1,
    Down = 2,
    Batch = 3,
    Arrival = 4,
    Held = 5,
    Grace = 6,
    Ready = 7,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Event {
    Turn { part: Part, link: u64, to: u32 },
    Woke { part: Part, link: u64, to: u32 },
    Judged(Verdict),
    Looked(bool),
    Fallback(bool),
    Preparing { link: u64, to: u32 },
    Waiting { link: u64, to: u32, is_refusal: bool },
    Ready { link: u64, to: u32 },
    Failed { link: u64, to: u32 },
    PathMoved { link: u64, to: u32 },
    Changed { is_kept: bool },
    Opened { is_ok: bool },
    AppRead { bytes: i64 },
    Sent { is_ok: bool },
    ServerRead { bytes: i64, is_last: bool, is_failed: bool },
    Written { is_ok: bool },
    DatagramSent,
    Arrived { link: u64, to: u32, bytes: i64 },
    Delivered { link: u64, to: u32, is_ok: bool },
    HeldDelivered { is_ok: bool },
    Ended,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Nothing = 0,
    TakeTurn = 1,
    Pause = 2,
    Judge = 3,
    Look = 4,
    AskFallback = 5,
    Connect = 6,
    Close = 7,
    GoDirect = 8,
    Report = 9,
    KeepPort = 10,
    Open = 11,
    ReadApp = 12,
    ReadServer = 13,
    SendChunk = 14,
    EndSending = 15,
    WriteChunk = 16,
    EndWriting = 17,
    ReadDatagrams = 18,
    SendDatagram = 19,
    TooMany = 20,
    Receive = 21,
    Hold = 22,
    Deliver = 23,
    DeliverHeld = 24,
    Finish = 25,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum End {
    Quiet = 0,
    Unreachable = 1,
    Lost = 2,
    Refused = 3,
    Stale = 4,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Op {
    pub link: u64,
    pub count: i64,
    pub seconds: f64,
    pub to: u32,
    pub kind: Kind,
    pub part: u8,
    pub leads: Leads,
    pub is_routed: bool,
    pub flag: bool,
}

impl Op {
    pub fn new(kind: Kind) -> Self {
        Self { link: 0, count: 0, seconds: 0.0, to: OWN, kind, part: 0, leads: Leads::Itself, is_routed: false, flag: false }
    }

    fn about(kind: Kind, link: &Link) -> Self {
        Self { link: link.number, to: link.to, leads: link.leads, is_routed: link.is_routed, ..Self::new(kind) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reach {
    Preparing,
    Waiting,
    Ready,
}

#[derive(Clone, Copy, Debug)]
struct Link {
    number: u64,
    to: u32,
    leads: Leads,
    is_routed: bool,
    is_active: bool,
    reach: Reach,
    was_ready: bool,
    last_used: f64,
}

type At = (u64, u32);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Task {
    First,
    Open(At),
    Check(At),
    Chunk,
    EndSending,
    OpenDatagrams,
    Datagram,
}

#[derive(Clone, Copy, Debug)]
enum Question {
    Judge { link: Link, at: u64 },
    Look(u32),
    Fallback(u32),
}

pub struct Relay {
    is_tcp: bool,
    target: Target,
    path: RelayPath,
    last_link: u64,
    links: HashMap<u32, Link>,
    path_changes: u64,
    is_opening: bool,
    is_open: bool,
    is_done: bool,
    is_reported: bool,
    is_sending_done: bool,
    is_receiving_done: bool,
    down_ends: (bool, bool),

    ops: VecDeque<Op>,
    tasks: VecDeque<Task>,
    asked: Option<(Question, Task)>,

    remembered: Memory,
    has_port: bool,
    read: Vec<Datagram>,
    pending: VecDeque<Datagram>,
    drain: Option<usize>,
    in_flight: usize,
    is_reading: bool,
    held: VecDeque<Held>,
    is_delivering: bool,
    delivering: i64,
    due_by: f64,
    allowance: Option<Allowance>,

    down: Option<i64>,
    up: Option<i64>,
    app: Box<[u8]>,
    limiter: Arc<Limiter>,
}

impl Relay {
    pub fn new(setup: Setup) -> Self {
        let turn = Op { part: Part::Start as u8, ..Op::new(Kind::TakeTurn) };
        Self {
            is_tcp: setup.is_tcp,
            target: setup.target,
            path: RelayPath::new(setup.is_tcp, setup.target != Target::Direct, setup.falls_back),
            last_link: 0,
            links: HashMap::new(),
            path_changes: 0,
            is_opening: false,
            is_open: false,
            is_done: false,
            is_reported: false,
            is_sending_done: false,
            is_receiving_done: false,
            down_ends: (false, false),
            ops: VecDeque::from([turn]),
            tasks: VecDeque::new(),
            asked: None,
            remembered: Memory::default(),
            has_port: false,
            read: Vec::new(),
            pending: VecDeque::new(),
            drain: None,
            in_flight: 0,
            is_reading: false,
            held: VecDeque::new(),
            is_delivering: false,
            delivering: 0,
            due_by: 0.0,
            allowance: setup.down.map(Allowance::new),
            down: setup.down,
            up: setup.up,
            app: setup.app,
            limiter: setup.limiter,
        }
    }


    pub fn tell(&mut self, event: Event, now: Now) {
        if self.is_done {
            return;
        }
        match event {
            Event::Turn { part, link, to } => self.turn(part, (link, to), now),
            Event::Woke { part, link, to } => self.woke(part, (link, to), now),
            Event::Judged(verdict) => self.judged(verdict, now),
            Event::Looked(is_other) => self.looked(is_other, now),
            Event::Fallback(is_direct) => self.fallback(is_direct, now),
            Event::Preparing { link, to } => self.reach((link, to), Reach::Preparing),
            Event::Waiting { link, to, is_refusal } => self.waiting((link, to), is_refusal, now),
            Event::Ready { link, to } => self.ready((link, to)),
            Event::Failed { link, to } => {
                self.lost((link, to), now);
            }
            Event::PathMoved { link, to } => {
                if let Some(found) = self.link((link, to)) {
                    self.path_changes = self.path_changes.wrapping_add(1);
                    if found.is_active {
                        self.tasks.push_back(Task::Check((link, to)));
                        self.start_drain();
                    }
                }
            }
            Event::Changed { is_kept } => self.changed(is_kept),
            Event::Opened { is_ok } => self.opened(is_ok),
            Event::AppRead { bytes } => self.app_read(bytes, now),
            Event::Sent { is_ok } => self.sent(is_ok),
            Event::ServerRead { bytes, is_last, is_failed } => self.server_read(bytes, (is_last, is_failed), now),
            Event::Written { is_ok } => self.written(is_ok),
            Event::DatagramSent => {
                self.in_flight = self.in_flight.saturating_sub(1);
                self.read_when_idle();
            }
            Event::Arrived { link, to, bytes } => self.arrived((link, to), bytes, now),
            Event::Delivered { link, to, is_ok } => {
                if !is_ok {
                    self.finish(End::Quiet, false);
                } else if let Some(link) = self.link((link, to)) {
                    self.ops.push_back(Op::about(Kind::Receive, &link));
                }
            }
            Event::HeldDelivered { is_ok } => self.held_delivered(is_ok, now),
            Event::Ended => self.finish(End::Quiet, false),
        }
    }

    pub fn next(&mut self, now: Now) -> Op {
        let change = now.change.wrapping_add(self.path_changes);
        loop {
            if let Some(op) = self.ops.pop_front() {
                if let (Kind::Judge, Some((Question::Judge { at, .. }, _))) = (op.kind, self.asked.as_mut()) {
                    *at = change;
                }
                return op;
            }
            if self.is_done {
                return Op::new(Kind::Nothing);
            }
            if self.asked.is_some() {
                self.finish(End::Refused, false);
            } else if let Some(task) = self.tasks.pop_front() {
                self.run(task, change, now);
            } else if let Some(place) = self.drain {
                self.drain_one(place, change, now);
            } else {
                return Op::new(Kind::Nothing);
            }
        }
    }

    pub fn knows(&self, to: u32) -> bool {
        to == OWN || self.links.contains_key(&to) || self.remembered.knows(to) || self.pending.iter().chain(&self.read).any(|one| one.to == to) || self.held.iter().any(|one| one.to == to)
    }

    fn turn(&mut self, part: Part, at: At, now: Now) {
        match part {
            Part::Start => self.tasks.push_back(Task::First),
            Part::Up => self.tasks.push_back(Task::Chunk),
            Part::Down => self.ops.push_back(Op::new(Kind::WriteChunk)),
            Part::Batch => {
                self.is_reading = false;
                self.pending = std::mem::take(&mut self.read).into();
                self.start_drain();
            }
            Part::Arrival => {
                if let Some(link) = self.link(at) {
                    self.ops.push_back(Op::about(Kind::Deliver, &link));
                }
            }
            Part::Held => self.deliver_held(now),
            Part::Grace | Part::Ready => {}
        }
    }

    fn woke(&mut self, part: Part, at: At, now: Now) {
        match part {
            Part::Up | Part::Down | Part::Batch => self.take_turn(part),
            Part::Held => {
                self.is_delivering = false;
                self.deliver_due(now);
            }
            Part::Grace | Part::Ready => {
                let Some(found) = self.link(at) else { return };
                let is_late = if part == Part::Grace { found.reach == Reach::Waiting } else { !found.was_ready };
                if is_late && !(self.is_tcp && self.is_open) && self.lost(at, now) == Action::Forget {
                    self.remembered.note_unreachable(at.1, now.time);
                }
            }
            Part::Start | Part::Arrival => {}
        }
    }

    fn take_turn(&mut self, part: Part) {
        self.ops.push_back(Op { part: part as u8, ..Op::new(Kind::TakeTurn) });
    }

    fn take_turn_after(&mut self, seconds: f64, part: Part) {
        if seconds > 0.0 { self.pause(seconds, part, (0, OWN)) } else { self.take_turn(part) }
    }

    fn pause(&mut self, seconds: f64, part: Part, at: At) {
        self.ops.push_back(Op { part: part as u8, seconds, link: at.0, to: at.1, ..Op::new(Kind::Pause) });
    }


    fn link(&self, (number, to): At) -> Option<Link> {
        self.links.get(&to).filter(|link| link.number == number).copied()
    }

    fn reach(&mut self, (number, to): At, reach: Reach) {
        if let Some(link) = self.links.get_mut(&to).filter(|link| link.number == number) {
            link.reach = reach;
        }
    }

    fn run(&mut self, task: Task, change: u64, now: Now) {
        match task {
            Task::First if self.target == Target::OtherServer => self.ask(Kind::Look, Question::Look(OWN), task),
            Task::First => self.want(OWN, Leads::Itself, task, now),
            Task::Open(at) | Task::Check(at) => {
                let Some(link) = self.link(at) else { return };
                match (self.try_way(&link, change), task) {
                    (Action::Go, Task::Open(_)) => self.connected(&link),
                    (Action::Judge, _) => self.judge(link, task),
                    _ => {}
                }
            }
            Task::Chunk | Task::EndSending => {
                let Some(link) = self.links.get(&OWN).copied() else { return };
                match self.try_way(&link, change) {
                    Action::Go => self.send_on(&link, task),
                    Action::Judge => self.judge(link, task),
                    _ => {}
                }
            }
            Task::OpenDatagrams => {
                self.is_opening = true;
                self.ops.push_back(Op::new(Kind::Open));
            }
            Task::Datagram => {}
        }
    }

    fn try_way(&mut self, link: &Link, change: u64) -> Action {
        let action = self.path.step(link.number, Way::Send { now: change }).what();
        if let Some(link) = self.links.get_mut(&link.to).filter(|_| action == Action::Go) {
            link.is_active = true;
        }
        action
    }

    fn ask(&mut self, kind: Kind, question: Question, task: Task) {
        let op = match question {
            Question::Judge { link, .. } => Op { flag: link.is_active, ..Op::about(kind, &link) },
            Question::Look(to) | Question::Fallback(to) => Op { to, ..Op::new(kind) },
        };
        self.asked = Some((question, task));
        self.ops.push_back(op);
    }

    fn judge(&mut self, link: Link, task: Task) {
        self.ask(Kind::Judge, Question::Judge { link, at: 0 }, task);
    }

    fn want(&mut self, to: u32, leads: Leads, task: Task, now: Now) {
        self.last_link = self.last_link.wrapping_add(1);
        let is_rewritten = leads == Leads::OtherServer;
        let is_routed = is_rewritten || matches!(self.target, Target::Interface | Target::Proxy);
        let link = Link { number: self.last_link, to, leads, is_routed, is_active: false, reach: Reach::Preparing, was_ready: false, last_used: now.time };
        let step = self.path.step(link.number, Way::Wanted { is_own: to == OWN, is_routed, is_rewritten });
        if step.what() == Action::Judge { self.judge(link, task) } else { self.settle(step, link, task, false, now) }
    }

    fn judged(&mut self, verdict: Verdict, now: Now) {
        let Some((Question::Judge { link, at }, task)) = self.asked.take() else { return self.finish(End::Refused, false) };
        let step = self.path.step(link.number, Way::Judged { verdict, at });
        match step.what() {
            Action::Go if task != Task::Datagram => self.tasks.push_front(task),
            Action::Go => {}
            Action::Connect => self.connect(link, task),
            _ => self.settle(step, link, task, false, now),
        }
    }

    fn connect(&mut self, link: Link, task: Task) {
        self.links.insert(link.to, link);
        self.ops.push_back(Op { flag: self.has_port && link.leads != Leads::OtherServer, ..Op::about(Kind::Connect, &link) });
        if !self.is_tcp {
            self.pause(DATAGRAM_START, Part::Ready, (link.number, link.to));
        } else if link.is_routed && self.target != Target::Interface {
            let limit = if self.target == Target::Proxy { PROXY_START } else { SERVER_START };
            self.pause(limit, Part::Ready, (link.number, link.to));
        }
        match task {
            Task::First if !self.is_tcp => self.tasks.push_back(Task::OpenDatagrams),
            Task::Datagram => self.drain = self.drain.map(|place| place.saturating_add(1)),
            _ => {}
        }
    }

    fn settle(&mut self, step: Step, link: Link, task: Task, was_lost: bool, now: Now) {
        let is_new = !self.links.contains_key(&link.to);
        let action = step.what();
        match action {
            Action::GoDirect => return self.go_direct(step.is_refused),
            Action::Refuse => return self.finish(End::Refused, step.is_refused),
            Action::End => return self.finish(if self.is_open { End::Lost } else { End::Unreachable }, false),
            Action::Forget => {
                if was_lost {
                    self.drop_pending(link.to);
                }
                self.forget(&link, false);
            }
            Action::Drop => {
                self.forget(&link, true);
                self.remembered.note(true, link.to, now.time);
            }
            Action::ServerFailed => {
                self.forget(&link, false);
                return self.ask(Kind::AskFallback, Question::Fallback(link.to), task);
            }
            _ => {}
        }
        match task {
            Task::Datagram if is_new || action == Action::Nothing => self.drop_datagram(),
            Task::First if !self.is_tcp => self.tasks.push_back(Task::OpenDatagrams),
            _ => self.start_drain(),
        }
    }

    fn go_direct(&mut self, is_refused: bool) {
        self.target = Target::Direct;
        self.links.clear();
        self.remembered.forget_all();
        self.has_port = false;
        self.ops.push_back(Op { flag: is_refused, ..Op::new(Kind::GoDirect) });
        if self.is_tcp || !self.is_opening {
            self.tasks.clear();
            self.tasks.push_back(Task::First);
        } else {
            self.start_drain();
        }
    }

    fn waiting(&mut self, at: At, is_refusal: bool, now: Now) {
        self.reach(at, Reach::Waiting);
        let Some(link) = self.link(at) else { return };
        if !link.is_routed {
            if !self.is_tcp {
                self.lost(at, now);
            }
        } else if self.is_tcp && self.is_open {
        } else if self.is_tcp && is_refusal {
            self.lost(at, now);
        } else {
            self.pause(GRACE, Part::Grace, at);
        }
    }

    fn ready(&mut self, at: At) {
        self.reach(at, Reach::Ready);
        if let Some(link) = self.links.get_mut(&at.1).filter(|link| link.number == at.0) {
            link.was_ready = true;
        }
        let Some(link) = self.link(at) else { return };
        if self.path.step(link.number, Way::Ready).what() == Action::Judge {
            self.judge(link, Task::Open(at));
        }
        self.start_drain();
    }

    fn lost(&mut self, at: At, now: Now) -> Action {
        let Some(link) = self.link(at) else { return Action::Nothing };
        let step = self.path.step(link.number, Way::Lost);
        self.settle(step, link, Task::Check(at), true, now);
        step.what()
    }

    fn changed(&mut self, is_kept: bool) {
        if !is_kept {
            return self.finish(End::Stale, false);
        }
        self.remembered.forget_all();
        let mut all: Vec<At> = self.links.values().map(|link| (link.number, link.to)).collect();
        all.sort_unstable();
        self.tasks.extend(all.into_iter().map(Task::Check));
        self.start_drain();
    }

    fn connected(&mut self, link: &Link) {
        if link.is_routed && !self.is_reported && (link.to == OWN || link.leads != Leads::OtherServer) {
            self.is_reported = true;
            self.ops.push_back(Op::about(Kind::Report, link));
        }
        if self.is_tcp {
            (self.is_opening, self.is_open) = (true, true);
            self.ops.push_back(Op::about(Kind::Open, link));
            return;
        }
        if link.leads != Leads::OtherServer && !self.has_port {
            self.has_port = true;
            self.ops.push_back(Op::about(Kind::KeepPort, link));
        }
        self.ops.push_back(Op::about(Kind::Receive, link));
    }

    fn opened(&mut self, is_ok: bool) {
        if !is_ok {
            return self.finish(End::Quiet, false);
        }
        self.is_open = true;
        if self.is_tcp {
            self.ops.push_back(Op::new(Kind::ReadApp));
            self.read_server();
        } else {
            self.read_datagrams();
        }
    }

    fn finish(&mut self, end: End, is_refused: bool) {
        self.is_done = true;
        self.ops.retain(|op| matches!(op.kind, Kind::GoDirect | Kind::Close | Kind::EndSending | Kind::EndWriting));
        self.ops.push_back(Op { part: end as u8, flag: is_refused, ..Op::new(Kind::Finish) });
        self.links.clear();
        self.tasks.clear();
        self.pending.clear();
        self.read.clear();
        self.held.clear();
        (self.asked, self.drain) = (None, None);
    }
}

#[cfg(test)]
mod old;
#[cfg(test)]
mod tests;
