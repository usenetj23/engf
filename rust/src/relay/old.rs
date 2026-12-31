
use super::tests::{Asked, World};
use super::{Leads, Part, Setup, Target, OWN};
use crate::pacing::Allowance;
use crate::relay_path::{Action, Event as Way, RelayPath, Step};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Preparing,
    Waiting,
    Ready,
}

#[derive(Clone, Copy)]
struct Link {
    number: u64,
    to: u32,
    leads: Leads,
    is_routed: bool,
    is_active: bool,
    is_connected: bool,
    last_used: f64,
    state: State,
}

enum Say {
    Wanted,
    Ready,
    Lost,
    Send,
    Forgotten,
}

#[derive(PartialEq)]
enum Lookup {
    Send(u64),
    Wait,
    Drop,
    Again,
}

pub struct Old {
    pub log: Vec<String>,
    s: Setup,
    path: RelayPath,
    links: u64,
    all: HashMap<u64, Link>,
    path_changes: u64,
    stream: Option<u64>,
    is_open: bool,
    pub is_done: bool,
    is_reported: bool,
    sending_done: bool,
    receiving_done: bool,
    peers: BTreeMap<u32, u64>,
    remembered: HashMap<u32, (bool, f64)>,
    first_peer_ready: bool,
    kept: Vec<(u32, usize)>,
    pending: Vec<(u32, usize)>,
    in_flight: usize,
    is_reading: bool,
    arriving: Vec<(u32, i64, f64)>,
    is_delivering: bool,
    delivery_now: f64,
    delivered: i64,
    arrival: Option<Allowance>,
    has_batch: bool,
    down: (bool, bool),
}

impl Old {
    pub fn new(s: Setup) -> Self {
        let path = RelayPath::new(s.is_tcp, s.target != Target::Direct, s.target != Target::Direct && s.falls_back);
        let arrival = s.down.map(Allowance::new);
        let mut old = Self {
            log: Vec::new(), s, path, links: 0, all: HashMap::new(), path_changes: 0, stream: None, is_open: false, is_done: false, is_reported: false, sending_done: false,
            receiving_done: false, peers: BTreeMap::new(), remembered: HashMap::new(), first_peer_ready: false, kept: Vec::new(), pending: Vec::new(), in_flight: 0,
            is_reading: false, arriving: Vec::new(), is_delivering: false, delivery_now: 0.0, delivered: 0, arrival, has_batch: false, down: (false, false),
        };
        old.turn(Part::Start, 0);
        old
    }

    fn say(&mut self, what: String) {
        self.log.push(what);
    }

    fn turn(&mut self, part: Part, link: u64) {
        self.say(format!("turn {part:?} {link}"));
    }

    fn after(&mut self, wait: f64, part: Part) {
        if wait > 0.0 { self.say(format!("pause {part:?} 0 {wait}")) } else { self.turn(part, 0) }
    }

    pub fn end(&mut self) {
        self.finish("Quiet", false);
    }

    pub fn recheck(&mut self, w: &mut World, is_kept: bool) {
        if self.is_done {
            return;
        }
        if !is_kept {
            return self.finish("Stale", false);
        }
        self.remembered.clear();
        let mut all: Vec<u64> = self.stream.into_iter().chain(self.peers.values().copied()).collect();
        all.sort_unstable();
        for link in all {
            self.tell(w, Say::Send, link);
        }
        self.drain(w);
    }


    fn change(&self, w: &World) -> u64 {
        w.change.wrapping_add(self.path_changes)
    }

    fn next(&mut self, w: &mut World, say: &Say, number: u64) -> Step {
        let link = self.all[&number];
        let mut next = match say {
            Say::Wanted => self.path.step(number, Way::Wanted { is_own: link.to == OWN, is_routed: link.is_routed, is_rewritten: link.leads == Leads::OtherServer }),
            Say::Ready => self.path.step(number, Way::Ready),
            Say::Lost => self.path.step(number, Way::Lost),
            Say::Send => self.path.step(number, Way::Send { now: self.change(w) }),
            Say::Forgotten => self.path.step(number, Way::Forgotten),
        };
        while next.what() == Action::Judge {
            let at = self.change(w);
            let verdict = w.judge(Asked { to: link.to, leads: link.leads, is_routed: link.is_routed, is_active: self.all[&number].is_active });
            next = self.path.step(number, Way::Judged { verdict, at });
            if next.what() == Action::Go {
                next = self.path.step(number, Way::Send { now: self.change(w) });
            }
        }
        next
    }

    fn tell(&mut self, w: &mut World, say: Say, number: u64) -> Action {
        if self.is_done {
            return Action::Nothing;
        }
        let step = self.next(w, &say, number);
        let to = self.all[&number].to;
        match step.what() {
            Action::Nothing | Action::Judge | Action::Connect | Action::Wait => {}
            Action::Go => self.all.get_mut(&number).unwrap().is_active = true,
            Action::GoDirect => {
                self.say(format!("direct {}", step.is_refused));
                self.drop_links();
                self.s.target = Target::Direct;
            }
            Action::Refuse => self.finish("Refused", step.is_refused),
            Action::End => self.finish(if self.is_open { "Lost" } else { "Unreachable" }, false),
            Action::Forget => {
                if matches!(say, Say::Lost) {
                    self.pending.retain(|one| one.0 != to);
                }
                self.forget_peer(w, number);
            }
            Action::Drop => {
                self.forget_peer(w, number);
                self.note(true, to, w.time);
            }
            Action::ServerFailed => {
                self.forget_peer(w, number);
                let is_direct = w.fallback(to);
                if !self.note(!is_direct, to, w.time) {
                    self.pending.retain(|one| one.0 != to);
                }
            }
        }
        step.what()
    }

    fn want(&mut self, w: &mut World, to: u32, leads: Leads) -> Action {
        self.links += 1;
        let number = self.links;
        let is_routed = leads == Leads::OtherServer || (self.s.target != Target::Direct && self.s.target != Target::OtherServer);
        self.all.insert(number, Link { number, to, leads, is_routed, is_active: false, is_connected: false, last_used: w.time, state: State::Preparing });
        let action = self.tell(w, Say::Wanted, number);
        if action != Action::Connect {
            return action;
        }
        let shares = leads != Leads::OtherServer && self.first_peer_ready;
        self.say(format!("connect {number} to {to} {leads:?} {is_routed} {shares}"));
        if w.fails_to_connect(number, is_routed) {
            return self.tell(w, Say::Lost, number);
        }
        self.all.get_mut(&number).unwrap().is_connected = true;
        if self.s.is_tcp { self.stream = Some(number) } else { self.peers.insert(to, number); }
        action
    }

    fn current(&self, number: u64) -> Option<Link> {
        let link = self.all.get(&number)?;
        let known = if self.s.is_tcp { self.stream } else { self.peers.get(&link.to).copied() };
        (!self.is_done && known == Some(number)).then_some(*link)
    }

    pub fn path_moved(&mut self, w: &mut World, number: u64) {
        let Some(link) = self.current(number) else { return };
        self.path_changes = self.path_changes.wrapping_add(1);
        if link.is_active {
            self.tell(w, Say::Send, number);
            self.drain(w);
        }
    }

    pub fn changed(&mut self, w: &mut World, number: u64, state: State, is_refusal: bool) {
        if let Some(link) = self.all.get_mut(&number) {
            link.state = state;
        }
        let Some(link) = self.current(number) else { return };
        match state {
            State::Ready => {
                let action = self.tell(w, Say::Ready, number);
                if action == Action::Go {
                    self.opened(link);
                }
                self.go_on(w, action);
            }
            State::Waiting if !link.is_routed => {
                if !self.s.is_tcp {
                    let action = self.tell(w, Say::Lost, number);
                    self.go_on(w, action);
                }
            }
            State::Waiting => {
                if self.s.is_tcp {
                    if self.is_open {
                        return;
                    }
                    if is_refusal {
                        return self.failed(w, number);
                    }
                }
                self.say(format!("pause Grace {number} 5"));
            }
            State::Preparing => {}
        }
    }

    pub fn grace(&mut self, w: &mut World, number: u64) {
        let Some(link) = self.current(number) else { return };
        if link.state == State::Waiting && !(self.s.is_tcp && self.is_open) {
            self.failed(w, number);
        }
    }

    pub fn failed(&mut self, w: &mut World, number: u64) {
        if self.current(number).is_some() {
            let action = self.tell(w, Say::Lost, number);
            self.go_on(w, action);
        }
    }

    fn go_on(&mut self, w: &mut World, action: Action) {
        if !self.s.is_tcp { self.drain(w) } else if action == Action::GoDirect { self.connect(w) }
    }

    fn opened(&mut self, link: Link) {
        if link.is_routed && (link.to == OWN || link.leads != Leads::OtherServer) && !self.is_reported {
            self.is_reported = true;
            self.say(format!("report {}", link.number));
        }
        if self.s.is_tcp {
            self.is_open = true;
            return self.say("open".into());
        }
        if link.leads != Leads::OtherServer && !self.first_peer_ready {
            self.first_peer_ready = true;
            self.say(format!("port {}", link.number));
        }
        self.receive(link.number);
    }


    fn connect(&mut self, w: &mut World) {
        let leads = if self.s.target == Target::OtherServer && w.look(OWN) { Leads::OtherServer } else { Leads::Itself };
        if self.want(w, OWN, leads) == Action::GoDirect {
            self.connect(w);
        }
    }

    pub fn flow_opened(&mut self, w: &mut World, is_ok: bool) {
        if self.is_done {
            return;
        }
        if !is_ok {
            return self.finish("Quiet", false);
        }
        if self.s.is_tcp {
            self.say("readApp".into());
            self.pump_to_app();
        } else {
            self.is_open = true;
            self.read_datagrams();
        }
        let _ = w;
    }

    pub fn app_read(&mut self, w: &mut World, bytes: i64) {
        if self.is_done {
            return;
        }
        if bytes == 0 {
            if self.tell(w, Say::Send, self.stream.unwrap()) == Action::Go {
                self.say("endSending".into());
                self.sending_done = true;
                self.finish_if_both_done();
            }
            return;
        }
        let wait = w.limiter.delay(&self.s.app, true, bytes, self.s.up, w.time);
        self.after(wait, Part::Up);
    }

    pub fn sent(&mut self, is_ok: bool) {
        if !self.is_done {
            if is_ok { self.say("readApp".into()) } else { self.finish("Quiet", false) }
        }
    }

    fn pump_to_app(&mut self) {
        let size = self.s.down.map_or(65_536, |rate| 65_536.min(2_048.max(rate / 4)));
        self.say(format!("readServer {size}"));
    }

    pub fn server_read(&mut self, w: &mut World, bytes: i64, is_last: bool, is_failed: bool) {
        if self.is_done {
            return;
        }
        if bytes == 0 {
            return if is_failed { self.finish("Quiet", false) } else if is_last { self.remote_finished() } else { self.pump_to_app() };
        }
        self.down = (is_last, is_failed);
        let wait = w.limiter.delay(&self.s.app, false, bytes, self.s.down, w.time);
        self.after(wait, Part::Down);
    }

    pub fn written(&mut self, is_ok: bool) {
        if self.is_done {
            return;
        }
        if !is_ok || self.down.1 { self.finish("Quiet", false) } else if self.down.0 { self.remote_finished() } else { self.pump_to_app() }
    }

    fn remote_finished(&mut self) {
        self.say("endWriting".into());
        self.receiving_done = true;
        self.finish_if_both_done();
    }


    fn open_datagrams(&mut self, w: &mut World) {
        while !self.is_done && self.peer(w, OWN) == Lookup::Again {}
        if !self.is_done {
            self.say("open".into());
        }
    }

    fn read_datagrams(&mut self) {
        if self.is_open && !self.is_done && !self.is_reading {
            self.is_reading = true;
            self.say("read".into());
        }
    }

    pub fn received(&mut self, w: &mut World, datagrams: &[(u32, i64)]) {
        self.is_reading = !self.is_done && !datagrams.is_empty();
        if self.is_done {
            return;
        }
        if datagrams.is_empty() {
            return self.finish("Quiet", false);
        }
        let mut wait = 0.0_f64;
        self.kept.clear();
        let mut allowance = self.s.up.map(Allowance::new);
        for (index, (to, bytes)) in datagrams.iter().enumerate() {
            if let Some(allowance) = &mut allowance {
                if !allowance.admit(*bytes) {
                    continue;
                }
                let Some(delay) = w.limiter.datagram_delay(&self.s.app, true, *bytes, self.s.up, w.time) else {
                    allowance.release(*bytes);
                    continue;
                };
                wait = wait.max(delay);
            }
            self.kept.push((*to, index));
        }
        self.after(if self.kept.is_empty() { 0.05 } else { wait }, Part::Batch);
    }

    fn drain(&mut self, w: &mut World) {
        if self.s.is_tcp || !self.is_open {
            return;
        }
        let mut place = 0;
        while !self.is_done && place < self.pending.len() {
            let (to, index) = self.pending[place];
            match self.peer(w, to) {
                Lookup::Again => place = 0,
                Lookup::Wait => place += 1,
                Lookup::Drop if self.is_done => {}
                Lookup::Drop => drop(self.pending.remove(place)),
                Lookup::Send(number) => {
                    self.pending.remove(place);
                    self.in_flight += 1;
                    self.say(format!("send {index} {number}"));
                }
            }
        }
        self.read_when_idle();
    }

    pub fn datagram_sent(&mut self) {
        self.in_flight -= 1;
        self.read_when_idle();
    }

    fn read_when_idle(&mut self) {
        if self.is_done || !self.pending.is_empty() || self.in_flight != 0 {
            return;
        }
        if std::mem::take(&mut self.has_batch) {
            self.say("batch done".into());
        }
        self.read_datagrams();
    }

    fn peer(&mut self, w: &mut World, to: u32) -> Lookup {
        if let Some(number) = self.peers.get(&to).copied() {
            self.all.get_mut(&number).unwrap().last_used = w.time;
            return match self.tell(w, Say::Send, number) {
                Action::Go => Lookup::Send(number),
                Action::Wait => Lookup::Wait,
                Action::Nothing => Lookup::Drop,
                _ => Lookup::Again,
            };
        }
        let outcome = self.remembered.get(&to).filter(|(_, since)| (0.0..60.0).contains(&(w.time - since))).map(|one| one.0);
        if outcome == Some(true) {
            return Lookup::Drop;
        }
        let is_rewritten = outcome != Some(false) && self.s.target == Target::OtherServer && w.look(to);
        if !is_rewritten && !self.first_peer_ready && self.has_shared() {
            return Lookup::Wait;
        }
        let mut idle: Vec<u64> = self.peers.values().copied().filter(|number| w.time - self.all[number].last_used > 60.0).collect();
        idle.sort_unstable();
        for number in idle {
            self.forget_peer(w, number);
        }
        if self.peers.len() >= 256 {
            self.say(format!("too many {to}"));
            return Lookup::Drop;
        }
        let leads = if is_rewritten { Leads::OtherServer } else if outcome == Some(false) { Leads::Fallback } else { Leads::Itself };
        match self.want(w, to, leads) {
            Action::Connect => Lookup::Wait,
            Action::GoDirect | Action::ServerFailed => Lookup::Again,
            _ => Lookup::Drop,
        }
    }

    fn note(&mut self, is_refused: bool, to: u32, now: f64) -> bool {
        if !self.remembered.contains_key(&to) && self.remembered.len() >= 256 {
            self.remembered.retain(|_, one| (0.0..60.0).contains(&(now - one.1)));
            if self.remembered.len() >= 256 {
                return false;
            }
        }
        self.remembered.insert(to, (is_refused, now));
        true
    }

    fn forget_peer(&mut self, w: &mut World, number: u64) {
        self.tell(w, Say::Forgotten, number);
        let link = self.all[&number];
        if link.is_connected {
            self.say(format!("close {number}"));
        }
        if self.peers.get(&link.to) != Some(&number) {
            return;
        }
        self.peers.remove(&link.to);
        let bytes = self.arriving.iter().filter(|one| one.0 == link.to).map(|one| one.1).sum();
        if let Some(arrival) = &mut self.arrival {
            arrival.release(bytes);
        }
        self.arriving.retain(|one| one.0 != link.to);
        if !self.has_shared() {
            self.first_peer_ready = false;
        }
    }

    fn has_shared(&self) -> bool {
        self.peers.values().any(|number| self.all[number].leads != Leads::OtherServer)
    }

    fn drop_links(&mut self) {
        self.stream = None;
        self.peers.clear();
        self.remembered.clear();
        self.first_peer_ready = false;
    }

    fn receive(&mut self, number: u64) {
        self.say(format!("receive {number}"));
    }

    pub fn arrived(&mut self, w: &mut World, number: u64, bytes: i64) {
        let Some(link) = self.current(number).filter(|_| bytes >= 0) else { return };
        self.all.get_mut(&number).unwrap().last_used = w.time;
        if bytes == 0 {
            return self.receive(number);
        }
        if self.arrival.is_some() {
            if self.arrival.as_mut().unwrap().admit(bytes) {
                if let Some(wait) = w.limiter.datagram_delay(&self.s.app, false, bytes, self.s.down, w.time) {
                    self.arriving.push((link.to, bytes, w.time + wait));
                    self.say(format!("hold {number}"));
                    self.deliver_arrived(w);
                } else {
                    self.arrival.as_mut().unwrap().release(bytes);
                }
            }
            return self.receive(number);
        }
        self.turn(Part::Arrival, number);
    }

    pub fn delivered(&mut self, number: u64, is_ok: bool) {
        if self.is_done {
            return;
        }
        if !is_ok { self.finish("Quiet", false) } else if self.current(number).is_some() { self.receive(number) }
    }

    fn deliver_arrived(&mut self, w: &World) {
        if self.is_done || self.is_delivering || self.arriving.is_empty() {
            return;
        }
        self.is_delivering = true;
        self.delivery_now = w.time;
        let due = self.arriving[0].2;
        self.after(due - w.time, Part::Held);
    }

    pub fn held_delivered(&mut self, w: &World, is_ok: bool) {
        if let Some(arrival) = &mut self.arrival {
            arrival.release(self.delivered);
        }
        self.is_delivering = false;
        if self.is_done {
            return;
        }
        if is_ok { self.deliver_arrived(w) } else { self.finish("Quiet", false) }
    }

    pub fn turned(&mut self, w: &mut World, part: Part, number: u64) {
        if part == Part::Batch {
            self.is_reading = false;
        }
        if self.is_done {
            return;
        }
        match part {
            Part::Start => if self.s.is_tcp { self.connect(w) } else { self.open_datagrams(w) },
            Part::Up => {
                if self.tell(w, Say::Send, self.stream.unwrap()) == Action::Go {
                    self.say("chunk".into());
                }
            }
            Part::Down => self.say("write".into()),
            Part::Batch => {
                self.has_batch = true;
                self.pending = std::mem::take(&mut self.kept);
                self.drain(w);
            }
            Part::Arrival => {
                if self.current(number).is_some() {
                    self.say(format!("deliver {number}"));
                }
            }
            Part::Held => {
                let count = self.arriving.iter().take_while(|one| one.2 <= self.delivery_now).count();
                if count == 0 {
                    self.is_delivering = false;
                    return self.deliver_arrived(w);
                }
                let ready: Vec<(u32, i64, f64)> = self.arriving.drain(..count).collect();
                self.delivered = ready.iter().map(|one| one.1).sum();
                self.say(format!("deliver held {:?}", ready.iter().map(|one| one.0).collect::<Vec<u32>>()));
            }
            Part::Grace | Part::Ready => {}
        }
    }

    pub fn woke(&mut self, w: &mut World, part: Part, number: u64) {
        if self.is_done {
            return;
        }
        match part {
            Part::Grace => self.grace(w, number),
            Part::Held => {
                self.is_delivering = false;
                self.deliver_arrived(w);
            }
            _ => self.turn(part, 0),
        }
    }


    fn finish_if_both_done(&mut self) {
        if self.sending_done && self.receiving_done {
            self.finish("Quiet", false);
        }
    }

    fn finish(&mut self, end: &str, is_refused: bool) {
        if self.is_done {
            return;
        }
        self.is_done = true;
        self.drop_links();
        self.pending.clear();
        self.arriving.clear();
        self.say(format!("finish {end} {is_refused}"));
    }
}
