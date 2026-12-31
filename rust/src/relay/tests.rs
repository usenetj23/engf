
use super::old::{Old, State};
use super::*;
use crate::rules::tests_late::Dice;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub struct Asked {
    pub to: u32,
    pub leads: Leads,
    pub is_routed: bool,
    pub is_active: bool,
}

pub struct World {
    pub time: f64,
    pub change: u64,
    pub limiter: Arc<Limiter>,
    seed: u64,
    asked: u64,
    questions: Vec<(u32, u8)>,
    is_route_up: bool,
    may_go_directly: bool,
    is_stale: bool,
    denied: u32,
    rewritten: u32,
    falls_back: u32,
    failures: u64,
    calm: usize,
}

impl World {
    fn new(seed: u64) -> Self {
        let all = Dice(seed).below(2) == 0;
        Self { time: 1_000.0, change: 1, limiter: Arc::default(), seed, asked: 0, questions: Vec::new(), is_route_up: true, may_go_directly: all, is_stale: false, denied: 0, rewritten: !0, falls_back: 0b1010_1010, failures: 9, calm: 1 }
    }

    fn bit(mask: u32, to: u32) -> bool {
        mask >> (to % 32) & 1 == 1
    }

    fn verdict(&self, asked: Asked) -> Verdict {
        if self.is_stale {
            return Verdict::Stale;
        }
        if asked.to != OWN && Self::bit(self.denied, asked.to) {
            return if asked.is_active && asked.to.is_multiple_of(2) { Verdict::Moved } else { Verdict::Refused };
        }
        if asked.is_routed && !self.is_route_up {
            return Verdict::Gone;
        }
        if asked.leads != Leads::OtherServer && !asked.is_routed && !self.may_go_directly { Verdict::Refused } else { Verdict::Admitted }
    }

    pub fn judge(&mut self, asked: Asked) -> Verdict {
        let verdict = self.verdict(asked);
        self.questions.push((asked.to, verdict as u8));
        self.asked += 1;
        let mut dice = Dice((self.seed ^ self.asked.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1);
        dice.below(7);
        if dice.one_in(12 * self.calm) {
            self.alter(dice.below(5), dice.below(32));
        }
        verdict
    }

    fn alter(&mut self, what: usize, which: usize) {
        self.change += 1;
        let bit = 1_u32 << which.min(6);
        match what {
            0 => self.is_route_up = !self.is_route_up,
            1 => self.may_go_directly = !self.may_go_directly,
            2 => self.denied ^= bit,
            3 => self.rewritten ^= bit,
            _ => self.falls_back ^= bit,
        }
    }

    pub fn look(&mut self, to: u32) -> bool {
        self.asked += 1;
        self.questions.push((to, 10));
        Self::bit(self.rewritten, to)
    }

    pub fn fallback(&mut self, to: u32) -> bool {
        self.asked += 1;
        self.questions.push((to, 11));
        Self::bit(self.falls_back, to)
    }

    pub fn fails_to_connect(&self, link: u64, is_routed: bool) -> bool {
        is_routed && (self.seed ^ link.wrapping_mul(0x9E37_79B9)).is_multiple_of(self.failures)
    }
}

struct Proxy {
    relay: Relay,
    world: World,
    log: Vec<String>,
    turns: VecDeque<(Part, u64, u32)>,
    pauses: Vec<(f64, Part, u64, u32)>,
    links: BTreeMap<u64, Asked>,
    gone: Vec<(u64, u32)>,
    waits: Waits,
    receiving: Vec<(u64, u32)>,
    held: Vec<u32>,
    delivering: Vec<(u64, u32)>,
    batch: usize,
    has_batch: bool,
    sent: usize,
    is_done: bool,
    seen: BTreeMap<u8, usize>,
    has_start_limits: bool,
}

#[derive(Default)]
struct Waits {
    opening: bool,
    app: bool,
    server: bool,
    sending: bool,
    writing: bool,
    reading: bool,
    held: bool,
    in_flight: usize,
}

impl Proxy {
    fn new(setup: Setup, world: World) -> Self {
        let mut proxy = Self {
            relay: Relay::new(setup), world, log: Vec::new(), turns: VecDeque::new(), pauses: Vec::new(), links: BTreeMap::new(), gone: Vec::new(), waits: Waits::default(),
            receiving: Vec::new(), held: Vec::new(), delivering: Vec::new(), batch: 0, has_batch: false, sent: 0, is_done: false, seen: BTreeMap::new(), has_start_limits: false,
        };
        proxy.pump();
        proxy
    }

    fn now(&self) -> Now {
        Now { time: self.world.time, change: self.world.change }
    }

    fn tell(&mut self, event: Event) {
        self.relay.tell(event, self.now());
        self.pump();
    }

    fn pump(&mut self) {
        loop {
            let op = self.relay.next(self.now());
            if op.kind == Kind::Nothing {
                return;
            }
            self.run(op);
        }
    }

    fn answer(&mut self, event: Event) {
        self.relay.tell(event, self.now());
    }

    fn may_send(&self, link: u64) {
        let asked = Asked { is_active: true, ..self.links[&link] };
        assert_eq!(self.world.verdict(asked), Verdict::Admitted, "sent by a way not judged since the last change");
    }

    fn run(&mut self, op: Op) {
        *self.seen.entry(op.kind as u8).or_default() += 1;
        assert!(!self.is_done, "{:?} after the end", op.kind);
        let part = [Part::Start, Part::Up, Part::Down, Part::Batch, Part::Arrival, Part::Held, Part::Grace, Part::Ready][usize::from(op.part)];
        let link = (op.link, op.to);
        match op.kind {
            Kind::Nothing => {}
            Kind::TakeTurn => {
                self.log.push(format!("turn {part:?} {}", op.link));
                self.turns.push_back((part, op.link, op.to));
            }
            Kind::Pause if part == Part::Ready && !self.has_start_limits => {}
            Kind::Pause => {
                self.log.push(format!("pause {part:?} {} {}", op.link, op.seconds));
                self.pauses.push((self.world.time + op.seconds, part, op.link, op.to));
            }
            Kind::Judge => {
                let verdict = self.world.judge(Asked { to: op.to, leads: op.leads, is_routed: op.is_routed, is_active: op.flag });
                self.answer(Event::Judged(verdict));
            }
            Kind::Look => {
                let is_other = self.world.look(op.to);
                self.answer(Event::Looked(is_other));
            }
            Kind::AskFallback => {
                let is_direct = self.world.fallback(op.to);
                self.answer(Event::Fallback(is_direct));
            }
            Kind::Connect => {
                self.log.push(format!("connect {} to {} {:?} {} {}", op.link, op.to, op.leads, op.is_routed, op.flag));
                if self.world.fails_to_connect(op.link, op.is_routed) {
                    return self.answer(Event::Failed { link: op.link, to: op.to });
                }
                assert!(self.links.insert(op.link, Asked { to: op.to, leads: op.leads, is_routed: op.is_routed, is_active: false }).is_none());
            }
            Kind::Close => {
                if op.count != 0 {
                    self.held.retain(|to| *to != op.to);
                }
                if self.links.remove(&op.link).is_some() {
                    self.log.push(format!("close {}", op.link));
                    self.gone.push(link);
                }
            }
            Kind::GoDirect => {
                self.log.push(format!("direct {}", op.flag));
                self.gone.extend(std::mem::take(&mut self.links).into_iter().map(|(number, asked)| (number, asked.to)));
            }
            Kind::Report => self.log.push(format!("report {}", op.link)),
            Kind::KeepPort => self.log.push(format!("port {}", op.link)),
            Kind::Open => {
                self.waits.opening = true;
                self.log.push("open".into());
            }
            Kind::ReadApp => {
                self.waits.app = true;
                self.log.push("readApp".into());
            }
            Kind::ReadServer => {
                self.waits.server = true;
                self.log.push(format!("readServer {}", op.count));
            }
            Kind::SendChunk => {
                self.may_send(op.link);
                self.waits.sending = true;
                self.log.push("chunk".into());
            }
            Kind::EndSending => {
                self.may_send(op.link);
                self.log.push("endSending".into());
            }
            Kind::WriteChunk => {
                self.waits.writing = true;
                self.log.push("write".into());
            }
            Kind::EndWriting => self.log.push("endWriting".into()),
            Kind::ReadDatagrams => {
                if std::mem::take(&mut self.has_batch) {
                    self.log.push("batch done".into());
                }
                self.waits.reading = true;
                self.log.push("read".into());
            }
            Kind::SendDatagram => {
                self.may_send(op.link);
                assert!(usize::try_from(op.count).unwrap() < self.batch);
                self.waits.in_flight += 1;
                self.sent += 1;
                self.log.push(format!("send {} {}", op.count, op.link));
            }
            Kind::TooMany => self.log.push(format!("too many {}", op.to)),
            Kind::Receive => {
                self.receiving.push(link);
                self.log.push(format!("receive {}", op.link));
            }
            Kind::Hold => {
                self.held.push(op.to);
                self.log.push(format!("hold {}", op.link));
            }
            Kind::Deliver => {
                self.delivering.push(link);
                self.log.push(format!("deliver {}", op.link));
            }
            Kind::DeliverHeld => {
                self.waits.held = true;
                let to: Vec<u32> = self.held.drain(..usize::try_from(op.count).unwrap()).collect();
                self.log.push(format!("deliver held {to:?}"));
            }
            Kind::Finish => {
                let end = [End::Quiet, End::Unreachable, End::Lost, End::Refused, End::Stale][usize::from(op.part)];
                self.is_done = true;
                self.log.push(format!("finish {end:?} {}", op.flag));
            }
        }
    }
}

struct Pair {
    new: Proxy,
    old: Old,
    world: World,
}

fn setup(is_tcp: bool, target: Target, falls_back: bool, rate: Option<i64>, limiter: &Arc<Limiter>) -> Setup {
    Setup { is_tcp, target, falls_back, down: rate, up: rate, app: b"app"[..].into(), limiter: limiter.clone() }
}

impl Pair {
    fn new(dice: &mut Dice, is_crowd: bool) -> Self {
        let seed = dice.0;
        let (is_tcp, target) = (dice.one_in(3), dice.pick(&[Target::Direct, Target::Interface, Target::Proxy, Target::OtherServer]));
        let (falls_back, rate) = (dice.below(2) == 0, dice.pick(&[None, None, Some(20_000), Some(1_000_000)]));
        let (is_tcp, rate) = (is_tcp && !is_crowd, rate.filter(|_| !is_crowd));
        let (ours, theirs) = (World::new(seed), World::new(seed));
        let old = Old::new(setup(is_tcp, target, falls_back, rate, &theirs.limiter));
        Self { new: Proxy::new(setup(is_tcp, target, falls_back, rate, &ours.limiter), ours), old, world: theirs }
    }

    fn compare(&mut self) {
        let (ours, theirs) = (std::mem::take(&mut self.new.log), std::mem::take(&mut self.old.log));
        assert_eq!(ours, theirs);
        assert_eq!(std::mem::take(&mut self.new.world.questions), std::mem::take(&mut self.world.questions), "{ours:?}");
        assert_eq!((self.new.is_done, self.new.world.change), (self.old.is_done, self.world.change));
    }

    #[allow(clippy::too_many_lines)]
    fn step(&mut self, dice: &mut Dice, destinations: usize) {
        let Self { new, old, world } = self;
        let pass = dice.pick(&[0.0, 0.0, 0.001, 0.02, 0.3, 2.0, 5.0, 40.0]);
        let calm = world.calm;
        let pass = if calm > 100 { pass / 10_000.0 } else if pass > 2.0 && dice.below(4) != 0 { 0.0 } else { pass };
        (new.world.time, world.time) = (new.world.time + pass, world.time + pass);
        let bytes = i64::try_from(dice.pick(&[1, 100, 1_350, 9_000, 65_000])).unwrap();
        match dice.below(16) {
            0..=3 if !new.turns.is_empty() => {
                let (part, link, to) = new.turns.pop_front().unwrap();
                new.has_batch |= part == Part::Batch;
                new.tell(Event::Turn { part, link, to });
                old.turned(world, part, link);
            }
            4 => {
                let Some(place) = new.pauses.iter().position(|one| one.0 <= new.world.time) else { return };
                let (_, part, link, to) = new.pauses.swap_remove(place);
                new.tell(Event::Woke { part, link, to });
                old.woke(world, part, link);
            }
            5..=7 => {
                let mut links: Vec<(u64, u32)> = new.links.iter().map(|(number, asked)| (*number, asked.to)).collect();
                if dice.one_in(8) {
                    links.clone_from(&new.gone);
                }
                if calm > 9 && dice.below(4) != 0 {
                    links.drain(..links.len().saturating_sub(12));
                }
                if links.is_empty() {
                    return;
                }
                let (link, to) = dice.pick(&links);
                let among = if dice.one_in(calm) { 12 } else { 1_000 };
                match dice.below(among) {
                    0 => {
                        new.tell(Event::Preparing { link, to });
                        old.changed(world, link, State::Preparing, false);
                    }
                    1 => {
                        let is_refusal = dice.one_in(3);
                        new.tell(Event::Waiting { link, to, is_refusal });
                        old.changed(world, link, State::Waiting, is_refusal);
                    }
                    2 => {
                        new.tell(Event::Failed { link, to });
                        old.failed(world, link);
                    }
                    3 => {
                        new.tell(Event::PathMoved { link, to });
                        old.path_moved(world, link);
                    }
                    _ => {
                        new.tell(Event::Ready { link, to });
                        old.changed(world, link, State::Ready, false);
                    }
                }
            }
            8 if dice.one_in(3 * calm) => {
                let (what, which) = (dice.below(5), dice.below(32));
                new.world.alter(what, which);
                world.alter(what, which);
                if dice.below(3) != 0 {
                    let is_kept = !dice.one_in(40 * calm);
                    new.tell(Event::Changed { is_kept });
                    old.recheck(world, is_kept);
                }
            }
            9 if new.waits.opening => {
                new.waits.opening = false;
                let is_ok = !dice.one_in(30 * calm);
                new.tell(Event::Opened { is_ok });
                old.flow_opened(world, is_ok);
            }
            10 if new.waits.app => {
                new.waits.app = false;
                let bytes = if dice.one_in(10) { 0 } else { bytes };
                new.tell(Event::AppRead { bytes });
                old.app_read(world, bytes);
            }
            10 if new.waits.reading => {
                new.waits.reading = false;
                let count = if dice.one_in(60 * calm) { 0 } else { dice.below(12) + 1 };
                let read: Vec<(u32, i64)> = (0..count).map(|_| (u32::try_from(dice.below(destinations)).unwrap(), bytes)).collect();
                new.batch = count;
                new.relay.read_out(read.iter().copied(), new.now());
                new.pump();
                old.received(world, &read);
            }
            11 if new.waits.server => {
                new.waits.server = false;
                let (bytes, is_last, is_failed) = (if dice.one_in(8) { 0 } else { bytes }, dice.one_in(10), dice.one_in(40 * calm));
                new.tell(Event::ServerRead { bytes, is_last, is_failed });
                old.server_read(world, bytes, is_last, is_failed);
            }
            11 | 12 if new.waits.in_flight > 0 => {
                new.waits.in_flight -= 1;
                new.tell(Event::DatagramSent);
                old.datagram_sent();
            }
            12 if new.waits.sending => {
                new.waits.sending = false;
                let is_ok = !dice.one_in(40 * calm);
                new.tell(Event::Sent { is_ok });
                old.sent(is_ok);
            }
            13 if new.waits.writing => {
                new.waits.writing = false;
                let is_ok = !dice.one_in(40 * calm);
                new.tell(Event::Written { is_ok });
                old.written(is_ok);
            }
            13 | 14 if !new.receiving.is_empty() => {
                let (link, to) = new.receiving.swap_remove(dice.below(new.receiving.len()));
                let bytes = if dice.one_in(30 * calm) { -1 } else if dice.one_in(10) { 0 } else { bytes };
                new.tell(Event::Arrived { link, to, bytes });
                old.arrived(world, link, bytes);
            }
            15 if new.waits.held => {
                new.waits.held = false;
                let is_ok = !dice.one_in(60 * calm);
                new.tell(Event::HeldDelivered { is_ok });
                old.held_delivered(world, is_ok);
            }
            15 if !new.delivering.is_empty() => {
                let (link, to) = new.delivering.remove(0);
                let is_ok = !dice.one_in(60 * calm);
                new.tell(Event::Delivered { link, to, is_ok });
                old.delivered(link, is_ok);
            }
            14 if dice.one_in(400 * calm) => {
                new.tell(Event::Ended);
                old.end();
            }
            _ => {}
        }
        self.compare();
    }
}

#[test]
fn everything_goes_as_before() {
    let mut dice = Dice(std::env::var("ENGF_SEED").ok().and_then(|seed| seed.parse().ok()).unwrap_or(0x5EED_2E2E_2E2E));
    let (mut seen, mut sent) = (BTreeMap::<u8, usize>::new(), 0);
    for round in 0..std::env::var("ENGF_ROUNDS").ok().and_then(|rounds| rounds.parse().ok()).unwrap_or(3_000) {
        let destinations = if round % 25 == 0 { 400 } else { 7 };
        let mut pair = Pair::new(&mut dice, destinations > 7);
        let calm = if destinations > 7 { 1_000 } else { dice.pick(&[1, 4, 40]) };
        (pair.world.calm, pair.new.world.calm) = (calm, calm);
        if calm > 1 {
            (pair.world.failures, pair.new.world.failures) = (u64::MAX, u64::MAX);
        }
        if calm == 1_000 {
            (pair.world.may_go_directly, pair.new.world.may_go_directly) = (true, true);
        }
        pair.compare();
        for _ in 0..if destinations > 7 { 12_000 } else { 300 } {
            pair.step(&mut dice, destinations);
        }
        sent += pair.new.sent;
        for (kind, count) in pair.new.seen {
            *seen.entry(kind).or_default() += count;
        }
    }
    let missing: Vec<u8> = (1..=Kind::Finish as u8).filter(|kind| !seen.contains_key(kind)).collect();
    assert!(missing.is_empty() && sent > 50_000, "never seen: {missing:?}, sent {sent}, {seen:?}");
}


fn proxy(is_tcp: bool, target: Target, falls_back: bool, rate: Option<i64>) -> Proxy {
    let world = World { may_go_directly: true, calm: usize::MAX / 16, failures: u64::MAX, ..World::new(1) };
    let limiter = world.limiter.clone();
    let mut proxy = Proxy::new(setup(is_tcp, target, falls_back, rate, &limiter), world);
    proxy.has_start_limits = true;
    proxy.go_on();
    proxy
}

impl Proxy {
    fn go_on(&mut self) {
        while let Some((part, link, to)) = self.turns.pop_front() {
            self.has_batch |= part == Part::Batch;
            self.tell(Event::Turn { part, link, to });
        }
    }

    fn did(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    fn pass(&mut self, seconds: f64) {
        self.world.time += seconds;
        while let Some(place) = self.pauses.iter().position(|one| one.0 <= self.world.time) {
            let (_, part, link, to) = self.pauses.remove(place);
            self.tell(Event::Woke { part, link, to });
        }
    }

    fn read(&mut self, datagrams: &[u32]) {
        self.batch = datagrams.len();
        self.relay.read_out(datagrams.iter().map(|to| (*to, 100)), self.now());
        self.pump();
        self.go_on();
    }

    fn has(&self, what: &str) -> bool {
        self.log.iter().any(|line| line.starts_with(what))
    }
}

#[test]
fn a_destination_that_does_not_become_ready_holds_up_no_other_for_long() {
    let mut proxy = proxy(false, Target::Direct, false, None);
    proxy.tell(Event::Opened { is_ok: true });
    proxy.read(&[1, 2, 1]);
    assert!(proxy.has("connect 1 to 0") && !proxy.has("connect 2"));
    proxy.pass(4.9);
    assert!(!proxy.has("close"));
    proxy.did();
    proxy.pass(0.1);
    assert_eq!(proxy.did(), ["close 1", "connect 2 to 1 Itself false false", "pause Ready 2 5"]);
    proxy.tell(Event::Ready { link: 2, to: 1 });
    assert_eq!(proxy.sent, 2);
    proxy.pass(6.0);
    assert!(!proxy.has("close 2"));
}

#[test]
fn a_route_that_does_not_become_ready_is_not_there() {
    for (target, falls_back, limit) in [(Target::Interface, true, 5.0), (Target::OtherServer, true, 5.0), (Target::Interface, false, 5.0)] {
        let mut proxy = proxy(false, target, falls_back, None);
        proxy.pass(limit - 0.1);
        proxy.did();
        proxy.pass(0.1);
        assert_eq!(proxy.did().first().unwrap(), if falls_back { "direct false" } else { "finish Refused false" });
    }
    for (target, limit) in [(Target::Proxy, 120.0), (Target::OtherServer, 30.0)] {
        for falls_back in [true, false] {
            let mut proxy = proxy(true, target, falls_back, None);
            proxy.pass(limit - 0.1);
            assert!(!proxy.is_done && !proxy.has("direct"));
            proxy.did();
            proxy.pass(0.1);
            assert_eq!(proxy.did().first().unwrap(), if falls_back { "direct false" } else { "finish Refused false" });
        }
    }
    for target in [Target::Direct, Target::Interface] {
        let mut proxy = proxy(true, target, true, None);
        proxy.pass(1_000.0);
        assert!(proxy.pauses.is_empty() && !proxy.is_done && !proxy.has("direct"));
    }
}

#[test]
fn an_open_connection_has_no_time_limit() {
    let mut proxy = proxy(true, Target::Proxy, true, None);
    proxy.tell(Event::Ready { link: 1, to: OWN });
    proxy.tell(Event::Opened { is_ok: true });
    proxy.tell(Event::Waiting { link: 1, to: OWN, is_refusal: true });
    proxy.pass(100.0);
    assert!(!proxy.is_done && !proxy.has("direct"));
    proxy.tell(Event::AppRead { bytes: 0 });
    proxy.pass(100_000.0);
    assert!(proxy.has("endSending") && !proxy.is_done);
    proxy.tell(Event::ServerRead { bytes: 0, is_last: true, is_failed: false });
    assert_eq!(proxy.did().last().unwrap(), "finish Quiet false");
}

#[test]
fn a_flow_that_ends_while_a_new_destination_is_judged_ends_quietly() {
    let mut proxy = proxy(false, Target::Interface, false, None);
    proxy.tell(Event::Ready { link: 1, to: OWN });
    proxy.tell(Event::Opened { is_ok: true });
    proxy.world.is_route_up = false;
    proxy.world.change += 1;
    proxy.did();
    proxy.read(&[1]);
    assert_eq!(proxy.did().last().unwrap(), "finish Refused false");
}

#[test]
fn a_change_between_two_datagrams_is_seen() {
    let mut relay = proxy(false, Target::Direct, false, None);
    relay.tell(Event::Ready { link: 1, to: OWN });
    relay.tell(Event::Opened { is_ok: true });
    relay.batch = 2;
    relay.relay.read_out([(OWN, 1), (OWN, 1)].into_iter(), relay.now());
    relay.pump();
    relay.turns.clear();
    relay.relay.tell(Event::Turn { part: Part::Batch, link: 0, to: OWN }, relay.now());
    let kinds: Vec<Kind> = [1, 1, 2].map(|change| relay.relay.next(Now { time: 1_000.0, change }).kind).into();
    assert_eq!(kinds, [Kind::SendDatagram, Kind::SendDatagram, Kind::Nothing]);
    relay.relay.tell(Event::DatagramSent, relay.now());
    relay.relay.tell(Event::DatagramSent, relay.now());
    assert_eq!(relay.relay.next(relay.now()).kind, Kind::ReadDatagrams);
    relay.relay.read_out([(OWN, 1), (OWN, 1)].into_iter(), relay.now());
    assert_eq!(relay.relay.next(relay.now()).kind, Kind::TakeTurn);
    relay.relay.tell(Event::Turn { part: Part::Batch, link: 0, to: OWN }, relay.now());
    assert_eq!([2, 3].map(|change| relay.relay.next(Now { time: 1_000.0, change }).kind), [Kind::Judge, Kind::Finish]);
}

#[test]
fn a_question_without_an_answer_lets_nothing_out() {
    let limiter = Arc::default();
    let now = Now { time: 0.0, change: 0 };
    for (target, kind) in [(Target::Direct, Kind::Judge), (Target::OtherServer, Kind::Look)] {
        let mut relay = Relay::new(setup(false, target, true, None, &limiter));
        assert_eq!(relay.next(now).kind, Kind::TakeTurn);
        relay.tell(Event::Turn { part: Part::Start, link: 0, to: OWN }, now);
        assert_eq!(relay.next(now).kind, kind);
        let end = relay.next(now);
        assert_eq!((end.kind, end.part), (Kind::Finish, End::Refused as u8));
        assert_eq!(relay.next(now).kind, Kind::Nothing);
        let mut relay = Relay::new(setup(false, target, true, None, &limiter));
        relay.next(now);
        relay.tell(Event::Turn { part: Part::Start, link: 0, to: OWN }, now);
        relay.next(now);
        relay.tell(Event::Fallback(true), now);
        assert_eq!(relay.next(now).kind, Kind::Finish);
    }
}

#[test]
fn a_number_is_known_as_long_as_it_is_used() {
    let mut proxy = proxy(false, Target::Direct, false, None);
    proxy.tell(Event::Opened { is_ok: true });
    proxy.read(&[1, 2]);
    assert!([0, 1, 2].map(|to| proxy.relay.knows(to)).iter().all(|known| *known) && !proxy.relay.knows(3));
    proxy.world.denied = 0b10;
    proxy.tell(Event::Ready { link: 1, to: OWN });
    proxy.tell(Event::Ready { link: 2, to: 2 });
    assert!(proxy.relay.knows(1) && proxy.relay.knows(2));
    proxy.tell(Event::Changed { is_kept: true });
    assert!(!proxy.relay.knows(1) && proxy.relay.knows(2));
}

#[test]
fn what_is_remembered_about_a_destination_runs_out() {
    let mut memory = Memory::default();
    let full = u32::try_from(datagrams::MOST_DESTINATIONS).unwrap();
    assert!(memory.note(true, 0, 0.0));
    assert!((1..full).all(|to| memory.note(false, to, 30.0)));
    assert_eq!([59.0, 60.0, -1.0].map(|now| memory.is_refused(0, now)), [Some(true), None, None]);
    assert!(!memory.note(false, full, 59.0) && !memory.knows(full), "full");
    assert!(memory.note(true, 1, 59.0), "one that is there can change");
    assert!(memory.note(false, full, 61.0) && !memory.knows(0), "what ran out makes room");
    memory.forget_all();
    assert_eq!(memory.is_refused(1, 61.0), None);
}

#[test]
fn a_read_of_which_nothing_is_kept_does_not_spin() {
    let mut proxy = proxy(false, Target::Direct, false, Some(1_000));
    proxy.tell(Event::Ready { link: 1, to: OWN });
    proxy.tell(Event::Opened { is_ok: true });
    let app = setup(false, Target::Direct, false, None, &proxy.world.limiter).app;
    while proxy.world.limiter.datagram_delay(&app, true, 1_000, Some(1_000), proxy.world.time).is_some() {}
    proxy.did();
    proxy.read(&[OWN, OWN]);
    assert_eq!((proxy.did(), proxy.sent), (vec!["pause Batch 0 0.05".to_owned()], 0));
    proxy.pass(0.05);
    proxy.go_on();
    assert_eq!((proxy.did().last().unwrap().as_str(), proxy.sent), ("read", 0));
}

#[test]
fn a_destination_that_hangs_is_left_alone_for_a_while() {
    let mut proxy = proxy(false, Target::Direct, false, None);
    proxy.tell(Event::Ready { link: 1, to: OWN });
    proxy.tell(Event::Opened { is_ok: true });
    proxy.read(&[5, OWN]);
    assert!(proxy.sent == 1 && proxy.has("connect 2 to 5"));
    proxy.tell(Event::DatagramSent);
    proxy.did();
    proxy.pass(5.0);
    assert_eq!(proxy.did(), ["close 2", "batch done", "read"]);
    for sent in 2..=30 {
        proxy.pass(1.0);
        proxy.read(&[5, OWN, 5]);
        proxy.tell(Event::DatagramSent);
        assert_eq!((proxy.sent, proxy.has("connect")), (sent, false), "its datagrams are dropped and hold up nothing");
    }
    proxy.pass(1.0);
    proxy.read(&[5]);
    assert!(proxy.has("connect 3 to 5"), "then it is tried again");
    proxy.pass(5.0);
    proxy.did();
    proxy.tell(Event::Changed { is_kept: true });
    proxy.read(&[5]);
    assert!(proxy.has("connect 4 to 5"));
    proxy.tell(Event::Failed { link: 4, to: 5 });
    proxy.read(&[5]);
    assert!(proxy.has("connect 5 to 5"));
}

#[test]
fn the_limit_of_a_start_ends_with_it() {
    for (is_tcp, target, limit) in [(false, Target::Direct, 5.0), (false, Target::Interface, 5.0), (true, Target::Proxy, 120.0), (true, Target::OtherServer, 30.0)] {
        let mut proxy = proxy(is_tcp, target, true, None);
        proxy.pass(limit - 1.0);
        proxy.tell(Event::Ready { link: 1, to: OWN });
        proxy.tell(Event::Preparing { link: 1, to: OWN });
        proxy.did();
        proxy.pass(1.0);
        assert!(proxy.did().is_empty() && proxy.pauses.is_empty());
    }
}

#[test]
fn a_wait_does_not_lengthen_a_start() {
    for (target, limit) in [(Target::Proxy, 120.0), (Target::OtherServer, 30.0)] {
        let mut proxy = proxy(true, target, true, None);
        proxy.pass(limit - 1.0);
        proxy.tell(Event::Waiting { link: 1, to: OWN, is_refusal: false });
        proxy.did();
        proxy.pass(1.0);
        assert_eq!(proxy.did().first().unwrap(), "direct false");
    }
}

#[test]
fn a_last_chunk_with_a_failure_ends_the_flow() {
    for bytes in [0, 100] {
        let mut proxy = proxy(true, Target::Direct, false, None);
        proxy.tell(Event::Ready { link: 1, to: OWN });
        proxy.tell(Event::Opened { is_ok: true });
        proxy.did();
        proxy.tell(Event::ServerRead { bytes, is_last: true, is_failed: true });
        proxy.go_on();
        if bytes > 0 {
            assert_eq!(proxy.did(), ["turn Down 0", "write"]);
            proxy.tell(Event::Written { is_ok: true });
        }
        assert_eq!(proxy.did(), ["finish Quiet false"]);
    }
}

#[test]
fn what_ends_while_datagrams_wait_takes_only_its_own() {
    let waiting = || {
        let mut proxy = proxy(false, Target::Direct, false, None);
        proxy.tell(Event::Ready { link: 1, to: OWN });
        proxy.tell(Event::Opened { is_ok: true });
        proxy.read(&[2, 3, 2, 4, 3]);
        assert!(proxy.sent == 0 && proxy.links.len() == 4);
        proxy.did();
        proxy
    };
    let mut lost = waiting();
    lost.tell(Event::Failed { link: 2, to: 2 });
    assert_eq!(lost.did(), ["close 2"]);
    lost.tell(Event::Ready { link: 3, to: 3 });
    lost.tell(Event::Ready { link: 4, to: 4 });
    let sent: Vec<String> = lost.did().into_iter().filter(|line| line.starts_with("send")).collect();
    assert_eq!(sent, ["send 1 3", "send 4 3", "send 3 4"], "the others, each once and in order");

    let mut refused = waiting();
    refused.world.denied = 1 << 2;
    refused.world.change += 1;
    refused.tell(Event::Changed { is_kept: true });
    refused.tell(Event::Ready { link: 3, to: 3 });
    assert_eq!(refused.sent, 2);
    let mut stale = waiting();
    stale.world.is_stale = true;
    stale.world.change += 1;
    stale.tell(Event::Ready { link: 3, to: 3 });
    assert!(stale.is_done && stale.sent == 0);

    for end in [Event::Ended, Event::Changed { is_kept: false }, Event::HeldDelivered { is_ok: false }] {
        let mut proxy = waiting();
        proxy.tell(end);
        assert!(proxy.is_done && proxy.sent == 0);
        for event in [Event::Ready { link: 3, to: 3 }, Event::Failed { link: 2, to: 2 }, Event::DatagramSent, Event::Judged(Verdict::Admitted)] {
            proxy.tell(event);
        }
    }
}
