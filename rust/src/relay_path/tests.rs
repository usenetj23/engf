use super::*;
use crate::rules::tests_late::Dice;

const EN0: u8 = 0;
const TUNNEL: u8 = 1;

#[derive(Clone, Copy)]
struct World {
    change: u64,
    has_tunnel: bool,
    session: u32,
    may_leave_outside: bool,
    denies_other: bool,
}

struct Socket {
    is_own: bool,
    is_routed: bool,
    interface: u8,
    is_ready: bool,
}

struct Flow {
    path: RelayPath,
    session: u32,
    is_routed: bool,
    is_tcp: bool,
    sockets: HashMap<u64, Socket>,
    next: u64,
    closed: Option<Action>,
    went_direct: bool,
}

impl World {
    fn judge(&self, socket: &Socket, session: u32) -> Verdict {
        if !socket.is_own && self.denies_other {
            return Verdict::Refused;
        }
        if socket.is_routed && (!self.has_tunnel || self.session != session || socket.interface != TUNNEL) {
            return Verdict::Gone;
        }
        let interface = if socket.is_ready { socket.interface } else { self.usual() };
        if interface == EN0 && !socket.is_routed && !self.may_leave_outside { Verdict::Refused } else { Verdict::Admitted }
    }

    fn usual(&self) -> u8 {
        if self.has_tunnel { TUNNEL } else { EN0 }
    }

    fn change(&mut self, dice: &mut Dice) {
        self.change += 1;
        match dice.below(3) {
            0 => {
                self.has_tunnel = !self.has_tunnel;
                self.session += u32::from(self.has_tunnel);
            }
            1 => self.may_leave_outside = !self.may_leave_outside,
            _ => self.denies_other = !self.denies_other,
        }
    }
}

impl Flow {
    fn new(world: &World, is_tcp: bool, is_routed: bool, falls_back: bool) -> Self {
        Self { path: RelayPath::new(is_tcp, is_routed, falls_back), session: world.session, is_routed, is_tcp, sockets: HashMap::new(), next: 0, closed: None, went_direct: false }
    }

    fn want(&mut self, is_own: bool, world: &mut World, dice: &mut Dice) {
        self.next += 1;
        let interface = if self.is_routed { TUNNEL } else { world.usual() };
        self.sockets.insert(self.next, Socket { is_own, is_routed: self.is_routed, interface, is_ready: false });
        self.tell(self.next, Event::Wanted { is_own, is_routed: self.is_routed, is_rewritten: false }, world, dice);
    }

    fn tell(&mut self, link: u64, event: Event, world: &mut World, dice: &mut Dice) -> Action {
        let mut event = event;
        loop {
            let step = self.path.step(link, event);
            let all = [Action::Nothing, Action::Judge, Action::Connect, Action::Go, Action::Wait, Action::GoDirect, Action::Refuse, Action::End, Action::Forget, Action::Drop, Action::ServerFailed];
            let action = all.into_iter().find(|a| *a as u8 == step.action).unwrap();
            match action {
                Action::Judge => {
                    let at = world.change;
                    let verdict = world.judge(&self.sockets[&link], self.session);
                    if dice.one_in(20) {
                        world.change(dice);
                    }
                    event = Event::Judged { verdict, at };
                    continue;
                }
                Action::GoDirect => {
                    assert!(self.is_routed && !self.went_direct);
                    (self.is_routed, self.went_direct) = (false, true);
                    self.sockets.clear();
                    if self.is_tcp {
                        self.want(true, world, dice);
                    }
                }
                Action::Refuse | Action::End => {
                    self.closed = Some(action);
                    self.sockets.clear();
                }
                Action::Forget | Action::Drop => {
                    self.sockets.remove(&link);
                }
                _ => {}
            }
            return action;
        }
    }

    fn send(&mut self, link: u64, world: &mut World, dice: &mut Dice) -> bool {
        loop {
            let before = world.change;
            match self.path.step(link, Event::Send { now: world.change }).action {
                a if a == Action::Go as u8 => {
                    let socket = &self.sockets[&link];
                    assert!(socket.is_ready && self.closed.is_none());
                    assert_eq!(world.judge(socket, self.session), Verdict::Admitted);
                    assert!(world.may_leave_outside || socket.interface == TUNNEL, "left outside the VPN");
                    return true;
                }
                a if a == Action::Judge as u8 => {
                    let verdict = world.judge(&self.sockets[&link], self.session);
                    if self.tell(link, Event::Judged { verdict, at: before }, world, dice) != Action::Go {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
}

#[test]
fn no_byte_leaves_by_a_way_that_was_not_judged_since_the_last_change() {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    let (mut sent, mut sent_after_retry, mut refused, mut ended) = (0, 0, 0, 0);
    for _ in 0..40_000 {
        let mut world = World { change: 1, has_tunnel: true, session: 1, may_leave_outside: dice.one_in(2), denies_other: false };
        let (is_tcp, is_routed, falls_back) = (dice.one_in(2), !dice.one_in(3), dice.one_in(2));
        let mut flow = Flow::new(&world, is_tcp, is_routed, falls_back);
        flow.want(true, &mut world, &mut dice);
        for _ in 0..20 {
            let mut links: Vec<u64> = flow.sockets.keys().copied().collect();
            links.sort_unstable();
            let link = if links.is_empty() { 0 } else { dice.pick(&links) };
            match dice.below(8) {
                0 | 1 => world.change(&mut dice),
                2 | 3 => {
                    let Some(socket) = flow.sockets.get_mut(&link).filter(|socket| !socket.is_ready) else { continue };
                    socket.is_ready = true;
                    socket.interface = if dice.one_in(6) { EN0 } else if socket.is_routed { TUNNEL } else { world.usual() };
                    flow.tell(link, Event::Ready, &mut world, &mut dice);
                }
                4 if dice.one_in(3) => {
                    flow.tell(link, Event::Lost, &mut world, &mut dice);
                }
                5 if !is_tcp && flow.closed.is_none() => {
                    let is_own = !flow.sockets.values().any(|socket| socket.is_own);
                    flow.want(is_own, &mut world, &mut dice);
                }
                6 if !is_tcp && flow.sockets.remove(&link).is_some() => {
                    flow.tell(link, Event::Forgotten, &mut world, &mut dice);
                }
                _ => {
                    if flow.send(link, &mut world, &mut dice) {
                        sent += 1;
                        sent_after_retry += usize::from(flow.went_direct);
                    }
                }
            }
            assert!(falls_back || !flow.went_direct, "a kill switch went directly");
        }
        refused += usize::from(flow.closed == Some(Action::Refuse));
        ended += usize::from(flow.closed == Some(Action::End));
    }
    assert!(sent > 20_000 && sent_after_retry > 1_000 && refused > 1_000 && ended > 1_000, "{sent} {sent_after_retry} {refused} {ended}");
}

const OWN: Event = Event::Wanted { is_own: true, is_routed: true, is_rewritten: false };
const DIRECT: Event = Event::Wanted { is_own: true, is_routed: false, is_rewritten: false };
const OTHER: Event = Event::Wanted { is_own: false, is_routed: true, is_rewritten: false };
const YES: Event = Event::Judged { verdict: Verdict::Admitted, at: 1 };
const NO: Event = Event::Judged { verdict: Verdict::Refused, at: 1 };
const GONE: Event = Event::Judged { verdict: Verdict::Gone, at: 1 };

fn run(path: &mut RelayPath, events: &[(u64, Event)]) -> Vec<u8> {
    events.iter().map(|(link, event)| path.step(*link, *event).action).collect()
}

fn codes(actions: &[Action]) -> Vec<u8> {
    actions.iter().map(|action| *action as u8).collect()
}

#[test]
fn an_open_flow_does_not_go_on_beside_its_vpn() {
    let mut path = RelayPath::new(false, true, true);
    let opened = [(1, OWN), (1, YES), (1, Event::Ready), (1, YES), (1, Event::Send { now: 1 })];
    assert_eq!(run(&mut path, &opened), codes(&[Action::Judge, Action::Connect, Action::Judge, Action::Go, Action::Go]));
    assert_eq!(run(&mut path, &[(1, Event::Send { now: 2 }), (1, GONE), (2, DIRECT)]), codes(&[Action::Judge, Action::End, Action::Nothing]));
    let mut path = RelayPath::new(false, true, true);
    run(&mut path, &opened);
    assert_eq!(run(&mut path, &[(1, Event::Lost), (2, DIRECT), (2, NO), (3, DIRECT)]), codes(&[Action::GoDirect, Action::Judge, Action::Refuse, Action::Nothing]));
}

#[test]
fn a_connection_that_never_opened_tries_directly_only_when_that_is_allowed() {
    for (lost, falls_back) in [(vec![(1, Event::Lost)], true), (vec![(1, Event::Ready), (1, GONE)], true), (vec![(1, Event::Ready), (1, NO)], true), (vec![(1, Event::Lost)], false)] {
        let mut path = RelayPath::new(true, true, falls_back);
        run(&mut path, &[(1, OWN), (1, YES)]);
        let last = run(&mut path, &lost).pop().unwrap();
        assert_eq!(last, if falls_back { Action::GoDirect } else { Action::Refuse } as u8);
        let direct = run(&mut path, &[(2, DIRECT), (2, YES), (2, Event::Ready), (2, NO)]);
        assert_eq!(direct, codes(&if falls_back { [Action::Judge, Action::Connect, Action::Judge, Action::Refuse] } else { [Action::Nothing; 4] }));
    }
}

#[test]
fn a_relay_without_a_route_is_judged_each_time() {
    let mut path = RelayPath::new(false, false, false);
    assert_eq!(run(&mut path, &[(1, DIRECT), (1, YES), (1, Event::Send { now: 1 }), (1, Event::Ready), (1, YES)]), codes(&[Action::Judge, Action::Connect, Action::Wait, Action::Judge, Action::Go]));
    assert_eq!(run(&mut path, &[(1, Event::Lost), (2, DIRECT), (2, NO)]), codes(&[Action::Forget, Action::Judge, Action::Refuse]));
}

#[test]
fn one_destination_does_not_end_the_others() {
    let mut path = RelayPath::new(false, true, false);
    run(&mut path, &[(1, OWN), (1, YES), (1, Event::Ready), (1, YES)]);
    assert_eq!(run(&mut path, &[(2, OTHER), (2, NO), (1, Event::Send { now: 1 })]), codes(&[Action::Judge, Action::Drop, Action::Go]));
    let moved = Event::Judged { verdict: Verdict::Moved, at: 1 };
    let rewritten = Event::Wanted { is_own: false, is_routed: true, is_rewritten: true };
    assert_eq!(run(&mut path, &[(3, OTHER), (3, moved), (4, rewritten), (4, YES), (4, Event::Lost), (1, Event::Send { now: 1 })]),
               codes(&[Action::Judge, Action::Forget, Action::Judge, Action::Connect, Action::ServerFailed, Action::Go]));
    assert_eq!(run(&mut path, &[(5, OTHER), (5, GONE)]), codes(&[Action::Judge, Action::Refuse]));
}

#[test]
fn a_number_is_used_once_and_a_route_given_up_stays_so() {
    assert_eq!(run(&mut RelayPath::new(true, true, true), &[(1, OWN), (1, OWN)]), codes(&[Action::Judge, Action::Refuse]));
    assert_eq!(run(&mut RelayPath::new(true, true, true), &[(1, OWN), (1, GONE), (2, OWN)]), codes(&[Action::Judge, Action::GoDirect, Action::Refuse]));
    assert_eq!(run(&mut RelayPath::new(true, true, true), &[(7, Event::Ready), (7, YES), (7, Event::Send { now: 1 })]), codes(&[Action::Nothing; 3]));
}

#[test]
fn a_flow_the_rules_treat_otherwise_ends() {
    let stale = Event::Judged { verdict: Verdict::Stale, at: 2 };
    for (is_tcp, first) in [(true, OWN), (false, DIRECT)] {
        let mut path = RelayPath::new(is_tcp, first == OWN, true);
        run(&mut path, &[(1, first), (1, YES), (1, Event::Ready), (1, YES)]);
        assert_eq!(run(&mut path, &[(1, Event::Send { now: 2 }), (1, stale), (2, DIRECT)]), codes(&[Action::Judge, Action::End, Action::Nothing]));
    }
}

#[test]
fn what_is_lost_ends_only_what_it_must() {
    let mut open = RelayPath::new(true, true, true);
    run(&mut open, &[(1, OWN), (1, YES), (1, Event::Ready), (1, YES)]);
    assert_eq!(run(&mut open, &[(1, Event::Lost)]), codes(&[Action::End]));
    assert_eq!(run(&mut RelayPath::new(true, false, false), &[(1, DIRECT), (1, YES), (1, Event::Lost)]).pop(), Some(Action::End as u8));
    let mut path = RelayPath::new(false, true, true);
    run(&mut path, &[(1, OWN), (1, YES), (1, Event::Ready), (1, YES), (2, OTHER), (2, YES)]);
    assert_eq!(run(&mut path, &[(2, Event::Lost), (1, Event::Send { now: 1 })]), codes(&[Action::GoDirect, Action::Nothing]));
}

#[test]
fn a_judgement_without_an_interface_lets_nothing_go() {
    let mut path = RelayPath::new(true, true, false);
    assert_eq!(run(&mut path, &[(1, OWN), (1, YES), (1, YES), (1, Event::Send { now: 1 }), (1, Event::Ready)]),
               codes(&[Action::Judge, Action::Connect, Action::Nothing, Action::Wait, Action::Judge]));
}
