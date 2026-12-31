
use super::connection::Ask;
use super::samples::*;
use super::*;
use crate::wire::Text;

const EXPRESSIONS: u32 = 3;
pub const LATE: u8 = 2;

pub struct Answers(pub [u8; 6]);

impl Ask for Answers {
    fn expression(&self, expression: u32, name: u32) -> u8 {
        self.0[(expression + name.min(1) * EXPRESSIONS) as usize]
    }

    fn country(&self) -> Option<Text> {
        None
    }
}

pub struct Dice(pub u64);

impl Dice {
    pub fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
    }

    pub fn one_in(&mut self, count: usize) -> bool {
        self.below(count) == 0
    }

    pub fn pick<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }
}

pub fn expression(number: u8) -> Vec<u8> {
    vec![9, number, 0, 0, 0]
}

fn any_rule(dice: &mut Dice, id: u8) -> SampleRule {
    let servers = [vec![0], host("a.test"), domain("test"), host("alias.test"), expression(0), expression(1), expression(2), vec![10, 0, 0, 0, 0], vec![10, 1, 0, 0, 0]];
    let who = [vec![0], vec![0], program("/a"), program("/Applications/A.app"), program("/b")];
    SampleRule {
        action: dice.pick(&[ALLOW, ALLOW, DENY, ASK, ASK, PASS]),
        matcher: dice.pick(&servers),
        who: dice.pick(&who),
        vpn: dice.pick(&[0, 0, 0, 1, 2]),
        exit: dice.one_in(8).then(|| (vec!["DE"], false)),
        needs_allow: dice.one_in(3),
        standing: dice.pick(&[0, 0, 0, 1, 2]),
        ports: dice.pick(&[vec![0], vec![0], vec![1, 187, 1]]),
        relay: dice.pick(&[0, 0, 1, 3]),
        ..rule(id, ALLOW)
    }
}

pub fn any_sample(dice: &mut Dice) -> Sample {
    let count = 1 + dice.below(5);
    let rules: Vec<SampleRule> = (0..count).map(|place| any_rule(dice, u8::try_from(place + 1).unwrap())).collect();
    let mut order: Vec<u8> = rules.iter().map(|rule| rule.id).chain([100]).collect();
    for place in 1..order.len() {
        order.swap(place, dice.below(place + 1));
    }
    let blocked = SampleList { id: 100, status: 1, is_for_browsers: false, schedule: ALWAYS, group_schedule: ALWAYS, hosts: dice.pick(&[vec!["a.test"], vec!["alias.test"], vec!["c.test"]]) };
    Sample {
        outgoing: dice.pick(&[ALLOW, ALLOW, ASK, DENY]), lockdown: dice.one_in(6), kill_switch: dice.one_in(5), follows_aliases: true,
        order: dice.one_in(2).then_some(order), lists: vec![blocked],
        host_groups: vec![vec![expression(0), domain("test")], vec![expression(1), expression(2), host("alias.test")]],
        expressions: EXPRESSIONS, rules: rules.into_iter().chain((0..EXPRESSIONS).map(|n| SampleRule { is_enabled: false, ..rule(90 + u8::try_from(n).unwrap(), DENY) })).collect(),
        ..sample(&[])
    }
}

fn strictness(rules: &Rules, decision: &Decision) -> u8 {
    match decision.action {
        ALLOW => 0,
        ASK => 1 + u8::from(rules.rules.get(decision.place as usize).is_some_and(|rule| decision.cause == Cause::Rule as u8 && rule.needs_allow)),
        _ => 3,
    }
}

#[test]
fn being_late_is_never_more_open_than_an_answer() {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    let mut closed_more = 0;
    for _ in 0..20_000 {
        let rules = any_sample(&mut dice).read();
        let connection = SampleConnection {
            program: SampleProgram { container: dice.one_in(3).then_some("/Applications/A.app"), ..at("/a") },
            interface_kind: dice.pick(&[0, 0, 2]), exit: dice.pick(&[None, Some("DE"), Some("PL")]),
            aliases: dice.pick(&[vec![], vec!["alias.test"]]), ..to(dice.pick(&["a.test", "b.example"]))
        };
        let base: [u8; 6] = std::array::from_fn(|_| dice.pick(&[0, 1, LATE, LATE]));
        let late_slots: Vec<usize> = (0..6).filter(|slot| base[*slot] == LATE).take(4).collect();
        let base: [u8; 6] = std::array::from_fn(|slot| if base[slot] == LATE && !late_slots.contains(&slot) { 0 } else { base[slot] });
        let ask = |answers| {
            let ask = Answers(answers);
            let decided = connection.ask(&ask, |question| rules.decide(question)).unwrap();
            let allows: Vec<Found> = connection.ask(&ask, |question| rules.applying(question)).unwrap().into_iter().filter(|found| found.action == ALLOW).collect();
            (strictness(&rules, &decided), allows)
        };
        let (late, late_allows) = ask(base);
        for answer in 0..1usize << late_slots.len() {
            let mut answers = base;
            for (bit, slot) in late_slots.iter().enumerate() {
                answers[*slot] = u8::from(answer >> bit & 1 == 1);
            }
            let (known, allows) = ask(answers);
            assert!(late >= known, "{late} instead of {known}: {base:?} {answers:?} {connection:?}", connection = connection.host);
            closed_more += usize::from(late > known);
            assert!(allows.iter().all(|found| late_allows.iter().any(|late| late.place == found.place)));
            assert!(late_allows.iter().all(|late| late.is_late || allows.iter().any(|found| found.place == late.place && found.only_binds == late.only_binds)));
        }
    }
    assert!(closed_more > 300);
}

#[test]
fn a_claim_is_never_more_open_than_none() {
    let mut dice = Dice(0x2545_F491_4F6C_DD1D);
    let mut closed_more = 0;
    for _ in 0..20_000 {
        let mut s = any_sample(&mut dice);
        for rule in &mut s.rules {
            if dice.one_in(2) {
                rule.who = dice.pick(&[[vec![1], signed("com.a", "TEAM")].concat(), [vec![5], text("TEAM")].concat()]);
            } else if dice.one_in(3) {
                rule.asks = Asks { via: some(&signed("com.a", "TEAM")), via_any_depth: dice.one_in(2), ..ANYTHING };
            }
        }
        let rules = s.read();
        let answers: [u8; 6] = std::array::from_fn(|_| dice.pick(&[0, 1, LATE]));
        let (is_program, server) = (dice.one_in(2), dice.pick(&["a.test", "b.example"]));
        let decided = |claimed: SampleProgram| {
            let (program, starter) = if is_program { (claimed, None) } else { (at("/a"), Some(claimed)) };
            let connection = SampleConnection { program, starter, ..to(server) };
            strictness(&rules, &connection.ask(&Answers(answers), |question| rules.decide(question)).unwrap())
        };
        let (with, without) = (decided(spoiled("com.a", "TEAM")), decided(at("/spoiled")));
        assert!(with >= without, "{with} instead of {without}: {answers:?}");
        closed_more += usize::from(with > without);
    }
    assert!(closed_more > 300);
}

fn decided(rules: &[SampleRule], outgoing: u8, answer: u8) -> (u8, u8) {
    let rules = Sample { outgoing, expressions: 1, ..sample(rules) }.read();
    let decision = to("aaaa.example.test").ask(&Counting { answer, ..Counting::default() }, |question| rules.decide(question)).unwrap();
    (decision.cause, decision.action)
}

#[test]
fn a_late_expression_takes_no_denial_away() {
    let asks = SampleRule { matcher: expression(0), ..rule(1, ASK) };
    let by_rule = Cause::Rule as u8;
    assert_eq!([0, 1, LATE].map(|answer| decided(&[asks.clone(), rule(2, DENY)], ALLOW, answer).1), [DENY, ASK, DENY]);
    assert_eq!(decided(&[asks.clone(), rule(2, ALLOW)], ALLOW, LATE), (by_rule, ASK));
    assert_eq!(decided(&[asks], ALLOW, LATE), (by_rule, ASK));
    let only_vpn = SampleRule { matcher: expression(0), vpn: 1, ..rule(1, ALLOW) };
    assert_eq!([0, 1, LATE].map(|answer| decided(&[only_vpn.clone()], ALLOW, answer).1), [ALLOW, DENY, DENY]);
    let only_exit = SampleRule { matcher: expression(0), exit: Some((vec!["DE"], false)), ..rule(1, ALLOW) };
    assert_eq!(decided(&[only_exit], ALLOW, LATE), (Cause::ExitCountry as u8, DENY));
}

#[test]
fn a_late_kill_switch_route_holds_unknown_programs() {
    let route = SampleRule { matcher: expression(0), relay: 3, ..rule(1, ALLOW) };
    let rules = Sample { expressions: 1, ..sample(&[route]) }.read();
    let found = |answer| places(to("a.test").ask(&Counting { answer, ..Counting::default() }, |question| rules.kill_switch_of_any_program(question)));
    assert_eq!([0, 1, LATE].map(found), [vec![], vec![0], vec![0]]);
}
