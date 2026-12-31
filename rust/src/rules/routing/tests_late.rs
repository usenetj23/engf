
use super::exits::tests::{exit, proxy};
use super::tests::*;
use super::*;
use crate::rules::samples::*;
use crate::rules::tests_late::{any_sample, expression, Answers, Dice, LATE};

pub fn ask<T>(connection: &SampleConnection, other: Option<&SampleConnection>, answers: [u8; 6], more: &[u8], body: impl FnOnce(&Asked) -> T) -> T {
    let [a, b, c, d, e, f] = answers;
    let (own, others) = (Answers(answers), Answers([d, e, f, a, b, c]));
    let (app, named, other) = (connection.app(), connection.bytes(), other.map(SampleConnection::bytes));
    let named = Question { app: &app, connection: &named, ask: &own };
    body(&Asked { named, other: other.as_deref().map(|connection| Question { app: &app, connection, ask: &others }), more })
}

#[derive(Debug, PartialEq)]
struct Fate {
    is_closed: bool,
    is_held: bool,
    admission: Option<Admission>,
}

fn fate(rules: &Rules, asked: &Asked) -> Fate {
    let (seen, routes) = (rules.see(asked).unwrap(), rules.routes.as_ref().unwrap());
    let is_denied = seen.names().any(|c| {
        let through = rules.through(routes, &seen.app, c, &seen.more);
        rules.judged(&seen.app, through.as_ref().map_or(c, |(_, through)| through)).0 == Action::Deny
    });
    let found = rules.route_by_name(routes, &seen).1.map(|found| found.decision());
    let is_held = found.as_ref().is_some_and(Decision::is_kill_switch);
    let is_unusable = found.is_some_and(|d| d.blocks && matches!(d.target, Some(Target::Unknown(_))));
    Fate { is_closed: is_denied || is_unusable, is_held, admission: rules.through_vpn(asked) }
}

pub fn any_routes(dice: &mut Dice) -> (Sample, Vec<(SampleRule, Vec<u8>)>) {
    let mut sample = any_sample(dice);
    sample.kill_switch &= dice.one_in(2);
    for rule in &mut sample.rules {
        if rule.action == DENY && dice.one_in(3) {
            rule.asks.interface = vec![1, VPN];
        } else if rule.action == DENY && dice.one_in(2) {
            rule.action = ALLOW;
        }
        if rule.relay & 1 == 0 && dice.one_in(2) {
            rule.relay = dice.pick(&[1, KILLS | 1]);
        }
        if rule.relay & 1 != 0 && dice.one_in(3) {
            rule.relay |= THROUGH_VPN;
        }
    }
    let all = ask_for(&sample);
    (sample, all)
}

fn ask_for(sample: &Sample) -> Vec<(SampleRule, Vec<u8>)> {
    sample.rules.iter().map(|rule| {
        if rule.relay & 1 == 0 {
            return (rule.clone(), vec![0]);
        }
        let target = if rule.relay & THROUGH_VPN != 0 { ANY_VPN.to_vec() } else { interface("en1") };
        let asks = [some(&target), vec![u8::from(rule.relay & KILLS != 0), 0, 0, u8::from(rule.standing != 0)]].concat();
        (rule.clone(), some(&asks))
    }).collect()
}

#[test]
fn being_late_loses_no_kill_switch() {
    let mut dice = Dice(0x2545_F491_4F6C_DD1D);
    let (mut held, mut admitted, mut held_more) = (0, 0, 0);
    for _ in 0..30_000 {
        let (sample, all) = any_routes(&mut dice);
        let rules = engine_of(&sample, &all);
        let connection = SampleConnection {
            program: SampleProgram { container: dice.one_in(3).then_some("/Applications/A.app"), ..at("/a") },
            exit: dice.pick(&[None, Some("DE"), Some("PL")]), ..to(dice.pick(&["a.test", "b.example"]))
        };
        let other = dice.one_in(3).then(|| SampleConnection { host: Some("alias.test"), ..connection.clone() });
        let more = more("com.app", None, true, &vpn(dice.one_in(2)));
        let mut slots = 0;
        let base: [u8; 6] = std::array::from_fn(|_| {
            let answer = dice.pick(&[0, 1, LATE, LATE]);
            slots += usize::from(answer == LATE);
            if slots > 4 { answer.min(1) } else { answer }
        });
        let look = |answers| ask(&connection, other.as_ref(), answers, &more, |asked| fate(&rules, asked));
        let late_slots: Vec<usize> = (0..6).filter(|slot| base[*slot] == LATE).collect();
        let late = look(base);
        for answer in 0..1usize << late_slots.len() {
            let mut answers = base;
            for (bit, slot) in late_slots.iter().enumerate() {
                answers[*slot] = u8::from(answer >> bit & 1 == 1);
            }
            let known = look(answers);
            assert!(late.is_closed || !known.is_closed, "opened: {late:?} {known:?} {base:?} {answers:?}");
            assert!(late.is_closed || late.is_held || !known.is_held, "not held: {late:?} {known:?} {base:?} {answers:?}");
            assert!(late.admission.is_none() || late.admission == known.admission, "{late:?} {known:?}");
            held += usize::from(known.is_held && !known.is_closed);
            admitted += usize::from(late.admission.is_some() && !late_slots.is_empty());
            held_more += usize::from(late.is_held && !known.is_held);
        }
    }
    assert!(held > 1_000 && admitted > 100 && held_more > 100, "{held} {admitted} {held_more}");
}

#[test]
fn a_claim_opens_no_way_out() {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    let (mut closed_more, mut kept, mut let_out) = (0, 0, 0);
    for _ in 0..30_000 {
        let (mut sample, _) = any_routes(&mut dice);
        for rule in &mut sample.rules {
            if dice.one_in(2) {
                rule.who = dice.pick(&[[vec![1], signed("com.a", "TEAM")].concat(), [vec![5], text("TEAM")].concat()]);
            } else if dice.one_in(3) {
                (rule.asks.via, rule.asks.via_any_depth) = (some(&signed("com.a", "TEAM")), dice.one_in(2));
            }
        }
        let rules = engine_of(&sample, &ask_for(&sample));
        let answers: [u8; 6] = std::array::from_fn(|_| dice.pick(&[0, 1, LATE]));
        let (is_program, server, is_other) = (dice.one_in(2), dice.pick(&["a.test", "b.example"]), dice.one_in(3));
        let more = more("com.app", None, true, &vpn(dice.one_in(2)));
        let ways = [exit("en0", 0, Some("PL")), exit("en1", 1, Some("DE")), exit("utun7", VPN, None), proxy("lo0", 3)];
        let look = |claimed: SampleProgram| {
            let (program, starter) = if is_program { (claimed, None) } else { (at("/a"), Some(claimed)) };
            let connection = SampleConnection { program, starter, ..to(server) };
            let other = is_other.then(|| SampleConnection { host: Some("alias.test"), ..connection.clone() });
            ask(&connection, other.as_ref(), answers, &more, |asked| (fate(&rules, asked), rules.admitted_exits(asked, &ways).unwrap()))
        };
        let (with, with_ways) = look(spoiled("com.a", "TEAM"));
        for (without, ways_without) in [look(at("/spoiled")), look(SampleProgram { path: "/spoiled", ..by("com.a", "TEAM") })] {
            assert!(with.is_closed || !without.is_closed, "opened: {with:?} {without:?} {answers:?}");
            assert!(with.is_closed || with.is_held || !without.is_held, "not held: {with:?} {without:?} {answers:?}");
            assert!(with.admission.is_none() || with.admission == without.admission, "{with:?} {without:?}");
            assert!(with.is_closed || with_ways.iter().zip(&ways_without).all(|(with, without)| *without || !with), "let out: {with:?} {with_ways:?} {without:?} {ways_without:?} {answers:?}");
            closed_more += usize::from(with.is_closed && !without.is_closed);
            kept += usize::from(with.is_held && !without.is_held);
            let_out += usize::from(with_ways != ways_without);
        }
    }
    assert!(closed_more > 300 && kept > 300 && let_out > 100, "{closed_more} {kept} {let_out}");
}

fn by_expression((rule, asks): (SampleRule, Vec<u8>)) -> (SampleRule, Vec<u8>) {
    (SampleRule { matcher: expression(0), ..rule }, asks)
}

fn with(all: &[(SampleRule, Vec<u8>)], change: impl FnOnce(&mut Sample)) -> Rules {
    let mut sample = Sample { expressions: 1, ..sampled(all) };
    change(&mut sample);
    engine_of(&sample, all)
}

#[test]
fn a_late_route_holds_but_leads_no_other_way() {
    let route = |all: &[(SampleRule, Vec<u8>)]| {
        ask(&to("a.test"), None, [LATE; 6], &more("com.app", None, true, &[0]), |asked| with(all, |_| ()).find_route(asked)).unwrap().1.map(|found| found.route)
    };
    let (kills, prefers) = (by_expression(routed(1, &interface("en7"), true)), by_expression(routed(2, &interface("en7"), false)));
    let (wide, sure) = (routed(3, &interface("en8"), false), routed(4, &interface("en9"), true));
    let narrow = (SampleRule { matcher: host("a.test"), ..wide.0.clone() }, wide.1.clone());
    assert_eq!(route(&[kills.clone()]), Some(0));
    assert_eq!(route(&[wide.clone(), kills.clone()]), Some(1));
    assert_eq!(route(&[prefers.clone()]), None);
    assert_eq!(route(&[wide, prefers]), Some(0));
    assert_eq!(route(&[sure, kills.clone()]), Some(0));
    assert_eq!(route(&[narrow, kills]), Some(0));
}

#[test]
fn a_late_rule_about_a_tool_uncovers_a_kill_switch() {
    let of = |bundle: &str, (rule, asks): (SampleRule, Vec<u8>)| (SampleRule { who: [vec![1], signed(bundle, "T")].concat(), ..rule }, asks);
    let all = [of("test.app", routed(1, &interface("en1"), false)), routed(2, &interface("en2"), true),
               by_expression(of("test.tool", routed(3, &interface("en3"), false)))];
    let rules = with(&all, |sample| sample.order = Some(vec![1, 2, 3]));
    let tool = SampleConnection { program: SampleProgram { container: Some("test.app"), ..by("test.tool", "T") }, ..to("a.test") };
    let place = |answer| ask(&tool, None, [answer; 6], &more("com.app", None, true, &[0]), |asked| rules.find_route(asked)).unwrap().1.map(|found| found.route);
    assert_eq!([0, 1, LATE].map(place), [Some(0), Some(1), Some(1)]);
}

#[test]
fn a_late_route_gives_no_admission() {
    let through = by_expression(routed(1, &ANY_VPN, true));
    let more = more("com.app", None, true, &vpn(true));
    let look = |rules: &Rules, answer| ask(&to("a.test"), None, [answer; 6], &more, |asked| fate(rules, asked));
    let blocking = with(&[through.clone()], |sample| sample.kill_switch = true);
    assert!(look(&blocking, 1).admission.is_some() && !look(&blocking, 1).is_closed);
    assert!(look(&blocking, LATE).admission.is_none() && look(&blocking, LATE).is_closed);
    let denied = (SampleRule { asks: crate::rules::samples::Asks { interface: vec![1, VPN], ..ANYTHING }, standing: 1, ..rule(2, DENY) }, vec![0]);
    let rules = with(&[through, denied], |_| ());
    assert!(look(&rules, 1).is_closed && look(&rules, LATE).is_closed && !look(&rules, 0).is_closed);
}
