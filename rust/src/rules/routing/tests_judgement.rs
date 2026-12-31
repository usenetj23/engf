
use super::tests::*;
use super::tests_late::{any_routes, ask};
use super::*;
use crate::rules::samples::*;
use crate::rules::tests_late::Dice;

struct Alone {
    action: Action,
    is_strict: bool,
    admission: Option<Admission>,
    guard: Option<Routed>,
}

fn alone(rules: &Rules, asked: &Asked) -> Alone {
    let seen = rules.see(asked).unwrap();
    let admission = rules.through_vpn(asked);
    let through = rules.through(rules.routes.as_ref().unwrap(), &seen.app, &seen.named, &seen.more).filter(|_| admission.is_some());
    let c = through.as_ref().map_or(&seen.named, |(_, through)| through);
    let (action, decision) = (rules.judged(&seen.app, c).0, rules.decide_about(&seen.app, c));
    let is_strict = action == Action::Ask && decision.cause == Cause::Rule as u8 && rules.rules[decision.place as usize].needs_allow;
    let guard = if seen.more.is_proxy_active { None } else { rules.unguarded_kill_switch(asked).unwrap() };
    Alone { action, is_strict, admission, guard }
}

fn degree(alone: &Alone) -> (usize, bool) {
    ([Action::Allow, Action::Ask, Action::Deny].iter().position(|action| *action == alone.action).unwrap(), alone.is_strict)
}

#[test]
fn a_strict_question_is_stricter_than_another() {
    let strict = SampleRule { needs_allow: true, matcher: host("b.example"), ..rule(2, ASK) };
    for first in [ALLOW, ASK] {
        let rules = [SampleRule { matcher: host("a.test"), ..rule(1, first) }, strict.clone()];
        let all: Vec<_> = rules.iter().map(|rule| (rule.clone(), vec![0])).collect();
        let rules = engine_of(&sample(&rules), &all);
        for (name, other, is_other) in [("a.test", "b.example", true), ("b.example", "a.test", false)] {
            let judged = ask(&to(name), Some(&to(other)), [0; 6], &more("com.app", None, true, &[0]), |asked| {
                assert_eq!(rules.find_route(asked).unwrap().0, is_other);
                rules.judge(asked).unwrap()
            });
            assert_eq!((judged.is_other, judged.decision.action, judged.decision.place), (is_other, ASK, 1));
        }
    }
}

#[test]
fn a_judgement_is_that_of_its_questions() {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    let (mut admitted, mut guarded, mut by_other, mut guarded_by_other, mut passed_on) = (0, 0, 0, 0, 0);
    let (mut stricter, mut same_name) = (0, 0);
    for _ in 0..40_000 {
        let (mut sample, all) = any_routes(&mut dice);
        sample.only_monitors |= dice.one_in(6);
        let rules = engine_of(&sample, &all);
        let connection = SampleConnection { port: dice.pick(&[443, 443, 443, DNS_PORT]), is_incoming: dice.one_in(12), ..to(dice.pick(&["a.test", "b.example"])) };
        let other = dice.one_in(2).then(|| SampleConnection { host: Some(dice.pick(&["a.test", "alias.test"])), ..connection.clone() });
        let is_active = dice.one_in(2);
        let more = more("com.app", dice.pick(&[None, None, Some(SOCKET_TCP), Some(3)]), is_active, &vpn(!dice.one_in(4)));
        let answers: [u8; 6] = std::array::from_fn(|_| dice.pick(&[0, 1]));
        let [a, b, c, d, e, f] = answers;
        let judged = ask(&connection, other.as_ref(), answers, &more, |asked| rules.judge(asked)).unwrap();
        let named = ask(&connection, None, answers, &more, |asked| alone(&rules, asked));
        let both = other.clone();
        let other = other.map(|other| ask(&other, None, [d, e, f, a, b, c], &more, |asked| alone(&rules, asked)));
        let is_other = other.as_ref().is_some_and(|other| degree(other) > degree(&named));
        let chosen = if is_other { other.as_ref().unwrap() } else { &named };
        let lets_through = matches!(chosen.action, Action::Allow | Action::Ask);
        let guard = named.guard.or(other.as_ref().and_then(|other| other.guard)).filter(|_| lets_through);
        let action = Action::from_code(judged.decision.action).filter(|_| judged.decision.outcome == Outcome::AsDecided as u8).unwrap_or(Action::Allow);
        assert_eq!((action, judged.is_other), (chosen.action, is_other));
        assert_eq!((judged.admission.rule != NONE).then_some(judged.admission), chosen.admission);
        assert_eq!(judged.is_guarded.then_some(judged.guard), guard);
        assert!(!(judged.is_guarded && is_active));
        let was_other = other.as_ref().is_some_and(|other| degree(other).0 > degree(&named).0);
        if was_other != is_other {
            assert!(is_other && chosen.is_strict && named.action == Action::Ask && !named.is_strict);
            stricter += 1;
        }
        let is_admitted = named.admission.is_some() || other.as_ref().is_some_and(|other| other.admission.is_some());
        if let Some(both) = both.filter(|_| lets_through && is_active && !is_admitted) {
            let (by_route, found) = ask(&connection, Some(&both), answers, &more, |asked| rules.find_route(asked)).unwrap();
            assert!(by_route == is_other || found.is_some());
            same_name += usize::from(by_route == is_other);
        }
        admitted += usize::from(chosen.admission.is_some() && lets_through);
        guarded += usize::from(guard.is_some());
        passed_on += usize::from(guard.is_some() && judged.decision.action == DENY);
        by_other += usize::from(is_other);
        guarded_by_other += usize::from(guard.is_some() && named.guard.is_none());
    }
    assert!(stricter > 30 && same_name > 1_000, "{stricter} {same_name}");
    assert!(admitted > 100 && guarded > 300 && by_other > 1_000 && guarded_by_other > 50 && passed_on > 50, "{admitted} {guarded} {by_other} {guarded_by_other} {passed_on}");
}
