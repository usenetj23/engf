
use super::super::rules::Asker;
use super::*;
use crate::rules::samples::{list, reference, rule, sample, some, text, to, Sample, ALLOW};
use std::ptr::null;

const ASKER: Asker = Asker::none();

fn rules() -> Rules {
    let mut rules = sample(&[rule(1, ALLOW)]).read();
    let routes = [vec![1, 0], list(&[]), list(&[]), list(&[vec![0]])].concat();
    assert!(rules.set_routes(&routes));
    rules
}

fn asked_cut(mut body: impl FnMut(*const AskedRoute, bool)) {
    let c = to("a.test");
    let whole = [c.app(), c.bytes(), [list(&[]), vec![0, 1, 0]].concat()];
    let mut ask = |parts: [&[u8]; 3], is_whole| {
        let named = Asked::of(parts[0], parts[1], ASKER);
        let route = AskedRoute { named: &named, other: null(), more: parts[2].as_ptr(), more_length: parts[2].len() };
        body(&route, is_whole);
    };
    ask(whole.each_ref().map(|part| &part[..]), true);
    for cut in 0..whole.len() {
        for length in 0..whole[cut].len() {
            let mut parts = whole.each_ref().map(|part| &part[..]);
            parts[cut] = &parts[cut][..length];
            ask(parts, false);
        }
    }
}

#[test]
fn a_route_nobody_can_tell_is_not_no_route() {
    let rules = rules();
    let nothing = || Routed { route: 0, class: 0, limit: 0, target: 0, is_other: false };
    asked_cut(|asked, is_whole| {
        let expected = if is_whole { NOTHING } else { UNREADABLE };
        let (mut out, mut place) = (nothing(), 0);
        unsafe {
            assert_eq!(engf_rules_route(&rules, asked, &mut out), expected);
            let mut judgement = std::mem::MaybeUninit::uninit();
            assert_eq!(engf_rules_judge(&rules, asked, judgement.as_mut_ptr()), is_whole);
            assert!(!engf_rules_judge(null(), asked, judgement.as_mut_ptr()) && !engf_rules_judge(&rules, asked, std::ptr::null_mut()));
            assert_eq!(engf_rules_unknown_program_kill_switch(&rules, asked, &mut place), expected);
            assert_eq!(engf_rules_route(null(), asked, &mut out), UNREADABLE);
            assert_eq!(engf_rules_route(&rules, asked, std::ptr::null_mut()), UNREADABLE);
        }
    });
    assert_eq!(unsafe { engf_rules_route(&rules, null(), &mut nothing()) }, UNREADABLE);
}

#[test]
fn a_datagram_nobody_can_judge_is_denied() {
    let rules = rules();
    asked_cut(|asked, is_whole| unsafe {
        assert_eq!(engf_rules_denies_datagram(&rules, asked), !is_whole);
        assert!(engf_rules_denies_datagram(null(), asked));
    });
}

#[test]
fn a_relay_nobody_can_judge_ends() {
    let c = to("a.test");
    let sample = Sample { speed_limits: vec![(reference(c.program.path), true)], ..sample(&[rule(1, ALLOW)]) };
    let mut rules = sample.read();
    let rates = [some(&5_i64.to_le_bytes()), vec![0]].concat();
    assert!(rules.set_routes(&[vec![1, 0], list(&[]), list(&[rates.clone()]), list(&[vec![0]])].concat()));
    let opened = [vec![0, 0, 0, 0], some(&rates), vec![0, 0]].concat();
    asked_cut(|asked, is_whole| unsafe {
        assert_eq!(engf_rules_should_end(&rules, asked, opened.as_ptr(), opened.len()), !is_whole);
        for length in 0..opened.len() {
            assert!(engf_rules_should_end(&rules, asked, opened.as_ptr(), length), "{length}");
        }
    });
}

#[test]
fn a_plan_nobody_can_read_closes() {
    let whole = [vec![0, 1], 0_u32.to_le_bytes().to_vec(), list(&[]), vec![0, 0, 0, 0]].concat();
    let way = |length| unsafe { engf_route_plan(whole.as_ptr(), length) }.way;
    assert_eq!(way(whole.len()), Way::Direct as u8);
    for length in 0..whole.len() {
        assert_eq!(way(length), Way::Block as u8, "{length}");
    }
}

#[test]
fn an_exit_nobody_can_judge_is_not_admitted() {
    let rules = rules();
    let exits = list(&[[text("en0"), vec![0, 0, 0]].concat(), [text("en1"), vec![0, 0, 0]].concat()]);
    asked_cut(|asked, is_whole| {
        let mut out = [false; 2];
        unsafe {
            for length in 0..exits.len() {
                assert!(!engf_rules_admitted_exits(&rules, asked, exits.as_ptr(), length, out.as_mut_ptr(), 2));
            }
            assert!(!engf_rules_admitted_exits(&rules, asked, exits.as_ptr(), exits.len(), out.as_mut_ptr(), 1) && out == [false; 2]);
            assert_eq!(engf_rules_admitted_exits(&rules, asked, exits.as_ptr(), exits.len(), out.as_mut_ptr(), 2), is_whole);
        }
        assert_eq!(out, [is_whole; 2]);
    });
}
