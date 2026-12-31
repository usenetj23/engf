use super::*;

const LIMITS: Limits = Limits { open: 4, idle_age: 600.0, closed: 2, peers: 8, peer_lifetime: 300.0, inspected: 2, queries: 4, refused: 2, held: 2, remembered: 2 };

fn at(now: f64) -> Moment {
    Moment { now, date: now }
}

fn opened(flows: &mut OpenFlows, id: u128, now: f64) {
    flows.judge(id);
    assert_eq!(flows.open(id, None, false, at(now), now), Opening::Open);
}

#[test]
fn a_flow_judged_by_rules_replaced_meanwhile_is_judged_again() {
    let mut flows = OpenFlows::new(&LIMITS);
    flows.judge(1);
    flows.rules_changed();
    assert_eq!((flows.open(1, None, false, at(0.0), 0.0), flows.is_open(1)), (Opening::Stale, false));
    flows.judge(1);
    assert_eq!((flows.open(1, None, false, at(0.0), 0.0), flows.is_open(1)), (Opening::Open, true));
    assert_eq!(flows.open(2, None, false, at(0.0), 0.0), Opening::Stale);
}

#[test]
fn a_flow_closed_before_it_was_let_through_is_not_kept() {
    let mut flows = OpenFlows::new(&LIMITS);
    flows.judge(1);
    assert_eq!(flows.report(1, (5, 5), true, at(0.0)), Report::default());
    flows.rules_changed();
    assert_eq!(flows.open(1, None, false, at(1.0), 1.0), Opening::Stale);
    flows.judge(1);
    assert_eq!(flows.open(1, None, false, at(1.0), 1.0), Opening::Closed);
    assert_eq!((flows.is_open(1), flows.sizes()), (false, [0; 8]));
}

#[test]
fn its_end_is_told_once_and_no_traffic_follows_it() {
    let mut flows = OpenFlows::new(&LIMITS);
    opened(&mut flows, 1, 0.0);
    assert_eq!(flows.report(1, (10, 1), false, at(1.0)), Report { known: true, traffic: true, closed: false, received: 10, sent: 1 });
    assert_eq!(flows.report(1, (12, 1), true, at(2.0)), Report { known: true, traffic: true, closed: true, received: 2, sent: 0 });
    assert_eq!(flows.report(1, (30, 1), true, at(2.5)), Report { known: true, traffic: false, closed: false, received: 18, sent: 0 });
    assert_eq!(flows.has_gone(), 0);
    assert_eq!(flows.report(9, (0, 0), false, at(8.0)), Report::default());
    assert_eq!(flows.take_gone(9), [Gone { id: 1, tell: false }]);
    assert_eq!(flows.report(1, (40, 1), true, at(8.0)), Report::default());
}

#[test]
fn a_cut_flow_was_told_of_at_once() {
    let mut flows = OpenFlows::new(&LIMITS);
    opened(&mut flows, 1, 0.0);
    assert!(flows.cut(1) && !flows.cut(1) && !flows.cut(2));
    assert_eq!(flows.report(1, (10, 0), true, at(1.0)), Report { known: true, traffic: false, closed: false, received: 10, sent: 0 });
    assert_eq!(flows.report(1, (30, 0), true, at(1.5)), Report::default());
    assert!(flows.is_cut(1) && flows.has_gone() == 0);
    flows.report(9, (0, 0), false, at(7.0));
    assert_eq!((flows.take_gone(9), flows.sizes(), flows.is_cut(1)), (vec![Gone { id: 1, tell: false }], [0; 8], false));
}

#[test]
fn a_cut_flow_is_refused() {
    let mut flows = OpenFlows::new(&LIMITS);
    opened(&mut flows, 1, 0.0);
    flows.start(1, 0.0, true);
    let seen = Seen { offset: 0, count: 9, outbound: true };
    assert!(matches!(flows.pass(1, seen, 0.0), Step::Pass(_)) && flows.cut(1));
    assert_eq!(flows.pass(1, seen, 0.0), Step::Drop);
    flows.report(1, (0, 9), true, at(1.0));
    assert_eq!(flows.pass(1, seen, 1.0), Step::Drop);
}

#[test]
fn marks_of_cut_flows_do_not_pile_up() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 0..100 {
        opened(&mut flows, id, 0.0);
        assert!(flows.cut(id));
        if id % 2 == 0 {
            flows.report(id, (0, 0), true, at(0.0));
        }
    }
    assert!((0..100).filter(|id| flows.is_cut(*id)).count() <= 4 + 2);
}

#[test]
fn an_id_used_again_is_another_flow() {
    for (later, is_cut) in [1.0, 4.9, 5.1, 30.0].into_iter().flat_map(|later| [(later, false), (later, true)]) {
        let mut flows = OpenFlows::new(&LIMITS);
        opened(&mut flows, 1, 0.0);
        assert!(!is_cut || flows.cut(1));
        flows.report(1, (9, 9), true, at(0.0));
        opened(&mut flows, 1, later);
        assert!(!flows.is_cut(1) && flows.take_gone(9).is_empty());
        assert_eq!(flows.report(1, (5, 0), false, at(later + 6.0)), Report { known: true, traffic: true, closed: false, received: 5, sent: 0 });
        assert!(flows.take_gone(9).is_empty() && flows.is_open(1) && flows.cut(1), "{later}");
    }
}

#[test]
fn a_flow_closed_before_it_waits_for_its_address_is_told() {
    let mut flows = OpenFlows::new(&LIMITS);
    flows.judge(1);
    assert!(!flows.postpone(1) && !flows.postpone(1));
    flows.judge(1);
    flows.report(1, (0, 0), true, at(0.0));
    assert!(flows.postpone(1) && !flows.postpone(1));
}

#[test]
fn a_dropped_flow_leaves_nothing() {
    let mut flows = OpenFlows::new(&LIMITS);
    opened(&mut flows, 1, 0.0);
    flows.start(1, 0.0, true);
    assert!(flows.counts(1, true) && flows.drop_flow(1, false) && !flows.drop_flow(1, false));
    flows.judge(2);
    assert!(!flows.drop_flow(2, false));
    flows.start(1, 0.0, true);
    let seen = Seen { offset: 0, count: 9, outbound: true };
    assert!(!flows.counts(1, true) && flows.pass(1, seen, 0.0) == Step::Drop);
    assert_eq!(flows.sizes(), [0; 8]);
}

#[test]
fn room_is_made_from_cut_flows_and_from_closed_ones() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 1..=4 {
        opened(&mut flows, id, id as f64);
    }
    flows.cut(3);
    opened(&mut flows, 5, 5.0);
    assert_eq!(flows.take_gone(9), [Gone { id: 3, tell: false }]);
    opened(&mut flows, 6, 700.0);
    assert_eq!(flows.take_gone(9), [Gone { id: 1, tell: true }]);
    for id in [2, 4, 5] {
        flows.report(id, (1, 1), true, at(700.0));
    }
    let mut gone: Vec<u128> = flows.take_gone(9).iter().map(|gone| gone.id).collect();
    gone.sort_unstable();
    assert_eq!(gone, [2, 4]);
}

#[test]
fn answers_are_known_while_the_flow_is_reported() {
    let mut flows = OpenFlows::new(&LIMITS);
    let address = Ip::read("192.0.2.1").unwrap();
    flows.judge(1);
    flows.open(1, Some(Peer { pid: 7, address, port: 443 }), false, at(0.0), 0.0);
    assert!(flows.is_reply(7, address, 443, 300.0) && !flows.is_reply(7, address, 443, 301.0) && !flows.is_reply(8, address, 443, 1.0));
    assert_eq!(flows.sizes()[4], 1);
    flows.report(1, (0, 0), false, at(200.0));
    assert!(flows.is_reply(7, address, 443, 500.0));
}

#[test]
fn flows_nobody_dropped_do_not_pile_up() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 0..100 {
        flows.judge(id);
        assert!(flows.sizes()[3] <= 4);
    }
}

const DATA: Seen = Seen { offset: 0, count: 9, outbound: true };

#[test]
fn readers_go_with_their_flow() {
    let ends: [fn(&mut OpenFlows); 5] = [
        |flows| assert!(flows.cut(1)),
        |flows| assert!(flows.drop_flow(1, false)),
        |flows| assert!(flows.drop_flow(1, true)),
        |flows| assert!(flows.report(1, (0, 0), true, at(1.0)).closed),
        |flows| (2..14).for_each(|id| opened(flows, id, 700.0)),
    ];
    for end in ends {
        let mut flows = OpenFlows::new(&LIMITS);
        opened(&mut flows, 1, 0.0);
        assert!(flows.read(1, Reader::Inspection, true) && flows.read(1, Reader::Name, false) && flows.read(1, Reader::Lookup, false) && flows.set_late(1, true));
        end(&mut flows);
        assert_eq!((flows.reading(1) & !state::REFUSED, flows.sizes()[5]), (0, 0));
        for reader in [Reader::Inspection, Reader::Name, Reader::Lookup] {
            assert!(!flows.read(1, reader, false));
        }
        let _ = flows.set_late(1, true);
        assert_eq!(flows.sizes()[5], 0);
    }
}

#[test]
fn the_other_direction_of_a_dropped_flow_is_refused() {
    let mut flows = OpenFlows::new(&LIMITS);
    let other = Seen { outbound: false, ..DATA };
    flows.judge(1);
    assert!(!flows.postpone(1));
    assert_eq!((flows.look(1, DATA, 0.0), flows.look(1, other, 0.0)), (Look::Reader(Reader::Judgement), Look::Step(Step::Pass(9))));
    flows.drop_flow(1, true);
    assert_eq!((flows.look(1, other, 0.0), flows.rest(1, false)), (Look::Step(Step::Drop), None));
    assert_eq!(flows.report(1, (9, 9), true, at(1.0)), Report::default());
    assert_eq!(flows.look(1, other, 0.0), Look::Step(Step::Drop));
    opened(&mut flows, 1, 9.0);
    assert_eq!((flows.look(1, other, 0.0), flows.rest(1, false)), (Look::Reader(Reader::Rest), Some(Rest::Allow)));
    flows.drop_flow(1, true);
    assert!(!flows.postpone(1));
    assert_eq!(flows.look(1, other, 0.0), Look::Reader(Reader::Judgement));
    flows.drop_flow(2, false);
    assert_eq!(flows.look(2, DATA, 0.0), Look::Reader(Reader::Rest));
}

#[test]
fn a_cut_flow_that_makes_room_stays_refused() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 1..=4 {
        opened(&mut flows, id, id as f64);
    }
    flows.cut(3);
    opened(&mut flows, 5, 5.0);
    assert_eq!(flows.take_gone(9), [Gone { id: 3, tell: false }]);
    assert_eq!((flows.look(3, DATA, 5.0), flows.rest(3, false), flows.may_pass(3)), (Look::Step(Step::Drop), None, false));
    opened(&mut flows, 6, 700.0);
    assert_eq!((flows.take_gone(9), flows.rest(1, false)), (vec![Gone { id: 1, tell: true }], Some(Rest::Allow)));
    opened(&mut flows, 3, 701.0);
    assert_eq!(flows.rest(3, false), Some(Rest::Allow));
}

#[test]
fn a_flow_being_judged_is_watched_until_the_outcome() {
    let other = Seen { outbound: false, ..DATA };
    let outcomes: [(fn(&mut OpenFlows), Look); 5] = [
        (|flows| assert_eq!(flows.open(1, None, false, at(1.0), 1.0), Opening::Open), Look::Reader(Reader::Rest)),
        (|flows| assert!(!flows.drop_flow(1, true)), Look::Step(Step::Drop)),
        (|flows| assert!(!flows.drop_flow(1, false)), Look::Reader(Reader::Rest)),
        (|flows| assert!(!flows.report(1, (0, 0), true, at(1.0)).known), Look::Reader(Reader::Rest)),
        (|flows| assert!(!flows.postpone(1)), Look::Reader(Reader::Judgement)),
    ];
    for (outcome, next) in outcomes {
        let mut flows = OpenFlows::new(&LIMITS);
        assert!(!flows.postpone(1));
        assert_eq!(flows.look(1, DATA, 0.0), Look::Reader(Reader::Judgement));
        flows.judge(1);
        flows.rules_changed();
        assert_eq!((flows.open(1, None, false, at(0.0), 0.0), flows.cut(1)), (Opening::Stale, false));
        for count in [9, 0, i64::MAX, -1] {
            assert_eq!(flows.look(1, Seen { count, ..other }, 0.0), Look::Step(Step::Pass(count.max(0) as u64)));
        }
        flows.judge(1);
        outcome(&mut flows);
        assert_eq!((flows.reading(1) & state::JUDGED, flows.look(1, other, 1.0)), (0, next));
    }
}

#[test]
fn an_inspection_past_its_age_gives_its_slot_back() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 1..4 {
        opened(&mut flows, id, 0.0);
        assert_eq!(flows.read(id, Reader::Inspection, false), id < 3);
    }
    let other = Seen { outbound: false, ..DATA };
    assert!(matches!(flows.pass(1, other, 0.0), Step::Pass(_)) && matches!(flows.pass(1, other, 11.0), Step::Linger(_)));
    assert_eq!((flows.look(1, DATA, 11.0), flows.read(3, Reader::Inspection, false)), (Look::Reader(Reader::Inspection), true));
}

fn admitted(flows: &mut OpenFlows, id: u128, now: f64) {
    flows.judge(id);
    assert!(flows.admit(id, now));
    assert_eq!(flows.open(id, None, false, at(now), now), Opening::Open);
}

#[test]
fn a_flow_the_proxy_does_not_take_is_dropped_after_its_grace() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 1..4 {
        admitted(&mut flows, id, 0.0);
    }
    assert_eq!((flows.rest(1, false), flows.sizes()[6]), (Some(Rest::PassAndWatch), 3));
    assert!(flows.proxy_takes(1) && flows.rest(1, false) == Some(Rest::Allow));
    assert!(flows.overdue(1.9, 9).is_empty());
    assert_eq!((flows.overdue(2.0, 1).len(), flows.overdue(2.0, 9).len(), flows.has_admissions()), (1, 1, false));
    assert_eq!((flows.rest(2, false), flows.rest(2, true), flows.rest(3, false)), (Some(Rest::Drop), Some(Rest::Allow), Some(Rest::Drop)));
    flows.set_late(2, false);
    assert_eq!(flows.rest(2, false), Some(Rest::Allow));
}

#[test]
fn the_grace_starts_when_the_flow_is_let_through() {
    let mut flows = OpenFlows::new(&LIMITS);
    flows.judge(1);
    assert!(flows.admit(1, 100.0) && flows.overdue(700.0, 9).is_empty());
    assert_eq!(flows.open(1, None, true, at(0.0), 700.0), Opening::Open);
    assert!(flows.overdue(701.0, 9).is_empty());
    assert_eq!(flows.overdue(702.0, 9), [1]);
}

#[test]
fn what_the_proxy_declined_is_not_admitted_once() {
    let mut flows = OpenFlows::new(&LIMITS);
    assert!(!flows.proxy_declines(1, 0.0) && flows.has_admissions());
    flows.judge(1);
    assert!(flows.open(1, None, false, at(0.0), 0.0) == Opening::Open && !flows.admit(1, 0.0) && flows.admit(1, 0.0));
    assert!(flows.proxy_declines(1, 0.0) && !flows.awaits_proxy(1) && !flows.has_admissions());
}

#[test]
fn a_flow_judged_again_keeps_its_admission_only_while_it_is_held() {
    for is_held in [false, true] {
        let mut flows = OpenFlows::new(&LIMITS);
        flows.judge(1);
        assert!(flows.admit(1, 0.0));
        flows.rules_changed();
        assert!(!flows.proxy_declines(2, 0.0));
        assert_eq!(flows.open(1, None, is_held, at(0.0), 0.0), Opening::Stale);
        assert_eq!(flows.awaits_proxy(1), is_held);
        flows.judge(2);
        flows.rules_changed();
        assert_eq!(flows.open(2, None, is_held, at(0.0), 0.0), Opening::Stale);
        assert!(!flows.admit(2, 0.0));
    }
}

#[test]
fn an_admission_goes_with_its_flow() {
    let ends: [fn(&mut OpenFlows); 7] = [
        |flows| assert!(flows.drop_flow(1, false)),
        |flows| assert!(flows.drop_flow(1, true)),
        |flows| assert!(flows.report(1, (0, 0), true, at(1.0)).closed),
        |flows| (2..14).for_each(|id| opened(flows, id, 700.0)),
        |flows| assert!(flows.cut(1) && flows.awaits_proxy(1) && !flows.may_pass(1)),
        |flows| assert!(flows.cut(1) && flows.look(1, DATA, 0.0) == Look::Step(Step::Drop)),
        |flows| assert!(flows.cut(1) && flows.rest(1, false).is_none()),
    ];
    for end in ends {
        let mut flows = OpenFlows::new(&LIMITS);
        admitted(&mut flows, 1, 0.0);
        end(&mut flows);
        assert!(!flows.awaits_proxy(1) && !flows.has_admissions());
    }
    for is_postponed in [false, true] {
        let mut flows = OpenFlows::new(&LIMITS);
        flows.judge(1);
        flows.report(1, (0, 0), true, at(0.0));
        assert!(flows.admit(1, 0.0));
        assert!(if is_postponed { flows.postpone(1) } else { flows.open(1, None, false, at(0.0), 0.0) == Opening::Closed });
        assert!(!flows.awaits_proxy(1));
        flows.judge(2);
        assert!(flows.admit(2, 0.0) && !flows.postpone(2) && flows.awaits_proxy(2));
    }
}

#[test]
fn no_order_of_calls_leaves_a_reader_behind() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    for _ in 0..200 {
        let mut flows = OpenFlows::new(&LIMITS);
        let mut now = 0.0;
        let mut in_judgement = std::collections::HashSet::new();
        for _ in 0..400 {
            let id = u128::from(random(7));
            let odd = [0, 1, 1_400, i64::MAX, i64::MIN, -1][random(6) as usize];
            let seen = Seen { offset: odd, count: [0, 9, i64::MAX, -5][random(4) as usize], outbound: random(2) == 0 };
            now += [0.0, 0.5, 3.0, 700.0, f64::NAN][if random(200) == 0 { 4 } else { random(4) as usize }];
            if now.is_nan() {
                now = 1e6;
            }
            let was_refused = flows.is_refused(id);
            match random(20) {
                0 => { flows.judge(id); in_judgement.insert(id); }
                1..=3 => {
                    flows.judge(id);
                    let (is_admitted, is_held) = (random(2) == 0 && flows.admit(id, now), random(2) == 0);
                    if random(9) == 0 {
                        flows.rules_changed();
                    }
                    let opening = flows.open(id, None, is_held, at(now), now);
                    assert!(opening != Opening::Open || flows.awaits_proxy(id) || !is_admitted);
                    if opening == Opening::Stale && is_held { in_judgement.insert(id); } else { in_judgement.remove(&id); }
                }
                4 => { let _ = flows.postpone(id); in_judgement.remove(&id); }
                16 => { let must_relay = flows.awaits_proxy(id); assert!(flows.proxy_takes(id) == must_relay && !flows.proxy_takes(id)); }
                17 => { let must_close = flows.awaits_proxy(id); assert!(flows.proxy_declines(id, now) == must_close && !flows.awaits_proxy(id)); }
                18 => flows.forget_admission(id),
                19 => {
                    let most = random(3) as usize;
                    let late = flows.overdue(now, most);
                    assert!(late.len() <= most && late.iter().all(|id| flows.is_open(*id) && !flows.awaits_proxy(*id)));
                    assert!(late.iter().all(|id| flows.is_cut(*id) || flows.rest(*id, false) == Some(Rest::Drop)));
                }
                5 => { let _ = flows.cut(id); }
                6 => { let _ = flows.drop_flow(id, random(2) == 0); in_judgement.remove(&id); }
                7 => { let _ = flows.report(id, (random(9), u64::MAX), random(2) == 0, at(now)); }
                8 => { let _ = flows.read(id, [Reader::Inspection, Reader::Name, Reader::Lookup, Reader::Rest][random(4) as usize], random(2) == 0); }
                9 => { let _ = flows.name_read(id, random(2) == 0); }
                10 => flows.end_inspection(id),
                11 => { let _ = flows.set_late(id, random(2) == 0); }
                12 => flows.asked(id, 3, "a.example"),
                13 => { let _ = flows.answers(id, 3, "a.example"); }
                14 => assert!(!was_refused || flows.rest(id, random(2) == 0).is_none()),
                _ => {
                    let look = flows.look(id, seen, now);
                    if look == Look::Reader(Reader::Judgement) {
                        in_judgement.insert(id);
                    }
                    assert!(!was_refused || look == Look::Step(Step::Drop));
                    if matches!(look, Look::Reader(_)) && random(2) == 0 {
                        assert!(flows.may_pass(id) || flows.pass(id, seen, now) == Step::Drop);
                    }
                }
            }
            for id in 0..7 {
                let reading = flows.reading(id) & !state::REFUSED;
                assert!(reading == 0 || (reading == state::WAITS || reading == state::JUDGED) && !flows.is_open(id) || flows.is_open(id) && !flows.is_cut(id), "{id} {reading}");
                assert!(!flows.awaits_proxy(id) || flows.is_open(id) || reading == state::WAITS || in_judgement.contains(&id), "{id} is admitted for ever");
            }
            let slots = (0..7).filter(|id| flows.reading(*id) & (state::INSPECTED | state::LINGERS) == state::INSPECTED).count();
            assert!(slots <= 2);
            assert_eq!(flows.readers.slots(), slots);
        }
    }
}

fn asks(alert: u128) -> Question {
    Question { alert, wait: 20.0, requires_allow: false, suspect: None }
}

#[test]
fn a_flow_is_held_only_by_the_rules_in_force() {
    let mut flows = OpenFlows::new(&LIMITS);
    assert_eq!(flows.hold(1, &asks(11), 0.0), Holding::Stale);
    flows.judge(1);
    flows.rules_changed();
    assert_eq!((flows.hold(1, &asks(11), 0.0), flows.held.len()), (Holding::Stale, 0));
    flows.judge(1);
    assert_eq!((flows.hold(1, &asks(11), 0.0), flows.sizes()[7]), (Holding::Held, 1));
    flows.rules_changed();
    assert_eq!(flows.open(1, None, true, at(1.0), 1.0), Opening::Stale);
    flows.judge(1);
    assert_eq!(flows.open(1, None, true, at(1.0), 1.0), Opening::Open);
}

#[test]
fn a_flow_too_many_is_not_held_and_still_opens() {
    let mut flows = OpenFlows::new(&LIMITS);
    for id in 1..=3 {
        flows.judge(id);
        assert_eq!(flows.hold(id, &asks(id), 0.0), if id < 3 { Holding::Held } else { Holding::Full });
    }
    assert_eq!(flows.open(3, None, false, at(0.0), 0.0), Opening::Open);
}

#[test]
fn a_flow_judged_again_before_it_was_held_keeps_no_admission() {
    let mut flows = OpenFlows::new(&LIMITS);
    flows.judge(1);
    assert!(flows.admit(1, 0.0));
    flows.rules_changed();
    assert_eq!(flows.hold(1, &asks(11), 0.0), Holding::Stale);
    assert!(!flows.awaits_proxy(1));
    flows.judge(1);
    assert!(flows.admit(1, 0.0));
    assert_eq!(flows.hold(1, &asks(11), 0.0), Holding::Held);
    assert!(flows.awaits_proxy(1));
}

#[test]
fn an_id_used_again_keeps_no_admission() {
    let mut flows = OpenFlows::new(&LIMITS);
    admitted(&mut flows, 1, 0.0);
    flows.judge(1);
    assert!(!flows.awaits_proxy(1) && flows.admit(1, 9.0));
    flows.judge(1);
    assert!(flows.awaits_proxy(1));
    flows.forget_admission(1);
    assert!(flows.open(1, None, false, at(9.0), 9.0) == Opening::Open);
    assert!(flows.overdue(99.0, 9).is_empty() && !flows.is_refused(1));
    admitted(&mut flows, 3, 9.0);
    assert!(!flows.postpone(3) && !flows.awaits_proxy(3));
    flows.judge(4);
    assert!(flows.admit(4, 9.0) && !flows.postpone(4) && flows.awaits_proxy(4));
    assert_eq!(flows.look(4, DATA, 9.0), Look::Reader(Reader::Judgement));
    flows.judge(4);
    assert!(flows.awaits_proxy(4));
    flows.proxy_declines(2, 9.0);
    flows.judge(2);
    assert!(!flows.admit(2, 9.0));
}
