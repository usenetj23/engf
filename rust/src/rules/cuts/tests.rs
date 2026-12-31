use crate::rules::connection::Nobody;
use crate::rules::samples::*;

const EVENING: (u8, i64, i64) = (0x7f, 1_200, 1_260);

fn cuts(new: &Sample, old: &Sample) -> bool {
    cuts_of(&to("a.test"), new, old)
}

fn cuts_of(c: &SampleConnection, new: &Sample, old: &Sample) -> bool {
    let (new, old, open) = (new.read(), old.read(), SampleConnection { is_open: true, ..c.clone() });
    let before = SampleConnection { now: old.last_moment(NOW), ..open.clone() };
    open.ask(&Nobody, |now| before.ask(&Nobody, |before| new.cuts(now, &old, before))).unwrap()
}

fn denies(s: &Sample, c: &SampleConnection) -> bool {
    c.ask(&Nobody, |question| s.read().decide(question)).unwrap().action == DENY
}

fn of_group(place: u32) -> Vec<u8> {
    [vec![2], place.to_le_bytes().to_vec()].concat()
}

fn tagged(places: &[u32]) -> Vec<u8> {
    [vec![3], list(&places.iter().map(|place| place.to_le_bytes().to_vec()).collect::<Vec<_>>())].concat()
}

fn temporary(id: u8) -> SampleRule {
    SampleRule { is_temporary: true, ..rule(id, DENY) }
}

fn model(id: u8) -> SampleRule {
    SampleRule { limits_model: true, ..rule(id, DENY) }
}

#[test]
fn only_a_deny_with_an_end_that_is_new_cuts() {
    let nothing = sample(&[]);
    assert!(cuts(&sample(&[temporary(1)]), &nothing) && !cuts(&sample(&[rule(1, DENY)]), &nothing) && !cuts(&sample(&[rule(1, ALLOW)]), &nothing));
    assert!(!cuts(&sample(&[temporary(1)]), &sample(&[temporary(1)])));
    for before in [SampleRule { is_enabled: false, ..temporary(1) }, SampleRule { action: ALLOW, ..temporary(1) }, temporary(2)] {
        assert!(cuts(&sample(&[temporary(1)]), &sample(&[before])));
    }
    assert!(!cuts(&Sample { only_monitors: true, ..sample(&[temporary(1)]) }, &nothing));
    assert!(cuts(&Sample { is_strict: true, ..nothing.clone() }, &nothing));
}

#[test]
fn the_rule_of_a_model_cuts_when_it_comes_into_force() {
    let (on, off) = (sample(&[model(1)]), Sample { groups: vec![(GROUP, false, false)], ..sample(&[model(1)]) });
    assert!(cuts(&on, &off) && !cuts(&off, &on) && !cuts(&on, &on));
    assert!(cuts(&on, &Sample { pause: Some(Some(NOW)), ..on.clone() }));
}

#[test]
fn the_end_of_a_pause_ends_what_a_timed_deny_would_have_stopped() {
    for (rule, ends) in [(temporary(1), true), (SampleRule { schedule: 0, ..rule(1, DENY) }, true), (SampleRule { section_schedule: 0, ..rule(1, DENY) }, true), (rule(1, DENY), false)] {
        let after = Sample { schedules: vec![(0x7f, 0, 1_439)], ..sample(&[rule]) };
        for until in [None, Some(NOW), Some(NOW + 9.0)] {
            assert_eq!(cuts(&after, &Sample { pause: Some(until), ..after.clone() }), ends, "{until:?}");
        }
    }
    for (who, ends) in [(of_group(0), true), (of_group(1), false), (tagged(&[0]), true), (tagged(&[0, 1]), false), (tagged(&[0, 2]), true)] {
        let app_groups = vec![(0, vec![reference("/a")]), (super::ALWAYS, vec![reference("/a")]), (super::ALWAYS, vec![reference("/b")])];
        let after = Sample { schedules: vec![(0x7f, 0, 1_439)], app_groups, ..sample(&[SampleRule { who, ..rule(1, DENY) }]) };
        assert_eq!(cuts(&after, &Sample { pause: Some(None), ..after.clone() }), ends);
    }
    let blocked = SampleList { id: 9, status: 1, is_for_browsers: false, schedule: 0, group_schedule: super::ALWAYS, hosts: vec!["a.test"] };
    for (schedule, group_schedule, ends) in [(0, super::ALWAYS, true), (super::ALWAYS, 0, true), (super::ALWAYS, super::ALWAYS, false)] {
        let after = Sample { schedules: vec![(0x7f, 0, 1_439)], lists: vec![SampleList { schedule, group_schedule, ..blocked.clone() }], ..sample(&[]) };
        assert_eq!(cuts(&after, &Sample { pause: Some(None), ..after.clone() }), ends);
    }
}

#[test]
fn the_end_of_a_pause_finds_a_program_as_a_new_connection_does() {
    let (named, other) = (signed("com.a", "TEAM"), signed("com.b", "TEAM"));
    let of = |program| SampleConnection { program, ..to("a.test") };
    let inside = SampleProgram { container: Some("com.a"), ..at("/inside") };
    let started = SampleConnection { starter: Some(spoiled("com.a", "TEAM")), ..to("a.test") };
    for (c, covers_helpers, is_found) in [
        (of(spoiled("com.a", "TEAM")), false, true), (of(spoiled("com.a", "OTHER")), false, false), (of(spoiled("com.c", "TEAM")), false, false),
        (of(inside), false, true), (started.clone(), true, true), (started, false, false),
    ] {
        let ends = |who, groups: &[(u32, &Vec<u8>)]| {
            let app_groups = groups.iter().map(|(schedule, member)| (*schedule, vec![(*member).clone()])).collect();
            let after = Sample { schedules: vec![(0x7f, 0, 1_439)], app_groups, ..sample(&[SampleRule { who, covers_helpers, ..rule(1, DENY) }]) };
            assert_eq!(denies(&after, &c), is_found);
            cuts_of(&c, &after, &Sample { pause: Some(None), ..after.clone() })
        };
        assert_eq!(ends(of_group(0), &[(0, &named)]), is_found);
        assert_eq!(ends(tagged(&[0]), &[(0, &named)]), is_found);
        assert_eq!(ends(tagged(&[0, 1]), &[(0, &named), (super::ALWAYS, &other)]), is_found);
        assert!(!ends(tagged(&[0, 1]), &[(0, &named), (super::ALWAYS, &named)]));
    }
}

#[test]
fn the_end_of_a_pause_goes_by_the_group_that_names_the_program() {
    let c = SampleConnection { program: SampleProgram { container: Some("com.a"), ..at("/inside") }, ..to("a.test") };
    let app_groups = vec![(0, vec![reference("/inside")]), (super::ALWAYS, vec![signed("com.a", "TEAM")])];
    let after = Sample { schedules: vec![(0x7f, 0, 1_439)], app_groups, ..sample(&[SampleRule { who: tagged(&[0, 1]), ..rule(1, DENY) }]) };
    assert!(cuts_of(&c, &after, &Sample { pause: Some(None), ..after.clone() }));
}

#[test]
fn the_end_of_a_pause_finds_what_an_allow_asks_for_by_a_claim() {
    let c = SampleConnection { program: spoiled("com.a", "TEAM"), ..to("a.test") };
    for (schedule, ends) in [(0, true), (super::ALWAYS, false)] {
        let after = Sample { schedules: vec![(0x7f, 0, 1_439)], app_groups: vec![(schedule, vec![signed("com.a", "TEAM")])],
                             ..sample(&[SampleRule { who: tagged(&[0]), vpn: 1, ..rule(1, ALLOW) }]) };
        assert!(denies(&after, &c));
        assert_eq!(cuts_of(&c, &after, &Sample { pause: Some(None), ..after.clone() }), ends);
    }
}

#[test]
fn new_rules_and_a_schedule_find_a_program_by_its_claim() {
    let c = SampleConnection { program: spoiled("com.a", "TEAM"), clock: Some((2, 1_200)), ..to("a.test") };
    let who = [vec![1], signed("com.a", "TEAM")].concat();
    for with in [temporary(1), model(1), SampleRule { schedule: 0, ..rule(1, DENY) }] {
        let after = Sample { schedules: vec![EVENING], ..sample(&[SampleRule { who: who.clone(), ..with }]) };
        assert!(cuts_of(&c, &after, &sample(&[])) && !cuts_of(&c, &after, &after));
    }
    for (who, schedule) in [(who, 0), (of_group(0), super::ALWAYS), (tagged(&[0]), super::ALWAYS)] {
        let rules = Sample { schedules: vec![EVENING], app_groups: vec![(0, vec![signed("com.a", "TEAM")])], ..sample(&[SampleRule { who, schedule, ..rule(1, DENY) }]) };
        let before = SampleConnection { clock: Some((2, 1_199)), ..c.clone() };
        assert!(c.ask(&Nobody, |now| before.ask(&Nobody, |since| rules.read().schedule_cuts(now, since))).unwrap());
    }
}

#[test]
fn a_schedule_ends_what_it_turned_into_a_denied_connection() {
    let at = |minute| SampleConnection { clock: Some((2, minute)), ..to("a.test") };
    let evening = Sample { schedules: vec![EVENING], ..sample(&[SampleRule { schedule: 0, ..rule(1, DENY) }]) };
    let cut = |s: &Sample, since: u16, now: u16| {
        let rules = s.read();
        at(now).ask(&Nobody, |now| at(since).ask(&Nobody, |since| rules.schedule_cuts(now, since))).unwrap()
    };
    assert!(cut(&evening, 1_199, 1_200) && !cut(&evening, 1_200, 1_201) && !cut(&evening, 1_259, 1_260));
    let asks = Sample { rules: vec![SampleRule { action: ASK, ..evening.rules[0].clone() }], ..evening.clone() };
    assert!(!cut(&asks, 1_199, 1_200));
}

#[test]
fn what_the_clock_changed_is_told_apart() {
    let s = Sample { schedules: vec![EVENING], ..sample(&[SampleRule { expires: Some(NOW), ..rule(1, DENY) }, SampleRule { is_enabled: false, expires: Some(NOW + 50.0), ..rule(2, DENY) }]) };
    let rules = s.read();
    let clock = |minute| Some(crate::schedule::Clock { weekday: 2, minute });
    assert_eq!(rules.moved((NOW - 1.0, clock(1_199)), (NOW, clock(1_200))), 1 | 2);
    assert_eq!(rules.moved((NOW, clock(1_200)), (NOW + 60.0, clock(1_201))), 0);
    assert_eq!(rules.moved((NOW, clock(1_259)), (NOW + 60.0, clock(1_260))), 1);
}

#[test]
fn a_schedule_ends_what_a_list_only_reported() {
    let reported = SampleList { id: 9, status: 2, is_for_browsers: false, schedule: super::ALWAYS, group_schedule: super::ALWAYS, hosts: vec!["a.test"] };
    let evening = Sample { schedules: vec![EVENING], lists: vec![reported], ..sample(&[SampleRule { schedule: 0, ..rule(1, DENY) }]) };
    let (now, before) = ([1_200, 1_199]).map(|minute| SampleConnection { clock: Some((2, minute)), ..to("a.test") }).into();
    let rules = evening.read();
    let was = before.ask(&Nobody, |question| rules.decide(question)).unwrap();
    assert_eq!((was.action, was.outcome), (DENY, super::Outcome::ReportOnly as u8));
    assert!(now.ask(&Nobody, |now| before.ask(&Nobody, |since| rules.schedule_cuts(now, since))).unwrap());
}

#[test]
fn the_rule_of_a_model_that_only_bound_before_is_new() {
    let c = SampleConnection { program: spoiled("com.other", "TEAM"), ..to("a.test") };
    let by_team = |action| SampleRule { who: [vec![5], text("TEAM")].concat(), action, ..model(1) };
    let before = sample(&[by_team(ALLOW), rule(2, DENY)]);
    assert!(denies(&before, &c));
    assert!(cuts_of(&c, &sample(&[by_team(DENY)]), &before));
    assert!(!cuts_of(&c, &sample(&[by_team(DENY)]), &sample(&[by_team(DENY), rule(2, DENY)])));
}
