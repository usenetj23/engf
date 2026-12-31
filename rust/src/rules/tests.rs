use super::connection::Nobody;
use super::matching::Check;
use super::samples::*;
use super::*;

fn decide(sample: &Sample, connection: &SampleConnection) -> Decision {
    connection.ask(&Nobody, |question| sample.read().decide(question)).unwrap()
}

fn system(path: &'static str) -> SampleProgram {
    SampleProgram { signing: 1, ..at(path) }
}

fn outcome(sample: &Sample, connection: &SampleConnection) -> (u8, u8, u32) {
    let d = decide(sample, connection);
    (d.cause, d.action, d.place)
}

fn by_rule(action: u8, place: u32) -> (u8, u8, u32) {
    (Cause::Rule as u8, action, place)
}

fn blocklist(id: u8, status: u8, hosts: &[&'static str]) -> SampleList {
    SampleList { id, status, is_for_browsers: false, schedule: ALWAYS, group_schedule: ALWAYS, hosts: hosts.to_vec() }
}

#[test]
fn a_rule_decides_and_without_one_the_mode() {
    assert_eq!(outcome(&sample(&[rule(1, DENY)]), &to("a.test")), by_rule(DENY, 0));
    let other = SampleRule { matcher: host("b.test"), ..rule(1, DENY) };
    assert_eq!(outcome(&Sample { outgoing: ASK, ..sample(&[other]) }, &to("a.test")), (Cause::ModeDefault as u8, ASK, 0));
}

#[test]
fn the_narrowest_rule_wins() {
    let by_domain = SampleRule { matcher: domain("test"), ..rule(1, ALLOW) };
    let by_host = SampleRule { matcher: host("a.test"), ..rule(2, DENY) };
    let by_program = SampleRule { who: program("/a"), ..rule(3, ALLOW) };
    let by_port = SampleRule { ports: vec![1, 187, 1], ..rule(4, DENY) };
    let all = [by_program.clone(), by_port, by_domain, by_host];
    assert_eq!(outcome(&sample(&all), &to("a.test")), by_rule(DENY, 3));
    assert_eq!(outcome(&sample(&all[..3]), &to("a.test")), by_rule(ALLOW, 2));
    assert_eq!(outcome(&sample(&all[..2]), &to("a.test")), by_rule(DENY, 1));
    assert_eq!(outcome(&sample(&[by_program.clone(), rule(5, DENY)]), &to("a.test")), by_rule(ALLOW, 0));
    assert_eq!(outcome(&sample(&[by_program.clone(), SampleRule { action: ASK, ..by_program.clone() }]), &to("a.test")), by_rule(ASK, 1));
}

#[test]
fn a_managed_rule_beats_priority_rules_and_the_order() {
    let managed = SampleRule { standing: 2, ..rule(1, ALLOW) };
    let priority = SampleRule { standing: 1, ..rule(2, DENY) };
    let strict = |id| SampleRule { needs_allow: true, ..rule(id, ASK) };
    for (rules, place) in [(vec![strict(1), rule(2, ASK)], 0), (vec![rule(1, ASK), strict(2)], 1)] {
        assert_eq!(outcome(&sample(&rules), &to("a.test")), by_rule(ASK, place));
    }
    assert_eq!(outcome(&sample(&[strict(2), rule(1, DENY)]), &to("a.test")), by_rule(DENY, 1));
    let narrow = SampleRule { matcher: host("a.test"), ..rule(3, ASK) };
    let all = sample(&[narrow, priority, managed]);
    assert_eq!(outcome(&all, &to("a.test")), by_rule(ALLOW, 2));
    let ordered = Sample { order: Some(vec![3, 2]), ..all.clone() };
    assert_eq!(outcome(&ordered, &to("a.test")), by_rule(ALLOW, 2));
    let without = |s: &Sample| Sample { rules: s.rules[..2].to_vec(), ..s.clone() };
    assert_eq!(outcome(&without(&ordered), &to("a.test")), by_rule(ASK, 0));
    assert_eq!(outcome(&without(&all), &to("a.test")), by_rule(DENY, 1));
}

#[test]
fn a_rule_takes_part_only_with_its_group() {
    let mut s = sample(&[rule(1, DENY)]);
    let decides = |s: &Sample| outcome(s, &to("a.test")).0 == Cause::Rule as u8;
    s.profile = Some(vec![]);
    assert!(!decides(&s));
    s.groups = vec![(GROUP, true, true)];
    assert!(decides(&s));
    s.groups = vec![(GROUP, false, true)];
    assert!(!decides(&s));
    s.groups = vec![];
    assert!(!decides(&s));
}

#[test]
fn schedules_and_ends_hold_rules_off() {
    let with = |rule: SampleRule| Sample { schedules: vec![(0, 0, 720), (0, 0, 60)], ..sample(&[rule]) };
    let decides = |rule: SampleRule| outcome(&with(rule), &to("a.test")).0 == Cause::Rule as u8;
    assert!(decides(SampleRule { schedule: 0, section_schedule: 0, ..rule(1, DENY) }));
    assert!(!decides(SampleRule { schedule: 1, ..rule(1, DENY) }));
    assert!(!decides(SampleRule { section_schedule: 1, ..rule(1, DENY) }));
    assert_eq!(outcome(&with(SampleRule { schedule: 0, ..rule(1, DENY) }), &SampleConnection { clock: None, ..to("a.test") }).0, Cause::ModeDefault as u8);
    let changing = |schedule| with(SampleRule { schedule, scheduled: Some(ALLOW), ..rule(1, DENY) });
    assert_eq!(outcome(&changing(0), &to("a.test")), by_rule(ALLOW, 0));
    assert_eq!(outcome(&changing(1), &to("a.test")), by_rule(DENY, 0));
    assert!(decides(SampleRule { expires: Some(NOW + 1.0), ..rule(1, DENY) }));
    assert!(!decides(SampleRule { expires: Some(NOW), ..rule(1, DENY) }));
}

#[test]
fn a_schedule_that_is_gone_loosens_nothing() {
    const GONE: u32 = ALWAYS - 1;
    let of = |rule: SampleRule| Sample { schedules: vec![(0, 0, 720)], ..sample(&[rule]) };
    let found = |s: &Sample| outcome(s, &to("a.test"));
    let by_mode = Cause::ModeDefault as u8;
    for (action, is_strict) in [(ALLOW, false), (DENY, true), (ASK, false), (PASS, false)] {
        for rule in [SampleRule { schedule: GONE, ..rule(1, action) }, SampleRule { section_schedule: GONE, ..rule(1, action) }] {
            let found = found(&of(rule));
            assert_eq!(found, if is_strict { by_rule(action, 0) } else { (by_mode, found.1, found.2) }, "{action}");
        }
    }
    for (own, scheduled, holds) in [
        (ALLOW, DENY, DENY), (DENY, ALLOW, DENY), (ALLOW, ASK, ASK), (ASK, ALLOW, ASK), (ASK, DENY, DENY), (DENY, ASK, DENY), (PASS, ASK, PASS), (ASK, PASS, ASK),
        (PASS, DENY, DENY),
    ] {
        let found = found(&of(SampleRule { schedule: GONE, scheduled: Some(scheduled), ..rule(1, own) }));
        assert_eq!(found, if holds == PASS { (by_mode, found.1, found.2) } else { by_rule(holds, 0) }, "{own} {scheduled}");
    }
    for (relay, scheduled, holds) in [(3, ASK, ALLOW), (5, ASK, ALLOW), (3, PASS, ALLOW), (5, PASS, ALLOW), (7, DENY, DENY), (1, ASK, ASK)] {
        let routed = SampleRule { schedule: GONE, scheduled: Some(scheduled), relay, ..rule(1, ALLOW) };
        assert_eq!(found(&of(routed)), by_rule(holds, 0), "{relay} {scheduled}");
    }
    for gone in [SampleRule { schedule: GONE, ..rule(1, ASK) }, SampleRule { section_schedule: GONE, ..rule(1, ASK) }] {
        let ask = SampleRule { matcher: host("a.test"), ..gone };
        let wider = Sample { rules: vec![ask.clone(), rule(2, DENY)], ..of(ask.clone()) };
        assert_eq!(found(&wider), by_rule(DENY, 1));
        let silent = Sample { outgoing: DENY, ..of(ask) };
        assert_eq!((found(&silent).0, found(&silent).1), (by_mode, DENY));
    }
    let closed = Sample { schedules: vec![(0, 0, 60)], ..of(SampleRule { schedule: GONE, section_schedule: 0, ..rule(1, DENY) }) };
    assert_eq!(found(&closed).0, by_mode);
}

#[test]
fn what_comes_before_any_rule() {
    let all = Sample {
        pause: Some(None), call_apps: vec![reference("/a")], limited: vec![reference("/a")], limited_until: Some(NOW + 60.0), ..sample(&[rule(1, ALLOW)])
    };
    let cause = |s: &Sample, c: &SampleConnection| outcome(s, c).0;
    let a = to("a.test");
    assert_eq!(cause(&Sample { filters: false, ..all.clone() }, &a), Cause::FilterOff as u8);
    let dhcp = SampleConnection { program: system("/usr/libexec/configd"), port: 67, transport: 2, ..a.clone() };
    assert_eq!(cause(&all, &dhcp), Cause::SystemEssential as u8);
    assert_ne!(cause(&all, &SampleConnection { program: at("/usr/libexec/configd"), ..dhcp.clone() }), Cause::SystemEssential as u8);
    assert_ne!(cause(&all, &SampleConnection { transport: 1, ..dhcp }), Cause::SystemEssential as u8);
    assert_eq!(cause(&all, &a), Cause::Paused as u8);
    assert_eq!(cause(&Sample { lockdown: true, ..all.clone() }, &a), Cause::CallMode as u8);
    let held = Sample { pause: Some(Some(NOW)), ..all };
    assert_eq!(cause(&held, &a), Cause::CallMode as u8);
    let limited = Sample { call_apps: vec![], ..held.clone() };
    assert_eq!(cause(&limited, &a), Cause::DataLimit as u8);
    assert_eq!(cause(&Sample { limited_until: Some(NOW + 3.0 * 86_400.0), ..limited.clone() }, &a), Cause::Rule as u8);
    for passing in [SampleConnection { is_open: true, ..a.clone() }, SampleConnection { is_incoming: true, ..a.clone() }, SampleConnection { address: vec![127, 0, 0, 1], ..a }] {
        assert_eq!(cause(&held, &passing), Cause::Rule as u8);
    }
}

#[test]
fn a_rule_only_through_vpn_stops_what_leaves_outside() {
    let guarded = SampleRule { vpn: 1, ..rule(1, ALLOW) };
    assert_eq!(outcome(&sample(&[guarded.clone()]), &to("a.test")), (Cause::OutsideVpn as u8, DENY, 0));
    assert_eq!(outcome(&sample(&[guarded, rule(2, DENY)]), &to("a.test")), by_rule(DENY, 1));
    let all = Sample { kill_switch: true, ..sample(&[rule(1, ALLOW)]) };
    assert_eq!(outcome(&all, &to("a.test")).0, Cause::KillSwitch as u8);
    assert_eq!(outcome(&Sample { rules: vec![SampleRule { vpn: 2, ..rule(1, ALLOW) }], ..all }, &to("a.test")), by_rule(ALLOW, 0));
}

#[test]
fn a_list_denies_below_a_rule_as_narrow() {
    let lists = vec![blocklist(9, 1, &["b.test", "a.test"])];
    let listed = Sample { lists: lists.clone(), ..sample(&[SampleRule { matcher: domain("test"), ..rule(1, ALLOW) }]) };
    let d = decide(&listed, &to("a.test"));
    assert_eq!((d.cause, d.action, d.index, d.list, d.entry, d.alias), (Cause::Blocklist as u8, DENY, 0, 0, 1, 0));
    let excepted = Sample { lists, ..sample(&[SampleRule { matcher: host("a.test"), ..rule(1, ALLOW) }]) };
    assert_eq!(outcome(&excepted, &to("a.test")), by_rule(ALLOW, 0));
    assert_eq!(outcome(&Sample { order: Some(vec![9, 1]), ..excepted.clone() }, &to("a.test")).0, Cause::Blocklist as u8);
    let twice = Sample { lists: vec![blocklist(8, 1, &["a.test"]), blocklist(9, 1, &["a.test"])], order: Some(vec![9, 1, 8]), ..excepted };
    assert_eq!(outcome(&twice, &to("a.test")).0, Cause::Blocklist as u8);
}

#[test]
fn a_closed_list_does_not_hide_the_same_entry() {
    let mut s = sample(&[]);
    s.schedules = vec![(0, 0, 60), (0, 0, 720)];
    s.lists = vec![SampleList { schedule: 0, ..blocklist(8, 1, &["a.test"]) }, SampleList { schedule: 1, ..blocklist(9, 1, &["a.test"]) }];
    let d = decide(&s, &to("a.test"));
    assert_eq!((d.cause, d.index), (Cause::Blocklist as u8, 2));
    assert_eq!(s.read().lists().slots(View::InForce), [Slot { list: 0, index: 1 }, Slot { list: 1, index: 2 }]);
}

#[test]
fn an_alias_is_blocked_below_the_own_name() {
    let mut s = Sample { follows_aliases: true, lists: vec![blocklist(9, 1, &["*.tracker.test"])], ..sample(&[]) };
    let c = SampleConnection { aliases: vec!["cdn.test", "x.tracker.test"], ..to("shop.test") };
    assert_eq!((outcome(&s, &c).0, decide(&s, &c).alias), (Cause::Blocklist as u8, 2));
    assert_eq!(outcome(&s, &SampleConnection { port: 53, ..c.clone() }).0, Cause::ModeDefault as u8);
    let resolver = SampleConnection { program: system("/usr/sbin/mDNSResponder"), ..c.clone() };
    assert_eq!(outcome(&s, &resolver).0, Cause::ModeDefault as u8);
    assert_eq!(outcome(&s, &SampleConnection { program: at("/usr/sbin/mDNSResponder"), ..resolver }).0, Cause::Blocklist as u8);
    s.rules = vec![SampleRule { matcher: host("x.tracker.test"), ..rule(1, ALLOW) }];
    assert_eq!(outcome(&s, &c).0, Cause::ModeDefault as u8);
    s.rules = vec![SampleRule { matcher: domain("test"), ..rule(1, ALLOW) }];
    assert_eq!(outcome(&s, &c), by_rule(ALLOW, 0));
    s.rules = vec![];
    s.follows_aliases = false;
    assert_eq!(outcome(&s, &c).0, Cause::ModeDefault as u8);
}

#[test]
fn an_alias_without_a_place_keeps_its_rank() {
    let allowed = SampleRule { matcher: domain("shop.test"), ..rule(1, ALLOW) };
    let s = Sample { follows_aliases: true, lists: vec![blocklist(9, 1, &["x.tracker.test"])], order: Some(vec![]), ..sample(&[allowed]) };
    let c = SampleConnection { aliases: vec!["x.tracker.test"], ..to("a.shop.test") };
    assert_eq!(outcome(&s, &c), by_rule(ALLOW, 0));
    assert_eq!(outcome(&Sample { order: Some(vec![9]), ..s.clone() }, &c).0, Cause::Blocklist as u8);
    let both = Sample { lists: vec![blocklist(8, 1, &["x.tracker.test"]), blocklist(9, 1, &["a.shop.test"])], rules: vec![], ..s };
    assert_eq!(decide(&both, &c).alias, 0);
}

#[test]
fn a_report_only_list_only_reports() {
    let s = Sample { lists: vec![blocklist(9, 2, &["a.test"])], ..sample(&[]) };
    let d = decide(&s, &to("a.test"));
    assert_eq!((d.outcome, d.cause, d.action), (Outcome::ReportOnly as u8, Cause::Blocklist as u8, DENY));
    assert_eq!(decide(&s, &to("b.test")).outcome, Outcome::AsDecided as u8);
    let allowed = Sample { rules: vec![SampleRule { matcher: host("a.test"), ..rule(1, ALLOW) }], ..s.clone() };
    assert_eq!(decide(&allowed, &to("a.test")).outcome, Outcome::AsDecided as u8);
    let blocked = Sample { lists: vec![blocklist(8, 1, &["a.test"]), blocklist(9, 2, &["a.test"])], ..s };
    assert_eq!(decide(&blocked, &to("a.test")).outcome, Outcome::AsDecided as u8);
}

#[test]
fn monitoring_lets_through_but_not_past_lockdown() {
    let s = Sample { only_monitors: true, ..sample(&[rule(1, DENY)]) };
    let d = decide(&s, &to("a.test"));
    assert_eq!((d.outcome, d.action, d.place), (Outcome::Monitored as u8, DENY, 0));
    let d = decide(&Sample { lockdown: true, ..s }, &to("a.test"));
    assert_eq!((d.outcome, d.cause, d.action), (Outcome::AsDecided as u8, Cause::LockdownRule as u8, DENY));
}

#[test]
fn a_port_group_makes_one_rule_for_each_entry() {
    let grouped = |group: u8, transport| SampleRule { ports: vec![3, group, 0, 0, 0], transport, ..rule(1, DENY) };
    let s = Sample { port_groups: vec![vec![(80, 80, 0), (443, 443, 1), (8000, 8100, 2)]], ..sample(&[grouped(0, 0), grouped(5, 0), rule(2, ALLOW), grouped(0, 1)]) };
    let copies: Vec<_> = s.read().copies().iter().map(|c| (c.source, c.low, c.high, c.transport, c.is_from_group)).collect();
    assert_eq!(copies, [(0, 80, 80, 0, true), (0, 443, 443, 1, true), (0, 8000, 8100, 2, true), (2, 0, 0, 0, false), (3, 80, 80, 1, true), (3, 443, 443, 1, true)]);
    assert_eq!(outcome(&s, &to("a.test")).1, DENY);
    assert_eq!(outcome(&s, &SampleConnection { port: 22, ..to("a.test") }), by_rule(ALLOW, 3));
}

#[test]
fn the_lookup_leaves_out_no_rule() {
    let who = [vec![0], program("/a"), program("/b")];
    let servers = [vec![0], host("x.a.test"), domain("a.test"), domain("test"), [&[3, 4, 0, 0, 0, 1, 2, 0, 0][..], &[16]].concat(), vec![4], vec![10, 0, 0, 0, 0]];
    let ports = [vec![0], vec![1, 187, 1], vec![2, 0, 0, 255, 1]];
    let mut rules = Vec::new();
    for (n, who) in who.iter().enumerate() {
        for (m, matcher) in servers.iter().enumerate() {
            rules.extend(ports.iter().enumerate().map(|(k, ports)| {
                SampleRule { who: who.clone(), matcher: matcher.clone(), ports: ports.clone(), ..rule(u8::try_from(n * 50 + m * 5 + k).unwrap(), DENY) }
            }));
        }
    }
    let rules = Sample { host_groups: vec![vec![host("x.a.test")]], ..sample(&rules) }.read();
    let mut found = 0;
    for name in ["x.a.test", "a.test", "test", "other"] {
        for (path, address, port) in [("/a", vec![1, 2, 3, 4], 443), ("/b", vec![9, 9, 9, 9], 80), ("/c", vec![], 5_000)] {
            let connection = SampleConnection { program: at(path), address, port, ..to(name) };
            connection.ask(&Nobody, |question| {
                let (app, c) = question.read(&rules).unwrap();
                let all: Vec<u32> = (0..).take(rules.rules.len()).filter(|index| rules.applicable(*index, &c, &app).is_some()).collect();
                assert_eq!(rules.all_applicable(&c, &app).map(|a| a.index).collect::<Vec<_>>(), all);
                found += all.len();
            });
        }
    }
    assert!(found > 100);
}

#[test]
fn asks_an_expression_once_and_only_when_it_matters() {
    let by_expression = SampleRule { matcher: vec![9, 0, 0, 0, 0], ..rule(1, DENY) };
    let asked = |rules: &[SampleRule], answer| {
        let (rules, ask) = (Sample { expressions: 1, ..sample(rules) }.read(), Counting { answer, ..Counting::default() });
        let action = to("a.test").ask(&ask, |question| rules.decide(question)).unwrap();
        (ask.asked.get(), action.cause == Cause::Rule as u8)
    };
    assert_eq!(asked(&[by_expression.clone(), by_expression.clone()], 1), (1, true));
    assert_eq!(asked(&[SampleRule { ports: vec![1, 1, 0], ..by_expression.clone() }], 1), (0, false));
    assert_eq!(asked(&[by_expression.clone()], 2), (1, true));
    assert_eq!(asked(&[SampleRule { action: ALLOW, ..by_expression.clone() }], 2), (1, false));
    let explained = |rule: SampleRule| {
        let (rules, ask) = (Sample { expressions: 1, ..sample(&[rule]) }.read(), Counting { answer: 1, ..Counting::default() });
        to("a.test").ask(&ask, |question| rules.explain(question, None)).unwrap();
        ask.asked.get()
    };
    assert_eq!(explained(by_expression.clone()), 1);
    assert_eq!(explained(SampleRule { who: program("/b"), ..by_expression.clone() }), 0);
    assert_eq!(explained(SampleRule { ports: vec![1, 1, 0], transport: 3, ..by_expression.clone() }), 1);
    assert_eq!(explained(SampleRule { ports: vec![1, 1, 0], transport: 3, direction: 1, ..by_expression.clone() }), 0);
    assert_eq!(explained(SampleRule { action: PASS, ..by_expression }), 0);
}

#[test]
fn explains_a_rule_that_is_switched_off() {
    let rules = sample(&[SampleRule { is_enabled: false, ..rule(7, DENY) }]).read();
    let explain = |decider| to("a.test").ask(&Nobody, |question| rules.explain(question, decider)).unwrap();
    assert_eq!(explain(None), []);
    let (off, direction) = (1, 1 << Check::Direction as u8);
    assert_eq!(explain(Some(id(7))), [Explained { index: 0, asked: off | direction, met: direction, action: DENY, is_decider: true, gives_way: false }]);
}

#[test]
fn finds_what_a_connection_sets_off() {
    let ask = |s: &Sample, c: &SampleConnection, query: fn(&Rules, &Question) -> Option<Vec<Found>>| {
        let rules = s.read();
        places(c.ask(&Nobody, |question| query(&rules, question)))
    };
    let extra = |id, action| SampleRule { has_extras: true, ..rule(id, action) };
    let s = sample(&[extra(1, PASS), extra(2, ALLOW), SampleRule { matcher: host("a.test"), ..extra(3, DENY) }, extra(4, PASS)]);
    assert_eq!(ask(&s, &to("a.test"), Rules::with_extras), [0, 2, 3]);
    assert_eq!(ask(&Sample { order: Some(vec![1, 3, 4, 2]), ..s.clone() }, &to("a.test"), Rules::with_extras), [0, 2]);
    let unlisted = Sample { order: Some(vec![]), ..sample(&[extra(1, PASS), extra(2, DENY)]) };
    assert_eq!(ask(&unlisted, &to("a.test"), Rules::with_extras), [1]);
    assert_eq!(ask(&Sample { filters: false, ..s }, &to("a.test"), Rules::with_extras), []);
    let named = |action| Sample { host_groups: vec![vec![host("b.test")]], ..sample(&[SampleRule { matcher: vec![10, 0, 0, 0, 0], ..rule(1, action) }]) };
    assert_eq!(ask(&named(DENY), &to("a.test"), Rules::patterns), [0]);
    assert_eq!(ask(&named(ASK), &to("a.test"), Rules::patterns), []);
    let paced = Sample { speed_limits: vec![(reference("/b"), true), (reference("/a"), false)], ..sample(&[]) };
    assert_eq!(ask(&paced, &to("a.test"), Rules::speed_limit), [1]);
    assert_eq!(ask(&paced, &SampleConnection { transport: 2, ..to("a.test") }, Rules::speed_limit), []);
    assert_eq!(ask(&paced, &SampleConnection { transport: 2, program: at("/b"), ..to("a.test") }, Rules::speed_limit), [0]);
    assert_eq!(ask(&paced, &SampleConnection { is_incoming: true, ..to("a.test") }, Rules::speed_limit), []);
}

#[test]
fn a_kill_switch_route_holds_programs_nobody_knows() {
    let route = SampleRule { relay: 3, who: program("/b"), matcher: host("a.test"), ..rule(1, ALLOW) };
    let holds = |rule: &SampleRule, c: &SampleConnection| {
        let rules = sample(&[rule.clone()]).read();
        !places(c.ask(&Nobody, |question| rules.kill_switch_of_any_program(question))).is_empty()
    };
    assert!(holds(&route, &to("a.test")) && !holds(&route, &to("b.test")));
    assert!(holds(&route, &SampleConnection { host: None, ..to("a.test") }));
    assert!(!holds(&SampleRule { relay: 1, ..route.clone() }, &to("a.test")));
    assert!(!holds(&SampleRule { ports: vec![1, 1, 0], ..route.clone() }, &to("a.test")));
    assert!(!holds(&SampleRule { is_enabled: false, ..route }, &to("a.test")));
}

#[test]
fn finds_the_rule_that_denies_everything() {
    let denying = |s: &Sample| {
        let rules = s.read();
        places(to("a.test").ask(&Nobody, |question| rules.denying_all(question)))
    };
    assert_eq!(denying(&sample(&[rule(1, DENY), rule(2, ALLOW)])), [0]);
    assert_eq!(denying(&sample(&[SampleRule { direction: 1, ..rule(1, DENY) }, SampleRule { who: program("/a"), ..rule(2, DENY) }])), []);
    let asks_first = sample(&[rule(1, DENY), SampleRule { standing: 1, ..rule(2, ASK) }]);
    assert_eq!(denying(&asks_first), []);
    assert_eq!(denying(&Sample { order: Some(vec![1, 2]), ..asks_first.clone() }), [0]);
    let managed = Sample { rules: vec![rule(1, DENY), SampleRule { standing: 2, ..rule(2, ASK) }], order: Some(vec![1, 2]), ..asks_first };
    assert_eq!(denying(&managed), []);
    assert_eq!(outcome(&managed, &to("a.test")), by_rule(ASK, 1));
}

#[test]
fn without_rules_only_the_essential_goes_through() {
    let on = Switches { filters: true, pause: None, lockdown: false, only_monitors: false };
    let without = |switches: &Switches, c: &SampleConnection| c.ask(&Nobody, |question| strict(switches, question));
    let with_strict = |c: &SampleConnection| decide(&Sample { is_strict: true, outgoing: ALLOW, trusts_local: true, ..sample(&[]) }, c);
    let action = |c: &SampleConnection| {
        let (alone, in_rules) = (without(&on, c), with_strict(c));
        assert_eq!((alone.cause, alone.action), (in_rules.cause, in_rules.action));
        alone.action
    };
    let from = |program: SampleProgram| SampleConnection { program, ..to("a.test") };
    let push = "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd";
    for needed in ["/usr/sbin/mDNSResponder", "/usr/libexec/mdmclient", push] {
        assert_eq!(action(&from(system(needed))), ALLOW, "{needed}");
        assert_eq!(action(&from(at(needed))), DENY, "{needed}");
        assert_eq!(action(&from(SampleProgram { signing: 0, ..system(needed) })), DENY, "{needed}");
        assert_eq!(action(&SampleConnection { is_incoming: true, ..from(system(needed)) }), DENY, "{needed}");
    }
    let own = SampleConnection { kinds: [false, false, false, true], ..to("a.test") };
    assert_eq!((action(&to("a.test")), action(&own), action(&from(system("/usr/sbin/sshd")))), (DENY, ALLOW, DENY));
    let nearby = SampleConnection { is_incoming: true, on_local_subnet: true, address: vec![192, 168, 0, 9], port: 22, ..from(system("/usr/libexec/sshd-session")) };
    assert_eq!(action(&nearby), DENY);
    assert_eq!(action(&SampleConnection { is_incoming: true, ..own }), DENY);
    assert_eq!(action(&SampleConnection { address: vec![127, 0, 0, 1], ..to("a.test") }), ALLOW);
    assert_eq!(action(&SampleConnection { port: 67, transport: 2, ..from(system("/usr/libexec/configd")) }), ALLOW);

    let seen = |switches: Switches| (without(&switches, &to("a.test")).cause, without(&switches, &to("a.test")).action, without(&switches, &to("a.test")).outcome);
    let (as_decided, monitored) = (Outcome::AsDecided as u8, Outcome::Monitored as u8);
    assert_eq!(seen(Switches { filters: false, ..on }), (Cause::FilterOff as u8, ALLOW, as_decided));
    assert_eq!(seen(Switches { pause: Some(None), ..on }), (Cause::Paused as u8, ALLOW, as_decided));
    assert_eq!(seen(Switches { pause: Some(Some(NOW)), ..on }), (Cause::NoRules as u8, DENY, as_decided));
    assert_eq!(seen(Switches { pause: Some(None), lockdown: true, ..on }), (Cause::NoRules as u8, DENY, as_decided));
    assert_eq!(seen(Switches { only_monitors: true, ..on }), (Cause::NoRules as u8, DENY, monitored));
    assert_eq!(seen(Switches { only_monitors: true, lockdown: true, ..on }), (Cause::NoRules as u8, DENY, as_decided));

    let broken = |switches: Switches| strict(&switches, &Question { app: &[], connection: &[], ask: &Nobody });
    assert_eq!((broken(on).action, broken(Switches { filters: false, ..on }).action), (DENY, ALLOW));
    assert_eq!(broken(Switches { only_monitors: true, ..on }).outcome, monitored);
}

#[test]
fn managed_rules_hold_without_the_users() {
    let managed = |id, action, name| SampleRule { standing: 2, matcher: host(name), ..rule(id, action) };
    let s = Sample { is_strict: true, ..sample(&[managed(1, ALLOW, "a.test"), managed(2, DENY, "b.test")]) };
    let resolver = |name| SampleConnection { program: system("/usr/sbin/mDNSResponder"), ..to(name) };
    assert_eq!((outcome(&s, &to("a.test")), outcome(&s, &resolver("b.test"))), (by_rule(ALLOW, 0), by_rule(DENY, 1)));
    assert_eq!((outcome(&s, &to("c.test")), outcome(&s, &resolver("c.test"))), ((Cause::NoRules as u8, DENY, 0), (Cause::NoRules as u8, ALLOW, 0)));
}

fn full() -> Sample {
    let mut s = sample(&[rule(1, DENY), SampleRule { matcher: vec![9, 0, 0, 0, 0], who: program("/a"), schedule: 0, scheduled: Some(ASK), ..rule(2, ALLOW) },
                         SampleRule { matcher: vec![10, 0, 0, 0, 0], ports: vec![3, 0, 0, 0, 0], expires: Some(5.0), relay: 3, ..rule(3, DENY) }]);
    s.pause = Some(Some(1.0));
    (s.call_apps, s.limited, s.limited_until) = (vec![reference("/b")], vec![reference("/c")], Some(NOW + 1.0));
    (s.follows_aliases, s.order, s.profile) = (true, Some(vec![1, 9, 2]), Some(vec![GROUP]));
    (s.schedules, s.port_groups, s.host_groups) = (vec![(3, 0, 700)], vec![vec![(1, 9, 1)]], vec![vec![host("a.test"), domain("b.test")]]);
    (s.lists, s.speed_limits, s.expressions) = (vec![blocklist(9, 1, &["a.test"]), blocklist(8, 2, &["b.test"])], vec![(reference("/a"), true)], 1);
    s
}

#[test]
fn refuses_blocks_that_are_cut_or_too_long() {
    let c = SampleConnection { aliases: vec!["b.test"], ..to("a.test") };
    let rules = full().read();
    for (whole, read) in [
        (full().bytes(), &(|b: &[u8]| Rules::read(b).is_some()) as &dyn Fn(&[u8]) -> bool),
        (c.app(), &|b| rules.decide(&Question { app: b, connection: &c.bytes(), ask: &Nobody }).is_some()),
        (c.bytes(), &|b| rules.decide(&Question { app: &c.app(), connection: b, ask: &Nobody }).is_some()),
    ] {
        assert!(read(&whole));
        assert!((0..whole.len()).all(|end| !read(&whole[..end])));
        assert!(!read(&[whole, vec![0]].concat()));
    }
}

#[test]
fn survives_any_changed_byte() {
    let whole = full().bytes();
    let c = SampleConnection { aliases: vec!["b.test"], ..to("a.test") };
    let mut read = 0;
    for at in 0..whole.len() {
        for value in [0, 1, 2, 9, 127, 255] {
            let mut changed = whole.clone();
            changed[at] = value;
            let Some(rules) = Rules::read(&changed) else { continue };
            read += 1;
            c.ask(&Nobody, |question| {
                assert!(rules.decide(question).is_some() && rules.explain(question, None).is_some());
                for query in [Rules::applying, Rules::with_extras, Rules::patterns, Rules::speed_limit, Rules::kill_switch_of_any_program, Rules::naming_a_server, Rules::denying_all] {
                    assert!(query(&rules, question).is_some());
                }
            });
        }
    }
    assert!(read > 500);
}

#[test]
fn refuses_more_expressions_than_rules() {
    assert!(Rules::read(&Sample { expressions: u32::MAX, ..sample(&[rule(1, DENY)]) }.bytes()).is_none());
}

fn spoiled_in_each_place() -> [(SampleRule, SampleConnection); 3] {
    let (app, claimed) = (signed("com.a", "TEAM"), spoiled("com.a", "TEAM"));
    [
        (SampleRule { who: [vec![1], app.clone()].concat(), ..rule(1, ASK) }, SampleConnection { program: claimed.clone(), ..to("a.test") }),
        (SampleRule { asks: Asks { via: some(&app), ..ANYTHING }, ..rule(1, ASK) }, SampleConnection { starter: Some(claimed.clone()), ..to("a.test") }),
        (SampleRule { asks: Asks { via: some(&app), via_any_depth: true, ..ANYTHING }, ..rule(1, ASK) }, SampleConnection { ancestors: vec![spoiled("com.b", "TEAM"), claimed], ..to("a.test") }),
    ]
}

#[test]
fn an_ask_by_a_claim_never_replaces_a_deny() {
    for (ask, c) in spoiled_in_each_place() {
        let silent = Sample { outgoing: DENY, ..sample(&[ask.clone()]) };
        assert_eq!(outcome(&sample(&[ask.clone()]), &c), by_rule(ASK, 0));
        assert_eq!(outcome(&silent, &c), (Cause::ModeDefault as u8, DENY, 0));
        let both = sample(&[SampleRule { has_extras: true, ..ask.clone() }, SampleRule { has_extras: true, ..rule(2, DENY) }]);
        assert_eq!(outcome(&both, &c), by_rule(DENY, 1));
        assert_eq!(c.ask(&Nobody, |q| places(both.read().with_extras(q))), [1]);
        let explained = c.ask(&Nobody, |q| both.read().explain(q, Some(id(2)))).unwrap();
        assert_eq!(explained.iter().map(|e| (e.index, e.is_decider, e.gives_way)).collect::<Vec<_>>(), [(1, true, false), (0, false, true)]);
        let asked = c.ask(&Nobody, |q| sample(&[ask.clone(), rule(2, ASK)]).read().explain(q, Some(id(1)))).unwrap();
        assert!(asked.iter().all(|e| !e.gives_way));
        assert_eq!(outcome(&sample(&[ask, rule(2, ASK)]), &c), by_rule(ASK, 0));
    }
}

#[test]
fn a_claim_holds_back_and_opens_nothing() {
    for (ask, c) in spoiled_in_each_place() {
        let with = |action| SampleRule { action, ..ask.clone() };
        assert_eq!(outcome(&sample(&[with(DENY), rule(2, ALLOW)]), &c), by_rule(DENY, 0));
        for mode in [ASK, DENY] {
            assert_eq!(outcome(&Sample { outgoing: mode, ..sample(&[with(ALLOW)]) }, &c), (Cause::ModeDefault as u8, mode, 0));
        }
        assert_eq!(outcome(&sample(&[SampleRule { standing: 2, ..with(ALLOW) }, rule(2, DENY)]), &c), by_rule(DENY, 1));
    }
}

#[test]
fn a_developer_is_found_by_a_claim_only_to_hold_back() {
    let c = SampleConnection { program: spoiled("com.other", "TEAM"), ..to("a.test") };
    let by = |action| SampleRule { who: [vec![5], text("TEAM")].concat(), ..rule(1, action) };
    let applying = |action| c.ask(&Nobody, |q| sample(&[by(action)]).read().applying(q)).unwrap();
    assert_eq!([ALLOW, DENY, ASK, PASS].map(|action| applying(action).iter().map(|found| (found.only_binds, found.is_late)).collect::<Vec<_>>()),
               [vec![(true, true)], vec![(false, false)], vec![(false, false)], vec![(true, true)]]);
    assert_eq!(outcome(&sample(&[by(DENY), rule(2, ALLOW)]), &c), by_rule(DENY, 0));
}

#[test]
fn a_speed_limit_holds_a_spoiled_program() {
    let c = SampleConnection { program: spoiled("com.a", "TEAM"), ..to("a.test") };
    let limited = |team| Sample { speed_limits: vec![(signed("com.a", team), false)], ..sample(&[]) };
    assert_eq!(["TEAM", "OTHER"].map(|team| c.ask(&Nobody, |q| places(limited(team).read().speed_limit(q))).len()), [1, 0]);
}

#[test]
fn a_pause_lets_a_spoiled_program_through() {
    for (ask, c) in spoiled_in_each_place() {
        let s = sample(&[ask, rule(2, DENY)]);
        assert_eq!(outcome(&Sample { pause: Some(None), ..s.clone() }, &c), (Cause::Paused as u8, ALLOW, 0));
        assert_eq!(outcome(&Sample { filters: false, ..s }, &c), (Cause::FilterOff as u8, ALLOW, 0));
    }
}

#[test]
fn an_expression_holds_a_spoiled_program() {
    let c = SampleConnection { program: spoiled("com.a", "TEAM"), ..to("a.test") };
    for who in [[vec![1], signed("com.a", "TEAM")].concat(), [vec![5], text("TEAM")].concat()] {
        let deny = SampleRule { who, matcher: [vec![9], 0u32.to_le_bytes().to_vec()].concat(), ..rule(1, DENY) };
        let s = Sample { expressions: 1, ..sample(&[deny]) };
        let answered = |answer| c.ask(&Counting { answer, ..Counting::default() }, |q| s.read().decide(q)).unwrap().action;
        assert_eq!([0, 1, 2].map(answered), [ALLOW, DENY, DENY]);
    }
}

#[test]
fn an_ask_by_a_claim_never_replaces_a_stricter_ask() {
    let needs_allow = SampleRule { needs_allow: true, ..rule(2, ASK) };
    for (ask, c) in spoiled_in_each_place() {
        assert_eq!(outcome(&sample(&[ask.clone(), needs_allow.clone()]), &c), by_rule(ASK, 1));
        assert_eq!(outcome(&sample(&[SampleRule { needs_allow: true, ..ask }, rule(2, ASK)]), &c), by_rule(ASK, 0));
    }
}

#[test]
fn an_allow_never_goes_by_a_claim() {
    for (ask, c) in spoiled_in_each_place() {
        let allow = SampleRule { action: ALLOW, ..ask };
        assert_eq!(outcome(&Sample { outgoing: DENY, ..sample(&[allow.clone()]) }, &c), (Cause::ModeDefault as u8, DENY, 0));
        let explained = c.ask(&Nobody, |q| sample(&[allow]).read().explain(q, Some(id(1)))).unwrap();
        assert!(explained.len() == 1 && explained[0].asked & !explained[0].met != 0);
    }
}

#[test]
fn what_an_allow_asks_for_holds_by_a_claim() {
    for (ask, c) in spoiled_in_each_place() {
        let allow = SampleRule { action: ALLOW, ..ask };
        for (demand, cause, check) in [
            (SampleRule { vpn: 1, ..allow.clone() }, Cause::OutsideVpn, Check::Vpn),
            (SampleRule { exit: Some((vec!["CH"], false)), ..allow.clone() }, Cause::ExitCountry, Check::ExitCountry),
        ] {
            let s = sample(&[demand, rule(2, ALLOW)]);
            let abroad = SampleConnection { exit: Some("PL"), ..c.clone() };
            assert_eq!(outcome(&s, &abroad), (cause as u8, DENY, 0));
            let passing = Sample { rules: s.rules.iter().map(|rule| SampleRule { action: if rule.id == 1 { PASS } else { rule.action }, ..rule.clone() }).collect(), ..s.clone() };
            assert_eq!(outcome(&passing, &abroad), (cause as u8, DENY, 0));
            let explained = abroad.ask(&Nobody, |q| s.read().explain(q, Some(id(1)))).unwrap();
            assert_eq!(explained[0].asked & !explained[0].met, 1 << check as u8);
            let inside = SampleConnection { interface_kind: 2, exit: Some("CH"), ..c.clone() };
            assert_eq!(outcome(&s, &inside), by_rule(ALLOW, 1));
            assert_eq!(outcome(&Sample { rules: s.rules[..1].to_vec(), outgoing: DENY, ..s.clone() }, &inside), (Cause::ModeDefault as u8, DENY, 0));
        }
        let exempt = Sample { kill_switch: true, ..sample(&[SampleRule { vpn: 2, ..allow }]) };
        assert_eq!(outcome(&exempt, &c), (Cause::KillSwitch as u8, DENY, 0));
    }
}

#[test]
fn a_relayed_connection_is_not_stopped_by_the_kill_switch() {
    let relayed = SampleConnection { is_relayed: true, ..to("a.test") };
    let with = |rules: &[SampleRule]| outcome(&Sample { kill_switch: true, ..sample(rules) }, &relayed);
    assert_eq!(outcome(&Sample { kill_switch: true, ..sample(&[]) }, &to("a.test")), (Cause::KillSwitch as u8, DENY, 0));
    assert_eq!(with(&[]), (Cause::ModeDefault as u8, ALLOW, 0));
    assert_eq!(with(&[rule(1, DENY)]), by_rule(DENY, 0));
    assert_eq!(with(&[SampleRule { vpn: 1, ..rule(1, ALLOW) }]), (Cause::OutsideVpn as u8, DENY, 0));
}

#[test]
fn an_ask_that_fits_in_nothing_else_did_not_give_way() {
    for (ask, c) in spoiled_in_each_place() {
        let gives_way = |ask: SampleRule| c.ask(&Nobody, |q| sample(&[ask, rule(2, DENY)]).read().explain(q, Some(id(2)))).unwrap().iter().any(|e| e.gives_way);
        assert!(gives_way(ask.clone()) && !gives_way(SampleRule { transport: 2, ..ask.clone() }) && !gives_way(SampleRule { is_enabled: false, ..ask }));
    }
}

#[test]
fn a_spoiled_program_is_found_by_the_application_around_it() {
    let named = |team, bundle, container| SampleConnection { program: SampleProgram { bundle, container, ..spoiled("tool", team) }, ..to("a.test") };
    let of_app = |action, outgoing| Sample { outgoing, ..sample(&[SampleRule { who: [vec![1], signed("com.a", "TEAM")].concat(), ..rule(1, action) }]) };
    let by_mode = |action| (Cause::ModeDefault as u8, action, 0);
    let app = Some("com.a");
    for action in [DENY, ASK] {
        for (team, bundle, container, is_found) in [("TEAM", app, None, true), ("OTHER", app, None, false), ("TEAM", None, app, true), ("OTHER", None, app, true), ("TEAM", None, None, false)] {
            let expected = if is_found { by_rule(action, 0) } else { by_mode(ALLOW) };
            assert_eq!(outcome(&of_app(action, ALLOW), &named(team, bundle, container)), expected, "{action} {team} {bundle:?} {container:?}");
        }
    }
    assert_eq!(outcome(&of_app(ALLOW, DENY), &named("TEAM", app, app)), by_mode(DENY));
}

#[test]
fn a_rule_that_asks_denies_in_lockdown() {
    let locked = |action| Sample { lockdown: true, ..sample(&[rule(1, action)]) };
    assert_eq!(outcome(&locked(ASK), &to("a.test")), (Cause::LockdownRule as u8, DENY, 0));
    assert_eq!(outcome(&locked(ALLOW), &to("a.test")), by_rule(ALLOW, 0));
}

#[test]
fn a_rule_through_the_starter_gives_way_to_the_programs_own() {
    let about = |bundle, id, action| SampleRule { who: [vec![1], signed(bundle, "T")].concat(), covers_helpers: true, ..rule(id, action) };
    let helper = |is_shared| SampleConnection {
        program: by("test.helper", "T"), starter: Some(by("test.app", "T")), kinds: [false, is_shared, false, false], ..to("a.test")
    };
    for closes in [DENY, ASK] {
        let rules = [about("test.app", 1, closes), about("test.helper", 2, ALLOW)];
        assert_eq!(outcome(&sample(&rules), &helper(false)), by_rule(ALLOW, 1));
        assert_eq!(outcome(&sample(&rules), &helper(true)), by_rule(closes, 0));
    }
    let opened = [about("test.app", 1, ALLOW), about("test.helper", 2, DENY)];
    assert_eq!([false, true].map(|is_shared| outcome(&sample(&opened), &helper(is_shared))), [by_rule(DENY, 1); 2]);
}

#[test]
fn a_group_of_servers_ranks_by_its_narrowest_match() {
    let grouped = |entries: Vec<Vec<u8>>| {
        let by_group = SampleRule { matcher: vec![10, 0, 0, 0, 0], ..rule(1, ALLOW) };
        Sample { host_groups: vec![entries], ..sample(&[by_group, SampleRule { matcher: domain("b.test"), ..rule(2, DENY) }]) }
    };
    for entries in [vec![domain("test"), host("a.b.test")], vec![host("a.b.test"), domain("test")]] {
        assert_eq!(outcome(&grouped(entries), &to("a.b.test")), by_rule(ALLOW, 0));
    }
    assert_eq!(outcome(&grouped(vec![domain("test"), host("other.test")]), &to("a.b.test")), by_rule(DENY, 1));
}

#[test]
fn a_pause_ends_once_and_only_with_its_time() {
    let paused = |pause| Sample { pause, ..sample(&[]) };
    let ended = |s: &Sample, since, now| s.read().moved((since, None), (now, None)) == 4;
    let timed = paused(Some(Some(NOW)));
    assert_eq!([(NOW - 5.0, NOW), (NOW - 5.0, NOW + 9e4), (NOW, NOW + 5.0), (NOW - 5.0, NOW - 1.0), (NOW + 5.0, NOW - 5.0)].map(|(since, now)| ended(&timed, since, now)),
               [true, true, false, false, false]);
    for s in [paused(None), paused(Some(None)), Sample { lockdown: true, ..timed }] {
        assert!(!ended(&s, NOW - 5.0, NOW + 5.0));
    }
}

#[test]
fn the_rules_answer_past_a_pause() {
    let mut s = Sample { pause: Some(None), ..sample(&[rule(1, DENY)]) };
    let past = SampleConnection { is_past_pause: true, ..to("a.test") };
    assert_eq!((outcome(&s, &to("a.test")).1, outcome(&s, &past)), (ALLOW, by_rule(DENY, 0)));
    s.filters = false;
    assert_eq!(outcome(&s, &past).0, Cause::FilterOff as u8);
}
