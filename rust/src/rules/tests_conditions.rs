
use super::connection::Nobody;
use super::samples::*;
use super::*;

const NO_RULE: u8 = Cause::ModeDefault as u8;

fn outcome(sample: &Sample, connection: &SampleConnection) -> (u8, u8) {
    let d = connection.ask(&Nobody, |question| sample.read().decide(question)).unwrap();
    (d.cause, d.action)
}

fn decides(rule: &SampleRule, connection: &SampleConnection) -> bool {
    outcome(&sample(std::slice::from_ref(rule)), connection).0 == Cause::Rule as u8
}

fn from(program: SampleProgram) -> SampleConnection {
    SampleConnection { program, ..to("a.test") }
}

fn asking(asks: Asks) -> SampleRule {
    SampleRule { asks, ..rule(1, DENY) }
}

#[test]
fn asks_which_interface() {
    let vpn = SampleConnection { interface_kind: 2, interface: "utun3", ..to("a.test") };
    for interface in [vec![1, 2], [vec![2], text("utun3")].concat()] {
        let rule = asking(Asks { interface, ..ANYTHING });
        assert!(decides(&rule, &vpn) && !decides(&rule, &to("a.test")));
    }
}

#[test]
fn asks_whether_an_interface_is_in_use() {
    let holds = |wanted: u8, active: Option<u8>| {
        let rule = asking(Asks { while_interface: vec![1, wanted, 2], ..ANYTHING });
        outcome(&Sample { active_interfaces: active, ..sample(&[rule]) }, &to("a.test")).0 == Cause::Rule as u8
    };
    assert!(holds(1, Some(0b101)) && !holds(1, Some(0b001)) && !holds(1, None));
    assert!(!holds(0, Some(0b101)) && holds(0, Some(0b001)) && !holds(0, None));
}

#[test]
fn asks_for_the_country() {
    let matches = |is_exclusion: u8, country| {
        let geo = [vec![1, is_exclusion], list(&[text("DE"), text("FR")])].concat();
        let rules = sample(&[asking(Asks { geo, ..ANYTHING })]).read();
        let ask = Counting { country, ..Counting::default() };
        to("a.test").ask(&ask, |question| rules.decide(question)).unwrap().cause == Cause::Rule as u8
    };
    assert!(matches(0, Some("DE")) && !matches(0, Some("US")) && !matches(0, None));
    assert!(!matches(1, Some("DE")) && matches(1, Some("US")) && !matches(1, None));
}

#[test]
fn an_unknown_country_counts_as_another_only_when_asked() {
    let covers = |switch: bool, is_exclusion: u8, action, address: &[u8], country| {
        let geo = [vec![1, is_exclusion], list(&[text("PL")])].concat();
        let rules = Sample { counts_unknown_countries: switch, ..sample(&[SampleRule { action, ..asking(Asks { geo, ..ANYTHING }) }]) }.read();
        let ask = Counting { country, ..Counting::default() };
        let to = SampleConnection { address: address.to_vec(), ..to("a.test") };
        to.ask(&ask, |question| rules.decide(question)).unwrap().cause == Cause::Rule as u8
    };
    let public: &[u8] = &[8, 8, 8, 8];
    assert!(covers(true, 1, DENY, public, None) && covers(true, 1, ASK, public, None));
    assert!(!covers(false, 1, DENY, public, None) && !covers(true, 1, ALLOW, public, None) && !covers(true, 0, DENY, public, None));
    assert!(!covers(true, 1, DENY, public, Some("PL")) && covers(true, 1, DENY, public, Some("US")));
    let link_local: &[u8] = &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for local in [&[][..], &[192, 168, 1, 5], &[10, 0, 0, 1], &[127, 0, 0, 1], &[224, 0, 0, 251], &[100, 64, 0, 1], link_local] {
        assert!(!covers(true, 1, DENY, local, None), "{local:?}");
    }
}

#[test]
fn asks_whose_program_it_is() {
    let run_by = |user| SampleConnection { user, ..to("a.test") };
    let system = asking(Asks { owner: vec![1, 0], ..ANYTHING });
    let users: Vec<bool> = [Some(0), Some(499), Some(500), Some(501), None].map(|user| decides(&system, &run_by(user))).to_vec();
    assert_eq!(users, [true, true, false, false, false]);
    let person = asking(Asks { owner: [vec![1, 1], 500u32.to_le_bytes().to_vec()].concat(), ..ANYTHING });
    assert!(decides(&person, &run_by(Some(500))) && !decides(&person, &run_by(Some(501))) && !decides(&person, &run_by(None)));
}

#[test]
fn asks_for_the_script() {
    let written = |action, contents: &[u8], stamp: &[u8]| {
        let script = [vec![1], text("/s.py"), contents.to_vec(), stamp.to_vec()].concat();
        SampleRule { action, ..asking(Asks { script, ..ANYTHING }) }
    };
    let (none, c1, s1) = (vec![0], some(&text("c1")), some(&text("s1")));
    let running = |path, contents, stamp| SampleConnection { script: Some((path, contents, stamp)), ..to("a.test") };
    for action in [ALLOW, DENY] {
        let rule = written(action, &c1, &s1);
        assert!(decides(&rule, &running("/s.py", Some("c1"), Some("other"))));
        assert!(!decides(&rule, &running("/t.py", Some("c1"), Some("s1"))) && !decides(&rule, &to("a.test")));
        assert_eq!(decides(&rule, &running("/s.py", Some("c2"), Some("s1"))), action == DENY);
        assert_eq!(decides(&written(action, &none, &s1), &running("/s.py", None, Some("s2"))), action == DENY);
    }
}

#[test]
fn asks_for_a_verified_developer() {
    let rule = asking(Asks { verified_only: true, ..ANYTHING });
    assert!(decides(&rule, &from(by("test.app", "T"))) && decides(&rule, &from(SampleProgram { signing: 1, ..at("/a") })));
    assert!(!decides(&rule, &to("a.test")) && !decides(&rule, &from(SampleProgram { is_development: true, ..by("test.app", "T") })));
}

#[test]
fn asks_who_started_it() {
    let versions = any_version("/v/*/node", "T");
    let started = |starter| SampleConnection { starter: Some(starter), ..to("a.test") };
    let version = |team| SampleProgram { path: "/v/9/node", pattern: Some("/v/*/node"), team: Some(team), ..SampleProgram::default() };
    let by_starter = |action, via: &[u8]| SampleRule { action, ..asking(Asks { via: some(via), ..ANYTHING }) };
    let itself = |action, via: &[u8]| SampleRule { who: [vec![1], via.to_vec()].concat(), ..rule(1, action) };
    let app = signed("test.app", "T");
    let simulated = SampleProgram { is_simulator: true, ..by("test.app", "T") };
    let tool = SampleProgram { container: Some("test.app"), ..by("test.tool", "T") };
    for (reference, starter, allowed, denied) in [
        (&versions, version("T"), true, true),
        (&versions, version("U"), false, true),
        (&app, by("test.app", "T"), true, true),
        (&app, by("test.app", "U"), false, false),
        (&app, simulated, false, true),
        (&app, tool, false, true),
        (&pinned("/p", "c"), SampleProgram { code: Some("c"), ..at("/p") }, true, true),
        (&pinned("/p", "c"), SampleProgram { code: Some("d"), ..at("/p") }, false, false),
    ] {
        for (action, expected) in [(ALLOW, allowed), (DENY, denied)] {
            assert_eq!(decides(&by_starter(action, reference), &started(starter.clone())), expected, "{action} {:?}", starter.path);
            assert_eq!(decides(&itself(action, reference), &from(starter.clone())), expected, "{action} {:?}", starter.path);
        }
    }
    let through = SampleConnection { ancestors: vec![at("/x"), by("test.app", "T")], ..started(at("/x")) };
    assert!(!decides(&by_starter(DENY, &app), &through));
    let any_depth = SampleRule { asks: Asks { via_any_depth: true, ..by_starter(DENY, &app).asks }, ..rule(1, DENY) };
    assert!(decides(&any_depth, &through) && !decides(&any_depth, &to("a.test")));
}

#[test]
fn a_rule_for_the_starter_covers_what_it_starts() {
    let covering = |action| SampleRule { who: [vec![1], signed("test.app", "T")].concat(), covers_helpers: true, ..rule(1, action) };
    let helper = |team| SampleConnection { program: by("test.helper", team), starter: Some(by("test.app", "T")), ..to("a.test") };
    assert!(decides(&covering(DENY), &helper("U")) && decides(&covering(ALLOW), &helper("T")));
    assert!(!decides(&covering(ALLOW), &helper("U")));
    assert_eq!(outcome(&Sample { helpers_of_any: true, ..sample(&[covering(ALLOW)]) }, &helper("U")).0, Cause::Rule as u8);
    assert!(!decides(&SampleRule { covers_helpers: false, ..covering(DENY) }, &helper("T")));
    let by_path = SampleRule { who: program("/start"), covers_helpers: true, ..rule(1, DENY) };
    assert!(decides(&by_path, &SampleConnection { starter: Some(at("/start")), ..to("a.test") }));
}

#[test]
fn finds_an_address_behind_nat64() {
    let v4 = |prefix| SampleRule { matcher: [&[3, 4, 0, 0, 0, 5, 2, 3, 4][..], &[prefix]].concat(), ..rule(1, DENY) };
    let mapped = |last: u8| SampleConnection { host: None, address: vec![0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0, 5, 2, 3, last], ..to("a.test") };
    assert!(decides(&v4(32), &mapped(4)) && !decides(&v4(32), &mapped(5)));
    assert!(decides(&v4(24), &mapped(5)));
}

#[test]
fn only_an_allow_opens_the_kill_switch() {
    let exempt = |action| Sample { kill_switch: true, ..sample(&[SampleRule { vpn: 2, ..rule(1, action) }]) };
    let killed = (Cause::KillSwitch as u8, DENY);
    assert_eq!([ALLOW, ASK, DENY, PASS].map(|action| outcome(&exempt(action), &to("a.test"))), [(Cause::Rule as u8, ALLOW), killed, killed, killed]);
    let known = Sample { kill_switch: true, ..sample(&[SampleRule { vpn: 2, who: program("/a"), ..rule(1, ALLOW) }]) };
    assert_eq!((outcome(&known, &to("a.test")).1, outcome(&known, &from(at("")))), (ALLOW, killed));
    for nearby in [SampleConnection { on_local_subnet: true, ..to("a.test") }, SampleConnection { interface_kind: 2, ..to("a.test") }] {
        assert_eq!(outcome(&exempt(ASK), &nearby), (Cause::Rule as u8, ASK));
    }
}

#[test]
fn asks_for_the_exit_country() {
    let through = |allows_unknown| SampleRule { exit: Some((vec!["DE"], allows_unknown)), ..rule(1, ALLOW) };
    let leaving = |exit| SampleConnection { exit, ..to("a.test") };
    let refused = (Cause::ExitCountry as u8, DENY);
    assert!(decides(&through(false), &leaving(Some("DE"))) && decides(&through(true), &leaving(None)));
    assert_eq!(outcome(&sample(&[through(false)]), &leaving(None)), refused);
    assert_eq!(outcome(&sample(&[through(true)]), &leaving(Some("US"))), refused);
    assert!(decides(&through(false), &SampleConnection { is_incoming: true, ..leaving(None) }));
}

#[test]
fn why_names_a_continue_rule_that_blocks() {
    for blocking in [SampleRule { vpn: 1, ..rule(7, PASS) }, SampleRule { exit: Some((vec!["DE"], false)), ..rule(7, PASS) }] {
        let rules = sample(&[blocking, rule(8, PASS)]).read();
        to("a.test").ask(&Nobody, |question| {
            assert_eq!(rules.decide(question).unwrap().place, 0);
            let explained = rules.explain(question, Some(id(7))).unwrap();
            assert_eq!(explained.iter().map(|found| (found.index, found.is_decider, found.action)).collect::<Vec<_>>(), [(0, true, PASS)]);
        });
    }
}

#[test]
fn why_says_the_same_of_a_schedule_that_is_gone() {
    const GONE: u32 = ALWAYS - 1;
    let of_group = |action| SampleRule { who: vec![2, 0, 0, 0, 0], ..rule(1, action) };
    for (action, is_strict) in [(ALLOW, false), (DENY, true), (ASK, false)] {
        for one in [SampleRule { schedule: GONE, ..rule(1, action) }, SampleRule { section_schedule: GONE, ..rule(1, action) }, of_group(action)] {
            let s = Sample { app_groups: vec![(GONE, vec![program("/a")[1..].to_vec()])], ..sample(&[one]) };
            let from = SampleConnection { program: at("/a"), ..to("a.test") };
            let explained = from.ask(&Nobody, |q| s.read().explain(q, Some(id(1)))).unwrap();
            assert_eq!((explained.len(), explained[0].asked == explained[0].met), (1, is_strict), "{action}");
        }
    }
}

#[test]
fn a_list_can_be_for_browsers_or_belong_to_a_group() {
    let listed = |id, is_for_browsers, group_schedule| SampleList { id, status: 1, is_for_browsers, schedule: ALWAYS, group_schedule, hosts: vec!["a.test"] };
    let blocked = |lists: &[SampleList], c: &SampleConnection| {
        outcome(&Sample { lists: lists.to_vec(), schedules: vec![(0, 0, 60), (0, 0, 720)], ..sample(&[]) }, c).0 == Cause::Blocklist as u8
    };
    let browser = SampleConnection { kinds: [false, false, true, false], ..to("a.test") };
    assert!(blocked(&[listed(9, true, ALWAYS)], &browser) && !blocked(&[listed(9, true, ALWAYS)], &to("a.test")));
    assert!(blocked(&[listed(9, false, 1)], &browser) && !blocked(&[listed(9, false, 0)], &browser));
    for closed in [listed(8, true, ALWAYS), listed(8, false, 0)] {
        assert!(blocked(&[closed, listed(9, false, ALWAYS)], &to("a.test")));
    }
}

#[test]
fn groups_bring_their_own_conditions() {
    let grouped = |who| Sample { app_groups: vec![(1, vec![reference("/a")])], schedules: vec![(0, 0, 720), (0, 0, 60)], ..sample(&[SampleRule { who, ..rule(1, DENY) }]) };
    let by_group = vec![2, 0, 0, 0, 0];
    let by_tag = [vec![3], list(&[0u32.to_le_bytes().to_vec()])].concat();
    for who in [by_group, by_tag] {
        assert_eq!(outcome(&grouped(who.clone()), &to("a.test")).0, NO_RULE);
        let open = Sample { schedules: vec![(0, 0, 60), (0, 0, 720)], ..grouped(who) };
        assert_eq!((outcome(&open, &to("a.test")).0, outcome(&open, &from(at("/b"))).0), (Cause::Rule as u8, NO_RULE));
    }
}

#[test]
fn schedules_turn_over_at_midnight() {
    let open = |schedule: (u8, i64, i64), weekday, minute| {
        let s = Sample { schedules: vec![schedule], ..sample(&[SampleRule { schedule: 0, ..rule(1, DENY) }]) };
        outcome(&s, &SampleConnection { clock: Some((weekday, minute)), ..to("a.test") }).0 == Cause::Rule as u8
    };
    let night = (1 << 6, 1_380, 60);
    assert_eq!([(7, 1_379), (7, 1_380), (7, 1_439), (1, 0), (1, 59), (1, 60), (2, 0), (7, 0)].map(|(day, minute)| open(night, day, minute)),
               [false, true, true, true, true, false, false, false]);
    assert_eq!([119, 120, 179, 180].map(|minute| open((1, 120, 180), 1, minute)), [false, true, true, false]);
}

#[test]
fn an_answer_for_a_rule_can_be_required() {
    let rules = sample(&[SampleRule { needs_allow: true, ..rule(1, ASK) }, rule(2, ASK)]).read();
    assert_eq!([1, 2, 3].map(|n| rules.needs_allow(&id(n))), [true, false, false]);
}

#[test]
fn tells_whether_a_condition_names_a_program() {
    let rules = Sample { app_groups: vec![(0, vec![reference("/a")])], schedules: vec![(0, 0, 60)], ..sample(&[]) }.read();
    let names = |who: Vec<u8>, action, program: SampleProgram| {
        let condition = [who, vec![0, 0, 0, 2], vec![0; 8]].concat();
        rules.names_program(&condition, action, &from(program).app())
    };
    assert_eq!(names(vec![2, 0, 0, 0, 0], DENY, at("/a")), Some(true));
    assert_eq!(names(vec![2, 0, 0, 0, 0], DENY, at("/b")), Some(false));
    let app = [vec![1], signed("test.app", "T")].concat();
    let tool = SampleProgram { container: Some("test.app"), ..by("test.tool", "T") };
    assert_eq!((names(app.clone(), DENY, tool.clone()), names(app.clone(), ALLOW, tool.clone())), (Some(true), Some(false)));
    assert_eq!((names(app, 9, tool.clone()), names(vec![7], DENY, tool)), (None, None));
}

#[test]
fn the_rule_that_denies_everything_respects_priority() {
    let all = |order| Sample { order, ..sample(&[rule(1, DENY), SampleRule { standing: 1, ..rule(2, ASK) }]) };
    let denying = |s: &Sample| {
        let rules = s.read();
        places(to("a.test").ask(&Nobody, |question| rules.denying_all(question)))
    };
    for (order, action) in [(None, ASK), (Some(vec![]), ASK), (Some(vec![2]), ASK), (Some(vec![1]), DENY)] {
        let s = all(order);
        assert_eq!((denying(&s).len(), outcome(&s, &to("a.test")).1), (usize::from(action == DENY), action));
    }
}

#[test]
fn a_speed_limit_covers_the_tools_of_an_application() {
    let rules = Sample { speed_limits: vec![(signed("test.app", "T"), false)], ..sample(&[]) }.read();
    let limited = |program| places(from(program).ask(&Nobody, |question| rules.speed_limit(question))).len() == 1;
    assert!(limited(by("test.app", "T")) && limited(SampleProgram { container: Some("test.app"), ..by("test.tool", "U") }));
    assert!(!limited(by("test.app", "U")) && !limited(at("/a")));
}

#[test]
fn a_late_expression_in_a_group_does_not_open_the_way() {
    let grouped = |action| Sample { host_groups: vec![vec![vec![9, 0, 0, 0, 0]]], expressions: 1, ..sample(&[SampleRule { matcher: vec![10, 0, 0, 0, 0], ..rule(1, action) }]) };
    let cause = |action| {
        let (rules, late) = (grouped(action).read(), Counting { answer: 2, ..Counting::default() });
        to("a.test").ask(&late, |question| rules.decide(question)).unwrap().cause
    };
    assert_eq!([DENY, ASK, ALLOW].map(cause), [Cause::Rule as u8, Cause::Rule as u8, NO_RULE]);
    let cause = |action, number: u32| {
        let rules = Sample { expressions: 1, ..sample(&[SampleRule { matcher: [&[9][..], &number.to_le_bytes()].concat(), ..rule(1, action) }]) }.read();
        to("a.test").ask(&Counting { answer: 1, ..Counting::default() }, |question| rules.decide(question)).unwrap().cause
    };
    assert_eq!([DENY, ASK, ALLOW].map(|action| cause(action, 7)), [Cause::Rule as u8, Cause::Rule as u8, NO_RULE]);
    assert_eq!([DENY, ASK, ALLOW].map(|action| cause(action, crate::rules::NO_EXPRESSION)), [NO_RULE; 3]);
}
