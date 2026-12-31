use super::*;
use crate::wire::Writer;

fn rule(id: u8, host: Option<&str>) -> Vec<u8> {
    let mut b = vec![id; 16];
    b.extend([0, 0, 1, 0, 0, 0, 0, 0]);
    b.extend(f64::from(id).to_le_bytes());
    b.extend([0; 8]);
    b.extend([0, 0, 0, 0, 0, 0]);
    b.extend(u32::from(id).to_le_bytes());
    b.extend([if host.is_some() { 4 } else { 0 }, 0, 0, 0, 0, 0, 0, 0]);
    b.extend(u32::from(id).to_le_bytes());
    b.extend([0, 0, 0, 0, 0]);
    b.extend(u32::from(id).to_le_bytes());
    match host {
        Some(host) => {
            b.push(1);
            b.extend(u32::try_from(host.len()).unwrap().to_le_bytes());
            b.extend(host.bytes());
            b.extend(u32::from(id).to_le_bytes());
            b.push(0);
        }
        None => b.push(0),
    }
    b.extend([0, 0, 0]);
    b.extend([0; 24]);
    b.extend([0, 0, 0, 0]);
    b
}

fn block(is_ordered: bool, rules: &[Vec<u8>]) -> Vec<u8> {
    let mut b = [100f64.to_le_bytes(), 50f64.to_le_bytes()].concat();
    b.extend([u8::from(is_ordered), 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend(u32::try_from(rules.len()).unwrap().to_le_bytes());
    b.extend(rules.concat());
    b.push(0);
    b
}

#[test]
fn finds_the_rule_that_decides_instead() {
    let rules = [rule(1, None), rule(2, Some("a.example"))];
    let found = |is_ordered, rules: &[Vec<u8>]| Analysis::read(&block(is_ordered, rules)).unwrap().suggestions();
    assert_eq!(found(false, &rules), [Finding { rule: 1, cover: 0, kind: Kind::Redundant as u8, by_list: false }]);
    assert_eq!(found(true, &rules), [Finding { rule: 1, cover: 0, kind: Kind::Unreachable as u8, by_list: false }]);
    assert_eq!(found(true, &[rule(2, None), rule(1, Some("a.example"))]), []);
}

#[test]
fn a_question_that_needs_an_allow_is_not_redundant_to_one_that_does_not() {
    let ask = |id, host, needs_allow| {
        let mut b = rule(id, host);
        b[16] = Action::Ask as u8;
        *b.last_mut().unwrap() = needs_allow;
        b
    };
    let found = |rules: &[Vec<u8>]| Analysis::read(&block(false, rules)).unwrap().suggestions().len();
    for (broad, narrow, count) in [(0, 0, 1), (1, 1, 1), (0, 1, 0), (1, 0, 0)] {
        assert_eq!(found(&[ask(1, None, broad), ask(2, Some("a.example"), narrow)]), count, "{broad} {narrow}");
    }
}

fn kinds(rules: &[Vec<u8>], change: impl Fn(&mut [Rule])) -> Vec<(u32, u8)> {
    let mut analysis = Analysis::read(&block(false, rules)).unwrap();
    change(&mut analysis.rules);
    analysis.suggestions().iter().map(|finding| (finding.rule, finding.kind)).collect()
}

#[test]
fn only_a_question_can_need_an_allow() {
    let rules = [rule(1, None), rule(2, Some("a.example"))];
    assert_eq!(kinds(&rules, |rules| rules[1].needs_allow = true), [(1, Kind::Redundant as u8)]);
}

#[test]
fn a_plain_question_between_two_strict_ones_keeps_the_narrow_one() {
    let rules = [rule(1, None), rule(2, Some("example")), rule(3, Some("a.example"))];
    let ask = |rules: &mut [Rule], strict: [bool; 3]| {
        for (rule, needs_allow) in rules.iter_mut().zip(strict) {
            (rule.action, rule.needs_allow) = (Action::Ask, needs_allow);
        }
        (rules[1].server, rules[1].rank.0) = (Server::Domain(b"example"[..].into()), 2);
    };
    let redundant = Kind::Redundant as u8;
    assert_eq!(kinds(&rules, |rules| ask(rules, [true, false, true])), []);
    assert_eq!(kinds(&rules, |rules| ask(rules, [true, true, true])), [(1, redundant), (2, redundant)]);
}

#[test]
fn a_strict_question_ranks_above_a_newer_one() {
    let rules = [rule(1, None), rule(2, Some("a.example")), rule(3, Some("a.example"))];
    let ask = |rules: &mut [Rule]| {
        rules.iter_mut().for_each(|rule| rule.action = Action::Ask);
        rules[1].needs_allow = true;
        rules[2].server_number = rules[1].server_number;
    };
    assert_eq!(kinds(&rules, ask), [(2, Kind::Redundant as u8)]);
}

#[test]
fn a_priority_that_puts_one_question_over_another_is_not_idle() {
    let rules = [rule(1, None), rule(2, Some("a.example"))];
    for needs_allow in [false, true] {
        let found = kinds(&rules, |rules| {
            rules.iter_mut().for_each(|rule| rule.action = Action::Ask);
            (rules[0].is_priority, rules[0].needs_allow) = (true, needs_allow);
        });
        assert_eq!(found.contains(&(0, Kind::IdlePriority as u8)), !needs_allow);
    }
}

#[test]
fn a_developer_does_not_take_in_the_tools_of_an_application() {
    let analysis = |action| {
        let mut analysis = Analysis::read(&block(false, &[rule(1, None), rule(2, None)])).unwrap();
        let team: Text = b"TEAM"[..].into();
        analysis.rules[1].who = program(Some("com.editor"), Some("TEAM"), None);
        analysis.rules[0].who = Who::Developer(team);
        analysis.rules.iter_mut().for_each(|rule| rule.action = action);
        analysis.covers(0, 1)
    };
    assert_eq!([Action::Allow, Action::Ask, Action::Deny].map(analysis), [true, false, false]);
}

fn program(bundle: Option<&str>, team: Option<&str>, path: Option<&str>) -> Who {
    let mut named = Writer::default();
    named.flag(path.is_some());
    [bundle, team, path].into_iter().for_each(|text| named.optional_text(text));
    named.raw(&[0; 4]);
    Who::Program(Named::read(&mut Reader::new(&named.bytes)).unwrap())
}

fn editor() -> Who {
    program(Some("com.editor"), Some("TEAM"), None)
}

const REDUNDANT: u8 = Kind::Redundant as u8;
const IDLE: u8 = Kind::IdlePriority as u8;

fn between(change: impl Fn(&mut Rule)) -> Vec<(u32, u8)> {
    kinds(&[rule(1, Some("x.b.net")), rule(2, None), rule(3, None)], |rules| {
        for rule in rules.iter_mut() {
            rule.who = editor();
            rule.rank.3 = 2;
        }
        (rules[0].action, rules[1].action) = (Action::Deny, Action::Deny);
        (rules[2].server, rules[2].server_number, rules[2].rank.0) = (Server::Domain(b"b.net"[..].into()), 9, 3);
        change(&mut rules[2]);
    }).into_iter().filter(|(rule, _)| *rule == 0).collect()
}

#[test]
fn whatever_can_decide_in_between_keeps_a_rule() {
    assert_eq!(between(|other| other.action = Action::Deny), [(0, REDUNDANT)]);
    assert_eq!(between(|other| other.is_enabled = false), [(0, REDUNDANT)]);
    assert_eq!(between(|other| other.lifetime = Lifetime::Until(1.0)), [(0, REDUNDANT)]);
    assert_eq!(between(|other| other.action = Action::Pass), [(0, REDUNDANT)]);
    assert_eq!(between(|_| {}), []);
    assert_eq!(between(|other| other.who = program(Some("com.tool"), Some("OTHER"), None)), []);
    assert_eq!(between(|other| (other.has_schedule, other.is_limited) = (true, true)), []);
    assert_eq!(between(|other| other.extras_number = 1), []);
    assert_eq!(between(|other| (other.action, other.extras_number) = (Action::Deny, 1)), []);
    assert_eq!(between(|other| other.group = 7), []);
    assert_eq!(between(|other| (other.action, other.scheduled, other.is_limited) = (Action::Deny, Some(Action::Allow), true)), []);
    assert_eq!(between(|other| (other.server, other.rank.0) = (Server::Several, 0)), []);
    assert_eq!(between(|other| (other.server, other.server_number, other.rank.0, other.ports) = (Server::Any, 0, 0, Ports::Group)), []);
    assert_eq!(between(|other| (other.server, other.server_number, other.rank.0) = (Server::Any, 0, 0)), [(0, REDUNDANT)]);
    assert_eq!(between(|other| (other.server, other.server_number, other.rank.0, other.covers_helpers) = (Server::Any, 0, 0, true)), []);
    assert_eq!(between(|other| other.is_priority = true), [(0, REDUNDANT)]);
}

#[test]
fn a_priority_over_a_rule_of_unknown_rank_is_not_idle() {
    let found = |change: fn(&mut Rule)| {
        kinds(&[rule(1, Some("x.b.net")), rule(2, None)], |rules| {
            (rules[0].action, rules[0].is_priority) = (Action::Deny, true);
            change(&mut rules[1]);
        }).contains(&(0, IDLE))
    };
    assert!(found(|_| {}));
    assert!(!found(|other| other.server = Server::Several));
    assert!(!found(|other| other.ports = Ports::Group));
    assert!(!found(|other| (other.who, other.rank.0) = (program(Some("com.tool"), None, None), 5)));
}

#[test]
fn a_priority_over_a_blocklist_is_idle_only_for_a_plain_deny() {
    let found = |change: fn(&mut Rule)| {
        let mut analysis = Analysis::read(&block(false, &[rule(1, None)])).unwrap();
        analysis.has_blocklists = true;
        (analysis.rules[0].action, analysis.rules[0].is_priority) = (Action::Deny, true);
        change(&mut analysis.rules[0]);
        analysis.suggestions().iter().any(|finding| finding.kind == IDLE)
    };
    assert!(found(|_| {}));
    assert!(!found(|rule| rule.action = Action::Allow));
    assert!(!found(|rule| rule.extras_number = 1));
    assert!(!found(|rule| (rule.scheduled, rule.has_schedule) = (Some(Action::Allow), true)));
}

#[test]
fn a_rule_that_keeps_a_list_from_deciding_stays() {
    let found = |action: Action, blocked: Option<Rank>, direction: u8| {
        kinds(&[rule(1, None), rule(2, Some("a.example"))], |rules| {
            for rule in rules.iter_mut() {
                (rule.action, rule.direction) = (action, direction);
            }
            rules[1].blocked = blocked;
        }).len()
    };
    for direction in [0, 1, 2] {
        for action in [Action::Allow, Action::Ask] {
            assert_eq!([None, Some((0, 0, 0, 0, 0)), Some((3, 2, 0, 0, 0)), Some((9, 0, 0, 0, 0))].map(|entry| found(action, entry, direction)), [1, 1, 0, 0]);
        }
        assert_eq!(found(Action::Deny, Some((3, 2, 0, 0, 0)), direction), 1);
    }
}

#[test]
fn a_route_goes_with_its_rule() {
    let rules = [rule(1, None), rule(2, Some("a.example"))];
    assert_eq!(kinds(&rules, |rules| rules.iter_mut().for_each(|rule| rule.is_routed = true)), []);
}

#[test]
fn a_rule_with_a_condition_on_the_vpn_is_reached_and_hides_nothing() {
    let found = |change: fn(&mut [Rule])| {
        let mut analysis = Analysis::read(&block(true, &[rule(1, None), rule(2, Some("a.example"))])).unwrap();
        change(&mut analysis.rules);
        analysis.unreachable().iter().map(|finding| (finding.rule, finding.by_list)).collect::<Vec<_>>()
    };
    assert_eq!(found(|_| {}), [(1, false)]);
    assert_eq!(found(|rules| rules[0].stands_apart = true), []);
    assert_eq!(found(|rules| rules[0].is_below_list = true), [(0, true), (1, false)]);
    assert_eq!(found(|rules| (rules[0].is_below_list, rules[0].stands_apart) = (true, true)), []);
}

#[test]
fn a_program_takes_in_only_itself() {
    let takes_in = |broad: Who, narrow: Who| match (broad, narrow) {
        (Who::Program(a), Who::Program(b)) => a.takes_in(&b),
        _ => false,
    };
    assert!(takes_in(editor(), editor()));
    assert!(!takes_in(program(Some("com.editor"), None, None), editor()));
    assert!(!takes_in(editor(), program(Some("com.editor"), None, None)));
    assert!(!takes_in(editor(), program(Some("com.tool"), Some("TEAM"), None)));
    assert!(!takes_in(editor(), program(Some("com.editor"), Some("TEAM"), Some("/a"))));
    assert!(takes_in(program(None, None, Some("/a")), program(Some("com.editor"), Some("TEAM"), Some("/a"))));
    assert!(!takes_in(program(Some("com.editor"), None, Some("/a")), program(Some("com.editor"), None, Some("/b"))));
}

#[test]
fn survives_cut_and_changed_blocks() {
    let whole = block(false, &[rule(1, None), rule(2, Some("a.example"))]);
    assert!((0..whole.len()).all(|end| Analysis::read(&whole[..end]).is_none()));
    assert!(Analysis::read(&[whole.as_slice(), &[0]].concat()).is_none());
    for at in 0..whole.len() {
        for value in [0, 1, 2, 3, 4, 127, 255] {
            let mut changed = whole.clone();
            changed[at] = value;
            if let Some(analysis) = Analysis::read(&changed) {
                let _ = (analysis.suggestions(), analysis.unreachable(), analysis.explain(None), analysis.includes(0, 9));
            }
        }
    }
}
