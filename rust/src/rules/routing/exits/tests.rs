use super::*;
use crate::rules::connection::{ETHERNET, VPN, WIFI};
use crate::rules::routing::tests::*;
use crate::rules::samples::*;
use crate::rules::Question;

pub fn exit(interface: &str, kind: u8, country: Option<&str>) -> Exit {
    Exit { interface: interface.as_bytes().into(), kind, country: country.map(|code| code.as_bytes().into()), by: By::Route }
}

pub fn proxy(interface: &str, kind: u8) -> Exit {
    Exit { by: By::Proxy, ..exit(interface, kind, Some("CH")) }
}

fn inside() -> SampleConnection {
    SampleConnection { interface: "utun4", interface_kind: VPN, exit: Some("CH"), ..to("a.test") }
}

fn admitted(rules: &Rules, c: &SampleConnection, other: Option<&SampleConnection>, exits: &[Exit]) -> Vec<bool> {
    ask(c, other, &more("com.app", None, true, &vpn(true)), |asked| rules.admitted_exits(asked, exits)).unwrap()
}

fn by(all: &[(SampleRule, Vec<u8>)], change: impl FnOnce(&mut Sample)) -> [bool; 3] {
    let mut sample = sampled(all);
    change(&mut sample);
    let exits = [exit("en0", WIFI, Some("PL")), exit("utun4", VPN, Some("CH")), exit("utun7", VPN, None)];
    admitted(&engine_of(&sample, all), &inside(), None, &exits).try_into().unwrap()
}

#[test]
fn no_route_leads_out_of_a_vpn_the_rules_ask_for() {
    let wide = || routed(1, &interface("en0"), false);
    let narrow = |rule: SampleRule| (SampleRule { matcher: host("a.test"), ..rule }, vec![0]);
    assert_eq!(by(&[wide()], |_| ()), [true, true, true]);
    assert_eq!(by(&[wide(), narrow(SampleRule { vpn: 1, ..rule(2, ALLOW) })], |_| ()), [false, true, true]);
    assert_eq!(by(&[wide(), narrow(SampleRule { exit: Some((vec!["CH"], false)), ..rule(2, ALLOW) })], |_| ()), [false, true, false]);
    assert_eq!(by(&[wide()], |sample| sample.kill_switch = true), [false, true, true]);
    let (own, asks) = wide();
    assert_eq!(by(&[(SampleRule { vpn: 1, ..own.clone() }, asks.clone())], |sample| sample.outgoing = DENY), [false, true, true]);
    let exempt = narrow(SampleRule { vpn: 2, ..rule(2, ALLOW) });
    assert_eq!(by(&[wide(), exempt.clone()], |sample| sample.kill_switch = true), [true, true, true]);
    assert_eq!(by(&[wide(), exempt, narrow(SampleRule { vpn: 1, ..rule(3, ALLOW) })], |_| ()), [false, true, true]);
    for change in [(|s: &mut Sample| s.filters = false) as fn(&mut Sample), |s| s.pause = Some(None), |s| s.only_monitors = true] {
        assert_eq!(by(&[(SampleRule { vpn: 1, ..own.clone() }, asks.clone())], change), [true, true, true]);
    }
}

#[test]
fn the_rules_about_that_interface_hold() {
    let on = |kind: u8, rule: SampleRule| (SampleRule { asks: Asks { interface: vec![1, kind], ..ANYTHING }, ..rule }, vec![0]);
    let (own, asks) = routed(1, &interface("en0"), true);
    let on_tunnel = (SampleRule { asks: Asks { interface: vec![1, VPN], ..ANYTHING }, ..own.clone() }, asks.clone());
    let wide = (own, asks);
    assert_eq!(by(&[wide.clone(), on(WIFI, rule(2, DENY))], |_| ()), [false, true, true]);
    assert_eq!(by(&[wide.clone(), on(ETHERNET, rule(2, DENY))], |_| ()), [true, true, true]);
    assert_eq!(by(&[wide.clone(), on(WIFI, rule(2, ASK))], |_| ()), [false, true, true]);
    assert_eq!(by(&[wide, (SampleRule { standing: 1, ..rule(2, ASK) }, vec![0])], |_| ()), [true, true, true]);
    for mode in [ALLOW, ASK, DENY] {
        assert_eq!(by(&[on_tunnel.clone()], |sample| sample.outgoing = mode), [true, true, true]);
        assert_eq!(by(&[on_tunnel.clone()], |sample| (sample.outgoing, sample.lockdown) = (mode, true)), [false, true, true]);
    }
}

#[test]
fn both_names_must_be_let_out() {
    let (wide, required) = (routed(1, &interface("en0"), false), SampleRule { matcher: host("b.test"), vpn: 1, ..rule(2, ALLOW) });
    let rules = engine(&[wide, (required, vec![0])]);
    let (a, b) = (inside(), SampleConnection { host: Some("b.test"), ..inside() });
    let out = || [exit("en0", WIFI, None)];
    assert_eq!([admitted(&rules, &a, None, &out()), admitted(&rules, &a, Some(&b), &out()), admitted(&rules, &b, Some(&a), &out())], [[true], [false], [false]]);
}

#[test]
fn a_proxy_is_no_vpn_of_its_own() {
    let (wide, asks) = routed(1, &interface("en0"), false);
    let with = |rule: SampleRule| admitted(&engine(&[(rule, asks.clone())]), &inside(), None, &[proxy("lo0", LOOPBACK), proxy("en0", WIFI), proxy("utun4", VPN)]);
    assert_eq!(with(SampleRule { vpn: 1, ..wide.clone() }), [false, false, true]);
    assert_eq!(with(SampleRule { exit: Some((vec!["CH"], false)), ..wide.clone() }), [false, false, false]);
    assert_eq!(with(SampleRule { exit: Some((vec!["CH"], true)), ..wide.clone() }), [true, true, true]);
    assert_eq!(with(wide), [true, true, true]);
}

fn by_system(interface: &str, kind: u8) -> Exit {
    Exit { by: By::System, ..exit(interface, kind, None) }
}

#[test]
fn without_a_route_the_mode_decides() {
    let inside_only = SampleRule { asks: Asks { interface: vec![1, VPN], ..ANYTHING }, ..rule(1, ALLOW) };
    let ways = || [by_system("en0", WIFI), by_system("utun7", VPN), exit("en0", WIFI, None)];
    for (mode, outside) in [(ALLOW, true), (ASK, false), (DENY, false)] {
        let rules = engine_of(&Sample { outgoing: mode, ..sample(&[inside_only.clone()]) }, &[(inside_only.clone(), vec![0])]);
        assert_eq!(admitted(&rules, &inside(), None, &ways()), [outside, true, true]);
    }
    let rules = engine_of(&Sample { outgoing: ASK, ..sample(&[]) }, &[]);
    assert_eq!(admitted(&rules, &inside(), None, &ways()), [true, true, true]);
}

#[test]
fn an_answer_counts_for_its_own_question_only() {
    let on = |id: u8, kind: u8| (SampleRule { asks: Asks { interface: vec![1, kind], ..ANYTHING }, ..rule(id, ASK) }, vec![0]);
    assert_eq!(by(&[routed(1, &interface("en0"), true), on(2, WIFI), on(3, VPN)], |_| ()), [false, true, true]);
}

#[test]
fn the_question_of_a_connection_through_a_vpn_is_the_one_asked_there() {
    let on = |id: u8, kind: u8| (SampleRule { asks: Asks { interface: vec![1, kind], ..ANYTHING }, standing: 1, ..rule(id, ASK) }, vec![0]);
    let rules = engine(&[routed(1, &ANY_VPN, true), on(2, WIFI), on(3, VPN)]);
    assert_eq!(admitted(&rules, &to("a.test"), None, &[exit("en0", WIFI, None), exit("utun4", VPN, None)]), [false, true]);
}

#[test]
fn an_expression_is_asked_once_for_all_ways() {
    let by_name = SampleRule { matcher: vec![9, 0, 0, 0, 0], ..rule(2, DENY) };
    let all = [routed(1, &interface("en0"), true), (by_name, vec![0])];
    let rules = engine_of(&Sample { expressions: 1, ..sampled(&all) }, &all);
    let (ask, app, connection) = (Counting::default(), inside().app(), inside().bytes());
    let asked = Asked { named: Question { app: &app, connection: &connection, ask: &ask }, other: None, more: &more("com.app", None, true, &vpn(true)) };
    let ways: Vec<Exit> = (0..4).map(|_| exit("en0", WIFI, None)).collect();
    assert_eq!(rules.admitted_exits(&asked, &ways).unwrap(), [true; 4]);
    assert_eq!(ask.asked.get(), 1);
}
