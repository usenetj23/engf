use super::*;
use crate::rules::connection::Nobody;
use crate::rules::samples::*;

const ASKS: u8 = 1;
pub const KILLS: u8 = 2;
pub const THROUGH_VPN: u8 = 4;

pub fn interface(name: &str) -> Vec<u8> {
    [vec![0], text(name)].concat()
}

fn server(host: &str) -> Vec<u8> {
    [vec![5], text(host), vec![0, 0]].concat()
}

pub const ANY_VPN: [u8; 2] = [4, 0];

pub fn routed(id: u8, target: &[u8], blocks: bool) -> (SampleRule, Vec<u8>) {
    let relay = ASKS | if blocks { KILLS } else { 0 } | if target.first() == Some(&4) { THROUGH_VPN } else { 0 };
    let asks = [some(target), vec![u8::from(blocks), 0, 0, 0]].concat();
    (SampleRule { relay, ..rule(id, ALLOW) }, some(&asks))
}

fn plain(rule: SampleRule) -> (SampleRule, Vec<u8>) {
    (rule, vec![0])
}

fn routes(rules: &[(SampleRule, Vec<u8>)]) -> Vec<u8> {
    let has_vpn = rules.iter().any(|(rule, _)| rule.relay & THROUGH_VPN != 0);
    [vec![1, u8::from(has_vpn)], list(&[]), list(&[]), list(&rules.iter().map(|(_, asks)| asks.clone()).collect::<Vec<_>>())].concat()
}

pub fn sampled(rules: &[(SampleRule, Vec<u8>)]) -> Sample {
    sample(&rules.iter().map(|(rule, _)| rule.clone()).collect::<Vec<_>>())
}

pub fn engine_of(sample: &Sample, rules: &[(SampleRule, Vec<u8>)]) -> Rules {
    let mut engine = sample.read();
    engine.settings.routes_through_vpn = true;
    assert!(engine.set_routes(&routes(rules)));
    engine
}

pub fn engine(rules: &[(SampleRule, Vec<u8>)]) -> Rules {
    engine_of(&sampled(rules), rules)
}

pub fn vpn(is_connected: bool) -> Vec<u8> {
    let service = [text("work"), if is_connected { some(&text("utun4")) } else { vec![0] }, vec![0]].concat();
    let client = [vec![1], 4_u32.to_le_bytes().to_vec(), vec![9, 9, 9, 9, 32], list(&[500_u16.to_le_bytes().to_vec()])].concat();
    some(&[list(&[service]), list(&[client]), list(&[text("com.vpn")])].concat())
}

pub fn more(identifier: &str, socket: Option<u32>, is_active: bool, vpn: &[u8]) -> Vec<u8> {
    [list(&[text(identifier)]), socket.map_or(vec![0], |n| some(&n.to_le_bytes())), vec![u8::from(is_active)], vpn.to_vec()].concat()
}

pub fn ask<T>(connection: &SampleConnection, other: Option<&SampleConnection>, more: &[u8], body: impl FnOnce(&Asked) -> T) -> T {
    let (app, named) = (connection.app(), connection.bytes());
    let other = other.map(SampleConnection::bytes);
    let question = |connection| Question { app: &app, connection, ask: &Nobody };
    body(&Asked { named: question(&named), other: other.as_deref().map(question), more })
}

fn found(rules: &Rules, connection: &SampleConnection, vpn: &[u8]) -> Option<Decision> {
    let more = more("com.app", None, true, vpn);
    ask(connection, None, &more, |asked| {
        let seen = rules.see(asked).unwrap();
        rules.route_by_name(rules.routes.as_ref().unwrap(), &seen).1.map(|found| found.decision())
    })
}

fn route_place(rules: &Rules, connection: &SampleConnection, other: Option<&SampleConnection>) -> Option<(bool, u32)> {
    ask(connection, other, &more("com.app", None, true, &[0]), |asked| rules.find_route(asked)).unwrap().1.map(|found| (found.is_other, found.route))
}

#[test]
fn the_narrower_rule_routes_and_a_tie_goes_to_the_first() {
    let (wide, narrow) = (routed(1, &interface("en1"), false), routed(2, &interface("en2"), true));
    let narrow = (SampleRule { matcher: host("a.test"), ..narrow.0 }, narrow.1);
    let rules = engine(&[wide.clone(), narrow]);
    assert_eq!(route_place(&rules, &to("a.test"), None), Some((false, 1)));
    assert_eq!(route_place(&rules, &to("b.test"), None), Some((false, 0)));
    let tied = engine(&[wide, routed(3, &interface("en3"), true)]);
    assert_eq!(route_place(&tied, &to("a.test"), None), Some((false, 0)));
}

#[test]
fn nothing_is_routed_that_does_not_leave_or_is_denied() {
    let all = [routed(1, &interface("en1"), true)];
    let rules = engine(&all);
    let place = |rules: &Rules, c: &SampleConnection| route_place(rules, c, None);
    assert!(place(&rules, &to("a.test")).is_some());
    assert!(place(&rules, &SampleConnection { is_incoming: true, ..to("a.test") }).is_none());
    assert!(place(&rules, &SampleConnection { address: vec![127, 0, 0, 1], ..to("a.test") }).is_none());
    assert!(place(&engine_of(&Sample { filters: false, ..sampled(&all) }, &all), &to("a.test")).is_none());
    assert!(place(&engine_of(&Sample { pause: Some(None), ..sampled(&all) }, &all), &to("a.test")).is_none());
    let denied = [all[0].clone(), plain(SampleRule { matcher: host("a.test"), ..rule(2, DENY) })];
    assert!(place(&engine(&denied), &to("a.test")).is_none() && place(&engine(&denied), &to("b.test")).is_some());
}

#[test]
fn a_claimed_name_does_not_lead_around_a_kill_switch() {
    let guarded = routed(1, &interface("en1"), true);
    let rules = engine(&[(SampleRule { matcher: host("real.test"), ..guarded.0 }, guarded.1), routed(2, &interface("en2"), false)]);
    assert_eq!(route_place(&rules, &to("claimed.test"), None), Some((false, 1)));
    assert_eq!(route_place(&rules, &to("claimed.test"), Some(&to("real.test"))), Some((true, 0)));
    assert_eq!(route_place(&rules, &to("real.test"), Some(&to("claimed.test"))), Some((false, 0)));
}

#[test]
fn only_a_connected_vpn_with_the_proxy_counts_as_one() {
    let rules = engine(&[routed(1, &ANY_VPN, true)]);
    let through = |c: &SampleConnection, more: &[u8]| ask(c, None, more, |asked| rules.through_vpn(asked));
    let (c, app) = (to("a.test"), "com.app");
    assert_eq!(through(&c, &more(app, Some(6), true, &vpn(true))), Some(Admission { rule: 0, service: 0 }));
    for unfit in [more(app, None, false, &vpn(true)), more(app, None, true, &vpn(false)), more(app, None, true, &[0]), more(app, Some(17), true, &vpn(true)),
        more(app, Some(1), true, &vpn(true)), more("com.vpn", None, true, &vpn(true)), more("com.vpn.helper", None, true, &vpn(true))] {
        assert_eq!(through(&c, &unfit), None);
    }
    assert!(through(&c, &more("com.vpnother", None, true, &vpn(true))).is_some());
    assert_eq!(through(&SampleConnection { port: 53, ..c.clone() }, &more(app, None, true, &vpn(true))), None);
    let to_server = SampleConnection { address: vec![9, 9, 9, 9], port: 500, ..c.clone() };
    assert_eq!(through(&to_server, &more(app, None, true, &vpn(true))), None);
    assert!(through(&SampleConnection { port: 501, ..to_server }, &more(app, None, true, &vpn(true))).is_some());
    let extension = SampleConnection { program: at("/L/x.systemextension/x"), ..c.clone() };
    assert_eq!(through(&extension, &more(app, None, true, &vpn(true))), None);
    let soft = engine(&[routed(1, &ANY_VPN, false)]);
    assert_eq!(ask(&c, None, &more(app, None, true, &vpn(true)), |asked| soft.through_vpn(asked)), None);
}

#[test]
fn a_vpn_route_with_the_switch_off_stays_closed() {
    let all = [routed(1, &ANY_VPN, true)];
    let mut rules = engine(&all);
    rules.settings.routes_through_vpn = false;
    let decision = found(&rules, &to("a.test"), &vpn(true)).unwrap();
    assert!(decision.is_kill_switch() && matches!(decision.target, Some(Target::Unknown(_))));
}

#[test]
fn a_relayed_flow_ends_when_its_route_does() {
    let rules = engine(&[routed(1, &interface("en1"), true)]);
    let c = to("a.test");
    let old = found(&rules, &c, &[0]).unwrap();
    let more = more("com.app", None, false, &[0]);
    let ends = |rules: &Rules, old: &Decision| ask(&c, None, &more, |asked| rules.should_end(asked, old, None)).unwrap();
    assert!(!ends(&rules, &old));
    assert!(!ends(&rules, &Decision { target: Some(Target::Interface(b"en5"[..].into())), ..old.clone() }));
    assert!(ends(&rules, &Decision { primary: None, ..old.clone() }) && ends(&rules, &Decision { blocks: false, ..old.clone() }));
    assert!(ends(&rules, &Decision { class: 1, ..old.clone() }) && ends(&rules, &Decision { rates: Some((Some(1), None)), ..old.clone() }));
    assert!(ends(&engine(&[plain(rule(1, ALLOW))]), &old));
}

#[test]
fn another_server_must_be_allowed_itself() {
    let to_server = Target::Server { host: b"10.0.0.2"[..].into(), port: None, is_number: false };
    let admits = |all: &[(SampleRule, Vec<u8>)], c: &SampleConnection, other: Option<&SampleConnection>, target: &Target| {
        ask(c, other, &more("com.app", None, true, &[0]), |asked| engine(all).admits_rewrite(asked, target)).unwrap()
    };
    let route = routed(1, &server("10.0.0.2"), true);
    let deny = plain(SampleRule { matcher: host("b.test"), ..rule(2, DENY) });
    assert!(admits(&[route.clone()], &to("a.test"), None, &to_server));
    assert!(!admits(&[route.clone()], &to("a.test"), None, &Target::Interface(b"en0"[..].into())));
    assert!(!admits(&[route.clone()], &SampleConnection { port: 53, ..to("a.test") }, None, &to_server));
    assert!(!admits(&[route.clone(), deny.clone()], &to("b.test"), None, &to_server) && !admits(&[route.clone(), deny], &to("a.test"), Some(&to("b.test")), &to_server));
    let required = [route.clone(), plain(SampleRule { matcher: host("a.test"), vpn: 1, ..rule(4, ALLOW) })];
    let in_mode = |outgoing| engine_of(&Sample { outgoing, ..sampled(&required) }, &required);
    for mode in [ALLOW, ASK, DENY] {
        assert!(!ask(&to("a.test"), None, &more("com.app", None, true, &[0]), |asked| in_mode(mode).admits_rewrite(asked, &to_server)).unwrap());
    }
    let guarded = routed(3, &interface("en1"), true);
    assert!(!admits(&[route, (SampleRule { matcher: host("a.test"), ..guarded.0 }, guarded.1)], &to("a.test"), None, &to_server));
}

#[test]
fn the_first_name_counts_unless_the_other_is_stricter() {
    let of = |name: &str, id: u8| {
        let (rule, asks) = routed(id, &interface("en1"), false);
        (SampleRule { matcher: host(name), ..rule }, asks)
    };
    let all = [of("a.test", 1), of("b.test", 2)];
    let (a, b) = (to("a.test"), to("b.test"));
    assert_eq!(route_place(&engine(&all), &a, Some(&b)), Some((false, 0)));
    let with_ask = [all[0].clone(), all[1].clone(), plain(SampleRule { matcher: host("b.test"), standing: 1, ..rule(3, ASK) })];
    assert_eq!(route_place(&engine(&with_ask), &a, Some(&b)), Some((true, 1)));
}

#[test]
fn a_priority_rule_and_one_without_vpn_come_first() {
    let priority = |blocks| {
        let (rule, mut asks) = routed(1, &interface("en1"), blocks);
        *asks.last_mut().unwrap() = 1;
        (SampleRule { standing: 1, ..rule }, asks)
    };
    let narrow = routed(2, &interface("en2"), false);
    let narrow = (SampleRule { matcher: host("a.test"), ..narrow.0 }, narrow.1);
    assert_eq!(route_place(&engine(&[narrow, priority(true)]), &to("a.test"), None), Some((false, 1)));
    let exempt = plain(SampleRule { vpn: 2, ..rule(3, ALLOW) });
    let through_vpn = routed(1, &ANY_VPN, true);
    assert!(found(&engine(&[through_vpn.clone()]), &to("a.test"), &vpn(true)).is_some());
    assert!(found(&engine(&[through_vpn, exempt]), &to("a.test"), &vpn(true)).is_none());
}

#[test]
fn an_admitted_connection_keeps_its_route() {
    let (inside, asks) = routed(2, &interface("en1"), false);
    let inside = (SampleRule { matcher: host("a.test"), asks: crate::rules::samples::Asks { interface: vec![1, VPN], ..ANYTHING }, ..inside }, asks);
    let rules = engine(&[routed(1, &ANY_VPN, true), inside]);
    let place = |more: &[u8]| ask(&to("a.test"), None, more, |asked| rules.find_route(asked)).unwrap().1.map(|found| found.route);
    assert_eq!(place(&more("com.app", None, true, &vpn(true))), Some(0));
    let already = SampleConnection { interface_kind: VPN, ..to("a.test") };
    assert_eq!(route_place(&rules, &already, None), Some((false, 1)));
}

#[test]
fn a_tool_goes_the_way_of_its_application_unless_it_has_its_own() {
    let app = [vec![1], signed("test.app", "T")].concat();
    let tool = SampleConnection { program: SampleProgram { container: Some("test.app"), ..by("test.tool", "T") }, ..to("a.test") };
    let of = |who: Vec<u8>, (rule, asks): (SampleRule, Vec<u8>)| (SampleRule { who, ..rule }, asks);
    let narrow = |(rule, asks): (SampleRule, Vec<u8>)| (SampleRule { matcher: host("a.test"), ..rule }, asks);
    let of_app = || narrow(of(app.clone(), routed(1, &interface("en1"), true)));
    let group = [vec![2], 0_u32.to_le_bytes().to_vec()].concat();
    let grouped = |all: &[(SampleRule, Vec<u8>)]| engine_of(&Sample { app_groups: vec![(u32::MAX, vec![signed("test.tool", "T")])], ..sampled(all) }, all);
    assert_eq!(route_place(&grouped(&[of_app(), routed(2, &interface("en2"), false)]), &tool, None), Some((false, 0)));
    for who in [group, [vec![1], signed("test.tool", "T")].concat()] {
        assert_eq!(route_place(&grouped(&[of_app(), of(who, routed(2, &interface("en2"), false))]), &tool, None), Some((false, 1)));
    }
    let exempt = |who: Vec<u8>| found(&engine(&[routed(1, &ANY_VPN, true), plain(SampleRule { who, vpn: 2, ..rule(2, ALLOW) })]), &tool, &vpn(true)).is_none();
    assert!(!exempt(app) && exempt([vec![1], signed("test.tool", "T")].concat()));
}

#[test]
fn a_rule_that_allows_only_for_a_while_may_route_through_a_vpn() {
    let (rule, asks) = routed(1, &ANY_VPN, true);
    let all = [(SampleRule { action: DENY, scheduled: Some(ALLOW), schedule: 0, ..rule }, asks)];
    let rules = engine_of(&Sample { schedules: vec![(127, 0, 1_440)], ..sampled(&all) }, &all);
    const VPN_ROUTES: u32 = 1 << 2;
    assert!(rules.traits() & VPN_ROUTES != 0);
    let c = SampleConnection { clock: Some((2, 600)), ..to("a.test") };
    assert!(ask(&c, None, &more("com.app", None, true, &vpn(true)), |asked| rules.through_vpn(asked)).is_some());
}

#[test]
fn a_datagram_through_a_vpn_is_judged_by_the_tunnel() {
    let all = [routed(1, &ANY_VPN, true)];
    let sample = Sample { kill_switch: true, ..sampled(&all) };
    let denies = |is_connected| {
        ask(&to("a.test"), None, &more("com.app", None, true, &vpn(is_connected)), |asked| engine_of(&sample, &all).denies_datagram(asked)).unwrap()
    };
    assert!(!denies(true) && denies(false));
    let through = |sample: &Sample, c: &SampleConnection| ask(c, None, &more("com.app", None, true, &vpn(true)), |asked| engine_of(sample, &all).through_vpn(asked));
    assert!(through(&sample, &to("a.test")).is_some());
    ask(&to("a.test"), None, &more("com.app", None, true, &vpn(true)), |asked| {
        let rules = engine_of(&sample, &all);
        let (seen, routes) = (rules.see(asked).unwrap(), rules.routes.as_ref().unwrap());
        let (_, inside) = rules.through(routes, &seen.app, &seen.named, &seen.more).unwrap();
        assert!(rules.admission(routes, &seen.app, &inside, &seen.more, true).is_none());
    });
    assert!(through(&Sample { pause: Some(None), ..sample.clone() }, &to("a.test")).is_none());
}

#[test]
fn a_relay_to_a_known_network_ends_with_its_networks() {
    let profile = [vec![3], vec![7; 16]].concat();
    let all = [routed(1, &profile, true)];
    let bound = |network: &str| [vec![1, 0], list(&[[vec![7; 16], list(&[text(network)])].concat()]), list(&[]), list(&[all[0].1.clone()])].concat();
    let mut rules = sampled(&all).read();
    assert!(rules.set_routes(&bound("home")));
    let old = found(&rules, &to("a.test"), &[0]).unwrap();
    let wanted: HashSet<Text> = [b"home"[..].into()].into_iter().collect();
    let ends = |rules: &Rules| ask(&to("a.test"), None, &more("com.app", None, false, &[0]), |asked| rules.should_end(asked, &old, Some(&wanted))).unwrap();
    assert!(!ends(&rules));
    assert!(rules.set_routes(&bound("office")) && ends(&rules));
}

#[test]
fn what_cannot_be_read_gives_no_answer() {
    let all = [routed(1, &interface("en1"), true), plain(rule(2, DENY))];
    let whole = routes(&all);
    let mut rules = sampled(&all).read();
    let (c, more) = (to("a.test"), more("com.app", None, true, &vpn(true)));
    assert_eq!(ask(&c, None, &more, |asked| rules.find_route(asked)), None);
    for length in 0..whole.len() {
        assert!(!rules.set_routes(&whole[..length]), "{length}");
    }
    assert!(!rules.set_routes(&[&whole[..], &[0]].concat()) && rules.routes.is_none());
    assert!(!rules.set_routes(&routes(&[routed(1, &interface("en1"), false), all[1].clone()])));
    assert!(!rules.set_routes(&routes(&[plain(rule(1, ALLOW)), all[1].clone()])) && !rules.set_routes(&routes(&all[..1])));
    assert!(rules.set_routes(&whole));
    for length in 0..more.len() {
        ask(&c, None, &more[..length], |asked| {
            assert!(rules.find_route(asked).is_none() && rules.unguarded_kill_switch(asked).is_none() && rules.denies_datagram(asked).is_none());
            assert!(rules.should_end(asked, &Decision::default(), None).is_none() && rules.through_vpn(asked).is_none());
        });
    }
    let (app, named) = (c.app(), c.bytes());
    let question = |connection| Question { app: &app, connection, ask: &Nobody };
    for (length, answer) in [(named.len(), true), (named.len() - 1, false), (0, false)] {
        let asked = Asked { named: question(&named), other: Some(question(&named[..length])), more: &more };
        assert_eq!([rules.find_route(&asked).is_some(), rules.admitted_exits(&asked, &[]).is_some()], [answer; 2]);
    }
}

#[test]
fn a_timed_rule_is_noticed_once_it_ends() {
    let (timed, asks) = routed(1, &interface("en1"), true);
    let rules = engine(&[(SampleRule { expires: Some(NOW), ..timed }, asks)]);
    let moved = |since, now| rules.moved((since, None), (now, None));
    assert_eq!([moved(NOW - 1.0, NOW), moved(NOW, NOW + 1.0), moved(NOW - 2.0, NOW - 1.0)], [2 | 8, 0, 0]);
}
