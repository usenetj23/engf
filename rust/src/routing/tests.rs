use super::*;

fn text(t: &str) -> Text {
    t.as_bytes().into()
}

fn interface(name: &str) -> Target {
    Target::Interface(text(name))
}

fn server(host: &str, port: Option<u16>) -> Target {
    Target::Server { host: text(host), port, is_number: false }
}

fn kill_switch(target: Target) -> Decision {
    Decision { primary: Some(target.clone()), target: Some(target), blocks: true, rule: Some([1; 16]), ..Decision::default() }
}

fn state(transport: u8) -> State {
    let service = |id: &str, name: Option<&str>| Service { id: text(id), interface: name.map(text), exit: None };
    State {
        transport, relays_open: 0, interfaces: vec![text("en0"), text("utun4")],
        networks: Some(Networks { current: vec![(text("en1"), text("home")), (text("en0"), text("home"))], bound: vec![([7; 16], vec![text("home")])] }),
        services: Some(vec![service("off", None), service("gone", Some("utun9")), service("work", Some("utun4"))]),
        is_admitted: true,
        is_proxy_refused: false,
    }
}

fn way(decision: &Decision, state: &State) -> (u8, u32) {
    let plan = plan(Some(decision), state);
    (plan.way, plan.place)
}

fn all_targets() -> Vec<Target> {
    vec![interface("en0"), interface("en9"), interface(""), Target::Socks(text("10.0.0.2"), 1080), Target::Socks(text("10.0.0.2"), 0), Target::Http(text("a b"), 80),
        Target::KnownNetwork([7; 16]), Target::KnownNetwork([8; 16]), Target::Vpn(None), Target::Vpn(Some(text("work"))), Target::Vpn(Some(text("gone"))),
        Target::Vpn(Some(text("bad id"))), server("10.0.0.2", None), server("10.0.0.2", Some(53)), server("ff02::1", None), Target::Unknown(text("later"))]
}

#[test]
fn a_kill_switch_never_goes_directly() {
    for target in all_targets() {
        let decision = Decision { class: 1, rates: Some((Some(1), None)), ..kill_switch(target.clone()) };
        for transport in 0..=3 {
            for relays_open in [0, MOST_RELAYS / 2, MOST_RELAYS] {
                for missing in 0..5 {
                    let mut state = State { relays_open, ..state(transport) };
                    match missing {
                        0 => state.networks = None,
                        1 => state.services = None,
                        2 => state.interfaces.clear(),
                        3 => state.is_admitted = false,
                        _ => {}
                    }
                    let plan = plan(Some(&decision), &state);
                    assert!(plan.way != Way::Direct as u8 && plan.way != Way::Unrouted as u8 && !plan.falls_back, "{target:?} {transport} {missing}");
                }
            }
        }
    }
}

#[test]
fn each_route_finds_its_way() {
    let tcp = state(TCP);
    assert_eq!(way(&kill_switch(interface("en0")), &tcp), (Way::Target as u8, 0));
    assert_eq!(way(&kill_switch(interface("en9")), &tcp), (Way::Block as u8, 0));
    assert_eq!(way(&kill_switch(Target::Vpn(None)), &tcp), (Way::Tunnel as u8, 2));
    assert_eq!(way(&kill_switch(Target::Vpn(Some(text("gone")))), &tcp), (Way::Block as u8, 0));
    assert_eq!(way(&kill_switch(Target::KnownNetwork([7; 16])), &tcp), (Way::Network as u8, 1));
    let only_down = State { interfaces: vec![text("utun4")], ..state(TCP) };
    assert_eq!(way(&kill_switch(Target::KnownNetwork([7; 16])), &only_down), (Way::Block as u8, 0));
    assert_eq!(way(&kill_switch(Target::Socks(text("10.0.0.2"), 1080)), &state(UDP)), (Way::Block as u8, 0));
    assert_eq!(way(&kill_switch(server("10.0.0.2", None)), &State { is_admitted: false, ..state(TCP) }), (Way::Block as u8, 0));
    for proxy in [Target::Socks(text("10.0.0.2"), 1080), Target::Http(text("10.0.0.2"), 80)] {
        let refused = State { is_proxy_refused: true, ..state(TCP) };
        assert_eq!([&state(TCP), &refused].map(|state| way(&kill_switch(proxy.clone()), state).0), [Way::Target as u8, Way::Block as u8]);
        assert_eq!(way(&Decision { blocks: false, ..kill_switch(proxy) }, &refused).0, Way::Direct as u8);
    }
}

#[test]
fn without_a_kill_switch_it_goes_directly_or_keeps_its_limit() {
    let gone = Decision { blocks: false, ..kill_switch(interface("en9")) };
    assert_eq!(plan(Some(&gone), &state(TCP)), Plan::of(Way::Direct));
    let classed = Decision { class: 2, ..gone.clone() };
    assert_eq!((way(&classed, &state(TCP)).0, way(&classed, &state(UDP)).0), (Way::Unrouted as u8, Way::Direct as u8));
    let limited = Decision { rates: Some((None, Some(1))), ..Decision::default() };
    assert_eq!(way(&limited, &state(UDP)).0, Way::Unrouted as u8);
    assert_eq!(way(&limited, &State { relays_open: MOST_RELAYS / 2, ..state(UDP) }).0, Way::Direct as u8);
    assert_eq!(way(&limited, &State { relays_open: MOST_RELAYS / 2, ..state(TCP) }).0, Way::Unrouted as u8);
    assert_eq!(plan(None, &state(TCP)), Plan::of(Way::Direct));
}

#[test]
fn a_lost_fallback_returns_to_the_route() {
    let on_fallback = |own: &str| Decision { target: Some(interface("en9")), ..kill_switch(interface(own)) };
    assert_eq!(way(&on_fallback("en0"), &state(TCP)).0, Way::Primary as u8);
    assert_eq!(way(&on_fallback("en8"), &state(TCP)).0, Way::Block as u8);
}

#[test]
fn a_datagram_may_not_leave_the_route_its_destination_needs() {
    let (vpn, en0) = (kill_switch(interface("utun4")), interface("en0"));
    assert!(!allows_datagram(Some(&vpn), None, None) && !allows_datagram(Some(&vpn), Some(&en0), None));
    assert!(allows_datagram(Some(&vpn), Some(&interface("utun4")), None) && allows_datagram(None, Some(&en0), None));
    assert!(allows_datagram(Some(&Decision { blocks: false, ..vpn.clone() }), None, None));
    let moved = Decision { target: Some(interface("en5")), ..vpn.clone() };
    let opened = Decision { target: Some(en0.clone()), ..vpn.clone() };
    assert!(allows_datagram(Some(&moved), Some(&en0), Some(&opened)));
    assert!(!allows_datagram(Some(&moved), Some(&en0), Some(&Decision { rule: Some([2; 16]), ..opened.clone() })));
    assert!(!allows_datagram(Some(&Decision { rule: None, ..moved }), Some(&en0), Some(&Decision { rule: None, ..opened })));
}

#[test]
fn the_path_of_a_datagram_holds_while_its_rule_does() {
    let (to, other) = (server("10.0.0.2", None), server("10.0.0.3", None));
    let (rewritten, soft) = (kill_switch(to.clone()), Decision { blocks: false, ..kill_switch(to.clone()) });
    let keeps = |path, decision| keeps_path(path, decision, Some(&to), None);
    assert!(keeps(Path::OtherServer, Some(&rewritten)) && !keeps(Path::OtherServer, None));
    assert!(keeps(Path::Fallback, Some(&soft)) && !keeps(Path::Fallback, Some(&rewritten)));
    assert!(keeps(Path::Itself, None) && !keeps(Path::Itself, Some(&soft)) && !keeps(Path::Itself, Some(&kill_switch(other))));
}

#[test]
fn a_relay_loses_its_tunnel_and_its_network() {
    let services = state(TCP).services;
    let (own, other) = (interface("utun4"), interface("en0"));
    let keeps = |relayed, id: &[u8], services: Option<&[Service]>| keeps_tunnel(relayed, id, b"utun4", services);
    assert!(keeps(Some(&own), b"work", services.as_deref()));
    assert!(!keeps(Some(&own), b"off", services.as_deref()) && !keeps(Some(&own), b"gone", services.as_deref()) && !keeps(Some(&own), b"new", services.as_deref()));
    assert!(!keeps(Some(&own), b"work", None) && !keeps(Some(&other), b"work", services.as_deref()) && !keeps(None, b"work", services.as_deref()));
    let current = [(text("en0"), text("home"))];
    assert!(keeps_network(Some(&other), &[text("home")], &current) && !keeps_network(Some(&other), &[text("office")], &current));
    assert!(!keeps_network(Some(&own), &[text("home")], &current) && !keeps_network(None, &[text("home")], &current));
}

#[test]
fn what_cannot_be_used_is_told_apart() {
    let cases = [(interface("en0"), Problem::None), (interface("abcdefghijklmnop"), Problem::InterfaceName), (Target::Http(text("a.test"), 0), Problem::ProxyPort),
        (Target::Socks(text("a b"), 1), Problem::ProxyAddress), (Target::Vpn(Some(text(""))), Problem::Service), (server("a.test", Some(0)), Problem::ServerPort),
        (server("a.test", Some(53)), Problem::DnsPort), (server("a b", None), Problem::ServerAddress), (server("0.0.0.0", None), Problem::NotOneServer),
        (server("255.255.255.255", None), Problem::NotOneServer), (server("127.0.0.1", None), Problem::None), (Target::Unknown(text("x")), Problem::Unknown),
        (Target::Server { host: text("10.1"), port: None, is_number: true }, Problem::ServerAddress)];
    for (target, problem) in cases {
        assert_eq!(target.problem(), problem, "{target:?}");
    }
}
