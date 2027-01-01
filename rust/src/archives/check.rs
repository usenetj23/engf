
use super::Refusal;
use crate::filter::check::holds_too_much;
use crate::filter::block::{case, is_on, is_too_long, list};
use crate::filter::objects::{fault, ports, servers, Server, MOST_PATTERNS};
use crate::filter::write::Write;
use crate::routing::{Problem, Target};
use crate::address::Range;
use crate::json::Value;
use crate::saved::archives::Kind;
use crate::saved::text::trimmed;
use crate::wire::{Reader, Writer};
use std::collections::HashSet;

pub const MOST_ENTRIES: usize = 5_000;
const MOST_PORTS: usize = 1_000;
const MOST_SCHEDULES: usize = 200;
const MOST_WINDOWS: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum RuleFault {
    Host,
    Domain,
    Expression,
    UnknownServer,
    Nothing,
    Schedule,
    ReversedPorts,
    PortZero,
    Route,
}

pub fn rule_faults(rule: &Value, is_usable: impl Fn(&str) -> bool) -> Vec<RuleFault> {
    let part = |name| rule.get("condition").and_then(|condition| condition.get(name));
    let is_passing = |name| rule.text_at(name) == Some("pass");
    let extras = rule.get("extras");
    let does_something = ["capture", "alert"].iter().any(|name| extras.is_some_and(|extras| is_on(extras, name)))
        || ["hostGroupID", "appGroupID", "sound"].iter().any(|name| extras.is_some_and(|extras| extras.get(name).is_some()));
    [
        part("server").and_then(|server| server_fault(server, is_usable)),
        (is_passing("action") && !does_something).then_some(RuleFault::Nothing),
        (rule.get("scheduledAction").is_some() && (is_passing("scheduledAction") || is_passing("action"))).then_some(RuleFault::Schedule),
        part("port").and_then(port_fault),
        rule.get("routeVia").filter(|route| !is_usable_route(route)).map(|_| RuleFault::Route),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn server_fault(server: &Value, is_usable: impl Fn(&str) -> bool) -> Option<RuleFault> {
    let (kind, value) = (server.text_at("kind")?, server.text_at("value"));
    match (kind, value) {
        ("host", Some(name)) => (!crate::dns::is_valid_name(name)).then_some(RuleFault::Host),
        ("domain", Some(name)) => (!crate::dns::is_valid_name(name)).then_some(RuleFault::Domain),
        ("regex", Some(text)) => (is_too_long(text) || !is_usable(text)).then_some(RuleFault::Expression),
        ("any", _) | ("cidr" | "group", Some(_)) | ("network", Some("localNetwork" | "onLink" | "multicast" | "broadcast" | "bonjour")) => None,
        _ => Some(RuleFault::UnknownServer),
    }
}

fn port_fault(port: &Value) -> Option<RuleFault> {
    let (kind, inner) = case(port)?;
    let number = |name| inner.get(name).and_then(Value::whole);
    match kind {
        "range" if number("_0") > number("_1") => Some(RuleFault::ReversedPorts),
        "single" if number("_0") == Some(0) => Some(RuleFault::PortZero),
        _ => None,
    }
}

fn is_usable_route(route: &Value) -> bool {
    let mut w = Writer::default();
    let target = w.target(route).and_then(|()| Target::read(&mut Reader::new(&w.bytes)));
    target.is_some_and(|target| target.problem() == Problem::None)
}

pub fn is_host_group(group: &Value) -> bool {
    let (entries, own_ports, patterns) = (list(group, "entries"), list(group, "ports"), list(group, "patterns"));
    let are_all_read = || entries.len() <= MOST_ENTRIES && entries.iter().all(|entry| !servers(entry.text().unwrap_or_default()).is_empty());
    match group.text_at("kind") {
        Some("group") => patterns.is_empty() && are_all_read(),
        Some("application") => are_all_read() && are_ports(own_ports) && patterns.len() <= MOST_PATTERNS && patterns.iter().all(|pattern| fault(pattern).is_none()),
        Some(kind) => matches!(entries, [entry] if patterns.is_empty() && fits(kind, entry.text().unwrap_or_default())),
        None => false,
    }
}

fn is_unfilled(group: &Value) -> bool {
    matches!(group.text_at("kind"), Some("host" | "network" | "range")) && list(group, "entries").is_empty() && list(group, "patterns").is_empty()
}

fn fits(kind: &str, entry: &str) -> bool {
    let text = trimmed(entry).unwrap_or_default();
    if let Some(range) = Range::read(&text) {
        let is_address = usize::from(range.prefix) == range.network.bytes().len().saturating_mul(8) && !text.contains('/');
        return kind == if is_address { "host" } else { "network" };
    }
    match servers(&text).first() {
        Some(Server::Range(_)) => kind == "range",
        Some(_) => kind == "host",
        None => false,
    }
}

fn are_ports(entries: &[Value]) -> bool {
    entries.len() <= MOST_PORTS && entries.iter().all(|entry| !ports(entry.text().unwrap_or_default()).is_empty())
}

fn is_schedule(schedule: &Value) -> bool {
    let is_window = |window: &Value| {
        let time = |name| window.get(name).and_then(Value::whole).filter(|minute| (0..=1440).contains(minute));
        time("start").zip(time("end")).is_some_and(|(start, end)| start < 1440 && start != end)
    };
    let windows = list(schedule, "windows");
    windows.len() <= MOST_WINDOWS && windows.iter().all(is_window)
        && list(schedule, "weekdays").iter().all(|day| day.whole().is_some_and(|day| (1..=7).contains(&day)))
}

pub fn refusal(kind: Kind, setup: &Value, is_usable: impl Fn(&str) -> bool) -> Option<Refusal> {
    let version = setup.get("version").and_then(Value::whole)?;
    let is_rules = kind == Kind::Rules;
    if version > if is_rules { super::RULES_VERSION } else { super::BACKUP_VERSION } {
        return Some(Refusal::Newer(version));
    }
    if kind == Kind::Snapshot {
        return None;
    }
    if holds_too_much(setup) {
        return Some(Refusal::TooMany);
    }
    if is_rules {
        let name = |group: &Value| group.text_at("name").unwrap_or_default().to_owned();
        if let Some(group) = list(setup, "hostGroups").iter().find(|group| !is_host_group(group) && !is_unfilled(group)) {
            return Some(Refusal::HostGroup(name(group)));
        }
        if let Some(group) = list(setup, "portGroups").iter().find(|group| !are_ports(list(group, "entries"))) {
            return Some(Refusal::PortGroup(name(group)));
        }
        let schedules = list(setup, "schedules");
        if schedules.len() > MOST_SCHEDULES || !schedules.iter().all(is_schedule) {
            return Some(Refusal::Schedules);
        }
    } else if list(setup, "groups").is_empty() {
        return Some(Refusal::NoGroup);
    }
    let groups: HashSet<&str> = list(setup, "groups").iter().filter_map(|group| group.text_at("id")).collect();
    list(setup, "rules").iter().find_map(|rule| match rule_faults(rule, &is_usable).first() {
        Some(fault) => Some(Refusal::Rule(*fault, rule.write())),
        None => rule.text_at("groupID").is_none_or(|group| !groups.contains(group)).then(|| Refusal::NoRuleGroup(rule.write())),
    })
}
