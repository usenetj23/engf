
use super::block::{asks_for_relay, case, expression, id, is_on, is_too_long, list, networks_in_all, pairs};
use super::objects::{fault, ports, Fault, MOST_NETWORKS, MOST_PATTERNS};
use crate::address::Ip;
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::routing::Id;
use crate::wire::Writer;
use std::collections::HashSet;

const LIMITS: [(&str, Kind, usize); 7] = [
    ("rules", Kind::Rules, 100_000),
    ("groups", Kind::Groups, 10_000),
    ("appGroups", Kind::AppGroups, 10_000),
    ("hostGroups", Kind::HostGroups, 10_000),
    ("portGroups", Kind::PortGroups, 10_000),
    ("schedules", Kind::Schedules, 10_000),
    ("blocklists", Kind::Blocklists, 500),
];
const MOST_ENTRIES: usize = 100_000;
const MOST_MEMBERS: usize = 100_000;
pub const MOST_PATTERNS_IN_ALL: usize = 64;
const MOST_LIST_ENTRIES: usize = 20_000_000;
const MOST_ENTRIES_SENT: usize = 40_000_000;
const MOST_PORTS: usize = 1_000;
const MOST_TAGS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Rules,
    Groups,
    AppGroups,
    HostGroups,
    PortGroups,
    Schedules,
    Blocklists,
    Entries,
    Members,
    Patterns,
    ObjectPatterns,
    NoGroup,
    NoAppGroup,
    NoHostGroup,
    Expression,
    NoPortGroup,
    NoSchedule,
    RouteOutsideVpn,
    NoSectionSchedule,
    TooManyPorts,
    UnreadPort,
    PatternsMisplaced,
    Pattern,
    TooManyTags,
    AppGroupSchedule,
    ListSchedule,
    RevertPlan,
    Announced,
    ListEntries,
    EntriesSent,
    Networks,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Problem {
    pub kind: Kind,
    pub place: usize,
    pub numbers: (i64, i64),
    pub fault: Option<Fault>,
}

impl Problem {
    fn of(kind: Kind, place: usize) -> Self {
        Self { kind, place, numbers: (0, 0), fault: None }
    }

    fn too_many(kind: Kind, place: usize, count: usize, limit: usize) -> Option<Self> {
        (count > limit).then(|| Self { numbers: (whole(count), whole(limit)), ..Self::of(kind, place) })
    }

    pub fn holds_back(&self) -> bool {
        !matches!(self.kind, Kind::RouteOutsideVpn | Kind::NoSectionSchedule)
    }

    pub fn write(&self, w: &mut Writer) {
        w.u8(self.kind as u8);
        w.flag(self.holds_back());
        w.count(self.place);
        w.whole(self.numbers.0);
        w.whole(self.numbers.1);
        w.optional(self.fault.as_ref(), |w, fault| {
            let (number, one, other, text) = match fault {
                Fault::TooLong => (0, 0, 0, ""),
                Fault::Empty => (1, 0, 0, ""),
                Fault::Odd => (2, 0, 0, ""),
                Fault::NoByte(pair) => (3, 0, 0, pair.as_str()),
                Fault::OnlyGaps => (4, 0, 0, ""),
                Fault::Offset(last, count) => (5, *last, *count, ""),
                Fault::End(first, last) => (6, *first, *last, ""),
                Fault::NotCanonical => (7, 0, 0, ""),
            };
            w.u8(number);
            w.whole(one);
            w.whole(other);
            w.text(text);
        });
    }
}

fn whole(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

pub fn problems(configuration: &Value, is_usable: impl Fn(&str) -> bool) -> Vec<Problem> {
    let found = over_limits(configuration);
    if !found.is_empty() {
        return found;
    }
    let mut found: Vec<_> = Problem::too_many(Kind::Networks, 0, networks_in_all(configuration), MOST_NETWORKS).into_iter().collect();
    found.extend(rule_problems(configuration, is_usable));
    found.extend(object_problems(configuration));
    found
}

pub fn holds_too_much(setup: &Value) -> bool {
    !over_limits(setup).is_empty()
}

fn over_limits(c: &Value) -> Vec<Problem> {
    let mut found: Vec<Problem> = LIMITS.iter().filter_map(|(name, kind, limit)| Problem::too_many(*kind, 0, list(c, name).len(), *limit)).collect();
    let mut each = |objects: &str, part: &str, kind, limit| {
        let objects = list(c, objects).iter().enumerate();
        found.extend(objects.filter_map(|(place, object)| Problem::too_many(kind, place, list(object, part).len(), limit)));
    };
    each("hostGroups", "entries", Kind::Entries, MOST_ENTRIES);
    each("appGroups", "members", Kind::Members, MOST_MEMBERS);
    let patterns = list(c, "hostGroups").iter().map(|group| list(group, "patterns").len());
    let all = patterns.fold(0usize, |all, count| all.saturating_add(count.min(MOST_PATTERNS_IN_ALL.saturating_add(1))));
    found.extend(Problem::too_many(Kind::Patterns, 0, all, MOST_PATTERNS_IN_ALL));
    let objects = list(c, "hostGroups").iter().enumerate();
    found.extend(objects.filter_map(|(place, group)| Problem::too_many(Kind::ObjectPatterns, place, list(group, "patterns").len(), MOST_PATTERNS)));
    found
}

fn ids(c: &Value, name: &str) -> HashSet<Id> {
    list(c, name).iter().filter_map(|object| id(object.get("id")?)).collect()
}

fn rule_problems(c: &Value, is_usable: impl Fn(&str) -> bool) -> Vec<Problem> {
    let [groups, app_groups, host_groups, port_groups, schedules] = ["groups", "appGroups", "hostGroups", "portGroups", "schedules"].map(|name| ids(c, name));
    let exempt: Vec<_> = list(c, "rules").iter().filter(|rule| is_on(rule, "isEnabled") && rule.text_at("vpn") == Some("exempt")).filter_map(app).collect();
    let exempt = Exempt { is_any: exempt.iter().any(|app| is_any(app)), apps: exempt.into_iter().map(letters).collect() };
    let is_missing = |value: Option<&Value>, there: &HashSet<Id>| value.is_some_and(|value| id(value).is_none_or(|id| !there.contains(&id)));
    let mut found = Vec::new();
    for (place, rule) in list(c, "rules").iter().enumerate().filter(|(_, rule)| is_on(rule, "isEnabled")) {
        let condition = rule.get("condition");
        let named = |part: &str, value: &str| condition.and_then(|condition| condition.get(part)).filter(|part| part.text_at("kind") == Some("group"))?.get(value);
        let port = condition.and_then(|condition| case(condition.get("port")?)).filter(|(case, _)| *case == "group").and_then(|(_, inner)| inner.get("_0"));
        let checks = [
            (is_missing(rule.get("groupID"), &groups), Kind::NoGroup),
            (is_missing(named("app", "group"), &app_groups), Kind::NoAppGroup),
            (is_missing(named("server", "value"), &host_groups), Kind::NoHostGroup),
            (expression(rule).is_some_and(|text| is_too_long(text) || !is_usable(text)), Kind::Expression),
            (is_missing(port, &port_groups), Kind::NoPortGroup),
            (is_missing(rule.get("scheduleID"), &schedules), Kind::NoSchedule),
            (is_on(c, "routingEnabled") && routes_outside_vpn(c, rule, &exempt), Kind::RouteOutsideVpn),
            (is_missing(rule.get("sectionScheduleID"), &schedules), Kind::NoSectionSchedule),
        ];
        found.extend(checks.into_iter().filter(|(is_wrong, _)| *is_wrong).map(|(_, kind)| Problem::of(kind, place)));
    }
    found
}

fn app(rule: &Value) -> Option<&Value> {
    rule.get("condition")?.get("app")
}

struct Exempt {
    is_any: bool,
    apps: HashSet<String>,
}

fn routes_outside_vpn(c: &Value, rule: &Value, exempt: &Exempt) -> bool {
    let route = rule.get("routeVia").filter(|route| route.text_at("kind") == Some("interface")).and_then(|route| route.text_at("name"));
    let is_interface = route.is_some_and(|name| !["utun", "ipsec", "ppp", "tun", "tap"].iter().any(|tunnel| name.starts_with(tunnel)));
    let server = rule.get("condition").and_then(|condition| condition.get("server"));
    let is_wide = server.is_some_and(|server| match (server.text_at("kind"), server.text_at("value")) {
        (Some("any"), _) | (Some("domain" | "regex"), Some(_)) => true,
        (Some("host"), Some(host)) => Ip::read(host).is_none(),
        _ => false,
    });
    if !asks_for_relay(rule) || !is_interface || !is_wide {
        return false;
    }
    match rule.text_at("vpn") {
        Some("required") => true,
        Some(_) => false,
        None => is_on(c, "vpnKillSwitch") && !app(rule).is_some_and(|own| exempt.is_any || (is_any(own) && !exempt.apps.is_empty()) || exempt.apps.contains(&letters(own))),
    }
}

fn is_any(app: &Value) -> bool {
    app.text_at("kind") == Some("any")
}

fn letters(app: &Value) -> String {
    composed(&app.write())
}

fn object_problems(c: &Value) -> Vec<Problem> {
    let schedules = ids(c, "schedules");
    let mut found = Vec::new();
    let is_application = |group: &Value| group.text_at("kind") == Some("application");
    for (place, group) in list(c, "hostGroups").iter().enumerate().filter(|(_, group)| is_application(group)) {
        let entries = list(group, "ports");
        if entries.len() > MOST_PORTS {
            found.push(Problem::of(Kind::TooManyPorts, place));
        } else if entries.iter().any(|entry| entry.text().is_none_or(|entry| ports(entry).is_empty())) {
            found.push(Problem::of(Kind::UnreadPort, place));
        }
    }
    for (place, group) in list(c, "hostGroups").iter().enumerate() {
        let patterns = list(group, "patterns");
        if !patterns.is_empty() && !is_application(group) {
            found.push(Problem::of(Kind::PatternsMisplaced, place));
        } else if let Some(fault) = patterns.iter().find_map(fault) {
            found.push(Problem { fault: Some(fault), ..Problem::of(Kind::Pattern, place) });
        }
    }
    let groups = || list(c, "appGroups").iter().enumerate();
    found.extend(groups().filter(|(_, group)| list(group, "tags").len() > MOST_TAGS).map(|(place, _)| Problem::of(Kind::TooManyTags, place)));
    let is_there = |schedule: &Value| id(schedule).is_some_and(|id| schedules.contains(&id));
    let has_lost = |group: &Value| group.get("scheduleID").is_some_and(|schedule| !is_there(schedule));
    found.extend(groups().filter(|(_, group)| has_lost(group)).map(|(place, _)| Problem::of(Kind::AppGroupSchedule, place)));
    let lists = ids(c, "blocklists");
    let scheduled = pairs(c, "listSchedules").chain(pairs(c, "listGroupSchedules"));
    found.extend(scheduled.filter(|(list, schedule)| !lists.contains(list) || !is_there(schedule)).map(|_| Problem::of(Kind::ListSchedule, 0)));
    found
}

pub fn update_problems(configuration: &Value, contents: impl Iterator<Item = (usize, i64)>) -> Vec<Problem> {
    let mut found = Vec::new();
    if configuration.get("revertWindow").is_some_and(|window| window.get("plan").is_some()) {
        found.push(Problem::of(Kind::RevertPlan, 0));
    }
    let mut total = 0usize;
    for (place, (count, announced)) in contents.enumerate() {
        total = total.saturating_add(count);
        if whole(count) != announced {
            found.push(Problem { numbers: (whole(count), announced), ..Problem::of(Kind::Announced, place) });
        }
        found.extend(Problem::too_many(Kind::ListEntries, place, count, MOST_LIST_ENTRIES));
    }
    found.extend(Problem::too_many(Kind::EntriesSent, 0, total, MOST_ENTRIES_SENT));
    found
}
