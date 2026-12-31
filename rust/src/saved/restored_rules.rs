
use super::differs::{differing, is_same_value, Kind};
use super::number::real;
use super::ordered::ordered;
use super::settings_values::is_same;
use super::weakened::{is_on, items, with};
use super::Model;
use crate::json::Value;
use crate::pcap::block::Block;
use crate::tightening::{holds_more_than, Edit};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default, PartialEq)]
pub struct Changes {
    pub shown: Vec<usize>,
    pub lost: Vec<usize>,
    pub blocking: usize,
    pub gone: usize,
}

struct Section<'a> {
    value: &'a Value,
    members: HashSet<&'a str>,
    groups: HashSet<&'a str>,
    excluded: HashSet<&'a str>,
}

const AUTOMATIC: [&str; 2] = ["unapproved", "temporary"];
const SCANNERS: &str = "00000000-0000-0000-0000-5CA77E250001";
const SAME_SECONDS: f64 = 1.0;

struct Setup<'a> {
    whole: &'a Value,
    here: Option<&'a str>,
    rules: &'a [Value],
    sections: Vec<Section<'a>>,
    groups: HashMap<&'a str, &'a Value>,
    managed: HashSet<&'a str>,
}

fn id(item: &Value) -> &str {
    item.text_at("id").unwrap_or_default()
}

fn ids<'a>(item: &'a Value, name: &str) -> HashSet<&'a str> {
    items(item, name).iter().filter_map(Value::text).collect()
}

fn member<'a>(item: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(item, |item, name| item.get(name))
}

fn is_set(rule: &Value, name: &str) -> bool {
    rule.get(name).is_some_and(|value| *value != Value::Null)
}

fn holds_back(rule: &Value) -> bool {
    rule.text_at("action") != Some("allow") || ["scheduledAction", "routeVia", "vpn", "exitCountry"].iter().any(|name| is_set(rule, name))
}

fn only_blocks(rule: &Value) -> bool {
    holds_more_than(Edit::NewRule, None, rule)
}

fn with_dates(rule: &Value, other: &Value) -> Value {
    let is_near = |path: &[&str]| {
        let [one, two] = [rule, other].map(|rule| member(rule, path).and_then(real));
        one.zip(two).is_some_and(|(one, two)| (one - two).abs() < SAME_SECONDS)
    };
    let mut result = rule.clone();
    for (name, is_same) in [("createdAt", is_near(&["createdAt"])), ("lifetime", is_near(&["lifetime", "date"]))] {
        if let Some(value) = other.get(name).filter(|_| is_same) {
            result = with(&result, name, Some(value.clone()));
        }
    }
    result
}

impl<'a> Setup<'a> {
    fn new(whole: &'a Value, here: Option<&'a str>) -> Self {
        let section = |value: &'a Value| Section { value, members: ids(value, "members"), groups: ids(value, "groups"), excluded: ids(value, "excluded") };
        let mut groups = HashMap::new();
        for group in items(whole, "groups") {
            groups.entry(id(group)).or_insert(group);
        }
        Setup { whole, here, rules: items(whole, "rules"), sections: items(whole, "sections").iter().map(section).collect(), groups, managed: ids(whole, "managed") }
    }

    fn is_here(&self, item: &Value) -> bool {
        item.text_at("machineID").is_none_or(|machine| is_same(Some(machine), self.here))
    }

    fn section(&self, rule: &Value) -> Option<&Section<'a>> {
        let goes_first = is_on(rule, "isAutomaticBlock") && rule.text_at("action") == Some("deny");
        let group = rule.text_at("groupID").unwrap_or_default();
        let ends = member(rule, &["lifetime", "kind"]).and_then(Value::text) != Some("forever") && group != SCANNERS;
        let automatic = AUTOMATIC.iter().zip([is_on(rule, "isUnapproved"), ends]).filter(|(_, is_in_state)| *is_in_state && !goes_first);
        let by_state = automatic.filter_map(|(kind, _)| self.sections.iter().find(|section| section.value.text_at("automatic") == Some(kind))).next();
        let by_name = || self.sections.iter().find(|section| section.members.contains(id(rule)));
        let by_group = || self.sections.iter().find(|section| !goes_first && section.groups.contains(group) && !section.excluded.contains(id(rule)));
        by_state.or_else(by_name).or_else(by_group)
    }

    fn in_force(&self, rule: &Value) -> Value {
        let group = rule.text_at("groupID").unwrap_or_default();
        let is_group_on = self.groups.get(group).is_some_and(|group| is_on(group, "isEnabled") && self.is_here(group));
        let is_section_on = !self.section(rule).is_some_and(|section| is_on(section.value, "isOff"));
        let is_in_profile = self.whole.get("profile").and_then(Value::members).is_none_or(|_| {
            member(self.whole, &["profile", "enabledGroupIDs"]).and_then(Value::items).unwrap_or_default().iter().any(|id| id.text() == Some(group))
        });
        with(rule, "isEnabled", Some(Value::Bool(is_on(rule, "isEnabled") && is_group_on && is_section_on && is_in_profile)))
    }

    fn used(&self, rule: &Value) -> Value {
        let section = self.section(rule).and_then(|section| section.value.get("scheduleID")).cloned();
        let named = |path: &[&str], kind: Option<&str>| member(rule, path).and_then(Value::text).filter(|_| kind.is_none() || member(rule, &["condition", "app", "kind"]).and_then(Value::text) == kind);
        let (app, tag) = (named(&["condition", "app", "group"], Some("group")), named(&["condition", "app", "tag"], Some("tag")));
        let is_used = |group: &&Value| app == Some(id(group)) || tag.is_some_and(|tag| items(group, "tags").iter().any(|other| is_same(other.text(), Some(tag))));
        let apps: Vec<&Value> = items(self.whole, "appGroups").iter().filter(is_used).collect();
        let server = named(&["condition", "server", "value"], None).filter(|_| member(rule, &["condition", "server", "kind"]).and_then(Value::text) == Some("group"));
        let port = named(&["condition", "port", "group", "_0"], None);
        let schedules: HashSet<&str> = [rule.get("scheduleID"), section.as_ref()].into_iter().chain(apps.iter().map(|group| group.get("scheduleID"))).flatten().filter_map(Value::text).collect();
        let plain = |list: &str, model: Model, is_used: &dyn Fn(&Value) -> bool| {
            let mut found: Vec<&Value> = items(self.whole, list).iter().filter(|item| is_used(item)).collect();
            found.sort_by_key(|item| id(item));
            Value::List(found.into_iter().map(|item| with(&with(&ordered(model, item), "name", None), "category", None)).collect())
        };
        Value::List(vec![
            plain("appGroups", Model::AppGroup, &|group| is_used(&group)),
            plain("hostGroups", Model::HostGroup, &|group| server == Some(id(group))),
            plain("portGroups", Model::PortGroup, &|group| port == Some(id(group))),
            plain("schedules", Model::Schedule, &|schedule| schedules.contains(id(schedule))),
            section.unwrap_or(Value::Null),
        ])
    }

    fn may_loosen(&self, old: &Value, new: &Value) -> bool {
        self.managed.contains(id(old)) || !holds_more_than(Edit::RuleByProgram, Some(old), new)
    }
}

fn has_same_order(here: &Setup, there: &Setup) -> bool {
    let order = |setup: &Setup<'_>| setup.whole.get("order").and_then(Value::items).is_some();
    if !order(here) || !order(there) {
        return order(here) == order(there);
    }
    let known = |setup: &Setup| -> HashSet<String> { setup.rules.iter().map(id).map(str::to_owned).chain(items(setup.whole, "listIDs").iter().filter_map(Value::text).map(str::to_owned)).collect() };
    let both: HashSet<String> = known(here).intersection(&known(there)).cloned().collect();
    let kept = |setup: &Setup| -> Vec<String> { items(setup.whole, "order").iter().filter_map(Value::text).filter(|id| both.contains(*id)).map(str::to_owned).collect() };
    there.rules.iter().filter(|rule| !both.contains(id(rule))).all(only_blocks) && kept(here) == kept(there)
}

pub fn changes(question: &Value) -> Option<Option<Changes>> {
    let own = question.text_at("here");
    let (here, there) = (Setup::new(question.get("mine")?, own), Setup::new(question.get("theirs")?, own));
    if !has_same_order(&here, &there) {
        return Some(None);
    }
    fn by_id(rules: &[Value]) -> HashMap<&str, &Value> {
        let mut found = HashMap::new();
        for rule in rules {
            found.entry(id(rule)).or_insert(rule);
        }
        found
    }
    let (mine, theirs) = (by_id(here.rules), by_id(there.rules));
    let has_same_use = |rule: &Value| is_same_value(Some(&here.used(rule)), Some(&there.used(rule)));
    let mut found = Changes::default();
    for (place, rule) in there.rules.iter().enumerate() {
        let blocks = only_blocks(rule);
        let Some(old) = mine.get(id(rule)).map(|old| with_dates(old, rule)) else {
            if blocks {
                found.blocking = found.blocking.saturating_add(1);
            } else {
                found.shown.push(place);
            }
            continue;
        };
        let opens = || {
            let (old, new) = (here.in_force(&old), there.in_force(rule));
            let new = if is_on(&old, "isEnabled") { with(&new, "isEnabled", Some(Value::Bool(true))) } else { new };
            here.may_loosen(&old, &new)
        };
        if !differing(Kind::Rule, &old, rule).is_empty() || (!blocks && there.is_here(rule) && (!has_same_use(rule) || opens())) {
            found.shown.push(place);
        }
    }
    for (place, rule) in here.rules.iter().enumerate() {
        let new = theirs.get(id(rule)).map(|new| with_dates(new, rule));
        let is_lost = is_on(rule, "isEnabled") && here.is_here(rule) && holds_back(rule) && match &new {
            Some(new) if has_same_use(rule) && !here.may_loosen(rule, new) => {
                is_on(&here.in_force(rule), "isEnabled") && !is_on(&there.in_force(new), "isEnabled")
            }
            _ => true,
        };
        if is_lost {
            found.lost.push(place);
        } else if new.is_none() {
            found.gone = found.gone.saturating_add(1);
        }
    }
    Some(Some(found))
}

impl Changes {
    pub fn write(&self, out: &mut Block) {
        let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        for places in [&self.shown, &self.lost] {
            out.list(places, |out, place| out.u64(count(*place)));
        }
        out.u64(count(self.blocking));
        out.u64(count(self.gone));
    }
}

#[cfg(test)]
#[path = "restored_rules_tests.rs"]
mod tests;
