
use super::number::exact;
use super::settings_values::is_same;
use super::weakened::{is_on, items, left_out};
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::pcap::block::Block;
use crate::tightening::{Mode, Policy};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq)]
pub enum Change<'a> {
    Mode(&'a str, &'a str),
    Incoming,
    LocalNetwork,
    Resolvers,
    FewerLists(usize),
    OtherGroups,
}

#[derive(Debug, PartialEq)]
pub enum Finding<'a> {
    SwitchesToLooser(&'a str),
    Looser(&'a str),
    Changed(&'a str, Vec<Change<'a>>),
    LooserSwitchesOn(&'a str),
    SwitchesTo(&'a str, Vec<Change<'a>>),
    StricterStaysOff(&'a str),
    DeniesLeftOut(usize),
    ByPrecedence,
    TopToBottom,
    SectionsOff(usize),
    GroupsOff(usize),
    FewerAlertRules(usize),
    WeakerAnswers,
    Hosts(Option<&'a str>),
}

struct Question<'a> {
    whole: &'a Value,
    mine: &'a Value,
    theirs: &'a Value,
}

pub(super) fn id(value: &Value) -> Option<&str> {
    value.text_at("id")
}

pub(super) fn with_id<'a>(list: &'a [Value], wanted: Option<&str>) -> Option<&'a Value> {
    list.iter().find(|item| id(item) == wanted)
}

pub(super) fn ids<'a>(value: &'a Value, name: &str) -> BTreeSet<&'a str> {
    items(value, name).iter().filter_map(Value::text).collect()
}

fn is_equal(one: Option<&Value>, other: Option<&Value>) -> bool {
    let present = |value: Option<&Value>| value.filter(|value| **value != Value::Null).map(Value::write);
    let (one, other) = (present(one), present(other));
    is_same(one.as_deref(), other.as_deref())
}

fn are_equal(one: &Value, other: &Value, names: &[&str]) -> bool {
    names.iter().all(|name| is_equal(one.get(name), other.get(name)))
}

fn texts(value: &Value, name: &str) -> BTreeSet<String> {
    items(value, name).iter().filter_map(Value::text).map(composed).collect()
}

fn sorted<'a>(profiles: impl IntoIterator<Item = &'a Value>) -> Vec<&'a Value> {
    let mut profiles: Vec<&Value> = profiles.into_iter().collect();
    profiles.sort_by_key(|profile| profile.get("sortOrder").and_then(exact));
    profiles
}

const KINDS: [&str; 3] = ["activatesOnHotspot", "activatesWithoutVPN", "activatesWithVPN"];
const CONDITIONS: [&str; 11] = [
    "id", "wifiNetworks", "activatesOnEthernet", "isFallback", "autoSwitch", "machineID", "activatesOnHotspot", "activatesWithoutVPN", "activatesWithVPN", "scheduleID", "activatesAtDailyBytes",
];

pub(super) fn has_same_conditions(one: &Value, other: &Value) -> bool {
    are_equal(one, other, &CONDITIONS) && are_equal(one, other, &["isSchedulePaused"])
}

fn has_daily_limit(profile: &Value) -> bool {
    profile.get("activatesAtDailyBytes").and_then(exact).is_some_and(|bytes| bytes > 0)
}

fn has_open_schedule(profile: &Value) -> bool {
    profile.text_at("scheduleID").is_some() && !is_on(profile, "isSchedulePaused")
}

fn mode(profile: &Value) -> Mode {
    match profile.text_at("mode") {
        Some("alert") => Mode::Alert,
        Some("silentDeny") => Mode::SilentDeny,
        _ => Mode::SilentAllow,
    }
}

pub(super) fn is_loose(profile: &Value) -> bool {
    mode(profile) == Mode::SilentAllow || is_on(profile, "trustsLocalNetwork") || !items(profile, "dnsDomainResolvers").is_empty()
}

pub(super) fn opened_by_itself<'a>(profile: &'a Value, current: &'a Value) -> Vec<Change<'a>> {
    let mut found = Vec::new();
    if mode(profile) < mode(current) {
        found.push(Change::Mode(profile.text_at("mode").unwrap_or_default(), current.text_at("mode").unwrap_or_default()));
    }
    if profile.text_at("incomingDefault") == Some("allow") && current.text_at("incomingDefault") == Some("deny") {
        found.push(Change::Incoming);
    }
    let trust = |profile: &Value| match profile.get("trustsLocalNetwork") {
        Some(Value::Bool(false)) => 0,
        Some(Value::Bool(true)) => 2,
        _ => 1,
    };
    if trust(profile) > trust(current) {
        found.push(Change::LocalNetwork);
    }
    if !texts(profile, "dnsDomainResolvers").is_subset(&texts(current, "dnsDomainResolvers")) {
        found.push(Change::Resolvers);
    }
    found
}

fn schedule(value: &Value) -> String {
    let days: BTreeSet<Option<i128>> = items(value, "weekdays").iter().map(exact).collect();
    let rest: Vec<String> = ["id", "name", "windows"].iter().map(|name| value.get(name).map(Value::write).unwrap_or_default()).collect();
    composed(&format!("{days:?} {rest:?}"))
}

struct Active<'a> {
    list: &'a Value,
    is_scheduled: bool,
}

impl Active<'_> {
    fn covers(&self, mine: &Active) -> bool {
        let is_built_in = |list: &Value| list.get("source").is_some_and(|source| source.get("builtIn").is_some());
        let has_same_source = (is_built_in(self.list) && is_built_in(mine.list)) || is_equal(self.list.get("source"), mine.list.get("source"));
        let is_same_list = id(self.list) == id(mine.list) || (is_same(self.list.text_at("name"), mine.list.text_at("name")) && has_same_source);
        let is_as_wide = self.list.text_at("scope") == Some("allApps") || self.list.text_at("scope") == mine.list.text_at("scope");
        is_same_list && is_as_wide && (!self.is_scheduled || mine.is_scheduled)
    }
}

impl<'a> Question<'a> {
    fn is_here(&self, item: &Value) -> bool {
        item.text_at("machineID").is_none_or(|machine| is_same(Some(machine), self.whole.text_at("here")))
    }

    fn applies_here(&self, profile: &Value) -> bool {
        is_on(profile, "isFallback") || self.is_here(profile)
    }

    fn switches_on(&self, profile: &Value) -> bool {
        let is_bound = ids(self.whole, "bound").contains(id(profile).unwrap_or_default());
        let has_network = is_bound || !items(profile, "wifiNetworks").is_empty() || is_on(profile, "activatesOnEthernet") || KINDS.iter().any(|kind| is_on(profile, kind));
        is_on(profile, "isFallback") || (is_on(profile, "autoSwitch") && has_network) || has_daily_limit(profile) || has_open_schedule(profile)
    }

    fn active_lists(&self, profile: &Value, setup: &'a Value) -> Vec<Active<'a>> {
        let used = ids(profile, "enabledBlocklistIDs");
        items(setup, "lists").iter().filter(|list| self.is_here(list) && is_on(list, "isEnabled") && id(list).is_some_and(|id| used.contains(id))).filter_map(|list| {
            let section = items(setup, "sections").iter().find(|section| id(list).is_some_and(|id| ids(section, "members").contains(id)));
            let is_off = section.is_some_and(|section| is_on(section, "isOff"));
            (!is_off).then(|| Active { list, is_scheduled: section.is_some_and(|section| section.text_at("scheduleID").is_some()) })
        }).collect()
    }

    fn opened(&self, profile: &'a Value, current: &'a Value) -> Vec<Change<'a>> {
        let mut found = opened_by_itself(profile, current);
        let kept = self.active_lists(profile, self.theirs);
        let lost = self.active_lists(current, self.mine).iter().filter(|list| !kept.iter().any(|kept| kept.covers(list))).count();
        if lost > 0 {
            found.push(Change::FewerLists(lost));
        }
        if self.has_other_groups(profile, current) {
            found.push(Change::OtherGroups);
        }
        found
    }

    fn has_other_groups(&self, profile: &Value, current: &Value) -> bool {
        let known = |setup, id| with_id(items(setup, "groups"), Some(id)).is_some();
        let (theirs, mine) = (ids(profile, "enabledGroupIDs"), ids(current, "enabledGroupIDs"));
        items(self.theirs, "rules").iter().any(|rule| {
            let group = rule.text_at("groupID").unwrap_or_default();
            let is_opened = if rule.text_at("action") == Some("allow") { theirs.contains(group) && !mine.contains(group) } else { mine.contains(group) && !theirs.contains(group) };
            is_on(rule, "isEnabled") && is_opened && known(self.mine, group) && known(self.theirs, group)
        })
    }

    fn profiles(&self, found: &mut Vec<Finding<'a>>) {
        let (mine, theirs) = (items(self.mine, "profiles"), sorted(items(self.theirs, "profiles")));
        let (next, active) = (self.theirs.text_at("active"), self.mine.text_at("active"));
        let switching = is_on(self.whole, "switching");
        let switched = is_on(self.whole, "switched");
        let here_now = sorted(mine.iter().filter(|profile| self.applies_here(profile)));
        let here_then: Vec<&Value> = theirs.iter().copied().filter(|profile| self.applies_here(profile)).collect();
        let schedules = |setup| items(setup, "schedules").iter().map(schedule).collect::<BTreeSet<_>>();
        let has_same_order = here_then.len() == here_now.len()
            && here_then.iter().zip(&here_now).all(|(one, other)| has_same_conditions(one, other) && are_equal(one, other, &["sortOrder"]));
        let switches_otherwise = switching && (!switched || next != active || schedules(self.theirs) != schedules(self.mine) || !has_same_order);
        let used = with_id(mine, active);
        let mut told = BTreeSet::new();
        for &profile in theirs.iter().filter(|profile| id(profile) == next || self.applies_here(profile)) {
            let name = profile.text_at("name").unwrap_or_default();
            let own = with_id(mine, id(profile));
            let is_next = id(profile) == next && next != active;
            let switches_on = switches_otherwise && self.switches_on(profile);
            let changes = own.map(|own| self.opened(profile, own)).unwrap_or_default();
            let instead = used.filter(|_| is_next || switches_on).map(|used| self.opened(profile, used)).unwrap_or_default();
            let finding = if is_loose(profile) && is_next {
                Finding::SwitchesToLooser(name)
            } else if is_loose(profile) && !own.is_some_and(is_loose) {
                Finding::Looser(name)
            } else if !changes.is_empty() {
                Finding::Changed(name, changes)
            } else if is_loose(profile) && switches_on {
                Finding::LooserSwitchesOn(name)
            } else if !instead.is_empty() {
                Finding::SwitchesTo(name, instead)
            } else {
                continue;
            };
            told.extend(id(profile));
            found.push(finding);
        }
        let Some(fallback) = theirs.iter().copied().find(|profile| is_on(profile, "isFallback")).filter(|_| switched) else { return };
        let is_told = id(fallback).is_some_and(|id| told.contains(id));
        for profile in mine.iter().filter(|profile| self.applies_here(profile) && !(is_told && is_on(profile, "isFallback")) && self.switches_on(profile)) {
            let chosen = profile.text_at("scheduleID");
            let on_schedule = |setup| with_id(items(setup, "schedules"), chosen).map(schedule);
            let is_moved = !with_id(items(self.theirs, "profiles"), id(profile)).is_some_and(|theirs| has_same_conditions(theirs, profile))
                || (chosen.is_some() && on_schedule(self.theirs) != on_schedule(self.mine));
            let before: BTreeSet<Option<&str>> = rivals(profile, &here_now).map(id).collect();
            let is_overtaken = switching && rivals(profile, &here_then).any(|rival| !before.contains(&id(rival)) && !self.opened(rival, profile).is_empty());
            if is_overtaken || ((!switching || is_moved) && !self.opened(fallback, profile).is_empty()) {
                found.push(Finding::StricterStaysOff(profile.text_at("name").unwrap_or_default()));
            }
        }
    }

    fn rules(&self, found: &mut Vec<Finding<'a>>) {
        match (is_on(self.mine, "hasOrder"), is_on(self.theirs, "hasOrder")) {
            (true, false) => found.push(Finding::ByPrecedence),
            (false, true) => found.push(Finding::TopToBottom),
            _ => {}
        }
        let mut held = ids(self.mine, "ruleIDs");
        held.extend(items(self.mine, "lists").iter().chain(items(self.mine, "groups")).filter_map(id));
        let sections = items(self.theirs, "sections").iter().filter(|section| {
            let was_on = with_id(items(self.mine, "sections"), id(section)).map(|mine| !is_on(mine, "isOff"));
            let holds = || ["members", "groups"].iter().any(|name| !ids(section, name).is_disjoint(&held));
            is_on(section, "isOff") && was_on.unwrap_or_else(holds)
        }).count();
        let is_used = |group: &Value| is_on(group, "isEnabled") && self.is_here(group);
        let groups = items(self.theirs, "groups").iter()
            .filter(|group| !is_used(group) && items(self.mine, "groups").iter().any(|mine| id(mine) == id(group) && is_used(mine))).count();
        let severity = |rule: &Value| ["info", "warning", "critical"].iter().position(|severity| rule.text_at("severity") == Some(severity));
        let alerts = items(self.mine, "alertRules").iter().filter(|mine| {
            let is_kept = |theirs: &Value| is_on(theirs, "isEnabled") && severity(theirs) >= severity(mine) && are_equal(theirs, mine, &["id", "matchMode", "clauses"]);
            is_on(mine, "isEnabled") && !items(self.theirs, "alertRules").iter().any(is_kept)
        }).count();
        for (count, finding) in [(sections, Finding::SectionsOff(sections)), (groups, Finding::GroupsOff(groups)), (alerts, Finding::FewerAlertRules(alerts))] {
            if count > 0 {
                found.push(finding);
            }
        }
    }

    fn answers_and_hosts(&self, found: &mut Vec<Finding<'a>>) {
        if !keeps_answers(self.theirs.get("answers"), self.mine.get("answers")) {
            found.push(Finding::WeakerAnswers);
        }
        let hosts = |setup: &'a Value| items(setup, "hosts").iter().find(|profile| is_on(profile, "isEnabled"));
        let (mine, theirs) = (hosts(self.mine), hosts(self.theirs));
        if !is_equal(mine.and_then(|hosts| hosts.get("content")), theirs.and_then(|hosts| hosts.get("content"))) {
            found.push(Finding::Hosts(theirs.and_then(|hosts| hosts.text_at("name"))));
        }
    }
}

fn rivals<'a, 'b>(profile: &'b Value, list: &'b [&'a Value]) -> impl Iterator<Item = &'a Value> + 'b {
    let is_other = move |other: &Value| id(other) != id(profile);
    let anywhere = list.iter().copied().filter(move |other| {
        is_other(other) && (has_open_schedule(other) || has_daily_limit(other) || (is_on(other, "autoSwitch") && is_on(other, "activatesWithoutVPN")))
    });
    let before = list.iter().copied().take_while(move |other| is_other(other)).filter(move |other| {
        let shares_kind = ["activatesOnEthernet"].iter().chain(&KINDS).any(|kind| is_on(other, kind) && is_on(profile, kind));
        is_on(other, "autoSwitch") && !is_on(other, "isFallback") && (shares_kind || !texts(other, "wifiNetworks").is_disjoint(&texts(profile, "wifiNetworks")))
    });
    anywhere.chain(before)
}

fn answer(policy: &Value) -> Policy {
    let place = |name, words: &[&str]| words.iter().position(|word| policy.text_at(name) == Some(word)).and_then(|place| u8::try_from(place).ok());
    Policy {
        priority: place("priority", &["info", "warning", "critical"]),
        block: place("block", &["none", "day", "forever"]).unwrap_or(0),
        notify: is_on(policy, "notify"),
        webhook: is_on(policy, "webhook"),
        capture: is_on(policy, "capture"),
    }
}

fn keeps_answers(theirs: Option<&Value>, mine: Option<&Value>) -> bool {
    let kinds = |policies: Option<&Value>| policies.and_then(Value::members).unwrap_or_default().iter().map(|(kind, _)| kind.clone()).collect::<BTreeSet<_>>();
    let of = |policies: Option<&Value>, kind: &str| answer(policies.and_then(|policies| policies.get(kind)).unwrap_or(&Value::Null));
    kinds(theirs).union(&kinds(mine)).all(|kind| !of(mine, kind).gives_up(of(theirs, kind)))
}

pub fn review(question: &Value) -> Option<Vec<Finding<'_>>> {
    let question = Question { whole: question, mine: question.get("mine")?, theirs: question.get("theirs")? };
    let mut found = Vec::new();
    question.profiles(&mut found);
    let denies = left_out(question.whole.get("file")?, question.whole.get("taken")?);
    if denies > 0 {
        found.push(Finding::DeniesLeftOut(denies));
    }
    question.rules(&mut found);
    if is_on(question.whole, "takesEverything") {
        question.answers_and_hosts(&mut found);
    }
    Some(found)
}

impl Change<'_> {
    fn write(&self, out: &mut Block) {
        let (number, count, texts) = match self {
            Change::Mode(theirs, mine) => (0, 0, [*theirs, *mine]),
            Change::Incoming => (1, 0, [""; 2]),
            Change::LocalNetwork => (2, 0, [""; 2]),
            Change::Resolvers => (3, 0, [""; 2]),
            Change::FewerLists(count) => (4, *count, [""; 2]),
            Change::OtherGroups => (5, 0, [""; 2]),
        };
        out.u8(number);
        out.u64(count.try_into().unwrap_or(u64::MAX));
        texts.iter().for_each(|text| out.text(text));
    }
}

impl Finding<'_> {
    pub fn write(&self, out: &mut Block) {
        let (number, count, name, changes): (u8, usize, Option<&str>, &[Change]) = match self {
            Finding::SwitchesToLooser(name) => (0, 0, Some(name), &[]),
            Finding::Looser(name) => (1, 0, Some(name), &[]),
            Finding::Changed(name, changes) => (2, 0, Some(name), changes),
            Finding::LooserSwitchesOn(name) => (3, 0, Some(name), &[]),
            Finding::SwitchesTo(name, changes) => (4, 0, Some(name), changes),
            Finding::StricterStaysOff(name) => (5, 0, Some(name), &[]),
            Finding::DeniesLeftOut(count) => (6, *count, None, &[]),
            Finding::ByPrecedence => (7, 0, None, &[]),
            Finding::TopToBottom => (8, 0, None, &[]),
            Finding::SectionsOff(count) => (9, *count, None, &[]),
            Finding::GroupsOff(count) => (10, *count, None, &[]),
            Finding::FewerAlertRules(count) => (11, *count, None, &[]),
            Finding::WeakerAnswers => (12, 0, None, &[]),
            Finding::Hosts(name) => (13, 0, *name, &[]),
        };
        out.u8(number);
        out.u64(count.try_into().unwrap_or(u64::MAX));
        out.optional(name, Block::text);
        out.list(changes, |out, change| change.write(out));
    }
}

#[cfg(test)]
#[path = "review_tests.rs"]
mod tests;
