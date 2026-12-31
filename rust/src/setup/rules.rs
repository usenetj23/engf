
use super::{ids, with, without, Draft, Item, Kind, List, Refusal, Why};
use crate::archives::check::rule_faults;
use crate::filter::contents::uuid;
use crate::json::Value;
use crate::saved::number::{real, written};
use crate::saved::text::id;
use crate::saved::{read, Form, Model};
use crate::tightening::{holds_more_than, Edit};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const MOST_RULES: usize = 100_000;
pub(super) const SCANNERS: &str = "00000000-0000-0000-0000-5CA77E250001";
const OWN_FIELDS: [&str; 9] = ["isEnabled", "name", "notes", "createdAt", "modifiedAt", "lastMatchedAt", "matchCount", "sortOrder", "isUnapproved"];

#[derive(Clone, Copy)]
enum Left {
    BuiltIn,
    Invalid,
    Present,
}

pub(super) fn is_on(rule: &Value, name: &str) -> bool {
    rule.get(name) == Some(&Value::Bool(true))
}

pub(super) fn goes_first(rule: &Value) -> bool {
    is_on(rule, "isAutomaticBlock") && rule.text_at("action") == Some("deny")
}

fn is_scanner_off(rule: &Value) -> bool {
    rule.text_at("groupID") == Some(SCANNERS) && !is_on(rule, "isEnabled")
}

pub(super) fn is_only_listed(rule: &Value) -> bool {
    is_scanner_off(rule) && rule.get("modifiedAt").is_none()
}

pub(super) fn set(rule: Value, name: &str, value: Option<Value>) -> Value {
    match (value, rule.get(name).is_some()) {
        (None, _) => without(rule, name),
        (Some(value), true) => with(rule, name, |_| value.clone()),
        (Some(value), false) => {
            let Value::Object(mut members) = rule else { return rule };
            members.push((name.to_owned(), value));
            Value::Object(members)
        }
    }
}

fn lasting(rule: Value) -> Value {
    if is_scanner_off(&rule) { set(rule, "lifetime", Some(Value::object([("kind", "forever".into())]))) } else { rule }
}

pub(super) fn chosen(rule: Value) -> Value {
    let rule = lasting(rule);
    let created = rule.get("createdAt").cloned();
    if is_only_listed(&rule) { set(rule, "modifiedAt", created) } else { rule }
}

fn same_behaviour(one: &Value, other: &Value) -> bool {
    let kept = |rule: &Value| OWN_FIELDS.iter().fold(rule.clone(), |rule, name| without(rule, name));
    kept(one) == kept(other)
}

pub enum End<'a> {
    Time,
    Launch { is_restarted: bool, is_logged_out: bool },
    Logout,
    Quit { app: &'a str, pattern: Option<&'a str> },
}

impl<'a> End<'a> {
    fn read(block: &'a Value) -> Option<End<'a>> {
        match block.text_at("when")? {
            "time" => Some(End::Time),
            "launch" => Some(End::Launch { is_restarted: is_on(block, "isRestarted"), is_logged_out: is_on(block, "isLoggedOut") }),
            "logout" => Some(End::Logout),
            "quit" => Some(End::Quit { app: block.text_at("app")?, pattern: block.text_at("pattern") }),
            _ => None,
        }
    }

    fn ends(&self, rule: &Value, now: f64) -> bool {
        let Some(lifetime) = rule.get("lifetime") else { return false };
        let is_over = || lifetime.get("date").and_then(real).is_some_and(|end| end <= now);
        match (self, lifetime.text_at("kind")) {
            (End::Time | End::Launch { .. }, Some("until")) => is_over(),
            (End::Launch { .. }, Some("untilQuit")) | (End::Logout, Some("untilLogout")) => true,
            (End::Launch { is_restarted, .. }, Some("untilRestart")) => *is_restarted,
            (End::Launch { is_logged_out, .. }, Some("untilLogout")) => *is_logged_out,
            (End::Quit { app, pattern }, Some("untilQuit")) => names(rule, app, *pattern),
            _ => false,
        }
    }
}

fn names(rule: &Value, app: &str, pattern: Option<&str>) -> bool {
    let Some(subject) = rule.get("condition").and_then(|condition| condition.get("app")).filter(|subject| subject.text_at("kind") == Some("app")) else { return false };
    let Some(reference) = subject.get("app") else { return false };
    reference.text_at("bundleID") == Some(app) || reference.text_at("path").is_some_and(|path| path == app || Some(path) == pattern)
}

pub(super) fn ended(list: &List, block: &Value) -> Option<Value> {
    let (end, now) = (End::read(block)?, block.get("now").and_then(real)?);
    Some(Value::texts(list.shown().filter(|(_, rule)| end.ends(rule, now)).map(|(own_id, _)| own_id)))
}

pub(super) fn count_matches(list: &mut List, matches: &HashMap<String, (i64, f64)>) {
    for item in &mut list.items {
        let Some((shown, (count, at))) = item.shown.as_ref().zip(matches.get(&item.id)) else { continue };
        let total = shown.get("matchCount").and_then(Value::whole).unwrap_or(0).saturating_add(*count);
        let last = shown.get("lastMatchedAt").and_then(real).map_or(*at, |last| last.max(*at));
        recount(item, total, Some(written(last)));
    }
}

pub(super) fn forget_matches(list: &mut List) {
    for item in &mut list.items {
        recount(item, 0, None);
    }
}

fn recount(item: &mut Item, total: i64, last: Option<Value>) {
    let put = |rule: &Value| set(set(rule.clone(), "matchCount", Some(Value::Whole(total))), "lastMatchedAt", last.clone());
    let Some(shown) = &item.shown else { return };
    let Some(counted) = read(Model::Rule, &put(shown), Form { since_1970: false, now: 0.0 }) else { return };
    let saved = if Arc::ptr_eq(shown, &item.saved) { counted.clone() } else { put(&item.saved) };
    *item = Item::new(std::mem::take(&mut item.id), counted, saved);
}

impl Draft {
    pub(super) fn run_on_rules(&mut self, command: &Value) -> Result<bool, Refusal> {
        let whole = |why| (why, None);
        match command.text_at("do") {
            Some("add") => self.add_rule(command).map_err(whole),
            Some("bring") => self.bring_rules(command).map_err(whole),
            Some("change") => self.change_rules(command),
            Some("switch") => self.switch_rules(command).map_err(whole),
            Some("approve") => self.approve_rules(command).map_err(whole),
            Some("takeBack") => self.take_back(command).map_err(whole),
            Some("delete") => self.delete_rules(command).map_err(whole),
            Some("copy") => self.copy_rule(command).map_err(whole),
            Some("put") => self.put(Kind::Rules, command).map(|()| false),
            _ => Err((Why::Unreadable, None)),
        }
    }

    fn leave(&mut self, own_id: &str, why: Left) {
        let why = match why {
            Left::BuiltIn => "builtIn",
            Left::Invalid => "invalid",
            Left::Present => "present",
        };
        self.left.push(Value::object([("id", own_id.into()), ("why", why.into())]));
    }

    fn is_invalid(rule: &Value) -> bool {
        !rule_faults(rule, |_| true).is_empty()
    }

    fn end_of_group(&self, group: Option<&str>) -> i64 {
        let places = self.lists.rules.shown().filter(|(_, rule)| rule.text_at("groupID") == group);
        places.filter_map(|(_, rule)| rule.get("sortOrder").and_then(Value::whole)).max().map_or(0, |last| last.saturating_add(1))
    }

    fn add_rule(&mut self, command: &Value) -> Result<bool, Why> {
        let (own_id, rule) = self.read(Kind::Rules, command.get("item").ok_or(Why::Unreadable)?)?;
        if Self::is_invalid(&rule) {
            return Err(Why::Invalid);
        }
        self.append(&own_id, if is_on(command, "isListed") { rule } else { chosen(rule) })?;
        Ok(false)
    }

    fn append(&mut self, own_id: &str, rule: Value) -> Result<(), Why> {
        if self.lists.rules.holds(own_id) {
            return Err(Why::Present);
        }
        if self.lists.rules.items.len() >= MOST_RULES {
            return Err(Why::TooMany);
        }
        let place = Value::Whole(self.end_of_group(rule.text_at("groupID")));
        let item = self.item(Kind::Rules, None, &set(rule, "sortOrder", Some(place)))?;
        self.lists.rules.items.push(item);
        Ok(())
    }

    fn bring_rules(&mut self, command: &Value) -> Result<bool, Why> {
        let Some(Value::List(given)) = command.get("items") else { return Err(Why::Unreadable) };
        let gone: HashSet<String> = ids(command, "gone")?.into_iter().collect();
        let before = self.lists.rules.items.len();
        self.lists.rules.items.retain(|item| item.shown.is_none() || !gone.contains(&item.id));
        let is_any_gone = self.lists.rules.items.len() < before;
        if self.lists.rules.items.len().saturating_add(given.len()) > MOST_RULES.max(before) {
            return Err(Why::TooMany);
        }
        let mut taken: HashSet<String> = self.lists.rules.items.iter().map(|item| item.id.clone()).collect();
        let mut ends: HashMap<Option<String>, i64> = HashMap::new();
        for given in given {
            let (own_id, rule) = self.read(Kind::Rules, given)?;
            if !taken.insert(own_id.clone()) {
                self.leave(&own_id, Left::Present);
                continue;
            }
            let group = rule.text_at("groupID").map(str::to_owned);
            let end = ends.get(&group).copied().unwrap_or_else(|| self.end_of_group(group.as_deref()));
            ends.insert(group, end.saturating_add(1));
            let item = self.item(Kind::Rules, None, &set(chosen(rule), "sortOrder", Some(Value::Whole(end))))?;
            self.lists.rules.items.push(item);
        }
        Ok(is_any_gone)
    }

    fn shown_rule(&self, place: usize) -> Option<Arc<Value>> {
        self.lists.rules.items.get(place)?.shown.clone()
    }

    fn put_at(&mut self, place: usize, rule: &Value) -> Result<(), Why> {
        let item = self.item(Kind::Rules, self.lists.rules.items.get(place), rule)?;
        if let Some(former) = self.lists.rules.items.get_mut(place) {
            *former = item;
        }
        Ok(())
    }

    fn change_rules(&mut self, command: &Value) -> Result<bool, Refusal> {
        let Some(Value::List(given)) = command.get("items") else { return Err((Why::Unreadable, None)) };
        let unusable: HashSet<String> = command.get("unusable").map(Value::list).unwrap_or_default().iter().filter_map(|own_id| own_id.text().and_then(id)).collect();
        let places = self.places(Kind::Rules);
        let mut loosens = false;
        for (at, given) in given.iter().enumerate() {
            let refused = |why| (why, Some(at));
            let (own_id, edited) = self.read(Kind::Rules, given).map_err(refused)?;
            let Some((place, current)) = places.get(&own_id).and_then(|place| Some((*place, self.shown_rule(*place)?))) else { continue };
            loosens |= !holds_more_than(Edit::Rule, Some(&current), &edited) || is_only_listed(&current) && !is_on(&edited, "isEnabled");
            if self.built_in.contains(&own_id) && !same_behaviour(&edited, &current) {
                self.leave(&own_id, Left::BuiltIn);
                continue;
            }
            if unusable.contains(&own_id) || Self::is_invalid(&edited) {
                self.leave(&own_id, Left::Invalid);
                continue;
            }
            let counted = ["matchCount", "lastMatchedAt"].into_iter().fold(lasting(given.clone()), |rule, name| set(rule, name, current.get(name).cloned()));
            self.put_at(place, &set(counted, "modifiedAt", Some(written(self.form.now)))).map_err(refused)?;
        }
        Ok(loosens)
    }

    fn switch_rules(&mut self, command: &Value) -> Result<bool, Why> {
        let (Some(Value::Bool(is_wanted)), is_own) = (command.get("isOn"), is_on(command, "isOwn")) else { return Err(Why::Unreadable) };
        let places = self.places(Kind::Rules);
        let mut is_any = false;
        for own_id in ids(command, "ids")? {
            let Some((place, rule)) = places.get(&own_id).and_then(|place| Some((*place, self.shown_rule(*place)?))) else { continue };
            let is_running = is_on(&rule, "isEnabled");
            if if *is_wanted { is_running } else { !is_running && (is_own || !is_only_listed(&rule)) } {
                continue;
            }
            let switched = lasting(set((*rule).clone(), "isEnabled", Some(Value::Bool(*is_wanted))));
            self.put_at(place, &set(switched, "modifiedAt", Some(written(self.form.now))))?;
            is_any = true;
        }
        Ok(is_any && !is_wanted)
    }

    fn take_back(&mut self, command: &Value) -> Result<bool, Why> {
        let Some(Value::List(earlier)) = command.get("items") else { return Err(Why::Unreadable) };
        let places = self.places(Kind::Rules);
        let now = Some(written(self.form.now));
        for earlier in earlier {
            let (own_id, _) = self.read(Kind::Rules, earlier)?;
            let Some((place, current)) = places.get(&own_id).and_then(|place| Some((*place, self.shown_rule(*place)?))) else { continue };
            let counted = ["matchCount", "lastMatchedAt"].into_iter().fold(earlier.clone(), |rule, name| set(rule, name, current.get(name).cloned()));
            self.put_at(place, &set(counted, "modifiedAt", now.clone()))?;
        }
        for own_id in ids(command, "ids")? {
            let Some((place, rule)) = places.get(&own_id).and_then(|place| Some((*place, self.shown_rule(*place)?))) else { continue };
            if is_on(&rule, "isEnabled") {
                let off = lasting(set((*rule).clone(), "isEnabled", Some(Value::Bool(false))));
                self.put_at(place, &set(off, "modifiedAt", now.clone()))?;
            }
        }
        Ok(true)
    }

    fn approve_rules(&mut self, command: &Value) -> Result<bool, Why> {
        let places = self.places(Kind::Rules);
        for own_id in ids(command, "ids")? {
            let Some((place, rule)) = places.get(&own_id).and_then(|place| Some((*place, self.shown_rule(*place)?))) else { continue };
            if is_on(&rule, "isUnapproved") {
                self.put_at(place, &set((*rule).clone(), "isUnapproved", Some(Value::Bool(false))))?;
            }
        }
        Ok(is_on(command, "moves"))
    }

    fn delete_rules(&mut self, command: &Value) -> Result<bool, Why> {
        let mut doomed = HashSet::new();
        for own_id in ids(command, "ids")? {
            if self.built_in.contains(&own_id) {
                self.leave(&own_id, Left::BuiltIn);
            } else {
                doomed.insert(own_id);
            }
        }
        let before = self.lists.rules.items.len();
        self.lists.rules.items.retain(|item| item.shown.is_none() || !doomed.contains(&item.id));
        Ok(self.lists.rules.items.len() < before)
    }

    fn copy_rule(&mut self, command: &Value) -> Result<bool, Why> {
        let named = |name| command.text_at(name).and_then(id).ok_or(Why::Unreadable);
        let (own_id, new_id) = (named("id")?, named("as")?);
        let rule = self.lists.rules.find(&own_id).map(|(item, _)| (*item.saved).clone()).ok_or(Why::Missing)?;
        let name = rule.text_at("name").filter(|name| !name.is_empty()).map_or(String::new(), |name| format!("{name} copy"));
        let fresh = [
            ("id", Some(new_id.as_str().into())),
            ("name", Some(name.as_str().into())),
            ("createdAt", Some(written(self.form.now))),
            ("modifiedAt", None),
            ("matchCount", Some(Value::Whole(0))),
            ("lastMatchedAt", None),
        ];
        let copy = fresh.into_iter().fold(rule, |rule, (name, value)| set(rule, name, value));
        let server = copy.get("condition").and_then(|condition| condition.get("server"));
        let is_own_list = server.is_some_and(|server| server.text_at("kind") == Some("group") && server.text_at("value").and_then(id).as_ref() == Some(&own_id));
        let copy = match self.lists.host_groups.find(&own_id).map(|(item, _)| (*item.saved).clone()).filter(|_| is_own_list) {
            Some(list) => {
                let given = Value::object([("item", set(list, "id", Some(new_id.as_str().into()))), ("rules", Value::Whole(0))]);
                self.add(Kind::HostGroups, &given, true)?;
                let named = |server| set(server, "value", Some(new_id.as_str().into()));
                with(copy, "condition", |condition| with(condition, "server", named))
            }
            None => copy,
        };
        if Self::is_invalid(&copy) {
            return Err(Why::Invalid);
        }
        self.append(&new_id, chosen(copy))?;
        Ok(false)
    }
}

pub fn matches(ids: &[u8], counts: &[i64], at: &[f64]) -> HashMap<String, (i64, f64)> {
    let (ids, _) = ids.as_chunks::<16>();
    let numbers = counts.iter().copied().zip(at.iter().copied());
    ids.iter().zip(numbers).filter(|(_, (count, at))| *count >= 0 && at.is_finite()).map(|(own_id, numbers)| (uuid(own_id), numbers)).collect()
}
