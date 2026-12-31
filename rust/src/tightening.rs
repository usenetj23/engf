
use crate::json::Value;
use crate::saved::number::real;

type Members = Vec<(String, Value)>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Edit {
    Rule,
    RuleByProgram,
    NewRule,
    Group,
    Object,
    Profile,
}

impl Edit {
    pub fn numbered(number: u8) -> Option<Self> {
        [Self::Rule, Self::RuleByProgram, Self::NewRule, Self::Group, Self::Object, Self::Profile].get(usize::from(number)).copied()
    }
}

pub fn holds_more(edit: Edit, before: &[u8], after: &[u8]) -> bool {
    let Some(new) = Value::read_saved(after) else { return false };
    holds_more_than(edit, Value::read_saved(before).as_ref(), &new)
}

pub fn holds_more_than(edit: Edit, before: Option<&Value>, after: &Value) -> bool {
    let Some(new) = members(after) else { return false };
    if edit == Edit::NewRule {
        return only_blocks(&new);
    }
    let Some(old) = before.and_then(members) else { return false };
    match edit {
        Edit::Rule => rule(&old, &new),
        Edit::RuleByProgram => decisive(&old) == decisive(&new) || if is(&old, "isEnabled", true) { rule(&old, &new) } else { only_blocks(&new) },
        Edit::NewRule => false,
        Edit::Group => group(&old, &new),
        Edit::Object => undone(&old, &new, &["name"]) == sorted(old),
        Edit::Profile => profile(&old, &new),
    }
}

fn members(saved: &Value) -> Option<Members> {
    match saved {
        Value::Object(members) if !members.is_empty() => Some(members.clone()),
        _ => None,
    }
}

fn get<'a>(members: &'a Members, name: &str) -> Option<&'a Value> {
    members.iter().find(|(field, value)| field == name && *value != Value::Null).map(|(_, value)| value)
}

fn is(members: &Members, name: &str, wanted: bool) -> bool {
    matches!(get(members, name), Some(Value::Bool(value)) if *value == wanted)
}

fn text<'a>(members: &'a Members, name: &str) -> Option<&'a str> {
    get(members, name)?.text()
}

fn sorted(mut members: Members) -> Members {
    members.sort_by(|one, other| one.0.cmp(&other.0));
    members
}

fn undone(old: &Members, new: &Members, names: &[&str]) -> Members {
    let is_named = |field: &str| names.contains(&field);
    let kept = new.iter().filter(|(field, _)| !is_named(field)).chain(old.iter().filter(|(field, _)| is_named(field)));
    sorted(kept.cloned().collect())
}

const IDLE: &[&str] = &["name", "notes", "sortOrder", "isUnapproved", "modifiedAt", "lastMatchedAt", "matchCount"];

fn decisive(rule: &Members) -> Members {
    sorted(rule.iter().filter(|(field, _)| !IDLE.contains(&field.as_str())).cloned().collect())
}

fn strictness(action: Option<&str>) -> Option<u8> {
    match action {
        Some("allow") => Some(0),
        Some("ask") => Some(1),
        Some("deny") => Some(2),
        _ => None,
    }
}

fn lasts(new: &Members, old: &Members) -> bool {
    let of = |rule: &Members| -> Option<(String, Option<f64>)> {
        let Value::Object(lifetime) = get(rule, "lifetime")? else { return None };
        Some((text(lifetime, "kind")?.to_owned(), get(lifetime, "date").and_then(real)))
    };
    match (of(new), of(old)) {
        (Some((new, _)), Some(_)) if new == "forever" => true,
        (Some((new, Some(end))), Some((old, Some(before)))) if new == "until" && old == "until" => end >= before,
        _ => false,
    }
}

fn only_does(rule: &Members, action: &str) -> bool {
    get(rule, "scheduledAction").is_none_or(|scheduled| scheduled.text() == Some(action))
}

fn adds_nothing(extras: Option<&Value>) -> bool {
    extras.is_none_or(|extras| matches!(extras, Value::Object(extras) if extras.iter().all(|(extra, _)| ["capture", "alert", "sound"].contains(&extra.as_str()))))
}

fn is_about_any_program(rule: &Members) -> bool {
    let Some(Value::Object(condition)) = get(rule, "condition") else { return false };
    let is_any = matches!(get(condition, "app"), Some(Value::Object(app)) if text(app, "kind") == Some("any"));
    is_any && get(condition, "via").is_none() && get(condition, "script").is_none() && !is(rule, "coversHelpers", true)
}

fn demands_of_the_unverified(rule: &Members) -> bool {
    let is_set = |members: &Members, name: &str| !matches!(get(members, name), None | Some(Value::Null | Value::Bool(false)));
    let is_for_verified = !matches!(get(rule, "condition"), Some(Value::Object(condition)) if !is_set(condition, "verifiedOnly"));
    is_for_verified && (is_set(rule, "vpn") || is_set(rule, "exitCountry"))
}

fn rule(old: &Members, new: &Members) -> bool {
    let (action, wanted) = (text(old, "action"), text(new, "action"));
    let routes = ["routeVia", "routeIfUnavailable", "routeFallback", "serviceClass"].iter().any(|field| get(old, field).is_some());
    let mut safe = Vec::new();
    if is(old, "isEnabled", false) {
        safe.push("isEnabled");
    }
    if adds_nothing(get(old, "extras")) {
        let is_bound = action == Some("allow")
            && (routes || text(old, "vpn") == Some("exempt") || demands_of_the_unverified(old) || (wanted == Some("ask") && !is_about_any_program(old)));
        if matches!((strictness(wanted), strictness(action)), (Some(new), Some(old)) if new > old) && !is_bound {
            safe.push("action");
        }
        let (denies, allows) = (action == Some("deny") && only_does(old, "deny"), action == Some("allow") && only_does(old, "allow"));
        if denies && is(new, "isPriority", true) || allows && is(new, "isPriority", false) && !routes {
            safe.push("isPriority");
        }
        if denies && lasts(new, old) {
            safe.push("lifetime");
        }
    }
    decisive(&undone(old, new, &safe)) == decisive(old)
}

fn only_blocks(rule: &Members) -> bool {
    let denies = |value: &Value| value.text() == Some("deny");
    get(rule, "action").is_some_and(denies)
        && decisive(rule).iter().filter(|(_, value)| *value != Value::Null).all(|(field, value)| match field.as_str() {
            "id" | "action" | "condition" | "isEnabled" | "createdAt" | "lifetime" | "groupID" | "isPriority" | "scheduleID" | "sectionScheduleID" | "machineID"
            | "coversHelpers" | "isAutomaticBlock" => true,
            "scheduledAction" => denies(value),
            "extras" => adds_nothing(Some(value)),
            _ => false,
        })
}

fn group(old: &Members, new: &Members) -> bool {
    let mut safe = vec!["name", "color", "sortOrder"];
    if is(old, "isEnabled", false) {
        safe.push("isEnabled");
    }
    undone(old, new, &safe) == sorted(old.clone())
}

fn profile(old: &Members, new: &Members) -> bool {
    let mut safe = vec!["name", "symbolName"];
    for field in ["enabledGroupIDs", "enabledBlocklistIDs"] {
        if let (Some(Value::List(before)), Some(Value::List(after))) = (get(old, field), get(new, field)) {
            if before.iter().all(|id| after.contains(id)) {
                safe.push(field);
            }
        }
    }
    if let (Some(before), Some(after)) = (text(old, "mode").and_then(mode_named), text(new, "mode").and_then(mode_named)) {
        if is_stricter_mode(after, before) {
            safe.push("mode");
        }
    }
    if text(new, "incomingDefault") == Some("deny") {
        safe.push("incomingDefault");
    }
    if is(new, "trustsLocalNetwork", false) {
        safe.push("trustsLocalNetwork");
    }
    undone(old, new, &safe) == sorted(old.clone())
}

#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub enum Mode {
    SilentAllow,
    Alert,
    SilentDeny,
}

fn mode_named(name: &str) -> Option<Mode> {
    match name {
        "silentAllow" => Some(Mode::SilentAllow),
        "alert" => Some(Mode::Alert),
        "silentDeny" => Some(Mode::SilentDeny),
        _ => None,
    }
}

pub fn mode_numbered(number: u8) -> Option<Mode> {
    [Mode::Alert, Mode::SilentAllow, Mode::SilentDeny].get(usize::from(number)).copied()
}

pub fn is_stricter_mode(new: Mode, old: Mode) -> bool {
    new > old
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub priority: Option<u8>,
    pub block: u8,
    pub notify: bool,
    pub webhook: bool,
    pub capture: bool,
}

const INFO: u8 = 0;
const CRITICAL: u8 = 2;

impl Policy {
    pub fn is_known(&self) -> bool {
        self.priority.is_none_or(|priority| priority <= CRITICAL) && self.block <= 2
    }

    pub fn with(self, other: Policy) -> Policy {
        let priority = match (self.priority, other.priority) {
            (Some(one), Some(two)) => Some(one.max(two)),
            (_, Some(CRITICAL)) => Some(CRITICAL),
            (Some(INFO), None) => None,
            (priority, _) => priority,
        };
        Policy {
            priority,
            block: self.block.max(other.block),
            notify: self.notify || other.notify,
            webhook: self.webhook || other.webhook,
            capture: self.capture || other.capture,
        }
    }

    pub fn gives_up(self, new: Policy) -> bool {
        self != new && self.with(new) != new
    }
}

#[cfg(test)]
mod tests;
