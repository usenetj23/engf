
use super::settings::{Class, Strict, SETTINGS};
use super::settings_values::{is_same, numbers};
use super::{read, sorted, Form, Members, Model};
use crate::json::Value;
use std::collections::BTreeSet;

const MOST_RULES: usize = 500;
const MOST_BYTES: usize = 900_000;

const ACCESS_RULES: [&str; 5] = ["captureAccessRules", "secretAccessRules", "encryptionRules", "envFileRules", "launchRules"];

const STRICT_IN_SYNC: [&str; 3] = ["newAppsHeld", "keepsEvidence", "reviewBlocklistUpdates"];

pub fn restored(file: &Value, local: &Value) -> Value {
    let mut result: Members = Vec::with_capacity(SETTINGS.len());
    let mut access = access_rules(file, local);
    for setting in &SETTINGS {
        let name = setting.field.name;
        let (theirs, mine) = (file.get(name), local.get(name));
        let value = match setting.class {
            Class::Travels if name == "appLimits" => Some(limits(theirs, mine)),
            Class::Travels => theirs.cloned(),
            Class::Stays | Class::OnlyHere | Class::Key => mine.cloned(),
            Class::Protects(Strict::On) => Some(Value::Bool([theirs, mine].contains(&Some(&Value::Bool(true))))),
            Class::Protects(Strict::Off) => Some(Value::Bool(![theirs, mine].contains(&Some(&Value::Bool(false))))),
            Class::Protects(Strict::Union) => {
                let all: BTreeSet<i128> = numbers(theirs).chain(numbers(mine)).collect();
                Some(Value::List(all.into_iter().map(super::number::whole).collect()))
            }
            Class::Protects(Strict::Joined) => Some(joined(theirs, mine)),
            Class::Protects(Strict::Rates) => rates(theirs, mine),
            Class::Protects(Strict::Denied) => access.iter_mut().find(|(rules, _)| *rules == name).map(|(_, rules)| Value::List(std::mem::take(rules))),
        };
        result.extend(value.map(|value| (name.to_owned(), value)));
    }
    Value::Object(sorted(result))
}

pub fn synced(file: &Value, local: &Value) -> Value {
    let Value::Object(mut result) = restored(file, local) else { return local.clone() };
    for (_, value) in result.iter_mut().filter(|(name, _)| STRICT_IN_SYNC.contains(&name.as_str()) && local.get(name) == Some(&Value::Bool(true))) {
        *value = Value::Bool(true);
    }
    Value::Object(result)
}

pub fn shared(settings: &Value, form: Form) -> Option<Value> {
    let Value::Object(mut result) = restored(settings, &read(Model::Settings, &Value::Object(Vec::new()), form)?) else { return None };
    for setting in &SETTINGS {
        let Class::Protects(strict) = setting.class else { continue };
        let Some(own) = settings.get(setting.field.name) else { continue };
        let own = match strict {
            Strict::Denied => Value::List(own.items().unwrap_or_default().iter().filter(|rule| denies(rule)).cloned().collect()),
            _ => own.clone(),
        };
        if let Some((_, value)) = result.iter_mut().find(|(name, _)| name == setting.field.name) {
            *value = own;
        }
    }
    Some(Value::Object(result))
}

pub fn everything(file: &Value, local: &Value) -> Value {
    let taken = SETTINGS.iter().filter_map(|setting| {
        let name = setting.field.name;
        let value = match setting.class {
            Class::OnlyHere => local.get(name).cloned(),
            _ if name == "appLimits" => Some(limits(file.get(name), local.get(name))),
            _ => file.get(name).cloned(),
        };
        value.map(|value| (name.to_owned(), value))
    });
    Value::Object(sorted(taken.collect()))
}

fn limits(file: Option<&Value>, local: Option<&Value>) -> Value {
    let local = local.and_then(Value::items).unwrap_or_default();
    let limits = file.and_then(Value::items).unwrap_or_default().iter().map(|limit| {
        let mine = local.iter().find(|mine| is_same(mine.text_at("appID"), limit.text_at("appID"))).and_then(|mine| mine.get("liftedDay"));
        let mut members: Members = limit.members().unwrap_or_default().iter().filter(|(name, _)| name != "liftedDay").cloned().collect();
        members.extend(mine.map(|day| ("liftedDay".to_owned(), day.clone())));
        Value::Object(sorted(members))
    });
    Value::List(limits.collect())
}

fn joined(file: Option<&Value>, local: Option<&Value>) -> Value {
    let (local, file) = (local.and_then(Value::items).unwrap_or_default(), file.and_then(Value::items).unwrap_or_default());
    let mut known: BTreeSet<String> = local.iter().map(Value::write).collect();
    let added = file.iter().filter(|item| known.insert(item.write()));
    Value::List(local.iter().chain(added).cloned().collect())
}

fn rates(file: Option<&Value>, local: Option<&Value>) -> Option<Value> {
    let (file, local) = (file?, local?);
    let strictness = |policy: &Value| ["off", "warn", "block"].iter().position(|mode| policy.text_at("mode") == Some(mode));
    let base = if strictness(local) == Some(0) { file } else { local };
    let mode = if strictness(file) > strictness(base) { file } else { base }.get("mode")?;
    let detects = [file, local].iter().any(|policy| policy.get("detectsScans") == Some(&Value::Bool(true)));
    let members = base.members()?.iter().map(|(name, value)| {
        let value = match name.as_str() {
            "mode" => mode.clone(),
            "detectsScans" => Value::Bool(detects),
            _ => value.clone(),
        };
        (name.clone(), value)
    });
    Some(Value::Object(members.collect()))
}

fn denies(rule: &Value) -> bool {
    rule.get("allow") == Some(&Value::Bool(false))
}

fn access_rules(file: &Value, local: &Value) -> Vec<(&'static str, Vec<Value>)> {
    let size = |rule: &Value| rule.write_with_slashes().len().saturating_add(1);
    fn rules<'a>(settings: &'a Value, name: &str) -> &'a [Value] {
        settings.get(name).and_then(Value::items).unwrap_or_default()
    }
    let used = ACCESS_RULES.iter().flat_map(|name| rules(local, name)).chain(rules(local, "launchAllowances"));
    let mut room = MOST_BYTES.checked_sub(used.map(size).fold(0, usize::saturating_add));
    let is_same_program = |one: &Value, other: &Value| ["signingID", "teamID", "path", "place", "kind", "value"].iter().all(|name| is_same(one.text_at(name), other.text_at(name)));
    let mut all = Vec::new();
    for name in ACCESS_RULES {
        let mine = rules(local, name);
        let added = rules(file, name).iter().filter(|rule| denies(rule) && !mine.iter().any(|mine| is_same_program(mine, rule)));
        let added = added.take(MOST_RULES.saturating_sub(mine.len())).filter(|rule| {
            let left = room.and_then(|room| room.checked_sub(size(rule)));
            room = left.or(room);
            left.is_some()
        });
        all.push((name, mine.iter().chain(added).cloned().collect()));
    }
    all
}
