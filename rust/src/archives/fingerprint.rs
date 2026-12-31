
use crate::ffi::digest::Digest;
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::names::Names;
use crate::saved::settings::{Class, SETTINGS};
use std::collections::HashMap;

pub fn entries(names: &Names) -> String {
    let mut texts: Vec<&[u8]> = (0..names.len()).filter_map(|index| names.get(index)).map(|(text, _)| text).collect();
    if texts.iter().all(|text| text.is_ascii()) {
        texts.sort_unstable();
    } else {
        texts.sort_by_cached_key(|text| composed(&String::from_utf8_lossy(text)));
    }
    let mut digest = Digest::default();
    for (index, text) in texts.into_iter().enumerate() {
        if index > 0 {
            digest.add(b"\n");
        }
        digest.add(text);
    }
    digest.hex()
}

pub fn setup(backup: &Value, entries: &HashMap<String, String>) -> String {
    let mut digest = Digest::default();
    let entries = Value::Object(entries.iter().map(|(id, digest)| (id.clone(), Value::from(digest.as_str()))).collect());
    digest.add(Value::object([("backup", sorted(normal(backup))), ("entries", entries)]).write().as_bytes());
    digest.hex()
}

pub fn differing_settings(one: &Value, other: &Value) -> Vec<String> {
    let [one, other] = [one, other].map(|backup| backup.get("settings").map(|settings| sorted(settings_only(settings))).unwrap_or(Value::Null));
    let names = one.members().into_iter().chain(other.members()).flatten().map(|(name, _)| name);
    let mut found: Vec<String> = names.filter(|name| one.get(name) != other.get(name)).cloned().collect();
    found.sort_unstable();
    found.dedup();
    found
}

type Changes<'a> = &'a [(&'a str, Option<Value>)];

fn with(value: &Value, changes: Changes) -> Value {
    let members = value.members().unwrap_or_default().iter().filter(|(name, _)| !changes.iter().any(|(changed, _)| changed == name)).cloned();
    let new = changes.iter().filter_map(|(name, value)| Some(((*name).to_owned(), value.clone()?)));
    Value::Object(members.chain(new).collect())
}

fn normal(backup: &Value) -> Value {
    let zero = || Some(Value::Whole(0));
    let each = |name: &str, changes: Changes| Some(Value::List(backup.get(name).map(Value::list).unwrap_or_default().iter().map(|item| with(item, changes)).collect()));
    with(backup, &[
        ("createdAt", zero()),
        ("rules", each("rules", &[("matchCount", zero()), ("lastMatchedAt", None), ("sectionScheduleID", None)])),
        ("blocklists", each("blocklists", &[
            ("entries", None), ("blockedToday", None), ("updatedAt", None), ("checkedAt", None), ("lastError", None), ("skippedLines", None),
            ("etag", None), ("lastModified", None), ("heldUpdateCount", None),
        ])),
        ("settings", backup.get("settings").map(settings_only)),
    ])
}

fn settings_only(settings: &Value) -> Value {
    with(&without_keys(settings), &[("reportLastRun", None), ("alertsClearedAt", None)])
}

pub fn without_keys(settings: &Value) -> Value {
    let empty = |value: &Value| match value {
        Value::Text(_) => Value::from(""),
        Value::Object(members) => Value::Object(members.iter().map(|(name, _)| (name.clone(), Value::from(""))).collect()),
        Value::List(accounts) => Value::List(accounts.iter().map(|account| with(account, &[("apiKey", Some(Value::from("")))])).collect()),
        value => value.clone(),
    };
    let is_key = |name: &str| SETTINGS.iter().any(|setting| setting.class == Class::Key && setting.field.name == name);
    let members = settings.members().unwrap_or_default().iter();
    Value::Object(members.map(|(name, value)| (name.clone(), if is_key(name) { empty(value) } else { value.clone() })).collect())
}

pub fn sorted(value: Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(members.into_iter().map(|(name, value)| (name, sorted(value))).collect()),
        Value::List(items) => {
            let mut items: Vec<Value> = items.into_iter().map(sorted).collect();
            items.sort_by_cached_key(Value::write);
            Value::List(items)
        }
        value => value,
    }
}
