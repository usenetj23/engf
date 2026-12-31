
use super::settings::{Class, Setting, Strict, CONNECTION_RATES, SETTINGS};
use super::{keep, read, Form, Model, Shape};
use crate::json::{parts, Value};

const FORM: Form = Form { since_1970: true, now: 0.0 };

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Goes {
    Nowhere,
    Filter,
    Endpoint,
    Dns,
}

const TO_FILTER: [&str; 18] = [
    "alertTimeout", "allowUnanswered", "blocksWhenClosed", "localRanges", "encryptSavedConfiguration", "routingEnabled", "callModeOn",
    "callModeApps", "appLimits", "dataLimitWarningPercent", "inspectionCatalogRules", "inspectionDropRules", "inspectionExemptApps",
    "keepsEvidence", "recordsTlsPosture", "switchProfilesAutomatically",
    "checksKnownFlaws", "asksNewServersOfFlawed",
];

const TO_ENDPOINT: [&str; 20] = [
    "captureAccessMode", "captureAccessRules", "fileProtectionMode", "systemNoticesEnabled", "processTreeEnabled", "secretAccessMode",
    "secretAccessRules", "asksAfterSecretRead", "canaryWatchEnabled", "tripwireCanariesEnabled", "autostartWatchEnabled", "tellingLaunchesEnabled",
    "encryptionMode", "encryptionRules", "envFileMode", "envFileRules", "launchBlockingEnabled", "launchRules", "launchAskEnabled",
    "launchAllowances",
];

const TO_DNS: [&str; 7] = [
    "dnsProtectionEnabled", "dnsUpstreamURL", "dnsAppResolvers", "dnsBlockedSuffixes", "dnsBlockedTypes", "dnsOverrides", "dnsSinkholeAddress",
];

const EARLIER: [&str; 2] = ["menuBarDisplay", "showNetworkSpeed"];

#[derive(Debug, PartialEq)]
pub struct Settings {
    pub values: Value,
    pub damaged: Vec<&'static str>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { values: Value::Object(Vec::new()), damaged: Vec::new() }
    }
}

impl Settings {
    pub fn holds(&self, whom: Goes) -> bool {
        self.damaged.iter().any(|name| goes(name) == whom)
    }
}

pub fn goes(name: &str) -> Goes {
    if TO_FILTER.contains(&name) {
        Goes::Filter
    } else if TO_ENDPOINT.contains(&name) {
        Goes::Endpoint
    } else if TO_DNS.contains(&name) {
        Goes::Dns
    } else {
        Goes::Nowhere
    }
}

struct Mended<'a> {
    settings: Settings,
    saved: Value,
    texts: Vec<(String, &'a str)>,
}

pub fn read_settings(saved: &str) -> Option<Settings> {
    mended(saved).map(|mended| mended.settings)
}

pub fn accepted(saved: &str) -> Option<String> {
    let before = mended(saved)?;
    match keep(Model::Settings, &before.saved, before.settings.values, FORM) {
        Value::Object(members) => Some(Value::Object(members).write_with_slashes()),
        _ => None,
    }
}

pub fn saved_again(saved: &str, new: &Value) -> String {
    let Some(before) = mended(saved) else { return new.write_with_slashes() };
    let Value::Object(mut kept) = keep(Model::Settings, &before.saved, new.clone(), FORM) else { return new.write_with_slashes() };
    for (name, text) in before.texts {
        let is_key = SETTINGS.iter().any(|setting| setting.field.name == name && matches!(setting.class, Class::Key));
        if !is_key && new.get(&name) == before.settings.values.get(&name) {
            kept.retain(|(other, _)| *other != name);
            kept.push((name, Value::Raw(text.to_owned())));
        }
    }
    Value::Object(kept).write_with_slashes()
}

fn mended(saved: &str) -> Option<Mended<'_>> {
    let mut members: Vec<(String, Value)> = Vec::new();
    let mut texts = Vec::new();
    let mut damaged = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (name, text) in parts::members(saved)? {
        if !seen.insert(name.clone()) {
            continue;
        }
        let value = Value::read_saved(text.as_bytes());
        let setting = SETTINGS.iter().find(|setting| setting.field.name == name);
        let value = match (setting, value) {
            (None, Some(value)) if EARLIER.contains(&name.as_str()) && !is_earlier(&name, &value) => {
                damaged.push("menuBarItem");
                continue;
            }
            (None, Some(value)) => value,
            (None, None) => {
                texts.push((name, text));
                continue;
            }
            (Some(setting), value) => match setting.instead(value.as_ref()) {
                None => value?,
                Some(instead) => {
                    damaged.push(setting.field.name);
                    texts.push((name.clone(), text));
                    instead
                }
            },
        };
        members.push((name, value));
    }
    let saved = Value::Object(members);
    let values = read(Model::Settings, &saved, FORM)?;
    Some(Mended { settings: Settings { values, damaged }, saved, texts })
}

fn is_earlier(name: &str, value: &Value) -> bool {
    matches!((name, value), (_, Value::Null) | ("menuBarDisplay", Value::Text(_)) | ("showNetworkSpeed", Value::Bool(_)))
}

impl Setting {
    fn instead(&self, saved: Option<&Value>) -> Option<Value> {
        let is_whole = saved.is_some_and(|value| *value == Value::Null || self.field.shape.read(value, FORM).is_some());
        match (self.class, saved, self.field.shape) {
            (Class::Protects(Strict::Rates), Some(Value::Object(members)), _) => {
                let is_readable = |name: &str, value: &Value| {
                    CONNECTION_RATES.iter().find(|field| field.name == name).is_none_or(|field| *value == Value::Null || field.shape.read(value, FORM).is_some())
                };
                let readable: Vec<_> = members.iter().filter(|(name, value)| is_readable(name, value)).cloned().collect();
                (readable.len() < members.len()).then_some(Value::Object(readable))
            }
            _ if is_whole => None,
            (Class::Protects(Strict::On), ..) => Some(Value::Bool(true)),
            (Class::Protects(Strict::Off), ..) => Some(Value::Bool(false)),
            (_, Some(Value::List(items)), Shape::List(item) | Shape::Set(item)) => {
                Some(Value::List(items.iter().filter(|value| item.read(value, FORM).is_some()).cloned().collect()))
            }
            _ => Some(Value::Null),
        }
    }
}
