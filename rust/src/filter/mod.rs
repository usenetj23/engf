
pub mod block;
pub mod check;
pub mod contents;
pub mod objects;
pub(crate) mod write;

use crate::json::Value;
use crate::names::Names;
use crate::rules::Rules;
use crate::saved::number::real;
use crate::saved::{content, content_outline, is_narrowed, read, Form, Model};
use block::{blocks, list, Now};
use contents::{Content, Version};
use std::sync::Arc;

const MOST_BYTES: usize = 512 * 1_048_576;
const FORM: Form = Form { since_1970: false, now: 0.0 };
const BOOT_TOLERANCE: f64 = 30.0;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Refusal {
    TooLarge = 1,
    Unread = 2,
}

const SWITCHES: [&str; 6] = ["filterEnabled", "lockdown", "mode", "monitorOnly", "pause", "revertWindow"];

pub struct Update {
    pub configuration: Value,
    pub narrowed: Vec<u32>,
    entries: Vec<Arc<Names>>,
    contents: Vec<Content>,
    is_saved: bool,
    problems: Option<Vec<check::Problem>>,
    is_filled: bool,
}

impl Update {
    pub fn read(bytes: &[u8], boot_time: Option<f64>) -> Result<Self, Refusal> {
        if bytes.len() > MOST_BYTES {
            return Err(Refusal::TooLarge);
        }
        let mut update = Self::read_whole(bytes, boot_time.is_some()).ok_or(Refusal::Unread)?;
        let is_over = |pause: &Value| boot_time.is_some_and(|now| !pause.get("bootTime").and_then(real).is_some_and(|start| (start - now).abs() < BOOT_TOLERANCE));
        if let Value::Object(members) = &mut update.configuration {
            members.retain(|(name, value)| name != "pause" || !is_over(value));
        }
        Ok(update)
    }

    pub fn member(&self, name: &str) -> Option<Value> {
        let mut member = self.configuration.get(name)?.clone();
        if let ("blocklists", Value::List(lists)) = (name, &mut member) {
            for (name, value) in lists.iter_mut().filter_map(|list| if let Value::Object(members) = list { Some(members) } else { None }).flatten() {
                if name == "entries" {
                    *value = Value::List(Vec::new());
                }
            }
        }
        Some(member)
    }

    fn read_whole(bytes: &[u8], is_saved: bool) -> Option<Self> {
        let model = if is_saved { Model::Configuration } else { Model::Update };
        let (value, lists) = Value::read_for_filter(bytes, model.outline())?;
        let lists: Vec<Arc<Names>> = lists.into_iter().map(Arc::new).collect();
        let names = |value: Option<&Value>| value.and_then(Value::entry_list).and_then(|number| lists.get(number)).cloned().unwrap_or_default();
        let (configuration, contents) = if is_saved {
            (read(model, &value, FORM)?, Vec::new())
        } else {
            let Value::Object(mut members) = read(model, &value, FORM)? else { return None };
            let (_, contents) = members.pop()?;
            (members.pop()?.1, contents.items()?.iter().map(|content| Some(Content { version: Version::read(content)?, names: names(content.get("entries")) })).collect::<Option<_>>()?)
        };
        let (configuration, narrowed) = without_unknown_allows(configuration);
        let entries = list(&configuration, "blocklists").iter().map(|list| names(list.get("entries"))).collect();
        Some(Self { configuration, narrowed, entries, contents, is_saved, problems: None, is_filled: false })
    }

    pub fn switch(&mut self, members: &Value) -> bool {
        self.switched(members).map(|configuration| self.configuration = configuration).is_some()
    }

    fn switched(&self, members: &Value) -> Option<Value> {
        let members = members.members()?;
        let is_new = |name: &str| members.iter().any(|(new, _)| new == name);
        if !members.iter().all(|(name, _)| SWITCHES.contains(&name.as_str())) {
            return None;
        }
        let own = |names: &'static [&'static str]| names.iter().filter_map(|name| Some(((*name).to_owned(), self.configuration.get(name)?.clone())));
        let empty = ["rules", "groups", "blocklists", "appGroups"].map(|name| (name.to_owned(), Value::List(Vec::new())));
        let all = own(&SWITCHES).filter(|(name, _)| !is_new(name)).chain(members.iter().cloned()).chain(empty).collect();
        let read = read(Model::Configuration, &Value::Object(all), FORM)?;
        let new = read.members()?.iter().filter(|(name, _)| SWITCHES.contains(&name.as_str())).cloned();
        let rest = self.configuration.members()?.iter().filter(|(name, _)| !SWITCHES.contains(&name.as_str())).cloned();
        let mut all: Vec<_> = rest.chain(new).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        Some(Value::Object(all))
    }

    pub fn bare(&self) -> Option<Value> {
        let kept = ["filterEnabled", "pause", "lockdown", "monitorOnly"].into_iter().filter_map(|name| Some((name.to_owned(), self.configuration.get(name)?.clone())));
        let empty = ["rules", "groups", "blocklists", "appGroups"].map(|name| (name.to_owned(), Value::List(Vec::new())));
        read(Model::Configuration, &Value::Object(kept.chain(empty).chain([("mode".to_owned(), "alert".into())]).collect()), FORM)
    }

    pub fn check(&mut self, is_usable: impl Fn(&str) -> bool) -> bool {
        let mut found = check::problems(&self.configuration, is_usable);
        found.extend(check::update_problems(&self.configuration, self.contents.iter().map(|content| (content.names.len(), content.version.count))));
        let is_free = !found.iter().any(check::Problem::holds_back);
        self.problems = Some(found);
        is_free
    }

    pub fn problems(&self) -> Option<&[check::Problem]> {
        self.problems.as_deref()
    }

    fn is_let_through(&self) -> bool {
        self.is_saved || self.problems.as_ref().is_some_and(|found| !found.iter().any(check::Problem::holds_back))
    }

    fn is_ready(&self) -> bool {
        self.is_filled && self.is_let_through()
    }

    pub fn entries(&self, place: usize) -> Option<&Arc<Names>> {
        self.entries.get(place).filter(|_| self.is_ready())
    }

    pub fn blocks(&self, now: &Now) -> Option<block::Blocks> {
        if !self.is_ready() {
            return None;
        }
        if now.is_strict { blocks(&self.bare()?, now) } else { blocks(&self.configuration, now) }
    }

    pub fn rules(&self, now: &Now) -> Option<Rules> {
        let blocks = self.blocks(now)?;
        let mut rules = Rules::read(&blocks.rules)?;
        rules.set_routes(&blocks.routes).then_some(rules)
    }
}

fn without_unknown_allows(mut configuration: Value) -> (Value, Vec<u32>) {
    let mut narrowed = Vec::new();
    if let Value::Object(members) = &mut configuration {
        if let Some((_, Value::List(rules))) = members.iter_mut().find(|(name, _)| name == "rules") {
            for (rule, place) in rules.iter_mut().zip(0..).filter(|(rule, _)| is_narrowed(rule)) {
                *rule = without_allowing(rule);
                narrowed.push(place);
            }
        }
    }
    (configuration, narrowed)
}

fn without_allowing(rule: &Value) -> Value {
    let with = |name: &str, value: Option<Value>| {
        let mut members: Vec<_> = rule.members().unwrap_or_default().iter().filter(|(other, _)| other != name).cloned().collect();
        members.extend(value.map(|value| (name.to_owned(), value)));
        members.sort_by(|a, b| a.0.cmp(&b.0));
        Value::Object(members)
    };
    match (rule.text_at("action"), rule.text_at("scheduledAction")) {
        (Some("allow"), Some(during @ ("deny" | "ask"))) => with("action", Some(during.into())),
        (Some("deny" | "ask"), Some("allow")) => with("scheduledAction", None),
        (Some("allow"), _) | (_, Some("allow")) => with("isEnabled", Some(Value::Bool(false))),
        _ => rule.clone(),
    }
}

pub fn read_content(bytes: &[u8]) -> Option<Content> {
    let (value, lists) = Value::read_for_filter(bytes, content_outline())?;
    let value = content(&value)?;
    let number = value.get("entries")?.entry_list()?;
    Some(Content { version: Version::read(&value)?, names: Arc::new(lists.into_iter().nth(number)?) })
}

#[cfg(test)]
mod tests;
