
use super::ordered::ordered;
use super::text::simulator_path;
use super::weakened::{is_on, items, with};
use super::Model;
use crate::address::Range;
use crate::ffi::saved::composed;
use crate::filter::objects::{servers, Server};
use crate::json::Value;
use std::collections::{HashMap, HashSet};

const PLAIN: [&str; 12] = [
    "id", "name", "notes", "action", "condition", "createdAt", "modifiedAt", "lastMatchedAt", "matchCount", "groupID", "sortOrder", "isUnapproved",
];

pub struct Known<'a> {
    pub value: &'a Value,
    pub id: &'a str,
    pub action: &'a str,
    pub is_plain: bool,
    pub condition: String,
    pub server: String,
    pub rest: String,
    pub entry: Option<String>,
}

fn range_text(range: &Range) -> String {
    let network = range.network.write();
    let is_single = usize::from(range.prefix) == range.network.bytes().len().saturating_mul(8);
    if is_single { network } else { format!("{network}/{}", range.prefix) }
}

pub fn entry(server: Server) -> (String, Option<String>) {
    let (kind, text) = match server {
        Server::Host(name) => ("host", name),
        Server::Domain(name) => ("domain", name),
        Server::Range(range) => ("cidr", range_text(&range)),
    };
    let entry = entry_of(kind, &text);
    (composed(&format!("{kind} {text}")), entry)
}

fn entry_of(kind: &str, text: &str) -> Option<String> {
    let written = if kind == "domain" { format!("*.{text}") } else { text.to_owned() };
    let [server] = servers(&written).try_into().ok()?;
    let is_it = match server {
        Server::Host(name) => kind == "host" && name == composed(text),
        Server::Domain(name) => kind == "domain" && name == composed(text),
        Server::Range(range) => kind == "cidr" && Range::read(text) == Some(range),
    };
    is_it.then(|| composed(&written))
}

fn without_shown(app: &Value) -> Value {
    let mut bare = ["name", "letter", "tileHex"].iter().fold(app.clone(), |app, name| with(&app, name, None));
    let is_by_signature = app.text_at("identifyBy") == Some("signature");
    if is_by_signature && !app.text_at("path").is_some_and(simulator_path) {
        bare = with(&bare, "path", None);
    }
    bare
}

fn is_plain(rule: &Value) -> bool {
    let is_usual = |name: &str, value: &Value| match name {
        "isPriority" => *value == Value::Bool(false),
        "lifetime" => value.text_at("kind") == Some("forever"),
        _ => *value == Value::Null,
    };
    is_on(rule, "isEnabled") && rule.members().unwrap_or_default().iter().all(|(name, value)| name == "isEnabled" || PLAIN.contains(&name.as_str()) || is_usual(name, value))
}

impl<'a> Known<'a> {
    pub fn new(value: &'a Value) -> Self {
        let whole = ordered(Model::Rule, value);
        let condition = whole.get("condition").cloned().unwrap_or(Value::Null);
        let server = condition.get("server").cloned().unwrap_or(Value::Null);
        let (kind, text) = (server.text_at("kind").unwrap_or_default(), server.text_at("value"));
        let mut rest = with(&condition, "server", None);
        if let Some(app) = rest.get("app").filter(|app| app.text_at("kind") == Some("app")) {
            let bare = with(app, "app", app.get("app").map(without_shown));
            rest = with(&rest, "app", Some(bare));
        }
        Known {
            value,
            id: value.text_at("id").unwrap_or_default(),
            action: value.text_at("action").unwrap_or_default(),
            is_plain: is_plain(value),
            condition: composed(&condition.write()),
            server: composed(&format!("{kind} {}", text.unwrap_or_default())),
            rest: composed(&rest.write()),
            entry: text.and_then(|text| entry_of(kind, text)),
        }
    }

    pub fn has_own_list(&self) -> bool {
        self.server.strip_prefix("group ") == Some(self.id)
    }
}

pub struct List<'a> {
    pub place: usize,
    pub entries: Vec<&'a str>,
    known: HashSet<String>,
}

impl List<'_> {
    pub fn holds(&self, entry: &str) -> bool {
        self.known.contains(&composed(entry))
    }

    pub fn holds_all(&self, other: &List) -> bool {
        self.known.is_superset(&other.known)
    }
}

pub struct Lists<'a>(HashMap<&'a str, List<'a>>);

impl<'a> Lists<'a> {
    pub fn new(groups: impl Iterator<Item = &'a Value>) -> Self {
        let mut lists = HashMap::new();
        for (place, group) in groups.enumerate() {
            lists.entry(group.text_at("id").unwrap_or_default()).or_insert_with(|| {
                let entries: Vec<&str> = items(group, "entries").iter().filter_map(Value::text).collect();
                List { place, known: entries.iter().map(|entry| composed(entry)).collect(), entries }
            });
        }
        Lists(lists)
    }

    pub fn named(&self, id: &str) -> Option<&List<'a>> {
        self.0.get(id)
    }

    pub fn own(&self, rule: &Known) -> Option<&List<'a>> {
        self.named(rule.id).filter(|_| rule.has_own_list())
    }

    pub fn hold(&self, rule: &Known, theirs: &Lists, holder: &Known) -> bool {
        if holder.action != rule.action || !holder.is_plain || holder.rest != rule.rest {
            return false;
        }
        let Some(list) = self.own(holder) else { return false };
        match (theirs.own(rule), &rule.entry) {
            (Some(own), _) => !own.entries.is_empty() && list.holds_all(own),
            (None, Some(entry)) => list.known.contains(entry),
            (None, None) => false,
        }
    }
}
