
use std::collections::BTreeMap;

use super::{Entry, Hint};
use crate::json::Value;
use crate::wire::Writer;
use crate::{masking, toml};

pub const MAXIMUM_JSON: usize = 8 << 20;
const MAXIMUM_VALUES: usize = 2_000_000;
const MAXIMUM_SERVERS: usize = 1000;
const MAXIMUM_ENTRY: usize = 1 << 20;
const MAXIMUM_TEXTS: usize = 2000;
const MAXIMUM_NESTING: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProblemKind {
    FileUnreadable = 0,
    FileTooLarge = 1,
    TooManyServers = 2,
    EntryUnreadable = 3,
    EntryTooLarge = 4,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Problem {
    pub kind: ProblemKind,
    pub name: String,
    pub project: Option<String>,
}

#[derive(Debug)]
pub struct Server {
    pub name: String,
    pub project: Option<String>,
    pub command: String,
    pub arguments: Vec<String>,
    pub url: String,
    pub environment: Vec<String>,
    pub is_disabled: bool,
    pub hints: Vec<Hint>,
}

#[derive(Default, Debug)]
pub struct Settings {
    pub servers: Vec<Server>,
    pub problems: Vec<Problem>,
}

pub fn read(bytes: &[u8], is_toml: bool) -> Settings {
    let mut settings = Settings::default();
    if bytes.len() > if is_toml { toml::MAXIMUM_BYTES } else { MAXIMUM_JSON } {
        settings.file(ProblemKind::FileTooLarge);
        return settings;
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return settings;
    }
    let root = if is_toml { toml::read(bytes) } else { Value::read_up_to(MAXIMUM_VALUES, &plain(bytes)) };
    let Some(root) = root.filter(|root| matches!(root, Value::Object(_))) else {
        settings.file(ProblemKind::FileUnreadable);
        return settings;
    };
    if is_toml {
        settings.group(member(&root, "mcp_servers"), None);
        return settings;
    }
    for name in ["mcpServers", "servers", "context_servers"] {
        settings.group(member(&root, name), None);
    }
    if let Some(Value::Object(projects)) = member(&root, "projects") {
        for (path, project) in latest(projects) {
            settings.group(member(project, "mcpServers"), Some(path));
        }
    }
    settings
}

impl Settings {
    fn file(&mut self, kind: ProblemKind) {
        let problem = Problem { kind, name: String::new(), project: None };
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }

    fn group(&mut self, group: Option<&Value>, project: Option<&str>) {
        let entries = match group {
            None | Some(Value::Null) => return,
            Some(Value::Object(entries)) => latest(entries),
            Some(_) => return self.file(ProblemKind::FileUnreadable),
        };
        for (name, value) in entries {
            if self.servers.len().saturating_add(self.problems.len()) >= MAXIMUM_SERVERS {
                return self.file(ProblemKind::TooManyServers);
            }
            match server(name, value, project) {
                Ok(server) => self.servers.extend(server),
                Err(kind) => self.problems.push(Problem { kind, name: name.to_owned(), project: project.map(str::to_owned) }),
            }
        }
    }
}

fn server(name: &str, value: &Value, project: Option<&str>) -> Result<Option<Server>, ProblemKind> {
    if *value == Value::Null {
        return Ok(None);
    }
    let Value::Object(members) = value else { return Err(ProblemKind::EntryUnreadable) };
    let mut room = Room { bytes: MAXIMUM_ENTRY, texts: MAXIMUM_TEXTS };
    room.take(name)?;
    room.take_value(value)?;

    let field = |name: &str| member(value, name).filter(|value| **value != Value::Null);
    let (command, arguments) = match field("command") {
        Some(nested @ Value::Object(_)) => (member(nested, "path"), member(nested, "args")),
        command => (command, field("args")),
    };
    let url = ["url", "serverUrl", "httpUrl"].iter().find_map(|name| field(name));
    let text = |value: Option<&Value>| match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Text(text)) => Ok(text.clone()),
        Some(_) => Err(ProblemKind::EntryUnreadable),
    };
    let (command, url) = (text(command)?, text(url)?);
    let arguments: Vec<String> = match arguments {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::List(items)) => items.iter().map(scalar).collect::<Option<_>>().ok_or(ProblemKind::EntryUnreadable)?,
        Some(_) => return Err(ProblemKind::EntryUnreadable),
    };
    if command.is_empty() && url.is_empty() {
        return Ok(None);
    }
    let environment = pairs(field("env"));
    let headers = [pairs(field("headers")), pairs(field("http_headers"))].concat();
    let mut others = Vec::new();
    for (name, value) in latest(members).into_iter().filter(|(name, _)| !KNOWN.contains(name)) {
        texts(name, value, 0, &mut others);
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let entry = Entry {
        name,
        command: &command,
        arguments: words.clone(),
        url: &url,
        headers: as_texts(&headers),
        environment: as_texts(&environment),
        others: as_texts(&others),
    };
    let hints = entry.hints();
    let mut masked = masking::arguments(&[&[command.as_str()], words.as_slice()].concat());
    let arguments = masked.split_off(1.min(masked.len()));
    let is = |name: &str, expected: bool| field(name) == Some(&Value::Bool(expected));
    Ok(Some(Server {
        name: name.to_owned(),
        project: project.map(str::to_owned),
        command: masked.pop().unwrap_or_default(),
        arguments,
        url: masking::address(&url),
        environment: environment.iter().map(|(name, _)| masking::name(name)).collect::<std::collections::BTreeSet<_>>().into_iter().collect(),
        is_disabled: is("disabled", true) || (field("disabled").is_none() && is("enabled", false)),
        hints,
    }))
}

const KNOWN: [&str; 11] = ["command", "args", "url", "serverUrl", "httpUrl", "env", "env_vars", "headers", "http_headers", "env_http_headers", "type"];

struct Room {
    bytes: usize,
    texts: usize,
}

impl Room {
    fn take(&mut self, text: &str) -> Result<(), ProblemKind> {
        self.bytes = self.bytes.checked_sub(text.len()).ok_or(ProblemKind::EntryTooLarge)?;
        self.texts = self.texts.checked_sub(1).ok_or(ProblemKind::EntryTooLarge)?;
        Ok(())
    }

    fn take_value(&mut self, value: &Value) -> Result<(), ProblemKind> {
        match value {
            Value::Text(text) => self.take(text),
            Value::List(items) => items.iter().try_for_each(|item| self.take_value(item)),
            Value::Object(members) => members.iter().try_for_each(|(name, value)| {
                self.take(name)?;
                self.take_value(value)
            }),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Whole(_) | Value::Raw(_) => self.take(""),
        }
    }
}

fn as_texts(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
    pairs.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect()
}

fn member<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(members) = value else { return None };
    members.iter().rev().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn latest(members: &[(String, Value)]) -> BTreeMap<&str, &Value> {
    members.iter().map(|(name, value)| (name.as_str(), value)).collect()
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Whole(number) => Some(number.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Null | Value::Raw(_) | Value::List(_) | Value::Object(_) => None,
    }
}

fn pairs(value: Option<&Value>) -> Vec<(String, String)> {
    let Some(Value::Object(members)) = value else { return Vec::new() };
    latest(members).into_iter().map(|(name, value)| (name.to_owned(), scalar(value).unwrap_or_default())).collect()
}

fn texts(name: &str, value: &Value, depth: usize, found: &mut Vec<(String, String)>) {
    if depth > MAXIMUM_NESTING {
        return;
    }
    match value {
        Value::Object(members) => latest(members).into_iter().for_each(|(name, value)| texts(name, value, depth.saturating_add(1), found)),
        Value::List(items) => items.iter().for_each(|value| texts(name, value, depth.saturating_add(1), found)),
        _ => found.extend(scalar(value).map(|text| (name.to_owned(), text))),
    }
}

fn plain(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut rest = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut comma: Option<usize> = None;
    while let Some((byte, after)) = rest.split_first() {
        match (byte, after.first()) {
            (b'"', _) => {
                let mut is_escaped = false;
                let end = after.iter().position(|b| {
                    let ends = *b == b'"' && !is_escaped;
                    is_escaped = *b == b'\\' && !is_escaped;
                    ends
                });
                let (text, next) = rest.split_at(end.map_or(rest.len(), |end| end.saturating_add(2)).min(rest.len()));
                out.extend_from_slice(text);
                rest = next;
                comma = None;
                continue;
            }
            (b'/', Some(b'/')) => {
                let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                rest = rest.get(end..).unwrap_or(&[]);
                continue;
            }
            (b'/', Some(b'*')) => {
                let inner = rest.get(2..).unwrap_or(&[]);
                let end = inner.windows(2).position(|pair| pair == b"*/").map_or(inner.len(), |end| end.saturating_add(2));
                rest = inner.get(end..).unwrap_or(&[]);
                continue;
            }
            (b',', _) => comma = Some(out.len()),
            (b'}' | b']', _) => {
                if let Some(place) = comma.take().and_then(|place| out.get_mut(place)) {
                    *place = b' ';
                }
            }
            _ if byte.is_ascii_whitespace() => {}
            _ => comma = None,
        }
        out.push(*byte);
        rest = after;
    }
    out
}

pub fn write(settings: &Settings) -> Vec<u8> {
    let mut w = Writer::default();
    let list = |w: &mut Writer, texts: &[String]| {
        w.count(texts.len());
        texts.iter().for_each(|text| w.bytes(text.as_bytes()));
    };
    let project = |w: &mut Writer, project: &Option<String>| {
        w.raw(&[u8::from(project.is_some())]);
        project.iter().for_each(|project| w.bytes(project.as_bytes()));
    };
    w.count(settings.servers.len());
    for server in &settings.servers {
        w.bytes(server.name.as_bytes());
        project(&mut w, &server.project);
        w.bytes(server.command.as_bytes());
        list(&mut w, &server.arguments);
        w.bytes(server.url.as_bytes());
        list(&mut w, &server.environment);
        w.raw(&[u8::from(server.is_disabled)]);
        w.count(server.hints.len());
        for hint in &server.hints {
            w.raw(&[hint.kind as u8]);
            w.bytes(hint.detail.as_bytes());
        }
    }
    w.count(settings.problems.len());
    for problem in &settings.problems {
        w.raw(&[problem.kind as u8]);
        w.bytes(problem.name.as_bytes());
        project(&mut w, &problem.project);
    }
    w.bytes
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
