
pub mod check;
pub mod fingerprint;
pub mod iso;
pub mod reach;

use crate::filter::block::{expressions, is_on, list};
use crate::json::Value;
use crate::names::Names;
use crate::saved::archives::{keep, read, with_dates, Kind};
use crate::saved::{is_narrowed, number};
use crate::wire::Writer;
use check::RuleFault;
use std::cell::OnceCell;
use std::collections::HashMap;

const MOST_RULES_BYTES: usize = 20 * 1024 * 1024;
const MOST_BYTES: usize = 256 * 1024 * 1024;

const RULES_VERSION: i64 = 4;
const BACKUP_VERSION: i64 = 1;

#[derive(Clone, Debug, PartialEq)]
pub enum Refusal {
    TooLarge,
    Unreadable,
    Newer(i64),
    NoGroup,
    HostGroup(String),
    PortGroup(String),
    Schedules,
    Rule(RuleFault, String),
    NoRuleGroup(String),
    TooMany,
}

impl Refusal {
    pub fn write(&self, w: &mut Writer) {
        let (code, number, text) = match self {
            Refusal::TooLarge => (1, 0, ""),
            Refusal::Unreadable => (2, 0, ""),
            Refusal::Newer(version) => (3, *version, ""),
            Refusal::NoGroup => (4, 0, ""),
            Refusal::HostGroup(name) => (5, 0, name.as_str()),
            Refusal::PortGroup(name) => (6, 0, name.as_str()),
            Refusal::Schedules => (7, 0, ""),
            Refusal::Rule(fault, rule) => (8, i64::from(*fault as u8), rule.as_str()),
            Refusal::NoRuleGroup(rule) => (9, 0, rule.as_str()),
            Refusal::TooMany => (10, 0, ""),
        };
        w.u8(code);
        w.whole(number);
        w.text(text);
    }
}

pub struct File {
    kind: Kind,
    known: Value,
    saved: Option<Value>,
    lists: Vec<Names>,
    is_checked: bool,
    written: OnceCell<String>,
}

impl File {
    pub fn read(kind: Kind, bytes: &[u8]) -> Result<File, Refusal> {
        if bytes.len() > if kind == Kind::Rules { MOST_RULES_BYTES } else { MOST_BYTES } {
            return Err(Refusal::TooLarge);
        }
        let file = || {
            let mut saved = Value::read_saved(bytes)?;
            if kind == Kind::Rules {
                saved = with_dates(kind, saved, &from_iso);
            }
            let lists = take_entries(setup_mut(kind, &mut saved)?)?;
            let mut known = read(kind, &saved)?;
            if kind == Kind::Rules {
                take_section_schedules(&mut known);
            }
            Some(File { kind, known, saved: Some(saved), lists, is_checked: false, written: OnceCell::new() })
        };
        file().ok_or(Refusal::Unreadable)
    }

    pub fn make(kind: Kind, new: &[u8], lists: Vec<Names>, before: &[u8]) -> Option<File> {
        let mut known = read(kind, &Value::read_saved(new)?)?;
        let setup = setup_mut(kind, &mut known)?;
        if list(setup, "blocklists").len() != lists.len() {
            return None;
        }
        if let Some(settings) = member_mut(setup, "settings").filter(|_| kind != Kind::Keyed) {
            *settings = fingerprint::without_keys(settings);
        }
        if kind == Kind::Rules {
            let needed = needed_version(setup);
            if let Some(version) = member_mut(setup, "version") {
                *version = Value::Whole(version.whole()?.max(needed));
            }
        }
        Some(File { kind, known, saved: Value::read_saved(before), lists, is_checked: true, written: OnceCell::new() })
    }

    pub fn expressions(&self) -> Vec<String> {
        expressions(list(self.setup(), "rules").iter())
    }

    pub fn check(&mut self, is_usable: impl Fn(&str) -> bool) -> Option<Refusal> {
        let refusal = check::refusal(self.kind, self.setup(), is_usable);
        self.is_checked = refusal.is_none();
        refusal
    }

    fn setup(&self) -> &Value {
        if self.kind.has_backup_inside() { self.known.get("backup").unwrap_or(&self.known) } else { &self.known }
    }

    pub fn known(&self) -> Option<&Value> {
        self.is_checked.then_some(&self.known)
    }

    pub fn entries(&self, list: usize) -> Option<&Names> {
        self.lists.get(list).filter(|_| self.is_checked)
    }

    pub fn written(&self) -> &str {
        self.written.get_or_init(|| {
            let mut file = match &self.saved {
                Some(saved) => keep(self.kind, saved, self.known.clone()),
                None => self.known.clone(),
            };
            if self.kind == Kind::Rules {
                let file = with_dates(self.kind, file, &|date| number::real(&date).map_or(date, |date| Value::Text(iso::write(date))));
                let mut out = String::new();
                write_pretty(&file, 0, &mut out);
                return out;
            }
            if let Some(setup) = setup_mut(self.kind, &mut file) {
                put_entries(setup, &self.lists);
            }
            file.write()
        })
    }

    pub fn fingerprint(&self) -> Option<String> {
        if self.kind == Kind::Rules || !self.is_checked {
            return None;
        }
        let setup = self.setup();
        let omitted: HashMap<&str, &str> = self.omitted().collect();
        let ids = list(setup, "blocklists").iter().map(|list| list.text_at("id").unwrap_or_default());
        let digests = ids.zip(&self.lists).map(|(id, names)| (id.to_owned(), omitted.get(id).map_or_else(|| fingerprint::entries(names), |digest| (*digest).to_owned())));
        Some(fingerprint::setup(setup, &digests.collect()))
    }

    fn omitted(&self) -> impl Iterator<Item = (&str, &str)> {
        list(&self.known, "omittedEntries").as_chunks::<2>().0.iter().filter_map(|[id, digest]| Some((id.text()?, digest.text()?)))
    }

    pub fn left_out(&self) -> Vec<(String, String)> {
        let is_feed = |list: &Value| list.get("source").is_some_and(|source| ["remote", "builtIn"].iter().any(|kind| source.get(kind).is_some()));
        let lists = list(self.setup(), "blocklists").iter().zip(&self.lists).filter(|(list, _)| is_feed(list));
        lists.map(|(list, names)| (list.text_at("id").unwrap_or_default().to_owned(), fingerprint::entries(names))).collect()
    }

    pub fn differing_settings(&self, other: &File) -> Vec<String> {
        fingerprint::differing_settings(self.setup(), other.setup())
    }

    pub fn says_the_same(&self, other: &File) -> bool {
        let bare = |file: &File| {
            let mut value = file.saved.as_ref().map_or_else(|| file.known.clone(), |saved| keep(file.kind, saved, file.known.clone()));
            if let Some(date) = member_mut(&mut value, "exportedAt") {
                *date = Value::Null;
            }
            value.write()
        };
        self.kind == other.kind && bare(self) == bare(other)
    }
}

pub fn header(bytes: &[u8]) -> Option<Value> {
    let members = crate::json::parts::members(std::str::from_utf8(bytes).ok()?)?;
    let members = members.into_iter().filter(|(name, _)| !matches!(name.as_str(), "backup" | "omittedEntries"));
    let members = members.map(|(name, text)| Some((name, Value::read_saved(text.as_bytes())?))).collect::<Option<Vec<_>>>()?;
    crate::saved::archives::header(&Value::Object(members))
}

fn needed_version(file: &Value) -> i64 {
    if list(file, "rules").iter().any(is_narrowed) {
        return 4;
    }
    let has_schedule = |name| list(file, name).iter().any(|item| item.get("scheduleID").is_some());
    if ["rules", "appGroups", "separators"].into_iter().any(has_schedule) {
        3
    } else if file.get("order").is_some() || list(file, "separators").iter().any(|separator| is_on(separator, "isOff")) {
        2
    } else {
        1
    }
}

fn member_mut<'a>(value: &'a mut Value, name: &str) -> Option<&'a mut Value> {
    let Value::Object(members) = value else { return None };
    members.iter_mut().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn setup_mut(kind: Kind, file: &mut Value) -> Option<&mut Value> {
    if kind.has_backup_inside() { member_mut(file, "backup") } else { Some(file) }
}

fn lists_mut(setup: &mut Value) -> &mut [Value] {
    match member_mut(setup, "blocklists") {
        Some(Value::List(lists)) => lists,
        _ => &mut [],
    }
}

fn take_entries(setup: &mut Value) -> Option<Vec<Names>> {
    let taken = lists_mut(setup).iter_mut().map(|list| {
        let mut names = Names::default();
        match member_mut(list, "entries") {
            None | Some(Value::Null) => {}
            Some(Value::List(entries)) => {
                let entries = std::mem::take(entries);
                names.reserve(entries.len(), 0);
                for entry in entries {
                    let (kind, text) = crate::blocklist::entry(entry.text()?)?;
                    names.add(text.as_bytes(), kind);
                }
                names.shrink();
            }
            Some(_) => return None,
        }
        Some(names)
    });
    taken.collect()
}

fn from_iso(date: Value) -> Value {
    if date == Value::Null { date } else { date.text().and_then(iso::read).map_or(Value::List(Vec::new()), number::written) }
}

fn take_section_schedules(file: &mut Value) {
    if let Some(Value::List(rules)) = member_mut(file, "rules") {
        for rule in rules {
            if let Value::Object(members) = rule {
                members.retain(|(name, _)| name != "sectionScheduleID");
            }
        }
    }
}

fn put_entries(setup: &mut Value, lists: &[Names]) {
    for (list, names) in lists_mut(setup).iter_mut().zip(lists).filter(|(_, names)| !names.is_empty()) {
        let mut text = String::from("[");
        for (entry, _) in (0..names.len()).filter_map(|index| names.get(index)) {
            if text.len() > 1 {
                text.push(',');
            }
            crate::json::write_text(&String::from_utf8_lossy(entry), &mut text);
        }
        text.push(']');
        if let Some(entries) = member_mut(list, "entries") {
            *entries = Value::Raw(text);
        }
    }
}

pub(crate) fn write_pretty(value: &Value, depth: usize, out: &mut String) {
    let line = |depth: usize, out: &mut String| {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", depth));
    };
    let inner = depth.saturating_add(1);
    let item = |index: usize, name: Option<&str>, value: &Value, out: &mut String| {
        if index > 0 {
            out.push(',');
        }
        line(inner, out);
        if let Some(name) = name {
            out.push_str(&Value::from(name).write_with_slashes());
            out.push_str(" : ");
        }
        write_pretty(value, inner, out);
    };
    let end = match value {
        Value::List(items) => {
            out.push('[');
            items.iter().enumerate().for_each(|(index, value)| item(index, None, value, out));
            (items.is_empty(), ']')
        }
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            members.iter().enumerate().for_each(|(index, (name, value))| item(index, Some(name), value, out));
            (members.is_empty(), '}')
        }
        value => return out.push_str(&value.write_with_slashes()),
    };
    if end.0 {
        out.push('\n');
    }
    line(depth, out);
    out.push(end.1);
}

#[cfg(test)]
mod tests;
