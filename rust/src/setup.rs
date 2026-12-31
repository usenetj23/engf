
use crate::dns::lowered;
use crate::archives::check::{is_host_group, MOST_ENTRIES};
use crate::filter::check::MOST_PATTERNS_IN_ALL;
use crate::filter::objects::{fault, ports, servers, MOST_PATTERNS};
use crate::json::Value;
use crate::saved::number::real;
use crate::saved::text::{id, trimmed};
use crate::saved::{keep, read, Form, Model};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

mod groups;
mod history;
mod order;
mod rules;
use history::History;
use order::{Layout, Reading};
pub use rules::matches;

const MOST_PORT_ENTRIES: usize = 1_000;
const MOST_ITEMS: usize = 10_000;
const LONGEST_NAME: usize = 1_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Schedules,
    PortGroups,
    AppGroups,
    HostGroups,
    Rules,
    Groups,
    Profiles,
    Separators,
}

impl Kind {
    pub const ALL: [Kind; 8] = [Kind::Schedules, Kind::PortGroups, Kind::AppGroups, Kind::HostGroups, Kind::Rules, Kind::Groups, Kind::Profiles, Kind::Separators];

    pub fn numbered(number: u8) -> Option<Kind> {
        Kind::ALL.get(usize::from(number)).copied()
    }

    fn named(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Schedules => "schedules",
            Kind::PortGroups => "portGroups",
            Kind::AppGroups => "appGroups",
            Kind::HostGroups => "hostGroups",
            Kind::Rules => "rules",
            Kind::Groups => "groups",
            Kind::Profiles => "profiles",
            Kind::Separators => "separators",
        }
    }

    fn model(self) -> Model {
        match self {
            Kind::Schedules => Model::Schedule,
            Kind::PortGroups => Model::PortGroup,
            Kind::AppGroups => Model::AppGroup,
            Kind::HostGroups => Model::HostGroup,
            Kind::Rules => Model::Rule,
            Kind::Groups => Model::RuleGroup,
            Kind::Profiles => Model::Profile,
            Kind::Separators => Model::RuleSeparator,
        }
    }

    fn is_one_setting(self) -> bool {
        !matches!(self, Kind::AppGroups | Kind::Rules | Kind::Groups | Kind::Profiles)
    }

    fn waits_here(self) -> bool {
        !matches!(self, Kind::Rules | Kind::Groups | Kind::Profiles | Kind::Separators)
    }

    fn cleaned(self, item: Value) -> Value {
        if self == Kind::PortGroups { with(item, "entries", |entries| cleaned_ports(&entries)) } else { item }
    }

    fn edited(self, item: Value) -> Value {
        if self != Kind::AppGroups {
            return item;
        }
        with(item, "members", |members| match members {
            Value::List(members) => Value::List(members.into_iter().map(|member| without(member, "pinnedHash")).collect()),
            other => other,
        })
    }

    fn decides(self, saved: &Value) -> Value {
        let saved = without(saved.clone(), "name");
        match self {
            Kind::PortGroups => self.cleaned(saved),
            Kind::HostGroups => written_alike(saved),
            _ => saved,
        }
    }
}

fn cleaned_ports(entries: &Value) -> Value {
    let mut seen = HashSet::new();
    let texts = entries.list().iter().filter_map(|entry| Some(lowered(&trimmed(entry.text()?)?).to_string()));
    Value::List(
        texts
            .filter(|entry| !ports(entry).is_empty() && seen.insert(entry.clone()))
            .take(MOST_PORT_ENTRIES)
            .map(|entry| Value::from(entry.as_str()))
            .collect(),
    )
}

fn holds_several(host_group: &Value) -> bool {
    matches!(host_group.text_at("kind"), Some("group" | "application"))
}

fn written_alike(host_group: Value) -> Value {
    let is_application = host_group.text_at("kind") == Some("application");
    let each_once = |entries: &Value| {
        let mut seen = HashSet::new();
        let texts = entries.list().iter().filter_map(|entry| Some(lowered(&trimmed(entry.text()?)?).to_string()));
        Value::List(texts.filter(|entry| seen.insert(entry.clone())).map(|entry| Value::from(entry.as_str())).collect())
    };
    let item = if holds_several(&host_group) { with(host_group, "entries", |entries| each_once(&entries)) } else { host_group };
    let item = with(item, "ports", |entries| if is_application { each_once(&entries) } else { Value::List(Vec::new()) });
    let item = if is_application { item } else { without(item, "patterns") };
    ["ports", "patterns"].into_iter().fold(item, |item, name| if item.get(name).is_some_and(|list| list.list().is_empty()) { without(item, name) } else { item })
}

fn tidied(host_group: Value, room: usize) -> Value {
    let (is_several, is_application) = (holds_several(&host_group), host_group.text_at("kind") == Some("application"));
    let item = if is_several { with(host_group, "entries", |entries| cleaned_servers(&entries)) } else { host_group };
    let item = with(item, "ports", |entries| if is_application { cleaned_ports(&entries) } else { Value::List(Vec::new()) });
    let item = with(item, "patterns", |patterns| if is_application { cleaned_patterns(&patterns, room) } else { Value::List(Vec::new()) });
    ["ports", "patterns"].into_iter().fold(item, |item, name| if item.get(name).is_some_and(|list| list.list().is_empty()) { without(item, name) } else { item })
}

fn cleaned_servers(entries: &Value) -> Value {
    let mut seen = HashSet::new();
    let texts = entries.list().iter().filter_map(|entry| Some(lowered(&trimmed(entry.text()?)?).to_string()));
    let valid = texts.filter(|entry| !servers(entry).is_empty() && seen.insert(entry.clone())).take(MOST_ENTRIES);
    Value::List(valid.map(|entry| Value::from(entry.as_str())).collect())
}

fn cleaned_patterns(patterns: &Value, room: usize) -> Value {
    let mut kept: Vec<Value> = Vec::new();
    for pattern in patterns.list() {
        if kept.len() < room.min(MOST_PATTERNS) && fault(pattern).is_none() && !kept.contains(pattern) {
            kept.push(pattern.clone());
        }
    }
    Value::List(kept)
}

fn with(item: Value, name: &str, change: impl Fn(Value) -> Value) -> Value {
    let Value::Object(members) = item else { return item };
    Value::Object(members.into_iter().map(|(member, value)| if member == name { (member, change(value)) } else { (member, value) }).collect())
}

fn without(item: Value, name: &str) -> Value {
    let Value::Object(members) = item else { return item };
    Value::Object(members.into_iter().filter(|(member, _)| member != name).collect())
}

#[derive(Clone)]
struct Item {
    id: String,
    shown: Option<Arc<Value>>,
    saved: Arc<Value>,
}

impl Item {
    fn loaded(kind: Kind, saved: &Value, form: Form) -> Item {
        let own_id = saved.text_at("id").and_then(id).unwrap_or_default();
        match read(kind.model(), saved, form) {
            Some(shown) => Item::new(own_id, shown.clone(), keep(kind.model(), saved, shown, form)),
            None => Item { id: own_id, shown: None, saved: Arc::new(saved.clone()) },
        }
    }

    fn new(id: String, shown: Value, saved: Value) -> Item {
        let shown = Arc::new(shown);
        let saved = if *shown == saved { Arc::clone(&shown) } else { Arc::new(saved) };
        Item { id, shown: Some(shown), saved }
    }

    fn follows(&self, schedule: &str) -> bool {
        self.shown.as_ref().unwrap_or(&self.saved).text_at("scheduleID").and_then(id).as_deref() == Some(schedule)
    }
}

#[derive(Clone, Default)]
struct List {
    items: Vec<Item>,
    list_since: Option<i64>,
    items_since: BTreeMap<String, i64>,
}

impl List {
    fn shown(&self) -> impl Iterator<Item = (&str, &Arc<Value>)> {
        self.items.iter().filter_map(|item| Some((item.id.as_str(), item.shown.as_ref()?)))
    }

    fn find(&self, id: &str) -> Option<(&Item, &Arc<Value>)> {
        self.items.iter().find_map(|item| Some((item, item.shown.as_ref()?)).filter(|(item, _)| item.id == id))
    }

    fn holds(&self, id: &str) -> bool {
        self.items.iter().any(|item| item.id == id)
    }

    fn is_waiting(&self) -> bool {
        self.list_since.is_some() || !self.items_since.is_empty()
    }

    fn unwritten(&self, kind: Kind) -> Option<Value> {
        if !self.is_waiting() {
            return None;
        }
        let list = |items: Vec<&Item>| Value::List(items.into_iter().map(|item| (*item.saved).clone()).collect());
        if self.list_since.is_some() {
            return Some(Value::object([("kind", kind.name().into()), ("text", list(self.items.iter().collect()).write_with_slashes().as_str().into())]));
        }
        let mut gone = self.items_since.clone();
        let changed: Vec<&Item> = self.items.iter().filter(|item| item.shown.is_some() && gone.remove(&item.id).is_some()).collect();
        let text = |item: &Item| Value::object([("id", item.id.as_str().into()), ("text", item.saved.write_with_slashes().as_str().into())]);
        Some(Value::object([
            ("kind", kind.name().into()),
            ("items", Value::List(changed.into_iter().map(text).collect())),
            ("gone", Value::texts(gone.keys().map(String::as_str))),
        ]))
    }
}

#[derive(Clone, Default)]
struct Lists {
    schedules: List,
    port_groups: List,
    app_groups: List,
    host_groups: List,
    rules: List,
    groups: List,
    profiles: List,
    separators: List,
}

impl Lists {
    fn of(&self, kind: Kind) -> &List {
        match kind {
            Kind::Schedules => &self.schedules,
            Kind::PortGroups => &self.port_groups,
            Kind::AppGroups => &self.app_groups,
            Kind::HostGroups => &self.host_groups,
            Kind::Rules => &self.rules,
            Kind::Groups => &self.groups,
            Kind::Profiles => &self.profiles,
            Kind::Separators => &self.separators,
        }
    }

    fn of_mut(&mut self, kind: Kind) -> &mut List {
        match kind {
            Kind::Schedules => &mut self.schedules,
            Kind::PortGroups => &mut self.port_groups,
            Kind::AppGroups => &mut self.app_groups,
            Kind::HostGroups => &mut self.host_groups,
            Kind::Rules => &mut self.rules,
            Kind::Groups => &mut self.groups,
            Kind::Profiles => &mut self.profiles,
            Kind::Separators => &mut self.separators,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Why {
    Unreadable,
    Missing,
    Present,
    Newer,
    InUse,
    TooMany,
    TooLong,
    Invalid,
}

impl Why {
    fn name(self) -> &'static str {
        match self {
            Why::Unreadable => "unreadable",
            Why::Missing => "missing",
            Why::Present => "present",
            Why::Newer => "newer",
            Why::InUse => "inUse",
            Why::TooMany => "tooMany",
            Why::TooLong => "tooLong",
            Why::Invalid => "invalid",
        }
    }
}

type Refusal = (Why, Option<usize>);

struct Uses {
    rules: i64,
    profiles: i64,
}

impl Uses {
    fn read(kind: Kind, command: &Value) -> Result<Uses, Why> {
        let count = |name| command.get(name).and_then(Value::whole).filter(|count| *count >= 0).ok_or(Why::Unreadable);
        Ok(Uses { rules: count("rules")?, profiles: if kind == Kind::Schedules { count("profiles")? } else { 0 } })
    }

    fn is_none(&self) -> bool {
        self.rules == 0 && self.profiles == 0
    }
}

struct Draft {
    lists: Lists,
    form: Form,
    loosening: Vec<usize>,
    also: Vec<Value>,
    built_in: Arc<HashSet<String>>,
    left: Vec<Value>,
    layout: Layout,
    reading: Option<Reading>,
    history: Arc<History>,
}

fn ids(command: &Value, name: &str) -> Result<Vec<String>, Why> {
    let Some(Value::List(ids)) = command.get(name) else { return Err(Why::Unreadable) };
    ids.iter().map(|own_id| own_id.text().and_then(id).ok_or(Why::Unreadable)).collect()
}

impl Draft {
    fn run(&mut self, place: usize, command: &Value) -> Result<(), Refusal> {
        let whole = |why| (why, None);
        let name = command.text_at("kind").ok_or((Why::Unreadable, None))?;
        let loosens = if name == "order" {
            self.run_on_order(command).map_err(whole)?
        } else if name == "history" {
            self.run_on_history(command)?
        } else {
            match Kind::named(name).ok_or((Why::Unreadable, None))? {
                Kind::Rules => self.run_on_rules(command)?,
                Kind::Groups => self.run_on_groups(command)?,
                Kind::Profiles => self.run_on_profiles(command)?,
                Kind::Separators => self.run_on_separators(command)?,
                kind => self.run_on_objects(kind, command)?,
            }
        };
        if loosens {
            self.loosening.push(place);
        }
        Ok(())
    }

    fn run_on_objects(&mut self, kind: Kind, command: &Value) -> Result<bool, Refusal> {
        let items = || match command.get("items") {
            Some(Value::List(items)) => Ok(items.as_slice()),
            _ => Err((Why::Unreadable, None)),
        };
        let loosens = match command.text_at("do") {
            Some("add") => self.add(kind, command, true).map_err(|why| (why, None))?,
            Some("addMissing") => {
                let mut loosens = false;
                for (number, entry) in items()?.iter().enumerate() {
                    loosens |= self.add(kind, entry, false).map_err(|why| (why, Some(number)))?;
                }
                loosens
            }
            Some("change") => self.change(kind, command).map_err(|why| (why, None))?,
            Some("delete") => self.delete(kind, command).map_err(|why| (why, None))?,
            Some("replace") => self.replace(kind, items()?)?,
            _ => return Err((Why::Unreadable, None)),
        };
        Ok(loosens)
    }

    fn places(&self, kind: Kind) -> HashMap<String, usize> {
        let items = self.lists.of(kind).items.iter().enumerate().rev();
        items.filter(|(_, item)| item.shown.is_some()).map(|(place, item)| (item.id.clone(), place)).collect()
    }

    fn item(&self, kind: Kind, former: Option<&Item>, given: &Value) -> Result<Item, Why> {
        let (own_id, new) = self.read(kind, given)?;
        Ok(self.merged(kind, former, given, own_id, new))
    }

    fn append_item(&mut self, kind: Kind, command: &Value) -> Result<String, Why> {
        let given = command.get("item").ok_or(Why::Unreadable)?;
        let (own_id, new) = self.read_named(kind, given)?;
        let list = self.lists.of(kind);
        if list.holds(&own_id) {
            return Err(Why::Present);
        }
        if list.items.len() >= MOST_ITEMS {
            return Err(Why::TooMany);
        }
        let item = self.merged(kind, None, given, own_id.clone(), new);
        self.lists.of_mut(kind).items.push(item);
        Ok(own_id)
    }

    fn put(&mut self, kind: Kind, command: &Value) -> Result<(), Refusal> {
        let whole = |why| (why, None);
        let Some(Value::List(given)) = command.get("items") else { return Err((Why::Unreadable, None)) };
        let gone: HashSet<String> = ids(command, "gone").map_err(whole)?.into_iter().collect();
        self.lists.of_mut(kind).items.retain(|item| item.shown.is_none() || !gone.contains(&item.id));
        let mut places = self.places(kind);
        for (at, given) in given.iter().enumerate() {
            let own_id = given.text_at("id").and_then(id).ok_or((Why::Unreadable, Some(at)))?;
            if let Some(place) = places.get(&own_id) {
                let item = self.item(kind, self.lists.of(kind).items.get(*place), given).map_err(|why| (why, Some(at)))?;
                if let Some(former) = self.lists.of_mut(kind).items.get_mut(*place) {
                    *former = item;
                }
                continue;
            }
            let item = self.item(kind, None, given).map_err(|why| (why, Some(at)))?;
            places.insert(own_id, self.lists.of_mut(kind).items.len());
            self.lists.of_mut(kind).items.push(item);
        }
        if command.get("order").is_none() {
            return Ok(());
        }
        let order = ids(command, "order").map_err(whole)?;
        let place: HashMap<&str, usize> = order.iter().enumerate().map(|(place, own_id)| (own_id.as_str(), place)).collect();
        if place.len() != places.len() || places.keys().any(|own_id| !place.contains_key(own_id.as_str())) {
            return Err(whole(Why::Missing));
        }
        self.lists.of_mut(kind).items.sort_by_key(|item| place.get(item.id.as_str()).copied());
        Ok(())
    }

    fn read(&self, kind: Kind, item: &Value) -> Result<(String, Value), Why> {
        let item = read(kind.model(), item, self.form).map(|item| kind.cleaned(item)).ok_or(Why::Unreadable)?;
        let own_id = item.text_at("id").ok_or(Why::Unreadable)?.to_owned();
        Ok((own_id, item))
    }

    fn read_named(&self, kind: Kind, item: &Value) -> Result<(String, Value), Why> {
        let (own_id, item) = self.read(kind, item)?;
        let is_long = |name: &str| name.chars().nth(LONGEST_NAME).is_some();
        let name = item.text_at("name");
        let had = self.lists.of(kind).find(&own_id).is_some_and(|(_, shown)| shown.text_at("name") == name);
        if !had && name.is_some_and(is_long) {
            return Err(Why::TooLong);
        }
        Ok((own_id, item))
    }

    fn merged(&self, kind: Kind, former: Option<&Item>, given: &Value, own_id: String, new: Value) -> Item {
        let given = keep(kind.model(), given, new.clone(), self.form);
        let saved = former.map_or_else(|| given.clone(), |former| keep(kind.model(), &former.saved, given.clone(), self.form));
        Item::new(own_id, new, saved)
    }

    fn room_for_patterns(&self, own_id: &str) -> usize {
        let others = self.lists.host_groups.shown().filter(|(id, _)| *id != own_id);
        let taken = others.filter_map(|(_, item)| item.get("patterns")).fold(0_usize, |sum, patterns| sum.saturating_add(patterns.list().len()));
        MOST_PATTERNS_IN_ALL.saturating_sub(taken)
    }

    fn add(&mut self, kind: Kind, command: &Value, is_new: bool) -> Result<bool, Why> {
        let given = command.get("item").ok_or(Why::Unreadable)?;
        let (own_id, item) = self.read_named(kind, given)?;
        let uses = Uses::read(kind, command)?;
        let list = self.lists.of(kind);
        if list.holds(&own_id) {
            return if is_new { Err(Why::Present) } else { Ok(false) };
        }
        if list.items.len() >= MOST_ITEMS {
            return Err(Why::TooMany);
        }
        let item = match kind {
            Kind::HostGroups if is_new => {
                let most = if holds_several(&item) { usize::MAX } else { 1 };
                let item = with(item, "entries", |entries| Value::List(entries.list().iter().take(most).cloned().collect()));
                tidied(item, self.room_for_patterns(&own_id))
            }
            _ if is_new => kind.edited(item),
            _ => item,
        };
        let is_tagged = item.get("tags").is_some_and(|tags| !tags.list().is_empty());
        let is_followed = kind == Kind::Schedules && self.is_followed(&own_id);
        let item = self.merged(kind, None, given, own_id, item);
        self.lists.of_mut(kind).items.push(item);
        Ok(is_tagged || is_followed || !uses.is_none())
    }

    fn is_followed(&self, schedule: &str) -> bool {
        self.lists.app_groups.items.iter().any(|group| group.follows(schedule))
    }

    fn change(&mut self, kind: Kind, command: &Value) -> Result<bool, Why> {
        let given = command.get("item").ok_or(Why::Unreadable)?;
        let (own_id, new) = self.read_named(kind, given)?;
        let list = self.lists.of(kind);
        let Some((former, shown)) = list.find(&own_id) else { return Err(if list.holds(&own_id) { Why::Newer } else { Why::Missing }) };
        let new = if kind == Kind::HostGroups {
            let sort = shown.get("kind").cloned().unwrap_or(Value::Null);
            let new = tidied(with(new, "kind", |_| sort.clone()), self.room_for_patterns(&own_id));
            let is_empty = new.get("entries").is_none_or(|entries| entries.list().is_empty());
            if !holds_several(&new) && !is_empty && !is_host_group(&new) {
                return Err(Why::Invalid);
            }
            new
        } else {
            new
        };
        let is_renamed = shown.text_at("name") != new.text_at("name");
        let is_edited = without((**shown).clone(), "name") != without(new.clone(), "name");
        let new = if is_edited { kind.edited(new) } else { new };
        let item = self.merged(kind, Some(former), given, own_id.clone(), new);
        let loosens = kind.decides(&former.saved) != kind.decides(&item.saved);
        if !loosens && !is_renamed {
            return Ok(false);
        }
        if let Some(place) = self.lists.of_mut(kind).items.iter_mut().find(|item| item.shown.is_some() && item.id == own_id) {
            *place = item;
        }
        Ok(loosens)
    }

    fn delete(&mut self, kind: Kind, command: &Value) -> Result<bool, Why> {
        let own_id = command.text_at("id").and_then(id).ok_or(Why::Unreadable)?;
        let uses = Uses::read(kind, command)?;
        let list = self.lists.of(kind);
        let Some((_, shown)) = list.find(&own_id) else { return Err(if list.holds(&own_id) { Why::Newer } else { Why::Missing }) };
        let is_tagged = shown.get("tags").is_some_and(|tags| !tags.list().is_empty());
        let takes_rules = command.get("takesRules") == Some(&Value::Bool(true)) && kind != Kind::Schedules;
        if kind == Kind::Schedules && self.is_followed(&own_id) || uses.rules > 0 && !takes_rules {
            return Err(Why::InUse);
        }
        if !uses.is_none() {
            self.also.push(Value::object([
                ("kind", kind.name().into()),
                ("id", own_id.as_str().into()),
                ("rules", Value::Whole(uses.rules)),
                ("profiles", Value::Whole(uses.profiles)),
            ]));
        }
        self.lists.of_mut(kind).items.retain(|item| item.shown.is_none() || item.id != own_id);
        Ok(is_tagged || !uses.is_none())
    }

    fn replace(&mut self, kind: Kind, given: &[Value]) -> Result<bool, Refusal> {
        let list = self.lists.of(kind);
        let newer: Vec<(usize, Item)> = list.items.iter().enumerate().filter(|(_, item)| item.shown.is_none()).map(|(place, item)| (place, item.clone())).collect();
        if given.len().saturating_add(newer.len()) > MOST_ITEMS.max(list.items.len()) {
            return Err((Why::TooMany, None));
        }
        let mut taken: HashSet<String> = newer.iter().map(|(_, item)| item.id.clone()).collect();
        let former: HashMap<&str, &Item> = list.items.iter().rev().filter(|item| item.shown.is_some()).map(|item| (item.id.as_str(), item)).collect();
        let mut loosens = false;
        let mut items = Vec::with_capacity(given.len());
        for (number, given) in given.iter().enumerate() {
            let (own_id, new) = self.read(kind, given).map_err(|why| (why, Some(number)))?;
            if newer.iter().any(|(_, item)| item.id == own_id) {
                return Err((Why::Present, Some(number)));
            }
            if !taken.insert(own_id.clone()) {
                loosens = true;
                continue;
            }
            let before = former.get(own_id.as_str()).copied();
            let item = self.merged(kind, before, given, own_id, new);
            loosens |= before.is_none_or(|before| kind.decides(&before.saved) != kind.decides(&item.saved));
            items.push(item);
        }
        loosens |= former.keys().any(|own_id| !taken.contains(*own_id));
        for (place, item) in newer {
            items.insert(place.min(items.len()), item);
        }
        self.lists.of_mut(kind).items = items;
        Ok(loosens)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Loaded {
    Done,
    Unreadable,
    Waiting,
}

#[derive(Default)]
pub struct Setup {
    lists: Lists,
    revision: i64,
    handed_out: i64,
    built_in: Arc<HashSet<String>>,
    layout: Layout,
    history: Arc<History>,
}

impl Setup {
    pub fn revision(&self) -> i64 {
        self.revision
    }

    pub fn load(&mut self, kind: Kind, saved: &[u8], now: f64) -> Loaded {
        if self.lists.of(kind).is_waiting() {
            return Loaded::Waiting;
        }
        let Some(Value::List(saved)) = Value::read_saved(saved) else { return Loaded::Unreadable };
        let items = saved.iter().map(|item| Item::loaded(kind, item, form(now))).collect();
        *self.lists.of_mut(kind) = List { items, ..List::default() };
        self.revision = self.revision.saturating_add(1);
        Loaded::Done
    }

    pub fn run(&mut self, block: &[u8]) -> Value {
        let block = Value::read_saved(block).unwrap_or(Value::Null);
        let now = block.get("now").and_then(real).filter(|now| now.is_finite());
        let (Some(Value::List(commands)), Some(now)) = (block.get("do"), now) else { return answer("refused", [("why", Why::Unreadable.name().into())]) };
        let built_in = Arc::clone(&self.built_in);
        let mut draft = Draft { lists: self.lists.clone(), form: form(now), loosening: Vec::new(), also: Vec::new(), built_in, left: Vec::new(), layout: self.layout.clone(), reading: Reading::read(block.get("reading")), history: Arc::clone(&self.history) };
        for (place, command) in commands.iter().enumerate() {
            if let Err((why, item)) = draft.run(place, command) {
                let item = item.map_or(Value::Null, number);
                return answer("refused", [("why", why.name().into()), ("at", number(place)), ("item", item)]);
            }
        }
        if !draft.loosening.is_empty() && block.get("permitted").and_then(Value::whole) != Some(self.revision) {
            let commands = draft.loosening.into_iter().map(number).collect();
            return answer("question", [("commands", Value::List(commands)), ("permit", Value::Whole(self.revision))]);
        }
        let next = self.revision.saturating_add(1);
        let differences: Vec<Difference> = Kind::ALL.into_iter().map(|kind| Difference::between(kind, self.lists.of(kind), draft.lists.of(kind))).collect();
        for (kind, difference) in Kind::ALL.into_iter().zip(&differences) {
            difference.note(kind, draft.lists.of_mut(kind), next);
        }
        let laid = self.layout.changes(&draft.layout);
        if laid.is_some() || differences.iter().any(Difference::is_any) {
            self.revision = next;
        }
        self.lists = draft.lists;
        self.layout = draft.layout;
        self.history = draft.history;
        let changes: Vec<Value> = differences.into_iter().filter_map(|difference| difference.shown).collect();
        let is_any = Value::Bool(laid.is_some() || !changes.is_empty());
        let changes = if block.get("isShown") == Some(&Value::Bool(true)) { Vec::new() } else { changes };
        answer("done", [("push", is_any), ("changes", Value::List(changes)), ("also", Value::List(draft.also)), ("left", Value::List(draft.left)), ("layout", laid.unwrap_or(Value::Null))])
    }

    pub fn set_built_in(&mut self, ids: HashSet<String>) {
        self.built_in = Arc::new(ids);
    }

    pub fn ended_rules(&self, block: &[u8]) -> Value {
        let block = Value::read_saved(block).unwrap_or(Value::Null);
        rules::ended(&self.lists.rules, &block).map_or_else(|| answer("refused", [("why", Why::Unreadable.name().into())]), |ids| answer("done", [("ids", ids)]))
    }

    pub fn count_matches(&mut self, matches: &HashMap<String, (i64, f64)>) {
        rules::count_matches(&mut self.lists.rules, matches);
    }

    pub fn forget_matches(&mut self) {
        rules::forget_matches(&mut self.lists.rules);
    }

    pub fn unwritten(&mut self) -> Value {
        self.handed_out = self.revision;
        let write = Kind::ALL.into_iter().filter_map(|kind| self.lists.of(kind).unwritten(kind)).collect();
        answer("done", [("write", Value::List(write)), ("revision", Value::Whole(self.revision))])
    }

    pub fn written(&mut self, kind: Kind, revision: i64) {
        if revision > self.handed_out {
            return;
        }
        let list = self.lists.of_mut(kind);
        list.list_since = list.list_since.filter(|since| *since > revision);
        list.items_since.retain(|_, since| *since > revision);
    }

    pub fn state(&self) -> Value {
        let all = Kind::ALL.map(|kind| (kind.name().to_owned(), Value::List(self.lists.of(kind).shown().map(|(_, item)| (**item).clone()).collect())));
        let Value::Object(mut members) = answer("done", [("layout", self.layout.whole())]) else { return Value::Null };
        members.extend(all);
        Value::Object(members)
    }

    pub fn is_shown_as(&self, kind: Kind, mirror: &[u8]) -> bool {
        let Some(Value::List(mirror)) = Value::read_saved(mirror) else { return false };
        let mirror = mirror.iter().map(|item| read(kind.model(), item, form(0.0)));
        mirror.eq(self.lists.of(kind).shown().map(|(_, item)| Some((**item).clone())))
    }

    pub fn is_order_shown_as(&self, mirror: &[u8]) -> bool {
        Value::read_saved(mirror).is_some_and(|mirror| self.layout.is_shown_as(&mirror))
    }

    pub fn ordered(&self, block: &[u8]) -> Value {
        let block = Value::read_saved(block).unwrap_or(Value::Null);
        let reading = Reading::read(block.get("reading"));
        let draft = Draft { lists: self.lists.clone(), form: form(0.0), loosening: Vec::new(), also: Vec::new(), built_in: Arc::default(), left: Vec::new(), layout: self.layout.clone(), reading, history: Arc::default() };
        draft.ordered(&block).map_or_else(|why| answer("refused", [("why", why.name().into())]), |order| answer("done", [("ids", Value::texts(order.iter().map(String::as_str)))]))
    }

    pub fn history(&mut self, block: &[u8]) -> Value {
        let block = Value::read_saved(block).unwrap_or(Value::Null);
        let found = Arc::make_mut(&mut self.history).run(&block, &self.lists, self.layout.order.as_ref());
        let Some(members) = found else { return answer("refused", [("why", Why::Missing.name().into())]) };
        let known = members.into_iter().filter(|(_, value)| *value != Value::Null).map(|(name, value)| (name.to_owned(), value));
        Value::Object(std::iter::once(("result".to_owned(), "done".into())).chain(known).collect())
    }

    pub fn count(&self, kind: Kind) -> usize {
        self.lists.of(kind).shown().count()
    }
}

fn answer<const N: usize>(result: &str, more: [(&str, Value); N]) -> Value {
    let all = [("result", result.into())].into_iter().chain(more).filter(|(_, value)| *value != Value::Null);
    Value::Object(all.map(|(name, value)| (name.to_owned(), value)).collect())
}

fn form(now: f64) -> Form {
    Form { since_1970: false, now }
}

fn number(number: usize) -> Value {
    Value::Whole(i64::try_from(number).unwrap_or(i64::MAX))
}

struct Difference {
    shown: Option<Value>,
    saved: Vec<String>,
    is_moved: bool,
}

impl Difference {
    fn between(kind: Kind, before: &List, after: &List) -> Difference {
        if before.items.len() == after.items.len() && before.items.iter().zip(&after.items).all(|(one, other)| Arc::ptr_eq(&one.saved, &other.saved)) {
            return Difference { shown: None, saved: Vec::new(), is_moved: false };
        }
        let by_id = |list: &List| -> HashMap<String, Item> {
            list.items.iter().rev().filter(|item| item.shown.is_some()).map(|item| (item.id.clone(), item.clone())).collect()
        };
        let (former, present) = (by_id(before), by_id(after));
        let is_same = |a: &Arc<Value>, b: &Arc<Value>| Arc::ptr_eq(a, b) || a == b;
        let mut order: Vec<&str> = before.shown().map(|(own_id, _)| own_id).filter(|own_id| present.contains_key(*own_id)).collect();
        let mut gone: Vec<&str> = former.keys().filter(|own_id| !present.contains_key(*own_id)).map(String::as_str).collect();
        gone.sort_unstable();
        let mut saved: Vec<String> = gone.iter().map(|own_id| (*own_id).to_owned()).collect();
        let (mut items, mut seen) = (Vec::new(), HashSet::new());
        for item in &after.items {
            let Some(shown) = item.shown.as_ref().filter(|_| seen.insert(item.id.as_str())) else { continue };
            let former = former.get(&item.id);
            if former.is_none() {
                order.push(&item.id);
            }
            if former.is_none_or(|former| !is_same(&former.saved, &item.saved)) {
                saved.push(item.id.clone());
            }
            if former.and_then(|former| former.shown.as_ref()).is_none_or(|former| !is_same(former, shown)) {
                items.push((**shown).clone());
            }
        }
        let is_moved = !after.shown().map(|(own_id, _)| own_id).eq(order.iter().copied());
        let mut shown = vec![("kind", kind.name().into()), ("gone", Value::texts(gone.iter().copied())), ("items", Value::List(items))];
        let is_shown = is_moved || shown.iter().any(|(_, value): &(&str, Value)| !value.list().is_empty());
        if is_moved {
            shown.push(("order", Value::texts(after.shown().map(|(own_id, _)| own_id))));
        }
        let shown = is_shown.then(|| Value::Object(shown.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()));
        Difference { shown, saved, is_moved }
    }

    fn is_any(&self) -> bool {
        self.shown.is_some() || !self.saved.is_empty()
    }

    fn note(&self, kind: Kind, list: &mut List, revision: i64) {
        if !kind.waits_here() {
            return;
        }
        if !kind.is_one_setting() {
            list.items_since.extend(self.saved.iter().map(|own_id| (own_id.clone(), revision)));
        } else if self.is_moved || !self.saved.is_empty() {
            list.list_since = Some(revision);
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod rules_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod history_tests;
