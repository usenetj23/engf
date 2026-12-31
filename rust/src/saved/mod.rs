
pub mod archives;
pub mod custom_rules;
mod detection;
pub mod differs;
mod filter;
pub mod listed;
mod listing;
mod models;
pub mod one_by_one;
pub mod offered;
mod ordered;
pub mod packed;
pub(crate) mod number;
pub mod restore;
pub mod restored_rules;
pub mod review;
pub mod settings;
mod settings_values;
pub(crate) mod text;
mod url;
pub mod weakened;

use crate::archives::iso;
use crate::json::Value;
use number::{date, exact, real};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub use filter::{content, content_outline};
pub use models::{early_feed_key, is_narrowed, Model};
pub(crate) use models::NARROWED;
pub use ordered::ordered;

#[derive(Clone, Copy)]
pub struct Form {
    pub since_1970: bool,
    pub now: f64,
}

type Members = Vec<(String, Value)>;

fn sorted(mut members: Members) -> Members {
    members.sort_by(|a, b| a.0.cmp(&b.0));
    members
}

#[derive(Clone, Copy)]
pub enum Shape {
    Any,
    Text(fn(&str) -> Option<String>),
    Word(&'static [&'static str]),
    WordOr(&'static [&'static str], &'static str),
    Flag,
    Whole(i128, i128),
    Real,
    Date,
    List(&'static Shape),
    Readable(&'static Shape),
    Map,
    Named(&'static Shape),
    Items(&'static Shape),
    Stamp,
    Set(&'static Shape),
    Entries,
    Pairs(&'static Shape, &'static Shape),
    Object(&'static [Field]),
    One(&'static [Field]),
    Case(&'static [Case]),
    FirstCase(&'static [Case]),
    Kind(&'static [Case], Otherwise),
    Then(&'static Shape, fn(&Value, Value) -> Option<Value>),
}

#[derive(Clone, Copy, PartialEq)]
pub enum Otherwise {
    Refused,
    Bare,
    WithValue,
}

#[derive(Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    shape: Shape,
    need: Need,
    is_detail: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Need {
    Must,
    Or(&'static str),
    OrNow,
    Fallback(&'static str),
    Fixed(&'static str),
    Maybe,
    Loose,
    Blank(&'static str),
    Gone,
}

#[derive(Clone, Copy)]
pub struct Outline(Inside);

#[derive(Clone, Copy)]
enum Inside {
    Shape(&'static Shape),
    Fields(&'static [Field]),
}

static TEXT: Shape = Shape::Word(&[]);

impl Outline {
    pub fn is_single(self) -> bool {
        matches!(self.plain(), Inside::Shape(Shape::Text(_) | Shape::Word(_) | Shape::WordOr(..) | Shape::Flag | Shape::Whole(..) | Shape::Real | Shape::Date | Shape::Stamp))
    }

    pub fn is_entries(self) -> bool {
        matches!(self.plain(), Inside::Shape(Shape::Entries))
    }

    pub fn member(self, name: &str) -> Option<Self> {
        let field = |fields: &'static [Field]| fields.iter().find(|field| field.name == name).map(|field| Outline(Inside::Shape(&field.shape)));
        match self.plain() {
            Inside::Fields(fields) => field(fields),
            Inside::Shape(Shape::Object(fields) | Shape::One(fields)) => field(fields),
            Inside::Shape(Shape::Case(cases) | Shape::FirstCase(cases)) => cases.iter().find(|case| case.name == name).map(|case| Outline(Inside::Fields(case.fields))),
            Inside::Shape(Shape::Kind(cases, _)) => match name {
                "kind" | "value" => Some(Outline(Inside::Shape(&TEXT))),
                _ => cases.iter().find_map(|case| field(case.fields)),
            },
            Inside::Shape(Shape::Any) => Some(self),
            Inside::Shape(Shape::Map) => Some(Outline(Inside::Shape(&TEXT))),
            Inside::Shape(Shape::Named(item)) => Some(Outline(Inside::Shape(item))),
            Inside::Shape(_) => None,
        }
    }

    pub fn item(self, place: usize) -> Option<Self> {
        let Inside::Shape(shape) = self.plain() else { return None };
        match shape {
            Shape::List(item) | Shape::Items(item) | Shape::Readable(item) | Shape::Set(item) => Some(Outline(Inside::Shape(item))),
            Shape::Pairs(key, item) => Some(Outline(Inside::Shape(if place & 1 == 0 { key } else { item }))),
            Shape::Any => Some(self),
            _ => None,
        }
    }

    fn plain(self) -> Inside {
        let mut inside = self.0;
        while let Inside::Shape(Shape::Then(shape, _)) = inside {
            inside = Inside::Shape(shape);
        }
        inside
    }
}

#[derive(Clone, Copy)]
pub struct Case {
    name: &'static str,
    written: &'static str,
    fields: &'static [Field],
}

pub fn read(model: Model, saved: &Value, form: Form) -> Option<Value> {
    model.shape().read(saved, form)
}

pub fn keep(model: Model, saved: &Value, new: Value, form: Form) -> Value {
    if saved.text_at("id").and_then(text::id).as_deref() != new.text_at("id") {
        return new;
    }
    model.shape().keep(saved, new, form)
}

impl Shape {
    fn read(&self, value: &Value, form: Form) -> Option<Value> {
        match self {
            Shape::Any => Some(value.clone()),
            Shape::Text(check) => check(value.text()?).map(Value::Text),
            Shape::Word(words) => value.text().filter(|text| words.contains(text)).map(Value::from),
            Shape::WordOr(words, last) => value.text().map(|text| Value::from(if words.contains(&text) { text } else { last })),
            Shape::Flag => matches!(value, Value::Bool(_)).then(|| value.clone()),
            Shape::Whole(low, high) => exact(value).filter(|number| (low..=high).contains(&number)).map(number::whole),
            Shape::Real => real(value).map(number::written),
            Shape::Date => date(real(value)?, form).map(number::written),
            Shape::Stamp => iso::read(value.text()?).map(|time| Value::Text(iso::write(time))),
            Shape::List(item) | Shape::Items(item) => value.items()?.iter().map(|value| item.read(value, form)).collect::<Option<_>>().map(Value::List),
            Shape::Readable(item) => Some(Value::List(value.items()?.iter().filter_map(|value| item.read(value, form)).collect())),
            Shape::Map => read_named(&models::ANY, value, form),
            Shape::Named(item) => read_named(item, value, form),
            Shape::Set(item) => {
                let mut items = value.items()?.iter().map(|value| item.read(value, form)).collect::<Option<Vec<_>>>()?;
                items.sort_by_cached_key(|item| (exact(item), item.write()));
                items.dedup();
                Some(Value::List(items))
            }
            Shape::Entries if value.entry_list().is_some() => Some(value.clone()),
            Shape::Entries => Shape::List(&Shape::Text(text::entry)).read(value, form),
            Shape::Pairs(key, item) => read_pairs(key, item, value.items()?, form),
            Shape::Object(fields) | Shape::One(fields) => read_fields(fields, value, form).map(Value::Object),
            Shape::Case(cases) => {
                let mut found = found(cases, value)?;
                let (case, inner) = found.next()?;
                found.next().is_none().then(|| case.read(inner, form))?
            }
            Shape::FirstCase(cases) => found(cases, value)?.next().and_then(|(case, inner)| case.read(inner, form)),
            Shape::Kind(cases, otherwise) => read_kind(cases, otherwise, value, form),
            Shape::Then(shape, look) => look(value, shape.read(value, form)?),
        }
    }

    fn has_unknown(&self, value: &Value) -> bool {
        let among = |fields: &[Field], value: &Value, beside: &str| {
            value.members().unwrap_or_default().iter().any(|(name, value)| {
                *value != Value::Null && name != beside && fields.iter().find(|field| field.name == name).is_none_or(|field| field.shape.has_unknown(value))
            })
        };
        match self {
            Shape::Object(fields) | Shape::One(fields) => among(fields, value, ""),
            Shape::Case(cases) | Shape::FirstCase(cases) => value
                .members()
                .unwrap_or_default()
                .iter()
                .any(|(name, inner)| cases.iter().find(|case| case.name == name).is_none_or(|case| among(case.fields, inner, ""))),
            Shape::Kind(cases, _) => {
                value.text_at("kind").and_then(|kind| cases.iter().find(|case| case.name == kind)).is_some_and(|case| among(case.fields, value, "kind"))
            }
            Shape::List(item) | Shape::Items(item) | Shape::Readable(item) | Shape::Set(item) => value.items().unwrap_or_default().iter().any(|value| item.has_unknown(value)),
            Shape::Then(shape, _) => shape.has_unknown(value),
            _ => false,
        }
    }

    fn keep(&self, saved: &Value, new: Value, form: Form) -> Value {
        if self.is_one() && self.read(saved, form).map(|saved| self.essence(&saved)) != Some(self.essence(&new)) {
            return new;
        }
        match (self, saved, new) {
            (Shape::WordOr(words, last), Value::Text(text), new) if !words.contains(&text.as_str()) && new.text() == Some(last) => saved.clone(),
            (Shape::List(item), Value::List(saved), Value::List(new)) => Value::List(item.keep_items(saved, new, form)),
            (Shape::Items(item), Value::List(saved), Value::List(new)) => Value::List(item.keep_own(saved, new, form)),
            (Shape::Named(item), Value::Object(saved), Value::Object(new)) => {
                let before: HashMap<&str, &Value> = saved.iter().rev().map(|(name, value)| (name.as_str(), value)).collect();
                let keep = |(name, new): (String, Value)| match before.get(name.as_str()) {
                    Some(saved) => (name, item.keep(saved, new, form)),
                    None => (name, new),
                };
                Value::Object(new.into_iter().map(keep).collect())
            }
            (Shape::Object(fields) | Shape::One(fields), Value::Object(saved), Value::Object(new)) => Value::Object(keep_fields(fields, saved, new, form)),
            (Shape::Case(cases) | Shape::FirstCase(cases), Value::Object(_), Value::Object(new)) => keep_case(cases, saved, new, form),
            (Shape::Kind(cases, _), Value::Object(members), Value::Object(new)) => {
                let case = saved.text_at("kind").and_then(|kind| cases.iter().find(|case| case.name == kind));
                match case.filter(|case| read_fields(case.fields, saved, form).is_some()) {
                    Some(case) => Value::Object(keep_fields(case.fields, members, new, form)),
                    None => saved.clone(),
                }
            }
            (Shape::Then(Shape::Readable(_), _), saved, new) if self.read(saved, form).as_ref() == Some(&new) => saved.clone(),
            (Shape::Then(shape, _), saved, new) => match shape.keep(saved, new, form) {
                Value::Object(mut kept) if kept.iter().any(|(name, _)| name == NARROWED) => {
                    let is_there = kept.iter().any(|(name, value)| name == "condition" && models::is_unknown(value));
                    kept.retain(|(name, _)| name != NARROWED || !is_there);
                    Value::Object(kept)
                }
                kept => kept,
            },
            (_, _, new) => new,
        }
    }

    fn is_one(&self) -> bool {
        matches!(self, Shape::One(_) | Shape::Case(_) | Shape::FirstCase(_) | Shape::Kind(..))
    }

    fn essence(&self, value: &Value) -> Value {
        let Value::Object(members) = value else { return value.clone() };
        let bare = |fields: &[Field], members: &Members| {
            let essence = |(name, value): &(String, Value)| match fields.iter().find(|field| field.name == name) {
                Some(field) if field.is_detail => None,
                Some(field) => Some((name.clone(), field.shape.essence(value))),
                None => Some((name.clone(), value.clone())),
            };
            Value::Object(members.iter().filter_map(essence).collect())
        };
        match self {
            Shape::One(fields) => bare(fields, members),
            Shape::Kind(cases, _) => {
                let case = value.text_at("kind").and_then(|kind| cases.iter().find(|case| case.name == kind));
                bare(case.map_or(&[], |case| case.fields), members)
            }
            _ => value.clone(),
        }
    }

    fn keep_own(&self, saved: &[Value], new: Vec<Value>, form: Form) -> Vec<Value> {
        let id = |item: &Value| item.text_at("id").and_then(text::id);
        let mut before: HashMap<String, VecDeque<&Value>> = HashMap::new();
        for item in saved {
            if let Some(id) = id(item) {
                before.entry(id).or_default().push_back(item);
            }
        }
        let mut own = |item: &Value| before.get_mut(&id(item)?)?.pop_front();
        new.into_iter()
            .map(|item| match own(&item) {
                Some(saved) => self.keep(saved, item, form),
                None => item,
            })
            .collect()
    }

    fn keep_items(&self, saved: &[Value], new: Vec<Value>, form: Form) -> Vec<Value> {
        if !self.is_one() {
            return new;
        }
        let mut before: HashMap<String, VecDeque<&Value>> = HashMap::new();
        for value in saved {
            if let Some(read) = self.read(value, form) {
                before.entry(self.essence(&read).write()).or_default().push_back(value);
            }
        }
        let names: Vec<String> = new.iter().map(|item| self.essence(item).write()).collect();
        let mut count: HashMap<&str, usize> = HashMap::new();
        for name in &names {
            let count = count.entry(name).or_default();
            *count = count.saturating_add(1);
        }
        before.retain(|name, items| count.get(name.as_str()) == Some(&items.len()));
        new.into_iter()
            .zip(&names)
            .map(|(item, name)| match before.get_mut(name).and_then(VecDeque::pop_front) {
                Some(value) => self.keep(value, item, form),
                None => item,
            })
            .collect()
    }
}

impl Case {
    fn read(&self, inner: &Value, form: Form) -> Option<Value> {
        Some(Value::Object(vec![(self.written.to_owned(), Value::Object(read_fields(self.fields, inner, form)?))]))
    }
}

fn read_named(item: &Shape, value: &Value, form: Form) -> Option<Value> {
    let members = value.members()?.iter().map(|(name, value)| Some((name.clone(), item.read(value, form)?)));
    let mut members = sorted(members.collect::<Option<_>>()?);
    members.dedup_by(|a, b| a.0 == b.0);
    Some(Value::Object(members))
}

fn read_pairs(key: &Shape, item: &Shape, items: &[Value], form: Form) -> Option<Value> {
    let mut pairs = BTreeMap::new();
    for pair in items.chunks(2) {
        let [name, value] = pair else { return None };
        let name = key.read(name, form)?;
        pairs.insert(name.write(), (name, item.read(value, form)?));
    }
    Some(Value::List(pairs.into_values().flat_map(|(name, value)| [name, value]).collect()))
}

fn found<'a>(cases: &'static [Case], value: &'a Value) -> Option<impl Iterator<Item = (&'static Case, &'a Value)>> {
    value.is_object().then(|| cases.iter().filter_map(|case| value.get(case.name).map(|inner| (case, inner))))
}

impl Field {
    fn is_unread(&self, saved: &Value, new: &Value, form: Form) -> bool {
        let Need::Fallback(value) = self.need else { return false };
        let default = Value::read_saved(value.as_bytes()).and_then(|value| self.shape.read(&value, form));
        *saved != Value::Null && default.as_ref() == Some(new) && self.shape.read(saved, form).is_none()
    }
}

fn read_fields(fields: &[Field], value: &Value, form: Form) -> Option<Members> {
    let mut read = Vec::with_capacity(fields.len());
    if !value.is_object() {
        return None;
    }
    for field in fields {
        let saved = value.get(field.name).filter(|value| **value != Value::Null).map(|value| field.shape.read(value, form));
        let value = match (&field.need, saved) {
            (Need::Gone, Some(Some(_))) | (Need::Loose, Some(None)) => None,
            (Need::Fixed(value), _) => Some(Value::read_saved(value.as_bytes())?),
            (Need::Fallback(value), None | Some(None)) => Some(field.shape.read(&Value::read_saved(value.as_bytes())?, form)?),
            (Need::Blank(blank), Some(Some(value))) => Some(value).filter(|value| Value::read_saved(blank.as_bytes()).as_ref() != Some(value)),
            (_, Some(value)) => Some(value?),
            (Need::Must, None) => return None,
            (Need::Or(other), None) => Some(Value::read_saved(other.as_bytes())?),
            (Need::OrNow, None) => Some(number::written(form.now)),
            (Need::Maybe | Need::Loose | Need::Blank(_) | Need::Gone, None) => None,
        };
        read.extend(value.map(|value| (field.name.to_owned(), value)));
    }
    Some(sorted(read))
}

fn keep_fields(fields: &[Field], saved: &Members, new: Members, form: Form) -> Members {
    let mut before: HashMap<&str, &Value> = saved.iter().map(|(name, value)| (name.as_str(), value)).collect();
    let mut kept: Members = Vec::with_capacity(new.len());
    for (name, value) in new {
        let field = fields.iter().find(|field| field.name == name);
        let value = match (before.remove(name.as_str()), field) {
            (Some(saved), Some(field)) if field.is_unread(saved, &value, form) => saved.clone(),
            (Some(saved), Some(field)) => field.shape.keep(saved, value, form),
            _ => value,
        };
        kept.push((name, value));
    }
    let known: HashMap<&str, &Field> = fields.iter().map(|field| (field.name, field)).collect();
    let is_kept = |name: &str, value: &Value| match known.get(name) {
        None => true,
        Some(field) => field.need == Need::Loose && *value != Value::Null && field.shape.read(value, form).is_none(),
    };
    kept.extend(saved.iter().filter(|(name, value)| before.contains_key(name.as_str()) && is_kept(name, value)).cloned());
    sorted(kept)
}

fn keep_case(cases: &'static [Case], saved: &Value, new: Members, form: Form) -> Value {
    let names: HashSet<&str> = cases.iter().map(|case| case.name).collect();
    let Some((case, inner)) = found(cases, saved).and_then(|mut found| found.next()) else { return Value::Object(new) };
    let keep = |(name, value)| match (inner, value) {
        (Value::Object(inner), Value::Object(fields)) => (name, Value::Object(keep_fields(case.fields, inner, fields, form))),
        (_, value) => (name, value),
    };
    let more = saved.members().unwrap_or_default().iter().filter(|(name, _)| !names.contains(name.as_str())).cloned();
    Value::Object(sorted(new.into_iter().map(keep).chain(more).collect()))
}

fn read_kind(cases: &'static [Case], otherwise: &Otherwise, value: &Value, form: Form) -> Option<Value> {
    let kind = value.text_at("kind");
    let read = kind.and_then(|kind| {
        let case = cases.iter().find(|case| case.name == kind)?;
        let mut fields = read_fields(case.fields, value, form)?;
        fields.push(("kind".to_owned(), kind.into()));
        Some(Value::Object(sorted(fields)))
    });
    if read.is_some() || *otherwise == Otherwise::Refused {
        return read;
    }
    let bare = ("kind", Value::from(kind.unwrap_or_default()));
    if *otherwise == Otherwise::Bare {
        return Some(Value::object([bare]));
    }
    let is_known = cases.iter().any(|case| Some(case.name) == kind);
    match value.get("value").filter(|value| **value != Value::Null) {
        _ if is_known || kind.is_none() => None,
        Some(text) => Some(Value::object([bare, ("value", Value::from(text.text()?))])),
        None => Some(Value::object([bare])),
    }
}

#[cfg(test)]
mod one_by_one_tests;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod tests;
