
use super::models::{field, ANY, APP_GROUP, BLOCKLIST, HOST_GROUP, ID, INT, PORT_GROUP, PROFILE, RULE, RULE_GROUP, SCHEDULE};
use super::settings::SHAPE;
use super::text::id;
use super::Need::{Maybe, Must};
use super::Shape::{Date, Flag, List, Map, Object, Pairs, Readable, Then, Word, WordOr};
use super::{models::COLORS, Field, Form, Shape};
use crate::json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Backup,
    Rules,
    Snapshot,
    Keyed,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::Backup, Kind::Rules, Kind::Snapshot, Kind::Keyed];

    pub fn numbered(number: u8) -> Option<Kind> {
        Kind::ALL.get(usize::from(number)).copied()
    }

    pub fn has_backup_inside(self) -> bool {
        matches!(self, Kind::Snapshot | Kind::Keyed)
    }

    fn shape(self) -> &'static Shape {
        match self {
            Kind::Backup => &BACKUP,
            Kind::Rules => &RULES,
            Kind::Snapshot => &SNAPSHOT,
            Kind::Keyed => &KEYED,
        }
    }
}

const FORM: Form = Form { since_1970: true, now: 0.0 };

static BACKUP_FIELDS: LazyLock<Vec<Field>> = LazyLock::new(|| {
    vec![
        field("version", Must, INT),
        field("createdAt", Must, Date),
        field("groups", Must, List(&RULE_GROUP)),
        field("rules", Must, List(&RULE)),
        field("appGroups", Must, List(&APP_GROUP)),
        field("profiles", Must, List(&PROFILE)),
        field("blocklists", Must, List(&BLOCKLIST)),
        field("settings", Must, *SHAPE),
        field("values", Must, Map),
    ]
});
static BACKUP: LazyLock<Shape> = LazyLock::new(|| Object(&BACKUP_FIELDS));

static HEADER: [Field; 6] = [
    field("id", Must, ID),
    field("name", Must, ANY),
    field("createdAt", Must, Date),
    field("source", Maybe, List(&Word(&["app", "commandLine", "shortcuts", "sync", "restore", "rollback", "quit"]))),
    field("note", Maybe, ANY),
    field("fingerprint", Maybe, ANY),
];

static SNAPSHOT_FIELDS: LazyLock<Vec<Field>> =
    LazyLock::new(|| HEADER.into_iter().chain([field("backup", Must, *BACKUP), field("omittedEntries", Maybe, Pairs(&ID, &ANY))]).collect());
static SNAPSHOT: LazyLock<Shape> = LazyLock::new(|| Object(&SNAPSHOT_FIELDS));

static KEYED_FIELDS: LazyLock<Vec<Field>> =
    LazyLock::new(|| vec![field("backup", Must, *BACKUP), field("feedKeys", Must, Pairs(&ID, &ANY)), field("aiKeys", Maybe, Pairs(&ID, &ANY))]);
static KEYED: LazyLock<Shape> = LazyLock::new(|| Object(&KEYED_FIELDS));

static SEPARATOR: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("color", Must, WordOr(&COLORS, "gray")),
    field("members", Must, List(&ID)),
    field("groups", Must, List(&ID)),
    field("excluded", Must, List(&ID)),
    field("isBelow", Must, Flag),
    field("isOff", Must, Flag),
    field("automatic", Maybe, ANY),
    field("scheduleID", Maybe, ID),
    field("keepsAtBottom", Maybe, Flag),
]);

static TOMBSTONE: Shape = Object(&[field("id", Must, ID), field("at", Must, Date), field("isMerged", Maybe, Flag)]);

static RULES_FIELDS: LazyLock<Vec<Field>> = LazyLock::new(|| {
    vec![
        field("version", Must, INT),
        field("exportedAt", Must, Date),
        field("groups", Must, List(&RULE_GROUP)),
        field("rules", Must, List(&RULE)),
        field("appGroups", Must, List(&APP_GROUP)),
        field("hostGroups", Maybe, List(&HOST_GROUP)),
        field("portGroups", Maybe, List(&PORT_GROUP)),
        field("separators", Maybe, List(&SEPARATOR)),
        field("order", Maybe, List(&ID)),
        field("listNames", Maybe, Map),
        field("schedules", Maybe, List(&SCHEDULE)),
        field("appVersion", Maybe, ANY),
        field("deletedRules", Maybe, List(&TOMBSTONE)),
        field("profiles", Maybe, List(&PROFILE)),
        field("settings", Maybe, *SHAPE),
    ]
});
static RULES: LazyLock<Shape> = LazyLock::new(|| Object(&RULES_FIELDS));

pub fn read(kind: Kind, saved: &Value) -> Option<Value> {
    kind.shape().read(saved, FORM)
}

pub fn header(saved: &Value) -> Option<Value> {
    Object(&HEADER).read(saved, FORM)
}

pub fn keep(kind: Kind, saved: &Value, new: Value) -> Value {
    let new = kind.shape().keep(saved, new, FORM);
    kind.shape().keep_by_id(saved, new)
}

pub fn with_dates(kind: Kind, saved: Value, change: &impl Fn(Value) -> Value) -> Value {
    kind.shape().with_dates(saved, change)
}

impl Shape {
    fn plain(&self) -> &Shape {
        let mut shape = self;
        while let Then(inner, _) = shape {
            shape = inner;
        }
        shape
    }

    fn keep_by_id(&self, saved: &Value, new: Value) -> Value {
        match (self.plain(), saved, new) {
            (Object(fields), Value::Object(_), Value::Object(new)) => {
                let inside = |(name, value): (String, Value)| {
                    let field = fields.iter().find(|field| field.name == name).zip(saved.get(&name));
                    let value = match field {
                        Some((field, saved)) => field.shape.keep_by_id(saved, value),
                        None => value,
                    };
                    (name, value)
                };
                Value::Object(new.into_iter().map(inside).collect())
            }
            (List(item), Value::List(saved), Value::List(new)) if item.has_id() => {
                let own = |value: &Value| value.text_at("id").and_then(id);
                let mut before: HashMap<String, VecDeque<&Value>> = HashMap::new();
                for value in saved {
                    before.entry(own(value).unwrap_or_default()).or_default().push_back(value);
                }
                let kept = new.into_iter().map(|value| match own(&value).and_then(|id| before.get_mut(&id)?.pop_front()) {
                    Some(saved) => item.keep(saved, value, FORM),
                    None => value,
                });
                Value::List(kept.collect())
            }
            (_, _, new) => new,
        }
    }

    fn has_id(&self) -> bool {
        matches!(self.plain(), Object(fields) if fields.iter().any(|field| field.name == "id"))
    }

    fn with_dates(&self, value: Value, change: &impl Fn(Value) -> Value) -> Value {
        let in_fields = |fields: &[Field], members: Vec<(String, Value)>| {
            let inside = |(name, value): (String, Value)| {
                let field = fields.iter().find(|field| field.name == name);
                (name, match field {
                    Some(field) => field.shape.with_dates(value, change),
                    None => value,
                })
            };
            Value::Object(members.into_iter().map(inside).collect())
        };
        match (self.plain(), value) {
            (Date, value) => change(value),
            (List(item) | Readable(item) | Shape::Set(item), Value::List(items)) if item.may_have_dates() => {
                Value::List(items.into_iter().map(|value| item.with_dates(value, change)).collect())
            }
            (Object(fields) | Shape::One(fields), Value::Object(members)) => in_fields(fields, members),
            (Shape::Kind(cases, _), Value::Object(members)) => {
                let kind = members.iter().find(|(name, _)| name == "kind").and_then(|(_, kind)| kind.text());
                let case = kind.and_then(|kind| cases.iter().find(|case| case.name == kind));
                in_fields(case.map_or(&[], |case| case.fields), members)
            }
            (_, value) => value,
        }
    }

    fn may_have_dates(&self) -> bool {
        matches!(self.plain(), Date | List(_) | Readable(_) | Object(_) | Shape::One(_) | Shape::Kind(..))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_time_is_missed() {
        fn hidden(shape: &Shape, path: &str, is_seen: bool, found: &mut Vec<String>) {
            let mut inside = |fields: &[Field], is_seen: bool| {
                for field in fields {
                    hidden(&field.shape, &format!("{path}.{}", field.name), is_seen, found);
                }
            };
            match shape.plain() {
                Object(fields) | Shape::One(fields) => inside(fields, is_seen),
                Shape::Kind(cases, _) => cases.iter().for_each(|case| inside(case.fields, is_seen)),
                Shape::Case(cases) | Shape::FirstCase(cases) => cases.iter().for_each(|case| inside(case.fields, false)),
                List(item) | Readable(item) | Shape::Set(item) => hidden(item, path, is_seen && item.may_have_dates(), found),
                Pairs(key, item) => [key, item].iter().for_each(|shape| hidden(shape, path, false, found)),
                Date if !is_seen => found.push(path.to_owned()),
                _ => {}
            }
        }
        let mut found = Vec::new();
        hidden(Kind::Rules.shape(), "", true, &mut found);
        assert_eq!(found, [""; 0]);
    }
}
