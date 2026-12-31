
use super::listed::{saved_again, FORM};
use super::detection::{FIELDS, OPERATORS};
use super::models::Model;
use super::number::exact;
use super::text::trimmed_line;
use super::{packed, read as understood, sorted, Form, Need, Shape};
use crate::alerts::allowed::{check, Fault as Unusable};
use crate::archives::write_pretty;
use crate::json::Value;
use crate::wire::{Reader, Writer};

const FORMAT: &str = "engf.customAlertRules";
const VERSION: i64 = 1;
const MAXIMUM_RULES: usize = 1024;
const MAXIMUM_VALUES: usize = 4_000_000;

#[derive(Debug, PartialEq)]
pub struct Fault {
    number: usize,
    title: Option<String>,
    place: String,
}

#[derive(Debug, PartialEq)]
pub enum File {
    Rules { rules: Vec<Value>, faults: Vec<Fault>, has_more: bool },
    Unreadable(String),
    AnotherFormat,
    Later(i64),
}

pub fn read(text: &str) -> File {
    let Some(file) = Value::read_saved_up_to(MAXIMUM_VALUES, text.as_bytes()) else { return File::Unreadable(String::new()) };
    let items = match rules(&file) {
        Ok(items) => items,
        Err(refused) => return refused,
    };
    let (mut read, mut faults) = (Vec::new(), Vec::new());
    for (index, item) in items.iter().take(MAXIMUM_RULES).enumerate() {
        match understood(Model::CustomRule, item, FORM) {
            Some(rule) => read.push(rule),
            None => faults.push(Fault {
                number: index.saturating_add(1),
                title: item.text_at("title").map(str::to_owned),
                place: wrong(Model::CustomRule.shape(), item, FORM).join("."),
            }),
        }
    }
    File::Rules { rules: read, faults, has_more: items.len() > MAXIMUM_RULES }
}

fn rules(file: &Value) -> Result<&[Value], File> {
    if let Value::List(items) = file {
        return Ok(items);
    }
    let unreadable = |place: &str| File::Unreadable(place.to_owned());
    if !file.is_object() {
        return Err(unreadable(""));
    }
    let format = file.text_at("format").ok_or_else(|| unreadable("format"))?;
    let version = file.get("version").and_then(exact).and_then(|version| i64::try_from(version).ok()).ok_or_else(|| unreadable("version"))?;
    let Some(Value::List(items)) = file.get("rules") else { return Err(unreadable("rules")) };
    match version {
        _ if format != FORMAT => Err(File::AnotherFormat),
        version if version > VERSION => Err(File::Later(version)),
        _ => Ok(items),
    }
}

fn wrong(shape: &Shape, value: &Value, form: Form) -> Vec<String> {
    let inside = |name: String, shape: &Shape, value: &Value| [vec![name], wrong(shape, value, form)].concat();
    match (shape, value) {
        (Shape::Object(fields) | Shape::One(fields), Value::Object(_)) => fields
            .iter()
            .find_map(|field| match value.get(field.name).filter(|value| **value != Value::Null) {
                None => (field.need == Need::Must).then(|| vec![field.name.to_owned()]),
                Some(value) => field.shape.read(value, form).is_none().then(|| inside(field.name.to_owned(), &field.shape, value)),
            })
            .unwrap_or_default(),
        (Shape::List(item), Value::List(items)) => {
            let found = items.iter().enumerate().find(|(_, value)| item.read(value, form).is_none());
            found.map_or_else(Vec::new, |(index, value)| inside(index.to_string(), item, value))
        }
        _ => Vec::new(),
    }
}

impl File {
    pub fn write(&self, w: &mut Writer) -> Option<()> {
        match self {
            File::Rules { rules, faults, has_more } => {
                w.u8(0);
                w.count(rules.len());
                rules.iter().try_for_each(|rule| packed::pack(Model::CustomRule, rule, w))?;
                w.list(faults, |w, fault| {
                    w.count(fault.number);
                    w.optional_text(fault.title.as_deref());
                    w.text(&fault.place);
                });
                w.flag(*has_more);
            }
            File::Unreadable(place) => {
                w.u8(1);
                w.text(place);
            }
            File::AnotherFormat => w.u8(2),
            File::Later(version) => {
                w.u8(3);
                w.whole(*version);
            }
        }
        Some(())
    }
}

fn envelope(rules: Vec<Value>) -> Vec<(String, Value)> {
    vec![("format".to_owned(), Value::from(FORMAT)), ("rules".to_owned(), Value::List(rules)), ("version".to_owned(), Value::Whole(VERSION))]
}

fn pretty(members: Vec<(String, Value)>) -> String {
    let mut out = String::new();
    write_pretty(&Value::Object(members), 0, &mut out);
    out
}

pub fn file(r: &mut Reader) -> Option<String> {
    r.list(|r| packed::unpack(Model::CustomRule, r)).map(|rules| pretty(envelope(rules)))
}

pub(super) fn is_usable(rule: &Value) -> bool {
    let mut w = Writer::default();
    w.flag(rule.text_at("title").and_then(trimmed_line).is_some_and(|title| !title.is_empty()));
    w.list(rule.get("clauses").map_or(&[], Value::list), |w, clause| {
        for (name, words) in [("field", &FIELDS[..]), ("op", &OPERATORS[..])] {
            let place = words.iter().position(|word| Some(*word) == clause.text_at(name));
            w.u8(place.and_then(|place| u8::try_from(place).ok()).unwrap_or(u8::MAX));
        }
        let texts = |name| clause.get(name).map_or(&[][..], Value::list);
        w.list(texts("values"), |w, value| {
            w.text(value.text().unwrap_or_default());
            w.raw(&0u32.to_le_bytes());
        });
        w.list(texts("upperValues"), |w, value| w.text(value.text().unwrap_or_default()));
    });
    check(&mut Reader::new(&w.bytes)).is_some_and(|found| found.fault == Unusable::None)
}

pub fn kept(saved: &str, new: &str) -> Option<String> {
    let (before, new) = (Value::read_saved(saved.as_bytes())?, Value::read_saved(new.as_bytes())?);
    let (rules_before, rules) = (rules(&before).ok()?, rules(&new).ok()?);
    let again = saved_again(Model::CustomRule, &Value::List(rules_before.to_vec()).write_with_slashes(), rules);
    let Value::List(again) = Value::read_saved(again.as_bytes())? else { return None };
    let more = before.members().unwrap_or_default().iter().filter(|(name, _)| !matches!(name.as_str(), "format" | "rules" | "version")).cloned();
    let kept = sorted(envelope(again).into_iter().chain(more).collect());
    (kept != envelope(rules.to_vec())).then(|| pretty(kept))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(number: u8, more: &str) -> String {
        format!(
            r#"{{"clauses":[{{"field":"remotePort","op":"equals","values":["22"]}}],"createdAt":"2026-12-30T07:00:00Z","hitCount":0,"id":"{number}1111111-1111-4111-8111-111111111111","isEnabled":true{more},"matchMode":"all","notes":"","severity":"info","title":"T{number}"}}"#
        )
    }

    fn file(rules: &[String]) -> String {
        format!(r#"{{"format":"{FORMAT}","rules":[{}],"version":1}}"#, rules.join(","))
    }

    fn faults(text: &str) -> Vec<(usize, Option<String>, String)> {
        let File::Rules { faults, .. } = read(text) else { panic!("{text}") };
        faults.into_iter().map(|fault| (fault.number, fault.title, fault.place)).collect()
    }

    #[test]
    fn a_rule_that_cannot_be_read_says_where() {
        let good = rule(1, "");
        for (bad, title, place) in [
            (good.replace("remotePort", "colour"), Some("T1"), "clauses.0.field"),
            (good.replace(r#"["22"]"#, r#"["1",22]"#), Some("T1"), "clauses.0.values.1"),
            (good.replace(r#""title":"T1""#, r#""other":1"#), None, "title"),
            (good.replace("2026-12-30T07:00:00Z", "yesterday"), Some("T1"), "createdAt"),
            (r#"{"title":"No tests"}"#.to_owned(), Some("No tests"), "clauses"),
            (r#"{"title":"x","clauses":{}}"#.to_owned(), Some("x"), "clauses"),
            ("7".to_owned(), None, ""),
        ] {
            let expected = vec![(2, title.map(str::to_owned), place.to_owned())];
            assert_eq!(faults(&file(&[good.clone(), bad.clone(), rule(2, "")])), expected, "{bad}");
            assert_eq!(faults(&format!("[{good},{bad}]")), expected);
        }
    }

    #[test]
    fn a_file_that_is_none_is_refused() {
        for (text, place) in [("title: no", ""), ("7", ""), ("{", ""), ("{}", "format"), (r#"{"format":"x"}"#, "version"), (r#"{"format":"x","version":1}"#, "rules")] {
            assert_eq!(read(text), File::Unreadable(place.to_owned()), "{text}");
        }
        assert_eq!(read(r#"{"format":"x","version":9,"rules":[]}"#), File::AnotherFormat);
        assert_eq!(read(&file(&[]).replace(":1}", ":2}")), File::Later(2));
        assert!(matches!(read(&file(&[]).replace(":1}", ":1.0}")), File::Rules { .. }));
        let File::Rules { rules, has_more, .. } = read(&file(&vec![rule(1, ""); MAXIMUM_RULES + 1])) else { panic!() };
        assert!(rules.len() == MAXIMUM_RULES && has_more);
        assert!(matches!(read(&file(&vec![rule(1, ""); MAXIMUM_RULES])), File::Rules { has_more: false, .. }));
    }

    #[test]
    fn the_setting_keeps_what_is_not_understood() {
        let odd = rule(2, "").replace("equals", "sounds like");
        let saved = file(&[rule(1, r#","later":1.50"#), odd.clone(), rule(3, "")]).replacen('{', r#"{"also":[1],"#, 1);
        let again = |new: &[String]| kept(&saved, &file(new)).map(|text| Value::read_saved(text.as_bytes()).unwrap().write());
        let expected = |rules: &[String]| Some(Value::read_saved(file(rules).replacen('{', r#"{"also":[1],"#, 1).as_bytes()).unwrap().write());
        assert_eq!(again(&[rule(1, ""), rule(3, "")]), expected(&[rule(1, r#","later":1.50"#), odd.clone(), rule(3, "")]));
        assert_eq!(again(&[rule(3, "")]), expected(&[odd.clone(), rule(3, "")]));
        let clause = r#"{"field":"remotePort","op":"equals","values":["22"]}"#;
        for unusable in [rule(4, "").replace(clause, &[clause; 40].join(",")), rule(4, "").replace("equals", "cidr"), rule(4, "").replace("\"T4\"", "\" \"")] {
            let again = kept(&file(&[unusable.clone(), rule(1, "")]), &file(&[rule(1, "")])).unwrap();
            assert_eq!(Value::read_saved(again.as_bytes()), Value::read_saved(file(&[unusable, rule(1, "")]).as_bytes()));
        }
        assert_eq!(again(&[rule(2, "")]), expected(&[rule(2, "")]));
        assert_eq!(kept(&file(&[rule(1, "")]), &file(&[rule(1, ""), rule(2, "")])), None);
        for lost in ["{", "7", &saved.replace(r#""version":1"#, r#""version":2"#)] {
            assert_eq!(kept(lost, &file(&[rule(1, "")])), None);
        }
    }
}
