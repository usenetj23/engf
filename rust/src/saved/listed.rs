
use super::{custom_rules, keep, read, text, Form, Model};
use crate::json::{parts, Value};
use std::collections::HashSet;

pub const FORM: Form = Form { since_1970: false, now: 0.0 };

#[derive(Debug, Default, PartialEq)]
pub struct Listed {
    pub items: Vec<Value>,
    pub refused: Vec<usize>,
}

impl Listed {
    pub fn add(&mut self, item: Option<Value>) {
        match item {
            Some(item) => self.items.push(item),
            None => self.refused.push(self.items.len().saturating_add(self.refused.len())),
        }
    }

    pub fn place(&self, index: usize) -> usize {
        self.refused.iter().fold(index, |place, refused| if *refused <= place { place.saturating_add(1) } else { place })
    }
}

pub fn listed(model: Model, saved: &str) -> Option<Listed> {
    let mut found = Listed::default();
    for part in parts::items(saved)? {
        found.add(Value::read_saved(part.as_bytes()).and_then(|value| read(model, &value, FORM)));
    }
    Some(found)
}

pub fn saved_again(model: Model, saved: &str, new: &[Value]) -> String {
    let ids: HashSet<Option<String>> = new.iter().map(id).filter(Option::is_some).collect();
    let mut refused: Vec<(Option<String>, &str)> = Vec::new();
    let mut before: Vec<(Option<String>, Value)> = Vec::new();
    let mut last = None;
    for part in parts::items(saved).unwrap_or_default() {
        let value = Value::read_saved(part.as_bytes());
        let own = value.as_ref().and_then(id);
        let is_there = own.is_some() && ids.contains(&own);
        let is_shown = |value: &Value| read(model, value, FORM).is_some_and(|read| model != Model::CustomRule || custom_rules::is_usable(&read));
        match value.filter(is_shown) {
            Some(value) => {
                if is_there {
                    last.clone_from(&own);
                }
                before.push((own, value));
            }
            None if !is_there => refused.push((last.clone(), part)),
            None => {}
        }
    }
    let mut written: Vec<String> = Vec::with_capacity(new.len());
    let mut put = |after: &Option<String>, written: &mut Vec<String>| {
        refused.retain(|(place, part)| {
            let is_here = place == after;
            if is_here {
                written.push((*part).to_owned());
            }
            !is_here
        });
    };
    put(&None, &mut written);
    for item in new {
        let own = id(item);
        let known = before.iter().position(|(id, _)| own.is_some() && *id == own).map(|place| before.remove(place));
        let item = known.map_or_else(|| item.clone(), |(_, saved)| keep(model, &saved, item.clone(), FORM));
        written.push(item.write_with_slashes());
        if own.is_some() {
            put(&own, &mut written);
        }
    }
    format!("[{}]", written.join(","))
}

fn id(item: &Value) -> Option<String> {
    item.text_at("id").and_then(text::id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule(number: u8, more: &str) -> String {
        format!(r#"{{"id":"0000000{number}-1111-4111-8111-111111111111"{more},"name":"S{number}","weekdays":[1],"windows":[]}}"#)
    }

    fn numbers(list: &Listed) -> Vec<String> {
        list.items.iter().map(|item| item.text_at("name").unwrap().to_owned()).collect()
    }

    #[test]
    fn one_that_cannot_be_read_costs_no_other() {
        let bad = [r#"{"id":"no id"}"#.to_owned(), schedule(9, "").replace("[1]", "[1.5]"), "nonsense".to_owned(), "[".repeat(500) + &"]".repeat(500)];
        for bad in &bad {
            let list = listed(Model::Schedule, &format!("[{},{bad},{}]", schedule(1, ""), schedule(2, ""))).unwrap();
            assert_eq!((numbers(&list), &list.refused, list.place(0), list.place(1)), (vec!["S1".to_owned(), "S2".to_owned()], &vec![1], 0, 2), "{bad:.40}");
        }
        assert_eq!(listed(Model::Schedule, "[]"), Some(Listed::default()));
        for broken in ["", "{}", "[", "null"] {
            assert_eq!(listed(Model::Schedule, broken), None);
        }
    }

    #[test]
    fn what_was_refused_keeps_its_text_and_place() {
        let (one, two, three) = (schedule(1, r#","later":1.50"#), schedule(2, ""), schedule(3, ""));
        let bad = r#"{ "id" : "00000009-1111-4111-8111-111111111111", "weekdays": "x\/y" }"#;
        let first = r#"{"later":[1.0]}"#;
        let saved = format!("[{first}, {one}, {bad}, {two}]");
        let new = listed(Model::Schedule, &format!("[{},{},{}]", schedule(1, ""), two, three)).unwrap().items;
        let place = |order: &[usize]| saved_again(Model::Schedule, &saved, &order.iter().map(|i| new[*i].clone()).collect::<Vec<_>>());
        assert_eq!(place(&[0, 1, 2]), format!("[{first},{one},{bad},{two},{three}]"));
        assert_eq!(saved_again(Model::Schedule, &place(&[0, 1, 2]), &new), place(&[0, 1, 2]));
        assert_eq!(place(&[1, 0]), format!("[{first},{two},{one},{bad}]"));
        assert_eq!(place(&[1]), format!("[{first},{bad},{two}]"));
        assert_eq!(place(&[]), format!("[{first},{bad}]"));
        let mended = listed(Model::Schedule, &format!("[{}]", schedule(9, ""))).unwrap().items;
        assert_eq!(saved_again(Model::Schedule, &saved, &mended), format!("[{first},{}]", schedule(9, "")));
        assert_eq!(saved_again(Model::Schedule, "[{", &mended), format!("[{}]", schedule(9, "")));
    }

    #[test]
    fn of_two_with_one_id_each_keeps_its_own() {
        let saved = format!("[{},{}]", schedule(1, r#","later":1"#), schedule(1, r#","later":2"#));
        let items = listed(Model::Schedule, &saved).unwrap().items;
        assert_eq!(saved_again(Model::Schedule, &saved, &items), saved);
        let many = format!("[{}]", (0..4).map(|later| schedule(1, &format!(r#","later":{later}"#))).collect::<Vec<_>>().join(","));
        assert_eq!(saved_again(Model::Schedule, &many, &listed(Model::Schedule, &many).unwrap().items), many);
    }

    #[test]
    fn a_slash_keeps_its_backslash() {
        let saved = format!("[{}]", schedule(1, "").replace("S1", r"a\/b"));
        assert_eq!(saved_again(Model::Schedule, &saved, &listed(Model::Schedule, &saved).unwrap().items), saved);
    }
}
