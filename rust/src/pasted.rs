
use crate::json::Value;
use std::borrow::Cow;

const MAXIMUM_VALUES: usize = 1_000_000;

#[derive(Debug, Default, PartialEq)]
pub struct Names<'a> {
    pub programs: Vec<&'a str>,
    pub scripts: Vec<&'a str>,
    pub by_path: Vec<&'a str>,
}

pub fn read(text: &str) -> Option<(Cow<'_, str>, Value)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(value) = Value::read_written(MAXIMUM_VALUES, text.as_bytes(), false) {
        return Some((Cow::Borrowed(text), value));
    }
    let repaired = text.replace(['\u{201c}', '\u{201d}'], "\"");
    Value::read_written(MAXIMUM_VALUES, repaired.as_bytes(), false).map(|value| (Cow::Owned(repaired), value))
}

pub fn names(root: &Value, maximum_rules: usize) -> Names<'_> {
    let rules = match root {
        Value::List(rules) => rules.as_slice(),
        object if object.get("version").or(object.get("rules")).is_none() => std::slice::from_ref(object),
        _ => &[],
    };
    let mut names = Names::default();
    if rules.len() > maximum_rules {
        return names;
    }
    let add = |list: &mut Vec<_>, name| {
        if let Some(name) = name {
            if !list.contains(&name) {
                list.push(name);
            }
        }
    };
    for rule in rules {
        let text = |name: &str| rule.get(name).and_then(Value::text);
        add(&mut names.programs, text("app"));
        add(&mut names.programs, text("startedBy"));
        add(&mut names.scripts, text("script"));
        add(&mut names.by_path, text("app").filter(|_| text("identifyBy") == Some("path")));
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"{"app":"/bin/a","startedBy":"b.c","script":"/s.py","identifyBy":"path"}"#;

    #[test]
    fn names_what_the_rules_name() {
        for text in [RULE.to_owned(), format!("\u{feff} [{RULE},{RULE},]"), format!("[{}]", RULE.replacen('"', "\u{201c}", 1).replacen('"', "\u{201d}", 1))] {
            let (written, root) = read(&text).unwrap();
            assert_eq!(names(&root, 2), Names { programs: vec!["/bin/a", "b.c"], scripts: vec!["/s.py"], by_path: vec!["/bin/a"] }, "{text}");
            assert!(!written.contains(['\u{201c}', '\u{201d}', '\u{feff}']));
        }
        let (written, _) = read("{\"name\":\"\u{201c}x\u{201d}\"}").unwrap();
        assert!(written.contains('\u{201c}'), "kept in a text that can be read");
    }

    #[test]
    fn other_texts_name_nothing() {
        assert!(["", "{", "“", "x"].into_iter().all(|text| read(text).is_none()));
        for (text, maximum) in [(format!("[{RULE},{RULE}]"), 1), (format!(r#"{{"version":1,"rules":[{RULE}]}}"#), 9), ("[1,\"app\",{\"app\":1}]".into(), 9), ("7".into(), 9)] {
            assert_eq!(names(&read(&text).unwrap().1, maximum), Names::default(), "{text}");
        }
    }
}
