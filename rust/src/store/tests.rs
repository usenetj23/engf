use super::*;
use crate::ffi::sqlite::tests::Sample;

fn setup(sample: &Sample) -> Setup {
    Setup::read(&sample.open().unwrap(), 5.0).unwrap()
}

fn group(number: u8, more: &str) -> String {
    format!(r#"{{"color":"blue","id":"0000000{number}-1111-4111-8111-111111111111","isEnabled":true,{more}"name":"G{number}","sortOrder":0}}"#)
}

fn list(number: u8, auth: &str) -> String {
    format!(r#"{{"id":"0000000{number}-1111-4111-8111-aaaaaaaaaaaa","name":"L","source":{{"imported":{{"path":"/l"}}}},"updatedAt":1{auth}}}"#)
}

fn schedule(number: u8, weekday: &str) -> String {
    format!(r#"{{"id":"0000000{number}-1111-4111-8111-111111111111","name":"S{number}","weekdays":[{weekday}],"windows":[]}}"#)
}

fn names(items: &[Value]) -> Vec<&str> {
    items.iter().filter_map(|item| item.text_at("name")).collect()
}

#[test]
fn published_stores_are_read_whole() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../Tests/ENGFCoreTests/PublishedStores");
    let mut count = 0;
    for version in std::fs::read_dir(folder).unwrap() {
        let sample = Sample::of(&std::fs::read_to_string(version.unwrap().path().join("store.sql")).unwrap());
        let setup = setup(&sample);
        for part in Part::ALL {
            assert_eq!(setup.refused(part), 0, "{part:?}");
            assert_eq!(setup.items(part).is_empty(), part == Part::Settings, "{part:?}");
        }
        assert!((0..setup.items(Part::Blocklists).len()).any(|list| !setup.entries(list).unwrap().is_empty()));
        assert!(!setup.holds(Goes::Filter));
        count += 1;
    }
    assert!(count >= 10);
}

#[test]
fn a_row_that_cannot_be_read_costs_no_other() {
    let bad = [r#"{"id":"x"}"#, "", "{", "null", "[]"];
    let rows: String = bad.iter().enumerate().map(|(i, text)| format!("INSERT INTO rule_groups VALUES ('b{i}', {i}, '{text}');")).collect();
    let sample = Sample::with(&format!(
        "{rows} INSERT INTO rule_groups VALUES ('2', 9, '{}'), ('1', 2, '{}'), ('n', 3, CAST(x'7b22ff227d' AS TEXT));", group(2, ""), group(1, r#""later":1,"#)
    ));
    let setup = setup(&sample);
    assert_eq!((names(setup.items(Part::RuleGroups)), setup.refused(Part::RuleGroups)), (vec!["G1", "G2"], 6));
    assert_eq!(setup.refused(Part::Rules), 0);
    assert_eq!(setup.source(Part::Schedules), Source::Missing);
}

#[test]
fn times_in_rows_count_from_1970() {
    let text = list(1, "").replace(r#""updatedAt":1"#, r#""updatedAt":5.1"#);
    let setup = setup(&Sample::with(&format!("INSERT INTO blocklists VALUES ('1', 0, '{text}');")));
    let read = |since_1970| read(Model::Blocklist, &Value::read_saved(text.as_bytes()).unwrap(), Form { since_1970, now: 5.0 }).unwrap();
    assert_ne!(read(true), read(false));
    assert_eq!(setup.items(Part::Blocklists), [read(true)]);
}

#[test]
fn a_database_without_a_table_is_no_empty_setup() {
    let sample = Sample::of("CREATE TABLE rule_groups (id TEXT, sort_order INTEGER, json BLOB)");
    assert_eq!(Setup::read(&sample.open().unwrap(), 5.0).err(), Some(Failure(1)));
}

#[test]
fn each_list_gets_its_own_entries() {
    let sample = Sample::with(&format!(
        "INSERT INTO blocklists VALUES ('1', 1, '{}'), ('2', 0, '{}'), ('3', 2, '{{}}');
         INSERT INTO blocklist_entries VALUES ('00000001-1111-4111-8111-AAAAAAAAAAAA', 'b.example'), ('00000001-1111-4111-8111-AAAAAAAAAAAA', 'a.example'),
         ('00000001-1111-4111-8111-AAAAAAAAAAAA', 'no entry at all'), ('00000003-1111-4111-8111-AAAAAAAAAAAA', 'c.example');",
        list(1, r#","feedAuth":{"username":"me","apiKey":"made up"}"#), list(2, r#","feedAuth":{"username":"me","apiKey":""}"#)
    ));
    let setup = setup(&sample);
    let texts = |list: usize| {
        let names = setup.entries(list).unwrap();
        (0..names.len()).map(|index| String::from_utf8(names.get(index).unwrap().0.to_vec()).unwrap()).collect::<Vec<_>>()
    };
    assert_eq!((texts(0), texts(1)), (vec![], vec!["a.example".to_owned(), "b.example".to_owned()]));
    assert!(setup.entries(2).is_none());
    assert_eq!(setup.feed_keys, [("00000001-1111-4111-8111-AAAAAAAAAAAA".to_owned(), "made up".to_owned())]);
    assert!(!setup.items(Part::Blocklists).iter().any(|list| list.write().contains("made up")));
}

#[test]
fn lists_in_a_setting_are_read_item_by_item() {
    let (one, bad) = (schedule(1, "1"), schedule(2, "1.5"));
    let read = |sql: String| {
        let setup = setup(&Sample::with(&sql));
        (names(setup.items(Part::Schedules)).join(","), setup.refused(Part::Schedules), setup.source(Part::Schedules))
    };
    let save = |key: &str, text: &str| format!("INSERT INTO settings VALUES ('{key}', '{text}');");
    let saved = |text: &str| save("schedules", text);
    let copy = |text: &str| save("schedules.unreadable", text);
    let is = |names: &str, refused, source| (names.to_owned(), refused, source);
    assert_eq!(read(saved(&format!("[{one},{bad}]"))), is("S1", 1, Source::Saved));
    assert_eq!(read(saved("[{")), is("", 0, Source::Unreadable));
    assert_eq!(read(saved("[]")), is("", 0, Source::Saved));
    assert_eq!(read(saved("[]") + &copy(&format!("[{one}]"))), is("S1", 0, Source::Copy));
    assert_eq!(read(copy(&format!("[{one}]"))), is("S1", 0, Source::Copy));
    assert_eq!(read(saved("[]") + &copy(&format!("[{one},{bad}]"))), is("", 0, Source::Saved));
}

#[test]
fn settings_that_cannot_be_told_apart_hold_the_filter() {
    let read = |text: &str| setup(&Sample::with(&format!("INSERT INTO settings VALUES ('appSettings', '{text}');")));
    let one = read(r#"{"alertTimeout":"x","showAlerts":false}"#);
    assert_eq!((one.settings().damaged.as_slice(), one.refused(Part::Settings)), (&["alertTimeout"][..], 1));
    assert!(one.holds(Goes::Filter) && !one.holds(Goes::Endpoint));
    assert_eq!(one.settings().values.get("showAlerts"), Some(&Value::Bool(false)));
    let none = read("{");
    assert!(none.holds(Goes::Filter) && none.holds(Goes::Endpoint));
    let new = setup(&Sample::with(""));
    assert_eq!(new.settings().values, none.settings().values);
    assert!(new.settings().values.get("showAlerts").is_some() && !new.holds(Goes::Filter));
}

#[test]
fn differences_are_counted() {
    let sample = Sample::with(&format!(
        "INSERT INTO rule_groups VALUES ('1', 1, '{}'), ('2', 3, '{}'), ('x', 2, ''); INSERT INTO settings VALUES ('appSettings', '{{\"alertTimeout\":30}}');", group(1, ""), group(2, "")
    ));
    let setup = setup(&sample);
    assert_eq!(setup.refused_places(Part::RuleGroups), [1]);
    let count = |items: &[String]| setup.differences(Part::RuleGroups, &Value::read_saved(format!("[{}]", items.join(",")).as_bytes()).unwrap()).map(|found| (found.count, found.places));
    let (one, two, other) = (group(1, ""), group(2, ""), group(2, "").replace("blue", "red"));
    assert_eq!(count(&[one.clone(), two.clone()]), Some((0, vec![])));
    assert_eq!(count(&[two.clone(), one.clone()]), Some((1, vec![])));
    assert_eq!(count(&[one.clone(), other]), Some((1, vec![2])));
    assert_eq!(count(&[]), Some((2, vec![0, 2])));
    assert_eq!(count(&[one.clone(), two.clone(), two, one]), Some((2, vec![])));
    let all = setup.settings().values.write();
    let settings = |from: &str, to: &str| {
        assert!(all.contains(from), "{from}");
        setup.differences(Part::Settings, &Value::read_saved(all.replacen(from, to, 1).as_bytes()).unwrap()).map(|found| (found.count, found.places))
    };
    let place = |name: &str| SETTINGS.iter().position(|setting| setting.field.name == name).unwrap();
    assert_eq!(settings("{", "{"), Some((0, vec![])));
    assert_eq!(settings(r#""alertTimeout":30"#, r#""alertTimeout":31"#), Some((1, vec![place("alertTimeout")])));
    assert_eq!(settings(r#""showAlerts":true,"#, ""), Some((1, vec![place("showAlerts")])));
    assert_eq!(settings("{", r#"{"callProfileID":"00000001-1111-4111-8111-111111111111","#), Some((1, vec![place("callProfileID")])));
    assert_eq!(settings("{", r#"{"later":1,"#), Some((1, vec![SETTINGS.len()])));
    assert_eq!((setup.differences(Part::Settings, &Value::Null), setup.differences(Part::Rules, &Value::Null)), (None, None));
}

fn with_one_more(value: &Value) -> Vec<Value> {
    match value {
        Value::Object(members) => {
            let more = [members.clone(), vec![("later".to_owned(), Value::Bool(true))]].concat();
            let inside = members.iter().enumerate().flat_map(|(place, (name, inner))| {
                with_one_more(inner).into_iter().map(move |inner| {
                    let mut members = members.clone();
                    members[place] = (name.clone(), inner);
                    Value::Object(members)
                })
            });
            [Value::Object(more)].into_iter().chain(inside).collect()
        }
        Value::List(items) => {
            let inside = items.iter().enumerate().flat_map(|(place, inner)| {
                with_one_more(inner).into_iter().map(move |inner| {
                    let mut items = items.clone();
                    items[place] = inner;
                    Value::List(items)
                })
            });
            inside.collect()
        }
        _ => vec![],
    }
}

#[test]
fn a_member_the_library_does_not_know_is_a_difference() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../Tests/ENGFCoreTests/PublishedStores/0.5.2/store.sql");
    let setup = setup(&Sample::of(&std::fs::read_to_string(folder).unwrap()));
    for part in Part::ALL {
        let ours = if part == Part::Settings { setup.settings().values.clone() } else { Value::List(setup.items(part).to_vec()) };
        assert_eq!(setup.differences(part, &ours).unwrap().count, 0, "{part:?}");
        let others = with_one_more(&ours);
        assert!(!others.is_empty());
        for other in others {
            assert_eq!(setup.differences(part, &other).unwrap().count, 1, "{part:?}");
        }
    }
}
