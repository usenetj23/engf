use super::*;

const SETUP: &str = r#"{"rules":[],"managed":[],"groups":[{"id":"g","isEnabled":true}],"sections":[],"appGroups":[],"hostGroups":[],"portGroups":[],"schedules":[],"listIDs":[]}"#;

fn read(text: &str) -> Value {
    Value::read_saved(text.as_bytes()).unwrap_or_else(|| panic!("{text}"))
}

fn over(item: &Value, changes: &str) -> Value {
    let changes = read(&format!("{{{changes}}}"));
    changes.members().unwrap().iter().fold(item.clone(), |item, (name, value)| with(&item, name, Some(value.clone())))
}

fn rule(changes: &str) -> Value {
    let any = r#""condition":{"app":{"kind":"any"},"server":{"kind":"any"},"port":{"any":{}},"transport":"any"}"#;
    let base = read(&format!(r#"{{"id":"r","name":"","notes":"","action":"allow",{any},"isEnabled":true,"createdAt":10,"matchCount":0,"lifetime":{{"kind":"forever"}},"groupID":"g","sortOrder":0}}"#));
    over(&base, changes)
}

fn setup(rules: &[Value], changes: &str) -> Value {
    over(&with(&read(SETUP), "rules", Some(Value::List(rules.to_vec()))), changes)
}

fn found(mine: Value, theirs: Value) -> Changes {
    changes(&Value::object([("here", Value::from("here")), ("mine", mine), ("theirs", theirs)])).unwrap().unwrap()
}

fn one(mine: (&str, &str), theirs: (&str, &str)) -> &'static str {
    let found = found(setup(&[rule(mine.0)], mine.1), setup(&[rule(theirs.0)], theirs.1));
    assert_eq!((found.blocking, found.gone), (0, 0));
    match (found.shown.len(), found.lost.len()) {
        (0, 0) => "same",
        (1, 0) => "shown",
        (0, 1) => "lost",
        _ => "both",
    }
}

const DENY: &str = r#""action":"deny""#;

#[test]
fn a_changed_rule_is_shown_and_told_where_it_holds_less_back() {
    assert_eq!((one(("", ""), ("", "")), one((DENY, ""), (DENY, ""))), ("same", "same"));
    assert_eq!((one((DENY, ""), ("", "")), one(("", ""), (DENY, ""))), ("both", "shown"));
    assert_eq!(one((DENY, ""), (r#""action":"deny","isEnabled":false"#, "")), "both");
    assert_eq!(one((r#""action":"deny","isEnabled":false"#, ""), ("", "")), "shown");
    assert_eq!(one((r#""action":"deny","machineID":"there""#, ""), (r#""machineID":"there""#, "")), "shown");
    for held in [r#""scheduledAction":"deny""#, r#""routeVia":{"kind":"anyVPN"}"#, r#""vpn":"required""#, r#""exitCountry":{"countries":["CH"],"whenUnknown":"block"}"#] {
        assert_eq!(one((held, ""), ("", "")), "both", "{held}");
        assert_eq!(one(("", ""), (held, "")), "shown", "{held}");
    }
}

#[test]
fn what_a_file_cannot_keep_exactly_is_no_change() {
    assert_eq!((one((r#""createdAt":10"#, ""), (r#""createdAt":10.9"#, "")), one((r#""createdAt":10"#, ""), (r#""createdAt":11"#, ""))), ("same", "shown"));
    let until = |date: &str| format!(r#""action":"deny","lifetime":{{"kind":"until","date":{date}}}"#);
    assert_eq!((one((&until("10.9"), ""), (&until("10"), "")), one((&until("11"), ""), (&until("10"), ""))), ("same", "both"));
    assert_eq!(one((&until("10"), ""), (DENY, "")), "shown");
}

#[test]
fn a_rule_whose_group_section_or_profile_changes() {
    let off = [
        r#""groups":[{"id":"g","isEnabled":false}]"#, r#""groups":[{"id":"g","isEnabled":true,"machineID":"there"}]"#, r#""groups":[]"#, r#""sections":[{"id":"s","members":["r"],"isOff":true}]"#,
        r#""sections":[{"id":"s","groups":["g"],"isOff":true}]"#, r#""profile":{"id":"p","enabledGroupIDs":[]}"#,
    ];
    for off in off {
        assert_eq!((one((DENY, ""), (DENY, off)), one((DENY, off), (DENY, ""))), ("lost", "same"), "{off}");
        assert_eq!((one(("", ""), ("", off)), one(("", off), ("", ""))), ("same", "shown"), "{off}");
        assert_eq!((one((DENY, off), (DENY, off)), one(("", off), ("", off))), ("same", "same"), "{off}");
    }
    let on = [
        r#""groups":[{"id":"g","isEnabled":true,"machineID":"here"}]"#, r#""sections":[{"id":"s","members":["q"],"isOff":true}]"#, r#""sections":[{"id":"s","members":["r"],"isOff":false}]"#,
        r#""sections":[{"id":"s","groups":["g"],"excluded":["r"],"isOff":true}]"#, r#""profile":{"id":"p","enabledGroupIDs":["g"]}"#,
        r#""sections":[{"id":"t","groups":["g"],"isOff":true},{"id":"s","members":["r"]}]"#,
    ];
    for on in on {
        assert_eq!((one((DENY, ""), (DENY, on)), one(("", ""), ("", on))), ("same", "same"), "{on}");
    }
    assert_eq!(one((r#""isEnabled":false"#, off[0]), (r#""isEnabled":false"#, "")), "same");
    assert_eq!(one((DENY, off[0]), ("", off[0])), "both");
    assert_eq!(one((r#""machineID":"there""#, off[0]), (r#""machineID":"there""#, "")), "same");
    assert_eq!(one((DENY, ""), (DENY, r#""groups":[{"id":"g","isEnabled":true},{"id":"g","isEnabled":false}]"#)), "same");
}

#[test]
fn the_section_that_fills_itself() {
    let off = |kind: &str| format!(r#""sections":[{{"id":"s","automatic":"{kind}","isOff":true}},{{"id":"t","members":["r"]}}]"#);
    let deny = |rest: &str| format!(r#""action":"deny",{rest}"#);
    let (unapproved, ends) = (deny(r#""isUnapproved":true"#), deny(r#""lifetime":{"kind":"untilQuit"}"#));
    let both = deny(r#""isUnapproved":true,"lifetime":{"kind":"untilQuit"}"#);
    for (rule, kind, wanted) in [
        (unapproved.as_str(), "unapproved", "lost"), (&unapproved, "temporary", "same"), (&ends, "temporary", "lost"), (&ends, "unapproved", "same"), (&both, "temporary", "lost"), (DENY, "unapproved", "same"),
        (DENY, "temporary", "same"),
    ] {
        assert_eq!(one((rule, ""), (rule, &off(kind))), wanted, "{rule} {kind}");
    }
    let two = r#""sections":[{"id":"s","automatic":"temporary","isOff":true},{"id":"t","automatic":"unapproved"}]"#;
    assert_eq!(one((&both, ""), (&both, two)), "same");
    let block = deny(r#""isAutomaticBlock":true,"isUnapproved":true"#);
    assert_eq!(one((&block, ""), (&block, &off("unapproved"))), "same");
    assert_eq!(one((&block, ""), (&block, r#""sections":[{"id":"s","groups":["g"],"isOff":true}]"#)), "same");
    let allow = r#""isAutomaticBlock":true,"isUnapproved":true"#;
    assert_eq!(one((allow, &off("unapproved")), (allow, "")), "shown");
    assert_eq!(SCANNERS, "00000000-0000-0000-0000-5CA77E250001");
    let scanner = deny(&format!(r#""groupID":"{SCANNERS}","lifetime":{{"kind":"untilQuit"}}"#));
    let groups = format!(r#""groups":[{{"id":"{SCANNERS}","isEnabled":true}}]"#);
    assert_eq!(one((&scanner, &groups), (&scanner, &format!("{groups},{}", off("temporary")))), "same");
}

#[test]
fn what_a_rule_stands_for() {
    let condition = |app: &str, server: &str, port: &str| format!(r#""condition":{{"app":{app},"server":{server},"port":{port},"transport":"any"}}"#);
    let (app, server, port) = (r#"{"kind":"any"}"#, r#"{"kind":"any"}"#, r#"{"any":{}}"#);
    let apps = |rest: &str| format!(r#""appGroups":[{{"id":"a","name":"A","members":[],"tags":["t"]{rest}}}]"#);
    let schedules = |days: &str| format!(r#""schedules":[{{"id":"s","name":"S","weekdays":[{days}],"windows":[]}}]"#);
    let cases = [
        (condition(r#"{"kind":"group","group":"a"}"#, server, port), apps(""), apps(r#","machineID":"x""#)),
        (condition(r#"{"kind":"tag","tag":"t"}"#, server, port), apps(""), apps(r#","machineID":"x""#)),
        (condition(app, r#"{"kind":"group","value":"h"}"#, port), r#""hostGroups":[{"id":"h","name":"H","entries":["a"]}]"#.into(), r#""hostGroups":[{"id":"h","name":"H","entries":["b"]}]"#.into()),
        (condition(app, server, r#"{"group":{"_0":"p"}}"#), r#""portGroups":[{"id":"p","name":"P","entries":["1"]}]"#.into(), r#""portGroups":[{"id":"p","name":"P","entries":["2"]}]"#.into()),
        (r#""scheduleID":"s""#.into(), schedules("1"), schedules("2")),
        (condition(r#"{"kind":"group","group":"a"}"#, server, port), format!("{},{}", apps(r#","scheduleID":"s""#), schedules("1")), format!("{},{}", apps(r#","scheduleID":"s""#), schedules("2"))),
        (String::new(), r#""sections":[{"id":"x","members":["r"]}]"#.into(), r#""sections":[{"id":"x","members":["r"],"scheduleID":"s"}]"#.into()),
        (String::new(), format!(r#"{},"sections":[{{"id":"x","members":["r"],"scheduleID":"s"}}]"#, schedules("1")), format!(r#"{},"sections":[{{"id":"x","members":["r"],"scheduleID":"s"}}]"#, schedules("2"))),
    ];
    for (named, before, after) in &cases {
        let deny = if named.is_empty() { DENY.to_owned() } else { format!("{DENY},{named}") };
        assert_eq!((one((named, before), (named, after)), one((&deny, before), (&deny, after))), ("shown", "lost"), "{named}");
        assert_eq!(one((named, before), (named, before)), "same", "{named}");
        let other = r#""scheduleID":"q""#;
        if !named.is_empty() {
            assert_eq!(one((other, before), (other, after)), "same", "{named}");
        }
        for (was, is) in [(r#""name":"A""#, r#""name":"B""#), (r#""name":"H""#, r#""name":"I""#), (r#""name":"P""#, r#""name":"Q""#), (r#""name":"S""#, r#""name":"T""#), (r#""tags":["t"]"#, r#""tags":["t"],"category":"c""#)] {
            assert_eq!(one((named, before), (named, &before.replace(was, is))), "same", "{named} {is}");
        }
    }
    let (named, days) = (r#""scheduleID":"s""#, schedules("1,2"));
    assert_eq!(one((named, &days), (named, &schedules("2,1"))), "same");
    let host = condition(app, r#"{"kind":"host","value":"h"}"#, port);
    assert_eq!(one((&host, &cases[2].1), (&host, &cases[2].2)), "same");
}

#[test]
fn added_and_removed_rules() {
    let [allow, deny, ask] = ["allow", "deny", "ask"].map(|action| rule(&format!(r#""action":"{action}""#)));
    let of = |mine: &[Value], theirs: &[Value]| found(setup(mine, ""), setup(theirs, ""));
    assert_eq!(of(&[], &[allow.clone()]), Changes { shown: vec![0], ..Changes::default() });
    assert_eq!(of(&[], &[ask.clone()]), Changes { shown: vec![0], ..Changes::default() });
    assert_eq!(of(&[], &[deny.clone()]), Changes { blocking: 1, ..Changes::default() });
    assert_eq!(of(&[allow.clone()], &[]), Changes { gone: 1, ..Changes::default() });
    assert_eq!(of(&[deny.clone()], &[]), Changes { lost: vec![0], ..Changes::default() });
    assert_eq!(of(&[ask], &[]), Changes { lost: vec![0], ..Changes::default() });
    assert_eq!(of(&[over(&deny, r#""isEnabled":false"#)], &[]), Changes { gone: 1, ..Changes::default() });
    let other = over(&allow, r#""id":"q""#);
    assert_eq!(of(&[other.clone(), deny], &[other, allow]), Changes { shown: vec![1], lost: vec![1], ..Changes::default() });
}

#[test]
fn a_managed_rule_is_lost_whatever_the_file_has() {
    assert_eq!(one((DENY, r#""managed":["r"]"#), (DENY, "")), "lost");
    assert_eq!(one(("", r#""managed":["r"]"#), ("", "")), "shown");
}

#[test]
fn another_order_is_refused() {
    let is_shown = |mine: Value, theirs: Value| changes(&Value::object([("here", Value::from("here")), ("mine", mine), ("theirs", theirs)])).unwrap().is_some();
    let (a, b) = (rule(r#""id":"a""#), rule(r#""id":"b""#));
    let both = [a.clone(), b.clone()];
    let ordered = r#""order":["a","l","b"],"listIDs":["l"]"#;
    assert!(is_shown(setup(&both, ordered), setup(&both, ordered)));
    assert!(is_shown(setup(&both, ""), setup(&both, "")));
    assert!(!is_shown(setup(&both, ordered), setup(&both, "")) && !is_shown(setup(&both, ""), setup(&both, ordered)));
    assert!(!is_shown(setup(&both, ordered), setup(&both, r#""order":["l","a","b"],"listIDs":["l"]"#)));
    assert!(!is_shown(setup(&both, r#""order":[]"#), setup(&both, "")));
    assert!(is_shown(setup(&both, r#""order":["x","a","b"]"#), setup(&both, r#""order":["a","y","b"]"#)));
    assert!(!is_shown(setup(&[a.clone()], r#""order":["a"]"#), setup(&both, r#""order":["b","a"]"#)));
    assert!(is_shown(setup(&[a.clone()], r#""order":["a"]"#), setup(&[a, over(&b, DENY)], r#""order":["b","a"]"#)));
    assert_eq!(changes(&Value::Null), None);
}
