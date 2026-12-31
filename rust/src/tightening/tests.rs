use super::*;
use Edit::{Group, NewRule, Object, Profile, Rule, RuleByProgram};

fn with(item: &str, changes: &[(&str, &str)]) -> String {
    let mut members = members(&Value::read_saved(item.as_bytes()).unwrap()).unwrap();
    for (name, value) in changes {
        members.retain(|(field, _)| field != name);
        if *value != "null" {
            members.push(((*name).to_owned(), Value::read_saved(value.as_bytes()).unwrap()));
        }
    }
    Value::Object(members).write()
}

const RULE: &str = r#"{"action":"deny","condition":{"app":{"kind":"any"},"server":{"kind":"host","value":"a.example"}},"createdAt":1,"groupID":"G","id":"R","isEnabled":true,"isPriority":false,"isUnapproved":false,"lifetime":{"kind":"forever"},"matchCount":0,"name":"","notes":"","sortOrder":0}"#;

fn rule_with(changes: &[(&str, &str)]) -> String {
    with(RULE, changes)
}

fn safe(edit: Edit, before: &str, after: &str) -> bool {
    holds_more(edit, before.as_bytes(), after.as_bytes())
}

const ALLOW: (&str, &str) = ("action", r#""allow""#);
const ASK: (&str, &str) = ("action", r#""ask""#);
const PASS: (&str, &str) = ("action", r#""pass""#);
const OFF: (&str, &str) = ("isEnabled", "false");
const PRIORITY: (&str, &str) = ("isPriority", "true");

const FIELDS: &[(&str, &str)] = &[
    ("id", r#""S""#), ("condition", "{}"), ("createdAt", "2"), ("groupID", r#""H""#), ("exceptionForBlocklistID", r#""B""#), ("isAutomaticBlock", "true"),
    ("extras", r#"{"alert":true,"capture":false}"#), ("scheduleID", r#""S""#), ("scheduledAction", r#""deny""#), ("blocksUnlessAllowed", "true"), ("coversHelpers", "true"),
    ("vpn", r#""required""#), ("exitCountry", "{}"), ("sectionScheduleID", r#""S""#), ("machineID", r#""M""#), ("routeVia", "{}"), ("routeIfUnavailable", r#""block""#),
    ("routeFallback", "{}"), ("serviceClass", r#""background""#), ("ofALaterVersion", "1"),
];

#[test]
fn what_never_decides_may_change_and_nothing_else() {
    for edit in [Rule, RuleByProgram] {
        for change in [("name", r#""x""#), ("notes", r#""x""#), ("sortOrder", "9"), ("isUnapproved", "true"), ("modifiedAt", "5"), ("lastMatchedAt", "5"), ("matchCount", "5")] {
            assert!(safe(edit, RULE, &rule_with(&[change])) && safe(edit, &rule_with(&[change]), RULE), "{change:?}");
        }
        for change in FIELDS {
            assert!(!safe(edit, RULE, &rule_with(&[*change])) && !safe(edit, &rule_with(&[*change]), RULE), "{change:?}");
        }
    }
}

#[test]
fn only_a_stricter_action_tightens() {
    let order = ["allow", "ask", "deny"];
    for (from, old) in order.iter().enumerate() {
        for (to, new) in order.iter().enumerate() {
            let of = |action: &str| rule_with(&[("action", &format!("\"{action}\""))]);
            assert_eq!(safe(Rule, &of(old), &of(new)), to >= from, "{old} {new}");
        }
        let of = rule_with(&[("action", &format!("\"{old}\""))]);
        for other in [rule_with(&[PASS]), rule_with(&[("action", r#""later""#)])] {
            assert!(!safe(Rule, &of, &other) && !safe(Rule, &other, &of), "{old}");
        }
    }
}

const DENY: (&str, &str) = ("action", r#""deny""#);

#[test]
fn an_allow_that_routes_keeps_its_action_and_priority() {
    let plain = rule_with(&[ALLOW, PRIORITY]);
    let to = |rule: &str, change| safe(Rule, rule, &with(rule, &[change]));
    let unprioritized = ("isPriority", "false");
    assert!(to(&plain, unprioritized) && to(&plain, ASK) && to(&plain, DENY));
    for route in [("routeVia", "{}"), ("routeIfUnavailable", r#""block""#), ("routeFallback", "{}"), ("serviceClass", r#""background""#)] {
        let routed = with(&plain, &[route]);
        assert!(!to(&routed, unprioritized) && !to(&routed, ASK) && !to(&routed, DENY), "{route:?}");
        assert!(to(&with(&routed, &[ASK]), DENY), "only an Allow routes");
    }
    let exempt = with(&plain, &[("vpn", r#""exempt""#)]);
    assert!(!to(&exempt, ASK) && !to(&exempt, DENY) && to(&exempt, unprioritized));
    let who = |verified: &str| format!(r#"{{"app":{{"kind":"any"}}{verified}}}"#);
    for kept in [("vpn", r#""required""#), ("exitCountry", "{}")] {
        for (verified, is_free) in [("", true), (r#","verifiedOnly":false"#, true), (r#","verifiedOnly":true"#, false), (r#","verifiedOnly":"later""#, false)] {
            let rule = with(&plain, &[kept, ("condition", &who(verified))]);
            assert!(to(&rule, ASK) == is_free && to(&rule, DENY) == is_free && to(&rule, unprioritized), "{kept:?} {verified}");
        }
    }
    let verified = with(&plain, &[("condition", &who(r#","verifiedOnly":true"#))]);
    assert!(to(&verified, ASK) && to(&verified, DENY));
}

#[test]
fn an_allow_for_a_program_does_not_become_a_question() {
    let app = |kind: &str| format!(r#"{{"app":{{"kind":"{kind}"}}}}"#);
    let conditions = [app("app"), app("group"), app("tag"), app("developer"), app("appleServices"), app("later"), "{}".to_owned(), r#"{"app":"any"}"#.to_owned(), "1".to_owned(),
                      r#"{"app":{"kind":"any"},"via":{}}"#.to_owned(), r#"{"app":{"kind":"any"},"script":{}}"#.to_owned()];
    for condition in &conditions {
        let allow = rule_with(&[ALLOW, ("condition", condition)]);
        assert!(!safe(Rule, &allow, &with(&allow, &[ASK])) && safe(Rule, &allow, &with(&allow, &[DENY])), "{condition}");
        assert!(safe(Rule, &with(&allow, &[ASK]), &with(&allow, &[DENY])), "both are about the same programs");
    }
    let helpers = rule_with(&[ALLOW, ("coversHelpers", "true")]);
    assert!(!safe(Rule, &helpers, &with(&helpers, &[ASK])) && safe(Rule, &helpers, &with(&helpers, &[DENY])));
}

#[test]
fn a_rule_that_does_something_else_on_its_schedule_gains_and_loses_nothing() {
    let until = ("lifetime", r#"{"date":10,"kind":"until"}"#);
    for (scheduled, denies, allows) in [("null", true, true), (r#""deny""#, true, false), (r#""allow""#, false, true), (r#""ask""#, false, false), (r#""pass""#, false, false), ("1", false, false)] {
        for edit in [Rule, RuleByProgram] {
            let deny = rule_with(&[until, ("scheduledAction", scheduled)]);
            assert_eq!(safe(edit, &deny, &with(&deny, &[PRIORITY])), denies, "{scheduled}");
            assert_eq!(safe(edit, &deny, &with(&deny, &[("lifetime", r#"{"kind":"forever"}"#)])), denies, "{scheduled}");
            let allow = rule_with(&[ALLOW, PRIORITY, ("scheduledAction", scheduled)]);
            assert_eq!(safe(edit, &allow, &with(&allow, &[("isPriority", "false")])), allows, "{scheduled}");
        }
    }
}

#[test]
fn a_rule_that_fills_a_group_keeps_what_it_does() {
    let until = ("lifetime", r#"{"date":10,"kind":"until"}"#);
    for (extras, is_safe) in [(r#"{"alert":true,"capture":true,"sound":"Ping"}"#, true), (r#"{"alert":false,"capture":false,"hostGroupID":"H"}"#, false), (r#"{"appGroupID":"A"}"#, false), ("1", false)] {
        let (deny, allow) = (rule_with(&[until, ("extras", extras)]), rule_with(&[ALLOW, PRIORITY, ("extras", extras)]));
        for (rule, change) in [(&deny, PRIORITY), (&deny, ("lifetime", r#"{"kind":"forever"}"#)), (&allow, DENY), (&allow, ASK), (&allow, ("isPriority", "false"))] {
            assert_eq!(safe(Rule, rule, &with(rule, &[change])), is_safe, "{extras} {change:?}");
        }
        assert!(safe(Rule, &with(&deny, &[OFF]), &deny) && safe(Rule, &deny, &with(&deny, &[("name", r#""x""#)])));
    }
}

#[test]
fn priority_holds_more_on_a_deny_and_less_on_an_allow() {
    assert!(safe(Rule, RULE, &rule_with(&[PRIORITY])) && !safe(Rule, &rule_with(&[PRIORITY]), RULE));
    assert!(!safe(Rule, &rule_with(&[ALLOW]), &rule_with(&[ALLOW, PRIORITY])));
    for action in [ASK, PASS] {
        assert!(!safe(Rule, &rule_with(&[action]), &rule_with(&[action, PRIORITY])) && !safe(Rule, &rule_with(&[action, PRIORITY]), &rule_with(&[action])));
    }
    assert!(!safe(Rule, &rule_with(&[ALLOW]), &rule_with(&[PRIORITY])), "with the action it is another rule");
}

#[test]
fn a_deny_may_last_longer() {
    let until = |end: &str| rule_with(&[("lifetime", &format!(r#"{{"date":{end},"kind":"until"}}"#))]);
    let session = rule_with(&[("lifetime", r#"{"kind":"untilQuit"}"#)]);
    assert!(safe(Rule, &until("10"), &until("10.5")) && safe(Rule, &until("10.5"), &until("11")) && safe(Rule, &until("10"), RULE) && safe(Rule, &session, RULE));
    assert!(!safe(Rule, &until("11"), &until("10.5")) && !safe(Rule, RULE, &until("10")) && !safe(Rule, &session, &until("10")) && !safe(Rule, &until("10"), &session));
    let allow = |rule: &str| with(rule, &[ALLOW]);
    assert!(!safe(Rule, &allow(&until("10")), &allow(RULE)) && !safe(Rule, &allow(RULE), &allow(&until("10"))));
}

#[test]
fn turning_on_is_safe_for_the_lock_and_for_a_program_only_when_it_blocks() {
    let (off, allow, allow_off) = (rule_with(&[OFF]), rule_with(&[ALLOW]), rule_with(&[ALLOW, OFF]));
    assert!(safe(Rule, &off, RULE) && safe(Rule, &allow_off, &allow) && !safe(Rule, RULE, &off) && !safe(Rule, &allow, &allow_off));
    assert!(safe(RuleByProgram, &off, RULE) && !safe(RuleByProgram, &allow_off, &allow) && !safe(RuleByProgram, RULE, &off));
    assert!(safe(RuleByProgram, &allow_off, &with(&off, &[("condition", "{}")])) && !safe(RuleByProgram, &off, &rule_with(&[ASK, OFF])));
}

#[test]
fn a_new_rule_only_blocks() {
    let blocks = |changes: &[(&str, &str)]| holds_more(NewRule, b"", rule_with(changes).as_bytes());
    assert!(blocks(&[]) && blocks(&[OFF]) && !blocks(&[ALLOW]) && !blocks(&[ASK]) && !blocks(&[PASS]) && !blocks(&[("action", "null")]));
    let harmless = ["id", "condition", "createdAt", "groupID", "isAutomaticBlock", "extras", "scheduleID", "scheduledAction", "coversHelpers", "sectionScheduleID", "machineID"];
    for change in FIELDS {
        assert_eq!(blocks(&[*change]), harmless.contains(&change.0), "{change:?}");
    }
    assert!(!blocks(&[("scheduledAction", r#""allow""#)]));
    for extras in [r#"{"alert":false,"capture":false,"hostGroupID":"H"}"#, r#"{"alert":false,"capture":false,"appGroupID":"A"}"#, r#"{"later":1}"#, "1"] {
        assert!(!blocks(&[("extras", extras)]), "{extras}");
    }
    assert!(blocks(&[("extras", r#"{"alert":false,"capture":true,"sound":"Ping"}"#)]));
}

const GROUP: &str = r#"{"color":"blue","id":"G","isEnabled":false,"name":"Work","sortOrder":0}"#;

#[test]
fn a_group_is_named_moved_and_turned_on() {
    let on = with(GROUP, &[("isEnabled", "true")]);
    assert!(safe(Group, GROUP, &with(&on, &[("name", r#""x""#), ("color", r#""red""#), ("sortOrder", "3")])) && !safe(Group, &on, GROUP));
    for change in [("id", r#""H""#), ("machineID", r#""M""#), ("keepsAtBottom", "true"), ("ofALaterVersion", "1")] {
        assert!(!safe(Group, &on, &with(&on, &[change])) && !safe(Group, &with(&on, &[change]), &on), "{change:?}");
    }
}

#[test]
fn an_object_is_only_named() {
    let object = r#"{"entries":["a","b"],"id":"H","kind":"group","name":"Servers"}"#;
    assert!(safe(Object, object, &with(object, &[("name", r#""x""#)])));
    for change in [("entries", r#"["a"]"#), ("entries", r#"["b","a"]"#), ("id", r#""I""#), ("ports", r#"["1"]"#), ("kind", r#""host""#), ("name2", "1")] {
        assert!(!safe(Object, object, &with(object, &[change])), "{change:?}");
    }
}

#[test]
fn a_profile_tightens_only_in_clear_steps() {
    let profile = r#"{"activatesOnEthernet":false,"autoSwitch":true,"enabledBlocklistIDs":["A","B"],"enabledGroupIDs":[],"id":"P","incomingDefault":"allow","isFallback":false,"mode":"alert","name":"Home","sortOrder":0,"symbolName":"x","wifiNetworks":[]}"#;
    for change in [("name", r#""x""#), ("symbolName", r#""y""#), ("enabledBlocklistIDs", r#"["C","B","A"]"#), ("enabledBlocklistIDs", r#"["B","A"]"#),
                   ("enabledGroupIDs", r#"["G"]"#), ("mode", r#""silentDeny""#), ("incomingDefault", r#""deny""#), ("trustsLocalNetwork", "false")] {
        assert!(safe(Profile, profile, &with(profile, &[change])), "{change:?}");
    }
    for change in [("sortOrder", "4"), ("enabledBlocklistIDs", r#"["A","C"]"#), ("mode", r#""silentAllow""#), ("mode", r#""later""#), ("trustsLocalNetwork", "true"), ("isFallback", "true"),
                   ("autoSwitch", "false"), ("scheduleID", r#""S""#), ("machineID", r#""M""#), ("wifiNetworks", r#"["n"]"#), ("dnsDomainResolvers", "[]"),
                   ("activatesOnEthernet", "true"), ("activatesAtDailyBytes", "1"), ("ofALaterVersion", "1"), ("id", r#""Q""#)] {
        assert!(!safe(Profile, profile, &with(profile, &[change])), "{change:?}");
    }
    let limited = with(profile, &[("activatesAtDailyBytes", "18446744073709551615")]);
    assert!(!safe(Profile, &limited, &with(&limited, &[("activatesAtDailyBytes", "18446744073709551614")])), "a number no f64 holds");
    assert!(!safe(Profile, &with(profile, &[("incomingDefault", r#""deny""#)]), profile) && !safe(Profile, &with(profile, &[("trustsLocalNetwork", "false")]), profile));
}

#[test]
fn what_cannot_be_read_is_not_safe() {
    let deep = "[".repeat(100_000);
    for broken in ["", "null", "[]", "{}", "1", "{\"action\":", "\u{0}", &deep, r#""x""#] {
        for edit in [Rule, RuleByProgram, NewRule, Group, Object, Profile] {
            assert!(!safe(edit, RULE, broken), "{edit:?}");
            assert!(edit == NewRule || !safe(edit, broken, RULE), "{edit:?}");
            assert!(!safe(edit, broken, broken));
        }
    }
    assert!(!holds_more(Rule, RULE.as_bytes(), b"\xff\xfe"));
    assert_eq!((Edit::numbered(0), Edit::numbered(2), Edit::numbered(5), Edit::numbered(6)), (Some(Rule), Some(NewRule), Some(Profile), None));
}

#[test]
fn a_mode_is_stricter_than_the_ones_below_it() {
    let order = [1, 0, 2].map(|number| mode_numbered(number).unwrap());
    for (one, new) in order.iter().enumerate() {
        for (two, old) in order.iter().enumerate() {
            assert_eq!(is_stricter_mode(*new, *old), one > two);
        }
    }
    assert_eq!(mode_numbered(3), None);
}

#[test]
fn a_policy_gives_nothing_up_when_it_is_the_stricter_of_both() {
    let none = Policy { priority: None, block: 0, notify: false, webhook: false, capture: false };
    let with = |priority| Policy { priority, ..none };
    for (one, two, both) in [
        (None, None, None), (None, Some(0), None), (None, Some(1), None), (None, Some(2), Some(2)), (Some(0), None, None), (Some(1), None, Some(1)), (Some(2), None, Some(2)),
        (Some(0), Some(0), Some(0)), (Some(0), Some(1), Some(1)), (Some(2), Some(1), Some(2)),
    ] {
        assert_eq!(with(one).with(with(two)).priority, both, "{one:?} {two:?}");
    }
    let all = Policy { priority: Some(2), block: 2, notify: true, webhook: true, capture: true };
    assert_eq!((none.with(all), all.with(none)), (all, all));
    assert!(!none.gives_up(all) && all.gives_up(none) && !all.gives_up(all));
    for less in [Policy { block: 1, ..all }, Policy { notify: false, ..all }, Policy { webhook: false, ..all }, Policy { capture: false, ..all }, Policy { priority: Some(1), ..all }] {
        assert!(all.gives_up(less) && !less.gives_up(all));
    }
    assert!(with(None).gives_up(with(Some(1))) && with(Some(1)).gives_up(with(None)), "neither is known to be the stricter one");
    assert!(all.is_known() && !with(Some(3)).is_known() && !Policy { block: 3, ..none }.is_known());
}
