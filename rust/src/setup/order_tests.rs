use super::*;

const LISTS: &str = r#""reading":{"lists":["CCCCCCCC-0000-4000-8000-000000000001"],"held":[]}"#;
const LIST: &str = "CCCCCCCC-0000-4000-8000-000000000001";
const GROUP: &str = "AAAAAAAA-0000-4000-8000-000000000001";
const OTHER_GROUP: &str = "AAAAAAAA-0000-4000-8000-000000000002";

fn rule_id(number: usize) -> String {
    format!("BBBBBBBB-0000-4000-8000-{number:012}")
}

fn section_id(number: usize) -> String {
    format!("DDDDDDDD-0000-4000-8000-{number:012}")
}

fn rule(number: usize, server: &str, more: &str) -> String {
    let own_id = rule_id(number);
    format!(
        r#"{{"id":"{own_id}","name":"","notes":"","action":"deny","isEnabled":true,"groupID":"{GROUP}","createdAt":{number},"matchCount":0,"sortOrder":{number},"isPriority":false,"isUnapproved":false,"lifetime":{{"kind":"forever"}},
        "condition":{{"app":{{"kind":"any"}},"server":{server},"port":{{"any":{{}}}},"transport":"any","direction":"outgoing","verifiedOnly":false}}{more}}}"#
    )
}

fn run_with(setup: &mut Setup, reading: &str, commands: &str) -> Value {
    let block = |permit: String| format!(r#"{{"now":0,{reading}{permit}"do":[{commands}]}}"#);
    let answer = setup.run(block(String::new()).as_bytes());
    match answer.get("permit").and_then(Value::whole) {
        Some(permit) => setup.run(block(format!(r#""permitted":{permit},"#)).as_bytes()),
        None => answer,
    }
}

fn run(setup: &mut Setup, commands: &str) -> Value {
    run_with(setup, &format!("{LISTS},"), commands)
}

fn is_question(setup: &mut Setup, commands: &str) -> bool {
    setup.run(format!(r#"{{"now":0,{LISTS},"do":[{commands}]}}"#).as_bytes()).text_at("result") == Some("question")
}

fn order(setup: &Setup) -> Vec<String> {
    setup.state().get("layout").and_then(|layout| layout.get("order")?.get("ids").cloned()).map_or_else(Vec::new, |ids| ids.list().iter().filter_map(Value::text).map(str::to_owned).collect())
}

fn quoted(ids: &[String]) -> String {
    ids.iter().map(|own_id| format!("\"{own_id}\"")).collect::<Vec<_>>().join(",")
}

fn started() -> Setup {
    let mut setup = Setup::default();
    let rules: Vec<String> = (1..5).map(|number| rule(number, &format!(r#"{{"kind":"host","value":"h{number}.example"}}"#), "")).collect();
    let groups = [GROUP, OTHER_GROUP].map(|own_id| format!(r#"{{"id":"{own_id}","name":"G","color":"red","isEnabled":true,"sortOrder":0}}"#)).join(",");
    let from: Vec<String> = (1..5).map(rule_id).chain([LIST.to_owned()]).collect();
    let answer = run(
        &mut setup,
        &format!(
            r#"{{"do":"put","kind":"groups","gone":[],"items":[{groups}]}},{{"do":"put","kind":"rules","gone":[],"items":[{}]}},{{"do":"start","kind":"order","covers":[],"from":[{}]}}"#,
            rules.join(","),
            quoted(&from)
        ),
    );
    assert_eq!(answer.text_at("result"), Some("done"), "{answer:?}");
    assert_eq!(order(&setup), from);
    setup
}

fn add_section(setup: &mut Setup, number: usize, more: &str) {
    let own_id = section_id(number);
    let answer = run(setup, &format!(r#"{{"do":"add","kind":"separators","item":{{"id":"{own_id}","name":"S","color":"red","members":[],"isCollapsed":false{more}}}}}"#));
    assert_eq!(answer.text_at("result"), Some("done"), "{answer:?}");
}

fn assign(setup: &mut Setup, rules: &[usize], section: usize) {
    let ids: Vec<String> = rules.iter().copied().map(rule_id).collect();
    let answer = run(setup, &format!(r#"{{"do":"assign","kind":"separators","ids":[{}],"to":"{}"}}"#, quoted(&ids), section_id(section)));
    assert_eq!(answer.text_at("result"), Some("done"), "{answer:?}");
}

fn places(setup: &Setup) -> Vec<usize> {
    order(setup).iter().map(|own_id| (1..10).find(|number| rule_id(*number) == *own_id).unwrap_or(0)).collect()
}

#[test]
fn what_joins_a_section_goes_to_its_end_and_does_not_move_it() {
    let mut setup = started();
    add_section(&mut setup, 1, "");
    assign(&mut setup, &[2, 3], 1);
    assign(&mut setup, &[1], 1);
    assert_eq!(places(&setup), [2, 3, 1, 4, 0]);
}

#[test]
fn any_move_is_a_question_and_a_section_moves_whole() {
    let mut setup = started();
    add_section(&mut setup, 1, "");
    assign(&mut setup, &[2, 3], 1);
    let command = format!(r#"{{"do":"moveSection","kind":"order","id":"{}","before":null}}"#, section_id(1));
    assert!(is_question(&mut setup, &command));
    assert_eq!(places(&setup), [1, 2, 3, 4, 0]);
    run(&mut setup, &command);
    assert_eq!(places(&setup), [1, 4, 0, 2, 3]);
    let command = format!(r#"{{"do":"move","kind":"order","ids":["{}"],"before":"{}"}}"#, rule_id(1), rule_id(3));
    assert!(is_question(&mut setup, &command));
    run(&mut setup, &command);
    let found = places(&setup);
    assert!(found == [4, 0, 2, 3, 1] || found == [4, 0, 1, 2, 3], "{found:?}");
}

#[test]
fn a_new_rule_goes_above_what_takes_all_it_matches_and_a_new_list_above_a_rule_for_everything() {
    let mut setup = started();
    let new = rule(5, r#"{"kind":"any"}"#, "");
    run(&mut setup, &format!(r#"{{"do":"put","kind":"rules","gone":[],"items":[{new}]}},{{"do":"reconcile","kind":"order","covers":[{{"id":"{}","by":["{}"]}}]}}"#, rule_id(5), rule_id(3)));
    assert_eq!(places(&setup), [1, 2, 5, 3, 4, 0]);
    let second = "CCCCCCCC-0000-4000-8000-000000000002";
    run_with(&mut setup, &format!(r#""reading":{{"lists":["{LIST}","{second}"],"held":[]}},"#), r#"{"do":"reconcile","kind":"order","covers":[]}"#);
    assert_eq!(order(&setup).iter().position(|own_id| own_id == second), Some(2));
}

#[test]
fn rules_that_are_gone_leave_the_order_unless_they_are_held() {
    let mut setup = started();
    let gone = format!(r#"{{"do":"put","kind":"rules","items":[],"gone":["{}","{}"]}},{{"do":"reconcile","kind":"order","covers":[]}}"#, rule_id(2), rule_id(3));
    run_with(&mut setup, &format!(r#""reading":{{"lists":["{LIST}"],"held":["{}"]}},"#, rule_id(3)), &gone);
    assert_eq!(places(&setup), [1, 3, 4, 0]);
}

#[test]
fn what_is_kept_at_the_bottom_stays_there() {
    let mut setup = started();
    add_section(&mut setup, 1, r#","keepsAtBottom":true"#);
    assign(&mut setup, &[1], 1);
    assert_eq!(places(&setup), [2, 3, 4, 0, 1]);
    run(&mut setup, &format!(r#"{{"do":"move","kind":"order","ids":["{}"],"before":null}}"#, rule_id(2)));
    assert_eq!(places(&setup), [3, 4, 0, 2, 1]);
}

#[test]
fn a_rule_leaves_an_automatic_section_only_by_its_state() {
    let mut setup = started();
    let waiting = rule(2, r#"{"kind":"any"}"#, "").replace(r#""isUnapproved":false"#, r#""isUnapproved":true"#);
    run(&mut setup, &format!(r#"{{"do":"put","kind":"rules","gone":[],"items":[{waiting}]}}"#));
    add_section(&mut setup, 1, r#","automatic":"unapproved","isBelow":true"#);
    let before = order(&setup);
    let out = format!(r#"{{"do":"move","kind":"order","ids":["{}"],"before":null}}"#, rule_id(2));
    assert!(!is_question(&mut setup, &out));
    assert_eq!(order(&setup), before);
    let second = format!(r#"{{"do":"add","kind":"separators","item":{{"id":"{}","name":"S","color":"red","members":[],"isCollapsed":false,"automatic":"unapproved"}}}}"#, section_id(2));
    assert_eq!(run(&mut setup, &second).text_at("why"), Some("present"));
}

#[test]
fn a_rule_taken_out_of_the_section_of_its_group_stays_out() {
    let mut setup = started();
    add_section(&mut setup, 1, "");
    run(&mut setup, &format!(r#"{{"do":"assignGroups","kind":"separators","ids":["{GROUP}"],"to":"{}"}}"#, section_id(1)));
    run(&mut setup, &format!(r#"{{"do":"assign","kind":"separators","ids":["{}"]}}"#, rule_id(2)));
    let state = setup.state();
    let section = state.get("separators").map(Value::list).and_then(<[Value]>::first).cloned().unwrap();
    assert_eq!(section.get("excluded").map(Value::list), Some([Value::from(rule_id(2).as_str())].as_slice()));
    assert_eq!(section.get("groups").map(Value::list), Some([Value::from(GROUP)].as_slice()));
}

#[test]
fn an_assignment_that_changes_nothing_writes_nothing() {
    let mut setup = started();
    add_section(&mut setup, 1, "");
    assign(&mut setup, &[1, 2, 3], 1);
    let to = section_id(1);
    let groups = format!(r#"{{"do":"assignGroups","kind":"separators","ids":["{GROUP}","{OTHER_GROUP}"],"to":"{to}"}}"#);
    let one = format!(r#"{{"do":"assign","kind":"separators","ids":["{}"],"to":"{to}"}}"#, rule_id(4));
    for command in [groups, one] {
        run(&mut setup, &command);
        let before = setup.state();
        let answer = run(&mut setup, &command);
        assert_eq!(answer.text_at("result"), Some("done"));
        assert!(answer.get("changes").and_then(|changes| changes.get("separators")).is_none());
        assert!(setup.state() == before);
    }
}

#[test]
fn a_group_goes_out_of_every_profile_and_one_profile_is_the_fallback() {
    let mut setup = started();
    let profile = |number: usize, is_fallback: bool| {
        format!(
            r#"{{"id":"EEEEEEEE-0000-4000-8000-{number:012}","name":"P","symbolName":"wifi","mode":"alert","incomingDefault":"deny","wifiNetworks":[],"activatesOnEthernet":false,"isFallback":{is_fallback},"autoSwitch":false,"enabledGroupIDs":["{GROUP}","{OTHER_GROUP}"],"enabledBlocklistIDs":[],"sortOrder":{number}}}"#
        )
    };
    run(&mut setup, &format!(r#"{{"do":"put","kind":"profiles","gone":[],"items":[{},{}]}}"#, profile(1, true), profile(2, false)));
    let doomed = format!(r#"{{"do":"delete","kind":"groups","id":"{OTHER_GROUP}"}}"#);
    assert!(is_question(&mut setup, &doomed));
    run(&mut setup, &doomed);
    let shown = |setup: &Setup, name: &str| -> Vec<Option<Value>> { setup.state().get("profiles").map(Value::list).unwrap_or_default().iter().map(|profile| profile.get(name).cloned()).collect() };
    assert!(shown(&setup, "enabledGroupIDs").iter().all(|groups| groups.as_ref().is_some_and(|groups| groups.list() == [Value::from(GROUP)])));
    run(&mut setup, &format!(r#"{{"do":"change","kind":"profiles","item":{}}}"#, profile(2, true)));
    assert_eq!(shown(&setup, "isFallback"), [Some(Value::Bool(false)), Some(Value::Bool(true))]);
    run(&mut setup, &format!(r#"{{"do":"change","kind":"profiles","item":{}}}"#, profile(2, false)));
    assert_eq!(shown(&setup, "isFallback"), [Some(Value::Bool(false)), Some(Value::Bool(true))]);
    assert_eq!(run(&mut setup, r#"{"do":"delete","kind":"profiles","id":"EEEEEEEE-0000-4000-8000-000000000002"}"#).text_at("why"), Some("inUse"));
}

#[test]
fn what_is_put_again_takes_the_place_it_had() {
    let mut setup = started();
    add_section(&mut setup, 1, "");
    let group = format!(r#"{{"id":"{GROUP}","name":"New","color":"red","isEnabled":true,"sortOrder":0}}"#);
    let section = format!(r#"{{"id":"{}","name":"New","color":"red","members":[],"isCollapsed":false}}"#, section_id(1));
    for (kind, item, count) in [("groups", group, 2), ("separators", section, 1)] {
        assert_eq!(run(&mut setup, &format!(r#"{{"do":"put","kind":"{kind}","gone":[],"items":[{item}]}}"#)).text_at("result"), Some("done"));
        let state = setup.state();
        let shown = state.get(kind).map(Value::list).unwrap();
        assert_eq!((shown.len(), shown[0].text_at("name")), (count, Some("New")), "{kind}");
    }
}

#[test]
fn commands_that_make_no_sense_change_nothing() {
    let mut setup = started();
    let before = setup.state();
    for command in [
        r#"{"do":"move","kind":"order"}"#, r#"{"do":"reconcile","kind":"order"}"#, r#"{"do":"start","kind":"order","from":[]}"#, r#"{"do":"none","kind":"order"}"#,
        r#"{"do":"moveSection","kind":"order","id":"DDDDDDDD-0000-4000-8000-000000000009"}"#, r#"{"do":"arrange","kind":"separators","above":["DDDDDDDD-0000-4000-8000-000000000009"],"below":[]}"#,
        r#"{"do":"put","kind":"order","ids":["x"]}"#, r#"{"do":"add","kind":"groups","item":{}}"#, r#"{"do":"delete","kind":"profiles","id":"EEEEEEEE-0000-4000-8000-000000000009"}"#,
    ] {
        assert_eq!(run(&mut setup, command).text_at("result"), Some("refused"), "{command}");
    }
    assert_eq!(setup.state(), before);
    assert_eq!(setup.ordered(br#"{"do":"start","from":[]}"#).text_at("result"), Some("refused"));
    let kept = setup.ordered(format!(r#"{{"do":"keep","of":["{}","{}"],"ids":["{}"]}}"#, rule_id(1), rule_id(2), rule_id(1)).as_bytes());
    assert_eq!(kept.get("ids"), Some(&Value::texts([rule_id(1), rule_id(2)].iter().map(String::as_str))));
}
