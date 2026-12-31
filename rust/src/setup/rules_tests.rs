use super::*;

const A: &str = "AAAAAAAA-0000-4000-8000-000000000001";
const B: &str = "BBBBBBBB-0000-4000-8000-000000000002";
const C: &str = "CCCCCCCC-0000-4000-8000-000000000003";
const GROUP: &str = "DDDDDDDD-0000-4000-8000-000000000004";
const SCANNERS: &str = "00000000-0000-0000-0000-5CA77E250001";

fn rule(id: &str, action: &str, group: &str, is_on: bool, more: &str) -> String {
    let condition = r#"{"app":{"kind":"any"},"server":{"kind":"host","value":"example.com"},"port":{"any":{}},"transport":"any","direction":"outgoing"}"#;
    let lifetime = if more.contains("lifetime") { "" } else { r#","lifetime":{"kind":"forever"}"# };
    let count = if more.contains("matchCount") { "" } else { r#","matchCount":0"# };
    let order = if more.contains("sortOrder") { "" } else { r#","sortOrder":0"# };
    let name = if more.contains("\"name\"") { "" } else { r#","name":"""# };
    format!(
        r#"{{"id":"{id}","notes":"","action":"{action}","condition":{condition},"isEnabled":{is_on},"createdAt":10,"groupID":"{group}"{lifetime}{count}{order}{name}{more}}}"#
    )
}

fn setup(rules: &[String]) -> Setup {
    let mut setup = Setup::default();
    assert_eq!(setup.load(Kind::Rules, format!("[{}]", rules.join(",")).as_bytes(), 0.0), Loaded::Done);
    assert_eq!(setup.count(Kind::Rules), rules.len());
    setup
}

fn run(setup: &mut Setup, command: &str) -> Value {
    setup.run(format!(r#"{{"now":50,"do":[{{"kind":"rules",{command}}}]}}"#).as_bytes())
}

fn run_permitted(setup: &mut Setup, command: &str) -> Value {
    let permit = setup.revision();
    setup.run(format!(r#"{{"now":50,"permitted":{permit},"do":[{{"kind":"rules",{command}}}]}}"#).as_bytes())
}

fn result(answer: &Value) -> &str {
    answer.text_at("why").or(answer.text_at("result")).unwrap()
}

fn shown(setup: &Setup) -> Vec<Value> {
    setup.state().get("rules").unwrap().list().to_vec()
}

fn find(setup: &Setup, id: &str) -> Value {
    shown(setup).into_iter().find(|rule| rule.text_at("id") == Some(id)).unwrap()
}

fn whole(rule: &Value, name: &str) -> Option<i64> {
    rule.get(name).and_then(Value::whole)
}

fn time(rule: &Value, name: &str) -> Option<f64> {
    rule.get(name).and_then(real)
}

fn left(answer: &Value) -> Vec<(String, String)> {
    let text = |value: &Value, name| value.text_at(name).unwrap().to_owned();
    answer.get("left").unwrap().list().iter().map(|one| (text(one, "id"), text(one, "why"))).collect()
}

fn ids(setup: &Setup) -> Vec<String> {
    shown(setup).iter().map(|rule| rule.text_at("id").unwrap().to_owned()).collect()
}

#[test]
fn a_new_rule_goes_to_the_end_of_its_group_and_asks_nothing() {
    let mut setup = setup(&[rule(A, "deny", GROUP, true, r#","sortOrder":7"#), rule(B, "deny", SCANNERS, true, r#","sortOrder":90"#)]);
    let answer = run(&mut setup, &format!(r#""do":"add","item":{}"#, rule(C, "allow", GROUP, true, "")));
    assert_eq!(result(&answer), "done");
    assert_eq!(whole(&find(&setup, C), "sortOrder"), Some(8));
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"add","item":{}"#, rule(C, "allow", GROUP, true, "")))), "present");
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"add","item":{}"#, rule("EEEEEEEE-0000-4000-8000-000000000005", "pass", GROUP, true, "")))), "invalid");
    assert_eq!(setup.count(Kind::Rules), 3);
}

#[test]
fn a_scanner_brought_switched_off_is_a_choice_and_one_only_listed_is_none() {
    let mut setup = setup(&[]);
    let timed = r#","lifetime":{"kind":"until","date":99}"#;
    run(&mut setup, &format!(r#""do":"add","item":{}"#, rule(A, "deny", SCANNERS, false, timed)));
    run(&mut setup, &format!(r#""do":"add","isListed":true,"item":{}"#, rule(B, "deny", SCANNERS, false, timed)));
    let (chosen, listed) = (find(&setup, A), find(&setup, B));
    assert_eq!((time(&chosen, "modifiedAt"), chosen.get("lifetime").unwrap().text_at("kind")), (Some(10.0), Some("forever")));
    assert_eq!((time(&listed, "modifiedAt"), listed.get("lifetime").unwrap().text_at("kind")), (None, Some("until")));

    let off = |own: &str| format!(r#""do":"switch","isOn":false,"ids":["{B}"]{own}"#);
    assert_eq!(result(&run(&mut setup, &off(r#","isOwn":true"#))), "done");
    assert_eq!(time(&find(&setup, B), "modifiedAt"), None);
    assert_eq!(result(&run(&mut setup, &off(""))), "question");
    assert_eq!(result(&run_permitted(&mut setup, &off(""))), "done");
    assert_eq!(time(&find(&setup, B), "modifiedAt"), Some(50.0));
    assert_eq!(result(&run(&mut setup, &off(""))), "done");
}

#[test]
fn switching_on_is_free_and_switching_off_a_question() {
    let mut setup = setup(&[rule(A, "allow", GROUP, false, ""), rule(B, "deny", GROUP, true, "")]);
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"switch","isOn":true,"ids":["{A}","{B}","{C}"]"#))), "done");
    assert_eq!((time(&find(&setup, A), "modifiedAt"), time(&find(&setup, B), "modifiedAt")), (Some(50.0), None));
    let off = format!(r#""do":"switch","isOn":false,"ids":["{B}"]"#);
    let before = setup.state();
    assert_eq!(result(&run(&mut setup, &off)), "question");
    assert_eq!(setup.state(), before);
    assert_eq!(result(&run_permitted(&mut setup, &off)), "done");
    assert_eq!(find(&setup, B).get("isEnabled"), Some(&Value::Bool(false)));
}

#[test]
fn a_looser_rule_is_a_question_and_a_stricter_one_is_not() {
    let mut setup = setup(&[rule(A, "allow", GROUP, true, r#","matchCount":3,"lastMatchedAt":40"#)]);
    let change = |action: &str, more: &str| format!(r#""do":"change","items":[{}]"#, rule(A, action, GROUP, true, more));
    assert_eq!(result(&run(&mut setup, &change("deny", ""))), "done");
    let now = find(&setup, A);
    assert_eq!((whole(&now, "matchCount"), time(&now, "lastMatchedAt"), time(&now, "modifiedAt")), (Some(3), Some(40.0), Some(50.0)));
    let before = setup.state();
    assert_eq!(result(&run(&mut setup, &change("allow", ""))), "question");
    assert_eq!(setup.state(), before);
    assert_eq!(result(&run_permitted(&mut setup, &change("allow", ""))), "done");
    assert_eq!(find(&setup, A).text_at("action"), Some("allow"));
}

#[test]
fn of_several_changes_those_that_cannot_be_are_left() {
    let mut setup = setup(&[rule(A, "allow", GROUP, true, ""), rule(B, "deny", GROUP, true, ""), rule(C, "deny", GROUP, true, "")]);
    setup.set_built_in(HashSet::from([A.to_owned()]));
    let items = [rule(A, "deny", GROUP, true, ""), rule(B, "deny", GROUP, true, r#","scheduledAction":"pass""#), rule(C, "deny", GROUP, true, r#","name":"Mine""#)];
    let answer = run_permitted(&mut setup, &format!(r#""do":"change","items":[{}]"#, items.join(",")));
    assert_eq!(left(&answer), [(A.to_owned(), "builtIn".to_owned()), (B.to_owned(), "invalid".to_owned())]);
    assert_eq!((find(&setup, A).text_at("action"), find(&setup, C).text_at("name")), (Some("allow"), Some("Mine")));
    let answer = run(&mut setup, &format!(r#""do":"change","unusable":["{C}"],"items":[{}]"#, rule(C, "deny", GROUP, true, "")));
    assert_eq!((left(&answer), find(&setup, C).text_at("name")), (vec![(C.to_owned(), "invalid".to_owned())], Some("Mine")));
    let answer = run(&mut setup, &format!(r#""do":"change","items":[{}]"#, rule(A, "allow", GROUP, true, r#","name":"Mine""#)));
    assert_eq!((result(&answer), left(&answer).len(), find(&setup, A).text_at("name")), ("done", 0, Some("Mine")));
}

#[test]
fn deleting_is_a_question_and_spares_what_engf_ships() {
    let mut setup = setup(&[rule(A, "deny", GROUP, true, ""), rule(B, "deny", GROUP, true, ""), rule(C, "deny", GROUP, true, "")]);
    setup.set_built_in(HashSet::from([A.to_owned()]));
    let delete = format!(r#""do":"delete","ids":["{A}","{B}"]"#);
    assert_eq!(result(&run(&mut setup, &delete)), "question");
    let answer = run_permitted(&mut setup, &delete);
    assert_eq!((left(&answer).len(), ids(&setup)), (1, vec![A.to_owned(), C.to_owned()]));
    assert_eq!(result(&run(&mut setup, &delete)), "done");
}

#[test]
fn only_an_approval_that_moves_a_rule_is_a_question() {
    let mut setup = setup(&[rule(A, "deny", GROUP, true, r#","isUnapproved":true"#)]);
    let approve = |moves: bool| format!(r#""do":"approve","moves":{moves},"ids":["{A}"]"#);
    assert_eq!(result(&run(&mut setup, &approve(true))), "question");
    assert_eq!(result(&run(&mut setup, &approve(false))), "done");
    let rule = find(&setup, A);
    assert_eq!((rule.get("isUnapproved"), time(&rule, "modifiedAt")), (Some(&Value::Bool(false)), None));
}

#[test]
fn a_copy_starts_anew_with_a_list_of_its_own() {
    let own = rule(A, "deny", GROUP, true, r#","name":"Ads","matchCount":4,"lastMatchedAt":20,"modifiedAt":30"#)
        .replace(r#"{"kind":"host","value":"example.com"}"#, &format!(r#"{{"kind":"group","value":"{A}"}}"#));
    let mut setup = setup(&[own]);
    let list = format!(r#"[{{"id":"{A}","name":"Servers","kind":"group","entries":["a.com","b.com"]}}]"#);
    assert_eq!(setup.load(Kind::HostGroups, list.as_bytes(), 0.0), Loaded::Done);
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"copy","id":"{A}","as":"{B}""#))), "done");
    let copy = find(&setup, B);
    assert_eq!((copy.text_at("name"), whole(&copy, "matchCount"), whole(&copy, "sortOrder"), time(&copy, "createdAt")), (Some("Ads copy"), Some(0), Some(1), Some(50.0)));
    assert!(copy.get("modifiedAt").is_none() && copy.get("lastMatchedAt").is_none());
    assert_eq!(copy.get("condition").unwrap().get("server").unwrap().text_at("value"), Some(B));
    let state = setup.state();
    let lists = state.get("hostGroups").unwrap().list();
    assert_eq!((lists.len(), lists[1].text_at("id"), lists[1].get("entries")), (2, Some(B), lists[0].get("entries")));
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"copy","id":"{A}","as":"{B}""#))), "present");
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"copy","id":"{C}","as":"{GROUP}""#))), "missing");
    assert_eq!(setup.count(Kind::HostGroups), 2);
}

#[test]
fn rules_put_in_place_are_as_the_window_left_them() {
    let mut setup = setup(&[rule(A, "deny", GROUP, true, ""), rule(B, "deny", GROUP, true, "")]);
    let put = |more: &str| {
        format!(r#""do":"put","gone":["{A}"],"items":[{},{}]{more}"#, rule(B, "allow", GROUP, true, ""), rule(C, "deny", GROUP, true, ""))
    };
    assert_eq!(result(&run(&mut setup, &put(&format!(r#","order":["{C}"]"#)))), "missing");
    assert_eq!(ids(&setup), [A, B]);
    let block = format!(r#"{{"now":50,"isShown":true,"do":[{{"kind":"rules",{}}}]}}"#, put(&format!(r#","order":["{C}","{B}"]"#)));
    let answer = setup.run(block.as_bytes());
    assert_eq!((result(&answer), answer.get("changes").unwrap().list().len(), answer.get("push")), ("done", 0, Some(&Value::Bool(true))));
    assert_eq!(ids(&setup), [C, B]);
    assert_eq!(find(&setup, B).text_at("action"), Some("allow"));
    assert!(setup.is_shown_as(Kind::Rules, format!("[{},{}]", rule(C, "deny", GROUP, true, ""), rule(B, "allow", GROUP, true, "")).as_bytes()));
}

#[test]
fn matches_are_counted_beside_the_commands() {
    let mut setup = setup(&[rule(A, "allow", GROUP, true, r#","lastMatchedAt":40"#), rule(B, "deny", GROUP, true, "")]);
    let asked = run(&mut setup, &format!(r#""do":"delete","ids":["{B}"]"#)).get("permit").and_then(Value::whole);
    let id = |first: u8, last: u8| [first, first, first, first, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, last];
    let known = [id(0xAA, 1), id(0xBB, 2), id(0xCC, 3)].concat();
    setup.count_matches(&matches(&known, &[2, 5, 9], &[30.0, 60.5, 1.0]));
    setup.count_matches(&matches(&known, &[1, i64::MAX, -1], &[45.0, f64::NAN, 1.0]));
    let (a, b) = (find(&setup, A), find(&setup, B));
    assert_eq!((whole(&a, "matchCount"), time(&a, "lastMatchedAt")), (Some(3), Some(45.0)));
    assert_eq!((whole(&b, "matchCount"), time(&b, "lastMatchedAt")), (Some(5), Some(60.5)));
    assert_eq!(asked, Some(setup.revision()));
    assert!(setup.is_shown_as(Kind::Rules, format!("[{},{}]", a.write_with_slashes(), b.write_with_slashes()).as_bytes()));
    setup.forget_matches();
    let a = find(&setup, A);
    assert_eq!((whole(&a, "matchCount"), time(&a, "lastMatchedAt")), (Some(0), None));
}

#[test]
fn a_rule_ends_when_its_lifetime_says() {
    let lasting = |id: &str, kind: &str| rule(id, "allow", GROUP, true, &format!(r#","lifetime":{{"kind":"{kind}"}}"#));
    let of = |id: &str, app: &str| lasting(id, "untilQuit").replace(r#""app":{"kind":"any"}"#, &format!(r#""app":{{"kind":"app","app":{app}}}"#));
    let ended = |setup: &Setup, block: &str| -> Vec<String> {
        let answer = setup.ended_rules(format!(r#"{{"now":50,{block}}}"#).as_bytes());
        answer.get("ids").unwrap().list().iter().map(|id| id.text().unwrap().to_owned()).collect()
    };
    let timed = |id: &str, date: i64| rule(id, "allow", GROUP, true, &format!(r#","lifetime":{{"kind":"until","date":{date}}}"#));
    let some = setup(&[timed(A, 50), timed(B, 51), rule(C, "allow", GROUP, true, "")]);
    assert_eq!(ended(&some, r#""when":"time""#), [A]);
    let some = setup(&[lasting(A, "untilRestart"), lasting(B, "untilLogout"), lasting(C, "untilQuit")]);
    assert_eq!(ended(&some, r#""when":"time""#), Vec::<String>::new());
    assert_eq!(ended(&some, r#""when":"logout""#), [B]);
    assert_eq!(ended(&some, r#""when":"launch""#), [C]);
    assert_eq!(ended(&some, r#""when":"launch","isRestarted":true"#), [A, C]);
    assert_eq!(ended(&some, r#""when":"launch","isLoggedOut":true"#), [B, C]);
    let some = setup(&[of(A, r#"{"name":"Tool","letter":"T","tileHex":"0","identifyBy":"path","path":"/opt/tool/*/tool"}"#), of(B, r#"{"name":"App","letter":"A","tileHex":"0","identifyBy":"signature","bundleID":"com.example.app"}"#), lasting(C, "untilQuit")]);
    assert_eq!(ended(&some, r#""when":"quit","app":"/opt/tool/2/tool","pattern":"/opt/tool/*/tool""#), [A]);
    assert_eq!(ended(&some, r#""when":"quit","app":"com.example.app""#), [B]);
    assert_eq!(result(&some.ended_rules(b"{}")), "unreadable");
}

#[test]
fn nothing_of_the_rules_waits_to_be_written() {
    let mut setup = setup(&[rule(A, "deny", GROUP, true, "")]);
    run_permitted(&mut setup, &format!(r#""do":"delete","ids":["{A}"]"#));
    assert!(setup.unwritten().get("write").unwrap().list().is_empty());
    assert_eq!(setup.load(Kind::Rules, b"[]", 0.0), Loaded::Done);
}

#[test]
fn rules_that_are_brought_follow_those_of_their_group() {
    let other = "EEEEEEEE-0000-4000-8000-000000000005";
    let mut setup = setup(&[rule(A, "deny", GROUP, true, r#","sortOrder":7"#), rule(B, "deny", GROUP, true, r#","sortOrder":9"#)]);
    let command = format!(r#""do":"bring","gone":["{B}"],"items":[{},{},{}]"#, rule(C, "deny", GROUP, true, ""), rule(other, "deny", GROUP, true, ""), rule(A, "allow", GROUP, true, ""));
    assert_eq!(result(&run(&mut setup, &command)), "question");
    let answer = run_permitted(&mut setup, &command);
    assert_eq!((result(&answer), ids(&setup)), ("done", vec![A.to_owned(), C.to_owned(), other.to_owned()]));
    assert_eq!([C, other].map(|own_id| whole(&find(&setup, own_id), "sortOrder")), [Some(8), Some(9)]);
    assert_eq!((left(&answer), find(&setup, A).text_at("action")), (vec![(A.to_owned(), "present".to_owned())], Some("deny")));
}

#[test]
fn rules_that_are_brought_come_all_or_none_and_ask_nothing() {
    let mut setup = setup(&[]);
    let scanner = rule(A, "deny", SCANNERS, false, "");
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"bring","gone":[],"items":[{scanner},{{}}]"#))), "unreadable");
    assert!(shown(&setup).is_empty());
    assert_eq!(result(&run(&mut setup, &format!(r#""do":"bring","gone":[],"items":[{scanner}]"#))), "done");
    assert_eq!(time(&find(&setup, A), "modifiedAt"), Some(10.0));
}
