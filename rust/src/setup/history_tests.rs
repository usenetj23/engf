use super::*;

const GROUP: &str = "AAAAAAAA-0000-4000-8000-000000000001";
const OTHER: &str = "AAAAAAAA-0000-4000-8000-000000000002";
const PROFILE: &str = "EEEEEEEE-0000-4000-8000-000000000001";
const SCANNERS: &str = "00000000-0000-0000-0000-5CA77E250001";

fn rule_id(number: usize) -> String {
    format!("BBBBBBBB-0000-4000-8000-{number:012}")
}

fn rule_in(group: &str, number: usize, host: &str, more: &[(&str, &str)]) -> String {
    let own_id = rule_id(number);
    let text = format!(
        r#"{{"id":"{own_id}","name":"","notes":"","action":"deny","isEnabled":true,"groupID":"{group}","createdAt":{number},"matchCount":0,"sortOrder":{number},"isPriority":false,"isUnapproved":false,"lifetime":{{"kind":"forever"}},"condition":{{"app":{{"kind":"any"}},"server":{{"kind":"host","value":"{host}"}},"port":{{"any":{{}}}},"transport":"any","direction":"outgoing","verifiedOnly":false}}}}"#
    );
    more.iter().fold(text, |text, (old, new)| {
        assert!(text.contains(old), "{old}");
        text.replacen(old, new, 1)
    })
}

fn rule(number: usize, more: &[(&str, &str)]) -> String {
    rule_in(GROUP, number, &format!("h{number}.example"), more)
}

const ENDS: (&str, &str) = (r#"{"kind":"forever"}"#, r#"{"kind":"until","date":100}"#);
const QUITS: (&str, &str) = (r#"{"kind":"forever"}"#, r#"{"kind":"untilQuit"}"#);
const ALLOWS: (&str, &str) = (r#""deny""#, r#""allow""#);

fn group(own_id: &str) -> String {
    format!(r#"{{"id":"{own_id}","name":"G","color":"red","isEnabled":true,"sortOrder":0}}"#)
}

fn run_at(setup: &mut Setup, now: f64, commands: &str) -> Value {
    let reading = r#""reading":{"lists":[],"held":[]}"#;
    let answer = setup.run(format!(r#"{{"now":{now},{reading},"do":[{commands}]}}"#).as_bytes());
    let Some(permit) = answer.get("permit").and_then(Value::whole) else { return answer };
    setup.run(format!(r#"{{"now":{now},{reading},"permitted":{permit},"do":[{commands}]}}"#).as_bytes())
}

fn run(setup: &mut Setup, commands: &str) {
    let answer = run_at(setup, 0.0, commands);
    assert_eq!(answer.text_at("result"), Some("done"), "{commands}");
}

fn put(setup: &mut Setup, kind: &str, items: &[String], gone: &[&str]) {
    let gone: Vec<String> = gone.iter().map(|own_id| format!("\"{own_id}\"")).collect();
    run(setup, &format!(r#"{{"do":"put","kind":"{kind}","items":[{}],"gone":[{}]}}"#, items.join(","), gone.join(",")));
}

fn note(setup: &mut Setup, name: &str) -> Value {
    setup.history(format!(r#"{{"do":"{name}"}}"#).as_bytes())
}

fn step_at(setup: &mut Setup, now: f64, name: &str, running: &[String]) -> bool {
    let running: Vec<String> = running.iter().map(|own_id| format!("\"{own_id}\"")).collect();
    let is_done = run_at(setup, now, &format!(r#"{{"do":"{name}","kind":"history","running":[{}]}}"#, running.join(","))).text_at("result") == Some("done");
    note(setup, "absorb");
    is_done
}

fn step(setup: &mut Setup, name: &str) -> bool {
    step_at(setup, 0.0, name, &[])
}

fn shown(setup: &Setup, kind: &str) -> Vec<Value> {
    setup.state().get(kind).map(|items| items.list().to_vec()).unwrap_or_default()
}

fn rules(setup: &Setup) -> Vec<usize> {
    shown(setup, "rules").iter().map(|rule| (0..100).find(|number| rule.text_at("id") == Some(&rule_id(*number))).unwrap()).collect()
}

fn started() -> Setup {
    let mut setup = Setup::default();
    put(&mut setup, "groups", &[group(GROUP)], &[]);
    put(
        &mut setup,
        "profiles",
        &[format!(
            r#"{{"id":"{PROFILE}","name":"P","symbolName":"wifi","mode":"alert","incomingDefault":"deny","wifiNetworks":[],"activatesOnEthernet":false,"isFallback":true,"autoSwitch":false,"enabledGroupIDs":["{GROUP}"],"enabledBlocklistIDs":[],"sortOrder":0}}"#
        )],
        &[],
    );
    put(&mut setup, "rules", &[rule(1, &[]), rule(2, &[])], &[]);
    assert!(note(&mut setup, "observe").get("undo").is_none(), "the first look is only the starting point");
    setup
}

fn count(answer: &Value, step: &str, name: &str) -> Option<i64> {
    answer.get(step)?.get(name)?.whole()
}

#[test]
fn a_deleted_rule_comes_back_and_goes_again() {
    let mut setup = started();
    put(&mut setup, "rules", &[], &[&rule_id(1)]);
    assert_eq!(count(&note(&mut setup, "observe"), "undo", "deleted"), Some(1));
    assert!(step(&mut setup, "undo"));
    assert_eq!(rules(&setup), [1, 2]);
    assert!(!step(&mut setup, "undo"), "there is nothing more");
    assert_eq!(rules(&setup), [1, 2]);
    assert!(step(&mut setup, "redo"));
    assert_eq!(rules(&setup), [2]);
}

#[test]
fn a_step_is_a_question_and_changes_nothing_until_it_is_permitted() {
    let mut setup = started();
    put(&mut setup, "rules", &[], &[&rule_id(1)]);
    note(&mut setup, "observe");
    let asked = setup.run(br#"{"now":0,"do":[{"do":"undo","kind":"history","running":[]}]}"#);
    assert_eq!(asked.text_at("result"), Some("question"));
    assert_eq!(rules(&setup), [2]);
    assert!(note(&mut setup, "observe").get("undo").is_some(), "the step is still there");
}

#[test]
fn a_new_change_ends_the_way_forward_and_ten_steps_are_kept() {
    let mut setup = started();
    for number in 3..18 {
        put(&mut setup, "rules", &[rule(number, &[])], &[]);
        note(&mut setup, "observe");
    }
    assert!(step(&mut setup, "undo"));
    put(&mut setup, "rules", &[rule(20, &[])], &[]);
    assert!(note(&mut setup, "observe").get("redo").is_none());
    let steps = (0..20).take_while(|_| step(&mut setup, "undo")).count();
    assert_eq!(steps, 10);
}

#[test]
fn counters_are_no_change_and_are_kept() {
    let mut setup = started();
    let counted = HashMap::from([(rule_id(1), (7, 5.0))]);
    setup.count_matches(&counted);
    assert!(note(&mut setup, "observe").get("undo").is_none());
    put(&mut setup, "rules", &[rule(1, &[ALLOWS, (r#""matchCount":0"#, r#""matchCount":7"#)])], &[]);
    assert_eq!(count(&note(&mut setup, "observe"), "undo", "changed"), Some(1));
    setup.count_matches(&counted);
    assert!(step(&mut setup, "undo"));
    let back = &shown(&setup, "rules")[0];
    assert_eq!((back.text_at("action"), back.get("matchCount").and_then(Value::whole)), (Some("deny"), Some(14)));
}

#[test]
fn temporary_rules_are_no_step_and_one_made_last_ends_again() {
    let mut setup = started();
    put(&mut setup, "rules", &[rule(3, &[ENDS])], &[]);
    assert!(note(&mut setup, "observe").get("undo").is_none());
    put(&mut setup, "rules", &[rule(3, &[])], &[]);
    assert_eq!(count(&note(&mut setup, "observe"), "undo", "changed"), Some(1));
    assert!(step(&mut setup, "undo"));
    let kinds: Vec<bool> = shown(&setup, "rules").iter().map(|rule| rule.get("lifetime").and_then(|lifetime| lifetime.text_at("kind")) == Some("until")).collect();
    assert_eq!((rules(&setup), kinds), (vec![1, 2, 3], vec![false, false, true]));
}

#[test]
fn what_an_import_took_comes_back_only_while_it_has_not_ended() {
    for (now, running, expected) in [(0.0, true, vec![1, 2, 3, 4, 5]), (0.0, false, vec![1, 2, 3, 5]), (200.0, true, vec![1, 2, 4, 5])] {
        let mut setup = started();
        put(&mut setup, "rules", &[rule(3, &[ENDS]), rule(4, &[QUITS, ALLOWS]), rule(5, &[QUITS])], &[]);
        note(&mut setup, "observe");
        note(&mut setup, "hold");
        assert_eq!(note(&mut setup, "note").text_at("result"), Some("done"));
        put(&mut setup, "rules", &[], &[&rule_id(3), &rule_id(4), &rule_id(5)]);
        note(&mut setup, "observe");
        let next = setup.history(br#"{"do":"next","isRedo":false}"#);
        let asked: Vec<&str> = next.get("returning").map(Value::list).unwrap().iter().filter_map(|rule| rule.text_at("id")).collect();
        assert_eq!(asked, [rule_id(4).as_str()], "a block needs no app");
        assert!({ let running = if running { vec![rule_id(4)] } else { Vec::new() }; step_at(&mut setup, now, "undo", &running) });
        let mut found = rules(&setup);
        found.sort_unstable();
        assert_eq!(found, expected);
    }
}

#[test]
fn a_deleted_group_comes_back_where_it_was_on() {
    let mut setup = started();
    put(&mut setup, "groups", &[group(OTHER)], &[]);
    note(&mut setup, "observe");
    run(&mut setup, &format!(r#"{{"do":"put","kind":"rules","items":[],"gone":["{}","{}"]}},{{"do":"delete","kind":"groups","id":"{GROUP}"}}"#, rule_id(1), rule_id(2)));
    note(&mut setup, "observe");
    let made = shown(&setup, "profiles")[0].write().replacen("000000000001", "000000000002", 1).replacen(r#""isFallback":true"#, r#""isFallback":false"#, 1);
    put(&mut setup, "profiles", &[made], &[]);
    assert!(step(&mut setup, "undo"));
    assert_eq!(rules(&setup), [1, 2]);
    for profile in shown(&setup, "profiles") {
        assert_eq!(profile.get("enabledGroupIDs").map(Value::list), Some([Value::from(GROUP)].as_slice()));
    }
}

#[test]
fn a_group_of_a_rule_that_stays_is_kept() {
    let mut setup = started();
    put(&mut setup, "groups", &[group(OTHER)], &[]);
    note(&mut setup, "observe");
    put(&mut setup, "rules", &[rule_in(OTHER, 3, "t.example", &[ENDS])], &[]);
    note(&mut setup, "observe");
    assert!(step(&mut setup, "undo"));
    let groups: Vec<String> = shown(&setup, "groups").iter().filter_map(|group| group.text_at("id").map(str::to_owned)).collect();
    assert_eq!((rules(&setup), groups), (vec![1, 2, 3], vec![GROUP.to_owned(), OTHER.to_owned()]));
}

#[test]
fn a_change_of_engf_itself_is_in_every_step() {
    let mut setup = started();
    put(&mut setup, "rules", &[], &[&rule_id(1)]);
    note(&mut setup, "observe");
    put(&mut setup, "groups", &[group(SCANNERS)], &[]);
    put(&mut setup, "rules", &[rule_in(SCANNERS, 9, "s.example", &[])], &[]);
    let after = note(&mut setup, "absorb");
    assert_eq!(count(&after, "undo", "deleted"), Some(1));
    assert!(step(&mut setup, "undo"));
    assert_eq!(rules(&setup), [1, 2, 9]);
}

#[test]
fn the_order_is_exactly_as_it_was() {
    let mut setup = started();
    let order = |setup: &Setup| setup.state().get("layout").and_then(|layout| layout.get("order")?.get("ids").cloned());
    run(&mut setup, &format!(r#"{{"do":"start","kind":"order","covers":[],"from":["{}","{}"]}}"#, rule_id(2), rule_id(1)));
    assert!(note(&mut setup, "observe").get("undo").is_none(), "the switch is no change of the rules");
    put(&mut setup, "rules", &[], &[&rule_id(2)]);
    run(&mut setup, r#"{"do":"reconcile","kind":"order","covers":[]}"#);
    note(&mut setup, "observe");
    assert!(step(&mut setup, "undo"));
    assert_eq!(order(&setup), Some(Value::texts([rule_id(2), rule_id(1)].iter().map(String::as_str))));
    run(&mut setup, &format!(r#"{{"do":"move","kind":"order","ids":["{}"],"before":null}}"#, rule_id(2)));
    assert_eq!(note(&mut setup, "observe").get("undo").and_then(|step| step.get("isMoved")), Some(&Value::Bool(true)));
}

#[test]
fn an_import_is_taken_back_with_its_sections_and_what_was_changed_since_stays() {
    let mut setup = started();
    let section = |number: usize, name: &str, members: &str| format!(r#"{{"id":"DDDDDDDD-0000-4000-8000-{number:012}","name":"{name}","color":"red","members":[{members}],"isCollapsed":false}}"#);
    put(&mut setup, "separators", &[section(1, "Mine", "")], &[]);
    note(&mut setup, "observe");
    note(&mut setup, "hold");
    note(&mut setup, "note");
    put(&mut setup, "separators", &[section(1, "Theirs", ""), section(2, "New", ""), section(3, "Used", "")], &[]);
    note(&mut setup, "observe");
    put(&mut setup, "separators", &[section(3, "Used", &format!("\"{}\"", rule_id(1)))], &[]);
    assert!(step(&mut setup, "undo"));
    let names: Vec<String> = shown(&setup, "separators").iter().filter_map(|section| section.text_at("name").map(str::to_owned)).collect();
    assert_eq!(names, ["Mine", "Used"]);
}

#[test]
fn what_makes_no_sense_is_refused() {
    let mut setup = started();
    for block in [r#"{"do":"none"}"#, "{}", "", r#"{"do":"next"}"#, r#"{"do":"note"}"#] {
        assert_eq!(setup.history(block.as_bytes()).text_at("result"), Some("refused"), "{block}");
    }
    assert_eq!(run_at(&mut setup, 0.0, r#"{"do":"undo","kind":"history"}"#).text_at("why"), Some("unreadable"));
    note(&mut setup, "forget");
    assert!(!step(&mut setup, "undo"));
}

#[test]
fn a_rule_that_comes_back_without_its_place_gets_none_here() {
    let mut setup = started();
    put(&mut setup, "rules", &[], &[&rule_id(1)]);
    put(&mut setup, "groups", &[group(OTHER)], &[]);
    note(&mut setup, "observe");
    run(&mut setup, &format!(r#"{{"do":"start","kind":"order","covers":[],"from":["{}"]}}"#, rule_id(2)));
    note(&mut setup, "observe");
    assert!(step(&mut setup, "undo"));
    assert_eq!(rules(&setup), [1, 2]);
    let order = setup.state().get("layout").and_then(|layout| layout.get("order")?.get("ids").cloned());
    assert_eq!(order, Some(Value::texts([rule_id(2).as_str()].into_iter())), "the app says what covers it, and it gets its place then");
}
