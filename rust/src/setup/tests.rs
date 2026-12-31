use super::*;
use std::collections::BTreeMap;

const A: &str = "AAAAAAAA-0000-4000-8000-000000000001";
const B: &str = "AAAAAAAA-0000-4000-8000-000000000002";
const C: &str = "AAAAAAAA-0000-4000-8000-000000000003";

fn schedule(id: &str, name: &str, start: i64) -> String {
    format!(r#"{{"id":"{id}","name":"{name}","weekdays":[2,3],"windows":[{{"start":{start},"end":1200}}]}}"#)
}

fn ports_of(id: &str, name: &str, entries: &str) -> String {
    format!(r#"{{"id":"{id}","name":"{name}","entries":[{entries}]}}"#)
}

fn apps(id: &str, name: &str, more: &str) -> String {
    format!(r#"{{"id":"{id}","name":"{name}","members":[]{more}}}"#)
}

fn setup(schedules: &[String], port_groups: &[String], app_groups: &[String]) -> Setup {
    let mut setup = Setup::default();
    for (kind, items) in Kind::ALL.into_iter().zip([schedules, port_groups, app_groups]) {
        assert_eq!(setup.load(kind, format!("[{}]", items.join(",")).as_bytes(), 0.0), Loaded::Done);
    }
    setup
}

fn run(setup: &mut Setup, commands: &[String]) -> Value {
    setup.run(format!(r#"{{"now":0,"do":[{}]}}"#, commands.join(",")).as_bytes())
}

fn run_permitted(setup: &mut Setup, commands: &[String]) -> Value {
    let revision = setup.revision();
    setup.run(format!(r#"{{"now":0,"do":[{}],"permitted":{revision}}}"#, commands.join(",")).as_bytes())
}

fn writes(setup: &mut Setup) -> Vec<Value> {
    saved_lists(&setup.unwritten())
}

fn saved_lists(unwritten: &Value) -> Vec<Value> {
    let text = |value: &Value| Value::read_saved(value.text_at("text").unwrap().as_bytes()).unwrap();
    let read = |write: &Value| {
        let kind = ("kind", write.text_at("kind").unwrap().into());
        if write.get("text").is_some() {
            return Value::object([kind, ("all", text(write))]);
        }
        let items = list(write, "items").iter().map(|item| {
            assert_eq!(item.text_at("id"), text(item).text_at("id"));
            text(item)
        });
        Value::object([kind, ("items", Value::List(items.collect())), ("gone", write.get("gone").unwrap().clone())])
    };
    list(unwritten, "write").iter().map(read).collect()
}

fn handed_out(setup: &mut Setup) -> i64 {
    setup.unwritten().get("revision").and_then(Value::whole).unwrap()
}

fn put(what: &str, kind: Kind, item: &str) -> String {
    put_used(what, kind, item, 0, 0)
}

fn put_used(what: &str, kind: Kind, item: &str, rules: usize, profiles: usize) -> String {
    format!(r#"{{"do":"{what}","kind":"{}","item":{item},"rules":{rules},"profiles":{profiles}}}"#, kind.name())
}

fn replace(kind: Kind, items: &[String]) -> String {
    format!(r#"{{"do":"replace","kind":"{}","items":[{}]}}"#, kind.name(), items.join(","))
}

fn names(setup: &Setup, kind: Kind) -> Vec<String> {
    list(&setup.state(), kind.name()).iter().map(|item| item.text_at("name").unwrap().to_owned()).collect()
}

fn delete(kind: Kind, id: &str, rules: usize, profiles: usize) -> String {
    format!(r#"{{"do":"delete","kind":"{}","id":"{id}","rules":{rules},"profiles":{profiles}}}"#, kind.name())
}

fn delete_with_rules(kind: Kind, id: &str, rules: usize) -> String {
    format!(r#"{{"do":"delete","kind":"{}","id":"{id}","rules":{rules},"profiles":0,"takesRules":true}}"#, kind.name())
}

fn result(answer: &Value) -> &str {
    answer.text_at("why").or(answer.text_at("result")).unwrap()
}

fn is_pushed(answer: &Value) -> bool {
    answer.get("push") == Some(&Value::Bool(true))
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value.get(name).unwrap().list()
}

#[test]
fn a_schedule_is_free_to_rename_and_asks_for_anything_else() {
    let mut setup = setup(&[schedule(A, "Work", 480), schedule(B, "Home", 60)], &[], &[]);
    let revision = setup.revision();

    let renamed = run(&mut setup, &[put("change", Kind::Schedules, &schedule(A, "Office", 480))]);
    assert_eq!(result(&renamed), "done");
    assert!(is_pushed(&renamed));
    assert_eq!(setup.revision(), revision + 1);
    assert_eq!(list(&renamed, "changes").len(), 1);
    let changes = &list(&renamed, "changes")[0];
    assert_eq!(changes.text_at("kind"), Some("schedules"));
    assert_eq!(list(changes, "items").len(), 1);
    assert_eq!(list(changes, "items")[0].text_at("name"), Some("Office"));

    let before = setup.state();
    let longer = [put("change", Kind::Schedules, &schedule(A, "Office", 0))];
    let asked = run(&mut setup, &longer);
    assert_eq!((result(&asked), list(&asked, "commands")), ("question", [Value::Whole(0)].as_slice()));
    assert_eq!(setup.state(), before);
    assert_eq!(result(&run_permitted(&mut setup, &longer)), "done");
}

#[test]
fn an_answer_counts_only_for_the_setup_it_was_given_for() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[], &[]);
    let command = put("change", Kind::Schedules, &schedule(A, "Work", 0));
    let asked = run(&mut setup, std::slice::from_ref(&command)).get("permit").and_then(Value::whole).unwrap();
    run(&mut setup, &[put("change", Kind::Schedules, &schedule(A, "Other", 480))]);
    let late = setup.run(format!(r#"{{"now":0,"do":[{command}],"permitted":{asked}}}"#).as_bytes());
    assert_eq!(result(&late), "question");
    let early = setup.run(format!(r#"{{"now":0,"do":[{command}],"permitted":{}}}"#, setup.revision() + 1).as_bytes());
    assert_eq!(result(&early), "question");
}

#[test]
fn the_same_item_again_changes_nothing() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[ports_of(B, "Web", r#""443""#)], &[]);
    let revision = setup.revision();
    for command in [put("change", Kind::Schedules, &schedule(A, "Work", 480)), put("change", Kind::PortGroups, &ports_of(B, "Web", r#"" 443 ","443","nonsense!""#))] {
        let answer = run(&mut setup, &[command]);
        assert_eq!(result(&answer), "done");
        assert!(!is_pushed(&answer));
        assert!(list(&answer, "changes").is_empty() && writes(&mut setup).is_empty() && list(&answer, "also").is_empty());
    }
    assert_eq!(setup.revision(), revision);
}

#[test]
fn everything_new_reaches_the_filter() {
    let mut setup = Setup::default();
    let answer = run(&mut setup, &[put("add", Kind::Schedules, &schedule(A, "Work", 480))]);
    assert!(is_pushed(&answer) && list(&answer, "changes").len() == 1);
    assert!(is_pushed(&run(&mut setup, &[put("add", Kind::PortGroups, &ports_of(A, "Web", ""))])));
    assert!(is_pushed(&run(&mut setup, &[put("add", Kind::AppGroups, &apps(A, "Browsers", ""))])));
    assert_eq!(result(&run(&mut setup, &[put("add", Kind::AppGroups, &apps(&A.to_lowercase(), "Again", ""))])), "present");
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::AppGroups, &apps(B, "Nobody", ""))])), "missing");
}

#[test]
fn what_a_file_brings_adds_only_what_is_missing() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[], &[]);
    let entry = |item: String| format!(r#"{{"item":{item},"rules":0,"profiles":0}}"#);
    let items = format!("[{},{}]", entry(schedule(A, "Theirs", 0)), entry(schedule(B, "New", 60)));
    let answer = run(&mut setup, &[format!(r#"{{"do":"addMissing","kind":"schedules","items":{items}}}"#)]);
    assert_eq!(list(&list(&answer, "changes")[0], "items").len(), 1);
    assert_eq!(names(&setup, Kind::Schedules), ["Work", "New"]);
    let items = format!("[{},{}]", entry(schedule(C, "Good", 60)), schedule(C, "Uses unknown", 60));
    let answer = run(&mut setup, &[format!(r#"{{"do":"addMissing","kind":"schedules","items":{items}}}"#)]);
    assert_eq!((result(&answer), answer.get("item")), ("unreadable", Some(&Value::Whole(1))));
    assert_eq!(setup.count(Kind::Schedules), 2);
}

#[test]
fn port_groups_keep_each_entry_that_means_something_once() {
    let mut setup = Setup::default();
    run(&mut setup, &[put("add", Kind::PortGroups, &ports_of(A, "Web", r#"" HTTPS ","https","443","9000-80","tcp:80","","x y z","8000-8100""#))]);
    assert_eq!(list(&list(&setup.state(), "portGroups")[0], "entries"), Value::texts(["https", "443", "tcp:80", "8000-8100"]).list());
    let many: Vec<String> = (1..=1_001).map(|port| format!(r#""{port}""#)).collect();
    run_permitted(&mut setup, &[put("change", Kind::PortGroups, &ports_of(A, "Web", &many.join(",")))]);
    let state = setup.state();
    let entries = list(&list(&state, "portGroups")[0], "entries");
    assert_eq!((entries.len(), entries.last().and_then(Value::text)), (1_000, Some("1000")));
}

fn pinned(id: &str, name: &str, more: &str) -> String {
    let member = r#"{"name":"tool","letter":"T","tileHex":"FF0000","path":"/opt/tool","identifyBy":"path","pinnedHash":"abc"}"#;
    format!(r#"{{"id":"{id}","name":"{name}","members":[{member}]{more}}}"#)
}

#[test]
fn members_of_an_application_group_let_go_of_their_build_when_edited() {
    let builds = |setup: &Setup| -> Vec<bool> {
        list(&setup.state(), "appGroups").iter().map(|group| list(group, "members")[0].get("pinnedHash").is_some()).collect()
    };
    let mut setup = Setup::default();
    run(&mut setup, &[put("add", Kind::AppGroups, &pinned(A, "Tools", ""))]);
    assert_eq!(builds(&setup), [false]);
    let entry = format!(r#"{{"item":{},"rules":0}}"#, pinned(B, "File", ""));
    let from_file = format!(r#"{{"do":"addMissing","kind":"appGroups","items":[{entry}]}}"#);
    assert_eq!(result(&run(&mut setup, &[from_file])), "done");
    assert_eq!(builds(&setup), [false, true]);
    assert_eq!(result(&run_permitted(&mut setup, &[replace(Kind::AppGroups, &[pinned(B, "File", ""), pinned(C, "Undone", "")])])), "done");
    assert_eq!(builds(&setup), [true, true]);
    for group in [pinned(B, "Renamed", ""), pinned(B, "Renamed", "")] {
        assert_eq!(result(&run(&mut setup, &[put("change", Kind::AppGroups, &group)])), "done");
        assert_eq!(builds(&setup), [true, true]);
    }
    for group in [pinned(B, "Renamed", r#","category":"Work""#), pinned(B, "Renamed", "").replace(r#","pinnedHash":"abc""#, "")] {
        let command = [put("change", Kind::AppGroups, &group)];
        assert_eq!(result(&run(&mut setup, &command)), "question");
    }
    run_permitted(&mut setup, &[put("change", Kind::AppGroups, &pinned(B, "Renamed", r#","category":"Work""#))]);
    assert_eq!(builds(&setup), [false, true]);
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::AppGroups, &pinned(B, "Renamed", r#","category":"Work""#))])), "done");
    assert_eq!(builds(&setup), [false, true]);
}

#[test]
fn members_a_later_version_gave_a_group_are_written() {
    let later = apps(A, "One", r#","mode":"strict/a""#);
    let mut setup = setup(&[], &[], &[later]);
    run(&mut setup, &[put("change", Kind::AppGroups, &apps(A, "Two", ""))]);
    let writes = writes(&mut setup);
    let saved = &list(&writes[0], "items")[0];
    assert_eq!((saved.text_at("name"), saved.text_at("mode")), (Some("Two"), Some("strict/a")));
}

#[test]
fn what_something_depends_on_stays() {
    let groups = [apps(C, "Browsers", &format!(r#","scheduleID":"{A}""#))];
    let mut setup = setup(&[schedule(A, "Work", 480), schedule(B, "Home", 60)], &[ports_of(A, "Web", "")], &groups);
    assert_eq!(result(&run_permitted(&mut setup, &[delete(Kind::Schedules, A, 0, 0)])), "inUse");
    assert_eq!(result(&run_permitted(&mut setup, &[delete(Kind::Schedules, B, 1, 0)])), "inUse");
    assert_eq!(result(&run_permitted(&mut setup, &[delete_with_rules(Kind::Schedules, B, 1)])), "inUse");
    assert_eq!(result(&run(&mut setup, &[delete(Kind::Schedules, B, 0, 1)])), "question");
    let gone = run(&mut setup, &[delete(Kind::Schedules, B, 0, 0)]);
    assert!(is_pushed(&gone) && list(&gone, "also").is_empty());
    assert_eq!(result(&run_permitted(&mut setup, &[delete(Kind::PortGroups, A, 2, 0)])), "inUse");
    assert_eq!(result(&run(&mut setup, &[delete_with_rules(Kind::PortGroups, A, 2)])), "question");
    let gone = run_permitted(&mut setup, &[delete_with_rules(Kind::PortGroups, A, 2)]);
    assert!(is_pushed(&gone));
    assert_eq!(list(&list(&gone, "changes")[0], "gone"), Value::texts([A]).list());
    let also = &list(&gone, "also")[0];
    assert_eq!((also.text_at("kind"), also.text_at("id"), also.get("rules")), (Some("portGroups"), Some(A), Some(&Value::Whole(2))));
    assert_eq!(result(&run(&mut setup, &[delete(Kind::AppGroups, C, 0, 0), delete(Kind::Schedules, A, 0, 0)])), "done");
    assert_eq!(result(&run(&mut setup, &[delete(Kind::Schedules, A, 0, 0)])), "missing");
}

#[test]
fn a_count_that_is_missing_is_no_zero() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[ports_of(A, "Web", "")], &[]);
    for more in ["", r#","rules":0"#, r#","profiles":0"#, r#","rules":0,"profiles":-1"#, r#","rules":"0","profiles":0"#, r#","rules":0,"profiles":null"#] {
        let gone = format!(r#"{{"do":"delete","kind":"schedules","id":"{A}"{more}}}"#);
        assert_eq!(result(&run_permitted(&mut setup, &[gone])), "unreadable", "{more}");
        let new = format!(r#"{{"do":"add","kind":"schedules","item":{}{more}}}"#, schedule(B, "New", 0));
        assert_eq!(result(&run_permitted(&mut setup, &[new])), "unreadable", "{more}");
    }
    assert_eq!(result(&run(&mut setup, &[format!(r#"{{"do":"delete","kind":"portGroups","id":"{A}"}}"#)])), "unreadable");
    assert_eq!(result(&run(&mut setup, &[format!(r#"{{"do":"delete","kind":"portGroups","id":"{A}","rules":0}}"#)])), "done");
}

#[test]
fn what_takes_effect_at_once_is_asked_about() {
    let followed = apps(C, "Follows", &format!(r#","scheduleID":"{A}""#));
    let tagged = apps(A, "Tagged", r#","tags":["work"]"#);
    let mut setup = setup(&[], &[], &[followed]);
    let free = put("add", Kind::Schedules, &schedule(B, "Free", 0));
    let asking = [
        put("add", Kind::AppGroups, &tagged),
        put("add", Kind::Schedules, &schedule(A, "Followed", 0)),
        put_used("add", Kind::Schedules, &schedule(C, "By a rule", 0), 1, 0),
        free.clone(),
        put_used("add", Kind::PortGroups, &ports_of(C, "By a rule", ""), 1, 0),
        format!(r#"{{"do":"addMissing","kind":"schedules","items":[{{"item":{},"rules":0,"profiles":1}}]}}"#, schedule("AAAAAAAA-0000-4000-8000-000000000009", "By a profile", 0)),
    ];
    for command in &asking {
        assert_eq!(result(&run(&mut setup, std::slice::from_ref(command))), if *command == free { "done" } else { "question" });
    }
    run(&mut setup, &[delete(Kind::Schedules, B, 0, 0)]);
    let asked = run(&mut setup, &asking);
    assert_eq!(list(&asked, "commands"), [0, 1, 2, 4, 5].map(Value::Whole));
    assert_eq!(result(&run_permitted(&mut setup, &asking)), "done");
    let entry = |id: &str, profiles: usize| format!(r#"{{"item":{},"rules":0,"profiles":{profiles}}}"#, schedule(id, "S", 0));
    let (ten, eleven) = ("AAAAAAAA-0000-4000-8000-000000000010", "AAAAAAAA-0000-4000-8000-000000000011");
    let several = format!(r#"{{"do":"addMissing","kind":"schedules","items":[{},{}]}}"#, entry(ten, 1), entry(eleven, 0));
    assert_eq!(result(&run(&mut setup, &[several])), "question");
    assert_eq!(result(&run(&mut setup, &[delete(Kind::AppGroups, A, 0, 0)])), "question");
}

#[test]
fn an_item_of_a_later_version_is_left_alone() {
    let later = |id: &str, more: &str| format!(r#"{{"id":"{id}","label":"new form"{more}}}"#);
    let mut setup = setup(&[schedule(A, "Work", 0), later(&B.to_lowercase(), "")], &[], &[later(C, &format!(r#","scheduleID":"{A}""#))]);
    assert_eq!((setup.count(Kind::Schedules), setup.count(Kind::AppGroups)), (1, 0));
    assert_eq!(result(&run_permitted(&mut setup, &[put("add", Kind::Schedules, &schedule(B, "Same id", 0))])), "present");
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::Schedules, &schedule(B, "Same id", 0))])), "newer");
    assert_eq!(result(&run_permitted(&mut setup, &[delete(Kind::Schedules, B, 0, 0)])), "newer");
    let taken = run_permitted(&mut setup, &[replace(Kind::Schedules, &[schedule(A, "Work", 0), schedule(B, "Same id", 0)])]);
    assert_eq!((result(&taken), taken.get("item")), ("present", Some(&Value::Whole(1))));
    assert_eq!(result(&run_permitted(&mut setup, &[delete(Kind::Schedules, A, 0, 0)])), "inUse");
    run_permitted(&mut setup, &[replace(Kind::Schedules, &[schedule(C, "New", 0)])]);
    let waiting = writes(&mut setup);
    let saved = list(&waiting[0], "all");
    assert_eq!((saved.len(), saved[1].text_at("label")), (2, Some("new form")));
    let mut setup = self::setup(&[schedule(A, "Work", 0), later(A, "")], &[], &[]);
    run(&mut setup, &[delete(Kind::Schedules, A, 0, 0)]);
    let waiting = writes(&mut setup);
    let saved = list(&waiting[0], "all");
    assert_eq!((saved.len(), saved[0].text_at("label")), (1, Some("new form")));
}

#[test]
fn a_whole_list_takes_the_place_of_another() {
    let later = r#"{"id":"AAAAAAAA-0000-4000-8000-000000000001","name":"Work","weekdays":[],"windows":[],"season":"winter"}"#;
    let plain = |name: &str| format!(r#"{{"id":"{A}","name":"{name}","weekdays":[],"windows":[]}}"#);
    let mut setup = setup(&[later.to_owned(), schedule(B, "Home", 60)], &[], &[]);
    let answer = run(&mut setup, &[replace(Kind::Schedules, &[schedule(B, "House", 60), plain("Office")])]);
    assert_eq!((result(&answer), is_pushed(&answer)), ("done", true));
    let change = &list(&answer, "changes")[0];
    assert_eq!((list(change, "order"), list(change, "items").len()), (Value::texts([B, A]).list(), 2));
    assert_eq!(names(&setup, Kind::Schedules), ["House", "Office"]);
    assert_eq!(list(&writes(&mut setup)[0], "all")[1].text_at("season"), Some("winter"));
    let now = [schedule(B, "House", 60), plain("Office")];
    for items in [vec![now[0].clone()], [now.to_vec(), vec![schedule(C, "New", 0)]].concat(), vec![schedule(B, "House", 61), now[1].clone()], vec![]] {
        let (state, commands) = (setup.state(), [replace(Kind::Schedules, &items)]);
        assert_eq!(result(&run(&mut setup, &commands)), "question");
        assert_eq!(setup.state(), state);
        assert_eq!(result(&run_permitted(&mut setup, &commands)), "done");
        assert_eq!(setup.count(Kind::Schedules), items.len());
        run_permitted(&mut setup, &[replace(Kind::Schedules, &now)]);
    }
    let twice = run_permitted(&mut setup, &[replace(Kind::Schedules, &[now[0].clone(), now[0].clone()])]);
    assert_eq!((result(&twice), names(&setup, Kind::Schedules)), ("done", vec!["House".to_owned()]));
    let bad = run_permitted(&mut setup, &[replace(Kind::Schedules, &[now[0].clone(), "{}".to_owned()])]);
    assert_eq!((result(&bad), bad.get("item")), ("unreadable", Some(&Value::Whole(1))));
}

#[test]
fn what_this_build_does_not_understand_may_loosen_too() {
    let later = |name: &str, mode: &str| format!(r#"{{"id":"{A}","name":"{name}","weekdays":[],"windows":[],"mode":"{mode}"}}"#);
    let plain = |name: &str| format!(r#"{{"id":"{A}","name":"{name}","weekdays":[],"windows":[]}}"#);
    let mut setup = setup(&[later("Work", "strict")], &[], &[]);
    for command in [put("change", Kind::Schedules, &later("Work", "loose")), replace(Kind::Schedules, &[later("Work", "loose")])] {
        assert_eq!(result(&run(&mut setup, &[command])), "question");
    }
    for (number, command) in [put("change", Kind::Schedules, &plain("One")), replace(Kind::Schedules, &[plain("Two")])].into_iter().enumerate() {
        assert_eq!(result(&run(&mut setup, &[command])), "done", "{number}");
        assert_eq!(list(&writes(&mut setup)[0], "all")[0].text_at("mode"), Some("strict"));
    }
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::Schedules, &later("Two", "loose"))])), "done");
    assert_eq!(list(&writes(&mut setup)[0], "all")[0].text_at("mode"), Some("loose"));
}

#[test]
fn a_new_name_for_untidy_entries_is_free() {
    let mut setup = setup(&[], &[ports_of(A, "Web", r#"" HTTPS ","https","nonsense!""#)], &[]);
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::PortGroups, &ports_of(A, "Sites", r#"" HTTPS ","https","nonsense!""#))])), "done");
    assert_eq!(list(&list(&setup.state(), "portGroups")[0], "entries"), Value::texts(["https"]).list());
}

fn servers_of(id: &str, name: &str, kind: &str, entries: &str, more: &str) -> String {
    format!(r#"{{"id":"{id}","name":"{name}","entries":[{entries}],"kind":"{kind}"{more}}}"#)
}

fn with_servers(items: &[String]) -> Setup {
    let mut setup = Setup::default();
    assert_eq!(setup.load(Kind::HostGroups, format!("[{}]", items.join(",")).as_bytes(), 0.0), Loaded::Done);
    setup
}

#[test]
fn a_list_of_servers_keeps_what_means_something() {
    let mut setup = with_servers(&[]);
    let untidy = r#"" A.Example ","a.example","10.0.0.0/8","1.2.3","","*.b.example""#;
    let ports = r#","ports":[" HTTPS ","https","nonsense!"]"#;
    run(&mut setup, &[put("add", Kind::HostGroups, &servers_of(A, "Servers", "group", untidy, ports))]);
    run(&mut setup, &[put("add", Kind::HostGroups, &servers_of(B, "Own", "application", untidy, ports))]);
    run(&mut setup, &[put("add", Kind::HostGroups, &servers_of(C, "One", "host", r#""a.example","b.example""#, ports))]);
    let state = setup.state();
    let shown = list(&state, "hostGroups");
    assert_eq!(list(&shown[0], "entries"), Value::texts(["a.example", "10.0.0.0/8", "*.b.example"]).list());
    assert!(shown[0].get("ports").is_none() && shown[2].get("ports").is_none());
    assert_eq!(list(&shown[1], "ports"), Value::texts(["https"]).list());
    assert_eq!(list(&shown[2], "entries"), Value::texts(["a.example"]).list());
    assert_eq!(list(&writes(&mut setup)[0], "all").len(), 3);
}

#[test]
fn a_list_of_servers_is_free_only_for_a_new_name() {
    let untidy = r#"" A.Example ","a.example""#;
    let mut setup = with_servers(&[servers_of(A, "Servers", "group", untidy, ""), servers_of(B, "Net", "network", r#""10.0.0.0/8""#, "")]);
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::HostGroups, &servers_of(A, "Hosts", "group", untidy, ""))])), "done");
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::HostGroups, &servers_of(A, "Hosts", "group", r#""b.example""#, ""))])), "question");
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::HostGroups, &servers_of(A, "Hosts", "group", r#""a.example""#, r#","machineID":"m""#))])), "question");
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::HostGroups, &servers_of(B, "Net", "group", r#""a.example""#, ""))])), "invalid");
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::HostGroups, &servers_of(B, "Net", "group", r#""10.1.0.0/16""#, ""))])), "done");
    assert_eq!(list(&setup.state(), "hostGroups")[1].text_at("kind"), Some("network"));
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::HostGroups, &servers_of(B, "Net", "network", "", ""))])), "done");
    assert_eq!(result(&run(&mut setup, &[delete(Kind::HostGroups, A, 1, 0)])), "inUse");
    assert_eq!(result(&run(&mut setup, &[delete(Kind::HostGroups, A, 0, 0)])), "done");
}

#[test]
fn what_cannot_be_read_does_not_go_with_a_new_name() {
    for (kind, entries, ports) in [("application", r#""a.example""#, r#","ports":["later"]"#), ("application", r#""a.example","later!""#, ""), ("group", r#""a.example","later!""#, "")] {
        let mut setup = with_servers(&[servers_of(A, "Own", kind, entries, ports)]);
        let state = setup.state();
        assert_eq!(result(&run(&mut setup, &[put("change", Kind::HostGroups, &servers_of(A, "New", kind, entries, ports))])), "question");
        assert_eq!(setup.state(), state);
    }
}

#[test]
fn a_list_saved_before_there_were_kinds_is_a_group() {
    let mut setup = with_servers(&[format!(r#"{{"id":"{A}","name":"Old","entries":["a.example"],"ports":[],"note":"later"}}"#)]);
    assert_eq!(result(&run(&mut setup, &[put("change", Kind::HostGroups, &servers_of(A, "New", "group", r#""a.example""#, ""))])), "done");
    assert_eq!(list(&writes(&mut setup)[0], "all")[0].text_at("note"), Some("later"));
}

#[test]
fn byte_patterns_have_one_bound_for_all_lists() {
    let patterns = |first: usize, count: usize| {
        let all: Vec<String> = (first..first + count).map(|number| format!(r#"{{"hex":"{number:02X}","direction":"outbound"}}"#)).collect();
        format!(r#","patterns":[{}]"#, all.join(","))
    };
    let own = |number: usize, patterns: &str| servers_of(&format!("AAAAAAAA-0000-4000-8000-{number:012}"), "Own", "application", "", patterns);
    let many: Vec<String> = (0..7).map(|number| own(number, &patterns(0, 8))).collect();
    let mut setup = with_servers(&[many, vec![own(7, &patterns(0, 5)), own(8, "")]].concat());
    let twice = patterns(1, 8).replace(r#"[{"#, r#"[{"hex":"01","direction":"outbound"},{"hex":"zz","direction":"outbound"},{"#);
    run_permitted(&mut setup, &[put("change", Kind::HostGroups, &own(8, &twice))]);
    let count = |setup: &Setup, place: usize| list(&list(&setup.state(), "hostGroups")[place], "patterns").len();
    assert_eq!(count(&setup, 8), 3);
    run_permitted(&mut setup, &[put("change", Kind::HostGroups, &own(7, &patterns(0, 8)))]);
    assert_eq!(count(&setup, 7), 5);
    assert_eq!(result(&run_permitted(&mut setup, &[replace(Kind::HostGroups, &[own(1, &patterns(0, 8))])])), "done");
    assert_eq!(count(&setup, 0), 8);
}

#[test]
fn there_is_a_bound_to_items_and_names() {
    let long = "é".repeat(LONGEST_NAME + 1);
    let mut setup = setup(&[schedule(A, &long, 0)], &[], &[]);
    assert_eq!(result(&run(&mut setup, &[put("add", Kind::Schedules, &schedule(B, &long, 0))])), "tooLong");
    assert_eq!(result(&run(&mut setup, &[put("add", Kind::Schedules, &schedule(B, long.trim_start_matches('é'), 0))])), "done");
    assert_eq!(result(&run(&mut setup, &[put("add", Kind::Schedules, &schedule(C, &"é".repeat(LONGEST_NAME), 0))])), "done");
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::Schedules, &schedule(A, &long, 5))])), "done");
    assert_eq!(result(&run_permitted(&mut setup, &[put("change", Kind::Schedules, &schedule(B, &long, 5))])), "tooLong");
    let all = list(&setup.state(), "schedules").iter().map(|item| item.write().to_string()).collect::<Vec<String>>();
    run_permitted(&mut setup, &[delete(Kind::Schedules, A, 0, 0)]);
    assert_eq!(result(&run_permitted(&mut setup, &[replace(Kind::Schedules, &all)])), "done");
    assert_eq!(setup.count(Kind::Schedules), all.len());

    let many: Vec<String> = (0..MOST_ITEMS).map(|number| ports_of(&format!("AAAAAAAA-0000-4000-8000-{number:012}"), "", "")).collect();
    let more = ports_of("BBBBBBBB-0000-4000-8000-000000000000", "", "");
    assert_eq!(result(&run_permitted(&mut setup, &[replace(Kind::PortGroups, &many)])), "done");
    assert_eq!(result(&run_permitted(&mut setup, &[put("add", Kind::PortGroups, &more)])), "tooMany");
    assert_eq!(result(&run_permitted(&mut setup, &[replace(Kind::PortGroups, &[many, vec![more]].concat())])), "tooMany");
}

#[test]
fn several_commands_go_through_together_or_not_at_all() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[], &[]);
    let (state, revision) = (setup.state(), setup.revision());
    let commands = [put("add", Kind::AppGroups, &apps(B, "Browsers", "")), delete(Kind::Schedules, A, 0, 0), delete(Kind::Schedules, B, 0, 0)];
    let answer = run(&mut setup, &commands);
    assert_eq!((result(&answer), answer.get("at").and_then(Value::whole)), ("missing", Some(2)));
    assert_eq!((setup.state(), setup.revision()), (state, revision));
    assert!(writes(&mut setup).is_empty());
    let answer = run(&mut setup, &[put("add", Kind::AppGroups, &apps(B, "Browsers", "")), delete(Kind::AppGroups, B, 0, 0)]);
    assert_eq!((result(&answer), is_pushed(&answer), list(&answer, "changes").len(), setup.revision()), ("done", false, 0, revision));
    let answer = run(&mut setup, commands.get(..2).unwrap());
    assert_eq!((list(&answer, "changes").len(), setup.revision()), (2, revision + 1));
}

#[test]
fn what_a_later_version_saved_is_saved_again() {
    let later = r#"{"id":"AAAAAAAA-0000-4000-8000-000000000001","name":"Work","weekdays":[],"windows":[],"season":"winter"}"#;
    let mut setup = setup(&[r#"{"kindOf":"thing"}"#.to_owned(), later.to_owned()], &[], &[]);
    assert_eq!((setup.count(Kind::Schedules), list(&setup.state(), "schedules")[0].get("season")), (1, None));
    let answer = run(&mut setup, &[put("change", Kind::Schedules, r#"{"id":"AAAAAAAA-0000-4000-8000-000000000001","name":"Cold","weekdays":[],"windows":[]}"#)]);
    assert_eq!(result(&answer), "done");
    let waiting = writes(&mut setup);
    let saved = list(&waiting[0], "all");
    assert_eq!(saved[0].text_at("kindOf"), Some("thing"));
    assert_eq!((saved[1].text_at("name"), saved[1].text_at("season")), (Some("Cold"), Some("winter")));
}

fn confirm(setup: &mut Setup, revision: i64) {
    for kind in Kind::ALL {
        setup.written(kind, revision);
    }
}

#[test]
fn a_change_is_to_be_written_until_that_is_confirmed() {
    let mut setup = setup(&[], &[], &[apps(A, "One", ""), apps(B, "Two", "")]);
    run(&mut setup, &[put("change", Kind::AppGroups, &apps(A, "First", "")), delete(Kind::AppGroups, B, 0, 0)]);
    let first = handed_out(&mut setup);
    run(&mut setup, &[put("add", Kind::Schedules, &schedule(C, "Work", 0))]);
    let all = writes(&mut setup);
    assert_eq!(all.len(), 2);
    assert_eq!(list(&all[1], "gone"), Value::texts([B]).list());
    assert_eq!(list(&all[1], "items")[0].text_at("name"), Some("First"));
    let second = handed_out(&mut setup);
    run(&mut setup, &[put("change", Kind::AppGroups, &apps(A, "Again", ""))]);
    setup.written(Kind::Schedules, second);
    assert_eq!(writes(&mut setup).len(), 1);
    setup.written(Kind::AppGroups, second);
    let left = writes(&mut setup);
    assert_eq!((left.len(), list(&left[0], "gone").len()), (1, 0));
    assert_eq!(list(&left[0], "items")[0].text_at("name"), Some("Again"));
    confirm(&mut setup, first);
    assert_eq!(writes(&mut setup), left);
    let all = handed_out(&mut setup);
    confirm(&mut setup, all);
    assert!(writes(&mut setup).is_empty());
}

#[test]
fn a_change_after_the_write_of_another_stays_for_a_list_too() {
    let mut setup = setup(&[schedule(A, "One", 0)], &[], &[]);
    run(&mut setup, &[put("change", Kind::Schedules, &schedule(A, "Two", 0))]);
    let first = handed_out(&mut setup);
    run(&mut setup, &[put("change", Kind::Schedules, &schedule(A, "Three", 0))]);
    confirm(&mut setup, first);
    let left = writes(&mut setup);
    assert_eq!((left.len(), list(&left[0], "all")[0].text_at("name")), (1, Some("Three")));
}

#[test]
fn only_what_was_handed_out_can_be_confirmed() {
    let mut setup = setup(&[schedule(A, "One", 0)], &[], &[]);
    let rename = put("change", Kind::Schedules, &schedule(A, "Two", 0));
    let refused = delete(Kind::Schedules, B, 0, 0);
    let asks = put("change", Kind::Schedules, &schedule(A, "Two", 5));
    for command in [&rename, &refused, &asks] {
        assert_eq!(run(&mut setup, std::slice::from_ref(command)).get("revision"), None, "{command}");
    }
    assert_eq!(setup.state().get("revision"), None);
    let unseen = setup.revision();
    confirm(&mut setup, unseen);
    confirm(&mut setup, i64::MAX);
    assert_eq!(writes(&mut setup).len(), 1);
    run(&mut setup, &[put("change", Kind::Schedules, &schedule(A, "Three", 0))]);
    let unseen = setup.revision();
    confirm(&mut setup, unseen);
    assert_eq!(writes(&mut setup).len(), 1);
}

#[test]
fn reading_what_is_saved_waits_for_what_is_not() {
    let mut setup = Setup::default();
    run(&mut setup, &[put("add", Kind::Schedules, &schedule(A, "Work", 0))]);
    let (state, unwritten) = (setup.state(), setup.unwritten());
    assert_eq!(setup.load(Kind::Schedules, b"[]", 0.0), Loaded::Waiting);
    assert_eq!((setup.state(), setup.unwritten()), (state, unwritten));
    assert_eq!(setup.load(Kind::PortGroups, b"[]", 0.0), Loaded::Done);
    let revision = handed_out(&mut setup);
    confirm(&mut setup, revision);
    assert_eq!(setup.load(Kind::Schedules, b"[]", 0.0), Loaded::Done);
    assert_eq!((setup.count(Kind::Schedules), setup.revision()), (0, revision + 1));
    assert!(writes(&mut setup).is_empty());
}

#[test]
fn an_item_deleted_and_added_again_goes_to_the_end() {
    let mut setup = setup(&[], &[], &[apps(A, "One", ""), apps(B, "Two", "")]);
    let commands = [delete(Kind::AppGroups, B, 0, 0), put("add", Kind::AppGroups, &apps(C, "New", "")), put("add", Kind::AppGroups, &apps(B, "Two", ""))];
    let change = &list(&run(&mut setup, &commands), "changes")[0].clone();
    assert_eq!(list(change, "order"), Value::texts([A, C, B]).list());
    assert_eq!((list(change, "gone").len(), list(change, "items").len()), (0, 1));
}

#[test]
fn a_mirror_that_differs_is_noticed() {
    let setup = setup(&[schedule(A, "Work", 480), schedule(B, "Home", 60)], &[], &[]);
    let shown = |items: &[String]| setup.is_shown_as(Kind::Schedules, format!("[{}]", items.join(",")).as_bytes());
    assert!(shown(&[schedule(A, "Work", 480), schedule(B, "Home", 60)]));
    assert!(!shown(&[schedule(B, "Home", 60), schedule(A, "Work", 480)]));
    assert!(!shown(&[schedule(A, "Work", 480)]));
    assert!(!shown(&[schedule(A, "Work", 481), schedule(B, "Home", 60)]));
    assert!(!setup.is_shown_as(Kind::Schedules, b"{"));
}

struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % end
    }

    fn id(&mut self) -> String {
        format!("AAAAAAAA-0000-4000-8000-{:012}", self.below(12))
    }

    fn command(&mut self, setup: &Setup) -> String {
        let kind = Kind::ALL[self.below(5) as usize];
        if kind == Kind::Rules {
            return self.rule_command(setup);
        }
        let (id, number) = (self.id(), self.below(3));
        let item = match kind {
            Kind::Schedules => schedule(&id, &format!("n{number}"), self.below(2) as i64),
            Kind::PortGroups => ports_of(&id, &format!("n{number}"), ["", r#""443""#, r#""443","no!""#][self.below(3) as usize]),
            Kind::AppGroups if self.below(2) == 0 => apps(&id, &format!("n{number}"), &format!(r#","scheduleID":"{}""#, self.id())),
            Kind::AppGroups => apps(&id, &format!("n{number}"), ""),
            Kind::HostGroups => {
                let sort = ["group", "host", "application"][self.below(3) as usize];
                let entries = ["", r#""a.example""#, r#"" A.example","no!","10.0.0.0/8""#][self.below(3) as usize];
                servers_of(&id, &format!("n{number}"), sort, entries, r#","ports":["443"]"#)
            }
            Kind::Rules | Kind::Groups | Kind::Profiles | Kind::Separators => unreachable!("above, and in order_tests"),
        };
        let (rules, profiles) = (usize::from(self.below(6) == 0), usize::from(self.below(6) == 0));
        match self.below(9) {
            0..3 => put_used("add", kind, &item, rules, profiles),
            3..6 => put("change", kind, &item),
            6 if self.below(2) == 0 => delete_with_rules(kind, &id, rules),
            6 => delete(kind, &id, rules, profiles),
            7 => format!(r#"{{"do":"replace","kind":"{}","items":{}}}"#, kind.name(), self.shuffled(setup, kind, &item)),
            _ => {
                let entry = format!(r#"{{"item":{item},"rules":{rules},"profiles":0}}"#);
                format!(r#"{{"do":"addMissing","kind":"{}","items":[{entry},{entry}]}}"#, kind.name())
            }
        }
    }

    fn rule_command(&mut self, setup: &Setup) -> String {
        let mut rule = || {
            let (id, group) = (self.id(), if self.below(3) == 0 { "00000000-0000-0000-0000-5CA77E250001" } else { A });
            let action = ["allow", "deny", "ask", "pass"][self.below(4) as usize];
            let server = if self.below(3) == 0 { format!(r#"{{"kind":"group","value":"{id}"}}"#) } else { r#"{"kind":"any"}"#.to_owned() };
            format!(
                r#"{{"id":"{id}","name":"n{}","notes":"","action":"{action}","condition":{{"app":{{"kind":"any"}},"server":{server},"port":{{"any":{{}}}},"transport":"any","direction":"both"}},"isEnabled":{},"createdAt":1,"matchCount":0,"lifetime":{{"kind":"forever"}},"groupID":"{group}","sortOrder":{},"isUnapproved":{}}}"#,
                self.below(3), self.below(2) == 0, self.below(4), self.below(2) == 0,
            )
        };
        let (one, two) = (rule(), rule());
        let ids = format!(r#""ids":["{}","{}"]"#, self.id(), self.id());
        let rest = match self.below(9) {
            0..3 => format!(r#""do":"add","item":{one}"#),
            3 => format!(r#""do":"change","items":[{one},{two}]"#),
            4 => format!(r#""do":"switch","isOn":{},{ids}"#, self.below(2) == 0),
            5 => format!(r#""do":"approve","moves":{},{ids}"#, self.below(2) == 0),
            6 => format!(r#""do":"delete",{ids}"#),
            7 => format!(r#""do":"copy","id":"{}","as":"{}""#, self.id(), self.id()),
            _ => format!(r#""do":"put","gone":[],"items":[],"order":{}"#, {
                let rules = Value::read(self.shuffled(setup, Kind::Rules, &one).as_bytes()).unwrap();
                Value::texts(rules.list().iter().filter_map(|rule| rule.text_at("id"))).write()
            }),
        };
        format!(r#"{{"kind":"rules",{rest}}}"#)
    }

    fn shuffled(&mut self, setup: &Setup, kind: Kind, item: &str) -> String {
        let mut items: Vec<String> = list(&setup.state(), kind.name()).iter().map(Value::write).collect();
        if self.below(3) == 0 {
            items.push(item.to_owned());
        }
        for place in (1..items.len()).rev() {
            items.swap(place, self.below(place as u64 + 1) as usize);
        }
        if self.below(3) == 0 {
            items.pop();
        }
        format!("[{}]", items.join(","))
    }
}

#[derive(Default, Clone, PartialEq, Debug)]
struct Follower {
    shown: BTreeMap<String, Vec<Value>>,
    saved: BTreeMap<String, Vec<Value>>,
}

impl Follower {
    fn follow(&mut self, answer: &Value) {
        for change in list(answer, "changes") {
            Follower::take(self.shown.entry(change.text_at("kind").unwrap().to_owned()).or_default(), change);
        }
    }

    fn write(&mut self, writes: &[Value]) {
        for write in writes {
            let saved = self.saved.entry(write.text_at("kind").unwrap().to_owned()).or_default();
            match write.get("all") {
                Some(all) => *saved = all.list().to_vec(),
                None => Follower::take(saved, write),
            }
        }
    }

    fn take(items: &mut Vec<Value>, change: &Value) {
        items.retain(|item| !list(change, "gone").iter().any(|id| id.text() == item.text_at("id")));
        for new in list(change, "items") {
            match items.iter_mut().find(|item| item.text_at("id") == new.text_at("id")) {
                Some(item) => *item = new.clone(),
                None => items.push(new.clone()),
            }
        }
        if change.get("order").is_some() {
            let place = |item: &Value| list(change, "order").iter().position(|id| id.text() == item.text_at("id")).unwrap();
            items.sort_by_key(place);
            assert_eq!(items.len(), list(change, "order").len());
        }
    }
}

#[test]
fn who_follows_the_answers_has_the_setup() {
    for seed in 0..40 {
        let (mut numbers, mut setup, mut follower) = (Numbers(seed), Setup::default(), Follower::default());
        let mut done = 0;
        for _ in 0..200 {
            let commands: Vec<String> = (0..=numbers.below(3)).map(|_| numbers.command(&setup)).collect();
            let (state, revision) = (setup.state(), setup.revision());
            let answer = if numbers.below(2) == 0 { run(&mut setup, &commands) } else { run_permitted(&mut setup, &commands) };
            if answer.text_at("result") != Some("done") {
                assert_eq!((setup.state(), setup.revision()), (state, revision));
                continue;
            }
            done += 1;
            let is_changed = !list(&answer, "changes").is_empty();
            assert_eq!(setup.revision(), revision + i64::from(is_changed));
            for kind in Kind::ALL {
                let is_named = list(&answer, "changes").iter().any(|change| change.text_at("kind") == Some(kind.name()));
                assert_eq!(is_named, state.get(kind.name()) != setup.state().get(kind.name()));
            }
            follower.follow(&answer);
            if numbers.below(3) == 0 {
                continue;
            }
            let unwritten = setup.unwritten();
            follower.write(&saved_lists(&unwritten));
            if numbers.below(3) > 0 {
                confirm(&mut setup, unwritten.get("revision").and_then(Value::whole).unwrap() - numbers.below(2) as i64);
            }
            let after = setup.state();
            for kind in Kind::ALL {
                let shown = follower.shown.get(kind.name()).cloned().unwrap_or_default();
                assert_eq!(shown, list(&after, kind.name()));
                assert!(setup.is_shown_as(kind, Value::List(shown).write().as_bytes()));
                if !kind.waits_here() {
                    continue;
                }
                let mut saved = follower.saved.get(kind.name()).cloned().unwrap_or_default();
                let mut held = list(&after, kind.name()).to_vec();
                if !kind.is_one_setting() {
                    saved.sort_by_key(Value::write);
                    held.sort_by_key(Value::write);
                }
                assert_eq!(saved, held);
            }
        }
        assert!(done > 20, "seed {seed}: {done}");
    }
}

#[test]
fn no_block_changes_anything_it_should_not() {
    let mut setup = setup(&[schedule(A, "Work", 480)], &[], &[]);
    let state = setup.state();
    let whole = format!(r#"{{"now":0,"do":[{}],"permitted":3}}"#, put("change", Kind::Schedules, &schedule(A, "W", 0)));
    for end in 0..whole.len() {
        assert_eq!(result(&setup.run(&whole.as_bytes()[..end])), "unreadable");
    }
    for block in ["[]", r#"{"do":[]}"#, r#"{"do":[],"now":"later"}"#, r#"{"now":0,"do":{}}"#, r#"{"now":0,"do":[1]}"#, r#"{"now":0,"do":[{"do":"add"}]}"#, r#"{"now":0,"do":[{"do":"add","kind":"rules","item":{}}]}"#,
                  r#"{"now":0,"do":[{"do":"delete","kind":"schedules"}]}"#] {
        assert_eq!(result(&setup.run(block.as_bytes())), "unreadable", "{block}");
    }
    assert_eq!(setup.load(Kind::Schedules, b"{}", 0.0), Loaded::Unreadable);
    assert_eq!(setup.state(), state);
}
