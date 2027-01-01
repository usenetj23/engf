use super::*;
use std::path::PathBuf;

fn published() -> Vec<(String, Vec<u8>)> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Tests/ENGFCoreTests/PublishedStores");
    let mut found: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| Some((path.file_name()?.to_str()?.to_owned(), std::fs::read(path.join("backup.json")).ok()?)))
        .collect();
    found.sort();
    assert!(found.len() >= 10);
    found
}

fn fine(kind: Kind, bytes: &[u8]) -> File {
    let mut file = File::read(kind, bytes).unwrap();
    assert_eq!(file.check(|_| true), None);
    file
}

fn refused(kind: Kind, text: &str) -> Option<Refusal> {
    match File::read(kind, text.as_bytes()) {
        Err(refusal) => Some(refusal),
        Ok(mut file) => file.check(|text| text != "("),
    }
}

const GROUP: &str = "00000000-0000-4000-8000-000000000001";
const RULE: &str = "00000000-0000-4000-8000-000000000002";

fn rules(rule: &str, more: &str) -> String {
    format!(
        r#"{{"version":1,"exportedAt":"2027-01-15T08:00:00Z","appGroups":[],"groups":[{{"id":"{GROUP}","name":"G","color":"blue","isEnabled":true,"sortOrder":0}}],
        "rules":[{{"id":"{RULE}","name":"Web","notes":"","action":"allow","isEnabled":true,"createdAt":"2027-01-15T08:00:00Z","matchCount":0,"lifetime":{{"kind":"forever"}},
        "groupID":"{GROUP}","sortOrder":0,"condition":{{"app":{{"kind":"any"}},"server":{{"kind":"host","value":"example.com"}},"port":{{"any":{{}}}},"transport":"any"}}{rule}}}]{more}}}"#
    )
}

#[test]
fn backups_of_every_version_read_and_come_back() {
    for (version, bytes) in published() {
        let file = fine(Kind::Backup, &bytes);
        assert!(!list(file.known().unwrap(), "rules").is_empty(), "{version}");
        assert!((0..file.lists.len()).any(|index| file.entries(index).is_some_and(|names| !names.is_empty())), "{version}");
        let again = fine(Kind::Backup, file.written().as_bytes());
        assert_eq!((again.known(), again.fingerprint(), again.written()), (file.known(), file.fingerprint(), file.written()), "{version}");
        assert!((0..file.lists.len()).all(|index| file.entries(index).map(Names::len) == again.entries(index).map(Names::len)));
        let made = File::make(Kind::Backup, file.known().unwrap().write().as_bytes(), file.lists.clone(), &bytes).unwrap();
        assert_eq!(made.fingerprint(), file.fingerprint(), "{version}");
        assert!(made.differing_settings(&file).is_empty());
    }
}

#[test]
fn what_is_not_known_stays() {
    let text = rules(r#","later":{"a":[1.50]}"#, r#","future":"x\/y","schedules":null"#);
    let file = fine(Kind::Rules, text.as_bytes());
    let known = file.known().unwrap().write();
    assert!(!known.contains("later") && !known.contains("future"));
    for written in [file.written().to_owned(), File::make(Kind::Rules, known.as_bytes(), vec![], text.as_bytes()).unwrap().written().to_owned()] {
        let value = Value::read_saved(written.as_bytes()).unwrap();
        assert_eq!(value.text_at("future"), Some("x/y"));
        assert!(list(&value, "rules")[0].get("later").is_some(), "{written}");
        assert!(written.contains("\"exportedAt\" : \"2027-01-15T08:00:00Z\"") && written.contains(r"x\/y"));
    }
}

#[test]
fn the_schedule_of_a_section_is_not_taken_from_a_file() {
    let file = fine(Kind::Rules, rules(&format!(r#","sectionScheduleID":"{GROUP}""#), "").as_bytes());
    assert!(list(file.known().unwrap(), "rules")[0].get("sectionScheduleID").is_none());
}

#[test]
fn no_file_but_the_encrypted_one_has_a_key() {
    let (_, bytes) = published().pop().unwrap();
    let file = fine(Kind::Backup, &bytes);
    let mut known = file.known().unwrap().clone();
    let settings = member_mut(&mut known, "settings").unwrap();
    let Value::Object(members) = settings else { panic!() };
    for (name, value) in members.iter_mut().filter(|(name, _)| ["threatIntelAPIKey", "shodanAPIKey", "censysToken", "urlscanAPIKey", "openHashToken"].contains(&name.as_str())) {
        *value = Value::from(format!("SECRET {name}").as_str());
    }
    assert!(known.write().contains("SECRET"));
    let made = |kind, new: &Value| File::make(kind, new.write().as_bytes(), file.lists.clone(), b"").unwrap().written().to_owned();
    assert!(!made(Kind::Backup, &known).contains("SECRET"));
    let inside = |name: &str| {
        Value::object([("backup", known.clone()), ("feedKeys", Value::List(vec![])), ("id", GROUP.into()), ("name", name.into()), ("createdAt", Value::Whole(1))])
    };
    assert!(!made(Kind::Snapshot, &inside("a")).contains("SECRET"));
    assert!(made(Kind::Keyed, &inside("a")).contains("SECRET"));
    let before = File::make(Kind::Backup, known.write().as_bytes(), file.lists.clone(), known.write().as_bytes()).unwrap();
    assert!(!before.written().contains("SECRET"));
}

#[test]
fn a_file_that_cannot_be_used_is_told_and_gives_nothing() {
    let ok = rules("", "");
    assert_eq!(refused(Kind::Rules, &ok), None);
    let change = |old: &str, new: &str| {
        assert!(ok.contains(old), "{old}");
        refused(Kind::Rules, &ok.replacen(old, new, 1))
    };
    for (old, new) in [
        ("2027-01-15T08", "2027-02-30T08"), ("\"2027-01-15T08:00:00Z\"", "7"), (r#""action":"allow""#, r#""action":1"#), (r#""rules":["#, r#""rules":[1,"#), ("{\"version\"", "[{\"version\""),
        (r#""lifetime":{"kind":"forever"}"#, r#""lifetime":{"kind":"until","date":"soon"}"#), (r#""version":1"#, r#""version":"1""#),
    ] {
        assert_eq!(change(old, new), Some(Refusal::Unreadable), "{new}");
    }
    assert_eq!(refused(Kind::Rules, &rules(r#","lastMatchedAt":"soon""#, "")), Some(Refusal::Unreadable), "a time that need not be there");
    assert_eq!(change(r#""version":1"#, r#""version":5"#), Some(Refusal::Newer(5)));
    assert_eq!((change(r#""version":1"#, r#""version":2"#), change(r#""version":1"#, r#""version":3"#)), (None, None));
    assert!(matches!(change("example.com", "exa mple.com"), Some(Refusal::Rule(RuleFault::Host, rule)) if rule.contains("exa mple.com")));
    assert!(matches!(change(r#""kind":"host","value":"example.com""#, r#""kind":"regex","value":"(""#), Some(Refusal::Rule(RuleFault::Expression, _))));
    assert!(matches!(refused(Kind::Rules, &ok.replacen(&format!(r#""groupID":"{GROUP}""#), &format!(r#""groupID":"{RULE}""#), 1)), Some(Refusal::NoRuleGroup(_))));
    let more = |more: &str| refused(Kind::Rules, &rules("", more));
    assert_eq!(more(&format!(r#","portGroups":[{{"id":"{GROUP}","name":"P","entries":["99999"]}}]"#)), Some(Refusal::PortGroup("P".into())));
    assert_eq!(more(&format!(r#","hostGroups":[{{"id":"{GROUP}","name":"H","kind":"group","entries":["a b"]}}]"#)), Some(Refusal::HostGroup("H".into())));
    for kind in ["host", "network", "range"] {
        let object = |entries: &str| more(&format!(r#","hostGroups":[{{"id":"{GROUP}","name":"H","kind":"{kind}","entries":[{entries}]}}]"#));
        assert_eq!(object(""), None, "{kind} not filled in yet");
        assert_eq!(object(r#""""#), Some(Refusal::HostGroup("H".into())), "{kind}");
        assert_eq!(object(r#""a.example","b.example""#), Some(Refusal::HostGroup("H".into())), "{kind}");
    }
    let schedule = |day: i64, start: i64, end: i64| more(&format!(r#","schedules":[{{"id":"{GROUP}","name":"S","weekdays":[{day}],"windows":[{{"start":{start},"end":{end}}}]}}]"#));
    assert_eq!((schedule(2, 540, 1020), schedule(1, 1380, 60), schedule(7, 0, 1440)), (None, None, None));
    for (day, start, end) in [(0, 1, 2), (8, 1, 2), (2, 5, 5), (2, 1440, 5), (2, -1, 5), (2, 0, 1441)] {
        assert_eq!(schedule(day, start, end), Some(Refusal::Schedules));
    }

    let mut wrong = File::read(Kind::Rules, ok.replacen("example.com", "exa mple.com", 1).as_bytes()).unwrap();
    assert!(wrong.check(|_| true).is_some() && wrong.known().is_none(), "nor when it was refused");

    let (_, bytes) = published().pop().unwrap();
    let file = File::read(Kind::Backup, &bytes).unwrap();
    assert!(file.known().is_none() && file.entries(0).is_none() && file.fingerprint().is_none(), "not before it is checked");
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(refused(Kind::Backup, &text.replacen("\"version\":1", "\"version\":2", 1)), Some(Refusal::Newer(2)));
    assert_eq!(refused(Kind::Backup, "{}"), Some(Refusal::Unreadable));
    assert!(File::read(Kind::Backup, &text.as_bytes()[..text.len() - 1]).is_err());
}

#[test]
fn nothing_hostile_is_taken_or_stops() {
    let deep = "[".repeat(100_000);
    for text in [deep.as_str(), "", "\u{0}", "{\"version\":1e999}", "{\"backup\":{\"backup\":{}}}", "nul", "\u{feff}{}"] {
        for kind in [Kind::Backup, Kind::Rules, Kind::Snapshot, Kind::Keyed] {
            assert!(File::read(kind, text.as_bytes()).is_err());
        }
        assert!(header(text.as_bytes()).is_none());
    }
    assert_eq!(File::read(Kind::Rules, &vec![b' '; MOST_RULES_BYTES + 1]).err(), Some(Refusal::TooLarge));
    let text = rules(r#","tags":["a"]"#, r#","order":[]"#).into_bytes();
    for place in 0..text.len() {
        let _ = File::read(Kind::Rules, &text[..place]);
        for byte in [b'"', b'0', b'{', 0xFF] {
            let mut other = text.clone();
            other[place] = byte;
            if let Ok(mut file) = File::read(Kind::Rules, &other) {
                if file.check(|_| true).is_none() {
                    assert!(File::read(Kind::Rules, file.written().as_bytes()).is_ok(), "{place} {byte}");
                }
            }
        }
    }
}

#[test]
fn the_version_is_what_the_file_needs() {
    let version = |rule: &str, more: &str| {
        let file = fine(Kind::Rules, rules(rule, more).as_bytes());
        let made = File::make(Kind::Rules, file.known().unwrap().write().as_bytes(), vec![], b"").unwrap();
        made.known().unwrap().get("version").and_then(Value::whole)
    };
    let separator = |is_off: bool, more: &str| {
        format!(r#","separators":[{{"id":"{GROUP}","name":"","color":"red","members":[],"groups":[],"excluded":[],"isBelow":false,"isOff":{is_off}{more}}}]"#)
    };
    let schedule = format!(r#","scheduleID":"{GROUP}""#);
    assert_eq!((version("", ""), version("", r#","order":[]"#)), (Some(1), Some(2)));
    assert_eq!((version("", &separator(false, "")), version("", &separator(true, "")), version("", &separator(false, &schedule))), (Some(1), Some(2), Some(3)));
    assert_eq!(version(&schedule, ""), Some(3));
    assert_eq!(version(r#","hasUnknownCondition":true"#, ""), Some(4));
}

#[test]
fn a_fingerprint_holds_what_is_enforced() {
    let (_, bytes) = published().pop().unwrap();
    let file = fine(Kind::Backup, &bytes);
    let of = |change: &dyn Fn(&mut Value)| {
        let mut known = file.known().unwrap().clone();
        change(&mut known);
        File::make(Kind::Backup, known.write().as_bytes(), file.lists.clone(), b"").unwrap().fingerprint().unwrap()
    };
    fn first<'a>(known: &'a mut Value, name: &str) -> &'a mut Value {
        match member_mut(known, name) {
            Some(Value::List(items)) => &mut items[0],
            _ => panic!(),
        }
    }
    fn set(item: &mut Value, name: &str, value: Value) {
        let Value::Object(members) = item else { panic!() };
        members.retain(|(known, _)| known != name);
        members.push((name.to_owned(), value));
    }
    let same = of(&|_| {});
    assert_eq!(Some(same.clone()), file.fingerprint());
    assert_eq!(of(&|known| set(known, "createdAt", Value::Whole(5))), same);
    assert_eq!(of(&|known| set(first(known, "rules"), "matchCount", Value::Whole(5))), same);
    assert_eq!(of(&|known| set(first(known, "rules"), "lastMatchedAt", Value::Whole(5))), same);
    assert_eq!(of(&|known| set(first(known, "blocklists"), "etag", "x".into())), same);
    assert_ne!(of(&|known| set(first(known, "rules"), "isEnabled", Value::Bool(false))), of(&|known| set(first(known, "rules"), "isEnabled", Value::Bool(true))));
    assert_ne!(of(&|known| set(first(known, "blocklists"), "name", "x".into())), same);
    assert_ne!(of(&|known| set(first(known, "groups"), "name", "x".into())), same);
    let mut lists = file.lists.clone();
    lists[0].add(b"one.more.example", 0);
    let more = File::make(Kind::Backup, file.known().unwrap().write().as_bytes(), lists, b"").unwrap();
    assert_ne!(more.fingerprint(), Some(same));
    assert!(File::make(Kind::Backup, file.known().unwrap().write().as_bytes(), vec![], b"").is_none(), "a list without its entries");
}

#[test]
fn a_snapshot_tells_its_header_without_its_setup() {
    let snapshot = format!(r#"{{"id":"{GROUP}","name":"A","createdAt":5,"backup":{{"broken":1}},"omittedEntries":["{GROUP}","x"],"more":1}}"#);
    let header = header(snapshot.as_bytes()).unwrap();
    assert_eq!((header.text_at("name"), header.get("backup"), header.get("createdAt")), (Some("A"), None, Some(&Value::Whole(5))));
    assert!(File::read(Kind::Snapshot, snapshot.as_bytes()).is_err(), "told when it is opened");
    let (_, bytes) = published().pop().unwrap();
    let whole = format!(r#"{{"id":"{GROUP}","name":"A","createdAt":5,"backup":{}}}"#, String::from_utf8(bytes.clone()).unwrap());
    let plain = fine(Kind::Backup, &bytes);
    let file = fine(Kind::Snapshot, whole.as_bytes());
    assert_eq!(file.fingerprint(), plain.fingerprint());
    let built_in = list(plain.known().unwrap(), "blocklists").iter().find(|list| list.get("source").is_some_and(|source| source.get("builtIn").is_some()));
    if let Some(id) = built_in.and_then(|list| list.text_at("id")) {
        assert!(file.left_out().iter().any(|(left, _)| left == id), "it came with eNGF");
    }
    let without_group = String::from_utf8(bytes.clone()).unwrap().replacen("\"version\":1", "\"version\":2", 1);
    let newer = format!(r#"{{"id":"{GROUP}","name":"A","createdAt":5,"backup":{without_group}}}"#);
    assert_eq!(refused(Kind::Snapshot, &newer), Some(Refusal::Newer(2)));
    let mut without_group = plain.known().unwrap().clone();
    *member_mut(&mut without_group, "groups").unwrap() = Value::List(vec![]);
    let text = without_group.write();
    assert_eq!(refused(Kind::Backup, &text), Some(Refusal::NoGroup));
    let own = format!(r#"{{"id":"{GROUP}","name":"A","createdAt":5,"backup":{text}}}"#);
    assert_eq!(refused(Kind::Snapshot, &own), None, "a copy of eNGF's own brings back what there was");
    let left = file.left_out();
    assert!(!left.is_empty());
    let mut known = file.known().unwrap().clone();
    let pairs = left.iter().flat_map(|(id, digest)| [Value::from(id.as_str()), Value::from(digest.as_str())]).collect();
    if let Value::Object(members) = &mut known {
        members.retain(|(name, _)| name != "omittedEntries");
        members.push(("omittedEntries".to_owned(), Value::List(pairs)));
    }
    let lists = plain.lists.iter().zip(list(plain.known().unwrap(), "blocklists"));
    let lists = lists.map(|(names, list)| if left.iter().any(|(id, _)| Some(id.as_str()) == list.text_at("id")) { Names::default() } else { names.clone() }).collect();
    let version = File::make(Kind::Snapshot, known.write().as_bytes(), lists, b"").unwrap();
    assert_eq!(version.fingerprint(), plain.fingerprint());
    assert!((0..version.lists.len()).any(|index| version.entries(index).is_some_and(|names| names.len() == 0)));
}

#[test]
fn rule_files_that_only_differ_in_their_time_say_the_same() {
    let one = fine(Kind::Rules, rules("", "").as_bytes());
    let later = fine(Kind::Rules, rules("", "").replacen("2027", "2028", 1).as_bytes());
    let other = fine(Kind::Rules, rules("", r#","appVersion":"1""#).as_bytes());
    assert!(one.says_the_same(&later) && !one.says_the_same(&other));
}

#[test]
fn a_rule_that_cannot_be_used_says_why() {
    let faults = |condition: &str, rule: &str| {
        let text = format!(r#"{{"action":"allow","condition":{{{condition}}}{rule}}}"#);
        check::rule_faults(&Value::read_saved(text.as_bytes()).unwrap(), |_| true)
    };
    let long = "a".repeat(1_000_000);
    for (kind, value, fault) in [
        ("host", "a b", Some(RuleFault::Host)), ("domain", "a b", Some(RuleFault::Domain)), ("domain", "a.example", None), ("regex", "a+", None),
        ("regex", long.as_str(), Some(RuleFault::Expression)), ("network", "onLink", None), ("network", "later", Some(RuleFault::UnknownServer)),
    ] {
        assert_eq!(faults(&format!(r#""server":{{"kind":"{kind}","value":"{value}"}}"#), "").first(), fault.as_ref(), "{kind}");
    }
    assert_eq!(faults(r#""port":{"range":{"_0":5,"_1":4}}"#, ""), [RuleFault::ReversedPorts]);
    assert_eq!(faults(r#""port":{"range":{"_0":5,"_1":5}}"#, ""), []);
    assert_eq!(faults(r#""port":{"single":{"_0":0}}"#, ""), [RuleFault::PortZero]);
    assert_eq!(faults(r#""port":{"single":{"_0":1}}"#, ""), []);
    let pass = r#","action":"pass","extras":{"alert":true}"#;
    let passing = |more: &str| {
        let text = format!(r#"{{"condition":{{}}{more}}}"#);
        check::rule_faults(&Value::read_saved(text.as_bytes()).unwrap(), |_| true)
    };
    assert_eq!((passing(pass), passing(r#","action":"pass""#)), (vec![], vec![RuleFault::Nothing]));
    assert_eq!(passing(&format!(r#"{pass},"scheduledAction":"deny""#)), [RuleFault::Schedule]);
    assert_eq!((faults("", r#","scheduledAction":"pass""#), faults("", r#","scheduledAction":"deny""#)), (vec![RuleFault::Schedule], vec![]));
    assert_eq!(faults("", r#","routeVia":{"kind":"later"}"#), [RuleFault::Route]);
}

#[test]
fn objects_have_their_limits() {
    let more = |more: String| refused(Kind::Rules, &rules("", &more));
    let texts = |count: usize, text: &dyn Fn(usize) -> String| (0..count).map(|index| format!("\"{}\"", text(index))).collect::<Vec<_>>().join(",");
    let hosts = |kind: &str, entries: &str, rest: &str| more(format!(r#","hostGroups":[{{"id":"{GROUP}","name":"H","kind":"{kind}","entries":[{entries}]{rest}}}]"#));
    let ports = |count| more(format!(r#","portGroups":[{{"id":"{GROUP}","name":"P","entries":[{}]}}]"#, texts(count, &|index| (index + 1).to_string())));
    let schedules = |count| {
        let one = format!(r#"{{"id":"{GROUP}","name":"S","weekdays":[1],"windows":[]}}"#);
        more(format!(r#","schedules":[{}]"#, vec![one; count].join(",")))
    };
    let patterns = |count| hosts("application", "", &format!(r#","ports":["80"],"patterns":[{}]"#, vec![r#"{"hex":"41 42 43 44 45","direction":"outbound"}"#; count].join(",")));
    let refused = Some(Refusal::HostGroup("H".into()));
    assert_eq!((hosts("group", &texts(5_000, &|index| format!("h{index}.example")), ""), hosts("group", &texts(5_001, &|index| format!("h{index}.example")), "")), (None, refused.clone()));
    assert_eq!((ports(1_000), ports(1_001)), (None, Some(Refusal::PortGroup("P".into()))));
    assert_eq!((schedules(200), schedules(201)), (None, Some(Refusal::Schedules)));
    assert_eq!((hosts("host", r#""a.example""#, ""), hosts("host", r#""a.example","b.example""#, "")), (None, refused.clone()));
    assert_eq!((hosts("network", r#""10.0.0.0/8""#, ""), hosts("network", r#""10.0.0.1""#, ""), hosts("range", r#""10.0.0.1""#, "")), (None, refused.clone(), refused.clone()));
    let most = (1..100).take_while(|count| patterns(*count).is_none()).count();
    assert_eq!(most, crate::filter::objects::MOST_PATTERNS);
}

#[test]
fn a_digest_is_that_of_the_sorted_lines() {
    let names = |texts: &[&str]| {
        let mut names = Names::default();
        texts.iter().for_each(|text| names.add(text.as_bytes(), 0));
        names
    };
    assert_eq!(fingerprint::entries(&names(&["b.example", "a.example"])), {
        let mut digest = crate::ffi::digest::Digest::default();
        digest.add(b"a.example\nb.example");
        digest.hex()
    });
    let read = |text: &str| Value::read_saved(text.as_bytes()).unwrap();
    assert_eq!(fingerprint::sorted(read(r#"{"a":[3,1,[2,1]]}"#)), fingerprint::sorted(read(r#"{"a":[[1,2],1,3]}"#)));
}

#[test]
fn a_file_with_more_than_the_filter_takes_is_refused_whole() {
    let schedules = |count: usize| {
        let all: Vec<String> = (0..count).map(|n| format!(r#"{{"id":"00000000-0000-4000-8000-{n:012}","name":"s","weekdays":[1],"windows":[]}}"#)).collect();
        format!(r#"{{"version":1,"groups":[{{"id":"{GROUP}","name":"g"}}],"schedules":[{}]}}"#, all.join(","))
    };
    let setup = |count| Value::read(schedules(count).as_bytes()).unwrap();
    assert_eq!(check::refusal(Kind::Backup, &setup(10_001), |_| true), Some(Refusal::TooMany));
    assert_eq!(check::refusal(Kind::Backup, &setup(10_000), |_| true), None);
    assert_eq!(check::refusal(Kind::Snapshot, &setup(10_001), |_| true), None, "eNGF's own copy still comes back");
}
