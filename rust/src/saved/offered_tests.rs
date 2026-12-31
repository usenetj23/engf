use super::*;

fn read(text: &str) -> Value {
    Value::read_saved(text.as_bytes()).unwrap_or_else(|| panic!("{text}"))
}

fn rule(id: &str, action: &str, server: &str, changes: &str) -> String {
    let (kind, value) = server.split_once(' ').unwrap_or((server, ""));
    let app = r#"{"kind":"app","app":{"name":"A","letter":"A","tileHex":"x","bundleID":"b","identifyBy":"signature"}}"#;
    let condition = format!(r#"{{"app":{app},"server":{{"kind":"{kind}","value":"{value}"}},"port":{{"any":{{}}}}}}"#);
    let base = format!(r#"{{"id":"{id}","name":"","notes":"","action":"{action}","condition":{condition},"isEnabled":true,"createdAt":10,"lifetime":{{"kind":"forever"}},"groupID":"g","sortOrder":0,"isPriority":false}}"#);
    let changes = read(&format!("{{{changes}}}"));
    changes.members().unwrap().iter().fold(read(&base), |item, (name, value)| with(&item, name, Some(value.clone()).filter(|value| *value != Value::Null))).write()
}

fn own(id: &str, action: &str, changes: &str) -> String {
    rule(id, action, &format!("group {id}"), changes)
}

fn list(id: &str, entries: &str) -> String {
    let entries: Vec<String> = entries.split_whitespace().map(|entry| format!("\"{entry}\"")).collect();
    format!(r#"{{"id":"{id}","name":"L","entries":[{}]}}"#, entries.join(","))
}

fn rules(rules: &[String]) -> String {
    format!(r#""rules":[{}]"#, rules.join(","))
}

fn with_lists(all: &[String], lists: &[String]) -> String {
    format!(r#"{},"hostGroups":[{}]"#, rules(all), lists.join(","))
}

fn asked(mine: &str, theirs: &str) -> Offer {
    offer(&read(&format!(r#"{{"now":100,"here":"here","builtIn":["built"],"mine":{{{mine}}},"theirs":{{{theirs}}}}}"#))).unwrap()
}

fn one(mine: &str, theirs: &str) -> &'static str {
    let found = asked(&rules(&[mine.to_owned()]), &rules(&[theirs.to_owned()]));
    match (found.added.len(), found.changed.len()) {
        (0, 0) => "same",
        (1, 0) => "added",
        (0, 1) => "changed",
        _ => "both",
    }
}

const HOST: &str = "host a.example";

#[test]
fn a_rule_changed_later_there() {
    let mine = rule("r", "allow", HOST, "");
    let later = |changes: &str| rule("r", "allow", HOST, &format!(r#""modifiedAt":20,{changes}"#));
    for changes in [
        r#""action":"deny""#, r#""isEnabled":false"#, r#""name":"n""#, r#""notes":"n""#, r#""isPriority":true"#, r#""lifetime":{"kind":"until","date":101}"#, r#""scheduleID":"s""#, r#""scheduledAction":"deny""#,
        r#""machineID":"m""#, r#""vpn":"required""#, r#""routeVia":{"kind":"anyVPN"}"#, r#""routeIfUnavailable":"block""#, r#""coversHelpers":true"#, r#""blocksUnlessAllowed":true"#, r#""extras":{"alert":true}"#,
        r#""ofALaterVersion":1"#,
    ] {
        assert_eq!(one(&mine, &later(changes)), "changed", "{changes}");
        assert_eq!(one(&later(""), &rule("r", "allow", HOST, changes)), "same", "{changes}");
    }
    for own in ["createdAt", "lastMatchedAt", "matchCount", "groupID", "sortOrder", "isUnapproved", "isAutomaticBlock", "sectionScheduleID", "exceptionForBlocklistID"] {
        assert_eq!(one(&mine, &later(&format!(r#""{own}":"x""#))), "same", "{own}");
    }
    assert_eq!(one(&mine, &rule("r", "allow", "host b.example", r#""modifiedAt":10"#)), "same");
    assert_eq!(asked(&rules(&[later(r#""name":"n""#), mine.clone()]), &rules(&[rule("r", "deny", HOST, r#""modifiedAt":15"#)])).changed, vec![]);
    assert_eq!(one(&mine, &later(r#""action":"deny","lifetime":{"kind":"until","date":100}"#)), "same");
}

#[test]
fn a_rule_only_the_other_has() {
    let mine = rule("r", "allow", HOST, "");
    let new = |action: &str, server: &str, changes: &str| one(&mine, &rule("n", action, server, changes));
    assert_eq!((new("deny", HOST, ""), new("allow", "host b.example", ""), new("allow", HOST, r#""name":"n""#)), ("added", "added", "same"));
    let until = |date: i32| format!(r#""lifetime":{{"kind":"until","date":{date}}}"#);
    assert_eq!((new("deny", HOST, &until(100)), new("deny", HOST, &until(101))), ("same", "added"));
}

#[test]
fn deletions() {
    let gone = rule("r", "deny", HOST, "");
    let deleted = |at: &str| asked(&format!(r#""deleted":[{at}]"#), &rules(&[gone.clone()])).added.len();
    let stone = |at: i32| format!(r#"{{"id":"r","at":{at}}}"#);
    assert_eq!((deleted(""), deleted(&stone(9)), deleted(&stone(10)), deleted(&format!("{},{}", stone(30), stone(5))), deleted(r#"{"id":"q","at":30}"#)), (1, 1, 0, 0, 1));
    let here = |rule: &str, at: i32| asked(&rules(&[rule.to_owned()]), &format!(r#""deletedRules":[{}]"#, stone(at).replace(r#""r""#, &format!("\"{}\"", read(rule).text_at("id").unwrap())))).deletions.len();
    assert_eq!((here(&gone, 9), here(&gone, 10), here(&rule("built", "deny", HOST, ""), 30)), (0, 1, 0));
    assert_eq!((here(&rule("r", "deny", HOST, r#""modifiedAt":20"#), 15), here(&rule("r", "deny", HOST, r#""modifiedAt":20"#), 20)), (0, 1));
    assert_eq!((here(&own("r", "deny", ""), 30), here(&own("r", "allow", ""), 30)), (0, 1));
}

#[test]
fn merged_rules() {
    let offered = |action: &str, holder: &str, entries: &str, merged: &str, passing: &str| {
        let mine = format!(r#"{},"deleted":[{{"id":"r","at":30{merged}}}],"passing":[{passing}]"#, with_lists(&[holder.to_owned()], &[list("h", entries)]));
        asked(&mine, &rules(&[rule("r", action, HOST, "")])).added.len()
    };
    let (holder, merged) = (own("h", "deny", ""), r#","isMerged":true"#);
    assert_eq!((offered("deny", &holder, "a.example", merged, ""), offered("deny", &holder, "b.example", merged, "")), (0, 1));
    assert_eq!((offered("deny", &holder, "b.example", "", ""), offered("allow", &holder, "b.example", merged, "")), (0, 0));
    let decided = |action: &str, changes: &str| offered("deny", &holder, "b.example", merged, &rule("p", action, HOST, changes));
    assert_eq!((decided("allow", ""), decided("ask", ""), decided("pass", ""), decided("deny", ""), decided("allow", r#""isEnabled":false"#)), (0, 0, 1, 1, 1));
    assert_eq!(offered("deny", &holder, "b.example", merged, &rule("p", "allow", HOST, "").replace(r#""bundleID":"b""#, r#""bundleID":"c""#)), 1);
    assert_eq!(asked(&with_lists(&[holder.clone()], &[list("h", "a.example")]), &with_lists(&[own("r", "deny", "")], &[list("r", "")])).added, vec![0]);
    assert_eq!(asked(&with_lists(&[holder.clone()], &[list("h", "a.example")]), &with_lists(&[own("r", "deny", "")], &[list("r", "a.example")])).added, vec![]);
    assert_eq!(offered("deny", &own("h", "allow", ""), "a.example", merged, ""), 1);
    let held = |changes: &str| asked(&with_lists(&[own("h", "deny", changes)], &[list("h", "a.example")]), &rules(&[rule("r", "deny", HOST, "")])).added.len();
    assert_eq!((held(""), held(r#""name":"n","notes":"n","isUnapproved":true,"modifiedAt":12,"vpn":null"#)), (0, 0));
    for changes in [r#""isEnabled":false"#, r#""isPriority":true"#, r#""vpn":"required""#, r#""lifetime":{"kind":"untilQuit"}"#, r#""coversHelpers":false"#, r#""ofALaterVersion":1"#, r#""scheduleID":"s""#] {
        assert_eq!(held(changes), 1, "{changes}");
    }
}

#[test]
fn the_same_program() {
    let held = |app: &str| {
        let usual = r#""bundleID":"b","identifyBy":"signature","letter":"A","name":"A","tileHex":"x""#;
        let of = |rule: String| {
            assert!(rule.contains(usual));
            rule.replace(usual, app)
        };
        asked(&with_lists(&[own("h", "deny", "")], &[list("h", "a.example")]), &rules(&[of(rule("r", "deny", HOST, ""))])).added.is_empty()
    };
    assert!(held(r#""name":"B","letter":"B","tileHex":"y","bundleID":"b","identifyBy":"signature""#));
    assert!(held(r#""name":"A","letter":"A","tileHex":"x","bundleID":"b","identifyBy":"signature","path":"/Applications/A.app""#));
    assert!(!held(r#""name":"A","letter":"A","tileHex":"x","bundleID":"b","identifyBy":"signature","path":"/Library/Developer/CoreSimulator/A.app""#));
    assert!(!held(r#""name":"A","letter":"A","tileHex":"x","bundleID":"b","identifyBy":"signature","path":"/Users/a/Library/Developer/CoreSimulator/A.app""#));
    assert!(!held(r#""name":"A","letter":"A","tileHex":"x","bundleID":"b","identifyBy":"path""#));
    assert!(!held(r#""name":"A","letter":"A","tileHex":"x","bundleID":"c","identifyBy":"signature""#));
}

#[test]
fn a_program_known_by_its_path() {
    let at = |rule: String, path: &str| rule.replace(r#""identifyBy":"signature""#, &format!(r#""identifyBy":"path","path":"{path}""#));
    let added = |path: &str| asked(&with_lists(&[at(own("h", "deny", ""), "/a")], &[list("h", "a.example")]), &rules(&[at(rule("r", "deny", HOST, ""), path)])).added.len();
    assert_eq!((added("/a"), added("/b")), (0, 1));
}

#[test]
fn servers_as_entries() {
    let is_held = |server: &str, entries: &str| asked(&with_lists(&[own("h", "deny", "")], &[list("h", entries)]), &rules(&[rule("r", "deny", server, "")])).added.is_empty();
    for (server, entry) in [(HOST, "a.example"), ("domain a.example", "*.a.example"), ("cidr 10.0.0.0/8", "10.0.0.0/8"), ("cidr 10.0.0.1", "10.0.0.1"), ("cidr fe80::/10", "fe80::/10")] {
        assert!(is_held(server, &format!("x.example {entry}")) && !is_held(server, "x.example"), "{server}");
    }
    assert!(!is_held(HOST, "*.a.example") && !is_held("domain a.example", "a.example") && !is_held("regex a.example", "a.example") && !is_held("network local", "local"));
    assert!(!is_held("host 1.2.3", "1.2.3"));
}

#[test]
fn what_may_take_the_place_of_a_list() {
    let changed = |mine: &str, held: &str, theirs: &str, listed: &str, changes: &str| {
        let there = own("r", theirs, &format!(r#""modifiedAt":20,"name":"n"{changes}"#));
        asked(&with_lists(&[own("r", mine, "")], &[list("r", held)]), &with_lists(&[there], &[list("r", listed)])).changed.len()
    };
    assert_eq!((changed("deny", "a.example", "deny", "a.example b.example", ""), changed("deny", "a.example b.example", "deny", "a.example", "")), (1, 0));
    assert_eq!((changed("allow", "a.example b.example", "allow", "a.example", ""), changed("allow", "a.example", "deny", "b.example", "")), (1, 1));
    assert_eq!((changed("deny", "a.example", "allow", "a.example", ""), changed("ask", "a.example", "allow", "a.example", ""), changed("ask", "a.example", "deny", "b.example", "")), (0, 0, 1));
    let one_server = |mine: &str, theirs: &str| asked(&with_lists(&[mine.to_owned()], &[list("r", "a.example")]), &rules(&[theirs.to_owned()])).changed.len();
    let later = r#""modifiedAt":20"#;
    assert_eq!((one_server(&own("r", "allow", ""), &rule("r", "deny", HOST, later)), one_server(&rule("r", "allow", HOST, ""), &own("r", "allow", later))), (0, 1));
    assert_eq!((one_server(&rule("r", "deny", HOST, ""), &own("r", "allow", later)), one_server(&rule("r", "deny", HOST, ""), &rule("r", "allow", HOST, later))), (0, 1));
    let older = |theirs: &str, changes: &str, mine: &str| {
        let here = own("r", mine, r#""modifiedAt":30"#);
        asked(&with_lists(&[here], &[list("r", "a.example")]), &with_lists(&[own("r", theirs, changes)], &[list("r", "a.example")])).changed
    };
    assert_eq!((older("deny", "", "allow"), older("ask", "", "allow"), older("pass", "", "allow"), older("allow", "", "allow")), (vec![0], vec![0], vec![], vec![]));
    assert_eq!((older("deny", r#""isEnabled":false"#, "allow"), older("deny", "", "ask"), older("deny", "", "deny")), (vec![], vec![], vec![]));
}

#[test]
fn servers_added_to_a_list() {
    let longer = |mine: &[String], held: &str, theirs: &str, listed: &str| {
        let found = asked(&with_lists(mine, &[list("x", ""), list("r", held)]), &with_lists(&[own("r", theirs, "")], &[list("r", listed)]));
        (found.blocked, found.allowed)
    };
    let added = |entries: &[&str]| vec![(1, entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>())];
    let (deny, allow) = ([own("r", "deny", "")], [own("r", "allow", "")]);
    assert_eq!(longer(&deny, "a.example", "deny", "b.example a.example c.example"), (added(&["b.example", "c.example"]), vec![]));
    assert_eq!(longer(&allow, "a.example", "allow", "b.example"), (vec![], added(&["b.example"])));
    assert_eq!((longer(&deny, "a.example b.example", "deny", "a.example"), longer(&deny, "", "allow", "a.example"), longer(&deny, "", "deny", "1.2.3")), ((vec![], vec![]), (vec![], vec![]), (vec![], vec![])));
    assert_eq!(longer(&[own("r", "deny", ""), rule("q", "allow", HOST, "")], "", "deny", "a.example b.example"), (added(&["b.example"]), vec![]));
    assert_eq!(longer(&[own("r", "deny", ""), rule("q", "allow", "cidr 10.0.0.1", "")], "", "deny", "10.0.0.1 10.0.0.2"), (added(&["10.0.0.2"]), vec![]));
    let elsewhere = list("r", "a.example").replace(r#""name""#, r#""machineID":"there","name""#);
    assert_eq!(asked(&with_lists(&deny, &[list("r", "")]), &with_lists(&deny, &[elsewhere])), Offer::default());
    let sometimes = with_lists(&[own("r", "allow", ""), own("q", "deny", r#""scheduleID":"s""#)], &[list("q", "a.example"), list("r", "")]);
    assert_eq!(asked(&sometimes, &with_lists(&allow, &[list("r", "a.example")])).allowed, vec![(1, vec!["a.example".to_owned()])]);
    let passing = format!(r#"{},"passing":[{}]"#, with_lists(&deny, &[list("r", "")]), rule("q", "allow", HOST, ""));
    assert_eq!(asked(&passing, &with_lists(&deny, &[list("r", "a.example")])).blocked, vec![(0, vec!["a.example".to_owned()])]);
    let with_other = |action: &str, other: &str| {
        let mine = with_lists(&[own("r", action, ""), own("q", other, "")], &[list("q", "a.example"), list("r", "")]);
        let found = asked(&mine, &with_lists(&[own("r", action, "")], &[list("r", "a.example")]));
        (found.blocked.len(), found.allowed.len())
    };
    assert_eq!((with_other("allow", "deny"), with_other("deny", "allow")), ((0, 0), (1, 0)));
    let many = |count: usize| (0..count).map(|number| format!("h{number}.example")).collect::<Vec<_>>().join(" ");
    let (blocked, _) = longer(&deny, &many(MOST_ENTRIES - 1), "deny", "y.example z.example");
    assert_eq!(blocked, added(&["y.example"]));
    assert_eq!(longer(&deny, &many(MOST_ENTRIES), "deny", "y.example").0, vec![]);
}

#[test]
fn groups_both_have() {
    let found = |name: &str, theirs: &str| {
        let group = |id: &str, name: &str, rest: &str| format!(r#"{{"id":"{id}","name":"{name}","entries":["1"]{rest}}}"#);
        let mine = format!(r#""{name}":[{},{}]"#, group("a", "A", ""), group("b", "B", ""));
        let found = asked(&mine, &format!(r#""{name}":[{},{},{}]"#, group("n", "N", ""), group("b", "B", ""), group("a", theirs, "")));
        assert_eq!(asked(&mine, &format!(r#""{name}":[{}]"#, group("a", "Z", r#","machineID":"there""#))), Offer::default());
        [found.app_groups, found.host_groups, found.port_groups]
    };
    assert_eq!((found("appGroups", "Z"), found("appGroups", "A")), ([vec![2], vec![], vec![]], Default::default()));
    assert_eq!((found("hostGroups", "Z"), found("portGroups", "Z")), ([vec![], vec![2], vec![]], [vec![], vec![], vec![2]]));
    for (mine, theirs) in [(vec![own("a", "deny", "")], vec![]), (vec![], vec![own("a", "deny", "")])] {
        assert_eq!(asked(&with_lists(&mine, &[list("a", "a.example")]), &with_lists(&theirs, &[list("a", "")])).host_groups, Vec::<usize>::new());
    }
}

fn profile(id: &str, rest: &str) -> String {
    let base = read(&format!(r#"{{"id":"{id}","name":"P","mode":"alert","incomingDefault":"deny","enabledGroupIDs":[],"enabledBlocklistIDs":[],"wifiNetworks":[],"activatesOnEthernet":false,"isFallback":false,"autoSwitch":true,"sortOrder":0}}"#));
    read(&format!("{{{rest}}}")).members().unwrap().iter().fold(base, |item, (name, value)| with(&item, name, Some(value.clone()))).write()
}

fn profiles(mine: &str, theirs: &str) -> Vec<Profile> {
    let here = r#""groups":[{"id":"g1","name":"One"},{"id":"g2","name":"Two"},{"id":"g3","name":"Mine"}],"listIDs":["l1","l2","s"],"subscriptions":[{"groupID":"g2","listID":"s"},{"groupID":"g1"}]"#;
    asked(&format!(r#"{here},"profiles":[{mine}]"#), &format!(r#""groups":[{{"id":"g1","name":"Other"}},{{"id":"t2","name":"Two"}},{{"id":"t9","name":"Nine"}}],"profiles":[{theirs}]"#)).profiles
}

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

#[test]
fn a_new_profile() {
    let found = |rest: &str| profiles(&profile("a", ""), &profile("n", rest)).remove(0);
    let plain = found(r#""enabledGroupIDs":["g1","t2","t9"],"enabledBlocklistIDs":["l1","l9"]"#);
    assert_eq!(plain, Profile { place: 0, is_new: true, needs_look: false, groups: set(&["g1", "g2"]), lists: set(&["l1", "s"]) });
    assert_eq!(found(r#""enabledBlocklistIDs":["s"]"#).lists, set(&[]));
    for loose in [r#""mode":"silentAllow""#, r#""trustsLocalNetwork":true"#, r#""dnsDomainResolvers":["a=b"]"#] {
        assert!(found(loose).needs_look, "{loose}");
    }
    assert_eq!(profiles("", &profile("n", r#""machineID":"there""#)).len(), 1);
}

#[test]
fn a_changed_profile() {
    let found = |mine: &str, theirs: &str| {
        let mut found = profiles(&profile("a", mine), &profile("a", theirs));
        assert!(found.iter().all(|profile| !profile.is_new));
        found.pop()
    };
    assert_eq!((found("", ""), found("", r#""sortOrder":5,"isFallback":true"#), found("", r#""name":"Q","machineID":"there""#)), (None, None, None));
    let needs_look = |mine: &str, theirs: &str| found(mine, theirs).unwrap().needs_look;
    assert!(!needs_look("", r#""name":"Q""#) && !needs_look(r#""incomingDefault":"allow""#, "") && !needs_look("", r#""enabledBlocklistIDs":["l1"]"#));
    assert!(needs_look("", r#""incomingDefault":"allow""#) && needs_look("", r#""wifiNetworks":["w"]"#) && needs_look(r#""enabledBlocklistIDs":["l1"]"#, "") && needs_look("", r#""mode":"silentAllow""#) && needs_look(r#""mode":"silentAllow""#, r#""mode":"silentAllow","name":"Q""#));
    assert_eq!(found(r#""enabledGroupIDs":["g3"]"#, ""), None);
    assert_eq!(found(r#""enabledGroupIDs":["g1","g3"]"#, "").unwrap().groups, set(&["g3"]));
    assert_eq!(found(r#""enabledGroupIDs":["g2"],"enabledBlocklistIDs":["s"]"#, r#""enabledGroupIDs":["t2"]"#), None);
    assert_eq!(found(r#""enabledGroupIDs":["g2"]"#, r#""enabledGroupIDs":["t2"],"enabledBlocklistIDs":["s"]"#), None);
    assert_eq!(found("", r#""enabledGroupIDs":["t2"]"#).unwrap().lists, set(&["s"]));
    assert_eq!(found(r#""enabledGroupIDs":["g2"],"enabledBlocklistIDs":["s"]"#, "").unwrap().lists, set(&[]));
}

#[test]
fn a_question_that_cannot_be_read() {
    assert_eq!((offer(&Value::Null), offer(&read(r#"{"mine":{}}"#)), offer(&read(r#"{"mine":{},"theirs":{}}"#))), (None, None, Some(Offer::default())));
}
