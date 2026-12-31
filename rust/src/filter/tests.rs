use super::block::{Managed, MANAGED_GROUP};
use super::check::{update_problems, Kind, Problem};
use super::contents::{Changes, Contents, Filled};
use super::*;
use crate::rules::samples::{to, Counting};

const LIST: &str = "11111111-1111-4111-8111-111111111111";
const GROUP: &str = "22222222-2222-4222-8222-222222222222";

fn configuration(rules: &str, more: &str) -> String {
    format!(r#"{{"rules":[{rules}],"groups":[{{"id":"{GROUP}","name":"G","color":"blue","isEnabled":true,"sortOrder":0}}],"blocklists":[],"appGroups":[],"mode":"silentDeny","filterEnabled":true{more}}}"#)
}

fn rule(id: u8, server: &str, more: &str) -> String {
    format!(
        r#"{{"id":"33333333-3333-4333-8333-3333333333{id:02}","name":"","notes":"","action":"deny","condition":{{"app":{{"kind":"any"}},"server":{server},"port":{{"any":{{}}}},"transport":"any"}},"isEnabled":true,"createdAt":1,"matchCount":0,"lifetime":{{"kind":"forever"}},"groupID":"{GROUP}","sortOrder":0{more}}}"#
    )
}

fn saved(text: &str) -> Update {
    saved_at(text, 0.0)
}

fn saved_at(text: &str, boot_time: f64) -> Update {
    let mut saved = Update::read(text.as_bytes(), Some(boot_time)).ok().unwrap();
    assert_eq!(Contents::default().fill(&mut saved), Filled::Whole);
    saved
}

fn saved_with(text: &str, contents: &mut Contents) -> Update {
    let mut saved = Update::read(text.as_bytes(), Some(0.0)).ok().unwrap();
    assert_eq!(contents.fill(&mut saved), Filled::Whole);
    saved
}

fn found(mut update: Update, is_usable: impl Fn(&str) -> bool) -> Vec<Problem> {
    update.check(is_usable);
    update.problems().unwrap().to_vec()
}

fn lists(items: &[(&str, u8)]) -> String {
    let items: Vec<String> = items.iter().map(|(entries, time)| format!(r#"{{"id":"{LIST}","name":"L","source":{{"builtIn":{{"version":1}}}},"updatedAt":{time}{entries}}}"#)).collect();
    format!(r#"{{"rules":[],"groups":[],"blocklists":[{}],"appGroups":[],"mode":"alert","filterEnabled":true}}"#, items.join(","))
}

fn texts(names: &Names) -> Vec<String> {
    (0..names.len()).map(|index| String::from_utf8(names.get(index).unwrap().0.to_vec()).unwrap()).collect()
}

fn update(configuration: &str, contents: &[(&str, u8, usize)]) -> Update {
    let contents: Vec<String> =
        contents.iter().map(|(entries, time, count)| format!(r#"{{"entries":[{entries}],"version":{{"id":"{LIST}","updatedAt":{time},"count":{count}}}}}"#)).collect();
    let text = format!(r#"{{"contents":[{}],"configuration":{configuration}}}"#, contents.join(","));
    let mut update = Update::read(text.as_bytes(), None).ok().unwrap();
    update.check(|_| true);
    update
}

#[test]
fn refusals_are_told_apart() {
    let refusal = |bytes: &[u8]| Update::read(bytes, Some(0.0)).err();
    assert_eq!(refusal(&vec![b' '; MOST_BYTES + 1]), Some(Refusal::TooLarge));
    for text in ["", "{}", "[]", "null", &configuration("", ",}"), &configuration("7", ""), &configuration("", r#","lockdown":"x""#)] {
        assert_eq!(refusal(text.as_bytes()), Some(Refusal::Unread), "{text}");
    }
    assert_eq!(refusal(configuration("", "").as_bytes()), None);
    assert_eq!(Update::read(configuration("", "").as_bytes(), None).err(), Some(Refusal::Unread));
}

#[test]
fn a_rule_nobody_can_read_refuses_everything() {
    let good = rule(1, r#"{"kind":"any"}"#, "");
    assert!(saved(&configuration(&good, "")).rules(&Now::default()).is_some());
    let bad = good.replace(r#""action":"deny""#, r#""action":"later""#);
    assert!(Update::read(configuration(&format!("{good},{bad}"), "").as_bytes(), Some(0.0)).is_err());
}

#[test]
fn tags_written_in_two_ways_are_one() {
    let groups = "\"appGroups\":[{\"id\":\"11111111-1111-4111-8111-111111111111\",\"name\":\"A\",\"members\":[],\"tags\":[\"caf\u{e9}\"]}]";
    let tagged = rule(1, r#"{"kind":"any"}"#, "").replace(r#"{"kind":"any"},"server""#, "{\"kind\":\"tag\",\"tag\":\"cafe\u{301}\"},\"server\"");
    let block = |rule: &str| saved(&configuration(rule, "").replace(r#""appGroups":[]"#, groups)).blocks(&Now::default()).unwrap().rules;
    let place = |block: Vec<u8>, bytes: &[u8]| block.windows(bytes.len()).any(|part| part == bytes);
    assert!(place(block(&tagged), &[3, 1, 0, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!place(block(&tagged.replace("cafe\u{301}", "cafe")), &[3, 1, 0, 0, 0, 0, 0, 0, 0, 0]));
}

#[test]
fn what_the_app_put_in_the_managed_group_goes() {
    let of_app = rule(1, r#"{"kind":"regex","value":"a"}"#, "").replace(GROUP, "6D616E61-6765-642D-7275-6C6573000001");
    let update = saved(&configuration(&format!("{of_app},{}", rule(2, r#"{"kind":"regex","value":"b"}"#, "")), r#","monitorOnly":true"#));
    let rules = |managed| in_force_ids(&update, &managed);
    assert_eq!(rules(None), [0x02]);
    let same: crate::routing::Id = [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x43, 0x33, 0x83, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x02];
    assert_eq!(rules(Some(Managed { mode: None, enforces: true, rules: vec![(same, Box::default())] })), [0u8; 0]);
    let enforced = Now { managed: Some(Managed { mode: Some("silentAllow"), enforces: true, rules: Vec::new() }), ..Now::default() };
    let (plain, managed) = (update.blocks(&Now::default()).unwrap().rules, update.blocks(&enforced).unwrap().rules);
    assert_eq!((plain.get(..4), managed.get(..4)), (Some(&[1, 0, 0, 1][..]), Some(&[1, 0, 0, 0][..])));
    assert!(managed.windows(16).any(|part| part == MANAGED_GROUP) && !plain.windows(16).any(|part| part == MANAGED_GROUP));
}

fn in_force_ids(update: &Update, managed: &Option<Managed>) -> Vec<u8> {
    block::in_force(&update.configuration, managed.as_ref()).iter().filter_map(|rule| block::id_at(rule, "id")?.last().copied()).collect()
}

#[test]
fn strict_keeps_the_switches_and_no_rule() {
    let update = saved(&configuration(&rule(1, r#"{"kind":"regex","value":"a"}"#, ""), r#","lockdown":true,"vpnKillSwitch":true"#));
    let bare = update.bare().unwrap();
    assert!(block::is_on(&bare, "lockdown") && !block::is_on(&bare, "vpnKillSwitch") && list(&bare, "rules").is_empty());
    assert_eq!(bare.text_at("mode"), Some("alert"));
    assert!(update.rules(&Now { is_strict: true, ..Now::default() }).is_some());
}

#[test]
fn an_expression_without_an_answer_is_not_usable() {
    let rules = format!("{},{}", rule(1, r#"{"kind":"regex","value":"a"}"#, ""), rule(2, r#"{"kind":"regex","value":"("}"#, r#","sectionScheduleID":"11111111-1111-4111-8111-111111111111""#));
    let found = found(saved(&configuration(&rules, "")), |text| text == "a");
    let kinds: Vec<_> = found.iter().map(|problem| (problem.kind, problem.place, problem.holds_back())).collect();
    assert_eq!(kinds, [(Kind::Expression, 1, true), (Kind::NoSectionSchedule, 1, false)]);
}

#[test]
fn a_route_to_one_address_may_be_local() {
    let is_wrong = |server: &str| {
        let rule = rule(1, server, r#","vpn":"required","routeVia":{"kind":"interface","name":"en0"}"#).replace(r#""action":"deny""#, r#""action":"allow""#);
        found(saved(&configuration(&rule, r#","routingEnabled":true"#)), |_| true).iter().any(|problem| problem.kind == Kind::RouteOutsideVpn)
    };
    let host = |name: &str| is_wrong(&format!(r#"{{"kind":"host","value":"{name}"}}"#));
    assert_eq!((host("a.example"), host("192.0.2.1"), host("::1"), is_wrong(r#"{"kind":"any"}"#)), (true, false, false, true));
}

#[test]
fn a_list_is_sent_once() {
    let mut contents = Contents::default();
    let mut first = update(&lists(&[("", 1)]), &[(r#""ads.example","192.0.2.1""#, 1, 2)]);
    contents.fill(&mut first);
    let id = first.contents[0].version.id;
    assert_eq!(contents.changes, Changes { new: vec![id], ..Changes::default() });
    assert_eq!(texts(&first.entries[0]), ["ads.example", "192.0.2.1"]);

    let mut again = update(&lists(&[("", 1)]), &[]);
    contents.fill(&mut again);
    assert_eq!(contents.changes, Changes::default());
    assert!(Arc::ptr_eq(&again.entries[0], &first.entries[0]));

    let mut later = update(&lists(&[("", 2)]), &[]);
    contents.fill(&mut later);
    assert!(contents.changes.is_incomplete && contents.get(&id).is_some());

    contents.fill(&mut update(&lists(&[]), &[]));
    assert_eq!((contents.changes.gone.as_slice(), contents.get(&id).is_none()), (&[id][..], true));
}

#[test]
fn a_file_reads_back_and_fills_what_was_saved() {
    let sent = update(&lists(&[]), &[(r#""ads.example","https://a.example/x?y=\"1\"""#, 7, 2)]);
    let file = sent.contents[0].write();
    let read = read_content(file.as_bytes()).unwrap();
    assert_eq!((read.version, read.names.len()), (sent.contents[0].version, 2));
    assert!(read_content(file.replace("ads.example", "no entry").as_bytes()).is_none());

    let mut contents = Contents::default();
    contents.add(read);
    let mut kept = saved(&lists(&[("", 7), ("", 8), (r#","entries":["b.example"]"#, 9)]));
    contents.fill(&mut kept);
    assert_eq!(kept.entries.iter().map(|names| names.len()).collect::<Vec<_>>(), [2, 0, 1]);
    assert_eq!((contents.changes.missing.len(), contents.changes.new.len()), (1, 1));
}

#[test]
fn nothing_goes_before_the_check_and_the_lists() {
    let with = |rule: &str, entries: usize| {
        let configuration = configuration(rule, "").replace(r#""blocklists":[]"#, &format!(r#""blocklists":[{{"id":"{LIST}","name":"L","source":{{"builtIn":{{"version":1}}}},"updatedAt":1}}]"#));
        let text = format!(r#"{{"contents":[{{"entries":["a.example"],"version":{{"id":"{LIST}","updatedAt":1,"count":{entries}}}}}],"configuration":{configuration}}}"#);
        Update::read(text.as_bytes(), None).ok().unwrap()
    };
    let none = |update: &Update| update.rules(&Now::default()).is_none() && update.rules(&Now { is_strict: true, ..Now::default() }).is_none() && update.entries(0).is_none();
    let (mut contents, any) = (Contents::default(), rule(1, r#"{"kind":"any"}"#, ""));
    let mut update = with(&any, 1);
    assert!(update.problems().is_none() && none(&update));
    assert_eq!((contents.fill(&mut update), contents.unwritten().count()), (Filled::Refused, 0));
    assert!(update.check(|_| true) && none(&update));
    assert_eq!(contents.fill(&mut update), Filled::Whole);
    assert!(!none(&update) && update.entries(0).unwrap().len() == 1);
    update.problems = Some(vec![Problem { kind: Kind::NoGroup, place: 0, numbers: (0, 0), fault: None }]);
    assert!(none(&update));

    let mut contents = Contents::default();
    for mut held in [with(&any, 2), with(&rule(1, r#"{"kind":"regex","value":"("}"#, ""), 1)] {
        assert!(!held.check(|_| false) && none(&held));
        assert_eq!((contents.fill(&mut held), contents.unwritten().count()), (Filled::Refused, 0));
        assert!(none(&held));
    }
    let mut short = Update::read(format!(r#"{{"contents":[],"configuration":{}}}"#, lists(&[("", 1)])).as_bytes(), None).ok().unwrap();
    assert!(short.check(|_| true) && contents.fill(&mut short) == Filled::Incomplete && none(&short));
}

#[test]
fn a_list_is_named_until_it_is_written() {
    let mut contents = Contents::default();
    let mut first = update(&lists(&[("", 1), (r#","name":"M","id":"44444444-4444-4444-8444-444444444444""#, 1)]).replacen(&format!(r#"{{"id":"{LIST}","name":"L","source":{{"builtIn":{{"version":1}}}},"updatedAt":1,"name":"M","id""#), r#"{"name":"M","source":{"builtIn":{"version":1}},"updatedAt":1,"id""#, 1), &[(r#""a.example""#, 1, 1)]);
    assert_eq!(contents.fill(&mut first), Filled::Incomplete);
    let (id, _) = contents.unwritten().next().unwrap();
    assert_eq!(contents.fill(&mut update(&lists(&[("", 1)]), &[])), Filled::Whole);
    assert_eq!((contents.unwritten().collect::<Vec<_>>(), contents.changes.new.len()), (vec![(id, 1.0)], 0));
    contents.written(&id, 1.0);
    assert_eq!(contents.unwritten().count(), 0);
    contents.fill(&mut update(&lists(&[("", 2)]), &[(r#""a.example""#, 2, 1)]));
    contents.fill(&mut update(&lists(&[("", 3)]), &[(r#""b.example""#, 3, 1)]));
    contents.written(&id, 2.0);
    contents.written(&[7; 16], 3.0);
    assert_eq!(contents.unwritten().collect::<Vec<_>>(), [(id, 3.0)]);
    contents.fill(&mut update(&lists(&[]), &[]));
    assert_eq!((contents.unwritten().count(), contents.changes.gone.len()), (0, 1));
}

#[test]
fn a_file_without_all_its_entries_counts_until_the_list_is_sent_again() {
    let whole = update(&lists(&[]), &[(r#""a.example","b.example""#, 7, 2)]).contents[0].write();
    let short = whole.replace(r#","b.example""#, "");
    for file in [&short, &whole.replace(r#""b.example""#, r#""b.example","c.example""#)] {
        let mut contents = Contents::default();
        contents.add(read_content(file.as_bytes()).unwrap());
        let mut kept = saved_with(&lists(&[("", 7), ("", 7)]), &mut contents);
        assert_eq!(texts(kept.entries(1).unwrap())[0], "a.example");
        assert!(kept.rules(&Now::default()).is_some());
        assert_eq!((contents.changes.missing.len(), contents.changes.new.len(), contents.unwritten().count()), (1, 0, 0));
        assert_eq!(contents.fill(&mut update(&lists(&[("", 7)]), &[])), Filled::Incomplete);
        kept = saved_with(&lists(&[("", 7)]), &mut contents);
        assert_eq!(texts(kept.entries(0).unwrap())[0], "a.example");
        let mut sent = update(&lists(&[("", 7)]), &[(r#""a.example","b.example""#, 7, 2)]);
        assert_eq!((contents.fill(&mut sent), texts(sent.entries(0).unwrap())), (Filled::Whole, vec!["a.example".to_owned(), "b.example".to_owned()]));
        assert_eq!(contents.unwritten().count(), 1);
    }
}

#[test]
fn a_file_does_not_replace_what_an_update_brought() {
    let file = |entry: &str, time| read_content(update(&lists(&[]), &[(&format!("\"{entry}\""), time, 1)]).contents[0].write().as_bytes()).unwrap();
    let mut contents = Contents::default();
    contents.fill(&mut update(&lists(&[("", 2)]), &[(r#""new.example""#, 2, 1)]));
    for time in [1, 2, 3] {
        contents.add(file("old.example", time));
    }
    let mut again = update(&lists(&[("", 2)]), &[]);
    assert_eq!((contents.fill(&mut again), texts(again.entries(0).unwrap())), (Filled::Whole, vec!["new.example".to_owned()]));
    assert_eq!(contents.unwritten().map(|(_, time)| time).collect::<Vec<_>>(), [2.0]);
    contents.clear();
    assert_eq!((contents.unwritten().count(), contents.changes == Changes::default()), (0, true));
    contents.add(file("old.example", 1));
    assert_eq!((contents.unwritten().count(), contents.fill(&mut update(&lists(&[("", 1)]), &[]))), (0, Filled::Whole));
}

#[test]
fn what_is_gone_is_named_by_the_fill_it_went_with() {
    let mut contents = Contents::default();
    contents.fill(&mut update(&lists(&[("", 1)]), &[(r#""a.example""#, 1, 1)]));
    let gone = [0, 1].map(|_| {
        contents.fill(&mut update(&lists(&[]), &[]));
        contents.changes.gone.len()
    });
    assert_eq!(gone, [1, 0]);
}

#[test]
fn a_pause_ends_with_the_start_it_began_in() {
    let text = configuration("", r#","pause":{"bootTime":1000}"#);
    let is_paused = |boot_time| {
        let read = saved_at(&text, boot_time);
        let paused = [false, true].map(|is_strict| read.blocks(&Now { is_strict, ..Now::default() }).unwrap().rules[1] == 1);
        assert_eq!(paused, [read.member("pause").is_some(); 2]);
        paused[0]
    };
    assert_eq!([1000.0, 1029.9, 970.1, 1030.0, 970.0, 0.0, f64::NAN].map(is_paused), [true, true, true, false, false, false, false]);
    assert!(update(&text, &[]).member("pause").is_some());
}

#[test]
fn members_are_given_as_they_were_read() {
    let more = r#","exitCountries":{"utun3":"DE"}"#;
    let update = update(&lists(&[(r#","entries":["a.example"]"#, 1)]).replace(r#","mode":"alert""#, &format!(r#"{more},"mode":"alert""#)), &[]);
    assert_eq!(update.member("exitCountries").unwrap().write(), r#"{"utun3":"DE"}"#);
    assert_eq!(update.member("blocklists").unwrap().list()[0].get("entries").unwrap().write(), "[]");
    assert!(update.member("later").is_none());
}

#[test]
fn the_filter_sets_switches_and_nothing_else() {
    let mut update = saved(&configuration(&rule(1, r#"{"kind":"any"}"#, ""), r#","pause":{"bootTime":1}"#));
    let mut switch = |text: &str| update.switch(&Value::read_saved(text.as_bytes()).unwrap()).then(|| update.configuration.clone());
    let set = switch(r#"{"filterEnabled":false,"lockdown":true,"mode":"alert","pause":null,"revertWindow":{"id":"11111111-1111-4111-8111-111111111111","deadline":5,"kinds":["lockdown"]}}"#).unwrap();
    assert!(!block::is_on(&set, "filterEnabled") && block::is_on(&set, "lockdown") && set.get("pause").is_none() && set.text_at("mode") == Some("alert"));
    assert!(set.get("revertWindow").and_then(|window| window.get("deadline")).is_some() && list(&set, "rules").len() == 1);
    for wrong in [r#"{"rules":[]}"#, r#"{"lockdown":false,"later":1}"#, r#"{"lockdown":1}"#, r#"{"mode":null}"#, r#"{"vpnKillSwitch":false}"#, "[]"] {
        assert!(switch(wrong).is_none(), "{wrong}");
    }
    assert!(block::is_on(&switch("{}").unwrap(), "lockdown"));
}

#[test]
fn a_second_dot_goes_from_an_entry_too() {
    let group = |entry: &str| saved(&configuration("", &format!(r#","hostGroups":[{{"id":"{LIST}","name":"H","entries":["{entry}"]}}]"#))).blocks(&Now::default()).unwrap().rules;
    assert_eq!(group("a.b.."), group("a.b"));
    assert_eq!(group("*.a.b.."), group("*.a.b"));
    assert_ne!(group("a.b"), group("*.a.b"));
}

#[test]
fn too_long_an_expression_is_told_and_matches_nothing() {
    let long = "a".repeat(16 * 1_024 + 1);
    let rules = |text: &str| configuration(&rule(1, &format!(r#"{{"kind":"regex","value":"{text}"}}"#), ""), "");
    let held = found(saved(&rules(&long)), |_| true);
    assert_eq!(held.iter().map(|problem| problem.kind).collect::<Vec<_>>(), [Kind::Expression]);
    assert!(found(saved(&rules(&long[1..])), |_| true).is_empty());
    let update = saved(&rules(&long));
    let made = update.rules(&Now::default()).unwrap();
    assert!(expressions_of(&update).is_empty());
    for (made, is_met) in [(made, false), (saved(&rules("a")).rules(&Now::default()).unwrap(), true)] {
        let mut id = [0x33; 16];
        (id[6], id[8], id[15]) = (0x43, 0x83, 1);
        let explained = to("a.test").ask(&Counting { answer: 1, ..Counting::default() }, |question| made.explain(question, Some(id))).unwrap();
        assert_eq!(explained[0].asked == explained[0].met, is_met);
    }
}

fn expressions_of(update: &Update) -> Vec<String> {
    block::expressions(list(&update.configuration, "rules").iter())
}

#[test]
fn large_setups_are_checked_in_time() {
    let start = crate::ffi::processor_time();
    let exempt = |index: usize| format!(r#"{{"kind":"app","app":{{"name":"A","letter":"A","tileHex":"0","identifyBy":"path","path":"/ą{index}"}}}}"#);
    let rules = |more: &str, from: usize| (0..2_000).map(|index| rule(1, r#"{"kind":"any"}"#, more).replacen(r#"{"kind":"any"}"#, &exempt(from + index), 1).replace(r#""action":"deny""#, r#""action":"allow""#)).collect::<Vec<_>>().join(",");
    let rules = format!("{},{}", rules(r#","routeVia":{"kind":"interface","name":"en0"}"#, 1_000), rules(r#","vpn":"exempt""#, 0));
    let outside = found(saved(&configuration(&rules, r#","routingEnabled":true,"vpnKillSwitch":true"#)), |_| true);
    assert_eq!((outside.len(), outside[0].kind), (1_000, Kind::RouteOutsideVpn));

    let groups = |count: usize, range: &str| {
        let group = |place: usize| format!(r#"{{"id":"{LIST}","name":"H","entries":[{}]}}"#, vec![format!("\"{range}\""); count.saturating_sub(place * 100_000).min(100_000)].join(","));
        configuration("", &format!(r#","hostGroups":[{}]"#, (0..count.div_ceil(100_000)).map(group).collect::<Vec<_>>().join(",")))
    };
    let many = found(saved(&groups(300_000, "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")), |_| true);
    assert_eq!((many.len(), many[0].kind, many[0].numbers, many[0].holds_back()), (1, Kind::Networks, (76_200_000, 16_000_000), true));
    let count = |count: usize| found(saved(&groups(count, "0.0.0.1-255.255.255.254")), |_| true).len();
    assert_eq!((count(258_064), count(258_065)), (0, 1));
    assert!(saved(&groups(200_000, "10.0.0.1-10.0.0.30")).rules(&Now::default()).is_some());
    let taken = crate::ffi::processor_time() - start;
    assert!(taken.as_secs() < 30, "{taken:?}");
}

#[test]
fn entries_have_limits_of_their_own() {
    let kinds = |contents: &[usize]| update_problems(&Value::Null, contents.iter().map(|count| (*count, *count as i64))).iter().map(|problem| (problem.kind, problem.numbers)).collect::<Vec<_>>();
    assert_eq!(kinds(&[20_000_000, 20_000_000]), []);
    assert_eq!(kinds(&[1, 20_000_001]), [(Kind::ListEntries, (20_000_001, 20_000_000))]);
    assert_eq!(kinds(&[20_000_000, 20_000_000, 1]), [(Kind::EntriesSent, (40_000_001, 40_000_000))]);
}

#[test]
fn what_this_build_does_not_know_is_passed_over() {
    let more = r#","later":{"rules":[{"a":[[],"\ud800",1e999]}],"entries":["no entry"]}"#;
    let plain = rule(1, r#"{"kind":"host","value":"a.example"}"#, "");
    let read = |rule: &str, more: &str| saved(&configuration(rule, more)).configuration;
    assert_eq!(read(&plain, more), read(&plain, ""));
    assert_eq!(read(&plain.replace(r#""name":"""#, r#""later":[1],"name":"""#), ""), read(&plain, ""));
    for wrong in [plain.replace(r#""a.example""#, "[]"), plain.replace(r#""name":"""#, r#""name":{"a":1}"#), plain.replace(r#""isEnabled":true"#, r#""isEnabled":[true]"#)] {
        assert!(Update::read(configuration(&wrong, "").as_bytes(), Some(0.0)).is_err(), "{wrong}");
    }
    for broken in [r#","later":[1 2]"#, r#","later":{"a"}"#, r#","later":{"\ud800":1}"#] {
        assert!(Update::read(configuration("", broken).as_bytes(), Some(0.0)).is_err(), "{broken}");
    }
}

#[test]
fn a_condition_this_build_does_not_know_does_not_allow() {
    let server = r#"{"kind":"host","value":"a.example"}"#;
    let known = [(1, "allow", "", true), (2, "deny", "", true), (3, "allow", "deny", true), (4, "ask", "allow", true), (5, "allow", "ask", true), (6, "pass", "allow", true)];
    let rules = |later: &str| {
        let of = |(number, action, during, _): (u8, &str, &str, bool)| {
            let during = if during.is_empty() { String::new() } else { format!(r#","scheduledAction":"{during}""#) };
            let rule = rule(number, server, &during).replacen(r#""action":"deny""#, &format!(r#""action":"{action}""#), 1);
            assert!(rule.contains(&format!(r#""action":"{action}""#)));
            rule.replace(r#""kind":"host""#, &format!(r#"{later}"kind":"host""#))
        };
        known.map(of).join(",")
    };
    let outcome = |later: &str| {
        let update = saved(&configuration(&rules(later), ""));
        let rules = list(&update.configuration, "rules").iter().map(|rule| {
            (rule.text_at("action").unwrap().to_owned(), rule.text_at("scheduledAction").unwrap_or_default().to_owned(), rule.get("isEnabled") == Some(&Value::Bool(true)))
        });
        (rules.collect::<Vec<_>>(), update.narrowed.clone())
    };
    let expected = |rules: [(&str, &str, bool); 6]| rules.map(|(action, during, is_on)| (action.to_owned(), during.to_owned(), is_on)).to_vec();
    assert_eq!(outcome(""), (expected(known.map(|(_, action, during, is_on)| (action, during, is_on))), vec![]));
    let narrowed = [("allow", "", false), ("deny", "", true), ("deny", "deny", true), ("ask", "", true), ("ask", "ask", true), ("pass", "allow", false)];
    assert_eq!(outcome(r#""later":[1],"#), (expected(narrowed), vec![0, 1, 2, 3, 4, 5]));
    assert_eq!(outcome(r#""later":null,"#).1, Vec::<u32>::new());
}

#[test]
fn configurations_become_what_was_recorded() {
    let bytes = |hex: &str| hex.as_bytes().as_chunks::<2>().0.iter().map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect::<Vec<_>>();
    let rows: Vec<Vec<&str>> = include_str!("recorded.txt").lines().map(|line| line.split('\t').collect()).collect();
    assert_eq!(rows.len(), 22);
    for row in rows {
        let [name, now, json, rules, routes, problems, entries] = row[..] else { panic!("{row:?}") };
        let mut update = Update::read(json.as_bytes(), None).ok().unwrap();
        update.check(|text| text != "(");
        let found = update.problems().unwrap().iter().map(|p| format!("{}:{}:{}:{}:{}", p.kind as u8, u8::from(p.holds_back()), p.place, p.numbers.0, p.numbers.1));
        assert_eq!(found.collect::<Vec<_>>().join(","), problems, "{name}");
        let sent = update.contents.iter().flat_map(|content| (0..content.names.len()).filter_map(|index| content.names.get(index)));
        assert_eq!(sent.map(|(text, kind)| format!("{kind} {}", String::from_utf8_lossy(text))).collect::<Vec<_>>().join(","), entries, "{name}");
        let blocks = block::blocks(&update.configuration, &Now::read(&bytes(now)).unwrap()).unwrap();
        assert!(blocks.rules == bytes(rules) && blocks.routes == bytes(routes), "{name}");
    }
}
