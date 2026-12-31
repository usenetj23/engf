use super::*;

fn question(whole: &str, mine: &str, theirs: &str) -> Value {
    let empty = r#""profiles":[],"schedules":[],"sections":[],"groups":[],"lists":[],"rules":[],"ruleIDs":[],"hasOrder":false,"alertRules":[],"answers":{},"hosts":[]"#;
    let setup = |members: &str| {
        let Some(Value::Object(mut all)) = Value::read_saved(format!("{{{empty}}}").as_bytes()) else { panic!() };
        let Some(Value::Object(given)) = Value::read_saved(format!("{{{members}}}").as_bytes()) else { panic!("{members}") };
        all.retain(|(name, _)| !given.iter().any(|(other, _)| other == name));
        all.extend(given);
        Value::Object(all).write()
    };
    let base = r#""here":"here","switched":true,"switching":true,"takesEverything":true,"bound":[],"file":{},"taken":{}"#;
    let base = if whole.is_empty() { base.to_owned() } else { format!("{whole},{base}") };
    Value::read_saved(format!(r#"{{{base},"mine":{},"theirs":{}}}"#, setup(mine), setup(theirs)).as_bytes()).unwrap()
}

fn told(whole: &str, mine: &str, theirs: &str) -> String {
    format!("{:?}", review(&question(whole, mine, theirs)).unwrap())
}

fn profile(id: &str, rest: &str) -> String {
    let given = Value::read_saved(format!("{{{rest}}}").as_bytes()).unwrap();
    let base = Value::read_saved(format!(
        r#"{{"id":"{id}","name":"{id}","mode":"silentDeny","incomingDefault":"deny","wifiNetworks":[],"activatesOnEthernet":false,"isFallback":false,"autoSwitch":true,"enabledGroupIDs":[],"enabledBlocklistIDs":[],"sortOrder":0}}"#
    ).as_bytes()).unwrap();
    let (mut given, base) = (given.members().unwrap().to_vec(), base.members().unwrap().to_vec());
    let more: Vec<_> = base.into_iter().filter(|(name, _)| !given.iter().any(|(other, _)| other == name)).collect();
    given.extend(more);
    Value::Object(given).write()
}

fn setup(active: &str, profiles: &[String]) -> String {
    format!(r#""active":"{active}","profiles":[{}]"#, profiles.join(","))
}

fn changed(before: &str, after: &str) -> String {
    told("", &setup("a", &[profile("a", before)]), &setup("a", &[profile("a", after)]))
}

#[test]
fn what_a_profile_opens() {
    assert_eq!(changed("", ""), "[]");
    assert_eq!(changed("", r#""mode":"alert""#), r#"[Changed("a", [Mode("alert", "silentDeny")])]"#);
    assert_eq!(changed(r#""mode":"alert""#, ""), "[]");
    assert_eq!(changed("", r#""incomingDefault":"allow""#), r#"[Changed("a", [Incoming])]"#);
    assert_eq!(changed(r#""incomingDefault":"allow""#, ""), "[]");
    for (before, after, is_told) in [("false", "null", true), ("null", "false", false), ("true", "null", false), ("true", "false", false), ("false", "false", false)] {
        let trust = |value| format!(r#""trustsLocalNetwork":{value}"#);
        assert_eq!(changed(&trust(before), &trust(after)), if is_told { r#"[Changed("a", [LocalNetwork])]"# } else { "[]" }, "{before} {after}");
    }
    let resolvers = |lines: &str| format!(r#""dnsDomainResolvers":[{lines}]"#);
    assert_eq!(changed(&resolvers(r#""x""#), &resolvers(r#""x","y""#)), r#"[Changed("a", [Resolvers])]"#);
    assert_eq!(changed(&resolvers(r#""x","y""#), &resolvers(r#""y""#)), "[]");
}

#[test]
fn a_loose_profile_is_told_by_how_it_comes_in() {
    for loose in [r#""mode":"silentAllow""#, r#""trustsLocalNetwork":true"#, r#""dnsDomainResolvers":["x"]"#] {
        assert_eq!(changed("", loose), r#"[Looser("a")]"#);
        assert_eq!(changed(loose, loose), "[]");
        let (strict, loose) = (profile("a", ""), profile("b", loose));
        let mine = setup("a", &[strict.clone(), loose.clone()]);
        assert_eq!(told("", &mine, &setup("b", &[strict.clone(), loose.clone()])), r#"[SwitchesToLooser("b")]"#);
        assert_eq!(told("", &setup("a", &[strict.clone()]), &setup("a", &[strict.clone(), loose])), r#"[Looser("b")]"#);
    }
    let (strict, open) = (profile("a", ""), profile("b", r#""incomingDefault":"allow""#));
    let mine = setup("a", &[strict.clone(), open.clone()]);
    assert_eq!(told("", &mine, &setup("b", &[strict, open])), r#"[SwitchesTo("b", [Incoming])]"#);
}

#[test]
fn a_loose_profile_that_switches_on_by_itself() {
    let mine = |rest: &str| format!(r#"{},"schedules":[]"#, setup("a", &[profile("a", ""), profile("b", &format!(r#""mode":"silentAllow","sortOrder":1,{rest}"#))]));
    let theirs = |rest: &str| mine(rest).replace(r#""schedules":[]"#, r#""schedules":[{"id":"s","name":"n","weekdays":[1,2],"windows":[]}]"#);
    let on = r#"[LooserSwitchesOn("b")]"#;
    for way in [
        r#""wifiNetworks":["w"]"#, r#""activatesOnEthernet":true"#, r#""activatesOnHotspot":true"#, r#""activatesWithoutVPN":true"#, r#""activatesWithVPN":true"#, r#""isFallback":true"#,
        r#""activatesAtDailyBytes":5"#, r#""scheduleID":"s""#, r#""scheduleID":"s","isSchedulePaused":false"#, r#""autoSwitch":false,"isFallback":true"#,
    ] {
        assert_eq!(told("", &mine(way), &theirs(way)), on, "{way}");
        assert_eq!(told("", &mine(way), &mine(way)), "[]", "{way}");
        assert_eq!(told(r#""switching":false"#, &mine(way), &theirs(way)), "[]", "{way}");
        assert_eq!(told(r#""switched":false"#, &mine(way), &mine(way)), on, "{way}");
    }
    for way in [r#""name":"b""#, r#""autoSwitch":false,"wifiNetworks":["w"]"#, r#""activatesAtDailyBytes":0"#, r#""scheduleID":"s","isSchedulePaused":true"#] {
        assert_eq!(told("", &mine(way), &theirs(way)), "[]", "{way}");
    }
    let way = r#""name":"b""#;
    assert_eq!(told(r#""bound":["b"]"#, &mine(way), &theirs(way)), on);
    let (one, other) = (theirs(r#""isFallback":true"#), theirs(r#""isFallback":true"#).replace("[1,2]", "[2,1]"));
    assert_eq!(told("", &one, &other), "[]");
    for (part, new) in [("[1,2]", "[1]"), (r#""n""#, r#""m""#), (r#""windows":[]"#, r#""windows":[{"start":1,"end":2}]"#)] {
        assert_eq!(told("", &one, &one.replace(part, new)), on, "{new}");
    }
    let two = |strict: &str| setup("a", &[profile("a", strict), profile("b", r#""mode":"silentAllow","isFallback":true,"sortOrder":1"#)]);
    for change in [
        r#""wifiNetworks":["w"]"#, r#""activatesOnEthernet":true"#, r#""autoSwitch":false"#, r#""activatesOnHotspot":false"#, r#""activatesWithoutVPN":false"#, r#""activatesWithVPN":false"#,
        r#""scheduleID":"s","isSchedulePaused":true"#, r#""activatesAtDailyBytes":0"#, r#""sortOrder":-1"#, r#""machineID":"here""#, r#""isSchedulePaused":true"#,
    ] {
        assert_eq!(told("", &two(""), &two(change)), on, "{change}");
    }
    assert_eq!(told("", &two(""), &two(r#""symbolName":"x""#)), "[]");
    let paused = |schedule: &str| two(&format!(r#""scheduleID":"{schedule}","isSchedulePaused":true"#));
    assert_eq!(told("", &paused("s"), &paused("t")), on);
    let three = |active: &str, count: usize| {
        let all = [profile("a", ""), profile("b", r#""mode":"silentAllow","isFallback":true,"sortOrder":1"#), profile("c", r#""sortOrder":2"#)];
        setup(active, &all[..count])
    };
    assert_eq!((told("", &three("a", 3), &three("c", 3)), told("", &three("a", 2), &three("a", 3)), told("", &three("a", 3), &three("a", 2))), (on.into(), on.into(), on.into()));
}

#[test]
fn an_open_profile_that_switches_on_by_itself() {
    let of = |rest: &str| setup("a", &[profile("a", rest), profile("b", r#""incomingDefault":"allow","isFallback":true,"sortOrder":1"#)]);
    assert_eq!(told("", &of(""), &of(r#""activatesOnHotspot":false"#)), r#"[SwitchesTo("b", [Incoming])]"#);
    assert_eq!(told("", &of(""), &of("")), "[]");
}

#[test]
fn another_fallback() {
    let (home, strict) = (profile("a", r#""wifiNetworks":["w"]"#), profile("f", r#""isFallback":true,"sortOrder":8"#));
    let (away, plain) = (profile("a", ""), profile("f", r#""sortOrder":8"#));
    let open = profile("o", r#""incomingDefault":"allow","isFallback":true,"sortOrder":9"#);
    let mine = setup("f", &[home, strict]);
    assert_eq!(told("", &mine, &setup("f", &[away, plain, open])), r#"[SwitchesTo("o", [Incoming]), StricterStaysOff("a")]"#);
}

#[test]
fn a_profile_for_another_mac_counts_only_where_it_is_next() {
    let (strict, loose) = (profile("a", ""), profile("b", r#""mode":"silentAllow","wifiNetworks":["w"],"machineID":"there""#));
    let mine = setup("a", &[strict.clone()]);
    assert_eq!(told("", &mine, &setup("a", &[strict.clone(), loose.clone()])), "[]");
    assert_eq!(told("", &mine, &setup("b", &[strict.clone(), loose.clone()])), r#"[SwitchesToLooser("b")]"#);
    assert_eq!(told("", &mine, &setup("a", &[strict.clone(), loose.replace("there", "here")])), r#"[Looser("b")]"#);
    assert_eq!(told("", &mine, &setup("a", &[strict, loose.replace(r#""isFallback":false"#, r#""isFallback":true"#)])), r#"[Looser("b")]"#);
}

#[test]
fn a_stricter_profile_that_stays_off() {
    let base = profile("f", r#""mode":"alert","isFallback":true,"sortOrder":9"#);
    let of = |strict: &str| setup("f", &[profile("a", strict), base.clone()]);
    let off = r#"[StricterStaysOff("a")]"#;
    let home = r#""wifiNetworks":["w"]"#;
    assert_eq!(told("", &of(home), &of(home)), "[]");
    assert_eq!(told("", &of(home), &of("")), off);
    assert_eq!(told("", &of(home), &setup("f", &[base.clone()])), off);
    assert_eq!(told(r#""switching":false"#, &of(home), &of(home)), off);
    assert_eq!(told(r#""switched":false"#, &of(home), &of("")), "[]");
    assert_eq!(told("", &of(r#""autoSwitch":false,"wifiNetworks":["w"]"#), &of("")), "[]");
    assert_eq!(told("", &of(r#""wifiNetworks":["w"],"machineID":"there""#), &of("")), "[]");
    assert_eq!(told("", &of(r#""wifiNetworks":["w"],"mode":"alert""#), &of(r#""mode":"alert""#)), "[]");
    assert_eq!(told("", &of(home), &of(r#""wifiNetworks":["w"],"sortOrder":3"#)), "[]");
    let scheduled = |days| format!(r#"{},"schedules":[{{"id":"s","name":"n","weekdays":{days},"windows":[]}}]"#, of(r#""scheduleID":"s""#));
    assert_eq!(told("", &scheduled("[1]"), &scheduled("[2]")), off);
    assert_eq!(told("", &scheduled("[1]"), &scheduled("[1]")), "[]");
}

#[test]
fn a_stricter_profile_that_is_overtaken() {
    let off = r#"[StricterStaysOff("a")]"#;
    let base = profile("f", r#""isFallback":true,"sortOrder":9"#);
    let of = |strict: &str, open: &str, place: i32| {
        setup("f", &[profile("a", &format!(r#""sortOrder":5,{strict}"#)), profile("b", &format!(r#""incomingDefault":"allow","sortOrder":{place},{open}"#)), base.clone()])
    };
    let told_ways = |strict: &str, open: &str, before: i32, after: i32| {
        let all = told("", &of(strict, open, before), &of(strict, open, after));
        all.replace(r#"SwitchesTo("b", [Incoming]), "#, "").replace(r#"SwitchesTo("b", [Incoming])"#, "")
    };
    for way in [r#""wifiNetworks":["w"]"#, r#""activatesOnEthernet":true"#, r#""activatesOnHotspot":true"#, r#""activatesWithVPN":true"#] {
        assert_eq!(told_ways(way, way, 7, 1), off, "{way}");
        assert_eq!(told_ways(way, way, 1, 0), "[]", "{way} came first before");
        assert_eq!(told_ways(way, way, 7, 8), "[]", "{way} still behind");
    }
    assert_eq!(told_ways(r#""wifiNetworks":["w"]"#, r#""wifiNetworks":["v"]"#, 7, 1), "[]");
    assert_eq!(told_ways(r#""wifiNetworks":["w"]"#, r#""wifiNetworks":["w"],"autoSwitch":false"#, 7, 1), "[]");
    let way = r#""wifiNetworks":["w"]"#;
    assert_eq!(told(r#""switching":false"#, &of(way, way, 7), &of(way, way, 1)), "[]");
    let as_strict = |place| of(way, way, place).replace(r#""incomingDefault":"allow""#, r#""incomingDefault":"deny""#);
    assert_eq!(told("", &as_strict(7), &as_strict(1)), "[]");
    let fallback = |place: i32| setup("f", &[profile("a", &format!(r#""sortOrder":5,{way}"#)), profile("b", &format!(r#""incomingDefault":"allow","isFallback":true,"sortOrder":{place},{way}"#))]);
    assert_eq!(told("", &fallback(7), &fallback(1)), "[]");
    assert_eq!(told_ways(way, r#""activatesOnEthernet":true"#, 7, 1), "[]");
    let own = |rest: &str| setup("f", &[profile("a", &format!("{way}{rest}")), base.clone()]);
    assert_eq!(told("", &own(""), &own(r#","activatesAtDailyBytes":5,"incomingDefault":"allow""#)), r#"[Changed("a", [Incoming]), StricterStaysOff("f")]"#);
    let mine = of(r#""wifiNetworks":["w"]"#, r#""name":"b""#, 7);
    for way in [r#""activatesAtDailyBytes":5"#, r#""scheduleID":"s""#, r#""activatesWithoutVPN":true"#] {
        let found = told("", &mine, &of(r#""wifiNetworks":["w"]"#, way, 7));
        assert!(found.contains(r#"StricterStaysOff("a")"#), "{way} {found}");
    }
    for way in [r#""activatesAtDailyBytes":0"#, r#""scheduleID":"s","isSchedulePaused":true"#, r#""activatesWithoutVPN":true,"autoSwitch":false"#] {
        let found = told("", &mine, &of(r#""wifiNetworks":["w"]"#, way, 7));
        assert!(!found.contains("StricterStaysOff"), "{way} {found}");
    }
}

fn lists(before: &str, after: &str, sections: [&str; 2]) -> String {
    let of = |lists: &str, sections: &str| format!(r#"{},"lists":[{lists}],"sections":[{sections}]"#, setup("a", &[profile("a", r#""enabledBlocklistIDs":["x","y"]"#)]));
    let found = told("", &of(before, sections[0]), &of(after, sections[1]));
    if found.contains("FewerLists(1)") { "fewer".into() } else { assert!(!found.contains("Fewer"), "{found}"); "same".into() }
}

#[test]
fn blocklists_of_a_profile() {
    let list = |id: &str, name: &str, rest: &str| format!(r#"{{"id":"{id}","name":"{name}","source":{{"remote":{{"url":"u"}}}},"scope":"allApps","isEnabled":true{rest}}}"#);
    let mine = list("x", "Ads", "");
    let is = |after: &str| lists(&mine, after, ["", ""]);
    assert_eq!((is(&mine), is("")), ("same".into(), "fewer".into()));
    assert_eq!(is(&mine.replace("true", "false")), "fewer");
    assert_eq!(is(&mine.replace("Ads", "Other").replace(r#""u""#, r#""v""#)), "same");
    assert_eq!(is(&list("x", "Ads", r#","machineID":"there""#)), "fewer");
    assert_eq!(is(&list("x", "Ads", r#","machineID":"here""#)), "same");
    assert_eq!(is(&mine.replace("allApps", "browsersOnly")), "fewer");
    assert_eq!(lists(&mine.replace("allApps", "browsersOnly"), &mine, ["", ""]), "same");
    assert_eq!((is(&list("y", "Ads", "")), is(&list("y", "Other", "")), is(&list("z", "Ads", ""))), ("same".into(), "fewer".into(), "fewer".into()));
    assert_eq!(is(&list("y", "Ads", "").replace(r#""u""#, r#""v""#)), "fewer");
    let built_in = |id, version| list(id, "Ads", "").replace(r#"{"remote":{"url":"u"}}"#, &format!(r#"{{"builtIn":{{"version":{version}}}}}"#));
    assert_eq!(lists(&built_in("x", 1), &built_in("y", 2), ["", ""]), "same");
    assert_eq!(lists(&built_in("x", 1), &list("y", "Ads", ""), ["", ""]), "fewer");
    let section = |rest: &str| format!(r#"{{"id":"s","members":["x"]{rest}}}"#);
    let (on, off, timed) = (section(""), section(r#","isOff":true"#), section(r#","scheduleID":"t""#));
    assert_eq!(lists(&mine, &mine, ["", &timed]), "fewer");
    assert_eq!((lists(&mine, &mine, ["", &on]), lists(&mine, &mine, [&timed, &timed]), lists(&mine, "", [&off, ""])), ("same".into(), "same".into(), "same".into()));
}

#[test]
fn rule_groups_of_a_profile() {
    let of = |used: &str, groups: &str, rule: &str| {
        format!(r#"{},"groups":[{groups}],"rules":[{rule}]"#, setup("a", &[profile("a", &format!(r#""enabledGroupIDs":[{used}]"#))]))
    };
    let group = r#"{"id":"g","isEnabled":true}"#;
    let rule = |action: &str| format!(r#"{{"groupID":"g","action":"{action}","isEnabled":true}}"#);
    let other = r#"[Changed("a", [OtherGroups])]"#;
    let (none, used) = (|rule: &str| of("", group, rule), |rule: &str| of(r#""g""#, group, rule));
    for action in ["deny", "ask"] {
        assert_eq!(told("", &used(""), &none(&rule(action))), other, "{action}");
        assert_eq!(told("", &none(""), &used(&rule(action))), "[]", "{action}");
    }
    assert_eq!(told("", &none(""), &used(&rule("allow"))), other);
    assert_eq!(told("", &used(""), &none(&rule("allow"))), "[]");
    assert_eq!((told("", &used(""), &used(&rule("deny"))), told("", &used(""), &used(&rule("allow")))), ("[]".into(), "[]".into()));
    assert_eq!(told("", &used(""), &none(&rule("deny").replace("true", "false"))), "[]");
    assert_eq!(told("", &of(r#""g""#, "", ""), &none(&rule("deny"))), "[]");
    assert_eq!(told("", &used(""), &of("", "", &rule("deny"))), "[]");
}

#[test]
fn order_sections_and_groups() {
    let order = |has: bool| format!(r#""hasOrder":{has}"#);
    assert_eq!((told("", &order(true), &order(false)), told("", &order(false), &order(true)), told("", &order(true), &order(true))), ("[ByPrecedence]".into(), "[TopToBottom]".into(), "[]".into()));
    let section = |rest: &str| format!(r#""sections":[{{"id":"s"{rest}}}]"#);
    let (on, off) = (section(""), section(r#","isOff":true"#));
    assert_eq!((told("", &on, &off), told("", &off, &off), told("", &on, &on)), ("[SectionsOff(1)]".into(), "[]".into(), "[]".into()));
    let holding = |rest: &str| section(&format!(r#","isOff":true,{rest}"#));
    for (mine, held) in [(r#""ruleIDs":["r"]"#, r#""members":["r"]"#), (r#""lists":[{"id":"r"}]"#, r#""members":["r"]"#), (r#""groups":[{"id":"r"}]"#, r#""groups":["r"]"#)] {
        assert_eq!(told("", mine, &holding(held)), "[SectionsOff(1)]", "{held}");
        assert_eq!(told("", "", &holding(held)), "[]", "{held}");
    }
    let group = |is_enabled: bool, machine: &str| format!(r#""groups":[{{"id":"g","isEnabled":{is_enabled},"machineID":{machine}}}]"#);
    let mine = group(true, "null");
    for theirs in [group(false, "null"), group(true, r#""there""#)] {
        assert_eq!(told("", &mine, &theirs), "[GroupsOff(1)]");
        assert_eq!(told("", &theirs, &theirs), "[]");
    }
    assert_eq!((told("", &mine, &group(true, r#""here""#)), told("", "", &group(false, "null"))), ("[]".into(), "[]".into()));
}

#[test]
fn alert_rules_and_answers() {
    let rule = |id: &str, rest: &str| format!(r#""alertRules":[{{"id":"{id}","isEnabled":true,"severity":"warning","matchMode":"all","clauses":[1]}}]"#).replace(r#""severity":"warning""#, rest);
    let mine = rule("r", r#""severity":"warning""#);
    for kept in [mine.clone(), rule("r", r#""severity":"critical""#), rule("r", r#""severity":"warning","title":"x""#)] {
        assert_eq!(told("", &mine, &kept), "[]", "{kept}");
    }
    for lost in [rule("q", r#""severity":"warning""#), rule("r", r#""severity":"info""#), mine.replace("true", "false"), mine.replace("all", "any"), mine.replace("[1]", "[2]"), String::new()] {
        assert_eq!(told("", &mine, &lost), "[FewerAlertRules(1)]", "{lost}");
    }
    assert_eq!(told("", &mine.replace("true", "false"), ""), "[]");

    let answer = |priority: &str, block: &str, flags: [bool; 3]| {
        let priority = if priority.is_empty() { String::new() } else { format!(r#""priority":"{priority}","#) };
        format!(r#""answers":{{"beacon":{{{priority}"block":"{block}","notify":{},"webhook":{},"capture":{}}}}}"#, flags[0], flags[1], flags[2])
    };
    let weaker = "[WeakerAnswers]";
    let mine = answer("warning", "day", [true; 3]);
    for less in [
        answer("info", "day", [true; 3]), answer("warning", "none", [true; 3]), answer("warning", "day", [false, true, true]), answer("warning", "day", [true, false, true]),
        answer("warning", "day", [true, true, false]), answer("", "day", [true; 3]), String::new(),
    ] {
        assert_eq!(told("", &mine, &less), weaker, "{less}");
    }
    for more in [mine.clone(), answer("critical", "day", [true; 3]), answer("warning", "forever", [true; 3])] {
        assert_eq!(told("", &mine, &more), "[]", "{more}");
    }
    assert_eq!(told("", "", &answer("info", "none", [false; 3])), weaker);
    assert_eq!(told("", "", &answer("", "none", [false; 3])), "[]");
    assert_eq!(told(r#""takesEverything":false"#, &mine, ""), "[]");
}

#[test]
fn hosts_and_denies() {
    let hosts = |content: &str, is_on: bool| format!(r#""hosts":[{{"name":"off","content":"z","isEnabled":false}},{{"name":"H","content":"{content}","isEnabled":{is_on}}}]"#);
    assert_eq!(told("", &hosts("a", true), &hosts("b", true)), r#"[Hosts(Some("H"))]"#);
    assert_eq!(told("", &hosts("a", true), &hosts("a", false)), "[Hosts(None)]");
    assert_eq!(told("", "", &hosts("a", true)), r#"[Hosts(Some("H"))]"#);
    assert_eq!((told("", &hosts("a", true), &hosts("a", true)), told("", &hosts("a", false), "")), ("[]".into(), "[]".into()));
    assert_eq!(told("", &hosts("\u{17c}", true), &hosts("z\u{307}", true)), "[]");
    assert_eq!(told(r#""takesEverything":false"#, &hosts("a", true), &hosts("b", true)), "[]");
    let file = r#""file":{"envFileRules":[{"allow":false,"signingID":"s"}]}"#;
    assert_eq!(told(file, "", ""), "[DeniesLeftOut(1)]");
    assert_eq!(review(&Value::Null), None);
    assert_eq!(review(&Value::object([("mine", Value::Null)])), None);
}
