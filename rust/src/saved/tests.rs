use super::*;

const FORM: Form = Form { since_1970: true, now: 5.0 };

fn parsed(text: &str) -> Value {
    Value::read_saved(text.as_bytes()).unwrap()
}

fn meaning(model: Model, text: &str) -> Option<String> {
    read(model, &parsed(text), FORM).map(|value| value.write())
}

fn again(model: Model, saved: &str, new: &str) -> String {
    let new = read(model, &parsed(new), FORM).unwrap();
    keep(model, &parsed(saved), new, FORM).write()
}

#[test]
fn numbers_are_written_as_foundation_writes_them() {
    for (number, text) in [
        (0.0, "0"), (-0.0, "-0"), (1.0, "1"), (0.1, "0.1"), (0.0001, "0.0001"), (0.00009999, "9.999e-05"), (1e-7, "1e-07"), (5e-324, "5e-324"),
        (9007199254740992.0, "9007199254740992"), (9007199254740994.0, "9.007199254740994e+15"), (-1e16, "-1e+16"), (f64::MAX, "1.7976931348623157e+308"),
        (1499216057187935.25, "1499216057187935.2"), (1499216057187935.75, "1499216057187935.8"), (-245369734569913.125, "-245369734569913.12"),
    ] {
        assert_eq!(number::written(number).write(), text);
    }
}

#[test]
fn numbers_are_read_as_foundation_reads_them() {
    for (text, whole, float) in [
        ("5.0", Some(5), Some(5.0)), ("1E2", Some(100), Some(100.0)), ("1.5", None, Some(1.5)), ("-0", Some(0), Some(-0.0)), ("1e400", None, None),
        ("18446744073709551615", Some(18_446_744_073_709_551_615), Some(1.8446744073709552e19)), ("01", None, None), ("1.", None, None),
        ("true", None, None), ("\"5\"", None, None), ("null", None, None),
        ("-9223372036854775809", Some(-9_223_372_036_854_775_809), Some(-9_223_372_036_854_775_808.0)),
        ("9007199254740993.0", None, Some(9_007_199_254_740_992.0)), ("1e-400", None, None), ("5.e0", None, None), ("9007199254740991.0", Some(9_007_199_254_740_991), Some(9_007_199_254_740_991.0)),
    ] {
        let value = parsed(text);
        assert_eq!((exact(&value), real(&value).map(f64::to_bits)), (whole, float.map(f64::to_bits)), "{text}");
    }
    assert_eq!(real(&parsed("1e-400")), None, "too small to be told from 0");
}

#[test]
fn a_time_is_rounded_once() {
    let round = |number: f64| date(number, FORM).unwrap();
    assert_eq!(round(0.1), 0.10000002384185791);
    assert_eq!(round(round(0.1)), round(0.1));
    assert_eq!(date(0.1, Form { since_1970: false, now: 0.0 }), Some(0.1));
}

const GROUP: &str = r#"{"color":"blue","id":"11111111-1111-4111-8111-111111111111","isEnabled":true,"name":"G","sortOrder":0}"#;

#[test]
fn what_a_later_version_wrote_is_kept() {
    let saved = GROUP.replace("blue", "ultraviolet").replace("\"name\"", "\"later\":[1.50,{\"a\":null}],\"name\"");
    let mut read = meaning(Model::RuleGroup, &saved).unwrap();
    assert_eq!(read, GROUP.replace("blue", "gray"));
    assert_eq!(again(Model::RuleGroup, &saved, &read), saved);
    read = read.replace("gray", "red").replace("\"G\"", "\"H\"");
    assert_eq!(again(Model::RuleGroup, &saved, &read), saved.replace("ultraviolet", "red").replace("\"G\"", "\"H\""));
}

fn rule(condition: &str, more: &str) -> String {
    format!(
        r#"{{"action":"allow","condition":{{"app":{{"kind":"any"}},"direction":"outgoing","geo":{{"any":{{}}}},"interface":{{"kind":"any"}},{condition},"transport":"any","verifiedOnly":false}},"createdAt":1700000000,"groupID":"11111111-1111-4111-8111-111111111111","id":"11111111-1111-4111-8111-111111111111","isEnabled":true,"isPriority":false,"isUnapproved":false,"lifetime":{{"kind":"forever"}},"matchCount":0,"name":"","notes":""{more},"sortOrder":0}}"#
    )
}

const PLAIN: &str = r#""port":{"any":{}},"server":{"kind":"any"}"#;

#[test]
fn unknown_members_are_kept_at_every_depth() {
    let saved = rule(r#""later":1,"port":{"single":{"_0":443,"x":2},"y":3},"server":{"kind":"host","value":"a.example","z":4}"#, r#","routeVia":{"kind":"warp","speed":9},"serviceClass":"warp""#);
    let read = meaning(Model::Rule, &saved).unwrap();
    let known = rule(r#""port":{"single":{"_0":443}},"server":{"kind":"host","value":"a.example"}"#, r#","routeVia":{"kind":"warp"}"#);
    let marked = known.replacen(r#""id":"#, r#""hasUnknownCondition":true,"id":"#, 1);
    assert_eq!(read, marked);
    assert_eq!(again(Model::Rule, &saved, &read), saved);
    let edited = known.replace(r#""single":{"_0":443}"#, r#""any":{}"#).replace("a.example", "b.example").replace(r#","routeVia":{"kind":"warp"}"#, "");
    let kept = again(Model::Rule, &saved, &edited);
    assert!(kept.contains(r#""port":{"any":{}}"#) && kept.contains(r#"{"kind":"host","value":"b.example"}"#) && kept.contains(r#""later":1"#), "{kept}");
    assert!(!kept.contains("speed") && kept.contains(r#""serviceClass":"warp""#));
    let another = known.replace(r#"{"kind":"warp"}"#, r#"{"kind":"interface","name":"en0"}"#).replace("\"sortOrder\"", "\"serviceClass\":\"signaling\",\"sortOrder\"");
    let kept = again(Model::Rule, &saved, &another);
    assert!(!kept.contains("warp") && !kept.contains("speed"), "{kept}");
}

#[test]
fn a_condition_that_says_more_is_found_at_every_depth() {
    let is_found = |condition: &str, more: &str| is_narrowed(&Value::read_saved(rule(condition, more).as_bytes()).unwrap());
    let server = |server: &str| format!(r#""port":{{"any":{{}}}},"server":{server}"#);
    for condition in [
        format!(r#""later":1,{PLAIN}"#),
        format!(r#""later":{{"kind":"x"}},{PLAIN}"#),
        format!(r#""script":{{"path":"/a","later":"x"}},{PLAIN}"#),
        format!(r#""via":{{"name":"A","later":"x"}},{PLAIN}"#),
        format!(r#""owner":{{"user":{{"_0":501,"later":false}}}},{PLAIN}"#),
        server(r#"{"kind":"any","value":"a.example"}"#),
        server(r#"{"kind":"host","value":"a.example","later":1}"#),
        PLAIN.replace(r#"{"any":{}}"#, r#"{"single":{"_0":443,"_1":444}}"#),
    ] {
        assert!(is_found(&condition, ""), "{condition}");
    }
    for condition in [PLAIN.to_owned(), format!(r#""later":null,{PLAIN}"#), server(r#"{"kind":"any","value":null}"#), server(r#"{"kind":"later","value":"x","more":1}"#)] {
        assert!(!is_found(&condition, r#","later":1,"routeVia":{"kind":"later","speed":1}"#), "{condition}");
    }
    assert!(is_found(PLAIN, r#","hasUnknownCondition":true"#) && !is_found(PLAIN, r#","hasUnknownCondition":false"#));
}

#[test]
fn the_mark_stays_with_a_copy() {
    let saved = rule(&format!(r#""later":1,{PLAIN}"#), "");
    let read = meaning(Model::Rule, &saved).unwrap();
    let copy = read.replacen(r#""id":""#, r#""id":"2"#, 1);
    let copied = keep(Model::Rule, &Value::read_saved(saved.as_bytes()).unwrap(), Value::read_saved(copy.as_bytes()).unwrap(), Form { since_1970: true, now: 0.0 });
    assert!(copied.get("condition").unwrap().get("later").is_none() && is_narrowed(&copied));
}

#[test]
fn a_removed_field_stays_removed() {
    let saved = rule(PLAIN, r#","notes2":1,"scheduleID":"11111111-1111-4111-8111-111111111111""#);
    assert_eq!(again(Model::Rule, &saved, &rule(PLAIN, "")), rule(PLAIN, r#","notes2":1"#));
}

#[test]
fn a_rule_that_cannot_be_read_is_refused() {
    assert!(meaning(Model::Rule, &rule(PLAIN, "")).is_some());
    for (server, is_read) in [
        (r#"{"kind":"host"}"#, true), (r#"{"kind":"future","value":"x"}"#, true), (r#"{"kind":"future"}"#, true), (r#"{"kind":"network","value":"mars"}"#, true),
        (r#"{"kind":"future","value":1}"#, false), (r#"{"kind":"cidr","value":"nope"}"#, false), (r#"{"kind":"group","value":"nope"}"#, false),
        (r#"{"value":"x"}"#, false), ("null", false), ("7", false),
    ] {
        let text = rule(&format!(r#""port":{{"any":{{}}}},"server":{server}"#), "");
        assert_eq!(meaning(Model::Rule, &text), is_read.then(|| text.clone()), "{server}");
    }
    for port in [r#"{"single":{"_0":65536}}"#, r#"{"single":{}}"#, r#"{"any":{},"single":{"_0":1}}"#, r#"{"any":null}"#, r#""any""#, "{}"] {
        assert_eq!(meaning(Model::Rule, &rule(&format!(r#""port":{port},"server":{{"kind":"any"}}"#), "")), None, "{port}");
    }
}

#[test]
fn a_route_never_reads_as_a_wider_one() {
    let read = |route: &str| {
        let text = meaning(Model::Rule, &rule(PLAIN, &format!(r#","routeVia":{route}"#))).unwrap();
        parsed(&text).get("routeVia").map(Value::write)
    };
    assert_eq!(read(r#"{"kind":"vpn"}"#).unwrap(), r#"{"kind":"vpn"}"#);
    assert_eq!(read(r#"{"kind":"vpn","service":null}"#).unwrap(), r#"{"kind":"vpn"}"#);
    assert_eq!(read(r#"{"host":"h","kind":"endpoint","port":"8"}"#).unwrap(), r#"{"kind":"endpoint"}"#);
    assert_eq!(read(r#"{"host":"h","kind":"endpoint","port":null}"#).unwrap(), r#"{"host":"h","kind":"endpoint"}"#);
    assert_eq!((read("7").unwrap(), read("null")), (r#"{"kind":""}"#.to_owned(), None));
}

#[test]
fn an_old_list_is_read_and_its_key_is_not_written_again() {
    let old = r#"{"etag":"e","feedAuth":{"apiKey":"k","username":"u","x":1},"id":"11111111-1111-4111-8111-11111111111a","later":1,"name":"L","source":{"subscribed":{"url":"https://feodotracker.abuse.ch/blocklist/?download=ipblocklist"}}}"#;
    let read = meaning(Model::Blocklist, old).unwrap();
    assert!(read.contains(r#""source":{"remote":{"url":"https://feodotracker.abuse.ch/downloads/ipblocklist.txt"}}"#), "{read}");
    assert!(read.contains(r#""updatedAt":5"#) && read.contains("11111111111A") && !read.contains("etag") && !read.contains("apiKey"));
    let kept = again(Model::Blocklist, old, &read);
    assert!(kept.contains(r#""feedAuth":{"username":"u","x":1}"#) && kept.contains(r#""later":1"#) && !kept.contains("etag") && !kept.contains("subscribed"), "{kept}");
}

#[test]
fn an_item_of_a_list_keeps_what_it_had() {
    let member = |name: &str, more: &str| format!(r#"{{"identifyBy":"path","letter":"A"{more},"name":"N","path":"/{name}","tileHex":"0"}}"#);
    let group = |members: &[String]| format!(r#"{{"id":"11111111-1111-4111-8111-111111111111","members":[{}],"name":"G"}}"#, members.join(","));
    let saved = group(&[member("a", r#","m":1"#), member("b", r#","m":2"#), member("a", r#","m":3"#)]);
    let new = group(&[member("b", ""), member("c", ""), member("a", ""), member("a", ""), member("a", "")]);
    let kept = group(&[member("b", r#","m":2"#), member("c", ""), member("a", ""), member("a", ""), member("a", "")]);
    assert_eq!(again(Model::AppGroup, &saved, &new), kept);
    assert_eq!(again(Model::AppGroup, &saved, &group(&[member("b", ""), member("a", "")])), group(&[member("b", r#","m":2"#), member("a", "")]));
    assert_eq!(again(Model::AppGroup, &saved, &group(&[member("a", ""), member("b", ""), member("a", "")])), saved);
}

#[test]
fn tags_and_sets_are_put_in_order() {
    let group = |more: &str| meaning(Model::AppGroup, &format!(r#"{{"id":"11111111-1111-4111-8111-111111111111","members":[],"name":"G"{more}}}"#)).unwrap();
    let read = group(r#","category":" Dev\n","tags":["B  b","a","b b",""]"#);
    assert!(read.starts_with(r#"{"category":"Dev","#) && read.ends_with(r#""tags":["b b","a"]}"#), "{read}");
    assert!(!group(r#","category":"","tags":[]"#).contains("tags"));
    let schedule = r#"{"id":"11111111-1111-4111-8111-111111111111","name":"S","weekdays":[7,2.0,2],"windows":[]}"#;
    assert!(meaning(Model::Schedule, schedule).unwrap().contains(r#""weekdays":[2,7]"#));
}

fn left(old: &str, new: &str, part: impl Fn(&str) -> String) -> bool {
    again(Model::Rule, &part(old), &part(new)).contains("onlyBuild")
}

#[test]
fn another_program_or_server_has_nothing_of_the_one_before() {
    let app = |path: &str, name: &str, more: &str| format!(r#"{{"identifyBy":"path","letter":"A","name":"{name}"{more},"path":"{path}","tileHex":"0"}}"#);
    let more = r#","onlyBuild":"77""#;
    let old = format!(r#"{{"app":{},"kind":"app"{more}}}"#, app("/old", "Old", more));
    let in_app = |app: &str| rule(PLAIN, "").replace(r#""app":{"kind":"any"}"#, &format!(r#""app":{app}"#));
    let new = |path: &str, name: &str| format!(r#"{{"app":{},"kind":"app"}}"#, app(path, name, ""));
    assert_eq!(again(Model::Rule, &in_app(&old), &in_app(&new("/old", "Renamed"))).matches("onlyBuild").count(), 2);
    for new in [new("/new", "Old"), r#"{"kind":"any"}"#.to_owned(), r#"{"group":"11111111-1111-4111-8111-111111111111","kind":"group"}"#.to_owned()] {
        assert!(!left(&old, &new, in_app), "{new}");
    }
    let hash = |hash: &str| app("/old", "Old", &format!(r#","pinnedHash":"{hash}""#));
    for (old, new) in [
        (r#"{"developer":{"name":"D","teamID":"A","onlyBuild":1},"kind":"developer"}"#, r#"{"developer":{"name":"D","teamID":"B"},"kind":"developer"}"#),
        (r#"{"kind":"tag","onlyBuild":1,"tag":"a"}"#, r#"{"kind":"tag","tag":"b"}"#),
        (&format!(r#"{{"app":{},"kind":"app","onlyBuild":1}}"#, hash("a")), &format!(r#"{{"app":{},"kind":"app"}}"#, hash("b"))),
    ] {
        assert!(left(old, old, in_app) && !left(old, new, in_app), "{new}");
    }
    let in_condition = |part: &str| rule(&format!("{part},{PLAIN}"), "");
    for (old, new) in [
        (r#""via":{"identifyBy":"path","letter":"A","name":"a","onlyBuild":1,"path":"/a","tileHex":"0"}"#, r#""via":{"identifyBy":"path","letter":"A","name":"a","path":"/b","tileHex":"0"}"#),
        (r#""script":{"onlyBuild":1,"path":"/a","sha256":"0"}"#, r#""script":{"path":"/b","sha256":"0"}"#),
        (r#""script":{"onlyBuild":1,"path":"/a","sha256":"0"}"#, r#""script":{"path":"/a","sha256":"1"}"#),
        (r#""owner":{"user":{"_0":501,"onlyBuild":1}}"#, r#""owner":{"user":{"_0":502}}"#),
        (r#""whileInterface":{"kind":"wifi","onlyBuild":1,"state":"active"}"#, r#""whileInterface":{"kind":"vpn","state":"active"}"#),
    ] {
        assert!(left(old, old, in_condition) && !left(old, new, in_condition), "{new}");
    }
    let in_plain = |part: &str| rule(part, "");
    let kinds = [("cidr", "10.0.0.0/8"), ("cidr", "10.0.0.0/9"), ("host", "a.example"), ("domain", "a.example"), ("network", "local"), ("regex", "a"), ("later", "a"), ("later", "b")];
    for (kind, value) in kinds {
        let server = |kind: &str, value: &str, more: &str| format!(r#""port":{{"any":{{}}}},"server":{{"kind":"{kind}"{more},"value":"{value}"}}"#);
        for (other, another) in kinds {
            let is_left = left(&server(kind, value, r#","onlyBuild":["10.1.0.0/16"]"#), &server(other, another, ""), in_plain);
            assert_eq!(is_left, (kind, value) == (other, another), "{kind} {value} {other} {another}");
        }
    }
    let in_rule = |part: &str| rule(PLAIN, part);
    for (old, new) in [
        (r#","routeVia":{"host":"a","kind":"socks5","onlyBuild":1,"port":1}"#, r#","routeVia":{"host":"b","kind":"socks5","port":1}"#),
        (r#","exitCountry":{"countries":["PL"],"onlyBuild":1,"whenUnknown":"block"}"#, r#","exitCountry":{"countries":["DE"],"whenUnknown":"block"}"#),
        (r#","routeFallback":{"interface":"en0","onlyBuild":1}"#, r#","routeFallback":{"interface":"en1"}"#),
    ] {
        assert!(left(old, old, in_rule) && !left(old, new, in_rule), "{new}");
    }
    assert!(left(r#","routeFallback":{"interface":"en0","onlyBuild":1}"#, r#","routeFallback":{"interface":"en0","maxLossPercent":5}"#, in_rule), "the same route");
}

#[test]
fn another_list_or_address_has_nothing_of_the_one_before() {
    let list = |id: u8, url: &str, more: &str| format!(r#"{{"id":"11111111-1111-4111-8111-11111111111{id}","name":"L","source":{{"remote":{{{more}"url":"https://{url}"}}}},"updatedAt":1}}"#);
    let kept = |id: u8, url: &str| again(Model::Blocklist, &list(1, "a.example", r#""onlyKey":1,"#), &list(id, url, "")).contains("onlyKey");
    assert_eq!((kept(1, "a.example"), kept(1, "b.example"), kept(2, "a.example")), (true, false, false));
    let renamed = GROUP.replace("1111\",\"isE", "1112\",\"isE");
    assert_eq!(again(Model::RuleGroup, &GROUP.replace("\"name\"", "\"later\":1,\"name\""), &renamed), renamed);
}

#[test]
fn limits_hold() {
    let owner = |user: &str| meaning(Model::Rule, &rule(&format!(r#""owner":{{"user":{{"_0":{user}}}}},{PLAIN}"#), "")).is_some();
    assert_eq!((owner("4294967295"), owner("4294967296"), owner("-1")), (true, false, false));
    let ranged = meaning(Model::Rule, &rule(r#""port":{"any":{}},"server":{"kind":"cidr","value":"10.1.2.3/8"}"#, "")).unwrap();
    assert!(ranged.contains(r#""value":"10.0.0.0/8""#), "{ranged}");
    let id = r#""id":"11111111-1111-4111-8111-111111111111""#;
    let tags = |count: usize| (0..count).map(|tag| format!("\"t{tag}\"")).collect::<Vec<_>>().join(",");
    let group = |tags: &str| meaning(Model::AppGroup, &format!(r#"{{{id},"members":[],"name":"G","tags":[{tags}]}}"#)).unwrap();
    assert_eq!(group(&tags(33)), group(&tags(32)));
    assert!(group(&tags(32)).contains("t31"));
    assert!(group("\"e\u{301}\",\"\u{e9}\"").ends_with("\"tags\":[\"e\u{301}\"]}"), "one letter in two spellings");
    let hosts = |length: usize| meaning(Model::HostGroup, &format!(r#"{{"entries":[],{id},"name":"H","patterns":[{{"direction":"inbound","hex":"{}"}}]}}"#, "a".repeat(length))).unwrap();
    assert_eq!(hosts(300), hosts(193));
    assert_ne!(hosts(193), hosts(192));
}

#[test]
fn letters_are_composed() {
    for (text, composed) in [("e\u{301}", "\u{e9}"), ("\u{1100}\u{1161}", "\u{ac00}"), ("a", "a"), ("", ""), ("\u{17c}\0\u{1f600}", "\u{17c}\0\u{1f600}")] {
        assert_eq!(crate::ffi::saved::composed(text), composed);
    }
}

#[test]
fn the_key_of_an_early_list_can_still_be_moved() {
    let key = |auth: &str| early_feed_key(&parsed(&format!(r#"{{"feedAuth":{auth}}}"#))).map(str::to_owned);
    assert_eq!((key(r#"{"apiKey":"k"}"#), key(r#"{"apiKey":""}"#), key("null")), (Some("k".to_owned()), None, None));
}

fn setup(text: &str) -> Value {
    read(Model::Settings, &parsed(text), FORM).unwrap()
}

fn written(settings: &Value, name: &str) -> String {
    settings.get(name).map(Value::write).unwrap_or_default()
}

#[test]
fn every_setting_has_one_place_in_the_table() {
    let names: std::collections::BTreeSet<_> = settings::SETTINGS.iter().map(|setting| setting.field.name).collect();
    assert_eq!(names.len(), settings::SETTINGS.len());
    let standard = setup("{}");
    assert!(standard.members().unwrap().iter().all(|(name, _)| names.contains(name.as_str())));
}

#[test]
fn a_restore_takes_what_travels_and_leaves_what_stays() {
    let file = setup(r#"{"alertTimeout":60,"dnsUpstreamURL":"https://file.example/","openHashToken":"file","learningUntil":7,"vpnKillSwitch":false,"inspectionDropRules":[3,1]}"#);
    let here = setup(r#"{"alertTimeout":30,"dnsUpstreamURL":"https://here.example/","openHashToken":"here","learningUntil":9,"vpnKillSwitch":true,"inspectionDropRules":[2]}"#);
    let of = |settings: &Value| ["alertTimeout", "dnsUpstreamURL", "openHashToken", "learningUntil", "vpnKillSwitch", "inspectionDropRules"].map(|name| written(settings, name));
    let (mine, theirs, restored) = (of(&here), of(&file), of(&restore::restored(&file, &here)));
    assert_eq!(restored, [theirs[0].as_str(), &mine[1], &mine[2], &mine[3], "true", "[1,2,3]"]);
    let everything = of(&restore::everything(&file, &here));
    assert_eq!(everything, [&theirs[0], &theirs[1], &theirs[2], &mine[3], &theirs[4], &theirs[5]].map(String::clone));
    let shared = of(&restore::shared(&here, FORM).unwrap());
    let standard = of(&setup("{}"));
    assert_eq!(shared, [&mine[0], &standard[1], &standard[2], &standard[3], &mine[4], &mine[5]].map(String::clone));
}
