use super::*;

fn check(json: &str) -> Result<Policy, Vec<String>> {
    Policy::check(json.as_bytes())
}

#[test]
fn every_key_is_optional() {
    assert_eq!(check("{}"), Ok(Policy::default()));
    assert_eq!(check(r#"{"PayloadUUID": "x", "mcx_version": 1}"#), Ok(Policy::default()));
}

#[test]
fn reads_every_key() {
    let policy = check(r#"{"Mode": "silentDeny", "LockSettings": true, "DisableUninstall": true, "Rules": [
        {"action": "deny", "app": "/usr/bin/curl", "domain": "Example.COM.", "port": "8000-8080", "protocol": "tcp", "name": "No curl"},
        {"action": "allow", "app": "com.tinyspeck.slackmacgap", "team": "BQR82RBBHL", "address": "10.1.2.3/8", "direction": "both"},
        {"action": "allow", "host": "updates.example.org", "port": 443}
    ]}"#).unwrap();
    assert_eq!(policy.mode, Some(Mode::SilentDeny));
    assert!(policy.locks_settings && policy.disables_uninstall);
    assert_eq!(policy.rules.len(), 3);
    assert_eq!(policy.rules[0], ManagedRule {
        denies: true, app: Some("/usr/bin/curl".into()), team: None, server: Server::Domain("example.com".into()), ports: Some((8000, 8080)),
        transport: 1, direction: 0, name: Some("No curl".into()),
    });
    assert_eq!(policy.rules[1].server, Server::Address("10.0.0.0/8".into()));
    assert_eq!(policy.rules[1].direction, 2);
    assert_eq!(policy.rules[1].team.as_deref(), Some("BQR82RBBHL"));
    assert_eq!(policy.rules[2].ports, Some((443, 443)));
}

#[test]
fn one_bad_entry_refuses_everything() {
    for json in [
        r#"{"Mode": "loud"}"#,
        r#"{"LockSettings": 1}"#,
        r#"{"Rule": []}"#,
        r#"{"Rules": {}}"#,
        r#"{"Rules": ["deny"]}"#,
        r#"{"Rules": [{"app": "/bin/x"}]}"#,
        r#"{"Rules": [{"action": "ask"}]}"#,
        r#"{"Rules": [{"action": "deny", "colour": "red"}]}"#,
        r#"{"Rules": [{"action": "deny", "domain": "a.example", "host": "b.example"}]}"#,
        r#"{"Rules": [{"action": "deny", "host": "10.0.0.1"}]}"#,
        r#"{"Rules": [{"action": "deny", "address": "10.0.0.0/33"}]}"#,
        r#"{"Rules": [{"action": "deny", "port": 0}]}"#,
        r#"{"Rules": [{"action": "deny", "port": 70000}]}"#,
        r#"{"Rules": [{"action": "deny", "port": "90-80"}]}"#,
        r#"{"Rules": [{"action": "deny", "port": 1.5}]}"#,
        r#"{"Rules": [{"action": "deny", "port": 22, "protocol": "icmp"}]}"#,
        r#"{"Rules": [{"action": "deny", "app": "curl"}]}"#,
        r#"{"Rules": [{"action": "deny", "app": "/usr/../bin/curl"}]}"#,
        r#"{"Rules": [{"action": "deny", "direction": "up"}]}"#,
        r#"{"Rules": [{"action": "deny", "team": "BQR82RBBHL"}]}"#,
        r#"{"Rules": [{"action": "deny", "app": "/bin/x", "team": "BQR82RBBHL"}]}"#,
        r#"{"Rules": [{"action": "deny", "app": "com.example.x", "team": "short"}]}"#,
        r#"{"Rules": [{"action": "deny"}, {"action": "deny", "protocol": "sctp"}]}"#,
        "[]",
        "not json",
    ] {
        assert!(check(json).is_err(), "{json}");
    }
}

#[test]
fn the_reason_names_the_rule_and_counts_the_rest() {
    let many = format!(r#"{{"Rules": [{}]}}"#, [r#"{"action": "nope"}"#; 7].join(","));
    let answer = answer(many.as_bytes());
    assert_eq!(answer.first(), Some(&1));
    let text = String::from_utf8_lossy(answer.get(5..).unwrap()).into_owned();
    assert!(text.starts_with("rule 1: action must be allow or deny") && text.ends_with("and 2 more"), "{text}");
}

#[test]
fn too_many_rules_are_refused() {
    let many = format!(r#"{{"Rules": [{}]}}"#, vec![r#"{"action": "deny"}"#; MAXIMUM_RULES + 1].join(","));
    assert!(check(&many).is_err());
}

fn saved(members: &str, condition: &str) -> String {
    let mut fields = vec![
        ("id", r#""A""#), ("name", r#""""#), ("notes", r#""n""#), ("action", r#""deny""#), ("isEnabled", "true"), ("createdAt", "1.5"), ("matchCount", "3"),
        ("lifetime", r#"{"kind":"forever"}"#), ("groupID", r#""G""#), ("sortOrder", "0"), ("isPriority", "true"), ("isUnapproved", "true"),
    ];
    let mut conditions = vec![
        ("app", r#"{"kind":"any"}"#), ("server", r#"{"kind":"any"}"#), ("port", r#"{"any":{}}"#), ("transport", r#""any""#), ("direction", r#""outgoing""#),
        ("interface", r#"{"kind":"any"}"#), ("geo", r#"{"any":{}}"#), ("verifiedOnly", "false"),
    ];
    fn put<'a>(fields: &mut Vec<(&'a str, &'a str)>, changed: &'a str) {
        for (name, value) in changed.split(" ; ").filter_map(|member| member.split_once('=')) {
            fields.retain(|(field, _)| *field != name);
            fields.push((name, value));
        }
    }
    put(&mut fields, members);
    put(&mut conditions, condition);
    let object = |fields: &[(&str, &str)]| format!("{{{}}}", fields.iter().map(|(name, value)| format!("\"{name}\":{value}")).collect::<Vec<_>>().join(","));
    let condition = object(&conditions);
    fields.push(("condition", &condition));
    object(&fields)
}

fn carried(members: &str, condition: &str) -> Option<ManagedRule> {
    let (policy, left_out) = carried::carried(format!("[{}]", saved(members, condition)).as_bytes()).unwrap();
    assert_eq!(policy.rules.len() + left_out, 1);
    policy.rules.into_iter().next()
}

#[test]
fn a_profile_carries_what_it_has_keys_for() {
    let plain = ManagedRule { denies: true, app: None, team: None, server: Server::Any, ports: None, transport: 0, direction: 0, name: None };
    assert_eq!(carried("", ""), Some(plain.clone()));
    let made = carried(
        r#"name="N\no" ; action="allow" ; isAutomaticBlock=true ; machineID="M" ; vpn=null"#,
        r#"app={"kind":"app","app":{"identifyBy":"signature","bundleID":"com.example.x","teamID":"BQR82RBBHL","path":"/x"}} ; server={"kind":"domain","value":"Example.COM."} ; port={"range":{"_0":90,"_1":80}} ; transport="tcp" ; direction="both""#,
    );
    assert_eq!(made, Some(ManagedRule {
        denies: false, app: Some("com.example.x".into()), team: Some("BQR82RBBHL".into()), server: Server::Domain("example.com".into()), ports: Some((80, 90)),
        transport: 1, direction: 2, name: Some("No".into()),
    }));
    let path = |path: &str, more: &str| carried("", &format!(r#"app={{"kind":"app","app":{{"identifyBy":"path","path":"{path}"{more}}}}}"#)).and_then(|rule| rule.app);
    assert_eq!(path("/usr/bin/x", ""), Some("/usr/bin/x".into()));
    assert_eq!(path("/usr/a*b/x", r#","pinnedHash":null"#), Some("/usr/a*b/x".into()));
    for (bad, more) in [("/opt/*/x", ""), ("/opt/*", ""), ("com.example.x", ""), ("/usr/bin/x", r#","pinnedHash":"aa""#)] {
        assert_eq!(path(bad, more), None, "{bad}");
    }
    let server = |kind: &str, value: &str| carried("", &format!(r#"server={{"kind":"{kind}","value":"{value}"}}"#)).map(|rule| rule.server);
    assert_eq!((server("cidr", "10.1.0.0/16"), server("host", "a.example")), (Some(Server::Address("10.1.0.0/16".into())), Some(Server::Host("a.example".into()))));
    assert_eq!(carried("", r#"port={"single":{"_0":443}}"#).unwrap().ports, Some((443, 443)));
    assert_eq!(carried(&format!("name=\"{}\"", "é".repeat(300)), "").unwrap().name.unwrap().chars().count(), MAXIMUM_NAME);
}

#[test]
fn a_rule_with_anything_else_is_left_out() {
    for member in [
        r#"action="ask""#, r#"lifetime={"kind":"until","until":5}"#, r#"lifetime={"kind":"untilQuit"}"#, r#"scheduleID="S""#, r#"sectionScheduleID="S""#, r#"scheduledAction="allow""#,
        "coversHelpers=true", "blocksUnlessAllowed=true", "extras={}", r#"exceptionForBlocklistID="B""#, r#"vpn="required""#, "exitCountry={}", "routeVia={}", r#"routeIfUnavailable="block""#,
        "routeFallback={}", r#"serviceClass="background""#, "ofLaterVersion=1", "name=null", "condition2=[]",
    ] {
        assert_eq!(carried(member, ""), None, "{member}");
    }
    for condition in [
        r#"interface={"kind":"wifi"}"#, r#"geo={"countries":{"_0":["PL"]}}"#, "via={}", "viaAnyDepth=true", "script={}", "owner={}", "whileInterface={}", "verifiedOnly=true", "ofLaterVersion=1",
        r#"app={"kind":"group","group":"G"}"#, r#"app={"kind":"appleServices"}"#, r#"app={"kind":"app","app":{"identifyBy":"signature","bundleID":"com.example.x"}}"#,
        r#"app={"kind":"app","app":{"identifyBy":"signature","bundleID":"com.example.x","teamID":""}}"#, r#"app={"kind":"app","app":{"identifyBy":"other","path":"/x"}}"#,
        r#"server={"kind":"group","value":"G"}"#, r#"server={"kind":"regex","value":"a"}"#, r#"server={"kind":"host","value":"10.0.0.1"}"#, r#"server={"kind":"host"}"#,
        r#"port={"group":{"_0":"G"}}"#, r#"port={"single":{"_0":0}}"#, r#"port={"single":{"_0":70000}}"#, r#"transport="sctp""#, r#"direction="up""#,
        r#"transport="icmp" ; port={"single":{"_0":1}}"#,
        r#"app={"kind":"any","later":1}"#, r#"app={"kind":"app","later":1,"app":{"identifyBy":"path","path":"/x"}}"#, r#"app={"kind":"app","app":{"identifyBy":"path","path":"/x","later":1}}"#,
        r#"server={"kind":"any","later":1}"#, r#"server={"kind":"host","value":"a.example","later":1}"#, r#"port={"any":{},"later":1}"#, r#"port={"any":{"later":1}}"#,
        r#"port={"single":{"_0":1},"later":1}"#, r#"port={"single":{"_0":1,"later":1}}"#, r#"port={"range":{"_0":1,"_1":2,"later":1}}"#, r#"port={"any":1}"#,
        r#"interface={"kind":"any","later":1}"#, r#"geo={"any":{},"later":1}"#,
    ] {
        assert_eq!(carried("", condition), None, "{condition}");
    }
}

#[test]
fn a_profile_holds_so_many_rules() {
    let list = |count: usize| format!("[{}]", vec![saved("", ""); count].join(","));
    let (policy, left_out) = carried::carried(list(MAXIMUM_RULES + 3).as_bytes()).unwrap();
    assert_eq!((policy.rules.len(), left_out), (MAXIMUM_RULES, 3));
    assert!(carried::carried(b"{}").is_none() && carried::carried(b"[").is_none());
    assert_eq!(carried::carried(b"[1, null, {}]").unwrap(), (Policy::default(), 3));
}

#[test]
fn only_a_file_that_stays_away_releases_the_settings() {
    use hold::{next, Next, Reading::*};
    assert_eq!(next(true, None, Absent, 100.0), Next::Wait(100.0));
    assert_eq!(next(true, Some(100.0), Absent, 114.9), Next::Wait(100.0));
    assert_eq!(next(true, Some(100.0), Absent, 115.0), Next::Release);
    assert_eq!(next(true, Some(100.0), Absent, 50.0), Next::Wait(100.0), "a clock that was set back releases nothing");
    assert_eq!(next(false, Some(0.0), Absent, 100.0), Next::Keep);
    for in_force in [true, false] {
        assert_eq!(next(in_force, Some(0.0), Refused, 100.0), Next::Keep);
        assert_eq!(next(in_force, Some(0.0), Valid, 100.0), Next::Take);
    }
}

#[derive(Clone, Copy)]
enum Given {
    Other,
    Text(&'static str),
    Number(f64),
}

fn sound(definition: &[(&str, Given)]) -> bool {
    let mut w = Writer::default();
    w.list(definition, |w, (key, value)| {
        w.text(key);
        match value {
            Given::Other => w.u8(0),
            Given::Text(text) => {
                w.u8(1);
                w.text(text);
            }
            Given::Number(number) => {
                w.u8(2);
                w.real(*number);
            }
        }
    });
    let is_sound = hold::is_sound(&w.bytes);
    w.u8(0);
    assert!(!hold::is_sound(&w.bytes), "more than the list");
    is_sound
}

#[test]
fn only_the_strict_right_lifts_the_lock() {
    use Given::{Number, Other, Text};
    let strict = [("class", Text("user")), ("group", Text("admin")), ("authenticate-user", Number(1.0)), ("timeout", Number(0.0))];
    let with = |key: &'static str, value: Given| {
        let mut changed: Vec<_> = strict.iter().copied().filter(|(name, _)| *name != key).collect();
        changed.push((key, value));
        sound(&changed)
    };
    assert!(sound(&strict) && !sound(&[]) && !hold::is_sound(&[1]));
    for index in 0..strict.len() {
        let mut less = strict.to_vec();
        let twice = [&strict[..], &strict[index..=index]].concat();
        less.remove(index);
        assert!(!sound(&less) && !sound(&twice), "{}", strict[index].0);
    }
    for (key, value) in [("class", Text("allow")), ("group", Text("staff")), ("authenticate-user", Number(0.0)), ("timeout", Number(300.0)), ("timeout", Text("0")), ("class", Other)] {
        assert!(!with(key, value), "{key}");
    }
    for key in ["shared", "allow-root", "session-owner"] {
        assert!(with(key, Number(0.0)) && !with(key, Number(1.0)) && !with(key, Other), "{key}");
    }
    for key in ["created", "modified", "identifier", "requirement", "default-prompt", "tries", "version"] {
        assert!(with(key, Other) && with(key, Number(5.0)), "{key}");
    }
    for key in ["entitled", "entitled-group", "vpn-entitled-group", "mechanisms", "rule", "unknown", "Class", ""] {
        assert!(!with(key, Number(0.0)) && !with(key, Other), "{key}");
    }
}

#[test]
fn a_policy_file_only_adds_and_names_the_rest() {
    use policy_file::PolicyFile;
    let file = PolicyFile::read(br#"{"PayloadType":"x","BlocklistURLs":["https://a.example/l","HTTPS://b.example","http://c.example","https://","https:///x","https://a b","ftp://d","x"],
        "DefaultMode":"silentDeny","AutoLockdownOnCritical":true,"DNSBlockedSuffixes":["Ads.Example.","com","com.","-a.example"],"SyslogTarget":"evil.example"}"#).unwrap();
    assert_eq!(file.lists, ["https://a.example/l", "HTTPS://b.example"]);
    assert_eq!((file.mode, file.locks_down, file.blocked), (Some(Mode::SilentDeny), true, vec!["ads.example".to_owned()]));
    assert_eq!(file.ignored, ["http://c.example", "https://", "https:///x", "https://a b", "ftp://d", "x", "com", "com.", "-a.example", "SyslogTarget"]);
    let odd = PolicyFile::read(br#"{"BlocklistURLs":["https://a.example",1],"DefaultMode":"loud","AutoLockdownOnCritical":"yes","DNSBlockedSuffixes":null}"#).unwrap();
    assert_eq!(odd, PolicyFile { ignored: ["BlocklistURLs", "DefaultMode", "AutoLockdownOnCritical", "DNSBlockedSuffixes"].map(String::from).into(), ..Default::default() });
    let on = |value: &str| PolicyFile::read(format!(r#"{{"AutoLockdownOnCritical":{value}}}"#).as_bytes()).unwrap();
    assert!(on("1").locks_down && !on("0").locks_down && on("0").ignored.is_empty() && on("2").ignored.len() == 1);
    assert!(PolicyFile::read(b"[]").is_none() && PolicyFile::read(b"").is_none());
}

#[test]
fn every_mode_is_read_as_itself() {
    for (word, mode, number) in [("alert", Mode::Alert, 1), ("silentAllow", Mode::SilentAllow, 2), ("silentDeny", Mode::SilentDeny, 3)] {
        let policy = check(&format!(r#"{{"Mode": "{word}"}}"#)).unwrap();
        assert_eq!((policy.mode, policy.write()[1]), (Some(mode), number), "{word}");
        let file = policy_file::PolicyFile::read(format!(r#"{{"DefaultMode": "{word}"}}"#).as_bytes()).unwrap();
        assert_eq!((file.mode, file.write()[4]), (Some(mode), number), "{word}");
    }
}

#[test]
fn a_payload_has_at_most_a_megabyte() {
    let sized = |length: usize| {
        let empty = r#"{"PayloadX":""}"#;
        format!(r#"{{"PayloadX":"{}"}}"#, "x".repeat(length - empty.len()))
    };
    assert_eq!((sized(1 << 20).len(), check(&sized(1 << 20))), (1 << 20, Ok(Policy::default())));
    assert_eq!(check(&sized((1 << 20) + 1)), Err(vec!["the managed settings are larger than 1 MB".to_owned()]));
}

#[test]
fn a_refused_file_is_read_again_once_a_minute() {
    for (after, is_read) in [(0.0, false), (59.9, false), (60.0, true), (3_600.0, true), (-1.0, true), (f64::NAN, true)] {
        assert_eq!(hold::is_retried(1_000.0, 1_000.0 + after), is_read, "{after}");
    }
}
