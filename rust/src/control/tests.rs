use super::call::{Call, Problem};
use super::request::Request;
use super::*;

fn call(line: &str) -> Result<Call<'_>, Problem> {
    Call::parse(&line.split(' ').collect::<Vec<_>>())
}

fn request(line: &str) -> Result<Request<'_>, String> {
    request::read(&line.split(' ').collect::<Vec<_>>())
}

#[test]
fn a_command_is_read_with_its_arguments_options_and_json() {
    let read = call("rules list --group Work --json").unwrap();
    assert_eq!((read.path, read.arguments, read.options, read.json), (vec!["rules", "list"], vec![], vec![("group", vec!["Work"])], true));
    let read = call("rules edit abc123 --name=Hello=x --enabled off").unwrap();
    assert_eq!((read.arguments, read.options), (vec!["abc123"], vec![("name", vec!["Hello=x"]), ("enabled", vec!["off"])]));
    assert_eq!(call("log query --host a --since 2h --host b").unwrap().options, [("host", vec!["a", "b"]), ("since", vec!["2h"])]);
    assert_eq!(call("log query --host a --host b").unwrap().option("host"), Some("b"));
    assert_eq!(call("explain --last-denied --app x").unwrap().options, [("last-denied", vec!["on"]), ("app", vec!["x"])]);
    assert_eq!(call("group add --color --json").unwrap_err(), Problem::WrongArguments("engfctl group add <name> [--color <value>] [--json]".into()));
    assert_eq!(call("group add x --color --json").unwrap().options, [("color", vec!["--json"])]);
    assert_eq!(call("group add -- --json").unwrap().arguments, ["--json"]);
    assert_eq!(call("group add -").unwrap().arguments, ["-"]);
}

#[test]
fn what_the_table_does_not_allow_is_refused() {
    let message = |line: &str| call(line).map_or_else(|problem| problem.message(), |_| "accepted".into());
    let usage = "engfctl rules list [--group <value>] [--action <value>] [--text <value>] [--json]";
    assert_eq!(message("nothing here"), "Unknown command.");
    assert_eq!(message("rules show"), "Wrong arguments: engfctl rules show <rule> [--json]");
    assert_eq!(message("rules show a b"), "Wrong arguments: engfctl rules show <rule> [--json]");
    for option in ["--colour", "--file", "--json=x", "--=x", "--Group"] {
        let name = option.trim_start_matches('-').split('=').next().unwrap();
        assert_eq!(message(&format!("rules list {option} x")), format!("Unknown option --{name}: {usage}"));
    }
    assert_eq!(message("rules list --group"), "--group needs a value.");
    assert_eq!(message("rules list --group a --group b"), "--group may be given only once.");
    assert_eq!(message("explain --last --last"), "--last may be given only once.");
    for letter in ['\0', '\u{1}', '\n', '\u{1f}', '\u{7f}', '\u{85}', '\u{9f}'] {
        assert_eq!(message(&format!("rules show a{letter}b")), Problem::TooLong.message(), "{letter:?}");
    }
    let turned = "a\u{202e}b\u{2066}c\u{200f}d\u{61c}e";
    assert_eq!(call(&format!("rules show {turned}")).unwrap().arguments, [turned]);
    assert_eq!(crate::plain::line(turned, 300, true), "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e");
}

#[test]
fn long_and_many_values_are_refused() {
    let at = |length: usize| call(&format!("rules show {}", "é".repeat(length))).is_ok();
    assert!(at(1_024) && !at(1_025));
    let many = |count: usize| call(&format!("log query{}", " --host x".repeat(count))).is_ok();
    assert!(many(64) && !many(65));
    let mixed = |count: usize| call(&format!("log query{} --port 1", " --host x".repeat(count))).is_ok();
    assert!(mixed(63) && !mixed(64));
}

#[test]
fn the_app_checks_what_came_over_the_socket() {
    let checked = |call: &Call| {
        let mut w = Writer::default();
        call.write(&mut w);
        run(2, &w.bytes)
    };
    let refused = |answer: Option<Vec<u8>>| answer.is_none_or(|answer| answer.first() != Some(&0));
    let good = Call { path: vec!["rules", "enable"], arguments: vec!["x"], ..Call::default() };
    let place = catalog::exactly(&["rules", "enable"]).unwrap().0;
    assert_eq!(checked(&good), Some([&[0][..], &u32::try_from(place).unwrap().to_le_bytes()].concat()));
    for bad in [
        Call { path: vec![], ..good.clone() },
        Call { path: vec!["rules"], ..good.clone() },
        Call { path: vec!["rules enable"], ..good.clone() },
        Call { path: vec!["rules", "enable", "x"], ..good.clone() },
        Call { arguments: vec![], ..good.clone() },
        Call { arguments: vec!["x\n"], ..good.clone() },
        Call { options: vec![("evil", vec!["x"])], ..good.clone() },
        Call { path: vec!["rules", "list"], arguments: vec![], options: vec![("group", vec![])], json: false },
        Call { path: vec!["rules", "list"], arguments: vec![], options: vec![("group", vec!["a"]), ("group", vec!["b"])], json: false },
        Call { path: vec!["rules", "list"], arguments: vec![], options: vec![("group", vec!["a", "b"])], json: false },
    ] {
        assert!(refused(checked(&bad)), "{bad:?}");
    }
    let mut w = Writer::default();
    good.write(&mut w);
    w.u8(0);
    assert_eq!(run(2, &w.bytes), None);
}

#[test]
fn the_first_commands_are_requests_of_their_own() {
    for (line, command) in [
        ("status", "status"), ("verify-audit", "verifyAudit"), ("rules list", "rulesList"), ("rules export", "rulesExport"), ("alerts list", "alertsList"),
        ("profile list", "profilesList"), ("group list", "groupsList"), ("log", "log"), ("backup", "backup"), ("settings", "settingsList"), ("capture stop", "captureStop"),
    ] {
        assert_eq!(request(line), Ok(Request { command, ..Request::default() }), "{line}");
    }
    for (line, command) in [
        ("profile use x", "profileUse"), ("group on x", "groupOn"), ("group off x", "groupOff"), ("capture app x", "captureApplication"), ("capture address x", "captureAddress"),
        ("restore x", "restore"),
    ] {
        assert_eq!(request(line), Ok(Request { command, target: Some("x"), ..Request::default() }), "{line}");
    }
    assert_eq!(request("settings set mode deny"), Ok(Request { command: "settingsSet", target: Some("mode"), value: Some("deny"), ..Request::default() }));
    assert_eq!(request("log stream"), Ok(Request { command: "log", is_stream: true, ..Request::default() }));
    assert_eq!(request("log 50000"), Ok(Request { command: "log", count: Some(50_000), ..Request::default() }));
    assert_eq!(request("block a.example --ttl 30d"), Ok(Request { command: "block", target: Some("a.example"), seconds: Some(2_592_000), ..Request::default() }));
    assert_eq!(request("capture app x 3600"), Ok(Request { command: "captureApplication", target: Some("x"), seconds: Some(3_600), ..Request::default() }));
    assert_eq!(request("capture address x 1"), Ok(Request { command: "captureAddress", target: Some("x"), seconds: Some(1), ..Request::default() }));
    for line in ["rules list --json", "status --json", "log query", "group list --json", "settings get", "alerts list --json"] {
        assert!(request(line).is_ok_and(|request| request.command == "operation" && request.call.is_some()), "{line}");
    }
}

#[test]
fn a_wrong_value_of_a_first_command_shows_how_it_is_used() {
    for line in [
        "", "nothing", "log 0", "log -1", "log 50001", "log x", "log 1 2", "block a.example --ttl 31d", "block a.example --ttl 1w", "block a.example --ttl 0m", "block a.example",
        "block local --ttl 1h", "block a.example --for 1h", "capture app x 0", "capture app x 3601", "capture file x", "capture app", "group on", "group on a b", "profile use",
        "restore", "restore a b", "settings set", "settings set a", "settings set a b c", "backup x", "verify-audit x", "mcp",
    ] {
        assert_eq!(request(line), Err(catalog::usage()), "{line}");
    }
    assert_eq!(request("rules show"), Err("Wrong arguments: engfctl rules show <rule> [--json]".into()));
}

#[test]
fn explain_takes_one_way_to_name_a_connection() {
    use explain::Named;
    let named = |line: &'static str| explain::read(&call(line).unwrap()).map_err(|message| message.strip_suffix(explain::USAGE).unwrap().trim_end().to_owned());
    assert_eq!(named("explain --last-denied"), Ok(Named::LastDenied(None)));
    assert_eq!(named("explain --last-denied --app Mail"), Ok(Named::LastDenied(Some("Mail"))));
    assert_eq!(named("explain --last"), Ok(Named::Last));
    assert_eq!(named("explain 12"), Ok(Named::Entry(12)));
    assert_eq!(named("explain --host a.example --app Mail"), Ok(Named::WhatIf { host: "a.example", app: "Mail", port: None, transport: None }));
    assert_eq!(named("explain --host a --app Mail --port 0 --proto UDP"), Ok(Named::WhatIf { host: "a", app: "Mail", port: Some(0), transport: Some(1) }));
    for (line, problem) in [
        ("explain", "Nothing says which connection."), ("explain --app x", "Nothing says which connection."), ("explain --port 1", "Nothing says which connection."),
        ("explain 1 --last", "More than one way to name the connection."), ("explain --last --last-denied", "More than one way to name the connection."),
        ("explain 1 --host a --app b", "More than one way to name the connection."), ("explain --last --app x", "--app does not go with --last."),
        ("explain 1 --app x", "--app does not go with a log entry id."), ("explain 0", "0 is not a log entry id."), ("explain x", "x is not a log entry id."),
        ("explain --last --port 1", "--port and --proto go with --host."), ("explain 1 --proto tcp", "--port and --proto go with --host."),
        ("explain --host a", "--host needs --app, the application the connection is from."), ("explain --host= --app x", "--host is a host name or an address."),
        ("explain --host a\u{a0}b --app x", "--host is a host name or an address."), ("explain --host a --app=", "--host needs --app, the application the connection is from."),
        ("explain --host a --app b --port 65536", "--port is a number from 0 to 65535."), ("explain --host a --app b --proto sctp", "--proto is tcp, udp, quic or icmp."),
    ] {
        assert_eq!(named(line), Err(problem.into()), "{line}");
    }
    let twice = Call { path: vec!["explain"], options: vec![("host", vec!["a", "b"]), ("app", vec!["x"])], ..Call::default() };
    assert_eq!(explain::read(&twice), Err(format!("--host is given more than once. {}", explain::USAGE)));
}

#[test]
fn times_days_and_hours_are_read() {
    let day = 86_400;
    assert_eq!(["1m", "2h", "1d", "24h", "+5m"].map(|text| values::seconds(text, day)), [Some(60), Some(7_200), Some(day), Some(day), Some(300)]);
    assert_eq!(values::seconds("2w", 1_209_600), Some(1_209_600));
    for bad in ["", "m", "5", "0m", "-5m", "25h", "2d", "1w", "5M", "5é", "5 m", "1.5h", "9223372036854775807w", "99999999999999999999m"] {
        assert_eq!(values::seconds(bad, day), None, "{bad}");
    }
    assert_eq!(values::weekdays("sat, mon,Tue,monday"), Some(vec![2, 3, 7]));
    assert_eq!(["", "all", "ALL", " , "].map(values::weekdays), [const { Some(Vec::new()) }; 4]);
    for bad in ["funday", "mon-fri", "mo", "mond", "all,mon", "mon tue"] {
        assert_eq!(values::weekdays(bad), None, "{bad}");
    }
    assert_eq!(values::windows("08:00-17:00, 22:00-6:00"), Some(vec![(480, 1_020), (1_320, 360)]));
    assert_eq!(values::windows("0:00-23:59"), Some(vec![(0, 1_439)]));
    for bad in ["8-17", "08:00-08:00", "24:00-01:00", "01:00-24:00", "08:60-10:00", "08:00-08:60", "08:00", "08:00-09:00-10:00", "008:00-09:00", "08:0-09:00", "08:00:00-09:00"] {
        assert_eq!(values::windows(bad), None, "{bad}");
    }
    let many = |count: usize| values::windows(&vec!["01:00-02:00"; count].join(",")).is_some();
    assert!(many(24) && !many(25));
    assert_eq!(values::list(" a b ,,\tc\u{a0},\nd,\u{200b}"), ["a b", "c", "\nd"]);
}

#[test]
fn a_broken_block_is_no_answer() {
    for question in 1..=u8::MAX {
        for block in [&[1][..], &[255; 9], &[1, 0, 0, 0, 0xff], &[1, 0, 0, 0, 1, 0, 0, 0, 0xff], &[255; 64]] {
            assert!(run(question, block).is_none() || (question, block.len()) == (14, 5), "{question} {block:?}");
        }
    }
    assert!(run(0, &[]).is_some() && run(0, &[0]).is_none());
    assert!((1..=u8::MAX).filter(|question| run(*question, &[]).is_some()).eq([9]));
}

#[test]
fn the_gate_answers_the_app() {
    let ask = |origin: u8, command: &str, call: Option<&Call>, flags: [bool; 4]| {
        let mut w = Writer::default();
        w.u8(origin);
        w.text(command);
        w.optional(call, |w, call| call.write(w));
        flags.iter().for_each(|flag| w.flag(*flag));
        run(8, &w.bytes)
    };
    let refused = |message: &str, is_usage: bool| {
        let mut w = Writer::default();
        refuse(&mut w, message);
        w.flag(is_usage);
        Some(w.bytes)
    };
    let set = call("mode set deny").unwrap();
    assert_eq!(ask(0, "operation", Some(&set), [true, false, false, false]), Some(vec![0]));
    assert_eq!(ask(0, "operation", Some(&set), [false, true, false, false]), refused("Turn on “engfctl may change protection and read history” in eNGF Settings, Privacy & Data", false));
    assert_eq!(ask(0, "operation", Some(&set), [true, false, true, false]), refused("eNGF settings are locked", false));
    assert_eq!(ask(0, "operation", Some(&set), [true, false, true, true]), refused("eNGF is locked", false));
    assert_eq!(ask(1, "operation", Some(&set), [true, false, false, false]), refused("Turn on “AI apps may read and ask for changes (MCP)” in eNGF Settings, Privacy & Data", false));
    assert_eq!(ask(1, "operation", Some(&set), [true; 4]), refused("That is not a command AI apps may use.", true));
    assert_eq!(ask(0, "evil", None, [true, true, false, false]), refused("That is not a command eNGF knows.", true));
    assert_eq!(ask(2, "status", None, [true, true, false, false]), None);
}

#[test]
fn settings_and_things_are_answered() {
    let ask = |question: u8, write: &dyn Fn(&mut Writer)| {
        let mut w = Writer::default();
        write(&mut w);
        run(question, &w.bytes)
    };
    let loosens = |old: i64, new: i64| {
        ask(11, &|w| {
            w.text("show-alerts");
            w.whole(old);
            w.whole(new);
        })
    };
    assert_eq!((loosens(1, 0), loosens(0, 1)), (Some(vec![1]), Some(vec![0])));
    let set = |name: &str, value: &str| ask(10, &|w| w.raw(&[&u32::try_from(name.len()).unwrap().to_le_bytes(), name.as_bytes(), &u32::try_from(value.len()).unwrap().to_le_bytes(), value.as_bytes()].concat()));
    assert_eq!(set("alert-timeout", "30"), Some(vec![0, 30, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!((set("alert-timeout", "9").and_then(|answer| answer.first().copied()), set("evil", "on")), (Some(1), None));
    let found = |named: &[bool]| {
        ask(12, &|w| {
            w.text("Work");
            w.list(named, |w, is_named| {
                w.text("0");
                w.flag(*is_named);
            });
        })
    };
    assert_eq!((found(&[false, true]), found(&[false]), found(&[true, true])), (Some(vec![0, 1, 0, 0, 0]), Some(vec![1]), Some(vec![2])));
}

#[test]
fn swift_learns_which_commands_may_loosen() {
    let answer = run(0, &[]).unwrap();
    let mut r = Reader::new(&answer);
    let loosening = r.list(|r| {
        let path = r.list(text)?.join(" ");
        let (access, _, _, may_loosen) = (r.u8()?, r.bool()?, r.bool()?, r.bool()?);
        Some((path, access, may_loosen))
    }).unwrap();
    assert!(r.is_empty());
    let may = |path: &str| loosening.iter().find(|(name, _, _)| name == path).unwrap().2;
    assert!(may("rules add") && may("blocklist off") && may("risky revert"));
    assert!(!may("status") && !may("log query") && !may("resume"));
    assert!(loosening.iter().all(|(_, access, may)| !may || *access == catalog::Access::Change as u8));
}

#[test]
fn of_two_policies_the_first_is_the_one_in_force() {
    fn answer(old: (Option<u8>, u8), new: (Option<u8>, u8)) -> Option<(Option<u8>, u8, bool)> {
        let mut w = Writer::default();
        for (priority, block) in [old, new] {
            w.optional(priority, Writer::u8);
            w.u8(block);
            (0..3).for_each(|_| w.flag(false));
        }
        let answer = run(15, &w.bytes)?;
        let mut r = Reader::new(&answer);
        let (priority, block) = (r.optional(Reader::u8)?, r.u8()?);
        (0..3).try_for_each(|_| r.bool().map(|_| ()))?;
        let gives_up = r.bool()?;
        r.is_empty().then_some((priority, block, gives_up))
    }
    assert_eq!(answer((None, 0), (Some(1), 0)), Some((None, 0, true)));
    assert_eq!(answer((Some(1), 0), (None, 0)), Some((Some(1), 0, true)));
    assert_eq!(answer((None, 0), (Some(2), 1)), Some((Some(2), 1, false)));
    assert_eq!(answer((Some(2), 1), (None, 0)), Some((Some(2), 1, true)));
    assert!(answer((Some(3), 0), (None, 0)).is_none() && answer((None, 0), (None, 3)).is_none());
}
