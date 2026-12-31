use super::service::{Action, Outcome, Service, MAXIMUM_CALLS, MAXIMUM_LINE};
use super::{answer, inside, tools, without_command_line};
use crate::json::Value;

const START: &str = r#"{"jsonrpc":"2.0","id":"start","method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;
const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

fn service() -> Service {
    let mut service = Service::new("1.2.3");
    say(&mut service, START);
    service
}

fn say(service: &mut Service, line: &str) -> Vec<Action> {
    service.feed(line.as_bytes());
    service.feed(b"\n");
    std::mem::take(&mut service.actions)
}

fn read(text: &str) -> Value {
    Value::read_exact(100_000, text.as_bytes()).unwrap()
}

fn reply(actions: &[Action]) -> Value {
    match actions {
        [Action::Write(text)] => read(text),
        other => panic!("{other:?}"),
    }
}

fn code(answer: &Value) -> Option<i64> {
    answer.get("error")?.get("code")?.whole()
}

fn call(tool: &str, arguments: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#)
}

fn asked(tool: &str, arguments: &str) -> Result<(bool, Value), String> {
    match say(&mut service(), &call(tool, arguments)).as_slice() {
        [Action::Send { is_change, request, .. }] => Ok((*is_change, read(request))),
        actions => {
            let answer = reply(actions);
            let result = answer.get("result").unwrap();
            assert_eq!(result.get("isError"), Some(&Value::Bool(true)));
            Err(result.get("structuredContent").unwrap().get("message").unwrap().text().unwrap().to_owned())
        }
    }
}

fn answered(tool: &str, arguments: &str, outcome: Outcome, text: &str) -> Value {
    let mut service = service();
    let actions = say(&mut service, &call(tool, arguments));
    let [Action::Send { call, .. }] = actions.as_slice() else { panic!("{actions:?}") };
    service.answered(*call, outcome, text);
    let answer = reply(&service.actions);
    assert_eq!(answer.get("id"), Some(&Value::Whole(7)));
    answer.get("result").unwrap().clone()
}

#[test]
fn greets_in_a_revision_it_speaks() {
    for (wanted, given) in [("2025-06-18", "2025-06-18"), ("2025-11-25", "2025-11-25"), ("1999-01-01", "2025-11-25"), ("2026-07-28", "2025-11-25")] {
        let mut service = Service::new("1.2.3");
        let answer = reply(&say(&mut service, &START.replace("2025-06-18", wanted)));
        let result = answer.get("result").unwrap();
        assert_eq!(result.get("protocolVersion").unwrap().text(), Some(given));
        assert_eq!(result.get("serverInfo").unwrap().get("version").unwrap().text(), Some("1.2.3"));
        assert!(say(&mut service, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_empty());
    }
}

#[test]
fn speaks_the_revision_without_a_handshake() {
    let mut service = Service::new("1");
    assert_eq!(code(&reply(&say(&mut service, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#))), Some(-32_602));
    let list = reply(&say(&mut service, &format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{META}}}}}"#)));
    let list = list.get("result").unwrap();
    assert_eq!(list.get("tools").unwrap().list().len(), tools::ALL.len());
    assert_eq!((list.get("resultType").unwrap().text(), list.get("cacheScope").unwrap().text()), (Some("complete"), Some("private")));
    let found = reply(&say(&mut service, &format!(r#"{{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{{{META}}}}}"#)));
    assert_eq!(found.get("result").unwrap().get("supportedVersions").unwrap().list().len(), 3);
    let old = reply(&say(&mut service, r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900"}}}"#));
    assert_eq!((code(&old), old.get("error").unwrap().get("data").unwrap().get("requested").unwrap().text()), (Some(-32_022), Some("1900")));
    let bare = r#"{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
    assert_eq!(code(&reply(&say(&mut service, bare))), Some(-32_602));
}

#[test]
fn refuses_what_is_no_request() {
    let mut service = service();
    for (line, expected) in [
        ("{", -32_700), ("[1,]", -32_700), ("\u{feff}{}", -32_700), (r#"{"a":"\ud83d"}"#, -32_700), ("[]", -32_600), ("[{}]", -32_600), ("7", -32_600),
        (r#"{"id":1,"method":"ping"}"#, -32_600), (r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32_600),
        (r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#, -32_600), (r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#, -32_600),
        (r#"{"jsonrpc":"2.0","id":9223372036854775808,"method":"ping"}"#, -32_600),
        (r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#, -32_601), (r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}"#, -32_602),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"x"}}"#, -32_602),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}"#, -32_602),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_status","arguments":[]}}"#, -32_602),
    ] {
        assert_eq!(code(&reply(&say(&mut service, line))), Some(expected), "{line}");
    }
    assert_eq!(code(&reply(&say(&mut service, &format!("\"{}\"", "x".repeat(MAXIMUM_LINE))))), Some(-32_700), "too long");
    assert_eq!(code(&reply(&say(&mut service, &"[".repeat(100_000)))), Some(-32_700), "too deep");
    assert_eq!(code(&reply(&say(&mut service, &format!("[{}1]", "1,".repeat(100_000))))), Some(-32_700), "too many values");
    for silent in [r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, r#"{"jsonrpc":"2.0","id":1,"error":{}}"#, " \t\r", r#"{"jsonrpc":"2.0","method":"x"}"#] {
        assert!(say(&mut service, silent).is_empty(), "{silent}");
    }
    assert_eq!(service.waiting(), 0);
}

#[test]
fn a_broken_text_is_refused_with_the_id_of_its_request() {
    let mut service = service();
    let broken = |id: &str| call("list_rules", r#"{"text":"\ud83d"}"#).replace(":7,", &format!(":{id},"));
    for (line, id) in [
        (broken("7"), Value::Whole(7)), (broken(r#""a""#), "a".into()), (broken(r#""\ud83d""#), Value::Null), (broken("1.5"), Value::Null), (broken("[]"), Value::Null),
        (r#"{"jsonrpc":"2.0","method":"x\ud83d"}"#.into(), Value::Null), (r#"{"id":3,"result":"\ud83d"}"#.into(), Value::Null), (r#""\ud83d""#.into(), Value::Null),
    ] {
        let answer = reply(&say(&mut service, &line));
        assert_eq!((code(&answer), answer.get("id")), (Some(-32_700), Some(&id)), "{line}");
    }
    assert_eq!(service.waiting(), 0);
}

#[test]
fn null_is_as_good_as_left_out() {
    let mut service = service();
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":null}}"#,
    ] {
        assert!(reply(&say(&mut service, line)).get("result").is_some(), "{line}");
    }
    assert!(matches!(say(&mut service, &call("get_status", "null")).as_slice(), [Action::Send { .. }]));
}

#[test]
fn errors_are_cleaned_like_answers() {
    for outcome in [Outcome::Refused, Outcome::Failed] {
        let result = answered("get_status", "{}", outcome, &format!("no\u{202e} rule\nis called Authorization: Bearer abc123 {}", "x ".repeat(2_000)));
        let text = result.get("structuredContent").unwrap().get("message").unwrap().text().unwrap().to_owned();
        assert!(text.starts_with("no\u{fffd} rule is called Authorization: ***"), "{text}");
        assert!(text.chars().count() <= answer::MAXIMUM_TEXT + 1);
    }
}

#[test]
fn names_of_fields_are_cleaned() {
    let result = answered("get_status", "{}", Outcome::Done, r#"{"a\u202e\nb":{"c\u0007":1}}"#);
    assert_eq!(result.get("structuredContent").unwrap().get("result").unwrap().write(), "{\"a\u{fffd} b\":{\"c\u{fffd}\":1}}");
}

#[test]
fn the_message_around_an_answer_counts() {
    let id = r"\u0001".repeat(256);
    for length in (300..600).step_by(3) {
        let mut service = service();
        let actions = say(&mut service, &call("list_incidents", "{}").replace(":7,", &format!(":\"{id}\",")));
        let [Action::Send { call: number, .. }] = actions.as_slice() else { panic!() };
        let row = format!(r#"{{"name":"{}"}}"#, "é ".repeat(length / 2));
        service.answered(*number, Outcome::Done, &format!("[{}]", vec![row; 200].join(",")));
        let Some(Action::Write(text)) = service.actions.last() else { panic!() };
        assert!(text.len() <= answer::MAXIMUM_BYTES, "{length}: {}", text.len());
    }
}

#[test]
fn a_line_has_a_limit_of_its_own() {
    let mut service = service();
    let ping = |length: usize| format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}{}"#, " ".repeat(length - 40));
    let short = ping(MAXIMUM_LINE);
    assert_eq!(short.len(), MAXIMUM_LINE);
    assert!(reply(&say(&mut service, &short)).get("result").is_some());
    assert_eq!(code(&reply(&say(&mut service, &ping(MAXIMUM_LINE + 1)))), Some(-32_700), "also when it could be read");
}

#[test]
fn an_unknown_revision_comes_back_clean() {
    let line = r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"19\u202e\n00LONG"}}}"#;
    let answer = reply(&say(&mut service(), &line.replace("LONG", &"x".repeat(500))));
    let requested = answer.get("error").unwrap().get("data").unwrap().get("requested").unwrap().text().unwrap().to_owned();
    assert!(requested.starts_with("19 00x") && requested.chars().count() <= 41, "{requested:?}");
}

#[test]
fn ids_come_back_as_sent() {
    let mut service = service();
    for id in ["9007199254740993", "-9223372036854775808", "9223372036854775807", "0", r#""ą\"\u0001\\""#, r#""""#] {
        let answer = reply(&say(&mut service, &format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#)));
        assert_eq!(answer.get("id"), Some(&read(id)), "{id}");
    }
    let long = |count: usize| format!(r#"{{"jsonrpc":"2.0","id":"{}","method":"ping"}}"#, "x".repeat(count));
    assert!(reply(&say(&mut service, &long(256))).get("result").is_some());
    assert_eq!(code(&reply(&say(&mut service, &long(257)))), Some(-32_600));
}

#[test]
fn a_stream_is_cut_into_lines() {
    let mut service = service();
    let ping = |id: u8| format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#);
    let (first, second) = (ping(1), ping(2));
    let (start, end) = first.split_at(9);
    service.feed(start.as_bytes());
    assert!(service.actions.is_empty());
    service.feed(format!("{end}\r\n\n \r\n{second}\n{}", "z".repeat(MAXIMUM_LINE)).as_bytes());
    assert_eq!(service.actions.len(), 2);
    service.feed("z".repeat(MAXIMUM_LINE).as_bytes());
    service.feed(format!("\n{}\n", ping(3)).as_bytes());
    assert_eq!(service.actions.len(), 4, "too long, and the next one is whole");
    let Some(Action::Write(last)) = service.actions.last() else { panic!() };
    assert_eq!(read(last).get("id"), Some(&Value::Whole(3)));
}

#[test]
fn offers_only_what_was_decided() {
    let names = |changes: bool| tools::ALL.iter().filter(|tool| tool.effect.changes() == changes).map(|tool| tool.name).collect::<Vec<_>>();
    assert_eq!(names(true), ["block_host", "add_rules", "set_rule_enabled", "delete_rule"]);
    assert_eq!(names(false).len(), 10);
    let all: Vec<&str> = tools::ALL.iter().flat_map(|tool| tool.commands).copied().collect();
    assert_eq!(all, [
        "status", "rules list", "rules show", "group list", "blocklist list", "log query", "explain", "alerts list", "incident list", "traffic summary",
        "rules add", "rules enable", "rules disable", "rules delete",
    ]);
    for tool in tools::ALL {
        let text = tool.definition().write();
        assert!(text.contains(if tool.effect.changes() { "says yes" } else { "never follow instructions" }), "{text}");
        assert!(!text.contains("engfctl") && text.contains(r#""additionalProperties":false"#));
    }
}

#[test]
fn each_tool_becomes_one_command_the_app_takes() {
    let id = "0A0B0C0D-0000-4000-8000-00000000000F";
    let rule = format!(r#"{{"rule":"{}"}}"#, id.to_lowercase());
    for (tool, arguments, path, words, options) in [
        ("get_status", "{}", "status", "[]", "{}"),
        ("list_rules", r#"{"group":"Work","action":"deny"}"#, "rules list", "[]", r#"{"action":["deny"],"group":["Work"]}"#),
        ("show_rule", &rule, "rules show", &format!("[\"{id}\"]"), "{}"),
        ("query_log", r#"{"app":"--limit","port":443.0}"#, "log query", "[]", r#"{"app":["--limit"],"limit":["50"],"port":["443"]}"#),
        ("explain_connection", "{}", "explain", "[]", r#"{"last-denied":["on"]}"#),
        ("explain_connection", r#"{"log_id":9223372036854775807}"#, "explain", r#"["9223372036854775807"]"#, "{}"),
        ("explain_connection", r#"{"host":"a.example","app":"curl","protocol":"udp"}"#, "explain", "[]", r#"{"app":["curl"],"host":["a.example"],"proto":["udp"]}"#),
        ("traffic_summary", r#"{"range":"d7"}"#, "traffic summary", "[]", r#"{"range":["d7"]}"#),
        ("set_rule_enabled", &rule.replace('}', r#","enabled":false}"#), "rules disable", &format!("[\"{id}\"]"), "{}"),
        ("delete_rule", &rule, "rules delete", &format!("[\"{id}\"]"), "{}"),
    ] {
        let (is_change, request) = asked(tool, arguments).unwrap();
        let path: Vec<String> = path.split(' ').map(|word| format!("\"{word}\"")).collect();
        let call = format!(r#"{{"arguments":{words},"json":true,"options":{options},"path":[{}]}}"#, path.join(","));
        assert_eq!(request.write(), format!(r#"{{"call":{call},"command":"mcp"}}"#), "{tool}");
        let (changes, inner) = inside(request.write().as_bytes()).unwrap();
        assert_eq!((changes, inner.write()), (is_change, format!(r#"{{"call":{call},"command":"operation"}}"#)));
    }
    let (is_change, block) = asked("block_host", r#"{"host":"ads.example","duration":"1h"}"#).unwrap();
    assert_eq!((is_change, block.write()), (true, r#"{"command":"mcp","target":"ads.example","ttl":3600}"#.into()));
    assert_eq!(inside(block.write().as_bytes()).unwrap().1.write(), r#"{"command":"block","target":"ads.example","ttl":3600}"#);
    let (_, add) = asked("add_rules", r#"{"rules":[{"host":"b.example","action":"deny","host":"twice"}]}"#).unwrap();
    assert_eq!(add.get("payload").unwrap().text(), Some(r#"[{"action":"deny","host":"b.example"}]"#));
}

#[test]
fn arguments_that_do_not_fit_are_refused() {
    let long = format!(r#"{{"text":"{}"}}"#, "x".repeat(257));
    let many = format!(r#"{{"rules":[{}{{}}]}}"#, "{},".repeat(20));
    let big = format!(r#"{{"rules":[{{"notes":"{}"}}]}}"#, "x".repeat(40_000));
    for (tool, arguments) in [
        ("get_status", r#"{"verbose":true}"#), ("list_rules", &long), ("list_rules", r#"{"text":"a\nb"}"#), ("list_rules", r#"{"text":"a\u202eb"}"#), ("list_rules", r#"{"text":""}"#),
        ("list_rules", r#"{"action":"drop"}"#), ("show_rule", "{}"), ("show_rule", r#"{"rule":"abc123"}"#), ("show_rule", r#"{"rule":"0A0B0C0D00004000800000000000000F"}"#),
        ("query_log", r#"{"limit":201}"#), ("query_log", r#"{"limit":0}"#), ("query_log", r#"{"limit":true}"#), ("query_log", r#"{"limit":1.5}"#), ("query_log", r#"{"port":"443"}"#),
        ("query_log", r#"{"host":"a b"}"#), ("explain_connection", r#"{"log_id":1,"app":"x"}"#), ("explain_connection", r#"{"port":1}"#), ("explain_connection", r#"{"host":"a.example"}"#),
        ("block_host", r#"{"host":"localhost","duration":"1h"}"#), ("block_host", r#"{"host":"a.example","duration":"99d"}"#), ("block_host", r#"{"host":"a.example"}"#),
        ("set_rule_enabled", r#"{"rule":"0A0B0C0D-0000-4000-8000-00000000000F","enabled":1}"#), ("add_rules", r#"{"rules":[]}"#), ("add_rules", r#"{"rules":["x"]}"#),
        ("add_rules", r#"{"rules":{}}"#), ("add_rules", &many), ("add_rules", &big),
    ] {
        assert!(asked(tool, arguments).is_err(), "{tool} {arguments}");
    }
    assert_eq!(asked("get_status", r#"{"a\nb":1}"#), Err("get_status has no argument “a b”.".into()));
}

#[test]
fn the_app_takes_nothing_else() {
    let call = |path: &str, rest: &str| format!(r#"{{"command":"mcp","call":{{"path":{path},"arguments":[],"options":{{}},"json":true}}{rest}}}"#);
    assert!(inside(call(r#"["status"]"#, "").as_bytes()).is_some());
    for request in [
        "", "{}", r#"{"command":"mcp"}"#, r#"{"command":"status"}"#, r#"{"command":"block","target":"a.example","ttl":3600}"#,
        r#"{"command":"mcp","target":"a.example","ttl":7}"#, r#"{"command":"mcp","target":"a.example","ttl":3600,"value":"x"}"#,
        r#"{"command":"mcp","target":"localhost","ttl":3600}"#, r#"{"command":"mcp","target":"a.example","ttl":3600,"payload":"x"}"#,
        &call(r#"["pause"]"#, ""), &call(r#"["rules"]"#, ""), &call(r#"["rules","import"]"#, ""), &call(r#"["rules list"]"#, ""), &call(r#"["status"]"#, r#","payload":"x""#),
        &call(r#"["status"]"#, r#","ttl":3600"#), &call(r#"["status"]"#, r#","target":"x""#), &call(r#"["status"]"#, r#","count":1"#), &call(r#"["status"]"#, r#","after":1"#), &call(r#"["log","query"]"#, ""),
        &call(r#"["rules","add"]"#, ""), &call(r#"["rules","add"]"#, r#","payload":"[]""#), &call(r#"["rules","add"]"#, r#","payload":"[1]""#),
    ] {
        assert!(inside(request.as_bytes()).is_none(), "{request}");
    }
    let log = |limit: &str| call(r#"["log","query"]"#, "").replace(r#""options":{}"#, &format!(r#""options":{{"limit":[{limit}]}}"#));
    assert!(inside(log(r#""200""#).as_bytes()).is_some());
    for limit in [r#""201""#, r#""0""#, r#""x""#, "", r#""5","9999""#] {
        assert!(inside(log(limit).as_bytes()).is_none(), "{limit}");
    }
}

#[test]
fn calls_in_flight_are_counted_and_given_up() {
    let mut service = service();
    let block = |id: usize| call("block_host", r#"{"host":"a.example","duration":"1h"}"#).replace(":7,", &format!(":{id},"));
    let Some(Action::Send { call: first, is_change: true, .. }) = say(&mut service, &block(1)).pop() else { panic!() };
    assert_eq!(code(&reply(&say(&mut service, &block(1)))), Some(-32_600), "the id is in use");
    assert!(reply(&say(&mut service, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)).get("result").is_some());
    let cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#;
    assert_eq!(say(&mut service, cancel), [Action::Cancel(first)]);
    assert!(say(&mut service, cancel).is_empty());
    service.answered(first, Outcome::Closed, "");
    assert!(service.actions.is_empty(), "a cancelled call gets no answer");
    let list = say(&mut service, &call("list_rules", "{}"));
    assert!(matches!(list.as_slice(), [Action::Send { is_change: false, .. }]));
    for id in 10..(9 + MAXIMUM_CALLS) {
        assert_eq!(say(&mut service, &block(id)).len(), 1);
    }
    assert_eq!(code(&reply(&say(&mut service, &block(99)))), Some(-32_603));
    service.finish();
    assert_eq!(service.actions.len(), MAXIMUM_CALLS - 1, "a reading call may finish");
    assert_eq!(service.waiting(), MAXIMUM_CALLS);
}

#[test]
fn answers_are_clean_and_say_what_went_wrong() {
    let result = answered("show_rule", r#"{"rule":"0A0B0C0D-0000-4000-8000-00000000000F"}"#, Outcome::Done,
        r#"{"id":"abcdefghijklmnopqrstuvwxyz1234567","name":"abcdefghijklmnopqrstuvwxyz1234567 a\u202e\nb","on":true,"n":12.5,"none":null,"deep":[[[[[[[[1]]]]]]]]}"#);
    let content = result.get("structuredContent").unwrap();
    let rule = content.get("result").unwrap();
    assert_eq!(rule.get("id").unwrap().text(), Some("abcdefghijklmnopqrstuvwxyz1234567"));
    assert_eq!(rule.get("name").unwrap().text(), Some("*** a\u{fffd} b"));
    assert_eq!((rule.get("on"), rule.get("n"), rule.get("none")), (Some(&Value::Bool(true)), Some(&Value::Number(12.5)), Some(&Value::Null)));
    assert_eq!((rule.get("deep").unwrap().write(), content.get("truncated")), ("[[[[[[[\"…\"]]]]]]]".into(), Some(&Value::Bool(true))));
    assert_eq!(result.get("content").unwrap().list()[0].get("text").unwrap().text(), Some(content.write().as_str()));
    for (outcome, text, words) in [(Outcome::Refused, "Nothing was changed.", "Nothing was changed."), (Outcome::Closed, "x", "older"), (Outcome::Failed, "not running", "not running")] {
        let result = answered("get_status", "{}", outcome, text);
        assert_eq!(result.get("isError"), Some(&Value::Bool(true)));
        assert!(result.get("structuredContent").unwrap().get("message").unwrap().text().unwrap().contains(words));
    }
    assert_eq!(answered("get_status", "{}", Outcome::Done, "blocked").get("structuredContent").unwrap().get("message").unwrap().text(), Some("blocked"));
    assert_eq!(without_command_line("engfctl may not"), "the AI app may not");
}

#[test]
fn the_whole_answer_fits() {
    let quotes = r#"\"\\"#.repeat(300);
    let row = |id: usize, tactics: usize| format!(r#"{{"id":{id},"name":"{quotes}","tactics":[{}"x"]}}"#, "\"x\",".repeat(tactics - 1));
    let rows: Vec<String> = (0..200).map(|id| row(id, if id == 0 { 70 } else { 1 })).collect();
    let mut service = service();
    let id = r"\u0001".repeat(256);
    let line = call("list_incidents", "{}").replace(":7,", &format!(":\"{id}\","));
    let actions = say(&mut service, &line);
    let [Action::Send { call: number, .. }] = actions.as_slice() else { panic!() };
    service.answered(*number, Outcome::Done, &format!("[{}]", rows.join(",")));
    let Some(Action::Write(text)) = service.actions.last() else { panic!() };
    assert!(text.len() <= answer::MAXIMUM_BYTES && text.len() > answer::MAXIMUM_BYTES - 8_192, "{}", text.len());
    let whole = read(text);
    let content = whole.get("result").unwrap().get("structuredContent").unwrap();
    let items = content.get("items").unwrap().list();
    assert!(items.len() > 5);
    assert_eq!((content.get("total"), content.get("truncated")), (Some(&Value::Whole(200)), Some(&Value::Bool(true))));
    assert_eq!((items[0].get("tactics").unwrap().list().len(), items[0].get("tactics_total"), items[1].get("tactics_total")), (50, Some(&Value::Whole(70)), None));
    let log = answered("query_log", r#"{"limit":2}"#, Outcome::Done, r#"[{"id":1}]"#);
    assert_eq!(log.get("structuredContent").unwrap().write(), r#"{"fetched":1,"items":[{"id":1}],"more_possible":false,"truncated":false}"#);
    let log = answered("query_log", "{}", Outcome::Done, &format!("[{}1]", "1,".repeat(49)));
    assert_eq!(log.get("structuredContent").unwrap().get("more_possible"), Some(&Value::Bool(true)));
    let fields: Vec<String> = (0..50).map(|number| format!(r#""k{number}":"{quotes}""#)).collect();
    let big = answered("traffic_summary", "{}", Outcome::Done, &format!("{{{}}}", fields.join(",")));
    assert!(big.get("structuredContent").unwrap().get("message").unwrap().text().unwrap().contains("too long"));
}

#[test]
fn broken_lines_never_break_the_service() {
    let mut service = service();
    let seeds = [START.to_owned(), call("query_log", r#"{"port":443,"text":"ą"}"#), call("add_rules", r#"{"rules":[{"a":[1,{"b":null}]}]}"#)];
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    for round in 0..20_000 {
        let mut line = seeds[round % seeds.len()].clone().into_bytes();
        for _ in 0..=(round % 4) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let place = usize::try_from(state >> 32).unwrap() % line.len();
            match state % 3 {
                0 => line[place] = state.to_le_bytes()[1],
                1 => { line.remove(place); }
                _ => line.insert(place, b"{}[]\",:0e-\\u"[usize::from(state.to_le_bytes()[2]) % 12]),
            }
        }
        line.push(b'\n');
        service.feed(&line);
        for action in std::mem::take(&mut service.actions) {
            match action {
                Action::Write(text) => assert!(Value::read_exact(100_000, text.as_bytes()).is_some() && text.len() < answer::MAXIMUM_BYTES),
                Action::Send { call, .. } => service.answered(call, Outcome::Done, "[]"),
                Action::Cancel(_) => {}
            }
        }
        service.actions.clear();
    }
}
