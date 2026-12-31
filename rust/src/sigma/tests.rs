use super::*;
use crate::alerts::allowed::Fault;
use yaml::{DEEPEST, LONGEST_LINE, MOST_LINES};
use Operator::{Cidr, Contains, EndsWith, Equals, GreaterThan, LessThan, StartsWith};

fn rules(text: &str) -> Vec<Rule> {
    let File::Rules(rules, false) = read(text.as_bytes()) else { panic!("{:?}", read(text.as_bytes())) };
    rules
}

fn malformed(text: &str) -> (usize, Reason) {
    let File::Malformed(Malformed { line, reason }) = read(text.as_bytes()) else { panic!("{text:?} {:?}", read(text.as_bytes())) };
    (line, reason)
}

fn ways(condition: &str) -> Result<Vec<Vec<String>>, Why> {
    let text = format!("detection:\n  a:\n    port: 1\n  b:\n    port: 2\n  x1:\n    - port: 3\n    - port: 4\n  x2:\n    port: 5\n  _x3:\n    port: 6\n  bad:\n    cmd: 7\n  condition: {condition}");
    let made = rules(&text).remove(0).made?;
    Ok(made.into_iter().map(|clauses| clauses.into_iter().flat_map(|clause| clause.values).collect()).collect())
}

fn selection(fields: &str) -> Result<Vec<Vec<Clause>>, Why> {
    rules(&format!("detection:\n  s:\n    {fields}\n  condition: s")).remove(0).made
}

fn clause(field: Field, operator: Operator, values: &[&str]) -> Clause {
    Clause { field, operator, values: values.iter().map(|value| (*value).to_owned()).collect() }
}

#[test]
fn a_rule_is_read() {
    let read = rules("\u{feff}title: 'It''s # one'   # a comment\r\nid: 9f1e\r\nlevel: HIGH\r\ndescription: |\r\n  * any: text\r\n  - \"even this\r\n\r\n   # and this\r\ndetection:\r\n  selection:\r\n    DestinationIp|cidr:\r\n      - 10.0.0.0/8\r\n      - 172.16.0.0/12\r\n    destination_port: 8443\r\n    Image|endswith: '\\curl'\r\n    QueryName|contains|all: [a, \"b, c\"]\r\n  condition: selection\r\n");
    assert_eq!((read[0].title.as_deref(), read[0].id.as_deref(), read[0].severity), (Some("It's # one"), Some("9f1e"), 1));
    assert_eq!(read[0].made, Ok(vec![vec![
        clause(Field::RemoteIp, Cidr, &["10.0.0.0/8", "172.16.0.0/12"]), clause(Field::RemotePort, Equals, &["8443"]),
        clause(Field::ProcessName, Equals, &["curl"]), clause(Field::Domain, Contains, &["a"]), clause(Field::Domain, Contains, &["b, c"]),
    ]]));
    let levels = [("critical", 2), ("medium", 1), ("Low", 0), ("informational", 0), ("odd", 1)];
    for (level, severity) in levels {
        assert_eq!(rules(&format!("level: {level}"))[0].severity, severity);
    }
}

#[test]
fn a_condition_becomes_the_ways_to_meet_it() {
    for (condition, expected) in [
        ("a", "1"), ("a and b", "1+2"), ("a OR b", "1 2"), ("a or b or a", "1 2"), ("a and a", "1"),
        ("x1", "3 4"), ("a and x1", "1+3 1+4"), ("x1 and x1", "3 3+4 4+3 4"),
        ("(a or b) and x2", "1+5 2+5"), ("a and b or x2", "1+2 5"), ("a or b and x2", "1 2+5"), ("((a))", "1"), ("(a)and(b)", "1+2"),
        ("1 of x*", "3 4 5"), ("any of x*", "3 4 5"), ("all of x*", "3+5 4+5"), ("1 of a", "1"), ("a and 1 of x*", "1+3 1+4 1+5"),
        ("1 of _x*", "6"),
    ] {
        let made = ways(condition).map(|ways| ways.iter().map(|way| way.join("+")).collect::<Vec<_>>().join(" "));
        assert_eq!(made.as_deref(), Ok(expected), "{condition}");
    }
}

fn random_condition(below: &mut impl FnMut(usize) -> usize, depth: usize) -> (String, Box<dyn Fn(usize) -> bool>) {
    match if depth == 0 { 3 + below(4) } else { below(7) } {
        kind @ 0..=2 => {
            let (left, is_left) = random_condition(below, depth - 1);
            let (right, is_right) = random_condition(below, depth - 1);
            if kind == 0 { (format!("({left}) and ({right})"), Box::new(move |set| is_left(set) && is_right(set))) }
            else if kind == 1 { (format!("({left} or {right})"), Box::new(move |set| is_left(set) || is_right(set))) }
            else { (format!("(({left}) and ({right}) or ({left}))"), Box::new(is_left)) }
        }
        3 => ("1 of y*".to_owned(), Box::new(|set| set & 0b1100 != 0)),
        4 => ("all of y*".to_owned(), Box::new(|set| set & 0b1100 == 0b1100)),
        _ => {
            let place = below(4);
            (["x1", "x2", "y1", "y2"][place].to_owned(), Box::new(move |set| set & 1 << place != 0))
        }
    }
}

#[test]
fn the_ways_are_what_the_condition_says() {
    let selections: Vec<(String, Node)> = ["x1", "x2", "y1", "y2"].map(|name| (name.to_owned(), Node::Map(Vec::new()))).to_vec();
    let mut state = 11_u64;
    let mut below = |end: usize| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % end
    };
    let mut understood = 0;
    for _ in 0..5_000 {
        let (condition, is_met) = random_condition(&mut below, 3);
        let Ok(ways) = condition::ways(&condition, &selections) else { continue };
        understood += 1;
        for set in 0..16 {
            assert_eq!(ways.iter().any(|way| way.iter().all(|(place, _)| set & 1 << place != 0)), is_met(set), "{condition} {set:b}");
        }
    }
    assert!(understood > 4_000, "{understood}");
}

#[test]
fn a_condition_that_is_not_understood_whole_gives_nothing() {
    let missing = |name: &str| Why::Missing(name.to_owned());
    for (condition, why) in [
        ("missing", missing("missing")), ("a or missing", missing("missing")), ("a and y*", Why::Condition(String::new())), ("1 of y*", missing("y*")), ("1 of y* or a", missing("y*")),
        ("a and not b", Why::Negation(String::new())), ("not a", Why::Negation(String::new())), ("a or not 1 of x*", Why::Negation(String::new())),
        ("count(a) > 5", Why::Aggregation(String::new())), ("a | count() by b > 5", Why::Aggregation(String::new())), ("a near b", Why::Aggregation(String::new())), ("a | sum(b) > 5", Why::Aggregation(String::new())),
        ("2 of x*", Why::Condition(String::new())), ("a b", Why::Condition(String::new())), ("a and", Why::Condition(String::new())), ("and a", Why::Condition(String::new())),
        ("(a", Why::Condition(String::new())), ("them", Why::Condition(String::new())), ("a and THEM", Why::Condition(String::new())), ("a)", Why::Condition(String::new())), ("()", Why::Condition(String::new())), ("1 of", Why::Condition(String::new())),
        ("1 of x*y*", Why::Condition(String::new())), ("1 of (a)", Why::Condition(String::new())), ("a xor b", Why::Condition(String::new())),
        ("a or bad", Why::NoField("bad[0]".into(), "cmd".into())), ("1 of them", Why::NoField("bad[0]".into(), "cmd".into())),
    ] {
        let expected = match why {
            Why::Condition(_) => Why::Condition(condition.to_owned()),
            Why::Negation(_) => Why::Negation(condition.to_owned()),
            Why::Aggregation(_) => Why::Aggregation(condition.to_owned()),
            other => other,
        };
        assert_eq!(ways(condition), Err(expected), "{condition}");
    }
    let them = rules("detection:\n  a:\n    port: 1\n  _b:\n    cmd: 2\n  condition: all of them");
    assert_eq!(them[0].made.as_ref().map(Vec::len), Ok(1));
    assert_eq!(ways("a"), Ok(vec![vec!["1".to_owned()]]));
}

#[test]
fn brackets_and_ways_have_a_limit() {
    let nested = |depth: usize| ways(&format!("{}a{}", "(".repeat(depth), ")".repeat(depth)));
    assert!(nested(32).is_ok() && nested(33).is_err());
    assert_eq!(ways(&vec!["(a)"; 40].join(" or ")), Ok(vec![vec!["1".to_owned()]]));
    let listed = |name: &str, count: usize| format!("  {name}:\n{}", (0..count).map(|port| format!("    - port: {port}\n")).collect::<String>());
    let made = |selections: &str, condition: &str| rules(&format!("detection:\n{selections}  condition: {condition}\n")).remove(0).made.map(|made| made.len());
    assert_eq!(made(&listed("a", 64), "a"), Ok(64));
    assert_eq!(made(&listed("a", 65), "a"), Err(Why::TooManyRules(64)));
    let two = listed("a", 8) + &listed("b", 9);
    assert_eq!((made(&two, "a and b"), made(&two, "a or b")), (Err(Why::TooManyRules(64)), Ok(17)));
    let halves = |count: usize| made(&(listed("a", 32) + &listed("b", count)), "a or b");
    assert_eq!((halves(32), halves(33)), (Ok(64), Err(Why::TooManyRules(64))));
    let ports = |count: usize| rules(&format!("detection:\n  a:\n    port|all: [{}]\n  condition: a", vec!["1"; count].join(", "))).remove(0).made.map(|made| made.len());
    assert_eq!((ports(16), ports(17)), (Ok(1), Err(Why::TooManyClauses)));
    assert_eq!(ways(&format!("a or {}", "b".repeat(996))), Err(Why::LongCondition));
    let names = (0..1_900).map(|_| format!("      - {}\n", "n".repeat(190))).collect::<String>();
    let many = |count: usize| made(&format!("{}  names:\n    host:\n{names}", listed("a", count)), "a and names");
    assert_eq!((many(5), many(6)), (Ok(5), Err(Why::TooManyRules(64))));
}

#[test]
fn a_selection_that_is_not_understood_whole_gives_nothing() {
    let s = || "s[0]".to_owned();
    for (fields, why) in [
        ("port: 1\n    CommandLine: x", Why::NoField(s(), "CommandLine".into())),
        ("host|re: x", Why::Modifier(s(), "re".into(), "host".into())),
        ("host|contains|endswith: x", Why::Modifier(s(), "endswith".into(), "host".into())),
        ("host|all|all: x", Why::Modifier(s(), "all".into(), "host".into())),
        ("host|: x", Why::Modifier(s(), String::new(), "host".into())),
        ("image: '*\\cmd.exe'", Why::Wildcard(s(), "*\\cmd.exe".into())),
        ("host: [a, 'b?c']", Why::Wildcard(s(), "b?c".into())),
        ("host: []", Why::NoValue(s(), "host".into())),
        ("host:\n      a: 1", Why::NoValue(s(), "host".into())),
        ("host:\n      - a: 1", Why::NoValue(s(), "host".into())),
        ("- keyword", Why::NoMap(s())),
        ("text", Why::NoMap(s())),
    ] {
        let made = if fields == "text" { rules("detection:\n  s: text\n  condition: s").remove(0).made } else { selection(fields) };
        assert_eq!(made, Err(why), "{fields}");
    }
    for (fields, fault) in [("host: null", Fault::EmptyValue), ("host: ''", Fault::EmptyValue), ("host:", Fault::EmptyValue), ("port: x", Fault::NotANumber), ("host|gt: 1", Fault::WrongOperator),
                            ("ip_dst: 1", Fault::None), ("dst_ip|cidr: 1.2.3.4/40", Fault::NotARange)] {
        match selection(fields) {
            Err(Why::Value(name, found)) => assert_eq!((name, found.fault), (s(), fault), "{fields}"),
            Err(Why::NoField(..)) => assert_eq!(fault, Fault::None),
            other => panic!("{fields} {other:?}"),
        }
    }
    let long = |count: usize| selection(&format!("host: {}", "ą".repeat(count)));
    assert!(long(200).is_ok() && matches!(long(201), Err(Why::Value(_, found)) if found.fault == Fault::LongValue));
    assert_eq!(selection("port|gt: 5\n    port|lt: 9\n    image|startswith: x").unwrap()[0].iter().map(|clause| clause.operator).collect::<Vec<_>>(), [GreaterThan, LessThan, StartsWith]);
}

#[test]
fn a_rule_without_its_parts_says_so() {
    for (text, why) in [("title: x", Why::NoDetection), ("detection: x", Why::NoDetection), ("- a: 1", Why::NoDetection), ("detection:\n  s:\n    port: 1", Why::NoCondition),
                        ("detection:\n  condition: [a, b]", Why::Condition("a, b".into())), ("detection:\n  condition: []", Why::Condition(String::new())), ("detection:\n  condition: ''", Why::NoCondition), ("detection:\n  condition:\n    a: 1", Why::NoCondition), ("detection:\n  s:\n    port: 1\n  condition: s\n  timeframe: 5m", Why::Unsupported("timeframe")),
                        ("timeframe: 5m\ndetection:\n  s:\n    port: 1\n  condition: s", Why::Unsupported("timeframe"))] {
        assert_eq!(rules(text)[0].made, Err(why), "{text}");
    }
    let both = rules("title: One\n---\n# none\n---\ntitle: Two\ndetection:\n  s:\n    port: 1\n  condition: s\n...\n");
    assert_eq!(both.iter().map(|rule| (rule.title.as_deref(), rule.made.is_ok())).collect::<Vec<_>>(), [(Some("One"), false), (Some("Two"), true)]);
}

#[test]
fn a_value_becomes_what_is_recorded() {
    use Field::{Domain, ProcessName, Protocol, RemoteIp, RemotePort};
    for (fields, field, operator, values) in [
        ("image|endswith: /curl", ProcessName, Equals, &["curl"][..]), ("image|endswith: ['\\curl.EXE', /wget]", ProcessName, Equals, &["curl", "wget"]), ("image|endswith: '\\\\curl.exe'", ProcessName, Equals, &["curl"]),
        ("image: curl.exe", ProcessName, Equals, &["curl"]), ("image|endswith: rl.exe", ProcessName, EndsWith, &["rl"]), ("image|contains: url", ProcessName, Contains, &["url"]), ("image: a.b", ProcessName, Equals, &["a.b"]),
        ("protocol: [6, '17', 1, TCP, Udp, icmp]", Protocol, Equals, &["tcp", "udp", "icmp", "tcp", "udp", "icmp"]),
        ("port: [0443, '+80', 65535, 0]", RemotePort, Equals, &["443", "80", "65535", "0"]), ("port|gt: 01024", RemotePort, GreaterThan, &["1024"]),
        ("dst_ip: ['2001:0DB8:0:0:0:0:0:1', 10.0.0.1, '::ffff:1.2.3.4']", RemoteIp, Equals, &["2001:db8::1", "10.0.0.1", "1.2.3.4"]), ("dst_ip|contains: '2001:0db8:0:0:0:0:0:1'", RemoteIp, Contains, &["2001:db8::1"]),
        ("dst_ip|contains: ['10.0.', '2001:db8:0:1', ':f', ab, '0a:1', '0.0.1']", RemoteIp, Contains, &["10.0.", "2001:db8:0:1", ":f", "ab", "0a:1", "0.0.1"]), ("host: ' a '", Domain, Equals, &["a"]), ("host|contains: a b", Domain, Contains, &["a b"]),
    ] {
        assert_eq!(selection(fields), Ok(vec![vec![clause(field, operator, values)]]), "{fields}");
    }
    let each = [clause(ProcessName, Equals, &["a"]), clause(ProcessName, EndsWith, &["b"])];
    assert_eq!(selection("image|endswith|all: [/a, b]"), Ok(vec![each.to_vec()]));
}

#[test]
fn a_value_that_never_matches_or_matches_more_is_refused() {
    let (s, path, never) = (|| "s[0]".to_owned(), Why::Path as fn(String, String) -> Why, Why::Never as fn(String, String) -> Why);
    for (field, value, why) in [
        ("image", "/usr/bin/curl", path), ("image|endswith", "bin/curl", path), ("image|endswith", "/bin/curl", path), ("image|endswith", "\\bin\\curl", path), ("image|contains", "/curl", path), ("image|startswith", "\\curl", path),
        ("image|contains", "curl.exe", path), ("image|startswith", "a.EXE", path), ("image", ".exe", path), ("image|endswith", "/", path), ("image|endswith", "/.exe", path),
        ("protocol", "58", never), ("protocol", "http", never), ("protocol", "quic", never), ("protocol", "06", never),
        ("port", "65536", never), ("port", "-1", never), ("port|lt", "65536", never),
        ("dst_ip", "10.0.0.0/8", never), ("dst_ip", "example.com", never), ("dst_ip", "10.0.", never), ("dst_ip|contains", "10.0.0.0/8", never), ("dst_ip|contains", "2001:0db8:", never), ("dst_ip|contains", "0db8:1", never), ("dst_ip|contains", ":00", never), ("dst_ip|contains", "0db8", never),
        ("host", "a\\*", Why::Escaped), ("host|contains", "\\?", Why::Escaped), ("host", "a\\\\*", Why::Wildcard), ("host", "\\*a*", Why::Wildcard), ("host", "*\\*", Why::Wildcard),
        ("host|contains", " a", Why::Spaces), ("host|startswith", "a ", Why::Spaces), ("image|endswith", " a", Why::Spaces), ("host|contains", "  ", Why::Spaces),
    ] {
        assert_eq!(selection(&format!("{field}: '{value}'")), Err(why(s(), value.to_owned())), "{field}: {value}");
        assert!(selection(&format!("{field}: [\"1\", '{value}']")).is_err(), "{field}: {value}");
    }
    assert_eq!(selection("image|endswith: [/a, b]"), Err(path(s(), "b".into())));
    for field in ["ja3", "SourceIp", "src_ip", "ip"] {
        assert_eq!(selection(&format!("{field}: 1.2.3.4")), Err(Why::NoField(s(), field.into())));
    }
}

#[test]
fn a_rule_about_programs_is_not_one_about_connections() {
    let made = |category: &str, field: &str| rules(&format!("logsource:\n  product: windows\n  category: {category}\ndetection:\n  s:\n    {field}\n  t:\n    image: x\n  condition: s")).remove(0).made;
    for category in ["network_connection", "Network Traffic", "dns", "dns_query", "proxy", "firewall", "''"] {
        assert!(made(category, "image: a").is_ok(), "{category}");
    }
    for category in ["process_creation", "file_event", "x_dns"] {
        assert_eq!((made(category, "image: a"), made(category, "port: 1\n    image: a")), (Err(Why::Logsource(category.into())), Err(Why::Logsource(category.into()))));
        assert!(made(category, "port: 1").is_ok(), "{category}");
    }
    assert_eq!(made("process_creation", "cmd: a"), Err(Why::NoField("s[0]".into(), "cmd".into())));
}

#[test]
fn a_rule_that_another_part_uses_is_left_out() {
    let rule = |keys: &str| format!("title: T\n{keys}\ndetection:\n  s:\n    port: 1\n  condition: s\n");
    let file = |other: &str| rules(&[rule("name: One"), other.to_owned(), rule("id: 'Two '"), rule("id: 3")].join("---\n")).into_iter().map(|rule| rule.made.map(|_| ())).collect::<Vec<_>>();
    let (part, no) = (|key| Err(Why::PartOf(key)), |key| Err(Why::Unsupported(key)));
    assert_eq!(file("correlation:\n  type: event_count\n  rules:\n    - one\n    - two\n"), [part("correlation"), no("correlation"), part("correlation"), Ok(())]);
    assert_eq!(file("filter:\n  rules: ONE\n"), [part("filter"), no("filter"), Ok(()), Ok(())]);
    assert_eq!(file("correlation:\n  generate: true\n  rules: one\n"), [Ok(()), no("correlation"), Ok(()), Ok(())]);
    let all = |key| vec![part(key), no(key), part(key), part(key)];
    for other in ["correlation:\n  rules: []\n", "correlation:\n  type: x\n", "correlation: x\n", "correlation:\n  rules: ''\n"] {
        assert_eq!(file(other), all("correlation"), "{other}");
    }
    assert_eq!((file("filter:\n  rules: any\n"), file("action: global\n")), (all("filter"), all("action")));
    assert_eq!(file("a:\n  correlation: x\n")[0], Ok(()));
    assert!(rules(&format!("a: 'b\nc:\n  filter: x\n---\n{}", rule("name: One")))[1].made.is_ok());
    let unread = file("'correlation': {rules: [one]}\n");
    assert!(matches!(unread[1], Err(Why::Malformed(_))));
    assert_eq!((&unread[0], &unread[3]), (&part("correlation"), &part("correlation")));
}

#[test]
fn a_mistake_leaves_the_other_rules_of_a_file() {
    let good = "title: T\ndetection:\n  s:\n    port: 1\n  condition: s\n";
    for (bad, line, reason) in [("a: \"\\q\"\n", 7, Reason::Escape("\\q".into())), ("b: 1\na: 'b\n", 8, Reason::Quotes), ("a: {b: 1}\n", 7, Reason::FlowMap)] {
        let read = rules(&format!("{good}---\n{bad}---\n{good}"));
        assert_eq!(read.iter().map(|rule| rule.made.is_ok()).collect::<Vec<_>>(), [true, false, true]);
        assert_eq!((&read[1].title, &read[1].made), (&None, &Err(Why::Malformed(Malformed { line, reason: reason.clone() }))));
        assert_eq!(rules(&format!("{bad}---\n{good}")).iter().map(|rule| rule.made.is_ok()).collect::<Vec<_>>(), [false, true]);
        assert_eq!(malformed(&format!("---\n{bad}---\n")), (line - 5, reason));
    }
}

#[test]
fn a_condition_does_not_keep_the_reader_busy() {
    let of = |count: usize, condition: &str| {
        let selections: String = (0..count).map(|at| format!("  s{at}:\n    port: {at}\n")).collect();
        rules(&format!("detection:\n{selections}  condition: {condition}")).remove(0).made.map(|made| made.len())
    };
    assert_eq!((of(16, "all of s*"), of(17, "all of s*")), (Ok(1), Err(Why::TooManyClauses)));
    assert_eq!(of(16, &["all of s*"; 60].join(" and ")), Ok(1));
    let pairs = |times: usize| of(32, &vec!["1 of s*"; times].join(" and "));
    assert_eq!((pairs(1), pairs(2)), (Ok(32), Err(Why::TooManyRules(64))));
    assert_eq!(of(17, "all of s* and missing"), Err(Why::TooManyClauses));
    let list = |times: usize| rules(&format!("detection:\n  l:\n{}  a:\n    port: 1\n  condition: l{}", "    - port: 1\n".repeat(64), " and a".repeat(times))).remove(0).made.map(|made| made.len());
    assert!(matches!((list(32), list(33)), (Ok(64), Err(Why::Condition(_)))));
    let closed = |times: usize| of(2, &vec!["(s0 or s1 or s0 and s1)"; times].join(" and "));
    assert_eq!((closed(2), closed(30)), (Ok(4), Ok(4)));
}

#[test]
fn what_is_no_yaml_of_a_rule_is_refused_with_its_line() {
    for (text, line, reason) in [
        ("a: 1\nx: &anchor 1", 2, Reason::Anchor), ("&a\n", 1, Reason::Anchor), ("a: *b", 1, Reason::Anchor), ("a: !!str 1", 1, Reason::Anchor), ("a:\n  - *b", 2, Reason::Anchor),
        ("a: { b: 1 }", 1, Reason::FlowMap), ("a:\n  - {b: 1}", 2, Reason::FlowMap),
        ("a: [b, [c]]", 1, Reason::List), ("a: [b,", 1, Reason::List), ("a: [b,,c]", 1, Reason::List), ("a: [{b: 1}]", 1, Reason::List),
        ("a: 'b", 1, Reason::Quotes), ("a: 'b' c", 1, Reason::Quotes), ("a: \"b\\\"", 1, Reason::Quotes), ("a: ['b' c]", 1, Reason::Quotes),
        ("a: \"\\q\"", 1, Reason::Escape("\\q".into())), ("a: \"\\x4\"", 1, Reason::Escape("\\x4".into())), ("a: \"\\ud800\"", 1, Reason::Escape("\\ud800".into())), ("a: \"\\u+123\"", 1, Reason::Escape("\\u+123".into())),
        ("a: 1\nb: 2\na: 3", 3, Reason::Twice("a".into())), ("a: 1\n'a': 3", 2, Reason::Twice("a".into())), ("a:\n  - b: 1\n    b: 2", 3, Reason::Twice("b".into())),
        ("a: 1\n  b: 2", 2, Reason::Indent("b: 2".into())), ("a:\n    b: 1\n  c: 2", 3, Reason::Indent("c: 2".into())), ("a:\n  - b\n  c: 1", 3, Reason::Indent("c: 1".into())),
        ("a", 1, Reason::NoPair("a".into())), ("a:b", 1, Reason::NoPair("a:b".into())), (": b", 1, Reason::NoPair(": b".into())), ("a:\n  - - b", 2, Reason::NoPair("- b".into())), ("a:\n  - -", 2, Reason::NoPair("-".into())),
        ("a: | b\n  c", 1, Reason::NoPair("a: | b".into())), ("a:\n  - |\n    b", 2, Reason::NoPair("|".into())), ("--- a", 1, Reason::NoPair("--- a".into())),
    ] {
        assert_eq!(malformed(text), (line, reason), "{text:?}");
    }
}

#[test]
fn texts_are_read_as_written() {
    for (written, expected) in [("b", "b"), ("b # c", "b"), ("b#c", "b#c"), ("it's", "it's"), ("it 's # x", "it 's"), ("a, 'b # c'", "a, 'b"), ("a - 'b # c'", "a - 'b"), ("a [ 'b # c'", "a [ 'b"), ("'b # c' # d", "b # c"), ("'it''s'", "it's"), ("\"a\\\\\\\"b\"", "a\\\"b"),
                                ("\"\\x41\\u0105\\U0001F600\\n\\t\\/\"", "A\u{105}\u{1f600}\n\t/"), ("a: b", "a: b"), ("'a: b'", "a: b"), ("\"'\"", "'"), ("''", ""), ("~", ""), ("'~'", "~"),
                                (">-\n  b\n\n  c", "b c"), ("|\n  b\n    # c\nz: 1", "b\n# c"), ("\tb\t", "b")] {
        let read = yaml::read(&format!("a: {written}")).unwrap();
        assert_eq!(read[0].node.as_ref().unwrap().get("a"), Some(&Node::Text(expected.to_owned())), "{written:?}");
    }
    let list = |text: &str| yaml::read(text).unwrap()[0].node.as_ref().unwrap().get("a").cloned();
    let expected = Some(Node::List(["b", "c, d", "-e"].map(|text| Node::Text(text.to_owned())).to_vec()));
    assert_eq!(list("a: [b, 'c, d', -e, ]"), expected);
    assert_eq!(list("a: # none\n- b\n- 'c, d'\n- -e"), expected);
    let commented = Some(Node::List(["b # c", "d # e"].map(|text| Node::Text(text.to_owned())).to_vec()));
    assert_eq!((list("a: ['b # c', 'd # e'] # f"), list("a:\n  - 'b # c' # f\n  - \"d # e\"")), (commented.clone(), commented));
}

#[test]
fn a_file_has_limits() {
    let nested = |depth: usize| (0..=depth).map(|at| format!("{}k:", " ".repeat(at))).collect::<Vec<_>>().join("\n");
    std::thread::Builder::new().stack_size(if cfg!(debug_assertions) { 2 << 20 } else { 512 << 10 }).spawn(move || {
        assert_eq!(rules(&nested(DEEPEST)).len(), 1);
        assert_eq!(malformed(&nested(DEEPEST + 1)), (DEEPEST + 2, Reason::Deep));
    }).unwrap().join().unwrap();
    let long = |length: usize| format!("b: 1\na: {}", "x".repeat(length - 3));
    assert_eq!((rules(&long(LONGEST_LINE)).len(), malformed(&long(LONGEST_LINE + 1))), (1, (2, Reason::LongLine)));
    assert_eq!(malformed(&format!("a: |\n  {}", "x".repeat(LONGEST_LINE))), (2, Reason::LongLine));
    let lines = |count: usize| (0..count).map(|at| format!("k{at}: 1\n")).collect::<String>();
    assert_eq!((rules(&lines(MOST_LINES)).len(), malformed(&lines(MOST_LINES + 1))), (1, (MOST_LINES + 1, Reason::ManyLines)));
    assert_eq!(rules(&format!("{}---\n{0}", lines(MOST_LINES))).len(), 2);
    assert_eq!(malformed(&format!("a: |\n{}", "  x\n".repeat(MOST_LINES))), (MOST_LINES + 1, Reason::ManyLines));
    let many = |count: usize| vec!["a: 1"; count].join("\n---\n");
    assert_eq!((rules(&many(1_024)).len(), malformed(&many(1_025))), (1_024, (2_049, Reason::ManyRules)));
    let comments = "#\n".repeat(LARGEST_FILE / 2);
    assert_eq!((read(comments.as_bytes()), read(format!("{comments}#").as_bytes())), (File::NoRule, File::TooLarge));
    assert_eq!((read(b"a: \xff"), read(b"\xff\xfea\0"), read(b""), read(b"\xef\xbb\xbf \r\n"), read(b"# a\n---\n")), (File::NoText, File::NoText, File::Empty, File::Empty, File::NoRule));
    let one = format!("detection:\n  s:\n{}  condition: s\n---\n", (0..64).map(|port| format!("    - port: {port}\n")).collect::<String>());
    let File::Rules(read_rules, is_cut) = read(one.repeat(17).as_bytes()) else { panic!() };
    assert_eq!((read_rules.len(), is_cut), (16, true));
    assert_eq!(rules(&one.repeat(16)).len(), 16);
}

#[test]
fn files_made_to_be_slow_take_little_time() {
    let file = |rule: String| rule.repeat(LARGEST_FILE / rule.len());
    let names: String = (0..1_990).map(|at| format!("  s{at}:\n")).collect();
    for text in [
        "'".repeat(LARGEST_FILE), "a: '\n".repeat(400_000), "---\n".repeat(500_000), "- ".repeat(1 << 20), "a:\n".repeat(600_000), "\n".repeat(LARGEST_FILE),
        file(format!("detection:\n  condition: {}\n{names}---\n", "1 of them or ".repeat(70))),
        file(format!("detection:\n  condition: {}a\n{names}---\n", "all of * and ".repeat(75))),
        file(format!("detection:\n  condition: {}s1\n{names}---\n", "all of s1* and ".repeat(65))),
        file(format!("detection:\n  l:\n{}  a:\n  condition: l{}\n---\n", "  -\n".repeat(64), " and a".repeat(160))),
        file(format!("a: '{}\n---\n", "''".repeat(4_900))), file(format!("a: [{}]\n---\n", "a,".repeat(4_900))), file(format!("a: \"{}\"\n---\n", "\\\\".repeat(4_900))),
        file(format!("{}\n---\n", ": '".repeat(3_000))),
    ] {
        let start = crate::ffi::processor_time();
        let _ = read(text.as_bytes());
        let taken = crate::ffi::processor_time() - start;
        assert!(taken.as_secs() < 10, "{:?} {taken:?}", &text[..20]);
    }
}

#[test]
fn no_file_ends_the_app() {
    let whole = "title: \"a\\\"b\"\nx: >\n  b\n\ndetection:\n  a:\n    - host|contains|all: ['b''c', d]\n    - port:\n      - 1\n  condition: a and (1 of a* or a)\n---\nb: \"\\u0105\"\n".as_bytes();
    let mut state = 7_u64;
    let mut below = |end: usize| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % end
    };
    let pieces = b"'\"\\:-|>[]{}#&*!()\n\t ,ab0\xc4\x85\xff~";
    let mut taken = 0;
    for _ in 0..40_000 {
        let mut file = whole.to_vec();
        for _ in 0..=below(4) {
            let at = below(file.len());
            match below(3) {
                0 => file[at] = pieces[below(pieces.len())],
                1 => { file.remove(at); }
                _ => file.insert(at, pieces[below(pieces.len())]),
            }
        }
        let read = read(&file);
        taken += usize::from(matches!(&read, File::Rules(rules, _) if rules[0].made.is_ok()));
        read.write(&mut Writer::default());
    }
    assert!(taken > 1_000, "{taken}");
    for end in 0..whole.len() {
        let _ = read(&whole[..end]);
    }
}

#[test]
fn a_sentence_has_texts_of_one_line_and_not_long() {
    let mut w = Writer::default();
    Why::NoField("s".into(), format!("a\nb\u{202e}{}", "x".repeat(10_000))).write(&mut w);
    let mut r = crate::wire::Reader::new(&w.bytes);
    assert_eq!(r.u8(), Some(11));
    let texts = r.list(|r| r.bytes().map(|text| String::from_utf8(text.to_vec()).unwrap())).unwrap();
    assert_eq!((texts[1].chars().count(), &texts[1][..5]), (200, "a b x"));
}
