use super::*;
use crate::mcp_config::Kind;

fn json(entry: &str) -> Settings {
    read(format!("{{\"mcpServers\": {{\"a\": {entry}}}}}").as_bytes(), false)
}

fn names(settings: &Settings) -> Vec<&str> {
    settings.servers.iter().map(|server| server.name.as_str()).collect()
}

fn kinds(settings: &Settings) -> Vec<ProblemKind> {
    settings.problems.iter().map(|problem| problem.kind).collect()
}

#[test]
fn reads_the_places_of_every_tool() {
    let text = br#"{ // comment
        "mcpServers": {"b": {"command": "run", "args": ["x", 8080, 1.5, true,], "env": {"PORT": 1, "A": "x"}, "disabled": true}, /* , */ "a": {"serverUrl": "https://a.example"}},
        "servers": {"c": {"url": "https://c.example", "enabled": false}},
        "context_servers": {"d": {"command": {"path": "run", "args": ["y"]}}, "e": {"settings": {}}, "f": null},
        "projects": {"/p": {"mcpServers": {"g": {"command": "run // no comment", "args": null}}}, "/q": {}},
    }"#;
    let settings = read(text, false);
    assert_eq!(names(&settings), ["a", "b", "c", "d", "g"]);
    assert!(settings.problems.is_empty());
    assert_eq!(settings.servers[1].arguments, ["x", "8080", "1.5", "true"]);
    assert_eq!(settings.servers[1].environment, ["A", "PORT"]);
    assert_eq!(settings.servers.iter().map(|server| server.is_disabled).collect::<Vec<_>>(), [false, true, true, false, false]);
    assert_eq!(settings.servers[3].arguments, ["y"]);
    assert_eq!((settings.servers[4].project.as_deref(), settings.servers[4].command.as_str()), (Some("/p"), "run // no comment"));
    assert_eq!(names(&read(b"\xef\xbb\xbf{\"mcpServers\":{\"a\":{\"command\":\"x\"},\"a\":{\"command\":\"y\"}}}", false)), ["a"]);
    assert_eq!(read(b"{\"mcpServers\":{\"a\":{\"command\":\"x\",\"command\":\"y\"}}}", false).servers[0].command, "y");
    let settings = read(b"[mcp_servers.a]\ncommand = \"run\"\nenabled = false\n[other]\nx = 1", true);
    assert!(names(&settings) == ["a"] && settings.servers[0].is_disabled);
    for empty in [&b""[..], b" \n", b"{}", b"{\"mcpServers\":null}"] {
        assert!(read(empty, false).servers.is_empty() && read(empty, false).problems.is_empty());
    }
}

#[test]
fn what_cannot_be_read_is_told() {
    for (text, is_toml) in [("{", false), ("[]", false), ("{\"mcpServers\": []}", false), ("a = ", true), ("mcp_servers = 1", true)] {
        assert_eq!(kinds(&read(text.as_bytes(), is_toml)), [ProblemKind::FileUnreadable], "{text}");
    }
    assert_eq!(kinds(&read(&[b'"', 0xff, b'"'], false)), [ProblemKind::FileUnreadable]);
    for entry in ["1", "[]", "{\"command\": 1}", "{\"command\": \"x\", \"args\": \"y\"}", "{\"command\": \"x\", \"args\": [[]]}", "{\"command\": \"x\", \"args\": [null]}", "{\"url\": {}}"] {
        let settings = json(entry);
        assert!(settings.servers.is_empty());
        assert_eq!(settings.problems, [Problem { kind: ProblemKind::EntryUnreadable, name: "a".to_owned(), project: None }], "{entry}");
    }
}

#[test]
fn limits_are_told() {
    assert_eq!((MAXIMUM_JSON, toml::MAXIMUM_BYTES, MAXIMUM_ENTRY), (8_388_608, 1_048_576, 1_048_576));
    assert_eq!((MAXIMUM_SERVERS, MAXIMUM_TEXTS), (1000, 2000));
    let sized = |length: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(length - 8));
    assert_eq!(kinds(&read(sized(MAXIMUM_JSON).as_bytes(), false)), []);
    assert_eq!(kinds(&read(sized(MAXIMUM_JSON + 1).as_bytes(), false)), [ProblemKind::FileTooLarge]);
    let line = |length: usize| format!("#{}", "x".repeat(length - 1));
    assert_eq!(kinds(&read(line(toml::MAXIMUM_BYTES).as_bytes(), true)), []);
    assert_eq!(kinds(&read(line(toml::MAXIMUM_BYTES + 1).as_bytes(), true)), [ProblemKind::FileTooLarge]);

    let entry = |length: usize| json(&format!("{{\"command\":\"run\",\"args\":[\"{}\"]}}", "x".repeat(length)));
    assert_eq!((entry(MAXIMUM_ENTRY - 15).servers.len(), kinds(&entry(MAXIMUM_ENTRY - 15)).len()), (1, 0));
    assert_eq!(kinds(&entry(MAXIMUM_ENTRY - 14)), [ProblemKind::EntryTooLarge]);
    let arguments = |count: usize| json(&format!("{{\"command\":\"run\",\"args\":[{}]}}", vec!["1"; count].join(",")));
    assert_eq!(arguments(MAXIMUM_TEXTS - 4).servers.len(), 1);
    assert_eq!(kinds(&arguments(MAXIMUM_TEXTS - 3)), [ProblemKind::EntryTooLarge]);

    let servers = |count: usize| read((0..count).map(|n| format!("[mcp_servers.s{n}]\ncommand = \"x\"\n")).collect::<String>().as_bytes(), true);
    assert_eq!((servers(MAXIMUM_SERVERS).servers.len(), kinds(&servers(MAXIMUM_SERVERS))), (MAXIMUM_SERVERS, vec![]));
    assert_eq!((servers(MAXIMUM_SERVERS + 1).servers.len(), kinds(&servers(MAXIMUM_SERVERS + 1))), (MAXIMUM_SERVERS, vec![ProblemKind::TooManyServers]));
}

#[test]
fn keys_do_not_leave() {
    let settings = json(r#"{"command": "tool --token zq7", "args": ["--token", "zq7", "-p", "3000"], "url": "https://u:zq7@a.example/?key=zq7", "bearerToken": "zq7abc123",
        "env": {"zq7 name": "zq7", "API_KEY": 123456789}, "headers": {"X-Api-Key": "zq7abc123"}, "auth": {"login": {"clientSecret": "zq7abc123"}}}"#);
    let written = String::from_utf8_lossy(&write(&settings)).into_owned();
    assert!(!written.contains("zq7"), "{written}");
    let kinds: Vec<Kind> = settings.servers[0].hints.iter().map(|hint| hint.kind).collect();
    assert_eq!(kinds, [Kind::KeyInAddress, Kind::KeyInHeader, Kind::KeyInEnvironment, Kind::KeyInField, Kind::KeyInField]);
    assert_eq!(json(r#"{"command": "mysql", "args": ["-p", "3000"]}"#).servers[0].arguments, ["-p", "***"]);
}

#[test]
fn hostile_files_take_little_time() {
    for text in ["{\"a\":", "[", "/*", "//\n", ",", "{\"mcpServers\":{", "\"\\", ", ", "{\"mcpServers\":{\"a\":{\"command\":\"x\"},"] {
        let started = std::time::Instant::now();
        read(text.repeat((1 << 20) / text.len()).as_bytes(), false);
        assert!(started.elapsed().as_secs() < 8, "{text}");
    }
}
