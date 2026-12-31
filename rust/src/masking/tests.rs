use super::*;

const GITHUB_KEY: &str = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const HASH: &str = "0123456789abcdef0123456789abcdef01234567";

fn one(argument: &str) -> String {
    arguments(&[argument]).remove(0)
}

const KEYS: [(&[&str], &[&str], &[&str]); 49] = [
    (&["-c", "tool -H 'Authorization: Basic dXNlcjpwYXNz'"], &["-c", "tool -H 'Authorization: ***'"], &["dXNl"]),
    (&["-c", "tool -H \"Authorization: Token abc123def456\""], &["-c", "tool -H \"Authorization: ***\""], &["abc123"]),
    (&["-c", "tool -H \"Authorization: Bearer abc123def456\" x"], &["-c", "tool -H \"Authorization: ***\" x"], &["abc123"]),
    (&["Authorization:", "Bearer", "abc123def456"], &["Authorization:", "***", "***"], &["abc123"]),
    (&["Authorization:", "Bearer", "abc123def456", "x", "-v", "y"], &["Authorization:", "***", "***", "***", "-v", "y"], &["abc123"]),
    (&["Bearer", "abc123def456", "x"], &["Bearer", "***", "***"], &["abc123"]),
    (&["-c", "tool --token abcde x"], &["-c", "tool --token *** x"], &["abcde"]),
    (&["-c", "mysql --password example1 x"], &["-c", "mysql --password *** x"], &["example1"]),
    (&["-c", "tool --token \"abc 123 def\""], &["-c", "tool --token \"***\""], &["abc", "123", "def"]),
    (&["-c", "tool --token 'abc 123 def' --port 1"], &["-c", "tool --token '***' --port 1"], &["abc", "123"]),
    (&["-c", "tool --token abc\\ 123 --port 1"], &["-c", "tool --token *** --port 1"], &["abc", "123"]),
    (&["-c", "tool --token abc'123 def' --port 1"], &["-c", "tool --token *** --port 1"], &["abc", "123"]),
    (&["--header", "X-Api-Key: ab cd1234567"], &["--header", "X-Api-Key: ***"], &["ab ", "cd12"]),
    (&["--header", "Authorization: Token example-abc123def"], &["--header", "Authorization: ***"], &["example", "abc123"]),
    (&["--header", "X-Auth: abc123def"], &["--header", "X-Auth: ***"], &["abc123"]),
    (&["--header=X-Api-Key:abc123def"], &["--header=X-Api-Key:***"], &["abc123"]),
    (&["--header=Authorization: Basic abc 123"], &["--header=Authorization: ***"], &["abc", "123"]),
    (&["user:hunter2@db.example:5432/x"], &["***@db.example:5432/x"], &["hunter2"]),
    (&["--user", "admin:hunter2"], &["--user", "admin:***"], &["hunter2"]),
    (&["-u", "admin:hunter2"], &["-u", "admin:***"], &["hunter2"]),
    (&["--user=admin:hunter2"], &["--user=admin:***"], &["hunter2"]),
    (&["-c", "curl -u admin:hunter2 x"], &["-c", "curl -u admin:*** x"], &["hunter2"]),
    (&["-c", "curl -uadmin:hunter2 x"], &["-c", "curl -uadmin:*** x"], &["hunter2"]),
    (&["--token", "abc"], &["--token", "***"], &["abc"]),
    (&["--token", "changeme"], &["--token", "***"], &["changeme"]),
    (&["--token", "your-api-key-here"], &["--token", "***"], &["your"]),
    (&["--token", "abc 123 def"], &["--token", "***"], &["abc", "123"]),
    (&["--token", "-abc123def"], &["--token", "***"], &["abc123"]),
    (&["--password", "/hunter"], &["--password", "***"], &["hunter"]),
    (&["--token=abc 123"], &["--token=***"], &["abc", "123"]),
    (&["--env=API_KEY=abc", "-eAPI_KEY=abc"], &["--env=API_KEY=***", "-eAPI_KEY=***"], &["abc"]),
    (&["{\"api_key\":\"abc\",\"region\":\"eu\"}"], &["{\"api_key\":\"***\",\"region\":\"eu\"}"], &["abc"]),
    (&["{\"api_key\": \"ab c\", \"region\": \"eu\"}"], &["{\"api_key\": \"***\", \"region\": \"eu\"}"], &["ab c"]),
    (&["{\"pin_token\": 12345, \"region\": \"eu\"}"], &["{\"pin_token\": ***, \"region\": \"eu\"}"], &["12345"]),
    (&["-c", "tool \"{\\\"api_key\\\":\\\"ab c\\\"}\" x"], &["-c", "tool \"{\\\"api_key\\\":\\\"***\\\"}\" x"], &["ab c"]),
    (&["-c", "bash -c \"tool --token \\\"ab c\\\" x\""], &["-c", "bash -c \"tool --token \\\"***\\\" x\""], &["ab c"]),
    (&["-c", "A_TOKEN=abc npx pkg"], &["-c", "A_TOKEN=*** npx pkg"], &["abc"]),
    (&["-c", "export PASSWORD='ab c' && run"], &["-c", "export PASSWORD='***' && run"], &["ab c"]),
    (&["--token", "$(echo hunter2)"], &["--token", "***"], &["hunter2"]),
    (&["-c", "x --token $(echo hunter2) y"], &["-c", "x --token *** y"], &["hunter2"]),
    (&["--token", "${TOKEN:-hunter2}"], &["--token", "***"], &["hunter2"]),
    (&["Server=x;User Id=sa;Password=hunter2 b;Timeout=3"], &["Server=x;User Id=sa;Password=***;Timeout=3"], &["hunter2", " b"]),
    (&["-c", "export TOKEN=$(echo abc); run"], &["-c", "export TOKEN=***; run"], &["echo"]),
    (&["-c", "redis-server --requirepass hunter2"], &["-c", "redis-server --requirepass ***"], &["hunter2"]),
    (&["a -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY----- b"], &["a *** b"], &["abc", "RSA"]),
    (&["-----BEGIN PRIVATE KEY-----\nabc"], &["***"], &["abc"]),
    (&["-c", "sshpass -p hunter2 ssh x"], &["-c", "sshpass -p *** ssh x"], &["hunter2"]),
    (&["-c", "mysql -phunter2 x"], &["-c", "mysql -p*** x"], &["hunter2"]),
    (&["wJalrXUtnFEMI/K7MDENG/bPxRfiCYabcdefgh12"], &["***"], &["wJalr", "MDENG", "gh12"]),
];

#[test]
fn a_key_is_masked_wherever_it_is_written() {
    for (given, expected, gone) in KEYS {
        let masked = arguments(given);
        assert_eq!(masked, expected, "{given:?}");
        assert!(!gone.iter().any(|part| masked.join("\n").contains(part)), "{given:?}");
    }
}

#[test]
fn a_reference_to_a_key_stays() {
    for given in [
        &["--token", "$GITHUB_TOKEN"][..], &["--token", "${GITHUB_TOKEN}"], &["--token", "${input:api-key}"], &["--token", "{env:TOKEN}"],
        &["--token", "{{token}}"], &["--token", "op://vault/item/field"], &["--header", "Authorization: Bearer ${TOKEN}"],
        &["-c", "tool -H 'Authorization: Bearer $TOKEN' x"], &["Authorization:", "Bearer", "${TOKEN}", "-x"], &["--user", "${USER}:${PASS}"],
        &["--token=%TOKEN%"], &["-e", "API_KEY=${API_KEY}"], &["--token", "***"], &["--token", ""],
    ] {
        assert_eq!(arguments(given), given);
    }
}

#[test]
fn everything_else_stays() {
    let commit = format!("git+https://github.com/org/repo@{HASH}");
    let digest = format!("ghcr.io/org/img:1.2@sha256:{HASH}{}", &HASH[..24]);
    for given in [
        &["-y", "@org/pkg@1.2.3", "/Users/someone/a b", "--port", "3000"][..], &["alias@npm:pkg@1.2.3"], &["github:org/repo#v1.2.3"], &[&commit], &[&digest],
        &["--token-file", "/run/token"], &["--max-tokens", "128000"], &["--auth-type", "oauth"], &["--no-auth", "x"], &["--auth", "none"],
        &["--token", "--port", "3000"], &["--token", "-p", "3000"], &["mcp-auth:latest"], &["token-server:1.2.3"], &["-u", "1000:1000"], &["--user", "admin"],
        &["claude-3-5-sonnet-20241022-extra-long"], &["claude-sonnet-4-20250514"], &["my-tool-v2-x86-64-apple-darwin"], &["git@github.com:org/repo.git"],
        &["PWD=/Users/someone/x"], &["-c", "cd /tmp && npx -y pkg@1.2.3 --name \"a b\" | cat"], &["--context-token-window", "200000"],
        &["/Users/someone/Library/9A8B7C6D-1234-4ABC-9DEF-0123456789AB/x.js"], &["-p", "3000"], &["it's fine", "a's"], &["C:\\Users\\x\\"],
        &["--volume", "/a:/b", "localhost:5000/img:1"], &["https://example.com:8080/a/b?region=eu&n=5&read_only=true#top"],
    ] {
        assert_eq!(arguments(given), given);
    }
}

#[test]
fn a_change_beside_a_key_stays_visible() {
    for (before, after) in [
        ("tool --token abc --mode safe", "tool --token abc --mode unsafe"),
        ("{\"token\":\"abc\",\"url\":\"a\"}", "{\"token\":\"abc\",\"url\":\"b\"}"),
        ("--endpoint=https://u:pw@a.example/x", "--endpoint=https://u:pw@b.example/x"),
        ("https://a.example/mcp?token=abc&read_only=true", "https://a.example/mcp?token=abc"),
        ("https://a.example/mcp?token=abc", "https://a.example/mcp?token=abc&scope=all"),
    ] {
        assert_ne!(one(before), one(after));
    }
}

#[test]
fn what_only_looks_like_a_key_stays() {
    for given in [
        &["--commit", HASH][..], &["--commit=0123456789abcdef0123456789abcdef01234567"], &["-c", "tool --rev 0123456789abcdef0123456789abcdef01234567 x"],
        &["go", "run", "github.com/x/y@v0.0.0-20240102150405-0123456789ab"], &["-i", "my-app-7d9f8b6c5d-x2k4q"], &["--model", "gpt-4o-mini-2024-07-18"],
        &["@org/server-for-files-7d9f8b6c5d"], &["/mcp-server-for-Team42-Production-v3/"], &["{\"auth\":{\"command\":\"good\"}}"], &["{\"auth\":{\"type\":\"oauth\"}}"],
        &["-c", "TOKEN=$(cat good) run"], &["-c", "export TOKEN=$(security find-generic-password -w); run"], &["--token", "$(cat x)"], &["-c", "TOKEN=`gh auth token` run"],
        &["-c", "docker run img-auth:1.2 -v x"], &["-c", "tool --scopes repo:read,token:write x"], &["-c", "echo auth: none && npx pkg"],
        &["--toolsets", "secret_protection:read"], &["--toolsets", "secret_protection:all"], &["--scopes", "repo:read,token:write"], &["token-optimizer:latest"],
        &["--primary-key", "id"], &["--key-column", "name"], &["--partition-key", "day"], &["sort_key=name"], &["--tokens", "5000"], &["--ssl-key", "certs/a.pem"],
        &["PasswordAuthentication=no"], &["--project-ref", "abcdefghij1234567890"], &["--tenant", "9a8b7c6d-1234-4abc-9def-0123456789ab"],
        &["hf_transfer"], &["LANG=sk_SK.UTF-8"], &["AzureWebJobsStorage2025Connection"], &["{\"token\":\"\",\"mode\":\"x\"}"], &["{\"\":\"x\"}"],
    ] {
        assert_eq!(arguments(given), given);
    }
    for given in ["9a8b7c6d-1234-4abc-9def-0123456789ab", "session: 5 minutes", "session: 5 minutes, 3 hours", "0A0B0C0D-0000-4000-8000-00000000000F", "/Users/me/projects/abcdefghijklmnopqrst1234"] {
        assert_eq!(line(given), given);
    }
    assert_eq!(name("AzureWebJobsStorage2025Connection"), "AzureWebJobsStorage2025Connection");
}

#[test]
fn what_is_near_an_exception_is_masked() {
    for (given, gone) in [
        (&["--token", HASH][..], "0123"), (&["--token", "9a8b7c6d-1234-4abc-9def-0123456789ab"], "9a8b"), (&["--commit", "a1B2c3D4e5F6g7H8i9J0k1L2"], "a1B2"),
        (&["-c", "TOKEN=$(printf hunter2)"], "hunter2"), (&["-c", "TOKEN=$(cat <<< hunter2)"], "hunter2"), (&["-c", "TOKEN=$(tool --token hunter2)"], "hunter2"),
        (&["-c", "TOKEN=$(cat x)hunter2"], "hunter2"), (&["-c", "TOKEN=`echo hunter2`"], "hunter2"), (&["{\"auth\":{\"value\":\"hunter2\"}}"], "hunter2"),
        (&["{\"auth\":[\"hunter2\"]}"], "hunter2"), (&["https://a.example/s/abcd1234abcd1234abcd1234abcd/mcp"], "abcd"), (&["abcd1234efgh5678ijkl9012mnop"], "abcd"), (&["{\"auth\":{\"command\":\"a\",\"password\":\"hunter2\"}}"], "hunter2"), (&["mcp-server-a1b2c3d4e5f6g7h8"], "a1b2"),
        (&["--with-token", "hunter2"], "hunter2"), (&["--use-key", "hunter2"], "hunter2"), (&["--jwt", "hunter2"], "hunter2"), (&["--passcode", "hunter2"], "hunter2"),
        (&["--creds", "hunter2"], "hunter2"), (&["--otp", "123456"], "123456"), (&["--pin", "1234"], "1234"), (&["token:hunter2"], "hunter2"),
    ] {
        assert!(!arguments(given).concat().contains(gone), "{given:?} gives {:?}", arguments(given));
    }
}

#[test]
fn an_address_is_masked_in_place() {
    for (given, expected) in [
        ("https://user:pw@host.example/mcp?token=abc#x", "https://***@host.example/mcp?token=***#x"),
        ("--url=https://abc123@host.example/mcp", "--url=https://***@host.example/mcp"),
        ("--db=postgres://u:p@w@db.example:5432/x", "--db=postgres://***@db.example:5432/x"),
        ("postgres://user:pa/ss@db.example/x", "postgres://***@db.example/x"),
        ("ssh://git@host.example/x", "ssh://git@host.example/x"),
        ("https://host.example/s/abcdefabcdef1234567890abcdef/mcp", "https://host.example/s/***/mcp"),
        ("https://host.example/s/9a8b7c6d-1234-4abc-9def-0123456789ab/mcp", "https://host.example/s/***/mcp"),
        ("https://host.example/bot123:abc-DEF1234567890abcdefgh/x", "https://host.example/bot123:***/x"),
        ("https://host.example/?project=ab12cd34&n=1", "https://host.example/?project=***&n=1"),
        ("https://host.example/?ab12cd34", "https://host.example/?***"),
        ("https://host.example/#access_token=ab12", "https://host.example/#access_token=***"),
        ("https://proxy.example/https://u:pw@host.example/", "https://proxy.example/https://***@host.example/"),
        ("https://host.example/?to=https://u:pw@x.example", "https://host.example/?to=***"),
        ("https://host.example/?token=${TOKEN}", "https://host.example/?token=${TOKEN}"),
        ("https://${USER}:${PASS}@host.example/", "https://${USER}:${PASS}@host.example/"),
    ] {
        assert_eq!(one(given), expected);
        assert_eq!(address(given.trim_start_matches("--url=").trim_start_matches("--db=")), expected.trim_start_matches("--url=").trim_start_matches("--db="));
    }
    for (given, expected) in [
        ("https://[::1]:8/a%20b", "https://[::1]:8/a%20b"), ("https://a.example", "https://a.example"), ("file:///Users/x", "file:///Users/x"),
        ("https://a.example/ą|", "https://a.example/ą|"), ("https://a.example/%zz", "https://a.example/%zz"),
        ("https://a.example/abcdefghijklmnopqrst123%34567", "https://a.example/***"), ("https://a.example/%73k-abc123def", "https://a.example/***"),
        ("https://a.example/user%3Ahunter2%40x", "https://a.example/***"),
        ("https://a@b@c/", "https://***@c/"), ("https://a:x/", "https://***/"), ("https://ęabcdef-/", "https://***/"), ("https://sk--ę/", "https://***/"),
        ("https://ęabcdefghijklmnopqrst12345abcdefghijklmnopqrst12345/", "https://***/"), ("https://ę-a.example/", "https://ę-a.example/"),
        ("https://a!b/", "https://***/"), ("https://${HOST}/x", "https://${HOST}/x"), ("https://{host}:8/x", "https://{host}:8/x"),
        ("a.example", "***"), ("https://a.example?token=x", "https://a.example?token=***"),
    ] {
        assert_eq!(address(given), expected, "{given}");
        assert_eq!(address(expected), expected);
    }
    assert_eq!(address("no address ab12"), "***");
    assert_eq!(address(""), "");
}

#[test]
fn a_command_line_without_its_quotes() {
    for (given, expected) in [
        ("curl -H Authorization: Basic dXNl cjpw -v https://a.example", "curl -H Authorization: ***"),
        ("run --token abc --port 1", "run --token *** --port 1"),
        ("API_KEY=abc serve", "API_KEY=*** serve"),
        ("x sk-abcdef", "x ***"),
        ("mysqld --port 3306 -p 1", "mysqld --port 3306 -p ***"),
        ("/usr/bin/ssh -p 22 host", "/usr/bin/ssh -p 22 host"),
        ("curl -H Cookie: a=b; c=d -v", "curl -H Cookie: ***"),
        ("", ""),
    ] {
        assert_eq!(line(given), expected);
    }
}

#[test]
fn a_line_with_a_key() {
    for (given, expected) in [
        ("npx -y server --api-key hunter2 x", "npx -y server --api-key *** x"),
        ("a TOKEN=abc  b", "a TOKEN=***  b"),
        ("Authorization: abc Bearer def", "Authorization: ***"),
        ("sk-abc ghp_x eyJabc xoxb-1 hf_abc", "*** *** *** *** ***"),
        ("s\u{301}k-abc", "***"),
        ("abcdefghijklmnopqrstuvwxyz1234567", "***"),
        ("ą\u{301}abcdefghijklmnopqrstuvwxyz1234567", "***"),
        ("abcdefghijkl\u{301}mnopqrstuvwxyz1234567", "***"),
        ("https://u:p@a.example:80/x/abcdefghijklmnopqrst1234567/y?k=1#f", "https://***@a.example:80/x/***/y?k=1#f"),
        ("Authorization: Bearer abc123secret", "Authorization: ***"),
        ("Authorization: Basic dXNlcjpwYXNz x", "Authorization: ***"),
        ("Authorization: Basic\" tok1", "Authorization: ***"),
        ("Authorization: Custom tok1 tok2", "Authorization: ***"),
        ("Authorization: Custom -tok1", "Authorization: ***"),
        ("Authorization: Bearer Bearer tok1", "Authorization: ***"),
        ("Authorization: Signature keyId=a signature=tok1", "Authorization: ***"),
        ("Authorization: \" tok1", "Authorization: ***"),
        ("Authorization : Bearer tok1", "Authorization : ***"),
        ("Authorization :tok1", "Authorization :***"),
        ("bearer: tok1", "bearer: ***"),
        ("X-Api-Key: tok1", "X-Api-Key: ***"),
        ("x-api-key:tok1 tok2", "x-api-key:***"),
        ("Cookie: sid=tok1; b=tok2", "Cookie: ***"),
        ("Set-Cookie:sid=tok1", "Set-Cookie:***"),
        ("proxy-authorization: Custom abc -v", "proxy-authorization: ***"),
        ("Authorization:Bearer abc", "Authorization:***"),
        ("Authorization:https://a.example/tok1", "Authorization:***"),
        ("Authorization=Bearer abc x", "Authorization=***"),
        ("Authorization:\tBearer\tabc\nx", "Authorization:\t***"),
        ("curl -H \"Authorization: Custom a b c\" x", "curl -H \"Authorization: ***"),
        ("curl --header=X-Auth-Token:abc x", "curl --header=X-Auth-Token:***"),
        ("{\"a\":1,\"Authorization\": \"Bearer abc\", \"b\": 1}", "{\"a\":1,\"Authorization\": \"***\", \"b\": 1}"),
        ("{\\\"Authorization\\\":\\\"Token abc\\\"} x", "{\\\"Authorization\\\":\\\"***\\\"} x"),
        ("\"Bearer abc\" x", "\"Bearer ***\" x"),
        ("--password \"two words\" x", "--password \"***\" x"),
        ("--password \"one\" x", "--password \"***\" x"),
        ("TOKEN=\"two words\"", "TOKEN=\"***\""),
        ("https://u:p@a.example/token:x", "https://***@a.example/token:x"),
        ("Authorization is needed: ask", "Authorization is needed: ask"),
        ("Keyboard: on, author: me", "Keyboard: on, author: me"),
        ("tokens: a b", "tokens: ***"),
        ("a key is 12:30 long", "a key is 12:30 long"),
    ] {
        assert_eq!(line(given), expected, "{given}");
    }
}

#[test]
fn a_header_in_several_arguments() {
    for (given, expected) in [
        (&["curl", "-H", "Authorization: Bearer abc", "https://a.example/x"][..], &["curl", "-H", "Authorization: ***", "https://a.example/x"][..]),
        (&["-H", "Authorization: abc def", "x"], &["-H", "Authorization: ***", "x"]),
        (&["-H", "Cookie: sid=tok1", "x"], &["-H", "Cookie: ***", "x"]),
        (&["--password", "two words", "x y"], &["--password", "***", "x y"]),
        (&["TOKEN=two words", "x"], &["TOKEN=***", "x"]),
        (&["Authorization:", "Basic", "abc", "x y"], &["Authorization:", "***", "***", "***"]),
        (&["Authorization:", "Custom", "abc", "-v", "x"], &["Authorization:", "***", "***", "-v", "x"]),
        (&["key", ":", "abc"], &["key", ":", "***"]),
        (&["token", ":abc", "x"], &["token", ":***", "x"]),
    ] {
        assert_eq!(arguments(given), expected, "{given:?}");
    }
}

#[test]
fn names() {
    for given in ["GITHUB_TOKEN", "X-Api-Key", "a.b", "MY_VERY_LONG_NAME_OF_SOMETHING_2"] {
        assert_eq!(name(given), given);
    }
    let long = "A".repeat(65);
    for given in [GITHUB_KEY, "", "-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "a b", "a=b", &long, "sk-abc123def456"] {
        assert_eq!(name(given), "***", "{given}");
    }
}

#[test]
fn doing_it_twice_changes_nothing() {
    const PARTS: [&str; 44] = [
        " ", " ", " ", "\"", "'", "\\\"", "\\", "=", ":", ": ", "--token", "--user", "-u", "Authorization", "Bearer", "Basic", "abc", "hunter2", "***", "@", "://", "https://",
        "/", "?", "&", "#", "${A}", "$(", ")", "{", "}", ",", ";", "password", "key", "sk-abcdef12", "npm:", "a.example", "1.2.3", "-p", "mysql", "\n", GITHUB_KEY, "é",
    ];
    let mut seed = 7u64;
    let mut next = |below: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % below
    };
    for _ in 0..60_000 {
        let given: Vec<String> = (0..=next(3)).map(|_| (0..=next(9)).map(|_| PARTS[next(PARTS.len())]).collect()).collect();
        let given: Vec<&str> = given.iter().map(String::as_str).collect();
        let once = arguments(&given);
        assert_eq!(arguments(&once.iter().map(String::as_str).collect::<Vec<_>>()), once, "{given:?}");
        let text = given.join(" ");
        let once = line(&text);
        assert_eq!(line(&once), once, "{text:?}");
        let once = address(&text);
        assert_eq!(address(&once), once, "{text:?}");
    }
}

#[test]
fn a_key_is_never_left_by_its_surroundings() {
    const AROUND: [&str; 20] = ["", " ", "\"", "'", "{", "}", ",", ";", "a", "x=1 ", " --port 1", "-c ", "\\\"", "&&", "https://a.example ", "é ", "$(", ")", "it's ", "[" ];
    let mut seed = 11u64;
    let mut next = |below: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % below
    };
    for _ in 0..40_000 {
        let before: String = (0..next(4)).map(|_| AROUND[next(AROUND.len())]).collect();
        let after: String = (0..next(4)).map(|_| AROUND[next(AROUND.len())]).collect();
        let form = [" --token zq7", " --token=zq7", " API_KEY=zq7", " password=\"zq7\"", " --password 'zq7'", " \"secret\": \"zq7\"", " Authorization: Bearer zq7", " https://u:zq7@h.example/"][next(8)];
        let text = format!("{before}{form}{after}");
        assert!(!one(&text).contains("zq7"), "{text:?} gives {:?}", one(&text));
        assert!(!line(&text).contains("zq7"), "{text:?} gives {:?}", line(&text));
    }
}

#[test]
fn hostile_input_takes_little_time() {
    for text in ["${", "$(", "<", "{{", "=", ":", "'\\", "\\", "\\\"", "é=", "://", "@", "a@", "a:", "-v", " ", "--token ", "\"", "token=", "https://a:", "-----BEGIN ", "%", "?a&", "key: 5 ", "token-ref: a ", "token: $(", "TOKEN=$(", "{\"auth\":", "%41/", "ą\u{301}", "sk-", "a-1B"] {
        let long = text.repeat(200_000 / text.len());
        let started = std::time::Instant::now();
        arguments(&[&long, "--token", &long]);
        line(&long);
        address(&long);
        name(&long);
        assert!(started.elapsed().as_secs() < 8, "{text}");
    }
    for (open, close) in [("{\"auth\":", "}"), ("TOKEN=$(", ")"), ("key: $(", ")")] {
        let nested = format!("{}{{\"type\":\"x\"}}{}", open.repeat(20_000), close.repeat(20_000));
        let started = std::time::Instant::now();
        arguments(&[&nested]);
        line(&nested);
        assert!(started.elapsed().as_secs() < 8, "{open}");
    }
    let many = vec!["--token"; 100_000];
    assert_eq!(arguments(&many).len(), many.len());
}

#[test]
fn a_key_after_an_exception() {
    for given in ["session: 5 minutes, key: hunter2", "Cookie: 5 sid=hunter2", "x-api-key: 1.2.3 hunter2", "password: all hunter2", "token: read hunter2", "token:read,hunter2",
        "auth: 5 hunter2", "auth: 5 hunter", "Authorization: Bearer <token> hunter2", "token: $(cat x) --password hunter2", "password: $(cat x) hunter2", "api_key: 1.2 hunter2"] {
        assert!(!line(given).contains("hunter"), "{given} gives {}", line(given));
        let words: Vec<&str> = given.split(' ').collect();
        assert!(!arguments(&words).concat().contains("hunter"), "{given} gives {:?}", arguments(&words));
    }
    for given in ["docker run img-auth:1.2", "session: 5 minutes", "sessions: 12, 3", "tool --scopes repo:read,token:write"] {
        assert_eq!(line(given), given);
    }
}

#[test]
fn a_key_near_an_exempt_value_never_stays() {
    const KEY: &str = "zq7hunter2";
    const EXEMPT: [(&str, &[&str]); 5] = [
        ("Cookie", &["5", "5 minutes", "5, 3", "none", "oauth", "${A}", "$A", "Bearer ${A}", "https://a.example/", "/run/x", "$(cat x)", "certs/a.pem", "1.2.3", "a:read,all", "{\"type\":\"oauth\"}"]),
        ("x-api-key", &["1.2.3", "latest", "all", "a:read,b:write", "${A}", "$A:$B", "%A%", "op://a/b", "{{a}}", "$(op read x)", "`gh auth token`"]),
        ("password", &["$A", "${A}", "%A%", "$(cat x)", "vault://a/b"]),
        ("auth-type", &["oauth", "https://a.example/", "/run/x", "5 minutes", "1.2.3", "none"]),
        ("Authorization", &["Bearer ${A}", "$A", "Bearer $(cat x)", "Basic"]),
    ];
    const BETWEEN: [&str; 18] = [" ", ";", "; ", ",", ", ", ":", ": ", "|", " | ", "&", "\t", "\n", "=", "@", "(", "\"", "'", " -v "];
    for (name, values) in EXEMPT {
        for value in values {
            for between in BETWEEN {
                let middles = value.char_indices().filter(|(_, c)| c.is_whitespace() || ",;".contains(*c)).map(|(at, _)| format!("{}{between}{KEY}{between}{}", &value[..at], &value[at..]));
                for given in [format!("{value}{between}{KEY}"), format!("{KEY}{between}{value}")].into_iter().chain(middles) {
                    for text in [format!("{name}: {given}"), format!("{name}:{given}"), format!("a {name}: {given}"), format!("a {name}:{given}"), format!("Bearer {given}")] {
                        assert!(!line(&text).contains(KEY), "{text:?} gives {:?}", line(&text));
                        assert!(!one(&text).contains(KEY), "{text:?} gives {:?}", one(&text));
                        assert!(!arguments(&["--header", &text]).concat().contains(KEY), "{text:?}");
                    }
                    let option = format!("--{name}");
                    for given in [vec![format!("{option}={given}")], vec![format!("{name}={given}")], vec![option.clone(), given.clone()]] {
                        let given: Vec<&str> = given.iter().map(String::as_str).collect();
                        assert!(!arguments(&given).concat().contains(KEY), "{given:?} gives {:?}", arguments(&given));
                    }
                }
            }
            for sign in ["Bearer", &format!("{name}:")] {
                let given: Vec<&str> = std::iter::once(sign).chain(value.split(' ')).chain([KEY]).collect();
                assert!(!arguments(&given).concat().contains(KEY), "{given:?} gives {:?}", arguments(&given));
            }
        }
    }
}

#[test]
fn an_exemption_is_narrow() {
    for given in [
        "password:hunter2:all", "token:hunter2:read", "secret:hunter2:none,a:read", "password:hunter:all", "x-api-key:all hunter2", "password:1.2.3 hunter2", "password:1.2.3", "token:latest hunter2",
        "Cookie: 5; sid=hunter2", "auth: 5 minutes, hunter2", "session: 5;hunter2", "Authorization: Bearer ${TOKEN} hunter2", "password: $A hunter2", "Bearer -v hunter2",
        "Cookie: https://a.example/ hunter2", "--private-key=hunter.pem", "--auth=$(hunter)", "TOKEN=$(curl hunter)", "TOKEN=$(cat x | hunter)", "TOKEN=$(cat $(hunter))",
        "{\"auth\":{\"args\":[\"--password\",\"hunter2\"]}}", "{\"auth\":{\"name\":\"hunter2\"}}", "{\"auth\":{\"type\":\"a\", value: \"hunter2\"}}", "{\"auth\":{\"type\":\"hunter\"}}",
        "{\"auth\":{\"command\":\"hunter2\"}}",
    ] {
        let gone = if given.starts_with("password:1.2.3") { "1.2.3" } else { "hunter" };
        assert!(!one(given).contains(gone), "{given} gives {}", one(given));
    }
    for (option, value) in [("--commit", "abcdef0123456789abcdef0123456789abcdef012"), ("--commit", "abcdefghij1234567890"), ("--project-ref", "abcdefghij1234567890x")] {
        assert_eq!(arguments(&[option, value]), [option, "***"], "{value}");
    }
}
