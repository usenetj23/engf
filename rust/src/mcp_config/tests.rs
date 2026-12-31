use super::*;
use Kind::*;

const GITHUB_KEY: &str = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";

fn hints(command: &str, arguments: &[&str]) -> Vec<(Kind, String)> {
    named("tools", command, arguments)
}

fn named(name: &str, command: &str, arguments: &[&str]) -> Vec<(Kind, String)> {
    let entry = Entry { name, command, arguments: arguments.to_vec(), ..Entry::default() };
    entry.hints().into_iter().map(|hint| (hint.kind, hint.detail)).collect()
}

fn line(line: &str) -> Vec<(Kind, String)> {
    let words: Vec<&str> = line.split(' ').collect();
    hints(words[0], &words[1..])
}

fn is(kind: Kind, detail: &str) -> Vec<(Kind, String)> {
    vec![(kind, detail.to_owned())]
}

fn at(url: &str) -> Vec<(Kind, String)> {
    Entry { url, ..Entry::default() }.hints().into_iter().map(|hint| (hint.kind, hint.detail)).collect()
}

#[test]
fn a_package_without_a_fixed_version_is_named() {
    let long = format!("github:org/repo#{}", "a".repeat(65));
    assert_eq!(line(&format!("npx -y {long}")), is(Package, &long));
    for (text, package) in [
        ("npx -y @modelcontextprotocol/server-memory", "@modelcontextprotocol/server-memory"),
        ("npx pkg@latest", "pkg@latest"),
        ("npx -y pkg@^1.2.3", "pkg@^1.2.3"),
        ("npx -y pkg@1", "pkg@1"),
        ("npx -y pkg@1.2", "pkg@1.2"),
        ("npx -y @org/pkg@next --port 3000", "@org/pkg@next"),
        ("npx --package=@org/pkg run-it", "@org/pkg"),
        ("npx -p pkg tool@1.2.3", "pkg"),
        ("npx -y github:org/repo", "github:org/repo"),
        ("npx -y org/repo#main", "org/repo#main"),
        ("/opt/homebrew/bin/npx -y pkg", "pkg"),
        ("/usr/bin/env NODE_ENV=production npx -y pkg", "pkg"),
        ("npm exec -y -- pkg", "pkg"),
        ("npm x pkg", "pkg"),
        ("bunx pkg", "pkg"),
        ("bun x pkg", "pkg"),
        ("pnpm dlx pkg", "pkg"),
        ("yarn dlx pkg", "pkg"),
        ("uvx mcp-server-git --repository /tmp/a", "mcp-server-git"),
        ("uvx mcp-server-git@latest", "mcp-server-git@latest"),
        ("uvx --python 3.12 pkg", "pkg"),
        ("uvx --from git+https://github.com/org/repo tool", "git+https://github.com/org/repo"),
        ("uvx --from git+https://github.com/org/repo@main tool", "git+https://github.com/org/repo@main"),
        ("uvx pkg>=1.2", "pkg>=1.2"),
        ("uvx pkg==1.*", "pkg==1.*"),
        ("uv tool run pkg", "pkg"),
        ("uv run --with mcp server.py", "mcp"),
        ("pipx run pkg", "pkg"),
        ("pipx run --spec pkg tool", "pkg"),
        ("npx --script-shell zsh pkg", "pkg"),
        ("npx --otp 123456 --before 2026-01-01 pkg", "pkg"),
        ("pnpm --package=pkg dlx tool", "pkg"),
        ("pnpm --package pkg dlx tool", "pkg"),
        ("uvx --torch-backend cpu --allow-insecure-host a.example pkg", "pkg"),
        ("uvx -w other tool==1.2", "other"),
        ("uvx pkg==1.x", "pkg==1.x"),
        ("npx pkg@1.2.x", "pkg@1.2.x"),
        ("npx org/repo#v1.2.3", "org/repo#v1.2.3"),
        ("npx org/repo#012345", "org/repo#012345"),
        ("uvx --from git+https://github.com/org/repo@v1.2.3 tool", "git+https://github.com/org/repo@v1.2.3"),
        ("timeout 30 npx pkg", "pkg"),
        ("timeout -k 5 --foreground 30 npx pkg", "pkg"),
        ("caffeinate -i -t 60 npx pkg", "pkg"),
        ("env -u TOKEN A=1 npx pkg", "pkg"),
        ("sudo -u someone npx pkg", "pkg"),
        ("mise exec node@22 -- npx pkg", "pkg"),
        ("op run --env-file .env -- npx pkg", "pkg"),
        ("deno run -A https://deno.land/x/pkg/mod.ts", "https://deno.land/x/pkg/mod.ts"),
        ("deno https://deno.land/x/pkg@main/mod.ts", "https://deno.land/x/pkg@main/mod.ts"),
        ("deno run --allow-read --import-map a.json npm:pkg", "npm:pkg"),
        ("deno run -A npm:pkg", "npm:pkg"),
        ("deno run -A jsr:@org/pkg@^1", "jsr:@org/pkg@^1"),
    ] {
        assert_eq!(line(text), is(Package, package), "{text}");
    }
    assert_eq!(hints("bash", &["-lc", "cd /tmp && FOO=1 npx -y 'pkg'"]), is(Package, "pkg"));
    assert_eq!(hints("npx -y pkg", &[]), is(Package, "pkg"));
}

#[test]
fn a_fixed_version_gives_no_hint() {
    for text in [
        "npx -y @org/pkg@1.2.3",
        "npx -y pkg@1.2.3-beta.1",
        "npx -y alias@npm:@org/pkg@1.2.3",
        "npx --script-shell zsh pkg@1.2.3",
        "npx --new-option zsh pkg",
        "uvx --new-option x pkg",
        "docker run --new-option x image",
        "docker run --sig-proxy false a/b",
        "deno run --new-option x npm:pkg",
        "timeout --new-option 5 npx pkg",
        "npx -y org/repo#0123456",
        "uvx --from git+https://github.com/org/repo@0123456 tool",
        "deno run https://deno.land/x/pkg@1.2.3/mod.ts",
        "deno run https://raw.example/org/repo/0123456789abcdef0123456789abcdef01234567/mod.ts",
        "deno run https://raw.example/org/repo@0123456789abcdef0123456789abcdef01234567/mod.ts",
        "deno run file:///Users/someone/server.ts",
        "timeout 30 node server.js",
        "mise exec node@22",
        "npx -y org/repo#0123456789abcdef0123456789abcdef01234567",
        "npx --no-install pkg",
        "npx --no -- pkg",
        "npx ./server",
        "npx -y pkg@${VERSION}",
        "npm run start",
        "npm start",
        "pnpm start",
        "yarn start",
        "bun run server.ts",
        "bun /Users/someone/server.ts",
        "node server.js",
        "node /Users/someone/npx/index.js",
        "uvx pkg==1.2.3",
        "uvx pkg[extra]==1.2",
        "uvx pkg@1.2.3",
        "uvx --from pkg==1.2.3 tool",
        "uvx --from git+https://github.com/org/repo@0123456789abcdef0123456789abcdef01234567 tool",
        "uvx --from /Users/someone/project tool",
        "uv run server.py",
        "uv --directory /Users/someone/project run server.py",
        "uv run --directory /Users/someone/project python -m server",
        "pipx run pkg==1.2.3",
        "deno run -A server.ts",
        "deno run -A npm:@org/pkg@1.2.3/server",
        "python3 -m server",
        "npx",
        "",
    ] {
        assert_eq!(line(text), [], "{text}");
    }
}

#[test]
fn an_image_without_its_digest_is_named() {
    let digest = "a".repeat(64);
    for (text, image) in [
        ("docker run -i --rm mcp/fetch", "mcp/fetch"),
        ("docker run -it --rm mcp/fetch:latest", "mcp/fetch:latest"),
        ("docker run -i --rm -e TOKEN ghcr.io/org/server:1.2.3 --flag", "ghcr.io/org/server:1.2.3"),
        ("docker run -i -eMODE=a --name x --network host org/server", "org/server"),
        ("docker container run --rm org/server", "org/server"),
        ("docker --context remote run org/server", "org/server"),
        ("podman run --rm org/server", "org/server"),
        ("podman run --no-hosts --no-hostname org/server", "org/server"),
        ("docker run -d org/server", "org/server"),
        ("docker run -P org/server", "org/server"),
        ("docker run -q org/server", "org/server"),
        ("docker run -dPq -p 80:80 org/server", "org/server"),
        ("docker run --sig-proxy=false org/server", "org/server"),
        ("docker run org/server@sha256:abc", "org/server@sha256:abc"),
    ] {
        assert_eq!(line(text), is(Image, image), "{text}");
    }
    for text in [format!("docker run -i --rm mcp/fetch@sha256:{digest}"), format!("docker run {digest}")] {
        assert_eq!(line(&text), [], "{text}");
    }
    assert_eq!(line(&format!("docker run {}", &digest[1..])), is(Image, &digest[1..]));
    for text in ["docker compose up", "docker exec -i box server", "docker mcp gateway run", "docker start -i box"] {
        assert_eq!(line(text), [], "{text}");
    }
}

#[test]
fn plain_http_away_from_this_mac() {
    assert_eq!(at("http://mcp.example.com/sse"), is(PlainHttp, "mcp.example.com"));
    assert_eq!(at("HTTP://mcp.example.com:8080"), is(PlainHttp, "mcp.example.com"));
    assert_eq!(at("ws://8.8.8.8/x"), is(PlainHttp, "8.8.8.8"));
    assert_eq!(at("http://localhost.example.com"), is(PlainHttp, "localhost.example.com"));
    assert_eq!(at("http://127.0.0.1.example.com"), is(PlainHttp, "127.0.0.1.example.com"));
    assert_eq!(at("http://localhost@example.com/"), is(PlainHttp, "example.com"));
    for (url, host) in [
        ("http://192.168.1.20:3000/mcp", "192.168.1.20"),
        ("http://10.0.0.5", "10.0.0.5"),
        ("http://[fe80::1%25en0]:80/", "fe80::1"),
        ("http://nas.local/mcp", "nas.local"),
        ("http://nas:8080", "nas"),
    ] {
        assert_eq!(at(url), is(PlainHttpLocal, host), "{url}");
    }
    assert_eq!(line("npx -y mcp-remote@1.2.3 http://mcp.example.com/sse"), is(PlainHttp, "mcp.example.com"));
    assert_eq!(line("server --url=http://mcp.example.com/sse"), is(PlainHttp, "mcp.example.com"));
    assert_eq!(at("http://100.128.0.1"), is(PlainHttp, "100.128.0.1"));
    assert_eq!(at("http://100.63.0.1"), is(PlainHttp, "100.63.0.1"));
    assert_eq!(hints("sh", &["-c", "tool --url 'http://mcp.example.com/sse'"]), is(PlainHttp, "mcp.example.com"));
    for given in ["server --namespace http://a.example/x", "server --xml-ns=http://a.example/x", "server xmlns:a=http://a.example/x", "server http://www.w3.org/2001/XMLSchema"] {
        assert_eq!(line(given), [], "{given}");
    }
}

#[test]
fn this_mac_in_every_notation_and_https() {
    for url in [
        "http://localhost:3000", "http://LOCALHOST.", "http://api.localhost", "http://127.0.0.1:8080/mcp", "http://127.9.9.9", "http://127.1",
        "http://2130706433/", "http://0x7f000001/", "http://0x7f.0.0.1", "http://0177.0.0.1", "http://[::1]:80/", "http://[0:0:0:0:0:0:0:1]/",
        "http://[::ffff:127.0.0.1]/", "http://0.0.0.0:80", "http://[::]/", "http://host.docker.internal:3000", "https://mcp.example.com",
        "http://${HOST}/mcp", "http://", "not an address",
        "http://100.64.0.1/mcp", "http://100.127.255.255", "http://www.w3.org/2001/XMLSchema",
    ] {
        assert_eq!(at(url), [], "{url}");
    }
}

#[test]
fn a_key_is_named_by_its_place_and_never_shown() {
    let entry = Entry {
        url: "https://mcp.example.com/mcp?api_key=abcdef123456",
        headers: vec![("Authorization", "Bearer abc123def456"), ("X-Api-Key", "${input:key}"), ("Accept", "application/json")],
        environment: vec![("GITHUB_TOKEN", GITHUB_KEY), ("DATABASE_URL", "postgres://user:hunter22@db.example.com/x"), ("SETTINGS", "{\"t\":\"ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8\"}")],
        arguments: vec!["--api-key", "abcdef123456", "--token=abcdef123456", "-e", "SLACK_TOKEN=abcdef123456", GITHUB_KEY],
        command: "server",
        ..Entry::default()
    };
    let found = entry.hints();
    let expected = [
        (KeyInAddress, ""), (KeyInHeader, "Authorization"), (KeyInEnvironment, "GITHUB_TOKEN"), (KeyInEnvironment, "DATABASE_URL"),
        (KeyInEnvironment, "SETTINGS"), (KeyInArgument, "--api-key"), (KeyInArgument, "--token"), (KeyInArgument, "SLACK_TOKEN"), (KeyInArgumentAt, "6"),
    ];
    assert_eq!(found.iter().map(|hint| (hint.kind, hint.detail.as_str())).collect::<Vec<_>>(), expected);
    let written = format!("{found:?}");
    assert!(!written.contains("abc") && !written.contains("ghp_") && !written.contains("hunter"));
}

#[test]
fn references_and_other_values_are_no_keys() {
    for value in [
        "${GITHUB_TOKEN}", "$GITHUB_TOKEN", "Bearer ${TOKEN}", "Bearer $TOKEN", "${env:TOKEN}", "${input:token}", "{env:TOKEN}", "{{token}}", "$(op read x)",
        "op://vault/item/field", "keychain:github", "<your token>", "your-api-key-here", "YOUR_API_KEY", "xxxxxxxxxxxx", "***", "changeme", "", "true", "none",
    ] {
        assert!(!keys::is_key("API_TOKEN", value), "{value}");
    }
    assert!(keys::is_key("API_TOKEN", "${TOKEN:-abcdef123456}"));
    for (name, value) in [
        ("TOKEN_FILE", "/run/secrets/token"), ("AWS_ACCESS_KEY_ID", "something-1234567"), ("MAX_TOKENS", "128000"), ("TOKEN_LIMIT", "128000"),
        ("SUPABASE_PUBLIC_KEY", "abcdef1234567890"), ("AUTH_TYPE", "oauth"), ("AUTH", "enabled"), ("KEYBOARD", "abcdef1234567890"),
        ("SSH_KEY", "/Users/someone/.ssh/id_ed25519"), ("MONKEY", "abcdef1234567890"), ("COMMIT", "0123456789abcdef0123456789abcdef01234567"),
        ("PATH", "/usr/bin:/bin"), ("COMPASS", "north"), ("TOKEN_BUDGET", "128000"), ("MAX_TOKEN", "128000"), ("CONTEXT_TOKEN_WINDOW", "200000"),
        ("PASS_THROUGH", "everything"), ("PWD", "/Users/someone"), ("PWD", "hunter2"), ("API_KEY", "~/.config/key"), ("API_KEY", "./key.txt"), ("API_KEY", "/run/key.txt"),
        ("API_KEY", "two words of text"), ("CERTIFICATE", "-----BEGIN CERTIFICATE-----\nMIIE\n-----END CERTIFICATE-----"),
    ] {
        assert!(!keys::is_key(name, value), "{name}");
    }
    for (name, value) in [("githubToken", "abcdef123456"), ("DB_PASSWORD", "hunter"), ("OPENAI_API_KEY", "abcdef123456"), ("ENCRYPTION_KEY", "abcdef1234567890"),
        ("DB_PASSWORD", "correct horse battery"), ("MYPASSWORD", "abc"), ("bearerToken", "abcdef123456"), ("API_TOKEN", "123456789"),
        ("NOTES", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"),
    ] {
        assert!(keys::is_key(name, value), "{name}");
    }
    assert_eq!(line("docker run -e GITHUB_TOKEN -e API_KEY=${API_KEY} img@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), []);
    assert_eq!(line("server --token-file /run/token --max-tokens 128000 --keyboard abcdef123456"), []);
}

#[test]
fn keys_in_command_lines_and_what_only_looks_like_one() {
    for (arguments, expected) in [
        (vec!["-c", "tool -H 'Authorization: Basic dXNlcjpwYXNz'"], is(KeyInArgument, "Authorization")),
        (vec!["-c", "tool --token abcdef123 x"], is(KeyInArgument, "--token")),
        (vec!["-c", "tool --password 'two words'"], is(KeyInArgument, "--password")),
        (vec!["Authorization:", "Bearer", "abcdef123456"], is(KeyInArgument, "Bearer")),
        (vec!["-c", "tool ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"], is(KeyInArgumentAt, "2")),
        (vec!["https://a.example/s/a1b2c3d4e5f6g7h8i9j0k1l2/mcp"], is(KeyInArgumentAt, "1")),
        (vec!["--token", "--port", "3000"], vec![]),
        (vec!["--token", "-abcdef123456"], vec![]),
        (vec!["--token", "your-token"], vec![]),
        (vec!["-c", "tool --token $TOKEN"], vec![]),
    ] {
        assert_eq!(hints("tool", &arguments), expected, "{arguments:?}");
    }
    let address = |part: &str| at(&format!("https://a.example/s/{part}/mcp"));
    assert_eq!(address("a1b2c3d4e5f6g7h8i9j0k1l2"), is(KeyInAddress, ""));
    for (part, is_key) in [
        ("a1b2c3d4e5f6g7h8i9j0k1l", false), ("abcdefghijklmnopq1r2s3uv", true), ("abcdefghijklmnopqr1s2tuv", false), ("abcdefghijklmnopqrs1t2u3", true),
        ("a1b2c3-d4e5f6-g7h8i9-j0k1l2", true), ("a1b2c3-d4e5f6-g7h8i9-j0k1-l2", false), ("0123456789abcdef0123456789abcdef", false),
    ] {
        assert_eq!(address(part) == is(KeyInAddress, ""), is_key, "{part}");
    }
    assert_eq!(hints("tool --token=abcdef123456", &[]), is(KeyInArgumentAt, "0"));
    assert_eq!(hints(&format!("/opt/{GITHUB_KEY}/tool"), &["x"]), is(KeyInArgumentAt, "0"));
    let shown = hints("uvx", &["--from", "git+https://someone:hunter2@a.example/org/repo", "tool"]);
    assert_eq!(shown[0], (Package, "git+https://***@a.example/org/repo".to_owned()));
}

#[test]
fn a_key_in_a_field_of_the_entry() {
    let entry = Entry { url: "https://a.example", others: vec![("bearerToken", "abcdef123456"), ("bearer_token_env_var", "MY_TOKEN_1234")], ..Entry::default() };
    assert_eq!(entry.hints(), [Hint { kind: KeyInField, detail: "bearerToken".to_owned() }]);
}

#[test]
fn shells_and_lines_have_limits() {
    let nested = |depth: usize| {
        let mut line = "npx pkg".to_owned();
        for _ in 1..depth {
            line = format!("sh -c \"{}\"", line.replace('\\', "\\\\").replace('"', "\\\""));
        }
        hints("sh", &["-c", &line])
    };
    assert_eq!(nested(3), is(Package, "pkg"));
    assert_eq!(nested(4), []);
    let far = |spaces: usize| hints("sh", &["-c", &format!("{};npx pkg", " ".repeat(spaces))]);
    assert_eq!(far(16 * 1024 - 8), is(Package, "pkg"));
    assert_eq!(far(16 * 1024), []);
}

#[test]
fn a_name_that_is_a_key_is_not_shown() {
    let entry = Entry { environment: vec![(GITHUB_KEY, GITHUB_KEY)], ..Entry::default() };
    assert_eq!(entry.hints(), [Hint { kind: KeyInEnvironment, detail: "***".to_owned() }]);
    assert_eq!(hints("npx", &["-y", GITHUB_KEY])[0].1, "***");
}

#[test]
fn the_whole_disk_and_the_whole_home_folder() {
    let server = "@modelcontextprotocol/server-filesystem@1.2.3";
    for path in ["/", "//", "/.", "/Users/..", "/System/Volumes/Data"] {
        assert_eq!(hints("npx", &["-y", server, path]), is(WholeDisk, path), "{path}");
    }
    for path in ["~", "~/", "$HOME", "${HOME}/", "${userHome}", "/Users", "/Users/someone", "/Users/someone/", "/Users/someone/Desktop/.."] {
        assert_eq!(hints("npx", &["-y", server, path]), is(WholeHome, path), "{path}");
    }
    for path in ["/Users/someone/Desktop", "~/Projects", "/Users/Shared", "/tmp", ".", "$HOMEWORK", "${HOME}/Documents", "--verbose"] {
        assert_eq!(hints("npx", &["-y", server, path]), [], "{path}");
    }
    assert_eq!(named("files", "/usr/local/bin/server", &["--root=/"]), is(WholeDisk, "/"));
    assert_eq!(named("files", "server", &["--allowed-directories", "/"]), is(WholeDisk, "/"));
    for arguments in [vec!["--exclude", "/"], vec!["--exclude=/"], vec!["--sep=/"], vec!["--sep", "/"], vec!["--base-path=/"], vec!["--base-path", "/"], vec!["--new", "/"], vec!["--exclude-dir=/"]] {
        assert_eq!(named("files", "server", &arguments), [], "{arguments:?}");
    }
    assert_eq!(hints("node", &["/Users/someone/Files/weather/dist/index.js", "/"]), []);
    assert_eq!(hints("node", &["/opt/filesystem/dist/index.js", "/"]), is(WholeDisk, "/"));
    assert_eq!(hints("node", &["/opt/filesystem/index.js", "/Users/someone"]), is(WholeHome, "/Users/someone"));
    assert_eq!(hints("server", &["--base", "/"]), []);
    assert_eq!(named("profile", "server", &["/"]), []);
}

#[test]
fn what_a_container_sees_of_this_mac() {
    let image = "img@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for (options, kind, path) in [
        ("-v /:/host", WholeDisk, "/"),
        ("-v/:/host:ro", WholeDisk, "/"),
        ("--volume=/Users/someone:/work", WholeHome, "/Users/someone"),
        ("--volume ${HOME}:/work", WholeHome, "${HOME}"),
        ("--mount type=bind,src=/,dst=/host", WholeDisk, "/"),
        ("--mount type=bind,source=$HOME,target=/host", WholeHome, "$HOME"),
    ] {
        assert_eq!(line(&format!("docker run -i --rm {options} {image}")), is(kind, path), "{options}");
    }
    for options in ["-v /Users/someone/work:/", "-v data:/data", "-v /data", "-w /", "--mount type=volume,src=data,dst=/"] {
        assert_eq!(line(&format!("docker run -i --rm {options} {image} /")), [], "{options}");
    }
}

#[test]
fn hostile_input_has_limits() {
    let many = vec!["--volume=/:/a"; 5000];
    let arguments: Vec<&str> = ["run"].into_iter().chain(many).chain(["image"]).collect();
    assert!(hints("docker", &arguments).len() <= MAXIMUM_HINTS);
    let environment: Vec<String> = (0..100).map(|n| format!("TOKEN{n}_SECRET")).collect();
    let entry = Entry { environment: environment.iter().map(|name| (name.as_str(), "abcdef123456")).collect(), ..Entry::default() };
    assert_eq!(entry.hints().len(), MAXIMUM_HINTS);
    for text in ["${", "$(", "<", "{{", "=", ":", "'\\", "é=", "://", "@", "-v", " ", "\"' '\" ", "a b"] {
        let long = text.repeat(20_000);
        hints(&long, &[&long, "-c", &long]);
        hints("bash", &["-c", &long]);
        at(&format!("http://{long}"));
        keys::is_key("TOKEN", &long);
    }
    assert!(hints("npx", &["-y", &"a".repeat(5000)])[0].1.len() <= MAXIMUM_DETAIL);
}

#[test]
fn a_hint_does_not_show_a_key() {
    for (command, arguments) in [("npx", vec!["--password=", "hunter2"]), ("npx", vec!["-y", "--token", "hunter2"]), ("docker", vec!["run", "--password=", "hunter2"]), ("files", vec!["--token=", "/"])] {
        let entry = Entry { name: "files", command, arguments: arguments.clone(), ..Entry::default() };
        assert!(entry.hints().iter().all(|hint| !hint.detail.contains("hunter2") && hint.kind != WholeDisk), "{arguments:?} {:?}", entry.hints());
    }
    assert_eq!(hints("docker", &["run", "-i", "token-optimizer:latest"]), is(Image, "token-optimizer:latest"));
}
