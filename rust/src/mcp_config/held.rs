
use super::keys::{holds_key, is_placeholder, literal, without_scheme};
use super::launch::commands;
use crate::json::Value;
use crate::masking::names::{is_reference, is_version, kind, words as words_of, Name};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Held {
    No,
    Maybe,
    Yes,
}

use Held::{Maybe, No, Yes};

const USER_OPTIONS: [&str; 6] = ["-u", "--user", "--proxy-user", "--userpwd", "--userpass", "--login"];
const HEADER_OPTIONS: [&str; 3] = ["-H", "--header", "--headers"];
const CONTAINERS: [&str; 7] = ["docker", "podman", "nerdctl", "container", "docker-compose", "podman-compose", "kubectl"];
const CLIENTS: [&str; 6] = ["curl", "wget", "http", "https", "xh", "curlie"];
const DATABASES: [&str; 5] = ["mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump"];
const SOURCES: [&str; 10] = ["npm", "jsr", "github", "gitlab", "bitbucket", "git", "file", "workspace", "docker", "image"];
const OPEN_HEADERS: [&str; 6] = ["idempotency", "surrogate", "cache", "partition", "routing", "sec"];
const MAXIMUM_DEPTH: usize = 3;
const MAXIMUM_VALUES: usize = 4096;

pub fn a_key(command: &[&str], address: &str, names: &[&str]) -> Held {
    let in_names = if names.iter().any(|name| holds_key(name)) { Yes } else { No };
    in_command(command, 0).max(in_address(address)).max(in_names)
}

fn in_command(words: &[&str], depth: usize) -> Held {
    let mut found = No;
    let (mut is_container, mut is_database, mut is_sshpass) = (false, false, false);
    let mut before = "";
    let mut after_scheme = false;
    for word in words {
        let option = std::mem::replace(&mut before, word);
        let program = word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase();
        let is_one = |list: &[&str]| list.contains(&program.as_str());
        is_container = (is_container || is_one(&CONTAINERS)) && !is_one(&CLIENTS);
        is_database |= is_one(&DATABASES);
        is_sshpass |= is_one(&["sshpass"]);
        if std::mem::take(&mut after_scheme) {
            found = found.max(after_a_scheme(word));
        }
        let is_scheme = ["bearer", "basic"].iter().any(|scheme| word.eq_ignore_ascii_case(scheme));
        if is_scheme {
            after_scheme = true;
        } else if option.starts_with('-') && !option.contains('=') && !word.starts_with('-') && !option.ends_with("otp") {
            found = found.max(under(option, word));
        }
        let glued = word.strip_prefix("-p").filter(|_| is_database || is_sshpass).filter(|value| has_letter_and_digit(value));
        if let Some(password) = glued.or((is_sshpass && option == "-p").then_some(*word)) {
            found = found.max(of_kind(Name::Password, password));
        }
        let (name, value) = if USER_OPTIONS.contains(&option) { (option, *word) } else { word.split_once('=').unwrap_or(("", "")) };
        if USER_OPTIONS.contains(&name) && !is_container && is_user_with_password(value) {
            found = found.max(Maybe);
        }
        let name_before = option.strip_suffix(':').unwrap_or("");
        let header = word.strip_prefix("--header=").or_else(|| word.strip_prefix("-H")).filter(|header| !header.is_empty()).unwrap_or(word);
        let is_header = header.len() < word.len() || HEADER_OPTIONS.contains(&option) || header.contains(": ");
        found = found.max(if is_header { header_line(header) } else { header_value(name_before, word) });
        found = found.max(in_word(word, depth));
        if found == Yes {
            break;
        }
    }
    found
}

fn in_word(word: &str, depth: usize) -> Held {
    if holds_key(word) {
        return Yes;
    }
    let mut found = in_host_form(word).max(in_address(word)).max(in_connection(word)).max(in_json(word, depth));
    let has_space = word.contains(char::is_whitespace);
    let mut rest = Some(word).filter(|word| !has_space || word.starts_with('-'));
    for _ in 0..MAXIMUM_DEPTH {
        let Some((name, value)) = rest.and_then(|rest| rest.split_once('=')) else { break };
        if !name.contains(|c: char| c.is_whitespace() || ":;,{?&".contains(c)) {
            found = found.max(under(name, value));
        }
        rest = Some(value);
    }
    if has_space && depth < MAXIMUM_DEPTH {
        for command in commands(word) {
            let words: Vec<&str> = command.iter().map(String::as_str).collect();
            found = found.max(in_command(&words, depth.saturating_add(1)));
        }
    }
    found
}

fn under(name: &str, value: &str) -> Held {
    let words = words_of(name);
    let is_password_or_key = |name: &str| matches!(kind(name), Name::Password | Name::Key);
    let ends = match words.as_slice() {
        [.., before, last] => is_password_or_key(last) || (last == "key" && is_password_or_key(&format!("{before}-{last}"))),
        [last] => is_password_or_key(last),
        [] => false,
    };
    if ends { of_kind(kind(name), value) } else { No }
}

fn of_kind(name: Name, value: &str) -> Held {
    if !is_value(value) {
        return No;
    }
    let value = literal(value);
    let value = without_scheme(&value);
    let is_word = value.bytes().all(|b| b.is_ascii_alphabetic());
    match name {
        Name::Password if value.len() >= 4 && !is_word && !value.bytes().all(|b| b.is_ascii_digit()) => Yes,
        Name::Password if value.len() >= 4 => Maybe,
        Name::Key if value.len() >= 6 && has_letter_and_digit(value) => Yes,
        _ => No,
    }
}

fn has_letter_and_digit(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_digit()) && text.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_value(text: &str) -> bool {
    let value = literal(text);
    let value = without_scheme(&value);
    let is_place = value.contains("://") || ["/", "~/", "./", "../"].iter().any(|start| value.starts_with(start));
    let is_other = value.starts_with(['{', '[']) || value == "latest" || value.eq_ignore_ascii_case("oauth2") || is_version(value.split('-').next().unwrap_or(""));
    !text.contains("***") && !is_reference(without_scheme(text)) && !is_place && !is_other && !is_placeholder(value)
}

fn after_a_scheme(value: &str) -> Held {
    let is_base64 = value.len().is_multiple_of(4) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) && value.bytes().skip(1).any(|b| b.is_ascii_uppercase()) && value.bytes().any(|b| b.is_ascii_lowercase());
    match value.len() {
        8.. if is_base64 && is_value(value) => Yes,
        8.. if !value.contains(char::is_whitespace) => of_kind(Name::Key, value),
        _ => No,
    }
}

fn header_line(header: &str) -> Held {
    header.split_once(':').map_or(No, |(name, value)| header_value(name, value))
}

fn header_value(name: &str, value: &str) -> Held {
    let words = words_of(name);
    let is_name = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && (name.contains('-') || name.eq_ignore_ascii_case("authorization"));
    let is_for_key = match kind(name) {
        Name::Key | Name::Password => true,
        Name::Vague => words.iter().any(|word| word == "key" || word == "auth"),
        _ => false,
    };
    let is_open = words.iter().any(|word| OPEN_HEADERS.contains(&word.as_str()));
    if is_name && !name.starts_with('-') && is_for_key && !is_open { of_kind(Name::Key, value).min(Maybe) } else { No }
}

fn is_user_with_password(text: &str) -> bool {
    text.split_once(':').is_some_and(|(user, password)| {
        let is_number = password.bytes().all(|b| b.is_ascii_digit());
        !user.is_empty() && !user.contains('/') && user != password && !is_number && !user.eq_ignore_ascii_case("localhost") && is_value(password)
    })
}

fn in_host_form(word: &str) -> Held {
    let Some((user, host)) = word.rsplit_once('@').filter(|_| !word.contains("://")) else { return No };
    let user = user.split_once('=').map_or(user, |(_, value)| value);
    if user.contains(['/', ' ', ',']) || !is_user_with_password(user) || user.split(':').next().is_some_and(|source| SOURCES.contains(&source)) {
        return No;
    }
    if ["tcp(", "tcp6(", "unix("].iter().any(|start| host.starts_with(start)) {
        return user.split_once(':').map_or(No, |(_, password)| of_kind(Name::Password, password));
    }
    let Some((host, port)) = host.split('/').next().and_then(|host| host.rsplit_once(':')) else { return No };
    let is_port = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
    if is_port && !host.is_empty() && host != "localhost" { Maybe } else { No }
}

fn in_address(text: &str) -> Held {
    let Some((_, rest)) = text.split_once("://") else { return No };
    if holds_key(text) {
        return Yes;
    }
    let rest = rest.split('#').next().unwrap_or("");
    let (place, query) = rest.split_once('?').unwrap_or((rest, ""));
    let server = place.split('/').next().unwrap_or("");
    let user = server.rsplit_once('@').and_then(|(user, _)| user.split_once(':')).map_or(No, |(name, password)| {
        if name == password { No } else { of_kind(Name::Password, password) }
    });
    query.split('&').filter_map(|pair| pair.split_once('=')).map(|(name, value)| under(name, value)).fold(user, Held::max)
}

fn in_connection(word: &str) -> Held {
    let parts: Vec<(&str, &str)> = word.split(';').filter_map(|part| part.split_once('=')).collect();
    if parts.len() < 2 {
        return No;
    }
    let is_key = |name: &str| ["accountkey", "sharedaccesskey", "sharedaccesssignature"].iter().any(|key| name.eq_ignore_ascii_case(key));
    parts.iter().map(|(name, value)| if is_key(name.trim()) { of_kind(Name::Key, value) } else { under(name.trim(), value) }).fold(No, Held::max)
}

fn in_json(word: &str, depth: usize) -> Held {
    let is_json = word.trim_start().starts_with(['{', '[']) && depth < MAXIMUM_DEPTH;
    let value = is_json.then(|| Value::read_exact(MAXIMUM_VALUES, word.as_bytes())).flatten();
    value.map_or(No, |value| in_value("", &value, depth.saturating_add(1)))
}

fn in_value(name: &str, value: &Value, depth: usize) -> Held {
    if depth > MAXIMUM_DEPTH.saturating_mul(2) {
        return No;
    }
    match value {
        Value::Text(text) => under(name, text).max(if holds_key(text) { Yes } else { in_address(text) }),
        Value::List(items) => {
            let words: Vec<&str> = items.iter().filter_map(Value::text).collect();
            items.iter().filter(|item| item.text().is_none()).map(|item| in_value(name, item, depth.saturating_add(1))).fold(in_command(&words, MAXIMUM_DEPTH), Held::max)
        }
        Value::Object(members) => members.iter().map(|(name, value)| in_value(name, value, depth.saturating_add(1))).fold(No, Held::max),
        _ => No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "9a8b7c6d-1234-4abc-9def-0123456789ab";
    const GITHUB_KEY: &str = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";

    #[test]
    fn told_when_a_key_was_there() {
        for command in [
            &["tool", "--api-key", "abc123def"][..], &["tool", "--password", "hunter2"], &["tool", "--password=hunter2"], &["tool", GITHUB_KEY], &["mysql", "-phunter2"], &["sshpass", "-p", "hunter2"],
            &["sshpass", "-phunter2"], &["sh", "-c", "mysql -phunter2 x"], &["tool", "Authorization: Basic dXNlcjpwYXNz"],
            &["tool", "AccountName=a;AccountKey=abc/def+1==;x=y"], &["tool", "Server=x;Password=hunter2"], &["tool", "https://user:hunter2@a.example/x"], &["tool", "{\"api_key\":\"abc123def\"}"],
            &["tool", "{\"a\":{\"args\":[\"--password\",\"hunter2\"]}}"], &["tool", "Authorization:", "Bearer", "abc123def456"], &["sh", "-c", "tool --token \"abc 123 def\""], &["tool", "--token", "abc 123 def"],
            &["tool", "--dsn", "admin:hunter2@tcp(h:1)/x"], &["tool", "--dsn=admin:hunter2@tcp(h:1)/x"], &["docker", "run", "-e", "API_KEY=abc123def", "img"], &["docker", "run", "-eAPI_KEY=abc123def"],
            &["tool", "--header", "Authorization: Bearer abc123def456"], &["tool", "--env=API_KEY=abc123def"], &["tool", "https://a.example/x?api_key=abc123def"],
        ] {
            assert_eq!(a_key(command, "", &[]), Yes, "{command:?}");
        }
        assert_eq!(a_key(&["tool"], "https://u:hunter2@a.example/x", &[]), Yes);
        assert_eq!(a_key(&["tool"], "", &["A", GITHUB_KEY]), Yes);
        assert_eq!(a_key(&["tool"], "", &["-----BEGIN PRIVATE KEY-----"]), Yes);
    }

    #[test]
    fn asked_to_check_when_only_the_form_says_so() {
        for command in [
            &["tool", "--header", "X-Api-Key: ab hunter2"][..], &["tool", "-H", "X-Auth: hunter2"], &["tool", "--header", "Ocp-Apim-Subscription-Key: hunter2"], &["tool", "--header=X-Auth: hunter2"],
            &["sh", "-c", "curl -H 'X-Auth: hunter2' x"], &["tool", "X-Api-Key:", "hunter2"], &["tool", "user:hunter2@db.example:5432/x"], &["tool", "--user", "admin:hunter2"], &["tool", "--user=admin:hunter2"],
            &["curl", "-u", "admin:hunter2"], &["docker", "run", "img", "curl", "-u", "admin:hunter2"], &["tool", "--user", "alice:staff"], &["tool", "--password", "swordfish"],
        ] {
            assert_eq!(a_key(command, "", &[]), Maybe, "{command:?}");
        }
    }

    #[test]
    fn silent_when_it_is_not_sure() {
        for command in [
            &["az", "--subscription", UUID][..], &["tool", "--tenant", UUID], &["tool", "--uuid", UUID], &["docker", "run", "--user", "node:node", "x"], &["docker", "run", "-u", "root:root"],
            &["docker", "run", "--user", "node:staff"], &["tool", "-u", "1000:1000"], &["tool", "--user", "node:node"], &["tool", "--user", "localhost:3000"],
            &["tool", "--model", "gpt-4o-mini-2024-07-18"], &["kubectl", "exec", "-i", "my-app-7d9f8b6c5d-x2k4q"], &["go", "run", "github.com/x/y@v0.0.0-20240102150405-0123456789ab"],
            &["tool", "--client-id=123456789012-abcdefghij1234567890klmnopqrstuv.apps.googleusercontent.com"], &["tool", "--client-id", "123456789012-abcdefghij1234567890klmnopqrstuv.apps.googleusercontent.com"],
            &["tool", "Authorization: Bearer <token>"], &["tool", "--session", "work"], &["tool", "--signature", "v2"], &["tool", "--pat", "src/**"],
            &["tool", "--scopes", "repo:read,token:write"], &["tool", "--toolsets", "secret_protection:all"], &["tool", "{\"auth\":{\"type\":\"oauth\"}}"], &["tool", "{\"auth\":{\"type\":\"oauth2-with-pkce\"}}"],
            &["tool", "{\"key\":\"name\"}"], &["tool", "a:b@c"], &["tool", "--filter", "name:foo@bar"], &["/mcp-server-for-Team42-Production-v3/"], &["tool", "/mcp-server-for-Team42-Production-v3/"],
            &["tool", "ConnectionStrings:Default"], &["docker", "run", "token-optimizer:latest"], &["docker", "run", "my-token:latest"], &["docker", "run", "my-token:1.2.3-beta"], &["docker", "run", "my-token:build123"],
            &["tool", "Cookie: sid=***"], &["tool", "--password", "=***"], &["tool", "--password =***"], &["tool", "--token", "***"], &["tool", "Authorization: Bearer ***"],
            &["tool", "X-Api-Key: ***"], &["tool", "TOKEN=***"], &["tool", "https://a.example/s/***/x"], &["tool", "--user", "admin:***"], &["mysql", "-p***"], &["mysql", "-p", "database"],
            &["tool", "--password", "${PASSWORD}"], &["tool", "X-Auth-Type: oauth2-pkce"], &["tool", "-p", "3000"], &["tool", "--sort-key", "created_at_2024"],
            &["tool", "--commit", "0123456789abcdef0123456789abcdef01234567"], &["tool", "a1B2c3D4e5F6g7H8i9J0k1L2"], &["tool", "--token", "$(cat x)"], &["tool", "--password", "$(op read x)"],
            &["tool", "{\"password\":\"\"}"], &["tool", "{\"password\":null}"], &["tool", "{\"password\":true}"], &["tool", "{\"password\":\"true\"}"], &["tool", "{\"password_policy\":\"strict\"}"],
            &["tool", "{\"passwordField\":\"pw_hash\"}"], &["tool", "Server=x;Password=;"], &["tool", "Password=;"], &["tool", "Server=x;Password=${PW}"], &["tool", "Password=${PW}"],
            &["mysql", "-p3306"], &["mysql", "-port", "3306"], &["mysql", "-path", "/a"], &["mysql", "-project", "x"], &["tool", "npm:lodash@registry:4873"], &["tool", "image:tag@localhost:5000"],
            &["tool", "--header", "Idempotency-Key: abc123def"], &["tool", "--header", "Surrogate-Key: abc123def"], &["tool", "--header", "X-Auth: oauth2"], &["tool", "Authorization: Bearer %TOKEN1%"],
            &["tool", "--pass", "1"], &["sh", "-c", "PASS=1 npx x"], &["PASS=1 npx x"], &["TOKEN=${A} npx server2"], &["tool", "postgres://postgres:postgres@localhost/x"], &["tool", "https://a.example/s/abcd1234abcd1234abcd1234/x"],
            &["tool", "https://a.example/${TOKEN}?token=${TOKEN}"], &["tool", "--password", "--port"], &["tool", "--otp", "abc123def"],
        ] {
            assert_eq!(a_key(command, "", &[]), No, "{command:?}");
        }
        assert_eq!(a_key(&["tool"], "https://a.example/mcp", &["ProgramFiles(x86)", "AzureWebJobsStorage2025Connection", "ConnectionStrings:Default", "a b"]), No);
        assert_eq!(a_key(&[], "", &[]), No);
    }

    #[test]
    fn hostile_input_takes_little_time() {
        for text in ["a b ", "--token ", "=", "a=", ":", "@", "a:b@c:1 ", "{\"a\":", "[", "\"", "'", ";a=", "${", "Bearer ", "://", "&a="] {
            let long = text.repeat(200_000 / text.len());
            let started = std::time::Instant::now();
            a_key(&["sh", "-c", &long, "--password", &long], &long, &[&long]);
            assert!(started.elapsed().as_secs() < 8, "{text}");
        }
    }
}
