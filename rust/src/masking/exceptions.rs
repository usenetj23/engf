
use super::names::{is_reference, is_version, kind, Name};
use crate::json::Value;

const SCHEMES: [&str; 5] = ["bearer", "basic", "token", "apikey", "digest"];
const SETTINGS: [&str; 18] = [
    "true", "false", "none", "null", "undefined", "yes", "no", "on", "off", "oauth", "oauth2", "basic", "bearer", "digest", "auto", "enabled", "disabled", "default",
];
const SCOPES: [&str; 9] = ["read", "write", "all", "admin", "none", "delete", "full", "manage", "latest"];
const FILES: [&str; 9] = [".pem", ".key", ".crt", ".cer", ".p8", ".p12", ".pfx", ".der", ".pub"];
const UNITS: [&str; 15] = ["ms", "s", "sec", "second", "seconds", "min", "minute", "minutes", "h", "hour", "hours", "day", "days", "times", "bytes"];
const READERS: [&str; 8] = ["security", "op", "gh", "cat", "pass", "aws", "gcloud", "vault"];
const COMMITS: [&str; 9] = ["commit", "sha", "sha1", "sha256", "rev", "revision", "ref", "digest", "hash"];
const MAXIMUM_VALUE: usize = 4096;

pub fn is_scheme(text: &str) -> bool {
    SCHEMES.iter().any(|scheme| text.eq_ignore_ascii_case(scheme))
}

pub fn holds_key(name: Name, value: &str) -> bool {
    let is_quote = |c: char| matches!(c, '"' | '\'' | '\\');
    let value = value.trim().trim_matches(is_quote).trim();
    if name == Name::Plain || value.chars().all(|c| c == '*' || c.is_whitespace() || is_quote(c)) {
        return false;
    }
    if value.len() > MAXIMUM_VALUE {
        return true;
    }
    let after = value.split_once(char::is_whitespace).filter(|(scheme, _)| is_scheme(scheme)).map_or(value, |(_, rest)| rest.trim());
    if is_reference(after) || is_reading(after) {
        return false;
    }
    let is_exempt = match name {
        Name::Plain => true,
        Name::Key | Name::Password => false,
        Name::Folder => is_path(value),
        Name::Vague => is_place(value) || is_key_file(value) || is_amount(value) || is_open_object(value) || is_setting(value),
        Name::About => is_place(value) || is_amount(value) || is_version(value) || !may_be_key(value),
    };
    !is_exempt
}

pub fn is_tag(name: Name, value: &str) -> bool {
    let is_word = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-');
    let is_scope = |part: &str| {
        let mut words = part.rsplit(':');
        words.next().is_some_and(|last| SCOPES.contains(&last)) && words.all(is_word)
    };
    name != Name::Password && value.len() <= MAXIMUM_VALUE && (is_version(value) || value.split(',').all(is_scope))
}

fn is_setting(value: &str) -> bool {
    SETTINGS.iter().any(|word| value.eq_ignore_ascii_case(word))
}

fn may_be_key(value: &str) -> bool {
    let has = |test: fn(&u8) -> bool| value.as_bytes().iter().any(test);
    let is_word = value.chars().all(|c| c.is_alphanumeric() || "-_.".contains(c));
    has(u8::is_ascii_digit) && has(u8::is_ascii_alphabetic) && (value.len() >= 8 || !is_word)
}

fn is_amount(value: &str) -> bool {
    value.split([',', ';']).all(|part| {
        let (number, unit) = part.trim().split_once(' ').unwrap_or((part.trim(), ""));
        !number.is_empty() && number.len() <= 6 && number.bytes().all(|b| b.is_ascii_digit()) && (unit.is_empty() || UNITS.contains(&unit))
    })
}

fn is_plain_path(text: &str) -> bool {
    text.chars().all(|c| c.is_alphanumeric() || "-_./~%".contains(c))
}

fn is_path(value: &str) -> bool {
    ["/", "~/", "./", "../"].iter().any(|start| value.starts_with(start)) && is_plain_path(value)
}

fn is_place(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else { return is_path(value) };
    let (server, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = server.split_once(':').unwrap_or((server, ""));
    !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_lowercase()) && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && is_plain_path(host) && is_plain_path(path)
}

fn is_key_file(value: &str) -> bool {
    is_plain_path(value) && FILES.iter().any(|end| value.strip_suffix(end).is_some_and(|name| !name.is_empty()))
}

fn is_reading(value: &str) -> bool {
    let inner = value.strip_prefix("$(").and_then(|rest| rest.strip_suffix(')')).or_else(|| value.strip_prefix('`').and_then(|rest| rest.strip_suffix('`')));
    inner.is_some_and(|inner| {
        let mut words = inner.split_whitespace();
        !inner.contains(|c: char| c.is_control() || "()|&;<>$`\\".contains(c))
            && words.next().is_some_and(|program| READERS.contains(&program.rsplit('/').next().unwrap_or(program)))
            && words.all(|word| !may_be_key(word) || is_path(word) || is_reference(word))
    })
}

fn is_open_object(value: &str) -> bool {
    let is_program = |text: &str| is_plain_path(text) && !text.bytes().any(|b| b.is_ascii_digit());
    let Some(Value::Object(members)) = Some(value).filter(|value| value.starts_with('{')).and_then(|value| Value::read_exact(64, value.as_bytes())) else { return false };
    members.iter().all(|(name, value)| match (name.as_str(), value) {
        ("type" | "method" | "mode", Value::Text(text)) => is_setting(text),
        ("command", Value::Text(text)) => is_program(text),
        ("enabled", Value::Bool(_)) => true,
        _ => false,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Commit,
    Project,
}

impl Place {
    pub fn fits(self, value: &str) -> bool {
        match self {
            Self::Commit => matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit()),
            Self::Project => value.len() == 20 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
        }
    }
}

pub fn names_a_place(name: &str) -> Option<Place> {
    let mut words = name.trim_start_matches('-').rsplit(['-', '_']);
    let last = words.next().filter(|_| kind(name) != Name::Key)?.to_ascii_lowercase();
    if last == "project" || (last == "ref" && words.next() == Some("project")) {
        return Some(Place::Project);
    }
    COMMITS.contains(&last.as_str()).then_some(Place::Commit)
}
