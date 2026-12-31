
use super::launch::commands;
use crate::masking::names::{is_version, is_known_key, kind, Name};

const PLACEHOLDERS: [&str; 10] = ["your", "changeme", "change-me", "change_me", "placeholder", "example", "replace", "insert", "redacted", "dummy"];
const EMPTY_WORDS: [&str; 10] = ["true", "false", "none", "null", "undefined", "yes", "no", "on", "off", "oauth"];
const REFERENCES: [&str; 9] = ["op://", "keychain:", "keychain://", "vault:", "vault://", "env:", "file:", "secret://", "bws://"];
const SCHEMES: [&str; 4] = ["bearer ", "basic ", "token ", "apikey "];
const MAXIMUM_VALUE: usize = 16 * 1024;

fn beginning(text: &str) -> &str {
    let end = (0..=text.len().min(MAXIMUM_VALUE)).rev().find(|end| text.is_char_boundary(*end));
    text.get(..end.unwrap_or(0)).unwrap_or("")
}

pub(super) fn literal(value: &str) -> String {
    let value = beginning(value).trim().trim_matches(['"', '\'']);
    if REFERENCES.iter().any(|start| value.starts_with(start)) {
        return String::new();
    }
    let mut out = String::new();
    let mut rest = value;
    while let Some(letter) = rest.chars().next() {
        let after = rest.get(letter.len_utf8()..).unwrap_or("");
        let closed = |open: &str, close: &str| rest.strip_prefix(open).and_then(|inner| inner.split_once(close));
        if let Some((inner, tail)) = closed("${", "}") {
            out.push_str(inner.split_once(":-").map_or("", |(_, default)| default));
            rest = tail;
        } else if let Some((_, tail)) = closed("$(", ")").or_else(|| closed("{{", "}}").map(|(inner, tail)| (inner, tail.trim_start_matches('}')))).or_else(|| closed("<", ">")) {
            rest = tail;
        } else if let Some((_, tail)) = closed("{", "}").filter(|(inner, _)| inner.starts_with("env:") || inner.starts_with("file:")) {
            rest = tail;
        } else if letter == '$' && after.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            rest = after.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        } else {
            out.push(letter);
            rest = after;
        }
    }
    out
}

pub(super) fn without_scheme(value: &str) -> &str {
    let value = value.trim();
    SCHEMES
        .iter()
        .find_map(|scheme| value.get(..scheme.len()).filter(|start| start.eq_ignore_ascii_case(scheme)).and_then(|_| value.get(scheme.len()..)))
        .unwrap_or(if SCHEMES.iter().any(|scheme| scheme.trim().eq_ignore_ascii_case(value)) { "" } else { value })
        .trim()
}

pub(super) fn is_placeholder(value: &str) -> bool {
    let lower = value.to_lowercase();
    lower.chars().all(|c| "*x.-_ ".contains(c)) || EMPTY_WORDS.contains(&lower.as_str()) || PLACEHOLDERS.iter().any(|word| lower.contains(word))
}

pub fn is_key(name: &str, value: &str) -> bool {
    holds_value(kind(name), value)
}

fn holds_value(name: Name, value: &str) -> bool {
    let value = literal(value);
    let value = without_scheme(&value);
    if holds_key(value) {
        return true;
    }
    if value.contains("://") {
        return in_address(value);
    }
    if is_placeholder(value) {
        return false;
    }
    let is_other = value.contains("***") || value.starts_with(['{', '[']) || value == "latest" || is_version(value.split('-').next().unwrap_or(""));
    let is_word = !is_other && !value.contains(char::is_whitespace);
    let is_path = value.starts_with('/') || value.starts_with("~/") || value.starts_with("./");
    match name {
        Name::Plain | Name::About | Name::Folder => false,
        Name::Password => !value.contains("***"),
        Name::Key => is_word && !is_path && value.len() >= 6 && !value.contains('*'),
        Name::Vague => is_word && !is_path && value.len() >= 12 && value.contains(|c: char| c.is_ascii_digit()) && value.contains(|c: char| c.is_ascii_alphabetic()),
    }
}

pub fn holds_key(text: &str) -> bool {
    let is_private_key = text.split_once("-----BEGIN ").is_some_and(|(_, rest)| rest.split("-----").next().is_some_and(|name| name.ends_with("PRIVATE KEY")));
    is_private_key
        || text.split(|c: char| c.is_whitespace() || "\"'`,;{}()[]=:/?&@".contains(c)).any(|word| is_known_key(word) && !is_placeholder(word))
}

fn is_random(text: &str) -> bool {
    let is_plain = text.len() >= 24 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_+=".contains(&b));
    let changes = text.as_bytes().windows(2).filter(|pair| matches!(pair, [a, b] if a.is_ascii_digit() != b.is_ascii_digit())).count();
    let marks = text.bytes().filter(|b| *b == b'-' || *b == b'_').count();
    is_plain && changes >= 5 && marks < 4 && !text.bytes().all(|b| b.is_ascii_hexdigit()) && !is_placeholder(text)
}

pub fn in_address(address: &str) -> bool {
    let Some((_, rest)) = beginning(address).split_once("://") else { return false };
    let rest = rest.split('#').next().unwrap_or("");
    let (place, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (server, path) = place.split_once('/').unwrap_or((place, ""));
    let is_secret = |text: &str| {
        let text = literal(text);
        !is_placeholder(&text) && (is_known_key(&text) || is_random(&text))
    };
    let in_user = server.rsplit_once('@').is_some_and(|(user, _)| match user.split_once(':') {
        Some((name, password)) => !is_placeholder(&literal(password)) || is_secret(name),
        None => is_secret(user),
    });
    in_user
        || path.split('/').any(is_secret)
        || query.split('&').filter_map(|pair| pair.split_once('=')).any(|(name, value)| is_secret(value) || (!value.contains("://") && is_key(name, value)))
}

pub fn in_arguments(arguments: &[&str]) -> Vec<Result<String, usize>> {
    in_words(arguments, 0)
}

fn in_words(arguments: &[&str], depth: usize) -> Vec<Result<String, usize>> {
    let mut found = Vec::new();
    let mut option: Option<(&str, Name)> = None;
    for (index, argument) in arguments.iter().enumerate() {
        if let Some((name, kind)) = option.take().filter(|_| !argument.starts_with('-')) {
            if holds_value(kind, argument) {
                found.push(Ok(name.to_owned()));
                continue;
            }
        }
        if let Some(name) = in_argument(argument, 0) {
            found.push(name.ok_or(index.saturating_add(1)));
        } else if depth < 3 && argument.contains(char::is_whitespace) {
            for command in commands(argument) {
                let words: Vec<&str> = command.iter().map(String::as_str).collect();
                found.extend(in_words(&words, depth.saturating_add(1)).into_iter().map(|key| key.or(Err(index.saturating_add(1)))));
            }
        } else if argument.eq_ignore_ascii_case("bearer") {
            option = Some(("Bearer", Name::Key));
        } else if (argument.starts_with('-') || argument.ends_with(':')) && !argument.contains('=') {
            let name = argument.trim_end_matches(':');
            option = Some((name, kind(name))).filter(|(name, kind)| *kind != Name::Plain && !name.ends_with("otp"));
        }
    }
    found
}

fn in_argument(argument: &str, depth: usize) -> Option<Option<String>> {
    if let Some((name, value)) = argument.find(['=', ':']).filter(|_| depth < 3).and_then(|place| argument.split_at_checked(place)) {
        let is_name = !name.is_empty() && !name.contains(char::is_whitespace) && !value.starts_with("://");
        let value = value.get(1..).unwrap_or("");
        if is_name && is_key(name, value) && kind(name) != Name::Plain {
            let name = name.strip_prefix("-e").filter(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase())).unwrap_or(name);
            return Some(Some(name.to_owned()));
        }
        if is_name {
            if let Some(inner) = in_argument(value, depth.saturating_add(1)) {
                return Some(inner.or_else(|| Some(name.to_owned())));
            }
        }
    }
    let text = literal(argument);
    (in_address(argument) || holds_key(&text) || is_random(&text)).then_some(None)
}
