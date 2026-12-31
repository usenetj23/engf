
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Name {
    Plain,
    About,
    Folder,
    Vague,
    Key,
    Password,
}

const PASSWORDS: [&str; 6] = ["password", "passwd", "passphrase", "passcode", "pwd", "pass"];
const NO_PASSWORDS: [&str; 4] = ["bypass", "compass", "surpass", "encompass"];
const KEYS: [&str; 11] = ["token", "secret", "apikey", "credential", "credentials", "creds", "authorization", "bearer", "pat", "accesskey", "jwt"];
const LAST_KEYS: [&str; 2] = ["otp", "pin"];
const TABLES: [&str; 12] = ["primary", "partition", "sort", "foreign", "shard", "group", "unique", "composite", "row", "index", "range", "hash"];
const KEY_ENDINGS: [&str; 7] = ["apikey", "accesskey", "secretkey", "privatekey", "authkey", "token", "secret"];
const VAGUE: [&str; 11] = ["key", "keys", "auth", "cookie", "cookies", "session", "signature", "tokens", "secrets", "passwords", "sig"];
const ABOUT: [&str; 66] = [
    "optimizer", "protection", "scanning", "scanner", "authentication", "column", "columns", "counter", "limiter", "validator", "parser", "ref",
    "file", "path", "dir", "directory", "folder", "id", "ids", "name", "url", "uri", "endpoint", "host", "env", "var", "type", "header",
    "expiry", "expires", "ttl", "enabled", "mode", "size", "timeout", "length", "algorithm", "method", "scope", "scopes", "provider",
    "store", "location", "port", "user", "username", "through", "server", "issuer", "audience", "realm", "flow", "callback", "redirect",
    "version", "format", "prefix", "level", "manager", "service", "domain", "region", "agent", "required", "helper", "socket",
];
const COUNTS: [&str; 11] = ["max", "min", "maximum", "minimum", "budget", "window", "limit", "limits", "count", "num", "total"];
const PUBLIC: [&str; 2] = ["public", "publishable"];
const MAXIMUM_NAME: usize = 256;

pub fn words(name: &str) -> Vec<String> {
    let letters: Vec<char> = name.chars().take(MAXIMUM_NAME).collect();
    let mut words = vec![String::new()];
    for (at, letter) in letters.iter().enumerate() {
        if !letter.is_alphanumeric() {
            words.push(String::new());
            continue;
        }
        let before = at.checked_sub(1).and_then(|at| letters.get(at));
        let after = letters.get(at.saturating_add(1));
        let starts = letter.is_uppercase()
            && before.is_some_and(|before| before.is_lowercase() || (before.is_uppercase() && after.is_some_and(|after| after.is_lowercase())));
        if starts {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut() {
            word.extend(letter.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

pub fn kind(name: &str) -> Name {
    let words = words(name);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    let ends = |list: &[&str]| words.iter().any(|word| list.iter().any(|end| word.ends_with(end)));
    let is_pair = words.windows(2).any(|pair| matches!(pair, [a, b] if b == "key" && ["api", "access", "private", "secret", "auth"].contains(&a.as_str())));
    let ends_in_pass = words.iter().any(|word| word.ends_with("pass") && !NO_PASSWORDS.contains(&word.as_str()));
    let ends_in_key = words.last().is_some_and(|last| LAST_KEYS.contains(&last.as_str()));
    let is_of_table = words.windows(2).any(|pair| matches!(pair, [a, b] if matches!(b.as_str(), "key" | "keys") && TABLES.contains(&a.as_str())));
    let kind = if has(&PASSWORDS) || ends_in_pass || ends(&["password", "passwd"]) {
        Name::Password
    } else if is_pair || ends_in_key || has(&KEYS) || ends(&KEY_ENDINGS) {
        Name::Key
    } else if is_of_table {
        return Name::Plain;
    } else if has(&VAGUE) {
        Name::Vague
    } else if has(&["oldpwd"]) {
        return Name::Folder;
    } else {
        return Name::Plain;
    };
    if matches!(words.as_slice(), [word] if word == "pwd") {
        return Name::Folder;
    }
    let is_about = words.last().is_some_and(|last| ABOUT.contains(&last.as_str())) || has(&COUNTS) || has(&PUBLIC);
    if is_about { Name::About } else { kind }
}

const BEGINNINGS: [(&str, &str); 30] = [
    ("sk-", "-_"), ("sk_live_", ""), ("sk_test_", ""), ("rk_live_", ""), ("ghp_", ""), ("gho_", ""), ("ghu_", ""), ("ghs_", ""), ("ghr_", ""),
    ("github_pat_", "_"), ("glpat-", "-_."), ("xoxb-", "-"), ("xoxp-", "-"), ("xoxa-", "-"), ("xapp-", "-"), ("hf_", ""), ("AIza", "-_"),
    ("npm_", ""), ("pypi-", "-_"), ("ctx7sk-", "-"), ("ntn_", ""), ("lin_api_", ""), ("figd_", "-_"), ("tvly-", "-"), ("gsk_", ""),
    ("xai-", ""), ("pplx-", ""), ("shpat_", ""), ("AKIA", ""), ("ASIA", ""),
];

pub fn is_known_key(text: &str) -> bool {
    if text.len() < 20 {
        return false;
    }
    if text.starts_with("eyJ") {
        return text.len() >= 40 && text.split('.').count() >= 2;
    }
    BEGINNINGS.iter().any(|(start, extra)| {
        text.strip_prefix(start).is_some_and(|rest| {
            rest.len() >= 12 && rest.contains(|c: char| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
        })
    })
}

const SHORT_BEGINNINGS: [&str; 12] = ["sk-", "sk_", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "hf_", "AIza", "AKIA", "eyJ", "ctx7sk"];
const NO_KEYS: [&str; 5] = ["sk-SK", "sk_SK", "hf_transfer", "hf_xet", "sk-learn"];

pub fn begins_as_short_key(text: &str) -> bool {
    !NO_KEYS.contains(&text) && SHORT_BEGINNINGS.iter().any(|start| text.strip_prefix(start).is_some_and(|rest| !rest.is_empty()))
}

pub fn begins_as_key(text: &str) -> bool {
    BEGINNINGS.iter().any(|(start, _)| {
        text.strip_prefix(start).is_some_and(|rest| {
            rest.len() >= 20 || (rest.len() >= 6 && (*start == "sk-" || rest.contains(|c: char| c.is_ascii_digit())))
        })
    })
}

pub fn is_uuid(text: &str) -> bool {
    text.len() == 36 && text.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn is_time_and_commit(text: &str) -> bool {
    let Some((time, commit)) = text.rsplit_once('-') else { return false };
    let time = time.rsplit('-').next().unwrap_or("");
    time.len() == 14 && time.bytes().all(|b| b.is_ascii_digit()) && commit.len() == 12 && commit.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_camel_case(text: &str) -> bool {
    let (mut words, mut numbers) = (0usize, 0usize);
    let mut rest = text;
    while let Some(first) = rest.bytes().next() {
        let after = rest.get(1..).unwrap_or("");
        let is_number = first.is_ascii_digit();
        let end = after.bytes().position(|b| if is_number { !b.is_ascii_digit() } else { !b.is_ascii_lowercase() }).unwrap_or(after.len());
        numbers = numbers.saturating_add(usize::from(is_number));
        if !(is_number && end < 4 && numbers == 1 || (first.is_ascii_uppercase() || words == 0 && first.is_ascii_lowercase()) && end >= 2) {
            return false;
        }
        words = words.saturating_add(1);
        rest = after.get(end..).unwrap_or("");
    }
    words >= 3
}

fn is_name_with_number(text: &str) -> bool {
    let is_letters = |part: &str| part.len() >= 2 && part.bytes().skip(1).all(|b| b.is_ascii_lowercase()) && part.starts_with(|c: char| c.is_ascii_alphabetic());
    let is_plain = |part: &str| is_letters(part) || part.bytes().all(|b| b.is_ascii_digit()) || (part.len() <= 2 && part.bytes().all(|b| b.is_ascii_lowercase()));
    let letters: usize = text.split(['-', '_']).filter(|part| is_letters(part)).map(str::len).sum();
    let others: Vec<&str> = text.split(['-', '_']).filter(|part| !is_plain(part)).collect();
    letters >= 5 && !text.contains('+') && others.len() <= 2 && others.iter().all(|part| part.len() <= 12)
}

pub fn could_be_random(text: &str) -> bool {
    if is_uuid(text) || is_time_and_commit(text) || is_camel_case(text) || is_name_with_number(text) {
        return false;
    }
    let is_word = |part: &str| {
        let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
        let is_one_case = letters.bytes().all(|b| b.is_ascii_lowercase()) || letters.bytes().all(|b| b.is_ascii_uppercase());
        let is_short = letters.len() <= 3 || letters.len() == part.len();
        is_one_case && (is_short || part.len().saturating_sub(letters.len()) <= 2) && part.len() < 20
    };
    text.len() >= 20
        && text.bytes().any(|b| b.is_ascii_digit())
        && text.bytes().any(|b| b.is_ascii_alphabetic())
        && !text.split(['-', '_', '+']).all(is_word)
}

pub fn is_reference(value: &str) -> bool {
    let is_place = |rest: &str| !rest.is_empty() && !rest.contains(|c: char| c.is_whitespace() || "@:;,|&=()\"'".contains(c));
    if ["op://", "keychain://", "vault://", "secret://", "bws://"].iter().any(|start| value.strip_prefix(start).is_some_and(is_place)) {
        return true;
    }
    let mut rest = value;
    loop {
        let Some(after) = after_reference(rest) else { return false };
        if after.is_empty() {
            return true;
        }
        let Some(next) = after.strip_prefix([':', '/', ',']) else { return false };
        rest = next;
    }
}

fn after_reference(text: &str) -> Option<&str> {
    let is_name = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') && !name.starts_with(|c: char| c.is_ascii_digit());
    let is_inner = |inner: &str| {
        let (first, rest) = inner.split_once(':').map_or((inner, None), |(first, rest)| (first, Some(rest)));
        let is_word = |text: &str, extra: &str| text.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') && text.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
        is_word(first, "_.") && rest.is_none_or(|rest| is_word(rest, "_.-"))
    };
    if let Some((inner, after)) = text.strip_prefix("${").and_then(|rest| rest.split_once('}')) {
        return is_inner(inner).then_some(after);
    }
    if let Some((inner, after)) = text.strip_prefix("{{").and_then(|rest| rest.split_once("}}")) {
        return is_inner(inner.trim()).then_some(after);
    }
    if let Some((inner, after)) = text.strip_prefix("{env:").and_then(|rest| rest.split_once('}')) {
        return is_name(inner).then_some(after);
    }
    if let Some((inner, after)) = text.strip_prefix('%').and_then(|rest| rest.split_once('%')) {
        return is_name(inner).then_some(after);
    }
    let rest = text.strip_prefix('$')?;
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
    let (inner, after) = rest.split_at_checked(end)?;
    is_name(inner).then_some(after)
}

pub fn is_version(text: &str) -> bool {
    let text = text.strip_prefix('v').unwrap_or(text);
    text.contains('.') && text.len() <= 16 && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}
