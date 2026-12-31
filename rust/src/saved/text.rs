
use crate::address::Range;
use crate::blocklist::range_entry;
use crate::dns::{is_space, lowered, normalize};
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::masking::names::is_uuid;
use crate::oui::{Mac, LONGEST_TEXT};
use std::collections::HashSet;

const LONGEST_TAG: usize = 40;
const MOST_TAGS: usize = 32;
const LONGEST_PATTERN: usize = 64 * 3 + 1;

const MOVED: [(&str, &str); 1] =
    [("https://feodotracker.abuse.ch/blocklist/?download=ipblocklist", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt")];

pub fn any(text: &str) -> Option<String> {
    Some(text.to_owned())
}

pub fn id(text: &str) -> Option<String> {
    is_uuid(text).then(|| text.to_ascii_uppercase())
}

pub fn host(text: &str) -> Option<String> {
    Some(normalize(text))
}

pub fn range(text: &str) -> Option<String> {
    Range::read(text).map(|range| range_entry(&range).1)
}

pub fn range_v4(text: &str) -> Option<String> {
    Range::read(text).filter(|range| range.network.bytes().len() == 4).map(|range| range_entry(&range).1)
}

pub fn mac(text: &str) -> Option<String> {
    let mut out = [0; LONGEST_TEXT];
    let length = Mac::read(text.as_bytes())?.write(&mut out)?;
    String::from_utf8(out.get(..length)?.to_vec()).ok()
}

pub fn entry(text: &str) -> Option<String> {
    crate::blocklist::entry(text).map(|(_, text)| text.into_owned())
}

pub fn simulator_path(path: &str) -> bool {
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    path.starts_with("/Library/Developer/CoreSimulator/")
        || (parts.next() == Some("Users") && parts.next().is_some() && [parts.next(), parts.next(), parts.next()] == [Some("Library"), Some("Developer"), Some("CoreSimulator")] && parts.next().is_some())
}

pub fn address(text: &str) -> Option<String> {
    let address = super::url::read(text)?;
    Some(MOVED.iter().find(|(old, _)| *old == address).map_or(address, |(_, new)| (*new).to_owned()))
}

pub fn pattern(text: &str) -> Option<String> {
    Some(text.chars().take(LONGEST_PATTERN).collect())
}

pub fn trimmed(text: &str) -> Option<String> {
    Some(text.trim_matches(|c| is_space(c) || matches!(c, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}')).to_owned())
}

pub fn trimmed_line(text: &str) -> Option<String> {
    Some(text.trim_matches(is_space).to_owned())
}

pub fn tag(text: &str) -> Option<String> {
    let words = lowered(text).split_whitespace().collect::<Vec<_>>().join(" ");
    Some(match words.get(..LONGEST_TAG) {
        Some(start) if words.is_ascii() => start.trim_end().to_owned(),
        _ => words,
    })
}

pub fn tags(_: &Value, tags: Value) -> Option<Value> {
    let mut kept: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    for tag in tags.items()? {
        let text = tag.text().filter(|text| !text.is_empty() && kept.len() < MOST_TAGS);
        if text.is_some_and(|text| seen.insert(composed(text))) {
            kept.push(tag.clone());
        }
    }
    Some(Value::List(kept))
}

pub fn moved_list(saved: &Value, list: Value) -> Option<Value> {
    let source = saved.get("source")?;
    let has_moved = ["remote", "subscribed"].iter().any(|name| {
        let address = source.get(name).and_then(|source| source.text_at("url"));
        MOVED.iter().any(|(old, _)| address == Some(old))
    });
    match list {
        Value::Object(mut members) if has_moved => {
            members.retain(|(name, _)| !matches!(name.as_str(), "etag" | "lastModified"));
            Some(Value::Object(members))
        }
        list => Some(list),
    }
}
