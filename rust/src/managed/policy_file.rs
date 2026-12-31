
use super::{mode_of, Mode};
use crate::dns::normalize;
use crate::address::is_host_name;
use crate::json::Value;
use crate::wire::Writer;

#[derive(Debug, Default, PartialEq)]
pub struct PolicyFile {
    pub lists: Vec<String>,
    pub mode: Option<Mode>,
    pub locks_down: bool,
    pub blocked: Vec<String>,
    pub ignored: Vec<String>,
}

impl PolicyFile {
    pub fn read(json: &[u8]) -> Option<Self> {
        let Value::Object(members) = Value::read(json)? else { return None };
        let mut file = Self::default();
        for (key, value) in members.iter().filter(|(key, _)| !key.starts_with("Payload")) {
            match (key.as_str(), value) {
                ("BlocklistURLs", Value::List(urls)) if urls.iter().all(|url| url.text().is_some()) => {
                    for url in urls.iter().filter_map(Value::text) {
                        if is_secure(url) { &mut file.lists } else { &mut file.ignored }.push(url.into());
                    }
                }
                ("DNSBlockedSuffixes", Value::List(names)) if names.iter().all(|name| name.text().is_some()) => {
                    for name in names.iter().filter_map(Value::text) {
                        let normal = normalize(name);
                        if is_host_name(normal.as_bytes()) && normal.contains('.') { file.blocked.push(normal) } else { file.ignored.push(name.into()) }
                    }
                }
                ("DefaultMode", value) if mode_of(value).is_some() => file.mode = mode_of(value),
                ("AutoLockdownOnCritical", Value::Bool(on)) => file.locks_down = *on,
                ("AutoLockdownOnCritical", Value::Number(on)) if *on == 0.0 || *on == 1.0 => file.locks_down = *on == 1.0,
                _ => file.ignored.push(key.clone()),
            }
        }
        Some(file)
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.texts(&self.lists);
        w.u8(self.mode.map_or(0, |mode| mode as u8));
        w.flag(self.locks_down);
        w.texts(&self.blocked);
        w.texts(&self.ignored);
        w.bytes
    }
}

fn is_secure(url: &str) -> bool {
    url.split_once("://").is_some_and(|(scheme, rest)| {
        scheme.eq_ignore_ascii_case("https") && !rest.is_empty() && !rest.starts_with(['/', '?', '#', ':']) && !url.chars().any(|c| c.is_whitespace() || c.is_control())
    })
}
