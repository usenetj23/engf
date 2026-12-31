
use crate::address::{is_host_name, Ip, Range};
use crate::json::Value;
use crate::wire::Writer;

pub mod carried;
pub mod hold;
pub mod policy_file;
#[cfg(test)]
mod tests;

const MAXIMUM_BYTES: usize = 1 << 20;
const MAXIMUM_RULES: usize = 500;
const MAXIMUM_PATH: usize = 1024;
const MAXIMUM_BUNDLE_ID: usize = 255;
const MAXIMUM_NAME: usize = 200;
const REPORTED: usize = 5;

const RULE_FIELDS: [&str; 10] = ["action", "app", "team", "domain", "host", "address", "port", "protocol", "direction", "name"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Alert = 1,
    SilentAllow = 2,
    SilentDeny = 3,
}

fn mode_of(value: &Value) -> Option<Mode> {
    match value.text()? {
        "alert" => Some(Mode::Alert),
        "silentAllow" => Some(Mode::SilentAllow),
        "silentDeny" => Some(Mode::SilentDeny),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Server {
    Any,
    Host(String),
    Domain(String),
    Address(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRule {
    pub denies: bool,
    pub app: Option<String>,
    pub team: Option<String>,
    pub server: Server,
    pub ports: Option<(u16, u16)>,
    pub transport: u8,
    pub direction: u8,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub mode: Option<Mode>,
    pub locks_settings: bool,
    pub disables_uninstall: bool,
    pub rules: Vec<ManagedRule>,
}

impl Policy {
    pub fn check(json: &[u8]) -> Result<Self, Vec<String>> {
        if json.len() > MAXIMUM_BYTES {
            return Err(vec!["the managed settings are larger than 1 MB".into()]);
        }
        let Some(Value::Object(members)) = Value::read(json) else {
            return Err(vec!["the managed settings are not a dictionary".into()]);
        };
        let mut policy = Self::default();
        let mut problems = Vec::new();
        for (key, value) in &members {
            match key.as_str() {
                "Mode" => match mode_of(value) {
                    Some(mode) => policy.mode = Some(mode),
                    None => problems.push("Mode must be alert, silentAllow or silentDeny".into()),
                },
                "LockSettings" => flag(value, key, &mut policy.locks_settings, &mut problems),
                "DisableUninstall" => flag(value, key, &mut policy.disables_uninstall, &mut problems),
                "Rules" => policy.rules = rules(value, &mut problems),
                _ if key.starts_with("Payload") || key.starts_with("mcx_") => {}
                _ => problems.push(format!("unknown key \"{}\"", shown(key))),
            }
        }
        if problems.is_empty() { Ok(policy) } else { Err(problems) }
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[0, self.mode.map_or(0, |mode| mode as u8), u8::from(self.locks_settings), u8::from(self.disables_uninstall)]);
        w.count(self.rules.len());
        for rule in &self.rules {
            w.raw(&[u8::from(rule.denies)]);
            optional(&mut w, rule.app.as_deref());
            optional(&mut w, rule.team.as_deref());
            match &rule.server {
                Server::Any => w.raw(&[0]),
                Server::Host(name) => text(&mut w, 1, name),
                Server::Domain(name) => text(&mut w, 2, name),
                Server::Address(range) => text(&mut w, 3, range),
            }
            let (low, high) = rule.ports.unwrap_or((0, 0));
            w.raw(&[u8::from(rule.ports.is_some())]);
            w.raw(&low.to_le_bytes());
            w.raw(&high.to_le_bytes());
            w.raw(&[rule.transport, rule.direction]);
            optional(&mut w, rule.name.as_deref());
        }
        w.bytes
    }
}

pub fn answer(json: &[u8]) -> Vec<u8> {
    match Policy::check(json) {
        Ok(policy) => policy.write(),
        Err(problems) => {
            let mut w = Writer::default();
            w.raw(&[1]);
            w.bytes(reason(&problems).as_bytes());
            w.bytes
        }
    }
}

fn reason(problems: &[String]) -> String {
    let shown: Vec<&str> = problems.iter().take(REPORTED).map(String::as_str).collect();
    let more = problems.len().saturating_sub(REPORTED);
    if more > 0 { format!("{}; and {more} more", shown.join("; ")) } else { shown.join("; ") }
}

fn text(w: &mut Writer, kind: u8, value: &str) {
    w.raw(&[kind]);
    w.bytes(value.as_bytes());
}

fn optional(w: &mut Writer, value: Option<&str>) {
    w.raw(&[u8::from(value.is_some())]);
    if let Some(value) = value {
        w.bytes(value.as_bytes());
    }
}

fn flag(value: &Value, key: &str, into: &mut bool, problems: &mut Vec<String>) {
    match value {
        Value::Bool(on) => *into = *on,
        _ => problems.push(format!("{key} must be true or false")),
    }
}

fn shown(text: &str) -> String {
    text.chars().take(40).map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn rules(value: &Value, problems: &mut Vec<String>) -> Vec<ManagedRule> {
    let Value::List(items) = value else {
        problems.push("Rules must be a list".into());
        return Vec::new();
    };
    if items.len() > MAXIMUM_RULES {
        problems.push(format!("Rules holds more than {MAXIMUM_RULES} rules"));
        return Vec::new();
    }
    (1..).zip(items).filter_map(|(number, item)| {
        let mut found = Vec::new();
        let rule = rule(item, &mut found);
        problems.extend(found.into_iter().map(|problem| format!("rule {number}: {problem}")));
        rule
    }).collect()
}

fn rule(item: &Value, problems: &mut Vec<String>) -> Option<ManagedRule> {
    let Value::Object(members) = item else {
        problems.push("not a dictionary".into());
        return None;
    };
    for (key, _) in members.iter().filter(|(key, _)| !RULE_FIELDS.contains(&key.as_str())) {
        problems.push(format!("unknown field \"{}\"", shown(key)));
    }
    let field = |name: &str| item.get(name);
    let before = problems.len();
    let denies = match field("action").map(Value::text) {
        Some(Some("allow")) => false,
        Some(Some("deny")) => true,
        Some(_) => {
            problems.push("action must be allow or deny".into());
            false
        }
        None => {
            problems.push("action is missing".into());
            false
        }
    };
    let app = field("app").and_then(|value| application(value, problems));
    let team = field("team").and_then(|value| match value.text() {
        Some(team) if team.len() == 10 && team.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) => Some(team.to_owned()),
        _ => {
            problems.push("team must be a team identifier of ten capital letters and digits".into());
            None
        }
    });
    if team.is_some() && !app.as_deref().is_some_and(|app| !app.starts_with('/')) {
        problems.push("team needs app with a bundle identifier".into());
    }
    let server = server(item, problems);
    let ports = field("port").and_then(|value| ports(value, problems));
    let transport = choice(field("protocol"), "protocol", &["any", "tcp", "udp", "icmp"], 0, problems);
    let direction = choice(field("direction"), "direction", &["outgoing", "incoming", "both"], 0, problems);
    if ports.is_some() && transport == 3 {
        problems.push("a port needs the protocol tcp, udp or any".into());
    }
    let name = field("name").and_then(|value| match value.text() {
        Some(name) if name.chars().count() <= MAXIMUM_NAME && !name.chars().any(char::is_control) => Some(name.to_owned()),
        _ => {
            problems.push(format!("name must be text of at most {MAXIMUM_NAME} letters"));
            None
        }
    });
    (problems.len() == before).then_some(ManagedRule { denies, app, team, server, ports, transport, direction, name })
}

fn choice(value: Option<&Value>, name: &str, allowed: &[&str], default: u8, problems: &mut Vec<String>) -> u8 {
    let Some(value) = value else { return default };
    match value.text().and_then(|text| allowed.iter().position(|a| *a == text)).and_then(|i| u8::try_from(i).ok()) {
        Some(index) => index,
        None => {
            problems.push(format!("{name} must be {}", allowed.join(", ")));
            default
        }
    }
}

fn application(value: &Value, problems: &mut Vec<String>) -> Option<String> {
    let text = value.text().unwrap_or_default();
    let is_path = text.starts_with('/') && text.len() <= MAXIMUM_PATH && !text.contains('\0')
        && !text.split('/').any(|part| part == "..");
    let is_bundle = !text.starts_with('.') && !text.ends_with('.') && text.contains('.') && text.len() <= MAXIMUM_BUNDLE_ID
        && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
    if is_path || is_bundle {
        Some(text.to_owned())
    } else {
        problems.push("app must be a full path or a bundle identifier".into());
        None
    }
}

fn server(item: &Value, problems: &mut Vec<String>) -> Server {
    let given: Vec<(&str, &Value)> = ["domain", "host", "address"].into_iter().filter_map(|name| item.get(name).map(|value| (name, value))).collect();
    let Some((name, value)) = given.first().copied() else { return Server::Any };
    if given.len() > 1 {
        problems.push("give at most one of domain, host and address".into());
        return Server::Any;
    }
    let text = value.text().unwrap_or_default().trim();
    if name == "address" {
        return match Range::read(text) {
            Some(range) => Server::Address(format!("{}/{}", range.network.write(), range.prefix)),
            None => {
                problems.push("address must be an address or a network such as 10.0.0.0/8".into());
                Server::Any
            }
        };
    }
    let lower = text.to_ascii_lowercase();
    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    if !is_host_name(normalized.as_bytes()) || Ip::read(normalized).is_some() {
        problems.push(format!("{name} must be a host name; an address goes in address"));
        return Server::Any;
    }
    if name == "domain" { Server::Domain(normalized.to_owned()) } else { Server::Host(normalized.to_owned()) }
}

fn ports(value: &Value, problems: &mut Vec<String>) -> Option<(u16, u16)> {
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0);
    let found = match value {
        Value::Number(number) if number.fract() == 0.0 && *number >= 1.0 && *number <= 65535.0 => port(&format!("{number}")).map(|p| (p, p)),
        Value::Text(text) => match text.split_once('-') {
            Some((low, high)) => port(low.trim()).zip(port(high.trim())).filter(|(low, high)| low <= high),
            None => port(text.trim()).map(|p| (p, p)),
        },
        _ => None,
    };
    if found.is_none() {
        problems.push("port must be a number from 1 to 65535 or a range such as \"8000-8080\"".into());
    }
    found
}
