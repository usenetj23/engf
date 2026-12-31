
use super::{between, ports, App, Entry, File, Many, Port, Server, Subject, Why, ALLOW, DENY};
use crate::address::{Ip, Range};
use crate::certificate::days;
use crate::dns::{is_valid_name, normalize};
use crate::foreign::trimmed;
use crate::json::Value;

const USER_MADE: i64 = 3;
const APPLE_SIGNED: i64 = 1;
const DEVELOPER_ID: i64 = 3;

pub(super) fn is_export(root: &Value) -> bool {
    let first = root.members().unwrap_or_default().iter().find_map(|(_, rules)| rules.all_objects()?.first());
    first.is_some_and(|rule| rule.text_at("endpointAddr").is_some() && rule.text_at("path").is_some() && rule.get("action").is_some())
}

pub(super) fn read(root: &Value, now: f64) -> File {
    let mut file = File::default();
    let mut programs: Vec<_> = root.members().unwrap_or_default().iter().collect();
    programs.sort_by_key(|(name, _)| name);
    let mut made_by_lulu: usize = 0;
    for raw in programs.into_iter().filter_map(|(_, rules)| rules.all_objects()).flatten() {
        let subject = Subject::Named(raw.text_at("name").or_else(|| raw.text_at("path")).unwrap_or("?").to_owned());
        match read_rule(raw, &subject, now, &mut file) {
            Ok(true) => {}
            Ok(false) => made_by_lulu = made_by_lulu.saturating_add(1),
            Err(why) => {
                file.skip();
                if let Some(why) = why {
                    file.notes.add(&subject, why, "");
                }
            }
        }
    }
    if made_by_lulu > 0 {
        file.skipped = file.skipped.saturating_add(made_by_lulu);
        file.notes.count(&Subject::Named(String::new()), Why::MadeByLuLu, made_by_lulu);
        file.notes.0.rotate_right(1);
    }
    file
}

fn read_rule(raw: &Value, subject: &Subject, now: f64, file: &mut File) -> Result<bool, Option<Why>> {
    let number_at = |name: &str| raw.get(name).and_then(number);
    let action = match number_at("action") {
        Some(0) => DENY,
        Some(1) => ALLOW,
        _ => return Err(Some(Why::LuLuAction)),
    };
    if action == ALLOW && number_at("type") != Some(USER_MADE) {
        return Ok(false);
    }
    let second = || raw.members()?.iter().filter(|(name, _)| name == "creation").nth(1).map(|(_, end)| end);
    let expires = raw.get("expiration").or_else(second).map(|end| end.text().and_then(time).ok_or(Some(Why::LuLuDate))).transpose()?;
    if expires.is_some_and(|end| end as f64 <= now) {
        return Err(Some(Why::LuLuExpired));
    }
    let path = raw.text_at("path").filter(|path| !path.is_empty()).ok_or(Some(Why::LuLuNoPath))?;
    let app = if path == "*" {
        None
    } else if !path.starts_with('/') || path.contains('*') {
        return Err(Some(Why::LuLuFolder));
    } else {
        let Subject::Named(name) = subject else { return Err(None) };
        Some(app(name, path, raw.object_at("csInfo"), action))
    };
    let servers = servers(raw, action).ok_or(Some(Why::LuLuAddress))?;
    let port = match raw.get("endpointPort") {
        Some(Value::Text(text)) => Some(text.clone()),
        Some(Value::Whole(number)) => Some(number.to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    };
    let ports = match port.filter(|port| !trimmed(port).eq_ignore_ascii_case("any")).ok_or(Some(Why::UnreadablePorts))?.as_str() {
        "*" => Many::one(Port::Any),
        text => ports(text, subject, &mut file.notes).ok_or(None)?,
    };
    if !file.takes(servers.len().saturating_mul(ports.count)) {
        return Err(Some(Why::LuLuLimit));
    }
    let Some(is_disabled) = raw.get("isDisabled").map_or(Some(0), number) else {
        file.notes.add(subject, Why::UnreadableField, "isDisabled");
        return Err(None);
    };
    file.entries.push(Entry { action, is_enabled: is_disabled == 0, is_priority: false, expires, app, started_by: None, servers, ports: ports.found, transport: 0, direction: 0 });
    Ok(true)
}

fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Text(text) => text.parse().ok(),
        Value::Bool(_) | Value::Whole(_) | Value::Number(_) => Some(value.count()),
        _ => None,
    }
}

fn app(name: &str, path: &str, signing: Option<&Value>, action: u8) -> App {
    let by_path = App { name: name.to_owned(), path: Some(path.to_owned()), is_by_path: true, ..App::default() };
    let is_sealed = ["/System/", "/usr/", "/bin/", "/sbin/"].iter().any(|folder| path.starts_with(folder)) && !path.starts_with("/usr/local/");
    let Some(signing) = signing.filter(|_| action == ALLOW && !is_sealed) else { return by_path };
    let Some(identifier) = signing.text_at("signatureIdentifier").filter(|identifier| is_valid_name(identifier)) else { return by_path };
    let team = match signing.get("signatureSigner").and_then(number) {
        Some(APPLE_SIGNED) => None,
        Some(DEVELOPER_ID) => match team(signing) {
            Some(team) => Some(team),
            None => return by_path,
        },
        _ => return by_path,
    };
    App { bundle: Some(identifier.to_owned()), team, is_by_path: false, ..by_path }
}

fn team(signing: &Value) -> Option<String> {
    let authorities = signing.get("signatureAuthorities")?.all_texts()?;
    let (_, team) = authorities.first()?.strip_suffix(')')?.rsplit_once('(')?;
    (team.len() == 10 && team.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())).then(|| team.to_owned())
}

fn servers(raw: &Value, action: u8) -> Option<Vec<Server>> {
    let address = raw.text_at("endpointAddr")?;
    if address == "*" {
        return Some(vec![Server::Any]);
    }
    let is_span = address.split_once('-').is_some_and(|(low, high)| Ip::read(trimmed(low)).is_some() && Ip::read(trimmed(high)).is_some());
    let host = |text: &str| Some(normalize(text)).filter(|name| is_valid_name(name));
    let server = match raw.get("isEndpointAddrRegex").map_or(Some(0), number)? {
        2 if is_span => return between(address).ok().map(|ranges| ranges.into_iter().map(Server::Range).collect()),
        _ if is_span => None,
        0 => Range::read(address).map(Server::Range).or_else(|| host(address).map(Server::Host)),
        2 => Range::read(address).map(Server::Range),
        3 if action == DENY => host(address.strip_prefix("*.")?).filter(|name| name.contains('.')).map(Server::Domain),
        _ => None,
    };
    server.map(|server| vec![server])
}

fn time(text: &str) -> Option<i64> {
    let (day, time) = text.split_once('T')?;
    let at = time.find(|c: char| !c.is_ascii_digit() && c != ':')?;
    let (time, zone) = time.split_at_checked(at)?;
    let numbers = |text: &str, mark: char| -> Option<[i64; 3]> {
        let parts: Option<Vec<i64>> = text.split(mark).map(|part| part.parse().ok().filter(|_| part.bytes().all(|c| c.is_ascii_digit()))).collect();
        parts?.try_into().ok()
    };
    let [year, month, day] = numbers(day, '-')?;
    let [hour, minute, second] = numbers(time, ':')?;
    let length = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=9_999).contains(&year) || !(1..=12).contains(&month) || !(1..=length).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let seconds = |hour: i64, minute: i64| hour.saturating_mul(3_600).saturating_add(minute.saturating_mul(60));
    let written = days(year, month, day).saturating_mul(86_400).saturating_add(seconds(hour, minute)).saturating_add(second);
    Some(written.saturating_sub(offset(zone)?))
}

fn offset(zone: &str) -> Option<i64> {
    let zone = zone.trim_matches(' ');
    if zone == "Z" || zone == "GMT" {
        return Some(0);
    }
    let (sign, digits) = zone.strip_prefix("GMT").unwrap_or(zone).split_at_checked(1).filter(|(sign, _)| matches!(*sign, "+" | "-"))?;
    let digits = if zone.starts_with("GMT") && digits.len() <= 2 { format!("{digits:0>2}00") } else { digits.replacen(':', "", 1) };
    let number: i64 = digits.parse().ok().filter(|_| digits.len() == 4 && digits.bytes().all(|c| c.is_ascii_digit()))?;
    let (hours, minutes) = (number / 100, number % 100);
    let seconds = hours.saturating_mul(3_600).saturating_add(minutes.saturating_mul(60));
    (hours <= 23 && minutes <= 59).then_some(if sign == "-" { seconds.saturating_neg() } else { seconds })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(rules: &str) -> File {
        let root = super::super::json(format!(r#"{{"k":[{rules}]}}"#).as_bytes()).unwrap();
        assert!(is_export(&root));
        read(&root, 1_800_000_000.0)
    }

    #[test]
    fn an_allow_rule_asks_for_the_developer() {
        let rule = |path: &str, authority: &str| {
            format!(r#"{{"name":"A","path":"{path}","endpointAddr":"*","endpointPort":"*","action":"1","type":3,"csInfo":{{"signatureIdentifier":"org.a","signatureSigner":3,"signatureAuthorities":["{authority}"]}}}}"#)
        };
        let team = |path: &str, authority: &str| file(&rule(path, authority)).entries[0].app.clone().unwrap().team;
        assert_eq!(team("/Applications/A.app", "Developer ID Application: A (B) (ABCDE12345)").as_deref(), Some("ABCDE12345"));
        assert_eq!(team("/Applications/A.app", "Developer ID Application: A (abcde12345)"), None);
        assert_eq!(team("/usr/bin/a", "x (ABCDE12345)"), None);
    }

    #[test]
    fn what_has_no_counterpart_is_noted() {
        let rule = |rest: &str| format!(r#"{{"path":"/a","endpointAddr":"a.example","action":0,"endpointPort":"*"{rest}}}"#);
        let rules = [
            rule(""), rule(r#","action":7"#), rule(r#","expiration":"soon""#), rule(r#","expiration":"2020-01-01T00:00:00+0000""#),
            r#"{"path":"/a/*","endpointAddr":"*","action":0}"#.into(), rule(r#","isEndpointAddrRegex":1"#), r#"{"path":"/a","endpointAddr":"*","endpointPort":"0","action":0}"#.into(),
            r#"{"path":"/a","endpointAddr":"*","action":1,"type":1}"#.into(),
        ];
        let read = file(&rules.join(","));
        assert_eq!((read.entries.len(), read.skipped), (2, 6));
        let whys: Vec<Why> = read.notes.0.iter().map(|note| note.why).collect();
        assert_eq!(whys, [Why::MadeByLuLu, Why::LuLuDate, Why::LuLuExpired, Why::LuLuFolder, Why::LuLuAddress, Why::InvalidPort, Why::NoPort]);
    }

    #[test]
    fn nothing_is_widened() {
        let rule = |address: &str, port: &str, rest: &str| format!(r#"{{"path":"/a","endpointAddr":"{address}","action":0{port}{rest}}}"#);
        let port = |value: &str| file(&rule("a.example", value, "")).entries.into_iter().next().map(|entry| entry.ports);
        assert_eq!(port(r#","endpointPort":443"#), Some(vec![Port::Single(443)]));
        for none in ["", r#","endpointPort":null"#, r#","endpointPort":true"#, r#","endpointPort":"""#, r#","endpointPort":"any""#, r#","endpointPort":["*"]"#] {
            assert_eq!(port(none), None, "{none}");
        }
        let any = r#","endpointPort":"*""#;
        for rest in [r#","expiration":null"#, r#","expiration":5"#, r#","expiration":"""#, r#","isEndpointAddrRegex":"x""#] {
            assert!(file(&rule("a.example", any, rest)).entries.is_empty(), "{rest}");
        }
        let is_on = |value: &str| file(&rule("a.example", any, &format!(r#","isDisabled":{value}"#))).entries.first().map(|entry| entry.is_enabled);
        assert_eq!([is_on("0"), is_on("1"), is_on("\"1\""), is_on("null"), is_on("\"x\"")], [Some(true), Some(false), Some(false), None, None]);
        let end = |rest: &str| {
            let read = file(&rule("a.example", any, &format!(r#","creation":"2026-01-01T00:00:00+0000"{rest}"#)));
            read.entries.first().map(|entry| entry.expires)
        };
        assert_eq!(end(""), Some(None));
        assert_eq!(end(r#","creation":"2027-02-01T00:00:00+0000""#), Some(Some(1_801_440_000)));
        assert_eq!(end(r#","creation":"2026-02-01T00:00:00+0000""#), None);
        let span = |kind: &str| file(&rule("1.2.3.4-1.2.3.9", any, kind));
        assert_eq!(span("").notes.0[0].why, Why::LuLuAddress);
        assert_eq!(span(r#","isEndpointAddrRegex":2"#).entries[0].servers.len(), 2);
    }

    #[test]
    fn times() {
        for (text, expected) in [
            ("2027-01-15T09:00:00+0100", Some(1_800_000_000)), ("2027-01-15T03:30:00-04:30", Some(1_800_000_000)), ("2027-01-15T08:00:00Z", Some(1_800_000_000)),
            ("2027-01-15T08:00:00GMT", Some(1_800_000_000)), ("2027-01-15T09:00:00GMT+1", Some(1_800_000_000)), ("2027-01-15T09:00:00 +0100", Some(1_800_000_000)),
            ("2027-01-15T07:00:00GMT-01:00", Some(1_800_000_000)), ("2027-01-15T08:00:00+1", None), ("2027-01-15T08:00:00CET", None),
            ("2027-02-29T08:00:00Z", None), ("2027-01-15T24:00:00Z", None), ("2027-01-15T08:00:00", None), ("2027-01-15 08:00:00Z", None), ("2027-01-15T08:00Z", None),
        ] {
            assert_eq!(time(text), expected, "{text}");
        }
    }
}
