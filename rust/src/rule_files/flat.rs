
use super::{ports, place, ranges, App, Entry, File, List, Many, Notes, Port, Server, Subject, Why, ACTIONS, DENY, MAXIMUM_ENTRIES, MAXIMUM_RULES, TRANSPORTS};
use crate::blocklist::{entry, range_entry};
use crate::blocked::HOST;
use crate::dns::{is_space, is_valid_name, normalize};
use crate::foreign::trimmed;
use crate::json::Value;

const DENIED: [&str; 3] = ["denied-remote-domains", "denied-remote-hosts", "denied-remote-addresses"];
const DIRECTIONS: [&str; 3] = ["outgoing", "incoming", "both"];

fn has_denied(root: &Value) -> bool {
    DENIED.iter().any(|name| root.get(name).is_some())
}

pub(super) fn is_rule_file(root: &Value) -> bool {
    let rules = root.get("rules").and_then(Value::all_objects).unwrap_or_default();
    root.get("version").is_none() && (has_denied(root) || rules.iter().any(|rule| rule.text_at("action").is_some()))
}

pub(super) fn read(root: &Value) -> Option<File> {
    let is_denying = has_denied(root);
    let rules = match root.get("rules") {
        None if is_denying => &[],
        rules => rules?.all_objects()?,
    };
    let mut file = File { name: trimmed(root.text_at("name").unwrap_or_default()).to_owned(), ..File::default() };
    if is_denying {
        let list = denied(root, &mut file.notes);
        if !list.names.is_empty() {
            file.lists.push(list);
        }
    }
    for (index, rule) in rules.iter().enumerate() {
        if read_rule(rule, index, &mut file).is_none() {
            file.skip();
        }
    }
    Some(file)
}

fn read_rule(raw: &Value, index: usize, file: &mut File) -> Option<()> {
    let subject = Subject::Rule(index);
    let Some(action) = raw.text_at("action").and_then(|action| place(&ACTIONS, action)) else {
        file.notes.add(&subject, Why::UnknownAction, "");
        return None;
    };
    if let Some(field) = ["process", "via", "remote", "protocol"].into_iter().find(|field| raw.get(field).is_some_and(|value| value.text().is_none())) {
        file.notes.add(&subject, Why::UnreadableField, field);
        return None;
    }
    let Some(is_disabled) = raw.get("disabled").map_or(Some(false), switch) else {
        file.notes.add(&subject, Why::UnreadableField, "disabled");
        return None;
    };
    let is_enabled = !is_disabled;
    let is_priority = is_priority(raw, &subject, &mut file.notes);

    let process = raw.text_at("process").filter(|process| *process != "any");
    let helper = raw.text_at("via").filter(|helper| Some(*helper) != process);
    let app = match helper.or(process) {
        Some(connecting) => Some(app(connecting, &subject, &mut file.notes)?),
        None => None,
    };
    let started_by = match process {
        Some(process) if helper.is_some() => Some(self::app(process, &subject, &mut file.notes)?),
        _ => None,
    };

    let remote = raw.text_at("remote");
    if remote == Some("list") {
        if action != DENY {
            file.notes.add(&subject, Why::ListNotDenied, "");
            return None;
        }
        let is_plain = |field: &str, plain: &str| raw.get(field).is_none_or(|value| value.text() == Some(plain));
        let mut list = listed(raw, index, &mut file.notes);
        list.is_enabled = is_enabled;
        list.is_whole = app.is_none() && is_plain("ports", "any") && is_plain("protocol", "any") && is_plain("direction", "outgoing");
        file.lists.push(list);
        return Some(());
    }

    let servers = servers(raw, remote, &subject, &mut file.notes)?;
    let ports = match raw.get("ports") {
        None => Many::one(Port::Any),
        Some(Value::Text(text)) => ports(text, &subject, &mut file.notes)?,
        Some(Value::Whole(number)) => ports(&number.to_string(), &subject, &mut file.notes)?,
        Some(Value::Number(number)) => ports(&number.to_string(), &subject, &mut file.notes)?,
        Some(_) => {
            file.notes.add(&subject, Why::UnreadablePorts, "");
            return None;
        }
    };
    let count = servers.count.saturating_mul(ports.count);
    if file.rules.saturating_add(count) > MAXIMUM_RULES {
        file.notes.count(&subject, Why::TooManyRules, count);
        return None;
    }
    let protocol = raw.text_at("protocol").unwrap_or("any");
    let Some(transport) = place(&TRANSPORTS, protocol) else {
        file.notes.add(&subject, Why::UnknownProtocol, protocol);
        return None;
    };
    let direction = raw.get("direction").map_or(Some(0), |value| place(&DIRECTIONS, value.text()?)).unwrap_or_else(|| {
        file.notes.add(&subject, Why::UnknownDirection, raw.text_at("direction").unwrap_or("?"));
        0
    });
    file.takes(count);
    file.entries.push(Entry { action, is_enabled, is_priority, expires: None, app, started_by, servers: servers.found, ports: ports.found, transport, direction });
    Some(())
}

fn is_priority(raw: &Value, subject: &Subject, notes: &mut Notes) -> bool {
    let Some(value) = raw.get("priority") else { return false };
    if let Some(is_on) = value.flag() {
        return is_on;
    }
    let text = value.text().unwrap_or_default();
    let word = trimmed(text).to_lowercase();
    if !["override", "", "normal", "none"].contains(&word.as_str()) {
        notes.add(subject, Why::UnknownPriority, text);
    }
    word == "override"
}

fn app(reference: &str, subject: &Subject, notes: &mut Notes) -> Option<App> {
    if let Some(signed) = reference.strip_prefix("identifier.") {
        let Some((team, bundle)) = signed.split_once('/') else {
            notes.add(subject, Why::TeamOnly, reference);
            return None;
        };
        if !is_valid_name(bundle) {
            notes.add(subject, Why::InvalidBundle, bundle);
            return None;
        }
        let team = (team != "APPLE").then(|| team.to_owned());
        return Some(App { name: bundle.to_owned(), bundle: Some(bundle.to_owned()), team, ..App::default() });
    }
    if reference.starts_with("appGroup.") {
        notes.add(subject, Why::AppGroup, reference);
        return None;
    }
    let Some(path) = reference.strip_prefix("path.").or_else(|| reference.starts_with('/').then_some(reference)) else {
        notes.add(subject, Why::UnknownProcess, reference);
        return None;
    };
    if path.contains('*') {
        notes.add(subject, Why::WildcardPath, path);
    }
    let name = path.strip_suffix(".app").unwrap_or(path).split('/').rfind(|part| !part.is_empty()).unwrap_or(path);
    Some(App { name: name.to_owned(), path: Some(path.to_owned()), is_by_path: true, ..App::default() })
}

fn switch(value: &Value) -> Option<bool> {
    match value.text().map(trimmed) {
        Some(text) => text.parse().ok(),
        None => value.flag(),
    }
}

fn texts<'a>(root: &'a Value, name: &str, subject: &Subject, notes: &mut Notes) -> Vec<&'a str> {
    let Some(value) = root.get(name) else { return Vec::new() };
    let found = value.all_texts().or_else(|| Some(vec![value.text()?])).unwrap_or_default();
    if found.is_empty() {
        notes.add(subject, Why::UnreadableField, name);
    }
    found
}

fn servers(raw: &Value, remote: Option<&str>, subject: &Subject, notes: &mut Notes) -> Option<Many<Server>> {
    let mut found = Many::new();
    if raw.get("remote-domains").is_some() {
        for domain in texts(raw, "remote-domains", subject, notes) {
            let name = normalize(domain.strip_prefix("*.").unwrap_or(domain));
            if is_valid_name(&name) { found.push(Server::Domain(name)) } else { notes.add(subject, Why::InvalidDomain, domain) }
        }
    } else if raw.get("remote-hosts").is_some() {
        for host in texts(raw, "remote-hosts", subject, notes) {
            let name = normalize(host);
            if is_valid_name(&name) { found.push(Server::Host(name)) } else { notes.add(subject, Why::InvalidHost, host) }
        }
    } else if raw.get("remote-addresses").is_some() {
        for text in texts(raw, "remote-addresses", subject, notes) {
            ranges(text, subject, notes, |range| found.push(Server::Range(range)));
        }
    } else {
        match remote {
            None | Some("any") => found.push(Server::Any),
            Some("local-net") => found.push(Server::LocalNetwork),
            Some("bpf") => notes.add(subject, Why::Bpf, ""),
            Some(other) => notes.add(subject, Why::UnknownRemote, other),
        }
    }
    (found.count > 0).then_some(found)
}

fn owned(text: &str) -> Option<(u8, String)> {
    entry(text).map(|(kind, text)| (kind, text.into_owned()))
}

fn denied(root: &Value, notes: &mut Notes) -> List {
    let mut list = List::new(None);
    let [domains, hosts, addresses] = DENIED;
    let subject = &Subject::DeniedAddresses;
    let domains = texts(root, domains, subject, notes).into_iter().map(|domain| owned(&format!("*.{}", normalize(domain.strip_prefix("*.").unwrap_or(domain)))));
    let hosts = texts(root, hosts, subject, notes).into_iter().map(|host| owned(host).filter(|(kind, _)| *kind == HOST));
    for found in domains.chain(hosts) {
        match found {
            Some(found) => list.add(found),
            None => list.skipped = list.skipped.saturating_add(1),
        }
    }
    for text in texts(root, addresses, subject, notes) {
        ranges(text, subject, notes, |range| list.add(range_entry(&range)));
    }
    if list.is_over_limit {
        notes.count(subject, Why::TooManyDenied, MAXIMUM_ENTRIES);
    }
    list
}

fn listed(raw: &Value, index: usize, notes: &mut Notes) -> List {
    let mut list = List::new(Some(index));
    let container = raw.object_at("remote-list").unwrap_or(raw);
    let subject = Subject::Rule(index);
    for host in texts(container, "hostNames", &subject, notes).into_iter().filter(|host| !host.trim_matches(is_space).is_empty()) {
        match owned(host) {
            Some(found) => list.add(found),
            None => list.skipped = list.skipped.saturating_add(1),
        }
    }
    for domain in texts(container, "domainNames", &subject, notes).into_iter().filter(|domain| !domain.trim_matches(is_space).is_empty()) {
        let name = normalize(domain);
        if !is_valid_name(&name) || !name.contains('.') {
            list.skipped = list.skipped.saturating_add(1);
        } else if let Some(found) = owned(&format!("*.{name}")) {
            list.add(found);
        }
    }
    if list.is_over_limit {
        notes.count(&subject, Why::TooManyListed, MAXIMUM_ENTRIES);
    }
    if list.names.is_empty() {
        notes.add(&subject, Why::EmptyList, "");
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> File {
        read(&super::super::json(text.as_bytes()).unwrap()).unwrap()
    }

    fn whys(file: &File) -> Vec<Why> {
        file.notes.0.iter().map(|note| note.why).collect()
    }

    #[test]
    fn nothing_is_widened() {
        let read = file(
            r#"{"rules":[{"action":"allow","process":5},{"action":"allow","ports":true},{"action":"allow","protocol":"sctp"},{"action":"allow","ports":"0"},
            {"action":"allow","remote":"bpf"},{"action":"allow","process":"appGroup.x"},{"action":"allow","via":"/x","process":"identifier.T"},{"action":"go"},
            {"action":"allow","remote":"list"},{"action":"allow","remote-hosts":["a b"]},{"action":"allow","remote":null}]}"#,
        );
        assert!(read.entries.is_empty() && read.lists.is_empty());
        assert_eq!(read.skipped, 11);
        assert_eq!(whys(&read), [
            Why::UnreadableField, Why::UnreadablePorts, Why::UnknownProtocol, Why::InvalidPort, Why::NoPort, Why::Bpf, Why::AppGroup, Why::TeamOnly,
            Why::UnknownAction, Why::ListNotDenied, Why::InvalidHost, Why::UnreadableField,
        ]);
    }

    #[test]
    fn what_cannot_be_read_is_noted() {
        let read = file(
            r#"{"denied-remote-hosts":7,"rules":[{"action":"allow","remote-hosts":[1]},{"action":"deny","direction":2},{"action":"deny","ports":""},
            {"action":"allow","disabled":"yes"},{"action":"deny","remote":"list","remote-list":{"hostNames":["a.example","a b",""],"domainNames":3}}]}"#,
        );
        assert_eq!(whys(&read), [Why::UnreadableField, Why::UnreadableField, Why::UnknownDirection, Why::NoPort, Why::UnreadableField, Why::UnreadableField]);
        assert_eq!((read.skipped, read.entries.len(), read.lists[0].skipped), (3, 1, 1));
    }

    #[test]
    fn a_rule_is_on_or_off_or_left_out() {
        let is_on = |disabled: &str| {
            let read = file(&format!(r#"{{"rules":[{{"action":"deny","disabled":{disabled}}}]}}"#));
            assert_eq!(read.entries.is_empty(), whys(&read) == [Why::UnreadableField], "{disabled}");
            read.entries.first().map(|entry| entry.is_enabled)
        };
        for (disabled, expected) in [("false", true), ("0", true), ("\"false\"", true), ("true", false), ("1", false), ("\"true\"", false)] {
            assert_eq!(is_on(disabled), Some(expected), "{disabled}");
        }
        for disabled in ["\"yes\"", "null", "2", "[]"] {
            assert_eq!(is_on(disabled), None, "{disabled}");
        }
    }

    #[test]
    fn many_ranges_of_one_rule_are_not_kept() {
        let read = |ranges: String| file(&format!(r#"{{"rules":[{{"action":"deny","remote-addresses":"{ranges}"}}]}}"#));
        assert_eq!(read("0.0.0.1-255.255.255.254,".repeat(10_000)).entries[0].servers.len(), 62);
        let many = read((0..10_000).map(|index| format!("0.0.0.1-255.255.{}.{},", index / 250, index % 250)).collect());
        assert_eq!((many.entries.len(), whys(&many)), (0, vec![Why::TooManyRules]));
        assert!(many.notes.0[0].count > 300_000);
    }

    #[test]
    fn a_tool_and_the_application_that_starts_it() {
        let read = file(r#"{"rules":[{"action":"deny","process":"identifier.APPLE/com.apple.Terminal","via":"/sbin/ping.app","remote-domains":"*.A.example.","ports":443,"priority":" Override","disabled":1}]}"#);
        let [entry] = &read.entries[..] else { panic!() };
        assert_eq!(entry.app.as_ref().map(|app| (app.name.as_str(), app.is_by_path)), Some(("ping", true)));
        assert_eq!(entry.started_by.as_ref().map(|app| (app.team.clone(), app.is_by_path)), Some((None, false)));
        assert_eq!((&entry.servers[..], &entry.ports[..]), (&[Server::Domain("a.example".into())][..], &[Port::Single(443)][..]));
        assert!(entry.is_priority && !entry.is_enabled && read.rules == 1);
    }

    #[test]
    fn rules_past_the_limit_are_left_out() {
        let ports: Vec<String> = (1..=251).map(|port| port.to_string()).collect();
        let hosts: Vec<String> = (0..200).map(|host| format!("\"h{host}.example\"")).collect();
        let read = file(&format!(r#"{{"rules":[{{"action":"deny","ports":"{}","remote-hosts":[{}]}},{{"action":"deny"}}]}}"#, ports.join(","), hosts.join(",")));
        assert_eq!((read.rules, whys(&read), read.notes.0[0].count), (1, vec![Why::TooManyRules], 50_200));
    }

    #[test]
    fn lists() {
        let read = file(
            r#"{"denied-remote-domains":["*.a.example","b"],"denied-remote-hosts":"10.0.0.1","denied-remote-addresses":["1.1.1.0-1.1.1.3"],
            "rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["A.example","a.example"],"domainNames":["b.example","b"," "]}},{"action":"deny","remote":"list","ports":"80"}]}"#,
        );
        let shape: Vec<_> = read.lists.iter().map(|list| (list.rule, list.names.len(), list.skipped, list.is_whole)).collect();
        assert_eq!(shape, [(None, 2, 2, true), (Some(0), 2, 1, true), (Some(1), 0, 0, false)]);
        assert_eq!(whys(&read), [Why::EmptyList]);
    }

    #[test]
    fn what_is_a_rule_file() {
        let is = |text: &str| is_rule_file(&super::super::json(text.as_bytes()).unwrap());
        assert!(is(r#"{"rules":[{"action":"x"}]}"#) && is(r#"{"denied-remote-hosts":1}"#));
        assert!(!is(r#"{"version":1,"rules":[{"action":"x"}]}"#) && !is(r#"{"rules":[]}"#) && !is(r#"{"rules":[{"action":1}]}"#));
        assert!(read(&super::super::json(br#"{"rules":[1]}"#).unwrap()).is_none());
    }
}
