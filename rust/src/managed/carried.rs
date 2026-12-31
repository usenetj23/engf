
use super::{rule, ManagedRule, Policy, MAXIMUM_NAME, MAXIMUM_RULES};
use crate::json::Value;

const IGNORED: [&str; 12] = [
    "id", "notes", "isEnabled", "createdAt", "modifiedAt", "lastMatchedAt", "matchCount", "groupID", "sortOrder", "isPriority", "isUnapproved", "machineID",
];
const READ: [&str; 5] = ["name", "action", "condition", "lifetime", "isAutomaticBlock"];
const APPLICATION: [&str; 9] = ["name", "letter", "tileHex", "bundleID", "teamID", "path", "identifyBy", "pinnedHash", "signingIdentifier"];
const CONDITIONS: [&str; 5] = ["app", "server", "port", "transport", "direction"];

pub fn carried(saved: &[u8]) -> Option<(Policy, usize)> {
    let Some(Value::List(saved)) = Value::read_saved(saved) else { return None };
    let rules: Vec<ManagedRule> = saved.iter().filter_map(one).take(MAXIMUM_RULES).collect();
    let left_out = saved.len().saturating_sub(rules.len());
    Some((Policy { rules, ..Policy::default() }, left_out))
}

fn has_only(members: &[(String, Value)], known: &[&[&str]]) -> bool {
    members.iter().all(|(field, value)| matches!(value, Value::Null | Value::Bool(false)) || known.iter().any(|names| names.contains(&field.as_str())))
}

fn only(value: &Value, known: &[&str]) -> Option<()> {
    let Value::Object(members) = value else { return None };
    has_only(members, &[known]).then_some(())
}

fn kind(value: &Value) -> Option<&str> {
    value.get("kind")?.text()
}

fn one(saved: &Value) -> Option<ManagedRule> {
    let Value::Object(members) = saved else { return None };
    if !has_only(members, &[&IGNORED, &READ]) || kind(saved.get("lifetime")?)? != "forever" {
        return None;
    }
    let mut fields = vec![("action".to_owned(), saved.get("action")?.clone())];
    let name: String = saved.get("name")?.text()?.chars().filter(|c| !c.is_control()).take(MAXIMUM_NAME).collect();
    if !name.is_empty() {
        fields.push(("name".into(), Value::Text(name)));
    }
    let condition = saved.get("condition")?;
    let Value::Object(conditions) = condition else { return None };
    let is_open = |(field, value): &&(String, Value)| match field.as_str() {
        "interface" => kind(value) == Some("any") && only(value, &["kind"]).is_some(),
        "geo" => is_any(value),
        _ => false,
    };
    let rest: Vec<_> = conditions.iter().filter(|member| !is_open(member)).cloned().collect();
    if !has_only(&rest, &[&CONDITIONS]) {
        return None;
    }
    application(condition.get("app")?, &mut fields)?;
    server(condition.get("server")?, &mut fields)?;
    port(condition.get("port")?, &mut fields)?;
    fields.push(("protocol".into(), condition.get("transport")?.clone()));
    fields.push(("direction".into(), condition.get("direction")?.clone()));
    rule(&Value::Object(fields), &mut Vec::new())
}

fn is_any(value: &Value) -> bool {
    value.get("any").is_some_and(|any| only(value, &["any"]).and(only(any, &[])).is_some())
}

fn application(app: &Value, fields: &mut Vec<(String, Value)>) -> Option<()> {
    if kind(app)? == "any" {
        return only(app, &["kind"]);
    }
    only(app, &["kind", "app"])?;
    let app = app.get("app").filter(|_| kind(app) == Some("app"))?;
    only(app, &APPLICATION)?;
    match app.get("identifyBy")?.text()? {
        "path" if app.get("pinnedHash").is_none_or(|hash| *hash == Value::Null) => {
            let path = app.get("path")?.text().filter(|path| path.starts_with('/') && !is_pattern(path))?;
            fields.push(("app".into(), Value::Text(path.into())));
        }
        "signature" => {
            fields.push(("app".into(), Value::Text(app.get("bundleID")?.text()?.into())));
            fields.push(("team".into(), Value::Text(app.get("teamID")?.text()?.into())));
        }
        _ => return None,
    }
    Some(())
}

fn is_pattern(path: &str) -> bool {
    path.split('/').skip(1).any(|part| part == "*")
}

fn server(server: &Value, fields: &mut Vec<(String, Value)>) -> Option<()> {
    let name = match kind(server)? {
        "any" => return only(server, &["kind"]),
        "host" => "host",
        "domain" => "domain",
        "cidr" => "address",
        _ => return None,
    };
    only(server, &["kind", "value"])?;
    fields.push((name.into(), Value::Text(server.get("value")?.text()?.into())));
    Some(())
}

fn port(port: &Value, fields: &mut Vec<(String, Value)>) -> Option<()> {
    if is_any(port) {
        return Some(());
    }
    only(port, &["single", "range"])?;
    let number = |value: &Value, place: &str| u16::try_from(value.get(place)?.whole()?).ok();
    let (one, other) = match (port.get("single"), port.get("range")) {
        (Some(single), None) => only(single, &["_0"]).and(Some((number(single, "_0")?, number(single, "_0")?)))?,
        (None, Some(range)) => only(range, &["_0", "_1"]).and(Some((number(range, "_0")?, number(range, "_1")?)))?,
        _ => return None,
    };
    fields.push(("port".into(), Value::Text(format!("{}-{}", one.min(other), one.max(other)))));
    Some(())
}
