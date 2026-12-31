
pub mod answer;
pub mod question;
pub mod service;
pub mod tools;

#[cfg(test)]
mod tests;

use crate::address::is_blockable;
use crate::json::Value;

const MAXIMUM_REQUEST_VALUES: usize = 20_000;

pub enum Request {
    Block { target: String, seconds: i64 },
    Call { command: &'static str, arguments: Vec<String>, options: Vec<(&'static str, String)>, payload: Option<String> },
}

impl Request {
    pub fn plain(command: &'static str) -> Self {
        Self::Call { command, arguments: Vec::new(), options: Vec::new(), payload: None }
    }

    pub fn json(self) -> Value {
        match self {
            Self::Block { target, seconds } => Value::object([("command", "mcp".into()), ("target", Value::Text(target)), ("ttl", Value::Whole(seconds))]),
            Self::Call { command, arguments, options, payload } => {
                let options = options.into_iter().map(|(name, value)| (name.to_owned(), Value::List(vec![Value::Text(value)]))).collect();
                let call = Value::object([
                    ("path", Value::texts(command.split(' '))),
                    ("arguments", Value::List(arguments.into_iter().map(Value::Text).collect())),
                    ("options", Value::Object(options)),
                    ("json", Value::Bool(true)),
                ]);
                let mut members = vec![("command".to_owned(), "mcp".into()), ("call".to_owned(), call)];
                members.extend(payload.map(|text| ("payload".to_owned(), Value::Text(text))));
                Value::Object(members)
            }
        }
    }
}

pub fn inside(request: &[u8]) -> Option<(bool, Value)> {
    let request = Value::read_exact(MAXIMUM_REQUEST_VALUES, request)?;
    let given = |name: &str| request.get(name).filter(|value| **value != Value::Null);
    if given("command")?.text() != Some("mcp") || ["count", "value", "after"].iter().any(|name| given(name).is_some()) {
        return None;
    }
    let (target, time, payload) = (given("target"), given("ttl"), given("payload"));
    let Some(call) = given("call") else {
        let (target, time) = (target?.text()?, time?.whole()?);
        let is_known = payload.is_none() && is_blockable(target) && tools::BLOCK_TIMES.iter().any(|(_, seconds)| *seconds == time);
        return is_known.then(|| (true, Value::object([("command", "block".into()), ("target", target.into()), ("ttl", Value::Whole(time))])));
    };
    let path: Vec<&str> = call.get("path")?.list().iter().map(Value::text).collect::<Option<_>>()?;
    let is_command = |command: &&str| command.split(' ').eq(path.iter().copied());
    let (tool, command) = tools::ALL.iter().find_map(|tool| tool.commands.iter().find(|command| is_command(command)).map(|command| (tool, *command)))?;
    if target.is_some() || time.is_some() {
        return None;
    }
    match command {
        "rules add" => tools::rule_list(&Value::read_exact(MAXIMUM_REQUEST_VALUES, payload?.text()?.as_bytes())?).ok().map(drop)?,
        _ if payload.is_some() => return None,
        "log query" => {
            let [limit] = call.get("options")?.get("limit")?.list() else { return None };
            limit.text()?.parse().ok().filter(|rows| (1..=tools::MAXIMUM_ROWS).contains(rows))?;
        }
        _ => {}
    }
    let mut members = vec![("command".to_owned(), "operation".into()), ("call".to_owned(), call.clone())];
    members.extend(payload.map(|text| ("payload".to_owned(), text.clone())));
    Some((tool.effect.changes(), Value::Object(members)))
}

pub fn without_command_line(text: &str) -> String {
    text.replace("engfctl", "the AI app")
}
