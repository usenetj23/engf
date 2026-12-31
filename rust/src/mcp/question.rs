
use super::tools::{self, Effect};
use crate::json::Value;

const MAXIMUM_VALUES: usize = 20_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Question {
    None,
    Block { target: String, seconds: i64 },
    AddRules,
    TurnOn(String),
    TurnOff(String),
    Delete(String),
    CannotShow,
}

impl Question {
    pub fn parts(&self) -> (u8, i64, &str) {
        match self {
            Self::None => (0, 0, ""),
            Self::Block { target, seconds } => (1, *seconds, target),
            Self::AddRules => (2, 0, ""),
            Self::TurnOn(rule) => (3, 0, rule),
            Self::TurnOff(rule) => (4, 0, rule),
            Self::Delete(rule) => (5, 0, rule),
            Self::CannotShow => (6, 0, ""),
        }
    }
}

pub fn question(request: &[u8], rules: usize) -> Question {
    read(request, rules).unwrap_or(Question::CannotShow)
}

fn read(request: &[u8], rules: usize) -> Option<Question> {
    let request = Value::read_exact(MAXIMUM_VALUES, request)?;
    if request.get("command")?.text() == Some("block") {
        let (target, seconds) = (request.get("target")?.text()?.to_owned(), request.get("ttl")?.whole()?);
        return tools::BLOCK_TIMES.iter().any(|(_, known)| *known == seconds).then_some(Question::Block { target, seconds });
    }
    let call = request.get("call")?;
    let path: Vec<&str> = call.get("path")?.list().iter().map(Value::text).collect::<Option<_>>()?;
    let command = path.join(" ");
    let tool = tools::ALL.iter().find(|tool| tool.commands.contains(&command.as_str()))?;
    if tool.effect == Effect::Reads {
        return Some(Question::None);
    }
    let rule = || call.get("arguments")?.list().first()?.text().map(str::to_owned);
    match command.as_str() {
        "rules add" => (rules > 0).then_some(Question::AddRules),
        "rules enable" => rule().map(Question::TurnOn),
        "rules disable" => rule().map(Question::TurnOff),
        "rules delete" => rule().map(Question::Delete),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Pointless {
    No,
    AlreadyOn,
    AlreadyOff,
    BuiltIn,
}

pub fn pointless(question: u8, is_on: bool, is_built_in: bool) -> Pointless {
    match (question, is_on, is_built_in) {
        (3, true, _) => Pointless::AlreadyOn,
        (4, false, _) => Pointless::AlreadyOff,
        (5, _, true) => Pointless::BuiltIn,
        _ => Pointless::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_change_has_a_question() {
        let call = |path: &str, words: &str| format!(r#"{{"command":"operation","call":{{"path":["{}"],"arguments":[{words}]}}}}"#, path.replace(' ', "\",\""));
        let asked = |request: &str, rules: usize| question(request.as_bytes(), rules);
        assert_eq!(asked(&call("rules enable", r#""a""#), 0), Question::TurnOn("a".into()));
        assert_eq!(asked(&call("rules disable", r#""a""#), 0), Question::TurnOff("a".into()));
        assert_eq!(asked(&call("rules delete", r#""a""#), 0), Question::Delete("a".into()));
        assert_eq!((asked(&call("rules add", ""), 2), asked(&call("rules add", ""), 0)), (Question::AddRules, Question::CannotShow));
        assert_eq!(asked(r#"{"command":"block","target":"a.example","ttl":3600}"#, 0), Question::Block { target: "a.example".into(), seconds: 3_600 });
        for nothing in ["", "{}", r#"{"command":"block","target":"a.example","ttl":7}"#, r#"{"command":"block","ttl":3600}"#, &call("rules delete", ""), &call("pause", ""), &call("rules import", "")] {
            assert_eq!(asked(nothing, 1), Question::CannotShow, "{nothing}");
        }
        for tool in tools::ALL {
            for command in tool.commands {
                let asked = asked(&call(command, r#""a""#), 1);
                assert!(asked != Question::CannotShow && (asked == Question::None) != tool.effect.changes(), "{command}");
            }
        }
    }

    #[test]
    fn a_change_of_nothing_is_no_question() {
        assert_eq!([pointless(3, true, false), pointless(3, false, true), pointless(4, false, false), pointless(4, true, true)], [Pointless::AlreadyOn, Pointless::No, Pointless::AlreadyOff, Pointless::No]);
        assert_eq!([pointless(5, true, true), pointless(5, true, false), pointless(2, true, true)], [Pointless::BuiltIn, Pointless::No, Pointless::No]);
    }
}
