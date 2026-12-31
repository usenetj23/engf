
use super::{place, Port, Server, ALLOW, DENY, TRANSPORTS};
use crate::address::Range;
use crate::dns::{is_space, lowered};
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 5 << 20;
const MAXIMUM_VALUES: usize = 1_000_000;
const DEEPEST: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Why {
    Action,
    Temporary,
    NoCondition,
    MatchesAll,
    ServerTwice,
    HostMatch,
    Address,
    PortTwice,
    Port,
    ProtocolTwice,
    Protocol,
    Operand,
}

#[derive(Default)]
struct Operator<'a> {
    kind: Option<&'a str>,
    operand: Option<&'a str>,
    data: Option<&'a str>,
    list: Option<Vec<Operator<'a>>>,
}

#[derive(Default)]
struct Document<'a> {
    name: Option<&'a str>,
    description: Option<&'a str>,
    enabled: Option<bool>,
    action: Option<&'a str>,
    duration: Option<&'a str>,
    operator: Option<Operator<'a>>,
}

#[derive(Debug, Default, PartialEq)]
struct Condition<'a> {
    server: Option<Server>,
    pattern: Option<&'a str>,
    port: Option<Port>,
    transport: Option<u8>,
}

type Left<'a> = (Why, &'a str);

fn field<'a, T>(object: &'a Value, name: &str, read: impl FnOnce(&'a Value) -> Option<T>) -> Option<Option<T>> {
    match object.get(name) {
        None | Some(Value::Null) => Some(None),
        Some(value) => read(value).map(Some),
    }
}

fn is_on(value: &Value) -> Option<bool> {
    if let Value::Bool(is_on) = value { Some(*is_on) } else { None }
}

impl<'a> Operator<'a> {
    fn read(value: &'a Value) -> Option<Self> {
        value.members()?;
        Some(Self {
            kind: field(value, "type", Value::text)?,
            operand: field(value, "operand", Value::text)?,
            data: field(value, "data", Value::text)?,
            list: field(value, "list", |list| list.items()?.iter().map(Operator::read).collect())?,
        })
    }

    fn leaves<'b>(&'b self, depth: usize, into: &mut Vec<&'b Operator<'a>>) {
        match &self.list {
            Some(list) if depth < DEEPEST && (self.kind == Some("list") || self.operand == Some("list")) => {
                list.iter().for_each(|operator| operator.leaves(depth.saturating_add(1), into));
            }
            _ => into.push(self),
        }
    }
}

impl<'a> Document<'a> {
    fn read(value: &'a Value) -> Option<Self> {
        value.members()?;
        field(value, "precedence", is_on)?;
        Some(Self {
            name: field(value, "name", Value::text)?,
            description: field(value, "description", Value::text)?,
            enabled: field(value, "enabled", is_on)?,
            action: field(value, "action", Value::text)?,
            duration: field(value, "duration", Value::text)?,
            operator: field(value, "operator", Operator::read)?,
        })
    }

    fn rule(&self, condition: &mut Condition<'a>) -> Result<u8, Left<'a>> {
        let action = match lowered(self.action.unwrap_or_default()).as_str() {
            "allow" => ALLOW,
            "deny" | "reject" => DENY,
            _ => return Err((Why::Action, "")),
        };
        if let Some(duration) = self.duration.filter(|duration| !["", "always"].contains(duration)) {
            return Err((Why::Temporary, duration));
        }
        let mut leaves = Vec::new();
        self.operator.as_ref().ok_or((Why::NoCondition, ""))?.leaves(0, &mut leaves);
        for leaf in leaves {
            condition.add(leaf)?;
        }
        if *condition == Condition::default() { Err((Why::MatchesAll, "")) } else { Ok(action) }
    }
}

impl<'a> Condition<'a> {
    fn add(&mut self, operator: &Operator<'a>) -> Result<(), Left<'a>> {
        let data = operator.data.unwrap_or_default().trim_matches(is_space);
        let kind = operator.kind.unwrap_or("simple");
        let has_server = self.server.is_some() || self.pattern.is_some();
        match operator.operand.unwrap_or_default() {
            "true" => {}
            "dest.host" | "dest.ip" | "dest.network" if has_server => return Err((Why::ServerTwice, "")),
            "dest.host" => match kind {
                "simple" => self.server = Some(Server::Host(lowered(data))),
                "regexp" => self.pattern = Some(data),
                _ => return Err((Why::HostMatch, kind)),
            },
            "dest.ip" | "dest.network" => {
                let range = Range::read(data).filter(|_| ["simple", "network"].contains(&kind));
                self.server = Some(Server::Range(range.ok_or((Why::Address, ""))?));
            }
            "dest.port" if self.port.is_some() => return Err((Why::PortTwice, "")),
            "dest.port" => {
                let port = data.parse().ok().filter(|port| *port != 0 && kind == "simple");
                self.port = Some(Port::Single(port.ok_or((Why::Port, ""))?));
            }
            "protocol" if self.transport.is_some() => return Err((Why::ProtocolTwice, "")),
            "protocol" => {
                let name = lowered(data);
                let transport = place(&TRANSPORTS, name.strip_suffix('6').unwrap_or(&name)).filter(|transport| *transport != 0 && kind == "simple");
                self.transport = Some(transport.ok_or((Why::Protocol, data))?);
            }
            other => return Err((Why::Operand, other)),
        }
        Ok(())
    }
}

pub fn read(bytes: &[u8]) -> Option<Vec<u8>> {
    let root = Value::foreign_up_to(MAXIMUM_VALUES, MAXIMUM_BYTES, bytes)?;
    let documents = match &root {
        Value::Object(_) => vec![Document::read(&root).filter(|one| one.action.is_some() && one.operator.is_some())?],
        list => list.items()?.iter().map(|one| Document::read(one).filter(|one| one.action.is_some())).collect::<Option<Vec<_>>>()?,
    };
    if documents.is_empty() {
        return None;
    }
    let mut w = Writer::default();
    w.list(&documents, |w, document| {
        let mut condition = Condition::default();
        let rule = document.rule(&mut condition);
        w.optional_text(document.name);
        w.text(document.description.unwrap_or_default());
        w.flag(document.enabled.unwrap_or(true));
        w.optional_text(condition.pattern);
        w.optional(rule.err(), |w, (why, text)| {
            w.u8(why as u8);
            w.text(text);
        });
        w.u8(rule.unwrap_or(DENY));
        Server::write(w, condition.server.as_ref().unwrap_or(&Server::Any));
        Port::write(w, &condition.port.unwrap_or(Port::Any));
        w.u8(condition.transport.unwrap_or(0));
    });
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn why(operators: &str) -> Option<(Why, String)> {
        let text = format!(r#"{{"action":"Reject","operator":{{"type":"list","list":[{operators}]}}}}"#);
        let root = Value::foreign(MAXIMUM_BYTES, text.as_bytes()).unwrap();
        let document = Document::read(&root).unwrap();
        document.rule(&mut Condition::default()).err().map(|(why, text)| (why, text.to_owned()))
    }

    #[test]
    fn what_a_mac_does_not_have_is_named() {
        let host = r#"{"operand":"dest.host","data":" A.example"}"#;
        for (operators, expected) in [
            (host.to_owned(), None), (r#"{"operand":"true"}"#.into(), Some((Why::MatchesAll, ""))),
            (format!(r#"{host},{{"operand":"dest.ip","data":"::1"}}"#), Some((Why::ServerTwice, ""))),
            (r#"{"operand":"user.id","data":"0"}"#.into(), Some((Why::Operand, "user.id"))),
            (r#"{"operand":"dest.port","data":"0"}"#.into(), Some((Why::Port, ""))),
            (r#"{"operand":"protocol","data":"TCP6"}"#.into(), None), (r#"{"operand":"protocol","data":"any"}"#.into(), Some((Why::Protocol, "any"))),
            (r#"{"operand":"dest.host","type":"lists.domains"}"#.into(), Some((Why::HostMatch, "lists.domains"))),
        ] {
            assert_eq!(why(&operators), expected.map(|(why, text)| (why, text.to_owned())), "{operators}");
        }
    }

    #[test]
    fn one_wrong_field_refuses_the_file() {
        assert!(read(br#"{"action":"deny","operator":{"operand":"true"}}"#).is_some());
        for text in [r#"{"action":"deny"}"#, r#"{"action":"deny","operator":{"data":1}}"#, r#"[{"action":"deny","enabled":1}]"#, "[]", "1", r#"[{"name":"x"}]"#] {
            assert!(read(text.as_bytes()).is_none(), "{text}");
        }
    }
}
