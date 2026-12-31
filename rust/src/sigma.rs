
pub mod condition;
pub mod yaml;

use crate::address::Ip;
use crate::alerts::allowed::{check_clause, Field, Found, MOST_CLAUSES};
use crate::alerts::custom::Operator;
use crate::dns::{is_space, lowered};
use crate::foreign::line;
use crate::wire::Writer;
use std::collections::HashMap;
use yaml::{Document, Malformed, Node, Reason};

pub const LARGEST_FILE: usize = 2 << 20;
pub const MOST_RULES: usize = 1_024;
const SHOWN: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub struct Clause {
    pub field: Field,
    pub operator: Operator,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Why {
    NoDetection,
    NoCondition,
    LongCondition,
    Unsupported(&'static str),
    Aggregation(String),
    Negation(String),
    Condition(String),
    Missing(String),
    TooManyRules(usize),
    TooManyClauses,
    NoMap(String),
    NoField(String, String),
    Modifier(String, String, String),
    NoValue(String, String),
    Wildcard(String, String),
    Escaped(String, String),
    Path(String, String),
    Never(String, String),
    Spaces(String, String),
    PartOf(&'static str),
    Logsource(String),
    Malformed(Malformed),
    Value(String, Found),
}

#[derive(Debug, PartialEq)]
pub struct Rule {
    pub title: Option<String>,
    pub id: Option<String>,
    pub severity: u8,
    pub made: Result<Vec<Vec<Clause>>, Why>,
}

#[derive(Debug, PartialEq)]
pub enum File {
    TooLarge,
    NoText,
    Empty,
    NoRule,
    Malformed(Malformed),
    Rules(Vec<Rule>, bool),
}

fn field(name: &str) -> Option<Field> {
    let name: String = lowered(name).chars().filter(|letter| letter.is_alphanumeric()).collect();
    Some(match name.as_str() {
        "destinationip" | "destinationipaddress" | "dstip" | "remoteip" => Field::RemoteIp,
        "destinationport" | "dstport" | "port" => Field::RemotePort,
        "image" | "processname" | "originalfilename" | "filename" => Field::ProcessName,
        "destinationhostname" | "destinationhost" | "domain" | "hostname" | "host" | "queryname" | "sni" | "tlsservername" | "dnsquery" => Field::Domain,
        "protocol" | "ipprotocol" | "networkprotocol" => Field::Protocol,
        _ => return None,
    })
}

fn operator(modifier: &str) -> Option<Operator> {
    Some(match modifier {
        "contains" => Operator::Contains,
        "startswith" => Operator::StartsWith,
        "endswith" => Operator::EndsWith,
        "cidr" => Operator::Cidr,
        "gt" => Operator::GreaterThan,
        "lt" => Operator::LessThan,
        _ => return None,
    })
}

fn values(node: &Node) -> Option<Vec<String>> {
    let text = |node: &Node| if let Node::Text(text) = node { Some(text.clone()) } else { None };
    match node {
        Node::Text(_) => Some(vec![text(node)?]),
        Node::List(items) => items.iter().map(text).collect::<Option<_>>().filter(|items: &Vec<_>| !items.is_empty()),
        Node::Map(_) => None,
    }
}

fn wildcard(value: &str) -> Option<bool> {
    let (mut found, mut is_escaped, mut backslashes) = (false, true, 0_usize);
    for letter in value.chars() {
        if matches!(letter, '*' | '?') {
            found = true;
            is_escaped &= backslashes % 2 == 1;
        }
        backslashes = if letter == '\\' { backslashes.saturating_add(1) } else { 0 };
    }
    found.then_some(is_escaped)
}

fn program(operator: Operator, value: &str) -> Option<(Operator, String)> {
    let is_separator = |letter| matches!(letter, '/' | '\\');
    let without_exe = |name: &str| match name.len().checked_sub(4).and_then(|at| name.split_at_checked(at)) {
        Some((start, end)) if end.eq_ignore_ascii_case(".exe") => start.to_owned(),
        _ => name.to_owned(),
    };
    let value = value.replace("\\\\", "\\");
    let (operator, name) = match (operator, value.strip_prefix(is_separator)) {
        (Operator::EndsWith, Some(name)) => (Operator::Equals, without_exe(name)),
        (Operator::EndsWith | Operator::Equals, None) => (operator, without_exe(&value)),
        _ => (operator, value),
    };
    let is_name = !name.is_empty() && !name.contains(is_separator) && !lowered(&name).contains(".exe");
    is_name.then_some((operator, name))
}

fn address(operator: Operator, value: &str) -> Option<String> {
    if let Some(address) = Ip::read(value) {
        return Some(address.write());
    }
    let is_part = value.bytes().all(|letter| letter.is_ascii_hexdigit() || matches!(letter, b'.' | b':'));
    let mut groups = value.split(':');
    let is_long = |group: &str, least: usize| group.len() >= least && group.starts_with('0');
    let has_zeros = !value.contains('.') && (groups.next().is_some_and(|group| is_long(group, 4)) || groups.any(|group| is_long(group, 2)));
    (operator == Operator::Contains && is_part && !has_zeros).then(|| value.to_owned())
}

fn meant(field: Field, operator: Operator, values: &[String]) -> Result<(Operator, Vec<String>), String> {
    let mut now = None;
    let values = values.iter().map(|value| {
        match field {
            Field::ProcessName => {
                program(operator, value).filter(|(new, _)| *now.get_or_insert(*new) == *new).map(|(_, name)| name)
            }
            Field::RemotePort => value.parse::<u16>().ok().map(|port| port.to_string()),
            Field::RemoteIp if operator != Operator::Cidr => address(operator, value),
            Field::Protocol => match lowered(value).as_str() {
                "1" | "icmp" => Some("icmp"),
                "6" | "tcp" => Some("tcp"),
                "17" | "udp" => Some("udp"),
                _ => None,
            }.map(str::to_owned),
            _ => Some(value.clone()),
        }.ok_or_else(|| value.clone())
    }).collect::<Result<_, _>>()?;
    Ok((now.unwrap_or(operator), values))
}

fn clauses(selection: &str, key: &str, node: &Node) -> Result<Vec<Clause>, Why> {
    let selection = || selection.to_owned();
    let mut parts = key.split('|');
    let name = parts.next().unwrap_or_default();
    let field = field(name).ok_or_else(|| Why::NoField(selection(), name.to_owned()))?;
    let (mut found, mut is_all) = (None, false);
    for modifier in parts.map(lowered) {
        let new = operator(&modifier);
        if modifier == "all" && !is_all {
            is_all = true;
        } else if new.is_some() && found.is_none() {
            found = new;
        } else {
            return Err(Why::Modifier(selection(), modifier, name.to_owned()));
        }
    }
    let operator = found.unwrap_or(Operator::Equals);
    let written = values(node).ok_or_else(|| Why::NoValue(selection(), key.to_owned()))?;
    let values: Vec<String> = written.iter().map(|value| value.trim_matches(is_space).to_owned()).collect();
    if matches!(operator, Operator::Contains | Operator::StartsWith | Operator::EndsWith) {
        if let Some((value, _)) = written.iter().zip(&values).find(|(value, trimmed)| value != trimmed) {
            return Err(Why::Spaces(selection(), value.clone()));
        }
    }
    for value in &values {
        match wildcard(value) {
            Some(false) => return Err(Why::Wildcard(selection(), value.clone())),
            Some(true) => return Err(Why::Escaped(selection(), value.clone())),
            None => {}
        }
    }
    let counted: Vec<_> = values.iter().map(|value| (value.as_str(), value.chars().count())).collect();
    if let Some(found) = check_clause(field, operator, &counted, &[]) {
        return Err(Why::Value(selection(), found));
    }
    let each: Vec<&[String]> = if is_all { values.chunks(1).collect() } else { vec![&values] };
    each.into_iter().map(|values| {
        let (operator, values) = meant(field, operator, values).map_err(|value| if field == Field::ProcessName { Why::Path(selection(), value) } else { Why::Never(selection(), value) })?;
        Ok(Clause { field, operator, values })
    }).collect()
}

fn made(rule: &Node) -> Result<Vec<Vec<Clause>>, Why> {
    let Some(Node::Map(detection)) = rule.get("detection") else { return Err(Why::NoDetection) };
    let get = |name: &str| detection.iter().find_map(|(key, value)| (key == name).then_some(value));
    let condition = match get("condition") {
        Some(Node::Text(text)) if !text.is_empty() => text,
        Some(Node::List(several)) => return Err(Why::Condition(several.iter().filter_map(Node::text).collect::<Vec<_>>().join(", "))),
        _ => return Err(Why::NoCondition),
    };
    if condition.len() > condition::LONGEST {
        return Err(Why::LongCondition);
    }
    if get("timeframe").or(rule.get("timeframe")).is_some() {
        return Err(Why::Unsupported("timeframe"));
    }
    let selections: Vec<(String, Node)> = detection.iter().filter(|(name, _)| name != "condition").cloned().collect();
    let mut size = 0_usize;
    let made: Vec<Vec<Clause>> = condition::ways(condition, &selections)?.iter().map(|way| {
        let mut rule = Vec::new();
        for (place, item) in way {
            let Some((name, selection)) = selections.get(*place) else { continue };
            let name = format!("{name}[{item}]");
            let map = if let Node::List(items) = selection { items.get(*item) } else { Some(selection) };
            let Some(Node::Map(pairs)) = map else { return Err(Why::NoMap(name)) };
            for (key, value) in pairs {
                rule.extend(clauses(&name, key, value)?);
                if rule.len() > MOST_CLAUSES {
                    return Err(Why::TooManyClauses);
                }
            }
        }
        size = rule.iter().flat_map(|clause| &clause.values).fold(size, |size, value| size.saturating_add(value.len()));
        if size > LARGEST_FILE { Err(Why::TooManyRules(condition::MOST_WAYS)) } else { Ok(rule) }
    }).collect::<Result<_, _>>()?;
    let category = rule.get("logsource").and_then(|source| source.get("category")).and_then(Node::text);
    match category {
        Some(category) if !is_of_connections(category) && made.iter().flatten().any(|clause| clause.field == Field::ProcessName) => Err(Why::Logsource(category.to_owned())),
        _ => Ok(made),
    }
}

fn is_of_connections(category: &str) -> bool {
    let category: String = lowered(category).chars().filter(|letter| letter.is_alphanumeric()).collect();
    ["network", "dns", "proxy", "firewall"].iter().any(|kind| category.starts_with(kind))
}

fn used(documents: &[Document]) -> (HashMap<String, &'static str>, Option<&'static str>) {
    let (mut names, mut all) = (HashMap::new(), None);
    for (document, key) in documents.iter().filter_map(|document| Some((document, document.others?))) {
        let part = document.node.as_ref().ok().and_then(|node| node.get(key));
        if part.and_then(|part| part.get("generate")).and_then(Node::text).is_some_and(|text| text.eq_ignore_ascii_case("true")) {
            continue;
        }
        match part.and_then(|part| part.get("rules")).and_then(values) {
            Some(rules) if !rules.iter().any(|rule| rule.is_empty() || rule.eq_ignore_ascii_case("any")) => names.extend(rules.iter().map(|rule| (lowered(rule.trim_matches(is_space)), key))),
            _ => all = Some(key),
        }
    }
    (names, all)
}

fn severity(level: Option<&str>) -> u8 {
    match level.map(lowered).as_deref() {
        Some("critical") => 2,
        Some("low" | "informational") => 0,
        _ => 1,
    }
}

pub fn read(file: &[u8]) -> File {
    if file.len() > LARGEST_FILE {
        return File::TooLarge;
    }
    let Ok(text) = std::str::from_utf8(file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file)) else { return File::NoText };
    if text.trim().is_empty() {
        return File::Empty;
    }
    let documents = match yaml::read(text) {
        Ok(documents) if documents.is_empty() => return File::NoRule,
        Ok(documents) => documents,
        Err(malformed) => return File::Malformed(malformed),
    };
    if let [Document { node: Err(malformed), .. }] = documents.as_slice() {
        return File::Malformed(malformed.clone());
    }
    let (names, all) = used(&documents);
    let (mut rules, mut count, total) = (Vec::new(), 0_usize, documents.len());
    for document in &documents {
        let node = match &document.node {
            Ok(node) => node,
            Err(malformed) => {
                rules.push(Rule { title: None, id: None, severity: severity(None), made: Err(Why::Malformed(malformed.clone())) });
                continue;
            }
        };
        let text = |name| node.get(name).and_then(Node::text).and_then(|text| line(text, yaml::LONGEST_LINE)).filter(|text| !text.trim_matches(is_space).is_empty());
        let part_of = ["name", "id"].iter().filter_map(|key| node.get(key)?.text()).find_map(|name| names.get(&lowered(name.trim_matches(is_space)))).copied().or(all);
        let made = match (document.others, part_of) {
            (Some(key), _) => Err(Why::Unsupported(key)),
            (None, Some(key)) => Err(Why::PartOf(key)),
            _ => made(node),
        };
        count = count.saturating_add(made.as_ref().map_or(0, Vec::len));
        rules.push(Rule { title: text("title"), id: text("id"), severity: severity(text("level").as_deref()), made });
        if count >= MOST_RULES {
            break;
        }
    }
    let is_cut = rules.len() < total;
    File::Rules(rules, is_cut)
}

fn sentence(w: &mut Writer, kind: u8, texts: &[&str], number: usize) {
    w.u8(kind);
    w.list(texts, |w, text| w.text(&line(text, SHOWN).unwrap_or_default()));
    w.count(number);
}

impl Why {
    fn write(&self, w: &mut Writer) {
        match self {
            Why::NoDetection => sentence(w, 0, &[], 0),
            Why::NoCondition => sentence(w, 1, &[], 0),
            Why::LongCondition => sentence(w, 2, &[], condition::LONGEST),
            Why::Unsupported(key) => sentence(w, 3, &[key], 0),
            Why::Aggregation(condition) => sentence(w, 4, &[condition], 0),
            Why::Negation(condition) => sentence(w, 5, &[condition], 0),
            Why::Condition(condition) => sentence(w, 6, &[condition], 0),
            Why::Missing(name) => sentence(w, 7, &[name], 0),
            Why::TooManyRules(most) => sentence(w, 8, &[], *most),
            Why::TooManyClauses => sentence(w, 9, &[], MOST_CLAUSES),
            Why::NoMap(selection) => sentence(w, 10, &[selection], 0),
            Why::NoField(selection, field) => sentence(w, 11, &[selection, field], 0),
            Why::Modifier(selection, modifier, field) => sentence(w, 12, &[selection, modifier, field], 0),
            Why::NoValue(selection, key) => sentence(w, 13, &[selection, key], 0),
            Why::Wildcard(selection, value) => sentence(w, 14, &[selection, value], 0),
            Why::Escaped(selection, value) => sentence(w, 16, &[selection, value], 0),
            Why::Path(selection, value) => sentence(w, 17, &[selection, value], 0),
            Why::Never(selection, value) => sentence(w, 18, &[selection, value], 0),
            Why::Spaces(selection, value) => sentence(w, 19, &[selection, value], 0),
            Why::PartOf(key) => sentence(w, 20, &[key], 0),
            Why::Logsource(category) => sentence(w, 21, &[category], 0),
            Why::Malformed(malformed) => {
                sentence(w, 22, &[], malformed.line);
                malformed.reason.write(w);
            }
            Why::Value(selection, found) => {
                sentence(w, 15, &[selection], 0);
                found.write(w);
            }
        }
    }
}

impl Reason {
    fn write(&self, w: &mut Writer) {
        match self {
            Reason::LongLine => sentence(w, 0, &[], yaml::LONGEST_LINE),
            Reason::ManyLines => sentence(w, 1, &[], yaml::MOST_LINES),
            Reason::ManyRules => sentence(w, 2, &[], yaml::MOST_RULES),
            Reason::Deep => sentence(w, 3, &[], 0),
            Reason::Anchor => sentence(w, 4, &[], 0),
            Reason::FlowMap => sentence(w, 5, &[], 0),
            Reason::List => sentence(w, 6, &[], 0),
            Reason::Quotes => sentence(w, 7, &[], 0),
            Reason::Escape(escape) => sentence(w, 8, &[escape], 0),
            Reason::Twice(name) => sentence(w, 9, &[name], 0),
            Reason::Indent(text) => sentence(w, 10, &[text], 0),
            Reason::NoPair(text) => sentence(w, 11, &[text], 0),
        }
    }
}

impl File {
    pub fn write(&self, w: &mut Writer) {
        match self {
            File::TooLarge => w.u8(1),
            File::NoText => w.u8(2),
            File::Empty => w.u8(3),
            File::NoRule => w.u8(4),
            File::Malformed(malformed) => {
                w.u8(5);
                w.count(malformed.line);
                malformed.reason.write(w);
            }
            File::Rules(rules, is_cut) => {
                w.u8(0);
                w.list(rules, |w, rule| {
                    w.optional_text(rule.title.as_ref());
                    w.optional_text(rule.id.as_ref());
                    w.u8(rule.severity);
                    w.optional(rule.made.as_ref().err(), |w, why| why.write(w));
                    w.list(rule.made.as_deref().unwrap_or_default(), |w, clauses| w.list(clauses, |w, clause| {
                        w.u8(clause.field as u8);
                        w.u8(clause.operator as u8);
                        w.texts(&clause.values);
                    }));
                });
                w.flag(*is_cut);
            }
        }
    }
}

#[cfg(test)]
mod tests;
