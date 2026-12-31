
use crate::dns::is_space;
use std::collections::HashSet;

pub const LONGEST_LINE: usize = 10_000;
pub const MOST_LINES: usize = 2_000;
pub const MOST_RULES: usize = 1_024;
pub const DEEPEST: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        let Node::Map(pairs) = self else { return None };
        pairs.iter().find_map(|(name, value)| (name == key).then_some(value))
    }

    pub fn text(&self) -> Option<&str> {
        if let Node::Text(text) = self { Some(text.as_str()).filter(|text| !text.is_empty()) } else { None }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reason {
    LongLine, ManyLines, ManyRules, Deep, Anchor, FlowMap, List, Quotes, Escape(String), Twice(String), Indent(String), NoPair(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Malformed {
    pub line: usize,
    pub reason: Reason,
}

struct Line {
    indent: usize,
    text: String,
    number: usize,
    is_item: bool,
    block: Option<String>,
}

fn quoted_end(text: &str) -> Option<usize> {
    let mut letters = text.char_indices();
    let (_, quote) = letters.next()?;
    let mut letters = letters.peekable();
    while let Some((at, letter)) = letters.next() {
        if letter == '\\' && quote == '"' {
            letters.next();
        } else if letter == quote {
            if quote == '\'' && letters.peek().is_some_and(|(_, next)| *next == quote) {
                letters.next();
            } else {
                return at.checked_add(1);
            }
        }
    }
    None
}

fn is_quote(letter: char) -> bool {
    matches!(letter, '\'' | '"')
}

fn without_comment(line: &str) -> &str {
    let (mut from, mut before, mut last, mut is_list) = (0, ' ', None, false);
    while let Some(rest) = line.get(from..) {
        let Some(letter) = rest.chars().next() else { break };
        let is_apart = matches!(before, ' ' | '\t');
        if letter == '#' && is_apart {
            return line.get(..from).unwrap_or(line);
        }
        let begins = is_apart && matches!(last, None | Some(':')) || is_list && matches!(last, Some('[' | ','));
        let mut length = letter.len_utf8();
        if begins && is_quote(letter) {
            let Some(end) = quoted_end(rest) else { return line };
            length = end;
        }
        is_list |= begins && letter == '[';
        before = letter;
        if !is_space(letter) && (letter != '-' || last.is_some()) {
            last = Some(letter);
        }
        from = from.saturating_add(length);
    }
    line
}

fn pair(text: &str) -> Option<(&str, &str)> {
    let from = if text.starts_with(is_quote) { quoted_end(text)? } else { 0 };
    let is_end = |rest: &str| rest.is_empty() || rest.starts_with([' ', '\t']);
    let (colon, _) = text.match_indices(':').find(|(at, _)| *at >= from && at.checked_add(1).and_then(|after| text.get(after..)).is_some_and(is_end))?;
    let key = text.get(..colon)?.trim_matches(is_space);
    (!key.is_empty()).then_some((key, text.get(colon.checked_add(1)?..)?.trim_matches(is_space)))
}

fn plain(text: &str) -> Result<String, Reason> {
    let text = text.trim_matches(is_space);
    if !text.starts_with(is_quote) {
        return Ok(if matches!(text, "~" | "null" | "Null" | "NULL") { String::new() } else { text.to_owned() });
    }
    let inner = quoted_end(text).filter(|end| *end == text.len()).and_then(|end| text.get(1..end.checked_sub(1)?)).ok_or(Reason::Quotes)?;
    if text.starts_with('\'') { Ok(inner.replace("''", "'")) } else { unescaped(inner) }
}

fn unescaped(text: &str) -> Result<String, Reason> {
    let mut out = String::with_capacity(text.len());
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        if letter != '\\' {
            out.push(letter);
            continue;
        }
        let kind = letters.next().ok_or(Reason::Quotes)?;
        let digits = match kind { 'x' => 2, 'u' => 4, 'U' => 8, _ => 0 };
        let code: String = letters.by_ref().take(digits).collect();
        let is_code = digits > 0 && code.len() == digits && code.bytes().all(|digit| digit.is_ascii_hexdigit());
        out.push(match kind {
            '"' | '\\' | '/' | ' ' => Some(kind),
            'n' => Some('\n'),
            't' => Some('\t'),
            'r' => Some('\r'),
            _ if is_code => u32::from_str_radix(&code, 16).ok().and_then(char::from_u32),
            _ => None,
        }.ok_or_else(|| Reason::Escape(format!("\\{kind}{code}")))?);
    }
    Ok(out)
}

fn value(text: &str) -> Result<Node, Reason> {
    match text.chars().next() {
        Some('&' | '*' | '!') => Err(Reason::Anchor),
        Some('{') => Err(Reason::FlowMap),
        Some('[') => list(text).map(Node::List),
        _ => plain(text).map(Node::Text),
    }
}

fn list(text: &str) -> Result<Vec<Node>, Reason> {
    let mut rest = text.strip_prefix('[').and_then(|text| text.strip_suffix(']')).ok_or(Reason::List)?.trim_matches(is_space);
    let mut items = Vec::new();
    while !rest.is_empty() {
        let from = if rest.starts_with(is_quote) { quoted_end(rest).ok_or(Reason::Quotes)? } else { 0 };
        let end = rest.get(from..).and_then(|rest| rest.find(',')).map_or(rest.len(), |comma| comma.saturating_add(from));
        let item = rest.get(..end).unwrap_or_default().trim_matches(is_space);
        if item.is_empty() || !item.starts_with(is_quote) && item.contains(['[', ']', '{', '}']) {
            return Err(Reason::List);
        }
        items.push(value(item)?);
        rest = rest.get(end.saturating_add(1)..).unwrap_or_default().trim_matches(is_space);
    }
    Ok(items)
}

fn indented(line: &str) -> (usize, &str) {
    let rest = line.trim_start_matches([' ', '\t']);
    let before = line.len().saturating_sub(rest.len());
    (line.bytes().take(before).map(|letter| if letter == b'\t' { 4 } else { 1 }).sum(), rest)
}

pub struct Document {
    pub node: Result<Node, Malformed>,
    pub others: Option<&'static str>,
}

const OTHERS: [&str; 3] = ["correlation", "filter", "action"];

fn others(lines: &[Line]) -> Option<&'static str> {
    let names = lines.iter().filter(|line| line.indent == 0).filter_map(|line| pair(&line.text)).map(|(name, _)| name.trim_matches(is_quote));
    names.into_iter().find_map(|name| OTHERS.into_iter().find(|other| *other == name))
}

pub fn read(text: &str) -> Result<Vec<Document>, Malformed> {
    let mut rules: Vec<Vec<Line>> = vec![Vec::new()];
    let mut lines_of_rule = 0_usize;
    let mut lines = (1..).zip(text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line))).peekable();
    while let Some((number, raw)) = lines.next() {
        let refuse = |reason| Malformed { line: number, reason };
        if raw.len() > LONGEST_LINE {
            return Err(refuse(Reason::LongLine));
        }
        let (mut indent, text) = indented(without_comment(raw));
        let mut text = text.trim_end_matches(is_space);
        if text == "---" {
            if rules.last().is_some_and(|rule| !rule.is_empty()) {
                rules.push(Vec::new());
                lines_of_rule = 0;
            }
            continue;
        }
        if text.is_empty() || text == "..." {
            continue;
        }
        if rules.len() > MOST_RULES {
            return Err(refuse(Reason::ManyRules));
        }
        lines_of_rule = lines_of_rule.saturating_add(1);
        if lines_of_rule > MOST_LINES {
            return Err(refuse(Reason::ManyLines));
        }
        if indent > DEEPEST {
            return Err(refuse(Reason::Deep));
        }
        let item = text.strip_prefix('-').filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']));
        if let Some(rest) = item {
            let (spaces, rest) = indented(rest);
            indent = indent.saturating_add(spaces).saturating_add(1);
            text = rest;
        }
        let mut block = None;
        if let Some((_, header)) = pair(text).filter(|(_, rest)| rest.starts_with(['|', '>'])) {
            if !header.get(1..).unwrap_or_default().chars().all(|letter| matches!(letter, '+' | '-' | '0'..='9')) {
                return Err(refuse(Reason::NoPair(text.to_owned())));
            }
            let mut parts = Vec::new();
            while let Some((number, raw)) = lines.next_if(|(_, raw)| raw.trim_matches(is_space).is_empty() || indented(raw).0 > indent) {
                if raw.len() > LONGEST_LINE {
                    return Err(Malformed { line: number, reason: Reason::LongLine });
                }
                let part = raw.trim_matches(is_space);
                if part.is_empty() {
                    continue;
                }
                lines_of_rule = lines_of_rule.saturating_add(1);
                if lines_of_rule > MOST_LINES {
                    return Err(Malformed { line: number, reason: Reason::ManyLines });
                }
                parts.push(part);
            }
            block = Some(parts.join(if header.starts_with('>') { " " } else { "\n" }));
        }
        if let Some(rule) = rules.last_mut() {
            rule.push(Line { indent, text: text.to_owned(), number, is_item: item.is_some(), block });
        }
    }
    Ok(rules.iter().filter(|rule| !rule.is_empty()).map(|rule| Document { node: Parser { lines: rule, at: 0 }.whole(), others: others(rule) }).collect())
}

struct Parser<'a> {
    lines: &'a [Line],
    at: usize,
}

impl<'a> Parser<'a> {
    fn whole(mut self) -> Result<Node, Malformed> {
        let node = self.node(0)?;
        match self.line() {
            Some(line) => Err(Malformed { line: line.number, reason: Reason::Indent(line.text.clone()) }),
            None => Ok(node),
        }
    }

    fn line(&self) -> Option<&'a Line> {
        self.lines.get(self.at)
    }

    fn node(&mut self, least: usize) -> Result<Node, Malformed> {
        match self.line().filter(|line| line.indent >= least) {
            None => Ok(Node::Text(String::new())),
            Some(line) if !line.is_item => self.map(line.indent),
            Some(line) => {
                let mut items = Vec::new();
                while let Some(item) = self.line().filter(|item| item.is_item && item.indent == line.indent) {
                    if !item.text.starts_with(['[', '{', '&', '*', '!']) && pair(&item.text).is_some() {
                        items.push(self.map(item.indent)?);
                        continue;
                    }
                    let is_nested = item.text == "-" || item.text.starts_with("- ") || item.text.starts_with(['|', '>']);
                    let value = if is_nested { Err(Reason::NoPair(item.text.clone())) } else { value(&item.text) };
                    items.push(value.map_err(|reason| Malformed { line: item.number, reason })?);
                    self.at = self.at.saturating_add(1);
                }
                Ok(Node::List(items))
            }
        }
    }

    fn map(&mut self, indent: usize) -> Result<Node, Malformed> {
        let (mut pairs, mut names) = (Vec::new(), HashSet::new());
        while let Some(line) = self.line().filter(|line| line.indent == indent && (pairs.is_empty() || !line.is_item)) {
            let refuse = |reason| Malformed { line: line.number, reason };
            if line.text.starts_with(['&', '*', '!']) {
                return Err(refuse(Reason::Anchor));
            }
            let Some((name, rest)) = pair(&line.text) else { return Err(refuse(Reason::NoPair(line.text.clone()))) };
            let name = if name.starts_with(is_quote) { plain(name).map_err(refuse)? } else { name.to_owned() };
            if !names.insert(name.clone()) {
                return Err(refuse(Reason::Twice(name)));
            }
            self.at = self.at.saturating_add(1);
            let value = match &line.block {
                Some(block) => Node::Text(block.clone()),
                None if rest.is_empty() => self.node(indent.saturating_add(1))?,
                None => value(rest).map_err(refuse)?,
            };
            pairs.push((name, value));
        }
        Ok(Node::Map(pairs))
    }
}
