
use crate::json::Value;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

pub const MAXIMUM_BYTES: usize = 1 << 20;
const MAXIMUM_DEPTH: usize = 16;
const MAXIMUM_VALUES: usize = 200_000;

pub fn read(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAXIMUM_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut parser = Parser { rest: text.strip_prefix('\u{feff}').unwrap_or(text), values: 0 };
    let mut root = Table::new();
    let mut path: Vec<(String, bool)> = Vec::new();
    loop {
        parser.skip_lines();
        if parser.rest.is_empty() {
            return Some(Node::Table(root).value());
        }
        if parser.takes("[") {
            let is_list = parser.takes("[");
            let names = parser.key()?;
            if !parser.takes("]") || (is_list && !parser.takes("]")) {
                return None;
            }
            path = names.into_iter().map(|name| (name, false)).collect();
            if let Some(last) = path.last_mut() {
                last.1 = is_list;
            }
            parser.count()?;
            table(&mut root, &path)?;
        } else {
            let names = parser.key()?;
            let value = parser.assigned(0)?;
            put(table_again(&mut root, &path)?, names, value)?;
        }
        parser.end_line()?;
    }
}

type Table = BTreeMap<String, Node>;

enum Node {
    Value(Value),
    Table(Table),
    Tables(Vec<Table>),
}

impl Node {
    fn value(self) -> Value {
        let object = |table: Table| Value::Object(table.into_iter().map(|(name, node)| (name, node.value())).collect());
        match self {
            Node::Value(value) => value,
            Node::Table(table) => object(table),
            Node::Tables(tables) => Value::List(tables.into_iter().map(object).collect()),
        }
    }
}

fn table<'a>(mut table: &'a mut Table, path: &[(String, bool)]) -> Option<&'a mut Table> {
    for (name, is_list) in path {
        let new = || if *is_list { Node::Tables(Vec::new()) } else { Node::Table(Table::new()) };
        table = match table.entry(name.clone()).or_insert_with(new) {
            Node::Table(inner) if !is_list => inner,
            Node::Tables(tables) => {
                if *is_list {
                    tables.push(Table::new());
                }
                tables.last_mut()?
            }
            _ => return None,
        };
    }
    Some(table)
}

fn table_again<'a>(mut table: &'a mut Table, path: &[(String, bool)]) -> Option<&'a mut Table> {
    for (name, _) in path {
        table = match table.get_mut(name)? {
            Node::Table(inner) => inner,
            Node::Tables(tables) => tables.last_mut()?,
            Node::Value(_) => return None,
        };
    }
    Some(table)
}

fn put(mut into: &mut Table, mut names: Vec<String>, value: Value) -> Option<()> {
    let last = names.pop()?;
    let path: Vec<(String, bool)> = names.into_iter().map(|name| (name, false)).collect();
    into = table(into, &path)?;
    match into.entry(last) {
        Entry::Vacant(place) => {
            place.insert(Node::Value(value));
            Some(())
        }
        Entry::Occupied(_) => None,
    }
}

struct Parser<'a> {
    rest: &'a str,
    values: usize,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn skip_lines(&mut self) {
        loop {
            self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
            if !self.rest.starts_with('#') {
                return;
            }
            self.skip_comment();
        }
    }

    fn skip_comment(&mut self) {
        self.rest = self.rest.find('\n').and_then(|end| self.rest.get(end..)).unwrap_or("");
    }

    fn end_line(&mut self) -> Option<()> {
        self.skip_space();
        if self.rest.starts_with('#') {
            self.skip_comment();
        }
        (self.rest.is_empty() || self.rest.starts_with('\n') || self.rest.starts_with("\r\n")).then_some(())
    }

    fn takes(&mut self, mark: &str) -> bool {
        self.skip_space();
        self.takes_here(mark)
    }

    fn takes_here(&mut self, mark: &str) -> bool {
        let rest = self.rest.strip_prefix(mark);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn next(&mut self) -> Option<char> {
        let mut letters = self.rest.chars();
        let letter = letters.next()?;
        self.rest = letters.as_str();
        Some(letter)
    }

    fn count(&mut self) -> Option<()> {
        self.values = self.values.checked_add(1)?;
        (self.values <= MAXIMUM_VALUES).then_some(())
    }

    fn key(&mut self) -> Option<Vec<String>> {
        let mut names = Vec::new();
        loop {
            self.skip_space();
            let name = match self.rest.chars().next()? {
                '"' | '\'' => self.string()?,
                _ => {
                    let end = self.rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-').unwrap_or(self.rest.len());
                    let (name, rest) = self.rest.split_at_checked(end)?;
                    self.rest = rest;
                    name.to_owned()
                }
            };
            names.push(name);
            if names.len() > MAXIMUM_DEPTH || self.rest.is_empty() {
                return None;
            }
            if !self.takes(".") {
                return Some(names).filter(|names| names.iter().all(|name| !name.is_empty()));
            }
        }
    }

    fn assigned(&mut self, depth: usize) -> Option<Value> {
        if self.takes("=") { self.value(depth) } else { None }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.count()?;
        if depth > MAXIMUM_DEPTH {
            return None;
        }
        let inner = depth.checked_add(1)?;
        self.skip_space();
        match self.rest.chars().next()? {
            '"' | '\'' => self.string().map(Value::Text),
            '[' => self.items(inner),
            '{' => self.members(inner),
            _ => self.bare(),
        }
    }

    fn items(&mut self, depth: usize) -> Option<Value> {
        self.next()?;
        let mut items = Vec::new();
        loop {
            self.skip_lines();
            if self.takes_here("]") {
                return Some(Value::List(items));
            }
            items.push(self.value(depth)?);
            self.skip_lines();
            if !self.takes_here(",") {
                return self.takes_here("]").then_some(Value::List(items));
            }
        }
    }

    fn members(&mut self, depth: usize) -> Option<Value> {
        self.next()?;
        let mut table = Table::new();
        loop {
            self.skip_lines();
            if self.takes_here("}") {
                return Some(Node::Table(table).value());
            }
            let names = self.key()?;
            let value = self.assigned(depth)?;
            put(&mut table, names, value)?;
            self.skip_lines();
            if !self.takes_here(",") {
                return self.takes_here("}").then(|| Node::Table(table).value());
            }
        }
    }

    fn bare(&mut self) -> Option<Value> {
        let is_part = |c: char| c.is_ascii_alphanumeric() || "+-_.:".contains(c);
        let mut end = self.rest.find(|c: char| !is_part(c)).unwrap_or(self.rest.len());
        let is_date = end == 10 && self.rest.get(4..5) == Some("-");
        if let Some(time) = self.rest.get(end.saturating_add(1)..).filter(|time| is_date && time.starts_with(|c: char| c.is_ascii_digit())) {
            end = time.find(|c: char| !is_part(c)).unwrap_or(time.len()).saturating_add(end).saturating_add(1);
        }
        let (text, rest) = self.rest.split_at_checked(end)?;
        self.rest = rest;
        match text {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => {
                let number = text.trim_start_matches(['+', '-']);
                (number.starts_with(|c: char| c.is_ascii_digit()) || matches!(number, "inf" | "nan")).then(|| Value::Text(text.to_owned()))
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        let quote = self.next()?;
        let long = if quote == '"' { "\"\"\"" } else { "'''" };
        let mark = long.get(..1)?;
        let is_long = self.rest.starts_with(long.get(..2)?);
        if is_long {
            self.rest = self.rest.get(2..)?;
            let _ = self.takes_here("\n") || self.takes_here("\r\n");
        }
        let end = if is_long { long } else { mark };
        let mut text = String::new();
        loop {
            if self.takes_here(end) {
                while is_long && text.len() < MAXIMUM_BYTES && self.takes_here(mark) {
                    text.push(quote);
                }
                return Some(text);
            }
            match self.next()? {
                '\\' if quote == '"' => self.escaped(&mut text, is_long)?,
                '\n' | '\r' if !is_long => return None,
                letter => text.push(letter),
            }
        }
    }

    fn escaped(&mut self, text: &mut String, is_long: bool) -> Option<()> {
        let letter = match self.next()? {
            'b' => '\u{8}',
            't' => '\t',
            'n' => '\n',
            'f' => '\u{c}',
            'r' => '\r',
            'e' => '\u{1b}',
            'x' => self.code(2)?,
            'u' => self.code(4)?,
            'U' => self.code(8)?,
            letter @ ('"' | '\\') => letter,
            letter @ (' ' | '\t' | '\r' | '\n') if is_long => {
                let line = self.rest.find('\n').and_then(|end| self.rest.get(..end)).unwrap_or(self.rest);
                if letter != '\n' && !line.trim().is_empty() {
                    return None;
                }
                self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
                return Some(());
            }
            _ => return None,
        };
        text.push(letter);
        Some(())
    }

    fn code(&mut self, length: usize) -> Option<char> {
        let (digits, rest) = self.rest.split_at_checked(length)?;
        self.rest = rest;
        digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u32::from_str_radix(digits, 16).ok().and_then(char::from_u32))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Value {
        Value::read(text.as_bytes()).unwrap()
    }

    #[test]
    fn reads_every_form() {
        for (toml, expected) in [
            ("", "{}"),
            ("a = 1 # x\r\nb = true\n\"c d\" = 'e\\n'\n", r#"{"a":"1","b":true,"c d":"e\\n"}"#),
            ("a.b.c = \"x\"\na.d = \"y\"", r#"{"a":{"b":{"c":"x"},"d":"y"}}"#),
            ("[a.b]\nx = 1\n[a]\ny = 2\n[ a . \"c.d\" ]\nz = 3", r#"{"a":{"b":{"x":"1"},"c.d":{"z":"3"},"y":"2"}}"#),
            ("a = [ 1, # one\n 'x', [true], ]\n", r#"{"a":["1","x",[true]]}"#),
            ("a = { b = 1, c.d = \"x\", 'e' = {} }", r#"{"a":{"b":"1","c":{"d":"x"},"e":{}}}"#),
            ("a = \"\\u0072\\U0001F600\\t\\\"\"", "{\"a\":\"r\u{1F600}\\t\\\"\"}"),
            ("a = \"\"\"\nx\ny \\\n   z\"q\"\"\"\"", r#"{"a":"x\ny z\"q\""}"#),
            ("a = '''x'y'''\nb = ''\nc = \"\"", r#"{"a":"x'y","b":"","c":""}"#),
            ("[[l]]\na = 1\n[[l]]\na = 2\n[l.m]\nb = 3", r#"{"l":[{"a":"1"},{"a":"2","m":{"b":"3"}}]}"#),
            ("d = 1979-05-27 07:32:00Z\nn = -1_000.5e+3\nh = 0xff\ni = -inf", r#"{"d":"1979-05-27 07:32:00Z","h":"0xff","i":"-inf","n":"-1_000.5e+3"}"#),
        ] {
            assert_eq!(read(toml.as_bytes()), Some(json(expected)), "{toml}");
        }
    }

    #[test]
    fn what_is_not_toml_gives_nothing() {
        for toml in [
            "a", "a =", "a = x", "a = \"x", "a = \"x\ny\"", "a = '''x", "[a", "[a]]", "[[a]", "a = 1 b = 2", "a = [1", "a = {b = 1", "a = {b}", "a = \"\\q\"", "a = \"\\uD800\"",
            "a = \"\\u00\"", "a = 1\na = 2", "a = 1\n[a]\nb = 1", "a = 1\na.b = 2", "[a]\nb = 1\n[[a]]", "= 1", "a..b = 1", "a = \"x \\ y\"", "\u{0}",
        ] {
            assert_eq!(read(toml.as_bytes()), None, "{toml}");
        }
        assert_eq!(read(&[0xff]), None);
    }

    #[test]
    fn hostile_input_has_limits() {
        assert!(read(&vec![b'\n'; MAXIMUM_BYTES]).is_some());
        assert!(read(&vec![b'\n'; MAXIMUM_BYTES + 1]).is_none());
        for text in ["a = [", "a = {a = ", "[", "a.", "#", "\\", "a = \"\"\"", "'''", "[a]\n", "a = '''\\ "] {
            let started = std::time::Instant::now();
            let _ = read(text.repeat(MAXIMUM_BYTES / text.len()).as_bytes());
            assert!(started.elapsed().as_secs() < 5, "{text}");
        }
        let nested = |depth: usize| format!("a = {}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(read(nested(10).as_bytes()).is_some() && read(nested(40).as_bytes()).is_none());
        let tables: String = (0..30_000).map(|n| format!("[mcp_servers.s{n}]\na = 1\n")).collect();
        let started = std::time::Instant::now();
        assert!(read(tables.as_bytes()).is_some());
        assert!(started.elapsed().as_secs() < 5);
    }
}
