
pub mod parts;

use crate::blocklist::entry;
use crate::names::Names;
use crate::saved::Outline;
use std::collections::HashSet;

const MAXIMUM_DEPTH: usize = 32;
const MAXIMUM_VALUES: usize = 200_000;
const MAXIMUM_SAVED_DEPTH: usize = 128;
const MAXIMUM_FILTER_VALUES: usize = 16_000_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Whole(i64),
    Text(String),
    Raw(String),
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn read(bytes: &[u8]) -> Option<Value> {
        Value::read_up_to(MAXIMUM_VALUES, bytes)
    }

    pub fn read_up_to(maximum: usize, bytes: &[u8]) -> Option<Value> {
        Value::read_as(&mut Parser::new(maximum, bytes)?)
    }

    pub fn read_exact(maximum: usize, bytes: &[u8]) -> Option<Value> {
        Value::read_marked(maximum, bytes).filter(|(_, is_broken)| !is_broken).map(|(value, _)| value)
    }

    pub fn read_marked(maximum: usize, bytes: &[u8]) -> Option<(Value, bool)> {
        let mut parser = Parser { is_exact: true, ..Parser::new(maximum, bytes)? };
        Value::read_as(&mut parser).map(|value| (value, parser.is_broken))
    }

    pub fn read_written(maximum: usize, bytes: &[u8], keeps_repeated: bool) -> Option<Value> {
        let mut parser = Parser { is_exact: true, takes_last_comma: true, keeps_repeated, ..Parser::new(maximum, bytes)? };
        Value::read_as(&mut parser).filter(|_| !parser.is_broken)
    }

    pub fn read_saved(bytes: &[u8]) -> Option<Value> {
        Value::read_saved_up_to(bytes.len(), bytes)
    }

    pub fn read_saved_up_to(maximum: usize, bytes: &[u8]) -> Option<Value> {
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        let parser = Parser::new(maximum, bytes)?;
        Value::read_as(&mut Parser { is_exact: true, takes_last_comma: true, is_saved: true, deepest: MAXIMUM_SAVED_DEPTH, ..parser })
    }

    pub fn read_for_filter(bytes: &[u8], outline: Outline) -> Option<(Value, Vec<Names>)> {
        let mut parser = Parser {
            is_exact: true, takes_last_comma: true, is_saved: true, deepest: MAXIMUM_SAVED_DEPTH, keeps: Keeps::Known(outline), ..Parser::new(MAXIMUM_FILTER_VALUES, bytes)?
        };
        let value = Value::read_as(&mut parser)?;
        Some((value, parser.lists))
    }

    pub fn entry_list(&self) -> Option<usize> {
        if let Value::Raw(text) = self { text.strip_prefix(LIST_MARK)?.parse().ok() } else { None }
    }

    fn read_as(parser: &mut Parser) -> Option<Value> {
        let value = parser.value(0)?;
        parser.skip_space();
        parser.rest.is_empty().then_some(value)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        let Value::Object(members) = self else { return None };
        members.iter().find(|(key, _)| key == name).map(|(_, value)| value)
    }

    pub fn text(&self) -> Option<&str> {
        if let Value::Text(text) = self { Some(text) } else { None }
    }

    pub fn list(&self) -> &[Value] {
        if let Value::List(items) = self { items } else { &[] }
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Value::Object(_))
    }

    pub fn whole(&self) -> Option<i64> {
        match self {
            Value::Whole(number) => Some(*number),
            Value::Number(number) if number.fract() == 0.0 && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(number) => Some(*number as i64),
            _ => None,
        }
    }

    pub fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
        Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
    }

    pub fn texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> Value {
        Value::List(texts.into_iter().map(Value::from).collect())
    }

    pub fn write(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out, false);
        out
    }

    pub fn write_with_slashes(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out, true);
        out
    }

    fn write_to(&self, out: &mut String, slashes: bool) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(is_on) => out.push_str(if *is_on { "true" } else { "false" }),
            Value::Whole(number) => out.push_str(&number.to_string()),
            Value::Number(number) if !number.is_finite() => out.push_str("null"),
            Value::Number(number) if *number != 0.0 && !(1e-5..1e17).contains(&number.abs()) => out.push_str(&format!("{number:e}")),
            Value::Number(number) => out.push_str(&number.to_string()),
            Value::Raw(text) => out.push_str(text),
            Value::Text(text) => write_quoted(text, out, slashes),
            Value::List(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_to(out, slashes);
                }
                out.push(']');
            }
            Value::Object(members) => {
                let mut members: Vec<&(String, Value)> = members.iter().collect();
                members.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (index, (name, value)) in members.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_quoted(name, out, slashes);
                    out.push(':');
                    value.write_to(out, slashes);
                }
                out.push('}');
            }
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::Text(text.to_owned())
    }
}

pub fn write_text(text: &str, out: &mut String) {
    write_quoted(text, out, false);
}

fn write_quoted(text: &str, out: &mut String, slashes: bool) {
    out.push('"');
    for letter in text.chars() {
        match letter {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if slashes => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(control))),
            letter => out.push(letter),
        }
    }
    out.push('"');
}

const LIST_MARK: char = '@';
const UNKNOWN: &str = "\u{0}";

#[derive(Clone, Copy)]
enum Keeps {
    All,
    Known(Outline),
    Nothing,
}

impl Keeps {
    fn inside(self, find: impl FnOnce(Outline) -> Option<Outline>) -> Self {
        match self {
            Keeps::Known(outline) => find(outline).map_or(Keeps::Nothing, Keeps::Known),
            other => other,
        }
    }

    fn is_nothing(self) -> bool {
        matches!(self, Keeps::Nothing)
    }
}

struct Parser<'a> {
    rest: &'a str,
    values: usize,
    maximum: usize,
    is_exact: bool,
    takes_last_comma: bool,
    keeps_repeated: bool,
    is_saved: bool,
    deepest: usize,
    is_broken: bool,
    keeps: Keeps,
    lists: Vec<Names>,
}

impl<'a> Parser<'a> {
    fn new(maximum: usize, bytes: &'a [u8]) -> Option<Self> {
        Some(Self {
            rest: std::str::from_utf8(bytes).ok()?, values: 0, maximum, is_exact: false, takes_last_comma: false, keeps_repeated: false, is_saved: false,
            deepest: MAXIMUM_DEPTH, is_broken: false, keeps: Keeps::All, lists: Vec::new(),
        })
    }

    fn ends(&mut self, mark: &str) -> bool {
        let before = self.rest;
        if self.takes(mark) || (self.takes_last_comma && self.takes(",") && self.takes(mark)) {
            return true;
        }
        self.rest = before;
        false
    }

    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    fn takes(&mut self, mark: &str) -> bool {
        self.skip_space();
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

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.values = self.values.checked_add(usize::from(!self.keeps.is_nothing()))?;
        if depth > self.deepest || self.values > self.maximum {
            return None;
        }
        let inner = depth.checked_add(1)?;
        self.skip_space();
        let first = self.rest.chars().next()?;
        match (first, self.keeps) {
            ('[', Keeps::Known(outline)) if outline.is_entries() => return self.entries(inner),
            ('[' | '{', Keeps::Known(outline)) if outline.is_single() => {
                self.keeps = Keeps::Nothing;
                self.value(depth)?;
                return Some(Value::Raw(LIST_MARK.to_string()));
            }
            _ => {}
        }
        match first {
            '{' => self.object(inner),
            '[' => self.items(inner),
            '"' if self.is_saved => self.saved_string(),
            '"' => self.string().map(Value::Text),
            't' => self.takes("true").then_some(Value::Bool(true)),
            'f' => self.takes("false").then_some(Value::Bool(false)),
            'n' => self.takes("null").then_some(Value::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value> {
        let mut members = Vec::new();
        let mut has_unknown = false;
        let keeps = self.keeps;
        self.next()?;
        if self.takes("}") {
            return Some(Value::Object(members));
        }
        loop {
            self.skip_space();
            let name = self.string()?;
            if self.is_saved && self.is_broken {
                return None;
            }
            if !self.takes(":") {
                return None;
            }
            let inside = keeps.inside(|outline| outline.member(&name));
            self.keeps = inside;
            let value = self.value(depth)?;
            self.keeps = keeps;
            if !inside.is_nothing() {
                members.push((name, value));
            } else if !keeps.is_nothing() && value != Value::Null && !has_unknown {
                has_unknown = true;
                members.push((UNKNOWN.to_owned(), Value::Bool(true)));
            }
            if self.ends("}") {
                if self.is_exact && !self.keeps_repeated {
                    let mut seen = HashSet::new();
                    members.retain(|(name, _)| seen.insert(name.clone()));
                }
                return Some(Value::Object(members));
            }
            if !self.takes(",") {
                return None;
            }
        }
    }

    fn items(&mut self, depth: usize) -> Option<Value> {
        let mut items = Vec::new();
        let keeps = self.keeps;
        self.next()?;
        if self.takes("]") {
            return Some(Value::List(items));
        }
        loop {
            let inside = keeps.inside(|outline| outline.item(items.len()));
            self.keeps = inside;
            let value = self.value(depth)?;
            self.keeps = keeps;
            if !inside.is_nothing() {
                items.push(value);
            }
            if self.ends("]") {
                return Some(Value::List(items));
            }
            if !self.takes(",") {
                return None;
            }
        }
    }

    fn entries(&mut self, depth: usize) -> Option<Value> {
        let mut names = Some(Names::default());
        self.keeps = Keeps::All;
        self.next()?;
        let mut is_over = self.takes("]");
        while !is_over {
            let value = self.value(depth)?;
            self.values = self.values.saturating_sub(1);
            match value.text().and_then(entry) {
                Some((kind, text)) => names.iter_mut().for_each(|names| names.add(text.as_bytes(), kind)),
                None => names = None,
            }
            is_over = self.ends("]");
            if !is_over && !self.takes(",") {
                return None;
            }
        }
        let Some(mut names) = names else { return Some(Value::Raw(LIST_MARK.to_string())) };
        names.shrink();
        self.lists.push(names);
        Some(Value::Raw(format!("{LIST_MARK}{}", self.lists.len().saturating_sub(1))))
    }

    fn number(&mut self) -> Option<Value> {
        let end = self.rest.find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E')).unwrap_or(self.rest.len());
        let (digits, rest) = self.rest.split_at_checked(end)?;
        let whole = digits.strip_prefix('-').unwrap_or(digits);
        let leads = whole.starts_with(|c: char| c.is_ascii_digit())
            && !(whole.starts_with('0') && whole.chars().nth(1).is_some_and(|c| c.is_ascii_digit()));
        self.rest = rest;
        if self.is_saved {
            let number = digits.parse().ok().filter(|number: &i64| number.to_string() == digits).map(Value::Whole);
            return digits.starts_with(|c: char| c == '-' || c.is_ascii_digit()).then(|| number.unwrap_or_else(|| Value::Raw(digits.to_owned())));
        }
        if let (true, true, Ok(number)) = (self.is_exact, leads, digits.parse()) {
            return Some(Value::Whole(number));
        }
        digits.parse().ok().filter(|number: &f64| leads && number.is_finite() && !digits.ends_with('.')).map(Value::Number)
    }

    fn saved_string(&mut self) -> Option<Value> {
        let start = self.rest;
        let text = self.string();
        if let (Some(text), false) = (text, self.is_broken) {
            return Some(Value::Text(text));
        }
        self.is_broken = false;
        let mut letters = start.char_indices().skip(1);
        let end = loop {
            match letters.next()? {
                (end, '"') => break end,
                (_, '\\') if letters.next()?.1 == 'u' => {
                    letters.nth(3)?;
                }
                _ => {}
            }
        };
        let (raw, rest) = start.split_at_checked(end.checked_add(1)?)?;
        self.rest = rest;
        Some(Value::Raw(raw.to_owned()))
    }

    fn string(&mut self) -> Option<String> {
        let mut text = String::new();
        if self.next()? != '"' {
            return None;
        }
        loop {
            match self.next()? {
                '"' => return Some(text),
                '\\' => text.push(self.escaped()?),
                letter if letter < ' ' => return None,
                letter => text.push(letter),
            }
        }
    }

    fn escaped(&mut self) -> Option<char> {
        Some(match self.next()? {
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => return self.unicode(),
            letter @ ('"' | '\\' | '/') => letter,
            _ => return None,
        })
    }

    fn unit(&mut self) -> Option<u16> {
        let (digits, rest) = self.rest.split_at_checked(4)?;
        self.rest = rest;
        digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u16::from_str_radix(digits, 16).ok())?
    }

    fn unicode(&mut self) -> Option<char> {
        let first = self.unit()?;
        let mut units = vec![first];
        if (0xD800..0xDC00).contains(&first) {
            if let Some(rest) = self.rest.strip_prefix("\\u") {
                let before = self.rest;
                self.rest = rest;
                let second = self.unit()?;
                if (0xDC00..0xE000).contains(&second) { units.push(second) } else { self.rest = before }
            }
        }
        let letter = char::decode_utf16(units).next()?;
        self.is_broken |= letter.is_err();
        Some(letter.unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saved::Model;

    #[test]
    fn reads_every_kind_of_value() {
        let value = Value::read(br#" {"a":[1,-2.5e1,0,true,false,null],"b":{"c":"x"},"b":2,"e":{},"l":[]} "#).unwrap();
        let numbers = [Value::Number(1.0), Value::Number(-25.0), Value::Number(0.0), Value::Bool(true), Value::Bool(false), Value::Null];
        assert_eq!(value.get("a").unwrap().list(), numbers);
        assert_eq!(value.get("b").unwrap().get("c").unwrap().text(), Some("x"), "the first of two");
        assert!(value.get("z").is_none() && value.text().is_none() && value.list().is_empty());
    }

    #[test]
    fn reads_escapes() {
        let read = |text: &str| Value::read(text.as_bytes()).and_then(|v| v.text().map(str::to_owned));
        assert_eq!(read(r#""\"\\\/\b\f\n\r\t\u0105ą""#).unwrap(), "\"\\/\u{8}\u{c}\n\r\tąą");
        assert_eq!(read(r#""\ud83d\ude00""#).unwrap(), "😀");
        assert_eq!(read(r#""\ud83dx""#).unwrap(), "\u{fffd}x");
        assert_eq!(read(r#""\ud83d\u0041""#).unwrap(), "\u{fffd}A");
        for broken in [r#""\u12""#, r#""\u+123""#, r#""\x""#, "\"a\nb\"", "\"open", r#""\ud83d\u00"#] {
            assert_eq!(read(broken), None, "{broken}");
        }
    }

    #[test]
    fn refuses_what_is_not_json() {
        for broken in ["", " ", "{", "[1,]", "{\"a\":1,}", "{a:1}", "{\"a\" 1}", "[1 2]", "1 2", "tru", "01", "-", "+1", ".5", "1.", "1e999", "nan", "--1"] {
            assert_eq!(Value::read(broken.as_bytes()), None, "{broken}");
        }
        assert_eq!(Value::read(&[b'"', 0xFF, b'"']), None);
    }

    #[test]
    fn exact_reading_keeps_numbers_and_writes_them_again() {
        let again = |text: &str| Value::read_exact(100, text.as_bytes()).map(|value| value.write());
        let same = r#"[9007199254740993,-9223372036854775808,0,1.5,0.1,"/ą\u0001\"\\\n\t\b\f\r",true,false,null,{"a":1,"b":[]}]"#;
        assert_eq!(again(same).as_deref(), Some(same));
        assert_eq!(again(r#"{"b":1,"a":2,"b":3}"#).unwrap(), r#"{"a":2,"b":1}"#, "the first of two");
        assert_eq!(again("[5.0,1e2,-0,9223372036854775808,1e300,1e-7]").unwrap(), "[5,100,0,9223372036854775808,1e300,1e-7]".replace("9223372036854775808", "9.223372036854776e18"));
        for broken in [r#""\ud83d""#, r#""\ud83dx""#, r#""\ude00""#, "01", "-", "1.", "+1"] {
            assert_eq!(again(broken), None, "{broken}");
        }
        let whole = |text: &str| Value::read_exact(1, text.as_bytes()).unwrap().whole();
        assert_eq!((whole("5.0"), whole("1e2"), whole("1.5"), whole("9223372036854775808"), whole("-9.3e18")), (Some(5), Some(100), None, None, None));
    }

    #[test]
    fn what_people_write_may_end_with_a_comma() {
        let read = |text: &str| Value::read_written(100, text.as_bytes(), false).map(|value| value.write());
        assert_eq!(read(r#"[{"a":1,}, 2 , ]"#).as_deref(), Some(r#"[{"a":1},2]"#));
        for broken in ["[,]", "[1,,]", "{,}", "[1,}", "[1 2]", r#"["\ud83d"]"#] {
            assert_eq!(read(broken), None, "{broken}");
        }
        let (value, is_broken) = Value::read_marked(100, br#"{"id":1,"a":"\ud83dx"}"#).unwrap();
        assert!(is_broken && value.get("a").unwrap().text() == Some("\u{fffd}x"));
        assert!(!Value::read_marked(100, "\"\u{fffd}\"".as_bytes()).unwrap().1);
    }

    #[test]
    fn what_was_saved_is_kept_as_it_was() {
        let again = |text: &str| Value::read_saved(text.as_bytes()).map(|value| value.write());
        for same in [r#"{"a":[1.50,-0,1e400,01,-.5,1.,"\u12zz",12345678901234567890123,7],"b":"\ud800\"","c":"\q","d":"a/b"}"#, "[]", "\"a\nb\""] {
            assert_eq!(again(same).as_deref(), Some(same));
        }
        assert_eq!(again("\u{feff} {\"b\":1,\"a\":\"x\",\"b\":2,} ").as_deref(), Some(r#"{"a":"x","b":1}"#));
        for broken in ["", "{", "[1", "\"a", "\"a\\\"", r#"{"\ud800":1}"#, "{} x", "[,]", "[1 2]", "nul", "{\"a\":}", "+1", ".5", "e5", r#""\u12""#, "\"\\"] {
            assert_eq!(again(broken), None, "{broken}");
        }
        assert_eq!(Value::read_saved(b"\"\xff\""), None);
        assert_eq!(Value::from("a/b").write_with_slashes(), r#""a\/b""#);
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        assert!(again(&nested(MAXIMUM_SAVED_DEPTH)).is_some() && again(&nested(100_000)).is_none());
    }

    #[test]
    fn depth_and_size_are_limited() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        assert!(Value::read(nested(MAXIMUM_DEPTH).as_bytes()).is_some());
        assert!(Value::read(nested(100_000).as_bytes()).is_none());
        assert!(Value::read(format!("[{}1]", "1,".repeat(MAXIMUM_VALUES)).as_bytes()).is_none());
    }

    #[test]
    fn only_what_is_kept_counts_for_the_filter() {
        let read = |name: &str, count: usize| Value::read_for_filter(format!(r#"{{"configuration":{{"{name}":[{}1]}}}}"#, "1,".repeat(count)).as_bytes(), Model::Update.outline());
        assert!(read("rules", 15_999_996).is_some() && read("rules", 15_999_997).is_none());
        assert_eq!(read("later", MAXIMUM_FILTER_VALUES).unwrap().0.write(), r#"{"configuration":{"\u0000":true}}"#);
        let nested = |depth: usize| format!(r#"{{"later":{}{}}}"#, "[".repeat(depth), "]".repeat(depth));
        let is_read = |depth: usize| Value::read_for_filter(nested(depth).as_bytes(), Model::Update.outline()).is_some();
        assert!(is_read(MAXIMUM_SAVED_DEPTH - 1) && !is_read(MAXIMUM_SAVED_DEPTH + 1) && !is_read(100_000));
    }

    #[test]
    fn entries_of_lists_go_where_they_are_asked_for() {
        let outline = |text: &str| if text.contains("configuration") || text.contains("contents") { Model::Update.outline() } else { crate::saved::content_outline() };
        let read = |text: &str| Value::read_for_filter(text.as_bytes(), outline(text)).map(|(value, lists)| (value.write(), lists.iter().map(Names::len).collect::<Vec<_>>()));
        let whole = |text: &str, lists: &[usize]| Some((text.to_owned(), lists.to_vec()));
        assert_eq!(read(r#"{"entries":["a.example","b.example",]}"#), whole(r#"{"entries":@0}"#, &[2]));
        assert_eq!(read(r#"{"contents":[{"entries":[]},{"entries":["a.example"]}]}"#), whole(r#"{"contents":[{"entries":@0},{"entries":@1}]}"#, &[0, 1]));
        assert_eq!(read(r#"{"configuration":{"blocklists":[{"entries":["a.example"]}]}}"#), whole(r#"{"configuration":{"blocklists":[{"entries":@0}]}}"#, &[1]));
        for text in [r#"{"configuration":{"hostGroups":[{"entries":["a.example"]}]}}"#, r#"{"entries":"@0"}"#] {
            assert_eq!(read(text), whole(text, &[]));
        }
        assert_eq!(read(r#"{"contents":[{"version":{"count":1,"entries":["a.example"]}}]}"#), whole(r#"{"contents":[{"version":{"\u0000":true,"count":1}}]}"#, &[]));
        assert_eq!(read(r#"{"contents":[{"version":{"count":[[1]]}}]}"#), whole(r#"{"contents":[{"version":{"count":@}}]}"#, &[]));
        assert_eq!(read(r#"{"entries":["a.example",1]}"#), whole(r#"{"entries":@}"#, &[]));
        assert_eq!(read(r#"{"entries":["a.example" 1]}"#), None);
        assert_eq!(read(r#"{"entries":@0}"#), None);
        let marked = Value::read_for_filter(br#"{"entries":[7]}"#, crate::saved::content_outline()).unwrap().0;
        assert_eq!(marked.get("entries").and_then(Value::entry_list), None);
        assert_eq!(Value::read_saved(br#"{"entries":["a.example"]}"#).unwrap().write(), r#"{"entries":["a.example"]}"#);
    }
}
